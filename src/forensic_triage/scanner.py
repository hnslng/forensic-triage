"""Read-only orchestration of the metadata inventory."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .commands import run_command
from .container_inventory import (
    ContainerLimits,
    archive_encryption_summary,
    archive_search_summary,
    empty_catalog,
    merge_catalogs,
    virtual_files,
)
from .backup_detection import find_backup_hints, summarize_backup_hints
from .crypto_rules import bundled_rules, find_file_hints
from .device import (
    ForeignMountError, IdentityInsufficientError, IdentityMismatchError, SafetyError, confirm_identity,
    enforce_read_only, host_mounts_for, inspect_device,
)
from .evidence_access import ACCESS_LAYER_VERSION, object_type_for_tsk
from .filesystem import filesystem_type, parse_fls
from .fast_inventory import InventoryCleanupError, partition_path_for_start, readonly_mount_inventory
from .keywords import build_hits, load_profile
from .partitions import parse_mmls
from .reporting import sanitize, undecodable_names, write_files_csv, write_json
from .statistics import summarize
from .scan_quality import apply_scan_quality, partition_status
from .validation import compare_expected
from .settings import apply_catalog, catalog_snapshot, load_catalog
from .period import evaluate_file_period, period_snapshot, timestamp_coverage


def _command(args: list[str]) -> str:
    # Names that are not valid UTF-8 survive as surrogates and are escaped when written.
    result = run_command(args, capture_output=True, errors="surrogateescape")
    return result.stdout


def _mount_inventory(*args, **kwargs):
    try:
        return readonly_mount_inventory(*args, **kwargs)
    except InventoryCleanupError as exc:
        # The mount helper already attempted safe cleanup. Preserve metadata,
        # stop this medium below, and let the web layer retain its quarantine.
        return exc.result


def _mount_quality(partition, info):
    partition["scan_status"] = partition_status(info)
    for key in ("read_errors", "read_error_count", "read_error_counts", "read_errors_truncated",
                "inventory_root_read", "inventory_successful_entries", "cleanup_failed", "interrupted"):
        if key in info and (info[key] or key != "read_errors"):
            partition[key] = info[key]
    if info.get("cleanup_failed"):
        partition["scan_status"] = "partial" if info.get("inventory_successful_entries", 0) else "failed"


SCANNER_SECURITY_VERSION = 2  # 1 = up to Alpha 86, 2 = Alpha 87 access/identity protections
JOURNAL_SAFE_OPTIONS = {"ext3": "noload", "ext4": "noload", "xfs": "norecovery"}


def _journal_options(filesystem: str) -> str:
    """Mount options that forbid journal replay on journaled filesystems."""
    lowered = filesystem.casefold()
    for name, option in JOURNAL_SAFE_OPTIONS.items():
        if lowered.startswith(name):
            return option
    return ""


def _split_objects(files: list[dict[str, Any]], slot: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Separate regular files from symlinks/special objects (TSK bodyfile records)."""
    regular, special = [], []
    for item in files:
        object_type = item.get("object_type") or object_type_for_tsk(str(item.get("tsk_type", "r/r")))
        if object_type == "regular":
            regular.append(item)
        else:
            special.append({"partition_slot": slot, "path": item.get("path"), "object_type": object_type,
                            "tsk_type": item.get("tsk_type"), "source": "tsk_fls", "followed": False,
                            "entry_size": item.get("size"),
                            **{key: item.get(key) for key in ("uid", "gid", "atime", "mtime", "ctime", "crtime")}})
    return regular, special


def _identity_record(status: str, *, expected=None, confirmed=None, strength=None, binding=None,
                     error: Exception | None = None) -> dict[str, Any]:
    record: dict[str, Any] = {"identity_version": 1, "status": status, "expected": expected,
                              "confirmed": confirmed, "strength": strength,
                              "binding": binding.record() if binding is not None else None}
    if isinstance(error, IdentityMismatchError):
        record.update(stage=error.stage, mismatches=error.mismatches, observed=error.observed)
    if error is not None:
        record["error"] = str(error)
    return record


def _check_host_mounts(binding, stage: str) -> None:
    if binding is None:
        return
    devices = {binding.anchor_maj_min, *(item.get("maj_min") for item in binding.confirmed.get("partitions", []))}
    mounts = host_mounts_for({item for item in devices if item})
    if mounts:
        raise ForeignMountError(
            f"Fremder Zugriff auf das Medium erkannt (z. B. Automounter) beim Prüfpunkt {stage}: {mounts}. "
            "Sichtung abgebrochen."
        )


def _inventory_optical_medium(
    device: Path, mode: str, raw_dir: Path,
    case_period: dict[str, Any] | None = None, binding=None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Inventory a CD/DVD filesystem that lives directly on the drive node."""
    partition: dict[str, Any] = {
        "slot": "OPT",
        "location": "whole_medium",
        "start_sector": 0,
        "description": "Optical medium",
        "allocated": True,
    }
    try:
        try:
            fsstat_output = _command(["fsstat", str(device)])
            (raw_dir / "fsstat_OPT.txt").write_text(fsstat_output, encoding="utf-8", errors="surrogateescape")
            partition["filesystem"] = filesystem_type(fsstat_output)
        except subprocess.TimeoutExpired:
            raise
        except subprocess.SubprocessError as exc:
            # Linux may still mount an optical UDF variant that this TSK build
            # cannot describe. Keep fast-mode inventory available and record it.
            partition["filesystem"] = "unknown"
            partition["fsstat_error"] = str(exc)
        if mode == "tsk":
            fls_output = _command(["fls", "-r", "-p", "-u", "-m", "/", str(device)])
            (raw_dir / "fls_OPT.txt").write_text(fls_output, encoding="utf-8", errors="surrogateescape")
            files, directories = parse_fls(fls_output, "OPT")
            files, special = _split_objects(files, "OPT")
            if special:
                partition["filesystem_objects"] = special
            partition["inventory_method"] = "tsk_fls"
            containers = empty_catalog("unavailable_in_tsk_mode")
        elif mode == "fast":
            extra = {"expected_source": binding.anchor_maj_min} if binding is not None else {}
            if case_period:
                files, directories, mount_info, containers = _mount_inventory(device, "OPT", case_period=case_period, **extra)
            else:
                files, directories, mount_info, containers = _mount_inventory(device, "OPT", **extra)
            special = mount_info.pop("filesystem_objects", [])
            if special:
                partition["filesystem_objects"] = special
            if binding is not None:
                binding.verify("nach_inventar:OPT")
            write_json(raw_dir / "fast_mount_OPT.json", mount_info)
            partition["partition_device"] = str(device)
            partition["inventory_method"] = "kernel_readonly_mount"
        else:
            raise ValueError(f"unsupported scan mode: {mode}")
        partition["scan_status"] = "ok"
        if mode == "fast":
            _mount_quality(partition, mount_info)
        return files, directories, [partition], containers
    except (IdentityMismatchError, ForeignMountError):
        raise
    except Exception as exc:
        partition["scan_status"] = "unsupported_or_error"
        partition["error"] = str(exc)
        raise


def scan(
    device: Path,
    profile_path: Path,
    evidence: str,
    results_root: Path,
    expected_path: Path | None = None,
    mode: str = "fast",
    keywords: list[str] | None = None,
    profile_sources: list[dict[str, str]] | None = None,
    filetype_catalog: dict[str, Any] | None = None,
    crypto_rules: dict[str, Any] | None = None,
    case_period: dict[str, Any] | None = None,
    expected_identity: dict[str, Any] | None = None,
) -> Path:
    case_period = period_snapshot(
        (case_period or {}).get("date_from"), (case_period or {}).get("date_to"),
        {key: (case_period or {}).get(key) for key in ("timezone", "timezone_source", "timezone_reproducible")
         if (case_period or {}).get(key) is not None} or None,
    )
    started = time.monotonic()
    catalog = (catalog_snapshot(filetype_catalog.get("categories"), filetype_catalog.get("version"))
               if filetype_catalog is not None else load_catalog(
                   Path(os.environ["FORENSIC_TRIAGE_SETTINGS_ROOT"]) / "filetypes.json"
                   if os.environ.get("FORENSIC_TRIAGE_SETTINGS_ROOT") else None))
    timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H%M%SZ")
    safe_evidence = "".join(char if char.isalnum() or char in "-_" else "_" for char in evidence)
    result_dir = results_root / f"{timestamp}_{safe_evidence}"
    raw_dir = result_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=False)

    scan_logger = logging.Logger(f"forensic-triage.scan.{timestamp}.{safe_evidence}", logging.INFO)
    handler = logging.FileHandler(result_dir / "scan.log", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    scan_logger.addHandler(handler)
    binding = None
    confirmed_identity = None
    strength = None
    try:
        scan_logger.info("scan start evidence=%s device=%s", evidence, device)
        write_json(result_dir / "filetype-catalog.json", catalog)

        device_info = inspect_device(device)
        if expected_identity is not None:
            try:
                confirmed_identity, binding, strength = confirm_identity(device, expected_identity)
                _check_host_mounts(binding, "nach_schreibschutz")
            except (IdentityMismatchError, IdentityInsufficientError, ForeignMountError) as exc:
                write_json(result_dir / "identity.json", _identity_record(
                    "mismatch" if isinstance(exc, IdentityMismatchError) else "refused",
                    expected=expected_identity, error=exc))
                scan_logger.error("identity check refused scan: %s", exc)
                raise
        else:
            enforce_read_only(device)
        device_info["read_only_verified"] = True
        device_info["evidence"] = evidence
        device_info["scan_mode"] = mode
        device_info["scanner_security_version"] = SCANNER_SECURITY_VERSION
        if confirmed_identity is not None:
            device_info["confirmed_identity"] = confirmed_identity
            device_info["identity_strength"] = strength
        write_json(result_dir / "device.json", device_info)
        filesystem_objects: list[dict[str, Any]] = []

        if device_info.get("type") == "rom":
            all_files, all_directories, partitions, container_catalog = _inventory_optical_medium(
                device, mode, raw_dir, case_period, binding)
        else:
            if binding is not None:
                binding.verify("vor_partitionsanalyse")
            mmls_output = _command(["mmls", str(device)])
            if binding is not None:
                binding.verify("nach_partitionsanalyse")
            (raw_dir / "mmls.txt").write_text(mmls_output, encoding="utf-8", errors="surrogateescape")
            partitions = parse_mmls(mmls_output)

            all_files = []
            all_directories = []
            container_catalogs: list[dict[str, Any]] = []
            configured_container_limits = ContainerLimits.from_environment()
            container_deadline = time.monotonic() + configured_container_limits.seconds
            indexed_containers = 0
            indexed_entries = 0
            for partition in partitions:
                if not partition["allocated"]:
                    continue
                slot = partition["slot"]
                offset = str(partition["start_sector"])
                try:
                    fsstat_output = _command(["fsstat", "-o", offset, str(device)])
                    (raw_dir / f"fsstat_{slot}.txt").write_text(fsstat_output, encoding="utf-8", errors="surrogateescape")
                    partition["filesystem"] = filesystem_type(fsstat_output)
                    if mode == "tsk":
                        fls_output = _command(["fls", "-r", "-p", "-u", "-m", "/", "-o", offset, str(device)])
                        (raw_dir / f"fls_{slot}.txt").write_text(fls_output, encoding="utf-8", errors="surrogateescape")
                        files, directories = parse_fls(fls_output, slot)
                        files, special = _split_objects(files, slot)
                        filesystem_objects.extend(special)
                        partition["inventory_method"] = "tsk_fls"
                        containers = empty_catalog("unavailable_in_tsk_mode")
                    elif mode == "fast":
                        partition_device = partition_path_for_start(device, partition["start_sector"])
                        extra: dict[str, Any] = {}
                        if binding is not None:
                            extra["expected_source"] = binding.verify_partition(partition_device, partition["start_sector"])
                            journal = _journal_options(str(partition.get("filesystem", "")))
                            if journal:
                                extra["extra_options"] = journal
                                partition["journal_replay_disabled"] = journal
                        remaining_limits = ContainerLimits(
                            seconds=max(0.0, container_deadline - time.monotonic()),
                            max_containers=max(0, configured_container_limits.max_containers - indexed_containers),
                            max_entries_per_container=configured_container_limits.max_entries_per_container,
                            max_total_entries=max(0, configured_container_limits.max_total_entries - indexed_entries),
                        )
                        files, directories, mount_info, containers = _mount_inventory(
                            partition_device, slot, remaining_limits, case_period, **extra,
                        )
                        filesystem_objects.extend(mount_info.pop("filesystem_objects", []))
                        write_json(raw_dir / f"fast_mount_{slot}.json", mount_info)
                        if binding is not None:
                            binding.verify(f"nach_inventar:{slot}")
                            _check_host_mounts(binding, f"nach_inventar:{slot}")
                        partition["partition_device"] = str(partition_device)
                        partition["inventory_method"] = "kernel_readonly_mount"
                    else:
                        raise ValueError(f"unsupported scan mode: {mode}")
                    all_files.extend(files)
                    if mode == "tsk" and case_period:
                        for file_record in files:
                            file_record.update(evaluate_file_period(file_record, case_period))
                    all_directories.extend(directories)
                    container_catalogs.append(containers)
                    indexed_containers += int(containers.get("containers_indexed", 0))
                    indexed_entries += int(containers.get("entries_indexed", 0))
                    partition["scan_status"] = "ok"
                    if mode == "fast":
                        _mount_quality(partition, mount_info)
                        if partition["scan_status"] != "ok":
                            scan_logger.warning("partition %s incomplete: %d read errors", slot,
                                                mount_info.get("read_error_count", len(mount_info.get("read_errors", []))))
                        if mount_info.get("cleanup_failed") or mount_info.get("interrupted"):
                            scan_logger.error("safe cleanup failed for partition %s; no further media reads: %s", slot, mount_info.get("cleanup_error", "cleanup failed"))
                            break
                except (IdentityMismatchError, ForeignMountError):
                    raise
                except subprocess.TimeoutExpired as exc:
                    partition.update(scan_status="failed", error=str(exc), interrupted=True)
                    scan_logger.exception("partition command timed out; no further media reads")
                    break
                except (OSError, ValueError, SafetyError, subprocess.SubprocessError) as exc:
                    partition["scan_status"] = "unsupported_or_error"
                    partition["error"] = str(exc)
                    scan_logger.warning("partition %s skipped: %s", slot, exc)
            container_catalog = merge_catalogs(container_catalogs)
        for partition in partitions:
            filesystem_objects.extend(partition.pop("filesystem_objects", []) or [])

        apply_catalog(all_files, container_catalog, catalog)
        rule_snapshot = crypto_rules or bundled_rules()
        crypto_files = find_file_hints([*all_files, *virtual_files(container_catalog)], rule_snapshot)
        backup_hints = find_backup_hints(
            [*all_files, *virtual_files(container_catalog)],
            all_directories,
            rule_snapshot,
        )
        write_json(result_dir / "crypto-rules.json", rule_snapshot)
        write_json(result_dir / "crypto-hints.json", {
            "rules": {"version": rule_snapshot["version"], "sha256": rule_snapshot["sha256"]},
            "app_hints": [], "file_hints": crypto_files,
        })
        write_json(result_dir / "backup-hints.json", {
            "rules": {"version": rule_snapshot["version"], "sha256": rule_snapshot["sha256"]},
            "backup_hints": backup_hints,
            "summary": summarize_backup_hints(backup_hints),
        })
        # Web requests already froze keywords and profile provenance before I/O.
        profile = (load_profile(profile_path) if keywords is None or not profile_sources
                   else {**profile_sources[0], "keywords": keywords})
        selected_keywords = profile["keywords"] if keywords is None else keywords
        undecodable = undecodable_names([*all_files, *all_directories, *filesystem_objects])
        searchable = sanitize([*all_files, *virtual_files(container_catalog)])
        hits = build_hits(searchable, selected_keywords)
        # Symlinks and special objects are not files, but their names are evidence too.
        object_hits = build_hits(sanitize(filesystem_objects), selected_keywords)
        hits["filesystem_objects"] = object_hits
        sources = profile_sources or [{
            "id": str(profile.get("id", profile_path.stem)),
            "name": str(profile.get("name", profile_path.stem.upper())),
            "version": profile["version"], "sha256": profile["sha256"],
        }]
        combined_hash = hashlib.sha256(
            json.dumps(sources, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        hits["profile"] = {
            "version": sources[0]["version"] if len(sources) == 1 else "combined",
            "sha256": sources[0]["sha256"] if len(sources) == 1 else combined_hash,
            "sources": sources,
            "selected_keywords": selected_keywords,
        }
        summary = summarize(all_files, all_directories)
        summary.update(scan_quality_version=1, scan_inventory_present=True,
                       scan_cleanup_failed=any(p.get("cleanup_failed") for p in partitions),
                       scan_interrupted=any(p.get("interrupted") for p in partitions))
        summary["archive_search"] = archive_search_summary(container_catalog)
        apply_scan_quality(summary, partitions)
        period_files = [item for item in all_files if item.get("in_period") is True]
        if case_period:
            coverage = timestamp_coverage(all_files, case_period)
            latest = sorted((item for item in period_files if item.get("latest_period_timestamp") is not None),
                            key=lambda item: (-float(item["latest_period_timestamp"]), str(item.get("path", ""))))[:10]
            summary.update({"case_period": case_period, "period_evaluation": "configured",
                            "period_file_count": len(period_files), "categories_in_period": summarize(period_files, []).get("categories_by_count", {}),
                            "timestamp_coverage": coverage,
                            "latest_period_files": [{key: item.get(key) for key in ("path", "category", "latest_period_timestamp", "latest_period_timestamp_type", "period_matches")} for item in latest]})
        else:
            summary.update({"case_period": None, "period_evaluation": "not_configured", "period_file_count": None,
                            "categories_in_period": {}, "timestamp_coverage": {}, "latest_period_files": []})
        summary["archive_encryption"] = archive_encryption_summary(all_files, container_catalog)
        summary.update(
            {
                "evidence": evidence,
                "scan_started_utc": timestamp,
                "duration_seconds": round(time.monotonic() - started, 3),
                "scan_mode": mode,
                "filetype_catalog": {"version": catalog["version"], "sha256": catalog["sha256"]},
                "crypto_rules": {"version": rule_snapshot["version"], "sha256": rule_snapshot["sha256"]},
                "crypto_file_hints": len(crypto_files),
                "backup_hints": summarize_backup_hints(backup_hints),
                "keyword_matches": hits["total_matches"],
                "container_index": {
                    "status": container_catalog.get("status", "ok"),
                    "containers_seen": container_catalog.get("containers_seen", 0),
                    "containers_indexed": container_catalog.get("containers_indexed", 0),
                    "entries_indexed": container_catalog.get("entries_indexed", 0),
                    "duration_seconds": container_catalog.get("duration_seconds", 0),
                    "truncated": container_catalog.get("truncated", False),
                },
            }
        )

        object_counts: dict[str, int] = {}
        for item in filesystem_objects:
            object_counts[str(item.get("object_type"))] = object_counts.get(str(item.get("object_type")), 0) + 1
        summary.update({
            "scanner_security_version": SCANNER_SECURITY_VERSION,
            "evidence_access_version": ACCESS_LAYER_VERSION,
            "inventory_object_policy": "regular_files_only",
            "filesystem_object_counts": object_counts,
            "symlink_count": object_counts.get("symlink", 0),
            "special_object_count": sum(object_counts.values()) - object_counts.get("symlink", 0),
            "identity_strength": (strength or {}).get("level") if expected_identity is not None else "not_checked",
            "object_name_matches": object_hits["total_matches"],
            "object_name_hits": [{"keyword": keyword, "path": path}
                                 for keyword, found in object_hits["by_keyword"].items() for path in found["paths"]][:50],
            "undecodable_name_count": len(undecodable),
        })
        summary["scan_object_notice"] = (
            f"{summary['symlink_count']} Symlinks und {summary['special_object_count']} Sonderobjekte erfasst (nicht verfolgt, "
            f"nicht als Dateien gezählt); {object_hits['total_matches']} Stichworttreffer in deren Namen."
            if filesystem_objects else "")
        if undecodable:
            write_json(result_dir / "undecodable-names.json", undecodable)
        if binding is not None:
            binding.verify("abschluss", full=True)
            _check_host_mounts(binding, "abschluss")
            write_json(result_dir / "identity.json", _identity_record(
                "confirmed", expected=expected_identity, confirmed=confirmed_identity, strength=strength, binding=binding))
        write_json(result_dir / "filesystem-objects.json", {
            "version": 1, "policy": "Symlinks und Sonderobjekte werden dokumentiert, nie verfolgt oder geöffnet.",
            "counts": object_counts, "objects": filesystem_objects,
        })
        write_json(result_dir / "partitions.json", partitions)
        write_files_csv(result_dir / "files.csv", all_files)
        write_json(result_dir / "container-index.json", container_catalog)
        write_json(result_dir / "hits.json", hits)
        write_json(result_dir / "summary.json", summary)
        if expected_path is not None:
            validation = compare_expected(summary, hits, expected_path)
            write_json(result_dir / "validation.json", validation)
            if not validation["passed"]:
                scan_logger.error("fixture validation failed: %s", validation["mismatches"])
                raise ValueError(f"fixture validation failed; see {result_dir / 'validation.json'}")
        scan_logger.info("scan %s files=%d directories=%d", summary["scan_status"], len(all_files), len(all_directories))
        return result_dir
    except (IdentityMismatchError, IdentityInsufficientError, ForeignMountError) as exc:
        exc.result_dir = str(result_dir)  # technical evidence stays, but is never registered as a scan
        if not (result_dir / "identity.json").exists() or isinstance(exc, ForeignMountError):
            write_json(result_dir / "identity.json", _identity_record(
                "mismatch" if isinstance(exc, IdentityMismatchError) else "foreign_mount",
                expected=expected_identity, confirmed=confirmed_identity, strength=strength, binding=binding, error=exc))
        scan_logger.error("identity binding lost; scan results discarded: %s", exc)
        raise
    finally:
        if binding is not None:
            binding.close()
        scan_logger.removeHandler(handler)
        handler.close()
