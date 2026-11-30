"""Read-only orchestration of the metadata inventory."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .commands import run_command
from .container_inventory import ContainerLimits, empty_catalog
from .crypto_rules import bundled_rules
from .device import (
    DeviceRemovedError, ForeignMountError, IdentityInsufficientError, IdentityMismatchError, SafetyError,
    confirm_identity, enforce_read_only, host_mounts_for, inspect_device,
)
from .evidence_access import object_type_for_tsk
from .filesystem import filesystem_type, parse_fls
from .fast_inventory import RECORD_SINK, InventoryCleanupError, partition_path_for_start, readonly_mount_inventory
from .finalize import SCANNER_SECURITY_VERSION, finalize, publish
from .keywords import load_profile
from .layout import DIRECT_SLOT, UnsupportedLayoutError, confirm_tsk_type, direct_filesystem
from .partitions import parse_mmls
from .reporting import write_json
from .validation import compare_expected
from .settings import catalog_snapshot, load_catalog
from .scan_quality import partition_status
from .period import period_snapshot
from .work_inventory import InventoryStopped, ScanLock, WorkInventory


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


def _push(work: WorkInventory, slot: str, files: list[dict[str, Any]], directories: list[dict[str, Any]],
          objects: list[dict[str, Any]]) -> None:
    """Commit records that a parser returned as lists (TSK mode, tests)."""
    for collector, records in ((work.files, files), (work.directories, directories), (work.objects, objects)):
        for record in records:
            record.setdefault("partition_slot", slot)
            collector.append(record)


class _Media:
    """Inventory every allocated volume of one medium into the work database."""

    def __init__(self, device: Path, mode: str, raw_dir: Path, case_period, binding, work: WorkInventory,
                 logger: logging.Logger) -> None:
        self.device, self.mode, self.raw_dir = device, mode, raw_dir
        self.case_period, self.binding, self.work, self.logger = case_period, binding, work, logger
        self.partitions: list[dict[str, Any]] = []
        self.containers: dict[str, Any] = {}

    def _walked(self, slot: str, containers: dict[str, Any], complete: bool = True) -> None:
        self.work.checkpoint()
        if slot not in (self.work.get_meta("walked_partitions") or []):
            self.work.walk_finished(slot)
        if complete:
            self.containers[slot] = containers
            self.work.set_meta("containers", self.containers)

    def _save_partitions(self) -> None:
        self.work.set_meta("partitions", [{key: value for key, value in part.items() if key != "filesystem_objects"}
                                          for part in self.partitions])

    def optical(self) -> None:
        self.work.begin_partition("OPT")
        self.work.set_meta("partitions", [{"slot": "OPT", "location": "whole_medium", "allocated": True,
                                           "description": "Optical medium"}])
        files, directories, self.partitions, containers = _inventory_optical_medium(
            self.device, self.mode, self.raw_dir, self.case_period, self.binding)
        objects = [item for part in self.partitions for item in part.pop("filesystem_objects", []) or []]
        _push(self.work, "OPT", files, directories, objects)
        self._save_partitions()
        if self.work.stopped is None:
            self._walked("OPT", containers)

    def _volumes(self) -> tuple[list[dict[str, Any]], str]:
        """Partitions from the table, or the one filesystem that lies directly on the disk."""
        binding = self.binding
        probe_error: UnsupportedLayoutError | None = None
        if binding is not None and not binding.confirmed.get("partitions") \
                and not binding.confirmed.get("partition_table_type"):
            try:
                binding.verify("vor_dateisystempruefung")
                return [self._direct_volume(direct_filesystem(self.device))], "direct_filesystem"
            except UnsupportedLayoutError as exc:
                if self.mode == "fast":
                    raise  # without a kernel partition there is nothing that could be mounted
                probe_error = exc  # TSK may still recognise a table the kernel does not
        if binding is not None:
            binding.verify("vor_partitionsanalyse")
        try:
            mmls_output = _command(["mmls", str(self.device)])
            partitions = parse_mmls(mmls_output)
        except (subprocess.CalledProcessError, ValueError) as exc:
            if probe_error is not None:
                raise probe_error from exc
            if binding is not None:
                raise UnsupportedLayoutError(
                    "damaged_partition_table",
                    f"Partitionsanalyse (mmls) fehlgeschlagen; Partitionstabelle möglicherweise beschädigt. {exc}") from exc
            try:
                return [self._direct_volume(direct_filesystem(self.device))], "direct_filesystem"
            except (OSError, UnsupportedLayoutError):
                raise exc from None
        if binding is not None:
            binding.verify("nach_partitionsanalyse")
        (self.raw_dir / "mmls.txt").write_text(mmls_output, encoding="utf-8", errors="surrogateescape")
        if probe_error is not None and not any(part["allocated"] for part in partitions):
            raise probe_error
        return partitions, "partition_table"

    @staticmethod
    def _direct_volume(filesystem: str) -> dict[str, Any]:
        # No partition exists, therefore no partition number, start sector or offset is recorded.
        return {"slot": DIRECT_SLOT, "location": "whole_device", "layout": "direct_filesystem",
                "description": "Dateisystem direkt auf dem Datenträger (keine Partitionstabelle)",
                "allocated": True, "probed_filesystem": filesystem}

    def block(self) -> str:
        self.partitions, layout = self._volumes()
        self._save_partitions()
        binding, mode, work = self.binding, self.mode, self.work
        limits = ContainerLimits.from_environment()
        container_deadline = time.monotonic() + limits.seconds
        indexed_containers = 0
        indexed_entries = 0
        for partition in self.partitions:
            if not partition["allocated"]:
                continue
            slot = partition["slot"]
            direct = partition.get("layout") == "direct_filesystem"
            offset = [] if direct else ["-o", str(partition["start_sector"])]
            work.begin_partition(slot)
            try:
                fsstat_output = _command(["fsstat", *offset, str(self.device)])
                (self.raw_dir / f"fsstat_{slot}.txt").write_text(fsstat_output, encoding="utf-8", errors="surrogateescape")
                partition["filesystem"] = filesystem_type(fsstat_output)
                if direct:
                    confirm_tsk_type(partition["probed_filesystem"], partition["filesystem"])
                self._save_partitions()
                if mode == "tsk":
                    fls_output = _command(["fls", "-r", "-p", "-u", "-m", "/", *offset, str(self.device)])
                    (self.raw_dir / f"fls_{slot}.txt").write_text(fls_output, encoding="utf-8", errors="surrogateescape")
                    files, directories = parse_fls(fls_output, slot)
                    files, special = _split_objects(files, slot)
                    partition["inventory_method"] = "tsk_fls"
                    containers = empty_catalog("unavailable_in_tsk_mode")
                    mount_info: dict[str, Any] = {}
                elif mode == "fast":
                    extra: dict[str, Any] = {}
                    if direct:
                        partition_device = self.device
                        if binding is not None:
                            binding.verify(f"vor_einbinden:{slot}")
                            extra["expected_source"] = binding.anchor_maj_min
                    else:
                        partition_device = partition_path_for_start(self.device, partition["start_sector"])
                        if binding is not None:
                            extra["expected_source"] = binding.verify_partition(partition_device, partition["start_sector"])
                    if binding is not None:
                        journal = _journal_options(str(partition.get("filesystem", "")))
                        if journal:
                            extra["extra_options"] = journal
                            partition["journal_replay_disabled"] = journal
                    remaining_limits = ContainerLimits(
                        seconds=max(0.0, container_deadline - time.monotonic()),
                        max_containers=max(0, limits.max_containers - indexed_containers),
                        max_entries_per_container=limits.max_entries_per_container,
                        max_total_entries=max(0, limits.max_total_entries - indexed_entries),
                    )
                    files, directories, mount_info, containers = _mount_inventory(
                        partition_device, slot, remaining_limits, self.case_period, **extra,
                    )
                    special = mount_info.pop("filesystem_objects", [])
                    write_json(self.raw_dir / f"fast_mount_{slot}.json", mount_info)
                    if binding is not None:
                        binding.verify(f"nach_inventar:{slot}")
                        _check_host_mounts(binding, f"nach_inventar:{slot}")
                    partition["partition_device"] = str(partition_device)
                    partition["inventory_method"] = "kernel_readonly_mount"
                else:
                    raise ValueError(f"unsupported scan mode: {mode}")
                _push(work, slot, files, directories, special)
                indexed_containers += int(containers.get("containers_indexed", 0))
                indexed_entries += int(containers.get("entries_indexed", 0))
                partition["scan_status"] = "ok"
                if mode == "fast":
                    _mount_quality(partition, mount_info)
                    if mount_info.get("stop_reason"):
                        partition.update(scan_status="partial", error="Inventarisierung vorzeitig beendet.")
                        work.checkpoint() if not work.stopped else None
                        self._save_partitions()
                        break
                    if partition["scan_status"] != "ok":
                        self.logger.warning("partition %s incomplete: %d read errors", slot,
                                            mount_info.get("read_error_count", len(mount_info.get("read_errors", []))))
                self._walked(slot, containers)
                self._save_partitions()
                if mode == "fast" and (mount_info.get("cleanup_failed") or mount_info.get("interrupted")):
                    self.logger.error("safe cleanup failed for partition %s; no further media reads: %s", slot,
                                      mount_info.get("cleanup_error", "cleanup failed"))
                    break
            except (IdentityMismatchError, ForeignMountError):
                raise
            except subprocess.TimeoutExpired as exc:
                work.drop_pending()
                partition.update(scan_status="partial" if work.count_for(slot) else "failed",
                                 error=str(exc), interrupted=True)
                self.logger.exception("partition command timed out; no further media reads")
                self._save_partitions()
                break
            except (OSError, ValueError, SafetyError, subprocess.SubprocessError) as exc:
                work.drop_pending()
                captured = work.count_for(slot)
                partition["scan_status"] = "partial" if captured else "unsupported_or_error"
                if captured:
                    partition["interrupted"] = True
                partition["error"] = str(exc)
                self.logger.warning("partition %s skipped: %s", slot, exc)
                self._save_partitions()
        return layout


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
    registration: dict[str, Any] | None = None,
    keep_work: bool = False,
) -> Path:
    """Run one sighting. ``registration`` and ``keep_work`` serve the web service:
    they let it register (and if necessary reconstruct) the sighting itself."""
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
    lock = ScanLock(result_dir)
    lock.acquire()

    scan_logger = logging.Logger(f"forensic-triage.scan.{timestamp}.{safe_evidence}", logging.INFO)
    handler = logging.FileHandler(result_dir / "scan.log", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    scan_logger.addHandler(handler)
    binding = None
    work: WorkInventory | None = None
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

        # Web requests already froze keywords and profile provenance before I/O.
        profile = (load_profile(profile_path) if keywords is None or not profile_sources
                   else {**profile_sources[0], "keywords": keywords})
        selected_keywords = profile["keywords"] if keywords is None else keywords
        sources = profile_sources or [{
            "id": str(profile.get("id", profile_path.stem)),
            "name": str(profile.get("name", profile_path.stem.upper())),
            "version": profile["version"], "sha256": profile["sha256"],
        }]
        rule_snapshot = crypto_rules or bundled_rules()
        write_json(result_dir / "crypto-rules.json", rule_snapshot)
        optical = device_info.get("type") == "rom"
        work = WorkInventory.create(result_dir, {
            "evidence": evidence, "mode": mode, "scan_started_utc": timestamp, "optical": optical,
            "keywords": list(selected_keywords), "profile_sources": sources, "filetype_catalog": catalog,
            "crypto_rules": rule_snapshot, "case_period": case_period, "registration": registration,
            "identity_strength": (strength or {}).get("level") if expected_identity is not None else "not_checked",
            "identity": None if confirmed_identity is None else
                        {"expected": expected_identity, "confirmed": confirmed_identity, "strength": strength},
        })
        if binding is not None:
            def guard(slot: str) -> None:
                binding.verify(f"checkpoint:{slot}")
                _check_host_mounts(binding, f"checkpoint:{slot}")
            work.guard = guard

        media = _Media(device, mode, raw_dir, case_period, binding, work, scan_logger)
        interruption: dict[str, Any] | None = None
        layout = "whole_medium" if optical else "partition_table"
        token = RECORD_SINK.set(work)
        try:
            if optical:
                media.optical()
            else:
                layout = media.block()
        except DeviceRemovedError as exc:
            if not sum(work.counts.values()):
                raise
            scan_logger.error("medium removed during inventory: %s", exc)
            interruption = {"reason": "device_removed", "recovered": False}
        except InventoryStopped as exc:
            scan_logger.error("inventory stopped: %s", exc)
            interruption = {"reason": "storage_full", "recovered": False}
        finally:
            RECORD_SINK.reset(token)
        if work.stopped is not None and interruption is None:
            interruption = {"reason": "storage_full", "recovered": False}
        work.guard = None

        if binding is not None and interruption is None:
            try:
                binding.verify("abschluss", full=True)
                _check_host_mounts(binding, "abschluss")
            except DeviceRemovedError as exc:
                scan_logger.error("medium removed before the final check: %s", exc)
                interruption = {"reason": "device_removed", "recovered": False}
        if binding is not None:
            record = _identity_record("confirmed" if interruption is None else "confirmed_checkpoint",
                                      expected=expected_identity, confirmed=confirmed_identity,
                                      strength=strength, binding=binding)
            write_json(result_dir / "identity.json", record)
        work.set_meta("media_layout", layout)
        work.set_meta("media_seconds", round(time.monotonic() - started, 3))
        summary = finalize(work, interruption=interruption)
        summary["media_layout"] = layout
        if expected_path is not None:
            hits = json.loads((result_dir / "hits.json").read_text(encoding="utf-8"))
            validation = compare_expected(summary, hits, expected_path)
            write_json(result_dir / "validation.json", validation)
            if not validation["passed"]:
                publish(result_dir, summary)
                scan_logger.error("fixture validation failed: %s", validation["mismatches"])
                raise ValueError(f"fixture validation failed; see {result_dir / 'validation.json'}")
        publish(result_dir, summary)
        scan_logger.info("scan %s files=%d directories=%d", summary["scan_status"], summary["file_count"],
                         summary["directory_count"])
        if keep_work:
            work.close()
        else:
            work.discard()
        return result_dir
    except (IdentityMismatchError, IdentityInsufficientError, ForeignMountError) as exc:
        exc.result_dir = str(result_dir)  # technical evidence stays, but is never registered as a scan
        if work is not None:
            work.set_meta("refused", True)
            work.discard()
        if not (result_dir / "identity.json").exists() or isinstance(exc, ForeignMountError):
            write_json(result_dir / "identity.json", _identity_record(
                "mismatch" if isinstance(exc, IdentityMismatchError) else "foreign_mount",
                expected=expected_identity, confirmed=confirmed_identity, strength=strength, binding=binding, error=exc))
        scan_logger.error("identity binding lost; scan results discarded: %s", exc)
        raise
    finally:
        if work is not None:
            work.close()
        if binding is not None:
            binding.close()
        scan_logger.removeHandler(handler)
        handler.close()
        lock.release()
