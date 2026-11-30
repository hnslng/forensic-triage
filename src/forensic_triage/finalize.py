"""Turn a work inventory into the final, immutable scan artifacts.

The same code completes a regular scan and reconstructs an interrupted one, so
there is exactly one data flow. It never touches the examined medium and keeps
only bounded state in memory: records are streamed from the work database.

Write order defines completeness: every artifact is written atomically,
``summary.json`` after all others, the checksum manifest last.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterator

from .backup_detection import BackupDetector, summarize_backup_hints
from .classifier import extension_for, original_extension_for
from .container_inventory import (
    archive_encryption_state, archive_encryption_states, archive_encryption_summary,
    archive_search_summary, empty_catalog, merge_catalogs, virtual_files,
)
from .crypto_rules import FileRuleMatcher
from .evidence_access import ACCESS_LAYER_VERSION
from .keywords import KeywordMatcher
from .period import TimestampCoverage, evaluate_file_period
from .reporting import (
    Stream, atomic_artifact, files_csv_writer, sanitize, sync_directory, undecodable_entries, write_json,
    write_json_stream,
)
from .scan_quality import INTERRUPTION_LABELS, apply_scan_quality, partition_status
from .settings import apply_catalog
from .statistics import Smallest, Summary
from .work_inventory import DIRECTORY, FILE, OBJECT, WorkInventory, is_work_file

SCANNER_SECURITY_VERSION = 2  # 1 = up to Alpha 86, 2 = Alpha 87 access/identity protections
INVENTORY_PIPELINE_VERSION = 2  # 1 = in memory, written at the end; 2 = checkpointed work inventory
SNAPSHOT_MANIFEST = "scan-manifest.sha256"
LATEST_FILES = 10
OBJECT_HIT_EXAMPLES = 50


class NoUsableInventory(RuntimeError):
    """Nothing was committed that could be presented as an inventory."""


def _interrupted_partitions(work: WorkInventory, partitions: list[dict[str, Any]], walked: set[str],
                            reason: str) -> None:
    """Describe partitions the worker never finished, from the committed rows only."""
    current = work.get_meta("current_partition")
    for part in partitions:
        if not part.get("allocated") or "scan_status" in part:
            continue
        slot = str(part.get("slot"))
        errors = work.get_meta(f"errors:{slot}") or {}
        captured = work.count_for(slot)
        if slot in walked:
            part.update({key: errors[key] for key in errors if key.startswith(("read_error", "inventory_"))
                         and (errors[key] or key != "read_errors")})
            part["scan_status"] = partition_status(errors) if errors else "ok"
        elif slot == current and captured:
            part.update({key: errors[key] for key in errors if key.startswith("read_error") and errors[key]})
            part.update(scan_status="partial", interrupted=True, error=INTERRUPTION_LABELS.get(reason, reason))
        else:
            part.update(scan_status="failed", interrupted=True,
                        error="Nicht erfasst: " + INTERRUPTION_LABELS.get(reason, reason))


def _hit_paths(connection: sqlite3.Connection, scope: int, keyword: str) -> Iterator[str]:
    for row in connection.execute(
            "SELECT path FROM hits WHERE scope=? AND keyword=? ORDER BY id", (scope, keyword)):
        yield row[0]


def _hits_document(connection: sqlite3.Connection, scope: int, keywords: list[str]) -> dict[str, Any]:
    unique = list(dict.fromkeys(keywords))
    counts = dict(connection.execute(
        "SELECT keyword, COUNT(*) FROM hits WHERE scope=? GROUP BY keyword", (scope,)).fetchall())
    by_keyword = {}
    for keyword in unique:
        stored = json.dumps(keyword)
        by_keyword[keyword] = {"count": counts.get(stored, 0),
                               "paths": Stream(_hit_paths(connection, scope, stored))}
    return {"total_matches": sum(item["count"] for item in by_keyword.values()), "by_keyword": by_keyword}


def _stored_documents(connection: sqlite3.Connection, table: str) -> Iterator[Any]:
    for row in connection.execute(f"SELECT data FROM {table} ORDER BY id"):  # fixed table names
        yield json.loads(row[0])


def finalize(work: WorkInventory, *, interruption: dict[str, Any] | None = None) -> dict[str, Any]:
    """Write all artifacts of one sighting and return the summary document."""
    started = time.monotonic()
    result_dir = work.result_dir
    context = work.get_meta("context")
    connection = work.connection
    mode = context["mode"]
    case_period = context.get("case_period")
    catalog = context["filetype_catalog"]
    rules = context["crypto_rules"]
    keywords: list[str] = context["keywords"]
    sources = context["profile_sources"]

    progress = work.get_meta("progress") or {}
    partitions: list[dict[str, Any]] = work.get_meta("partitions") or []
    walked = set(work.get_meta("walked_partitions") or [])
    stored_containers: dict[str, Any] = work.get_meta("containers") or {}
    if interruption:
        _interrupted_partitions(work, partitions, walked, interruption["reason"])
    # One catalog per partition, in partition order; unfinished analyses stay visible.
    optical = context.get("optical", False)
    catalogs = (list(stored_containers.values()) if optical else
                [stored_containers[str(part.get("slot"))] for part in partitions
                 if str(part.get("slot")) in stored_containers])
    containers_pending = sorted(
        str(part.get("slot")) for part in partitions
        if part.get("allocated") and mode == "fast" and str(part.get("slot")) not in stored_containers
        and work.count_for(str(part.get("slot"))))
    container_catalog = (catalogs[0] if optical and len(catalogs) == 1 else
                         merge_catalogs(catalogs) if catalogs or not containers_pending else empty_catalog("failed"))
    if containers_pending:
        container_catalog["status"] = "incomplete"
    apply_catalog([], container_catalog, catalog)
    virtual = virtual_files(container_catalog)

    connection.executescript(
        "DROP TABLE IF EXISTS hits; DROP TABLE IF EXISTS crypto; DROP TABLE IF EXISTS undecodable;"
        "CREATE TABLE hits (id INTEGER PRIMARY KEY, scope INTEGER, keyword TEXT, path TEXT);"
        "CREATE TABLE crypto (id INTEGER PRIMARY KEY, data TEXT);"
        "CREATE TABLE undecodable (id INTEGER PRIMARY KEY, data TEXT);")

    mapping = {extension: name for name, values in catalog["categories"].items() for extension in values}
    keyword_matcher = KeywordMatcher(keywords)
    crypto_matcher = FileRuleMatcher(rules)
    backup = BackupDetector(rules)
    summary_stats = Summary()
    coverage = TimestampCoverage(case_period) if case_period else None
    period_categories: dict[str, int] = {}
    period_file_count = 0
    latest = Smallest(LATEST_FILES)
    states = archive_encryption_states(container_catalog)
    archives: list[dict[str, Any]] = []
    counters = {"crypto": 0, "undecodable": 0}

    def store(table: str, entry: Any) -> None:
        counters[table] += 1
        connection.execute(f"INSERT INTO {table}(data) VALUES (?)", (json.dumps(entry),))

    def search(item: dict[str, Any], scope: int = 0) -> None:
        # Hits are matched and stored in their printable form; JSON keeps keywords exact.
        path = sanitize(str(item["path"]))
        found = keyword_matcher.match(path)
        if found:
            connection.executemany("INSERT INTO hits(scope, keyword, path) VALUES (?, ?, ?)",
                                   [(scope, json.dumps(keyword), path) for keyword in found])

    def analyse(item: dict[str, Any]) -> None:
        search(item)
        found = crypto_matcher.match(str(item["path"]), str(item.get("extension", "")))
        if found:
            store("crypto", {"path": str(item["path"]), "source": str(item.get("source", "medium")),
                             "matches": found})
        backup.add_file(item)

    directory_count = 0
    object_counts: dict[str, int] = {}
    connection.execute("BEGIN IMMEDIATE")
    with atomic_artifact(result_dir / "files.csv", newline="") as handle:
        writer = files_csv_writer(handle)
        for item in work.iterate(FILE):
            path = str(item["path"])
            extension = extension_for(path)
            item.setdefault("original_extension", original_extension_for(path))
            item.update(extension=extension, category=mapping.get(extension, "Unbekannt"))
            if case_period:
                if "in_period" not in item:
                    item.update(evaluate_file_period(item, case_period))
                coverage.add(item)
                if item.get("in_period") is True:
                    period_file_count += 1
                    category = str(item["category"])
                    period_categories[category] = period_categories.get(category, 0) + 1
                    moment = item.get("latest_period_timestamp")
                    if moment is not None:
                        latest.add((-float(moment), path), {key: item.get(key) for key in (
                            "path", "category", "latest_period_timestamp", "latest_period_timestamp_type",
                            "period_matches")})
            for entry in undecodable_entries(item):
                store("undecodable", entry)
            analyse(item)
            summary_stats.add(item)
            if archive_encryption_state(item, states) is not None:
                archives.append({key: item.get(key) for key in ("partition_slot", "path", "category", "source")})
            writer.writerow(sanitize(item))
    for item in virtual:
        analyse(item)
    for item in work.iterate(DIRECTORY):
        directory_count += 1
        backup.add_directory(item)
        for entry in undecodable_entries(item):
            store("undecodable", entry)
    for item in work.iterate(OBJECT):
        kind = str(item.get("object_type"))
        object_counts[kind] = object_counts.get(kind, 0) + 1
        search(item, scope=1)
        for entry in undecodable_entries(item):
            store("undecodable", entry)
    connection.execute("CREATE INDEX hit_terms ON hits(scope, keyword, id)")
    connection.execute("COMMIT")

    backup_hints = backup.hints()
    write_json(result_dir / "filetype-catalog.json", catalog)
    write_json(result_dir / "crypto-rules.json", rules)
    write_json_stream(result_dir / "crypto-hints.json", {
        "rules": {"version": rules["version"], "sha256": rules["sha256"]},
        "app_hints": [], "file_hints": Stream(_stored_documents(connection, "crypto")),
    })
    write_json(result_dir / "backup-hints.json", {
        "rules": {"version": rules["version"], "sha256": rules["sha256"]},
        "backup_hints": backup_hints,
        "summary": summarize_backup_hints(backup_hints),
    })

    hits = _hits_document(connection, 0, keywords)
    object_hits = _hits_document(connection, 1, keywords)
    combined_hash = hashlib.sha256(
        json.dumps(sources, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    examples: list[dict[str, str]] = []
    for keyword in object_hits["by_keyword"]:
        for path in _hit_paths(connection, 1, json.dumps(keyword)):
            if len(examples) >= OBJECT_HIT_EXAMPLES:
                break
            examples.append({"keyword": keyword, "path": path})
    keyword_counts = {keyword: item["count"] for keyword, item in hits["by_keyword"].items()}

    summary = summary_stats.result(directory_count)
    summary.update(scan_quality_version=1, scan_inventory_present=True,
                   scan_cleanup_failed=any(p.get("cleanup_failed") for p in partitions),
                   scan_interrupted=bool(interruption) or any(p.get("interrupted") for p in partitions))
    summary["archive_search"] = archive_search_summary(container_catalog)
    if containers_pending:
        archive_search = summary["archive_search"]
        archive_search.update(complete=False, unsearched=archive_search["unsearched"] + len(containers_pending))
        archive_search["by_status"]["analysis_not_completed"] = len(containers_pending)
    inventory_complete = not interruption and all(
        p.get("scan_status") == "ok" for p in partitions if p.get("allocated"))
    if interruption:
        allocated = [p for p in partitions if p.get("allocated")]
        summary["scan_interruption"] = {
            **interruption,
            "reason_label": INTERRUPTION_LABELS.get(interruption["reason"], "Sichtung unterbrochen"),
            "captured_files": summary["file_count"], "captured_directories": directory_count,
            "captured_objects": sum(object_counts.values()),
            "checkpoint_utc": progress.get("checkpoint_utc"),
            "partitions_total": len(allocated),
            "partitions_walked": sum(str(p.get("slot")) in walked for p in allocated),
        }
        summary["scan_statistics_scope"] = "captured_subset"
    captured = "captured" if interruption else "complete"
    walk_complete = bool(partitions) and all(
        str(p.get("slot")) in walked for p in partitions if p.get("allocated"))
    summary["scan_phases"] = {
        "inventory": "complete" if inventory_complete or (walk_complete and all(
            p.get("scan_status") == "ok" for p in partitions if p.get("allocated"))) else "partial",
        # "captured": complete for the stored records, which are only a subset.
        "classification": captured, "keywords": captured, "crypto": captured,
        "period": captured if case_period else "not_configured",
        "containers": ("not_available" if mode != "fast" else "not_completed" if containers_pending
                       else "complete" if summary["archive_search"]["complete"] else "partial"),
    }
    apply_scan_quality(summary, partitions)
    if case_period:
        summary.update({"case_period": case_period, "period_evaluation": "configured",
                        "period_file_count": period_file_count,
                        "categories_in_period": dict(sorted(period_categories.items())),
                        "timestamp_coverage": coverage.result, "latest_period_files": latest.values()})
    else:
        summary.update({"case_period": None, "period_evaluation": "not_configured", "period_file_count": None,
                        "categories_in_period": {}, "timestamp_coverage": {}, "latest_period_files": []})
    summary["archive_encryption"] = archive_encryption_summary(archives, container_catalog)
    duration = context.get("elapsed_before_finalize")
    if interruption:
        duration = progress.get("duration_seconds", 0.0)
    elif duration is None:
        duration = progress.get("duration_seconds", 0.0)
    media_seconds = work.get_meta("media_seconds")
    summary.update({
        "evidence": context["evidence"],
        "scan_started_utc": context["scan_started_utc"],
        "duration_seconds": round(float(media_seconds if media_seconds is not None and not interruption else duration)
                                  + (0 if interruption else time.monotonic() - started), 3),
        "scan_mode": mode,
        "filetype_catalog": {"version": catalog["version"], "sha256": catalog["sha256"]},
        "crypto_rules": {"version": rules["version"], "sha256": rules["sha256"]},
        "crypto_file_hints": counters["crypto"],
        "backup_hints": summarize_backup_hints(backup_hints),
        "keyword_matches": hits["total_matches"],
        "keyword_counts": keyword_counts,
        "container_index": {
            "status": container_catalog.get("status", "ok"),
            "containers_seen": container_catalog.get("containers_seen", 0),
            "containers_indexed": container_catalog.get("containers_indexed", 0),
            "entries_indexed": container_catalog.get("entries_indexed", 0),
            "duration_seconds": container_catalog.get("duration_seconds", 0),
            "truncated": container_catalog.get("truncated", False),
        },
        "inventory_pipeline_version": INVENTORY_PIPELINE_VERSION,
        "scanner_security_version": SCANNER_SECURITY_VERSION,
        "evidence_access_version": ACCESS_LAYER_VERSION,
        "inventory_object_policy": "regular_files_only",
        "filesystem_object_counts": object_counts,
        "symlink_count": object_counts.get("symlink", 0),
        "special_object_count": sum(object_counts.values()) - object_counts.get("symlink", 0),
        "identity_strength": context.get("identity_strength", "not_checked"),
        "object_name_matches": object_hits["total_matches"],
        "object_name_hits": examples,
        "undecodable_name_count": counters["undecodable"],
    })
    summary["scan_object_notice"] = (
        f"{summary['symlink_count']} Symlinks und {summary['special_object_count']} Sonderobjekte erfasst (nicht verfolgt, "
        f"nicht als Dateien gezählt); {object_hits['total_matches']} Stichworttreffer in deren Namen."
        if object_counts else "")
    if counters["undecodable"]:
        write_json_stream(result_dir / "undecodable-names.json", Stream(_stored_documents(connection, "undecodable")))

    hits["filesystem_objects"] = object_hits
    selected = context["keywords"]
    hits["profile"] = {
        "version": sources[0]["version"] if len(sources) == 1 else "combined",
        "sha256": sources[0]["sha256"] if len(sources) == 1 else combined_hash,
        "sources": sources,
        "selected_keywords": selected,
    }
    write_json_stream(result_dir / "filesystem-objects.json", {
        "version": 1, "policy": "Symlinks und Sonderobjekte werden dokumentiert, nie verfolgt oder geöffnet.",
        "counts": object_counts, "objects": Stream(work.iterate(OBJECT)),
    })
    write_json(result_dir / "partitions.json", partitions)
    write_json(result_dir / "container-index.json", container_catalog)
    write_json_stream(result_dir / "hits.json", hits)
    return summary


def publish(result_dir: Path, summary: dict[str, Any]) -> None:
    """Mark the artifacts as complete: summary first, then the checksum manifest."""
    write_json(result_dir / "summary.json", summary)
    lines = []
    for path in sorted(result_dir.rglob("*")):
        # The log stays open until the worker ends and is therefore not sealed here.
        if (path.is_symlink() or not path.is_file() or is_work_file(path)
                or path.name in (SNAPSHOT_MANIFEST, "scan.log", "validation.json")):
            continue
        lines.append(f"{_sha256(path)}  {path.relative_to(result_dir).as_posix()}")
    with atomic_artifact(result_dir / SNAPSHOT_MANIFEST) as handle:
        handle.write("\n".join(lines) + "\n")
    sync_directory(result_dir)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_is_sealed(result_dir: Path) -> bool:
    """True only if the manifest exists and every listed artifact still matches it."""
    manifest = result_dir / SNAPSHOT_MANIFEST
    if not manifest.is_file() or not (result_dir / "summary.json").is_file():
        return False
    try:
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            target = result_dir / name
            if target.is_symlink() or not target.is_file() or _sha256(target) != digest:
                return False
    except (OSError, ValueError):
        return False
    return True
