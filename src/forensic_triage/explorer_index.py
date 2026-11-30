"""Paged explorer queries for large stored inventories.

Small inventories are read directly from ``files.csv``. For large ones a derived
SQLite index is built once on local disk (outside every case folder and export)
and queried page by page. Both paths shape their records with the functions
below, so their results are identical. The stored snapshot is never modified.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
from pathlib import Path
from typing import Any, Iterator

from .container_inventory import archive_encryption_state, archive_encryption_states, virtual_files
from .keywords import match_keywords

INDEX_VERSION = 1
DEFAULT_THRESHOLD = 2 * 1024 * 1024  # bytes of files.csv, roughly 15,000 files
MAX_INDEX_FILES = 6


def optional_number(value: Any) -> Any:
    if value in (None, "", "null"):
        return None
    try:
        number = float(value)
        return int(number) if number.is_integer() else number
    except (TypeError, ValueError):
        return None


def optional_flag(value: Any) -> bool | None:
    text = str(value or "").strip().casefold()
    return True if text == "true" else False if text == "false" else None


def timestamp_key(item: dict[str, Any]) -> float:
    """Newest relevant time of one stored row; unknown sorts last."""
    selected = optional_number(item.get("latest_period_timestamp"))
    if selected is not None:
        return float(selected)
    values = [optional_number(item.get(field)) for field in ("mtime", "atime", "ctime", "crtime")]
    return max((float(value) for value in values if value is not None), default=float("-inf"))


def file_record(item: dict[str, Any], encryption_state: str | None, container_records: list[dict[str, Any]],
                selected_keyword: str) -> dict[str, Any]:
    """One row of the file list."""
    path = str(item.get("path", ""))
    record = {
        "path": path,
        "size": int(item.get("size", 0) or 0),
        "extension": item.get("extension", ""),
        "category": item.get("category", "Unbekannt"),
        "mtime": item.get("mtime", ""),
        "atime": optional_number(item.get("atime")),
        "ctime": optional_number(item.get("ctime")),
        "crtime": optional_number(item.get("crtime")),
        "in_period": optional_flag(item.get("in_period")),
        "period_matches": item.get("period_matches", "") or "",
        "latest_period_timestamp": optional_number(item.get("latest_period_timestamp")),
        "latest_period_timestamp_type": item.get("latest_period_timestamp_type", "") or "",
        "source": item.get("source", "media_inventory"),
        "container_format": item.get("container_format", ""),
        "size_known": item.get("size_known", True),
    }
    if encryption_state is not None:
        record["archive_encryption"] = encryption_state
    if str(item.get("source", "media_inventory")) != "container_index":
        partition_slot = str(item.get("partition_slot", ""))
        container = next((
            candidate for candidate in container_records
            if str(candidate.get("path", "")) == path
            and (
                not candidate.get("partition_slot")
                or str(candidate.get("partition_slot")) == partition_slot
            )
        ), None)
        if container:
            record.update({
                "container_id": container.get("id", container.get("path", path)),
                "container_status": container.get("status", "unknown"),
                "entry_count": int(
                    container.get("entry_count", len(container.get("entries", [])))
                ),
                "encrypted": bool(container.get("encrypted", False)),
                "truncated": bool(container.get("truncated", False)),
            })
    container_format = str(item.get("container_format", ""))
    if selected_keyword:
        normalized = path.replace("\\", "/")
        parent, separator, filename = normalized.rpartition("/")
        if match_keywords(filename if separator else normalized, [selected_keyword]):
            record["match_source"] = "DATEINAME"
        elif parent and match_keywords(parent, [selected_keyword]):
            record["match_source"] = "ORDNERPFAD"
        else:
            record["match_source"] = "PFAD"
        if container_format:
            record["match_source"] += f" · {container_format}-INHALT"
    elif container_format:
        record["match_source"] = f"{container_format}-INHALT"
    return record


def directory_file_entry(item: dict[str, Any], child_path: str, name: str, size: int,
                         encryption_states: dict[tuple[str, str], str],
                         container_records: list[dict[str, Any]]) -> dict[str, Any]:
    """One file of a directory level."""
    encryption_state = archive_encryption_state(item, encryption_states)
    partition_slot = str(item.get("partition_slot", ""))
    container = next((
        record for record in container_records
        if str(record.get("path", "")) == child_path
        and (not record.get("partition_slot") or str(record.get("partition_slot")) == partition_slot)
    ), None)
    return {
        "kind": "container" if container else "file", "name": name, "path": child_path,
        "size": size, "extension": item.get("extension", ""),
        "category": item.get("category", "Unbekannt"),
        **({"archive_encryption": encryption_state} if encryption_state is not None else {}),
        **({
            "container_format": container.get("format", "container"),
            "container_id": container.get("id", container.get("path", child_path)),
            "container_status": container.get("status", "unknown"),
            "entry_count": int(container.get("entry_count", 0)),
            "encrypted": bool(container.get("encrypted", False)),
            "truncated": bool(container.get("truncated", False)),
        } if container else {}),
    }


def index_threshold() -> int:
    try:
        return int(os.environ.get("FORENSIC_TRIAGE_INDEX_THRESHOLD_BYTES", DEFAULT_THRESHOLD))
    except ValueError:
        return DEFAULT_THRESHOLD


class ExplorerIndex:
    """Build and cache one derived index per stored snapshot."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self._lock = threading.Lock()

    def _key(self, result_dir: Path) -> str:
        parts = [str(INDEX_VERSION), str(result_dir)]
        for name in ("files.csv", "hits.json", "container-index.json"):
            try:
                info = (result_dir / name).stat()
                parts.append(f"{info.st_size}:{info.st_mtime_ns}:{info.st_ino}")
            except OSError:
                parts.append("-")
        return hashlib.sha256("|".join(parts).encode("utf-8", "surrogateescape")).hexdigest()

    def path_for(self, result_dir: Path, catalog: dict[str, Any]) -> Path:
        target = self.directory / f"{self._key(result_dir)}.sqlite3"
        with self._lock:
            if not target.is_file():
                self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
                descriptor, name = tempfile.mkstemp(prefix=".build-", dir=self.directory)
                os.close(descriptor)
                partial = Path(name)
                try:
                    self._build(partial, result_dir, catalog)
                    os.replace(partial, target)
                finally:
                    partial.unlink(missing_ok=True)
                self._prune(target)
            else:
                os.utime(target)
        return target

    def _prune(self, keep: Path) -> None:
        indexes = sorted(self.directory.glob("*.sqlite3"), key=lambda path: path.stat().st_mtime_ns, reverse=True)
        for path in indexes[MAX_INDEX_FILES:]:
            if path != keep:
                path.unlink(missing_ok=True)

    @staticmethod
    def _build(target: Path, result_dir: Path, catalog: dict[str, Any]) -> None:
        states = archive_encryption_states(catalog)
        db = sqlite3.connect(target)
        try:
            db.executescript(
                "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-8192;"
                "CREATE TABLE files (seq INTEGER PRIMARY KEY, virtual INTEGER, path TEXT, fold TEXT, category TEXT,"
                " period TEXT, encryption TEXT, size INTEGER, moment REAL, item TEXT);"
                "CREATE TABLE keywords (keyword TEXT, path TEXT);"
                "CREATE TABLE nodes (parent TEXT, directory INTEGER, fold TEXT, seq INTEGER, name TEXT, path TEXT,"
                " file_count INTEGER, size INTEGER, item TEXT);")
            folders: dict[str, list[int]] = {}  # path -> [files, bytes, first row]

            def rows() -> Iterator[tuple[bool, dict[str, Any]]]:
                with (result_dir / "files.csv").open(encoding="utf-8", newline="") as handle:
                    for item in csv.DictReader(handle):
                        yield False, item
                for item in virtual_files(catalog):
                    yield True, item

            for sequence, (virtual, item) in enumerate(rows(), 1):
                path = str(item.get("path", ""))
                size = int(item.get("size", 0) or 0)
                encoded = json.dumps(item)
                db.execute("INSERT INTO files VALUES (?,?,?,?,?,?,?,?,?,?)", (
                    sequence, int(virtual), path, path.casefold(),
                    str(item.get("category", "Unbekannt")).casefold(), str(item.get("in_period", "")).casefold(),
                    archive_encryption_state(item, states), size, timestamp_key(item), encoded))
                if virtual:
                    continue
                normalized = path.replace("\\", "/").strip("/")
                if not normalized:
                    continue
                parts = normalized.split("/")
                prefix = ""
                for part in parts[:-1]:
                    prefix = f"{prefix}/{part}" if prefix else part
                    folder = folders.setdefault(prefix, [0, 0, sequence])
                    folder[0] += 1
                    folder[1] += size
                parent = normalized.rpartition("/")[0]
                db.execute("INSERT INTO nodes VALUES (?,0,?,?,?,?,0,?,?)",
                           (parent, parts[-1].casefold(), sequence, parts[-1], normalized, size, encoded))
            for path, (count, size, first) in folders.items():
                parent, _, name = path.rpartition("/")
                db.execute("INSERT INTO nodes VALUES (?,1,?,?,?,?,?,?,NULL)",
                           (parent, name.casefold(), first, name, path, count, size))
            hits_path = result_dir / "hits.json"
            if hits_path.is_file():
                for keyword, details in json.loads(hits_path.read_text(encoding="utf-8")).get("by_keyword", {}).items():
                    db.executemany("INSERT INTO keywords VALUES (?,?)",
                                   ((keyword, str(path)) for path in details.get("paths", [])))
            db.executescript(
                "CREATE INDEX keyword_paths ON keywords(keyword, path);"
                "CREATE INDEX file_path ON files(path);"
                "CREATE INDEX file_names ON files(fold, path, seq);"
                "CREATE INDEX file_sizes ON files(size DESC, fold, path, seq);"
                "CREATE INDEX file_times ON files(moment DESC, fold, path, seq);"
                "CREATE INDEX file_categories ON files(category, seq);"
                "CREATE INDEX level ON nodes(parent, directory DESC, fold, seq);")
            db.commit()
        finally:
            db.close()


def _open(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)
    connection.row_factory = sqlite3.Row
    return connection


def query_files(index: Path, *, needle: str, category: str, keyword: str, offset: int, limit: int,
                exact_path: str | None, archive_status: str, period_filter: str, sort_by: str,
                container_records: list[dict[str, Any]], encryption_states: dict[tuple[str, str], str]) -> tuple[int, list[dict[str, Any]]]:
    clauses: list[str] = []
    values: list[Any] = []

    def add(clause: str, *arguments: Any) -> None:
        clauses.append(clause)
        values.extend(arguments)

    if archive_status:
        add("virtual=0 AND encryption=?", archive_status)
    if period_filter:
        add("period=?", "true" if period_filter == "in" else "false")
    if exact_path is not None:
        add("path=?", exact_path)
    if needle:
        add("instr(fold, ?) > 0", needle)
    if category:
        add("category=?", category)
    if keyword:
        add("path IN (SELECT path FROM keywords WHERE keyword=?)", keyword)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    order = {"": "seq", "path": "fold, path, seq", "size": "size DESC, fold, path, seq",
             "timestamp": "moment DESC, fold, path, seq"}[sort_by]
    connection = _open(index)
    try:
        total = connection.execute("SELECT COUNT(*) FROM files" + where, values).fetchone()[0]
        rows = connection.execute(f"SELECT item FROM files{where} ORDER BY {order} LIMIT ? OFFSET ?",
                                  [*values, limit, offset]).fetchall()
    finally:
        connection.close()
    records = []
    for row in rows:
        item = json.loads(row["item"])
        records.append(file_record(item, archive_encryption_state(item, encryption_states), container_records, keyword))
    return total, records


def query_directory(index: Path, prefix: str, offset: int, limit: int, container_records: list[dict[str, Any]],
                    encryption_states: dict[tuple[str, str], str]) -> tuple[int, list[dict[str, Any]]]:
    connection = _open(index)
    try:
        total = connection.execute("SELECT COUNT(*) FROM nodes WHERE parent=?", (prefix,)).fetchone()[0]
        rows = connection.execute(
            "SELECT * FROM nodes WHERE parent=? ORDER BY directory DESC, fold, seq LIMIT ? OFFSET ?",
            (prefix, limit, offset)).fetchall()
    finally:
        connection.close()
    entries = []
    for row in rows:
        if row["directory"]:
            entries.append({"kind": "directory", "name": row["name"], "path": row["path"],
                            "file_count": row["file_count"], "size": row["size"]})
        else:
            entries.append(directory_file_entry(json.loads(row["item"]), row["path"], row["name"], row["size"],
                                                encryption_states, container_records))
    return total, entries
