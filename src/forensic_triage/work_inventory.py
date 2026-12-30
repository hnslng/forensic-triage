"""Durable, batched work inventory of one running sighting.

The database lives in the result directory on the TRIAGE//BOX itself, never on
the examined medium. It only exists between scan start and registration: the
final artifacts (``files.csv`` and the JSON documents) are derived from it and
remain the one authoritative inventory.

Rows become durable only through :meth:`WorkInventory.checkpoint`. Before a
batch is committed the caller's ``guard`` re-checks the medium binding; if it
raises, the uncommitted batch is dropped.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - not a POSIX platform
    fcntl = None

WORK_NAME = "inventory.work.sqlite3"
LOCK_NAME = "scan.lock"
JOB_MARKER = "scan-job.json"  # in the scan folder of a sighting whose job is not taken over yet
WORK_FILES = (WORK_NAME, WORK_NAME + "-wal", WORK_NAME + "-shm", WORK_NAME + "-journal", LOCK_NAME)
SCHEMA_VERSION = 1
DEFAULT_BATCH = 1000
DEFAULT_INTERVAL = 2.0
DEFAULT_MIN_FREE_MB = 128

FILE, DIRECTORY, OBJECT = "f", "d", "o"

# The regular records of the read-only mount walk are stored as compact arrays.
_FAST_FILE_FIELDS = ("path", "size", "uid", "gid", "atime", "mtime", "ctime", "crtime")
_FAST_FILE_KEYS = frozenset((*_FAST_FILE_FIELDS, "partition_slot", "metadata_address", "tsk_type", "source"))
_FAST_DIRECTORY_KEYS = frozenset(("partition_slot", "path", "metadata_address", "tsk_type", "source"))


class InventoryStopped(Exception):
    """The inventory has to end early although the medium is still trustworthy."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason


def is_work_file(path: Path) -> bool:
    """Working files and half-written artifacts are never part of a snapshot or export."""
    return (path.name in WORK_FILES or path.name == JOB_MARKER or path.name.endswith(".partial")
            or any(part.startswith(".") and part.endswith(".partial") for part in path.parts))


def _utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _setting(name: str, default: float, minimum: float) -> float:
    try:
        return max(minimum, float(os.environ.get(name, default)))
    except ValueError:
        return default


class ScanLock:
    """Advisory lock held as long as a process may still write one result directory."""

    def __init__(self, result_dir: Path) -> None:
        self.path = result_dir / LOCK_NAME
        self._fd: int | None = None

    def acquire(self) -> bool:
        descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        if fcntl is not None:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(descriptor)
                return False
        self._fd = descriptor
        return True

    def release(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None


def _encode(kind: str, record: dict[str, Any]) -> str:
    keys = record.keys()
    if record.get("source") == "readonly_mount" and record.get("metadata_address") == "":
        if kind == FILE and record.get("tsk_type") == "r/r" and keys >= _FAST_FILE_KEYS and not (
                keys - _FAST_FILE_KEYS - {"original_extension", "extension", "category"}):
            return json.dumps([record[name] for name in _FAST_FILE_FIELDS], separators=(",", ":"))
        if kind == DIRECTORY and record.get("tsk_type") == "d/d" and keys == _FAST_DIRECTORY_KEYS:
            return json.dumps(record["path"])
    # ensure_ascii keeps names that are not valid UTF-8 (lone surrogates) intact.
    return json.dumps(record, separators=(",", ":"))


def _decode(kind: str, slot: str, data: str) -> dict[str, Any]:
    value = json.loads(data)
    if kind == FILE and isinstance(value, list):
        record = {"partition_slot": slot, "path": value[0], "metadata_address": "", "tsk_type": "r/r",
                  "source": "readonly_mount"}
        record.update(zip(_FAST_FILE_FIELDS[1:], value[1:]))
        return record
    if kind == DIRECTORY and isinstance(value, str):
        return {"partition_slot": slot, "path": value, "metadata_address": "", "tsk_type": "d/d",
                "source": "readonly_mount"}
    return value


class _Collector:
    """List-like sink for one record kind."""

    def __init__(self, work: "WorkInventory", kind: str) -> None:
        self.work, self.kind = work, kind

    def append(self, record: dict[str, Any]) -> None:
        self.work.add(self.kind, record)


class WorkInventory:
    def __init__(self, result_dir: Path, connection: sqlite3.Connection, *, batch: int, interval: float) -> None:
        self.result_dir = result_dir
        self.path = result_dir / WORK_NAME
        self._db: sqlite3.Connection | None = connection
        self.batch, self.interval = batch, interval
        self.guard: Callable[[str], None] | None = None
        self.min_free = int(_setting("FORENSIC_TRIAGE_MIN_FREE_MB", DEFAULT_MIN_FREE_MB, 0) * 1024 * 1024)
        self.partition_slot = ""
        self.errors: Any = None  # InventoryErrors of the partition being walked
        self.container_candidates: list[dict[str, Any]] = []
        self.files = _Collector(self, FILE)
        self.directories = _Collector(self, DIRECTORY)
        self.objects = _Collector(self, OBJECT)
        self._pending: list[tuple[str, str, str]] = []
        self._pending_counts = {FILE: 0, DIRECTORY: 0, OBJECT: 0}
        self.counts = {FILE: 0, DIRECTORY: 0, OBJECT: 0}
        self.checkpoints = 0
        self.stopped: InventoryStopped | None = None
        self._started = time.monotonic()
        self._last = time.monotonic()

    # -- creation -------------------------------------------------------
    @staticmethod
    def _connect(path: Path) -> sqlite3.Connection:
        connection = sqlite3.connect(path, timeout=30, isolation_level=None)
        connection.execute("PRAGMA journal_mode = WAL")
        # FULL: a confirmed checkpoint also survives a power loss.
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA cache_size = -4096")
        connection.execute("PRAGMA temp_store = FILE")
        return connection

    @classmethod
    def create(cls, result_dir: Path, context: dict[str, Any]) -> "WorkInventory":
        path = result_dir / WORK_NAME
        if path.exists():
            raise FileExistsError(path)
        connection = cls._connect(path)
        # The group is the scan user's own; the web service belongs to it to take the result over.
        os.chmod(path, 0o640)
        connection.executescript(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            "CREATE TABLE records (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, slot TEXT NOT NULL, data TEXT NOT NULL);"
        )
        work = cls(result_dir, connection,
                   batch=int(_setting("FORENSIC_TRIAGE_CHECKPOINT_RECORDS", DEFAULT_BATCH, 1)),
                   interval=_setting("FORENSIC_TRIAGE_CHECKPOINT_SECONDS", DEFAULT_INTERVAL, 0.05))
        work.set_meta("schema_version", SCHEMA_VERSION)
        work.set_meta("context", context)
        return work

    @classmethod
    def open(cls, result_dir: Path) -> "WorkInventory":
        path = result_dir / WORK_NAME
        if path.is_symlink() or not path.is_file():
            raise FileNotFoundError(path)
        connection = cls._connect(path)
        work = cls(result_dir, connection, batch=DEFAULT_BATCH, interval=DEFAULT_INTERVAL)
        try:
            if work.get_meta("schema_version") != SCHEMA_VERSION:
                raise ValueError("Unbekannte Version der Arbeitsdatenbank.")
            if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("Arbeitsdatenbank ist beschädigt.")
            for kind, count in connection.execute("SELECT kind, COUNT(*) FROM records GROUP BY kind"):
                work.counts[kind] = count
        except Exception:
            work.close()
            raise
        return work

    # -- metadata -------------------------------------------------------
    def set_meta(self, key: str, value: Any) -> None:
        self._db.execute("INSERT INTO meta VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         (key, json.dumps(value)))

    def get_meta(self, key: str, default: Any = None) -> Any:
        row = self._db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return default if row is None else json.loads(row[0])

    # -- records --------------------------------------------------------
    def begin_partition(self, slot: str) -> None:
        self.partition_slot = slot
        self.errors = None
        self.container_candidates = []
        self.set_meta("current_partition", slot)

    def add(self, kind: str, record: dict[str, Any]) -> None:
        if self.stopped is not None:
            raise self.stopped
        slot = str(record.get("partition_slot") or self.partition_slot)
        self._pending.append((kind, slot, _encode(kind, record)))
        self._pending_counts[kind] += 1
        if len(self._pending) >= self.batch or time.monotonic() - self._last >= self.interval:
            self.checkpoint()

    def walk_finished(self, slot: str) -> None:
        walked = self.get_meta("walked_partitions") or []
        self.set_meta("walked_partitions", [*walked, slot])

    def tick(self) -> None:
        """Time-based checkpoint, called between directories."""
        if self._pending and time.monotonic() - self._last >= self.interval:
            self.checkpoint()

    def checkpoint(self) -> None:
        if self.guard is not None:
            try:
                self.guard(self.partition_slot)
            except BaseException:
                self.drop_pending()
                raise
        try:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.executemany("INSERT INTO records(kind, slot, data) VALUES (?, ?, ?)", self._pending)
            totals = {kind: self.counts[kind] + self._pending_counts[kind] for kind in self.counts}
            self.set_meta("progress", {
                "files": totals[FILE], "directories": totals[DIRECTORY], "objects": totals[OBJECT],
                "checkpoints": self.checkpoints + 1, "checkpoint_utc": _utc_now(),
                "duration_seconds": round(time.monotonic() - self._started, 3),
            })
            if self.errors is not None:
                self.set_meta(f"errors:{self.partition_slot}", self.errors.snapshot())
            self._db.execute("COMMIT")
        except sqlite3.Error as exc:
            if self._db.in_transaction:
                try:
                    self._db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            self.drop_pending()
            self.stopped = InventoryStopped("storage", f"Lokaler Speicher nicht beschreibbar: {exc}")
            raise self.stopped from exc
        self.counts = totals
        self.checkpoints += 1
        self.drop_pending()
        self._last = time.monotonic()
        self._require_space()

    def drop_pending(self) -> None:
        self._pending = []
        self._pending_counts = {FILE: 0, DIRECTORY: 0, OBJECT: 0}

    def _require_space(self) -> None:
        """Stop while there is still room to write the final artifacts."""
        if not self.min_free:
            return
        try:
            free = shutil.disk_usage(self.result_dir).free
            size = self.path.stat().st_size
        except OSError:
            return
        if free < max(self.min_free, 3 * size):
            self.stopped = InventoryStopped("storage", "Lokale Speicherreserve erreicht.")
            raise self.stopped

    def iterate(self, kind: str) -> Iterator[dict[str, Any]]:
        cursor = self._db.execute("SELECT slot, data FROM records WHERE kind=? ORDER BY id", (kind,))
        while rows := cursor.fetchmany(2000):
            for slot, data in rows:
                yield _decode(kind, slot, data)

    def count_for(self, slot: str) -> int:
        return self._db.execute("SELECT COUNT(*) FROM records WHERE slot=?", (slot,)).fetchone()[0]

    @property
    def connection(self) -> sqlite3.Connection:
        return self._db

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None

    def discard(self) -> None:
        self.close()
        discard_work_files(self.result_dir)


def discard_work_files(result_dir: Path) -> None:
    for name in WORK_FILES:
        (result_dir / name).unlink(missing_ok=True)
    for partial in result_dir.glob("*.partial"):
        partial.unlink(missing_ok=True)
