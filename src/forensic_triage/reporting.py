"""Atomic-ish result directory serialization."""

from __future__ import annotations

import csv
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator


def printable(text: str) -> str:
    """Render names with bytes that are not UTF-8 (legal on Linux) as ``\\xNN``.

    ``os`` returns such bytes as lone surrogates, which cannot be written to
    UTF-8 files. The escape keeps the original bytes recognisable.
    """
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        try:
            return text.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
        except UnicodeEncodeError:  # surrogates that do not stand for raw bytes
            return text.encode("utf-8", "backslashreplace").decode("utf-8")


def sanitize(value: Any) -> Any:
    if isinstance(value, str):
        return printable(value)
    if isinstance(value, dict):
        return {sanitize(key): sanitize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize(item) for item in value]
    return value


def undecodable_entries(record: dict[str, Any], fields: tuple[str, ...] = ("path", "symlink_target")) -> Iterator[dict[str, Any]]:
    """Original bytes (hex) of every name of one record that had to be escaped."""
    for field in fields:
        value = record.get(field)
        if isinstance(value, str) and printable(value) != value:
            yield {"partition_slot": record.get("partition_slot"), "field": field,
                   "displayed": printable(value),
                   "raw_hex": value.encode("utf-8", "surrogatepass" if any(
                       "\ud800" <= c < "\udc80" or c > "\udcff" and c <= "\udfff" for c in value)
                       else "surrogateescape").hex()}


def undecodable_names(records: list[dict[str, Any]], fields: tuple[str, ...] = ("path", "symlink_target")) -> list[dict[str, Any]]:
    """Original bytes (hex) of every name that had to be escaped, for later verification."""
    return [entry for record in records for entry in undecodable_entries(record, fields)]


class Stream:
    """A list that is produced while it is written, so it never has to exist in memory."""

    def __init__(self, items: Iterable[Any]) -> None:
        self.items = items


def _emit(write: Callable[[str], Any], value: Any, depth: int) -> None:
    """Produce exactly the format of ``json.dumps(..., indent=2)``, item by item."""
    pad = "  " * (depth + 1)
    if isinstance(value, dict):
        first = True
        for key, item in value.items():
            write(("{\n" if first else ",\n") + pad + json.dumps(sanitize(str(key)), ensure_ascii=False) + ": ")
            first = False
            _emit(write, item, depth + 1)
        write("{}" if first else "\n" + "  " * depth + "}")
    elif isinstance(value, (list, tuple, Stream)):
        first = True
        for item in value.items if isinstance(value, Stream) else value:
            write(("[\n" if first else ",\n") + pad)
            first = False
            _emit(write, item, depth + 1)
        write("[]" if first else "\n" + "  " * depth + "]")
    else:
        write(json.dumps(sanitize(value), ensure_ascii=False))


@contextmanager
def atomic_artifact(path: Path, *, newline: str | None = None) -> Iterator[Any]:
    """An artifact appears under its name only after it is completely on disk."""
    partial = path.with_name(path.name + ".partial")
    try:
        with partial.open("w", encoding="utf-8", newline=newline) as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(partial, path)
    finally:
        partial.unlink(missing_ok=True)


def write_json_stream(path: Path, data: Any) -> None:
    """Atomically write a document that may contain :class:`Stream` lists."""
    with atomic_artifact(path) as handle:
        _emit(handle.write, data, 0)
        handle.write("\n")


def sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_json(path: Path, data: Any) -> None:
    with atomic_artifact(path) as handle:
        handle.write(json.dumps(sanitize(data), ensure_ascii=False, indent=2) + "\n")


FILE_FIELDS = [
    "partition_slot", "path", "metadata_address", "tsk_type", "source", "size", "original_extension",
    "extension", "category",
    "uid", "gid", "atime", "mtime", "ctime", "crtime",
    "in_period", "period_matches", "latest_period_timestamp", "latest_period_timestamp_type",
]


def files_csv_writer(handle: Any) -> csv.DictWriter:
    writer = csv.DictWriter(handle, fieldnames=FILE_FIELDS, extrasaction="ignore")
    writer.writeheader()
    return writer


def write_files_csv(path: Path, files: Iterable[dict[str, Any]]) -> None:
    with atomic_artifact(path, newline="") as handle:
        files_csv_writer(handle).writerows(sanitize(row) for row in files)
