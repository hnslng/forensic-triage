"""Atomic-ish result directory serialization."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any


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


def undecodable_names(records: list[dict[str, Any]], fields: tuple[str, ...] = ("path", "symlink_target")) -> list[dict[str, Any]]:
    """Original bytes (hex) of every name that had to be escaped, for later verification."""
    result = []
    for record in records:
        for field in fields:
            value = record.get(field)
            if isinstance(value, str) and printable(value) != value:
                result.append({"partition_slot": record.get("partition_slot"), "field": field,
                               "displayed": printable(value),
                               "raw_hex": value.encode("utf-8", "surrogatepass" if any(
                                   "\ud800" <= c < "\udc80" or c > "\udcff" and c <= "\udfff" for c in value)
                                   else "surrogateescape").hex()})
    return result


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(sanitize(data), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_files_csv(path: Path, files: list[dict[str, Any]]) -> None:
    fields = [
        "partition_slot", "path", "metadata_address", "tsk_type", "source", "size", "original_extension",
        "extension", "category",
        "uid", "gid", "atime", "mtime", "ctime", "crtime",
        "in_period", "period_matches", "latest_period_timestamp", "latest_period_timestamp_type",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(sanitize(row) for row in files)
