"""Deterministic summary calculations."""

from __future__ import annotations

import heapq
from collections import Counter, defaultdict
from typing import Any, Iterable

LARGEST_FILES = 5


class _Descending:
    """Inverts the order so a bounded min-heap keeps the smallest keys."""

    __slots__ = ("key",)

    def __init__(self, key: Any) -> None:
        self.key = key

    def __lt__(self, other: "_Descending") -> bool:
        return other.key < self.key


class Smallest:
    """The ``limit`` entries with the smallest keys, without keeping the others."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._heap: list[tuple[_Descending, int, Any]] = []
        self._order = 0

    def add(self, key: Any, value: Any) -> None:
        self._order += 1
        # Equal keys keep their input order, like a stable sort.
        entry = (_Descending((key, self._order)), self._order, value)
        if len(self._heap) < self.limit:
            heapq.heappush(self._heap, entry)
        elif self._heap and (key, self._order) < self._heap[0][0].key:
            heapq.heapreplace(self._heap, entry)

    def values(self) -> list[Any]:
        return [value for _wrapped, _order, value in sorted(self._heap, key=lambda item: item[0].key)]


class Summary:
    def __init__(self) -> None:
        self.extensions: Counter[str] = Counter()
        self.category_count: Counter[str] = Counter()
        self.category_bytes: dict[str, int] = defaultdict(int)
        self.file_count = 0
        self.total_bytes = 0
        self._largest = Smallest(LARGEST_FILES)

    def add(self, item: dict[str, Any]) -> None:
        extension = str(item.get("extension", ""))
        category = str(item.get("category", "Unbekannt"))
        size = int(item.get("size", 0) or 0)
        self.file_count += 1
        self.total_bytes += size
        self.extensions[extension or "(ohne Endung)"] += 1
        self.category_count[category] += 1
        self.category_bytes[category] += size
        self._largest.add((-size, item["path"]), {"path": item["path"], "size": size})

    def result(self, directory_count: int) -> dict[str, Any]:
        return {
            "file_count": self.file_count,
            "directory_count": directory_count,
            "total_file_bytes": self.total_bytes,
            "extensions": dict(sorted(self.extensions.items())),
            "categories_by_count": dict(sorted(self.category_count.items())),
            "categories_by_bytes": dict(sorted(self.category_bytes.items())),
            "largest_files": self._largest.values(),
        }


def summarize(files: Iterable[dict[str, Any]], directories: list[dict[str, Any]]) -> dict[str, Any]:
    summary = Summary()
    for item in files:
        summary.add(item)
    return summary.result(len(directories))
