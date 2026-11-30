"""Structural detection of local device backups on media inventories.

Detection is based on path and filename patterns only.  No backup contents are
opened, decrypted or parsed.  A match therefore means „this directory structure
looks like a known backup format“, not „user data has been recovered".
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any, Iterable


def _fold(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value)
    return "".join(char for char in normalized if unicodedata.category(char) != "Cf").casefold()


class _Pattern:
    """One required path: case-insensitive substring or simple glob segment match."""

    def __init__(self, pattern: str) -> None:
        self.folded = _fold(pattern).replace("\\", "/")
        # Also allow simple glob-style segment matching, e.g. "Backup/*".
        self.expression = self.folded.replace(".", r"\.").replace("*", r"[^/]*").replace("?", r"[^/]")
        self.regex = re.compile(self.expression)
        self.best: tuple[int, str] | None = None  # shortest matching path

    def offer(self, folded_path: str, path: str) -> None:
        if self.folded in folded_path or self.regex.search(folded_path):
            key = (len(path), path)
            if self.best is None or key < self.best:
                self.best = key


class BackupDetector:
    """Single pass over an inventory; memory depends on the rules, not on the file count."""

    def __init__(self, rules: dict[str, Any]) -> None:
        self.rules = [rule for rule in rules.get("backup_rules", []) if rule.get("enabled", True)]
        self.patterns = {value: _Pattern(value) for rule in self.rules for value in rule.get("required_paths", [])}
        self.wanted_files = {_fold(name) for rule in self.rules for name in rule.get("required_files", [])}
        self.found_files: set[str] = set()
        self.extensions: set[str] = set()
        # One combined expression rejects the many paths that match no rule at all.
        parts = [f"(?:{re.escape(item.folded)})|(?:{item.expression})" for item in self.patterns.values()]
        self._prefilter = re.compile("|".join(parts)) if parts else None

    def _path(self, path: str) -> None:
        if self._prefilter is None:
            return
        folded = _fold(path).replace("\\", "/")
        if self._prefilter.search(folded):
            for pattern in self.patterns.values():
                pattern.offer(folded, path)

    def add_file(self, item: dict[str, Any]) -> None:
        path = str(item.get("path", "")).replace("\\", "/")
        if self.wanted_files:
            name = _fold(Path(path).name)
            if name in self.wanted_files:
                self.found_files.add(name)
        extension = str(item.get("extension", "")).casefold().lstrip(".")
        if extension:
            self.extensions.add(extension)
        self._path(path)

    def add_directory(self, item: dict[str, Any]) -> None:
        self._path(str(item.get("path", "")).replace("\\", "/"))

    def _evaluate(self, rule: dict[str, Any]) -> dict[str, Any] | None:
        required_files = rule.get("required_files", [])
        required_extensions = rule.get("required_extensions", [])
        path_hits = [value for value in rule.get("required_paths", []) if self.patterns[value].best is not None]
        file_hits = [name for name in required_files if _fold(name) in self.found_files]
        ext_hits = [e for e in required_extensions if e.lstrip(".").casefold() in self.extensions]
        confidence = rule.get("confidence", "medium")

        # Structural backup detection needs at least one path indicator; without it
        # a single generic filename would create too many false positives.
        if not path_hits:
            return None

        # High-confidence rules need multiple structural indicators.
        if confidence == "high":
            score = len(file_hits) + len(ext_hits)
            if score < 1 and len(required_files) + len(required_extensions) > 0:
                return None
            if len(required_files) >= 2 and len(file_hits) < max(1, len(required_files) // 2):
                return None
        elif not file_hits and not ext_hits and (required_files or required_extensions):
            return None

        matched_indicators = [f"Pfade: {', '.join(path_hits[:3])}"]
        if file_hits:
            matched_indicators.append(f"Dateien: {', '.join(file_hits[:3])}")
        if ext_hits:
            matched_indicators.append(f"Endungen: {', '.join(ext_hits[:3])}")

        return {
            "id": rule["id"],
            "name": rule["name"],
            "platform": rule.get("platform", ""),
            "confidence": confidence,
            "status": rule.get("status", "active"),
            "matched_indicators": matched_indicators,
            # One representative: the shortest path matching the first matched indicator.
            "path": self.patterns[path_hits[0]].best[1],
            "source": rule.get("source", ""),
            "last_verified": rule.get("last_verified", ""),
            "comment": rule.get("comment", ""),
        }

    def hints(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for rule in self.rules:
            hit = self._evaluate(rule)
            # Avoid duplicate reports for the same rule at the same path.
            if hit is not None and (hit["id"], hit["path"]) not in seen:
                seen.add((hit["id"], hit["path"]))
                result.append(hit)
        return result


def find_backup_hints(
    files: Iterable[dict[str, Any]],
    directories: Iterable[dict[str, Any]],
    rules: dict[str, Any],
) -> list[dict[str, Any]]:
    """Return backup hints for a media inventory without reading contents."""
    detector = BackupDetector(rules)
    for item in files:
        detector.add_file(item)
    for item in directories:
        detector.add_directory(item)
    return detector.hints()


def summarize_backup_hints(hints: list[dict[str, Any]]) -> dict[str, Any]:
    """Produce a compact summary for summary.json."""
    by_confidence: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    for hint in hints:
        by_confidence[hint.get("confidence", "medium")] = by_confidence.get(hint.get("confidence", "medium"), 0) + 1
    return {
        "total": len(hints),
        "by_confidence": by_confidence,
    }
