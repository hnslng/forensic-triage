"""Validation and shared B/M/C/A timestamp interpretation for case periods."""
from __future__ import annotations

import math
import os
from datetime import date, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

TIMESTAMP_TYPES = (("crtime", "B"), ("mtime", "M"), ("ctime", "C"), ("atime", "A"))


def optional_bool(value: Any) -> bool | None:
    """Normalize SQLite/JSON boolean representations without truthiness traps."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return value == 1
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized in {"1", "true"}:
            return True
        if normalized in {"0", "false"}:
            return False
    return None


def sqlite_optional_bool(value: Any) -> int | None:
    """Bind an optional boolean to SQLite as INTEGER 1/0 or SQL NULL."""
    normalized = optional_bool(value)
    return None if normalized is None else int(normalized)


def validate_period(date_from: str | None, date_to: str | None) -> tuple[str | None, str | None]:
    start, end = (str(date_from or "").strip() or None), (str(date_to or "").strip() or None)
    if start is None and end is None:
        return None, None
    if start is None or end is None:
        raise ValueError("Zeitraum muss von und bis enthalten.")
    try:
        start_date, end_date = date.fromisoformat(start), date.fromisoformat(end)
    except ValueError as exc:
        raise ValueError("Ungültiges Zeitraumdatum.") from exc
    if start_date.isoformat() != start or end_date.isoformat() != end:
        raise ValueError("Zeitraumdaten müssen YYYY-MM-DD entsprechen.")
    if start_date > end_date:
        raise ValueError("Zeitraum von darf nicht nach Zeitraum bis liegen.")
    return start, end


def timestamp_zone(case_period: dict[str, Any] | None):
    name = str((case_period or {}).get("timezone") or "")
    if name:
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    return None


def parse_timestamp(raw: Any, case_period: dict[str, Any] | None = None) -> tuple[datetime | None, str]:
    """Return local datetime and status (valid, missing, invalid) for one raw epoch."""
    if raw is None or raw == "" or raw == "null":
        return None, "missing"
    if isinstance(raw, bool):
        return None, "invalid"
    try:
        value = float(raw)
        if not math.isfinite(value):
            return None, "invalid"
        zone = timestamp_zone(case_period)
        parsed = datetime.fromtimestamp(value, zone) if zone is not None else datetime.fromtimestamp(value)
        return parsed, "valid"
    except (TypeError, ValueError, OverflowError, OSError, ArithmeticError):
        return None, "invalid"


def evaluate_file_period(file_record: dict[str, Any], case_period: dict[str, Any] | None) -> dict[str, Any]:
    start_text, end_text = validate_period(
        (case_period or {}).get("date_from"), (case_period or {}).get("date_to")
    )
    result = {"in_period": None, "period_matches": "", "latest_period_timestamp": None,
              "latest_period_timestamp_type": None}
    if not start_text:
        return result
    start, end = date.fromisoformat(start_text), date.fromisoformat(end_text)
    matches: list[tuple[str, float]] = []
    for field, label in TIMESTAMP_TYPES:
        parsed, status = parse_timestamp(file_record.get(field), case_period)
        if status == "valid" and parsed is not None and start <= parsed.date() <= end:
            matches.append((label, float(file_record[field])))
    result["in_period"] = bool(matches)
    result["period_matches"] = "+".join(label for label, _value in matches)
    if matches:
        newest = max(value for _label, value in matches)
        result["latest_period_timestamp"] = int(newest) if newest.is_integer() else newest
        result["latest_period_timestamp_type"] = "+".join(label for label, value in matches if value == newest)
    return result


class TimestampCoverage:
    def __init__(self, case_period: dict[str, Any] | None) -> None:
        self.case_period = case_period
        self.result = {"files_total": 0, "files_with_any_timestamp": 0}
        for label in "B M C A".split():
            self.result[f"{label}_available"] = 0
            self.result[f"{label}_invalid"] = 0

    def add(self, item: dict[str, Any]) -> None:
        self.result["files_total"] += 1
        any_valid = False
        for field, label in TIMESTAMP_TYPES:
            _parsed, status = parse_timestamp(item.get(field), self.case_period)
            if status == "valid":
                self.result[f"{label}_available"] += 1
                any_valid = True
            elif status == "invalid":
                self.result[f"{label}_invalid"] += 1
        self.result["files_with_any_timestamp"] += int(any_valid)


def timestamp_coverage(files: list[dict[str, Any]], case_period: dict[str, Any] | None) -> dict[str, int]:
    coverage = TimestampCoverage(case_period)
    for item in files:
        coverage.add(item)
    return coverage.result


def period_timezone_info() -> dict[str, Any]:
    """Resolve a reproducible IANA timezone where system configuration exposes one."""
    candidates: list[tuple[str, str]] = []
    configured = os.environ.get("TZ", "").strip()
    if configured:
        candidates.append((configured.removeprefix(":"), "TZ"))
    try:
        target = os.path.realpath("/etc/localtime")
        marker = f"{os.sep}zoneinfo{os.sep}"
        if marker in target:
            candidates.append((target.split(marker, 1)[1], "/etc/localtime"))
    except OSError:
        pass
    try:
        text = Path("/etc/timezone").read_text(encoding="utf-8").strip()
        if text:
            candidates.append((text, "/etc/timezone"))
    except OSError:
        pass
    for name, source in candidates:
        try:
            ZoneInfo(name)
            return {"timezone": name, "timezone_source": source, "timezone_reproducible": True}
        except (ZoneInfoNotFoundError, ValueError):
            continue
    return {"timezone": "local", "timezone_source": "system-local-fallback", "timezone_reproducible": False}


def period_snapshot(date_from: str | None, date_to: str | None, timezone_info: dict[str, Any] | None = None) -> dict[str, Any] | None:
    start, end = validate_period(date_from, date_to)
    if start is None:
        return None
    info = timezone_info or period_timezone_info()
    normalized_info = {**info, "timezone_reproducible": optional_bool(info.get("timezone_reproducible"))}
    return {"date_from": start, "date_to": end, **normalized_info, "inclusive": True}


def period_input_warnings(date_from: str | None, date_to: str | None, *, current_year: int | None = None) -> list[str]:
    """Plausibility warnings, never an arbitrary ban on legitimate historical dates."""
    start, end = validate_period(date_from, date_to)
    if not start:
        return []
    year = current_year if current_year is not None else date.today().year
    warnings = []
    if int(start[:4]) < 1900 or int(end[:4]) < 1900:
        warnings.append("Ungewöhnlich frühes Jahr (vor 1900). Bitte Eingabe bewusst bestätigen.")
    if int(start[:4]) > year + 1 or int(end[:4]) > year + 1:
        warnings.append("Zeitraum liegt ungewöhnlich weit in der Zukunft. Bitte Eingabe bewusst bestätigen.")
    return warnings


def validate_period_submission(date_from: str | None, date_to: str | None, acknowledged: bool = False):
    period = validate_period(date_from, date_to)
    if period_input_warnings(*period) and acknowledged is not True:
        raise ValueError("Ungewöhnlicher Zeitraum: ausdrückliche Datumsbestätigung erforderlich.")
    return period


def require_iana_timezone(name: str) -> str:
    if not isinstance(name, str) or not name or len(name) > 100 or name == "local":
        raise ValueError("Eine ausdrücklich gewählte gültige IANA-Zeitzone ist erforderlich.")
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError("Ungültige IANA-Zeitzone.") from exc
    return name
