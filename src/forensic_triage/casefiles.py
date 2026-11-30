"""Durable local case archive and append-only decision audit."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import tempfile
import uuid
from collections import OrderedDict
import shutil
import sqlite3
import threading
import zipfile
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .container_inventory import archive_encryption_state, archive_encryption_states, empty_catalog, virtual_files
from .pdf_report import build_case_pdf
from .keywords import match_keywords
from .period import optional_bool, period_timezone_info, sqlite_optional_bool, validate_period
from .scan_quality import load_scan_quality, quality_fields, LABELS, INCOMPLETE_NOTICE, NO_INVENTORY
from .scan_attempts import scan_attempts
from . import metadata_analysis as analysis
from .finalize import snapshot_is_sealed
from .work_inventory import is_work_file
from .period import require_iana_timezone, validate_period_submission


def _scan_summary(result_dir: Path) -> dict[str, Any]:
    return load_scan_quality(result_dir)


EXPORT_TEMP = ".export-tmp"  # never a case: case names cannot start with a dot
DECISIONS = {"open", "secure", "not_selected", "specialist_consulted", "specialist_not_consulted"}
REASONS = {
    "no_indicators",
    "known_media",
    "empty",
    "duplicate",
    "out_of_scope",
    "technical",
    "other",
}
DECISION_LABELS = {
    "open": "Entscheidung offen",
    "secure": "Zur Sicherung ausgewählt",
    "not_selected": "Nicht zur Sicherung ausgewählt",
    "review": "Entscheidung offen (historischer Status)",
    "specialist_consulted": "Fachperson hinzugezogen",
    "specialist_not_consulted": "Keine Fachperson hinzugezogen",
}
REASON_LABELS = {
    "no_indicators": "Keine fallbezogenen Indikatoren",
    "known_media": "Bekanntes Installations-/Systemmedium",
    "empty": "Leer / keine zugänglichen Dateien",
    "duplicate": "Duplikat eines anderen Mediums",
    "out_of_scope": "Außerhalb des Untersuchungsumfangs",
    "technical": "Technische Grobsichtung nicht möglich",
    "other": "Sonstige Begründung",
}


def _csv_optional(value: Any) -> Any:
    if value in (None, "", "null"):
        return None
    try:
        number = float(value)
        return int(number) if number.is_integer() else number
    except (TypeError, ValueError):
        return None


def _csv_bool(value: Any) -> bool | None:
    text = str(value or "").strip().casefold()
    return True if text == "true" else False if text == "false" else None


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def safe_component(value: str) -> str:
    safe = "".join(char if char.isalnum() or char in "-_." else "-" for char in value.strip())
    safe = safe.strip("-.")
    if not safe:
        raise ValueError("Kennung darf nicht leer sein.")
    return safe[:80]


class CaseStore:
    """SQLite index plus human-readable, independently verifiable case files."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.db_path = root / "case-index.sqlite3"
        self._export_lock = threading.RLock()
        self._analysis_lock = threading.RLock()
        self._analysis_cache = OrderedDict()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _initialize(self) -> None:
        migrated_cases: list[str] = []
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    id INTEGER PRIMARY KEY,
                    case_number TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    next_sighting_sequence INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            case_columns = {row["name"] for row in connection.execute("PRAGMA table_info(cases)")}
            if "next_sighting_sequence" not in case_columns:
                connection.execute(
                    "ALTER TABLE cases ADD COLUMN next_sighting_sequence INTEGER NOT NULL DEFAULT 1"
                )
            for name in ("date_from", "date_to", "period_timezone", "period_timezone_source"):
                if name not in case_columns:
                    connection.execute(f"ALTER TABLE cases ADD COLUMN {name} TEXT")
            if "period_timezone_reproducible" not in case_columns:
                connection.execute("ALTER TABLE cases ADD COLUMN period_timezone_reproducible INTEGER")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS media (
                    id INTEGER PRIMARY KEY,
                    case_id INTEGER NOT NULL REFERENCES cases(id),
                    evidence_number TEXT NOT NULL,
                    sighting_number TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    result_path TEXT NOT NULL,
                    scanned_at TEXT NOT NULL,
                    device_path TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    model TEXT NOT NULL,
                    serial TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    file_count INTEGER NOT NULL,
                    directory_count INTEGER NOT NULL,
                    keyword_matches INTEGER NOT NULL,
                    duration_seconds REAL NOT NULL,
                    decision TEXT NOT NULL DEFAULT 'open',
                    reason_code TEXT,
                    reason_note TEXT,
                    decision_operator TEXT,
                    decided_at TEXT,
                    specialist_name TEXT,
                    UNIQUE(case_id, evidence_number, scan_id)
                )
                """
            )
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(media)")}
            if "media_identity" not in columns:
                connection.execute("ALTER TABLE media ADD COLUMN media_identity TEXT")
            if "specialist_name" not in columns:
                connection.execute("ALTER TABLE media ADD COLUMN specialist_name TEXT")
            for name in ("period_date_from", "period_date_to", "period_timezone", "period_file_count", "period_timezone_source", "period_timezone_reproducible"):
                if name not in columns:
                    kind = "INTEGER" if name in {"period_file_count", "period_timezone_reproducible"} else "TEXT"
                    connection.execute(f"ALTER TABLE media ADD COLUMN {name} {kind}")
            if "sighting_number" not in columns:
                connection.execute("ALTER TABLE media ADD COLUMN sighting_number TEXT")
                case_ids = [int(row["case_id"]) for row in connection.execute("SELECT DISTINCT case_id FROM media")]
                for case_id in case_ids:
                    migrated_cases.append(
                        str(connection.execute("SELECT case_number FROM cases WHERE id=?", (case_id,)).fetchone()["case_number"])
                    )
                    rows = connection.execute(
                        "SELECT id, decision, evidence_number FROM media WHERE case_id=? ORDER BY id",
                        (case_id,),
                    ).fetchall()
                    for sequence, row in enumerate(rows, start=1):
                        connection.execute(
                            "UPDATE media SET sighting_number=?, evidence_number=? WHERE id=?",
                            (
                                f"SICHT-{sequence:03d}",
                                row["evidence_number"] if row["decision"] == "secure" else "",
                                int(row["id"]),
                            ),
                        )
            if "next_sighting_sequence" not in case_columns:
                connection.execute(
                    "UPDATE cases SET next_sighting_sequence=("
                    "SELECT COUNT(*) + 1 FROM media WHERE media.case_id=cases.id)"
                )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY,
                    case_id INTEGER NOT NULL REFERENCES cases(id),
                    media_id INTEGER REFERENCES media(id),
                    occurred_at TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    operator TEXT,
                    details_json TEXT NOT NULL
                )
                """
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_media_case_scanned ON media(case_id, scanned_at)")
            connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_media_case_sighting ON media(case_id, sighting_number)")
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_media_case_evidence ON media(case_id, evidence_number) "
                "WHERE evidence_number != ''"
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_audit_case_time ON audit_events(case_id, occurred_at)")
            connection.execute("PRAGMA optimize")
        for case_number in migrated_cases:
            self.refresh_exports(case_number)
        self._normalize_period_json_exports()

    def _normalize_period_json_exports(self) -> None:
        """Repair exported JSON booleans from Alpha-75 DB representations, never audit history."""
        with self._connect() as connection:
            case_numbers = [str(row["case_number"]) for row in connection.execute("SELECT case_number FROM cases")]
        for case_number in case_numbers:
            case_dir = self.case_path(case_number)
            if case_dir.is_symlink():
                continue
            changed = False
            targets = [case_dir / "case.json", *sorted((case_dir / "media").glob("*/records/*.json"))]
            for target in targets:
                if target.is_symlink():
                    continue
                try:
                    document = json.loads(target.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not isinstance(document, dict):
                    continue
                field = "timezone_reproducible" if target.name == "case.json" else "period_timezone_reproducible"
                period = document.get("case_period") if target.name == "case.json" else document
                if not isinstance(period, dict) or field not in period:
                    continue
                normalized = optional_bool(period[field])
                if period[field] is normalized:
                    continue
                period[field] = normalized
                target.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                changed = True
            if changed and case_dir.exists():
                self._write_manifest(case_dir)

    def next_sighting_number(self, case_number: str) -> str:
        """Preview the next number; allocation must use allocate_sighting_number()."""
        case_number = safe_component(case_number)
        with self._connect() as connection:
            row = connection.execute(
                "SELECT next_sighting_sequence FROM cases WHERE case_number=?",
                (case_number,),
            ).fetchone()
        return f"SICHT-{int(row['next_sighting_sequence']) if row else 1:03d}"

    def start_case(self, case_number: str, operator: str, date_from: str | None = None, date_to: str | None = None) -> dict[str, Any]:
        """Create or reopen a case and record the explicit operator session start."""
        case_number = safe_component(case_number)
        date_from, date_to = validate_period(date_from, date_to)
        timezone_info = period_timezone_info() if date_from else {"timezone": None, "timezone_source": None, "timezone_reproducible": None}
        timezone = timezone_info["timezone"]
        now = utc_now()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO cases(case_number, created_at, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(case_number) DO UPDATE SET updated_at=excluded.updated_at",
                (case_number, now, now),
            )
            row = connection.execute(
                "SELECT id, date_from, date_to, period_timezone FROM cases WHERE case_number=?", (case_number,),
            ).fetchone()
            if (row["date_from"], row["date_to"]) != (date_from, date_to):
                connection.execute("UPDATE cases SET date_from=?, date_to=?, period_timezone=?, period_timezone_source=?, period_timezone_reproducible=? WHERE id=?", (date_from, date_to, timezone, timezone_info["timezone_source"], sqlite_optional_bool(timezone_info["timezone_reproducible"]), int(row["id"])))
                connection.execute("INSERT INTO audit_events(case_id, media_id, occurred_at, event_type, operator, details_json) VALUES (?, NULL, ?, 'case_period_set', ?, ?)", (int(row["id"]), now, operator.strip()[:120] or None, json.dumps({"old_date_from": row["date_from"], "old_date_to": row["date_to"], "new_date_from": date_from, "new_date_to": date_to, "old_timezone": row["period_timezone"], "timezone": timezone, **timezone_info}, ensure_ascii=False)))
            connection.execute(
                "INSERT INTO audit_events(case_id, media_id, occurred_at, event_type, operator, details_json) "
                "VALUES (?, NULL, ?, 'case_started', ?, ?)",
                (int(row["id"]), now, operator.strip()[:120] or None, "{}"),
            )
        self.refresh_exports(case_number)
        return self.case_detail(case_number) or {}

    def allocate_sighting_number(
        self,
        case_number: str,
        operator: str,
        device_path: str,
        device: dict[str, Any] | None = None,
    ) -> str:
        """Atomically reserve one sighting number for concurrent media scans."""
        case_number = safe_component(case_number)
        now = utc_now()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO cases(case_number, created_at, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(case_number) DO UPDATE SET updated_at=excluded.updated_at",
                (case_number, now, now),
            )
            row = connection.execute(
                "SELECT id, next_sighting_sequence FROM cases WHERE case_number=?",
                (case_number,),
            ).fetchone()
            case_id = int(row["id"])
            sequence = int(row["next_sighting_sequence"])
            sighting_number = f"SICHT-{sequence:03d}"
            connection.execute(
                "UPDATE cases SET next_sighting_sequence=? WHERE id=?",
                (sequence + 1, case_id),
            )
            connection.execute(
                "INSERT INTO audit_events(case_id, media_id, occurred_at, event_type, operator, details_json) "
                "VALUES (?, NULL, ?, 'sighting_reserved', ?, ?)",
                (
                    case_id,
                    now,
                    operator.strip()[:120] or None,
                    json.dumps(
                        {"sighting_number": sighting_number, "device_path": device_path, "device": device or {}},
                        ensure_ascii=False,
                    ),
                ),
            )
        return sighting_number

    def record_scan_failure(
        self,
        case_number: str,
        sighting_number: str,
        operator: str,
        device_path: str,
        error: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Keep failed attempts visible in the append-only case audit."""
        case_number = safe_component(case_number)
        now = utc_now()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT id FROM cases WHERE case_number=?", (case_number,)
            ).fetchone()
            if row is None:
                return
            case_id = int(row["id"])
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM media WHERE case_id=? AND sighting_number=?", (case_id, sighting_number)).fetchone():
                return
            for previous in connection.execute("SELECT details_json FROM audit_events WHERE case_id=? AND event_type='scan_failed'", (case_id,)):
                if json.loads(previous["details_json"]).get("sighting_number") == sighting_number:
                    return
            connection.execute(
                "UPDATE cases SET updated_at=? WHERE id=?", (now, case_id)
            )
            connection.execute(
                "INSERT INTO audit_events(case_id, media_id, occurred_at, event_type, operator, details_json) "
                "VALUES (?, NULL, ?, 'scan_failed', ?, ?)",
                (
                    int(row["id"]),
                    now,
                    operator.strip()[:120] or None,
                    json.dumps(
                        {
                            "sighting_number": sighting_number,
                            "device_path": device_path,
                            "error": error[:1000], "scan_status": "failed", "inventory_present": False,
                            **self._failure_details(details),
                        },
                        ensure_ascii=False,
                    ),
                ),
            )
        self.refresh_exports(case_number)

    def _failure_details(self, details: dict[str, Any] | None) -> dict[str, Any]:
        if not details:
            return {}
        result = dict(details)
        evidence = result.get("evidence_dir")
        if evidence:
            try:
                result["evidence_dir"] = Path(evidence).resolve().relative_to(self.root.resolve()).as_posix()
            except ValueError:
                result["evidence_dir"] = None
        return result

    def has_reservation(self, case_number: str, sighting_number: str) -> bool:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT details_json FROM audit_events JOIN cases ON cases.id=audit_events.case_id "
                "WHERE cases.case_number=? AND event_type='sighting_reserved'", (safe_component(case_number),))
            return any(json.loads(row["details_json"]).get("sighting_number") == sighting_number for row in rows)

    def scan_root(self, case_number: str, sighting_number: str) -> Path:
        return self.case_path(case_number) / "media" / safe_component(sighting_number) / "scans"

    def case_path(self, case_number: str) -> Path:
        return self.root / safe_component(case_number)

    def record_scan(
        self,
        case_number: str,
        sighting_number: str,
        operator: str,
        device: dict[str, Any],
        result_dir: Path,
        *,
        require_confirmed_identity: bool = False,
    ) -> dict[str, Any]:
        summary = _scan_summary(result_dir)
        if summary.get("scan_inventory_present") is False:
            raise ValueError("Kein auswertbares Dateiinventar erstellt.")
        selected_device = dict(device)
        if summary.get("inventory_pipeline_version", 1) >= 2 and not snapshot_is_sealed(result_dir):
            raise ValueError("Abschlussartefakte sind unvollständig oder verändert; Sichtung wird nicht registriert.")
        identity_path = result_dir / "identity.json"
        identity: dict[str, Any] | None = None
        if identity_path.is_file():
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            # A checkpoint-only confirmation is acceptable for an explicitly incomplete result.
            accepted = {"confirmed", "confirmed_checkpoint"} if summary.get("scan_interruption") else {"confirmed"}
            if identity.get("status") not in accepted or not isinstance(identity.get("confirmed"), dict):
                raise ValueError("Datenträgeridentität nicht bestätigt; Sichtung wird nicht registriert.")
        elif require_confirmed_identity:
            raise ValueError("Datenträgeridentität nicht bestätigt; Sichtung wird nicht registriert.")
        if identity is not None:
            # The identity the scanner confirmed on the medium is authoritative for the case file.
            confirmed = identity["confirmed"]
            device = {**device, **{key: confirmed.get(key) for key in ("path", "vendor", "model", "size")}}
            if not str(device.get("serial", "")).startswith("OPTICAL:"):
                device["serial"] = confirmed.get("serial", "")
        now = utc_now()
        case_number = safe_component(case_number)
        sighting_number = safe_component(sighting_number)
        relative_result = result_dir.resolve().relative_to(self.root.resolve()).as_posix()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO cases(case_number, created_at, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(case_number) DO UPDATE SET updated_at=excluded.updated_at",
                (case_number, now, now),
            )
            case_id = int(connection.execute("SELECT id FROM cases WHERE case_number=?", (case_number,)).fetchone()["id"])
            if sighting_number.startswith("SICHT-") and sighting_number[6:].isdigit():
                next_sequence = int(sighting_number[6:]) + 1
                connection.execute(
                    "UPDATE cases SET next_sighting_sequence=MAX(next_sighting_sequence, ?) WHERE id=?",
                    (next_sequence, case_id),
                )
            existing = connection.execute("SELECT id, scan_id FROM media WHERE case_id=? AND sighting_number=?", (case_id, sighting_number)).fetchone()
            if existing:
                if existing["scan_id"] != result_dir.name:
                    raise ValueError("Diese Sichtung wurde bereits registriert.")
                return self.media_detail(int(existing["id"]))
            cursor = connection.execute(
                """
                INSERT INTO media(
                    case_id, evidence_number, sighting_number, scan_id, result_path, scanned_at,
                    device_path, vendor, model, serial, media_identity, size, file_count,
                    directory_count, keyword_matches, duration_seconds, period_date_from, period_date_to,
                    period_timezone, period_file_count, period_timezone_source, period_timezone_reproducible
                ) VALUES (?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id, sighting_number, result_dir.name, relative_result, now,
                    str(device.get("path", "")), str(device.get("vendor", "")),
                    str(device.get("model", "")), str(device.get("serial", "")),
                    device.get("media_identity"),
                    int(device.get("size", 0) or 0), int(summary.get("file_count", 0)),
                    int(summary.get("directory_count", 0)), int(summary.get("keyword_matches", 0)),
                    float(summary.get("duration_seconds", 0)),
                    (summary.get("case_period") or {}).get("date_from"),
                    (summary.get("case_period") or {}).get("date_to"),
                    (summary.get("case_period") or {}).get("timezone"), summary.get("period_file_count"),
                    (summary.get("case_period") or {}).get("timezone_source"),
                    sqlite_optional_bool((summary.get("case_period") or {}).get("timezone_reproducible")),
                ),
            )
            media_id = int(cursor.lastrowid)
            connection.execute(
                "INSERT INTO audit_events(case_id, media_id, occurred_at, event_type, operator, details_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    case_id, media_id, now,
                    "scan_interrupted" if summary.get("scan_interruption") else "scan_completed", operator or None,
                    json.dumps({
                        "scan_id": result_dir.name,
                        "sighting_number": sighting_number,
                        "container_index": summary.get("container_index", {}),
                        "scan_status": summary.get("scan_status", "unknown"),
                        "inventory_complete": summary.get("scan_status") == "complete",
                        "scan_error_count": summary.get("scan_error_count"),
                        "affected_partitions": summary.get("scan_affected_partitions", []),
                        **({"interruption": summary["scan_interruption"]} if summary.get("scan_interruption") else {}),
                        **({"identity": {
                            "status": identity.get("status"),
                            "strength": (identity.get("strength") or {}).get("level"),
                            "selected": {key: selected_device.get(key) for key in ("path", "vendor", "model", "serial", "size", "media_identity")},
                            "confirmed": {key: identity["confirmed"].get(key) for key in ("path", "vendor", "model", "serial", "size", "maj_min", "diskseq", "wwn", "by_id")},
                        }} if identity is not None else {}),
                        "scanner_security_version": summary.get("scanner_security_version", 1),
                    }, ensure_ascii=False),
                ),
            )
        self.refresh_exports(case_number, preserve_scan_records=False)
        result = self.media_detail(media_id)
        if result is None:
            raise RuntimeError("Medienakte konnte nicht geladen werden.")
        return result

    def record_decision(
        self,
        media_id: int,
        decision: str,
        reason_code: str | None,
        reason_note: str,
        operator: str,
        evidence_number: str | None = None,
        specialist_name: str | None = None,
        quality_acknowledged: bool = False,
        quality_status: str | None = None,
    ) -> dict[str, Any]:
        if decision not in DECISIONS - {"open"}:
            raise ValueError("Unbekannter Entscheidungsstatus.")
        if decision == "not_selected" and reason_code not in REASONS:
            raise ValueError("Für eine Nichtauswahl ist eine Begründung erforderlich.")
        if reason_code and reason_code not in REASONS:
            raise ValueError("Unbekannte Begründung.")
        specialist = (specialist_name or "").strip()[:160]
        if decision == "specialist_consulted" and not specialist:
            raise ValueError("Bitte die hinzugezogene Fachperson angeben.")
        if decision != "specialist_consulted":
            specialist = ""
        official_evidence = safe_component(evidence_number or "") if evidence_number else ""
        if decision == "secure" and not official_evidence:
            raise ValueError("Für die Sicherung ist eine Beweismittelnummer erforderlich.")
        if decision != "secure":
            official_evidence = ""
        now = utc_now()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT media.id, media.case_id, media.device_path, media.result_path, media.scan_id, cases.case_number FROM media "
                "JOIN cases ON cases.id=media.case_id WHERE media.id=?",
                (media_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Medienakte nicht gefunden.")
            is_phone = str(row["device_path"]).startswith(("iphone:", "android:"))
            quality = _scan_summary(self.root / str(row["result_path"]))
            requires_ack = not is_phone and decision == "not_selected" and quality.get("scan_status") != "complete"
            if requires_ack and (quality_acknowledged is not True or quality_status != quality.get("scan_status") or not reason_note.strip()):
                raise ValueError("Sichtung nicht vollständig: Nicht sichern erfordert eine ausdrückliche Bestätigung des aktuellen Qualitätsstatus und eine sachliche Begründung.")
            if decision.startswith("specialist_") and not is_phone:
                raise ValueError("Die Fachpersonen-Dokumentation ist nur für Telefone vorgesehen.")
            if decision in {"secure", "not_selected"} and is_phone:
                raise ValueError("Für Telefone bitte dokumentieren, ob eine Fachperson hinzugezogen wurde.")
            try:
                connection.execute(
                    "UPDATE media SET decision=?, evidence_number=?, reason_code=?, reason_note=?, decision_operator=?, decided_at=?, specialist_name=? WHERE id=?",
                    (decision, official_evidence, reason_code, reason_note.strip()[:1000] or None, operator.strip()[:120] or None, now, specialist or None, media_id),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("Diese Beweismittelnummer ist in diesem Fall bereits vergeben.") from exc
            connection.execute("UPDATE cases SET updated_at=? WHERE id=?", (now, int(row["case_id"])))
            connection.execute(
                "INSERT INTO audit_events(case_id, media_id, occurred_at, event_type, operator, details_json) "
                "VALUES (?, ?, ?, 'decision_recorded', ?, ?)",
                (
                    int(row["case_id"]), media_id, now, operator.strip()[:120] or None,
                    json.dumps(
                        {
                            "decision": decision,
                            "evidence_number": official_evidence or None,
                            "reason_code": reason_code,
                            "reason_note": reason_note.strip()[:1000],
                            "specialist_name": specialist or None,
                            "scan_status": quality.get("scan_status", "unknown"),
                            "scan_id": row["scan_id"],
                            "quality_acknowledged": requires_ack and quality_acknowledged is True,
                            "scan_error_count": quality.get("scan_error_count"),
                        },
                        ensure_ascii=False,
                    ),
                ),
            )
            case_number = str(row["case_number"])
        self.refresh_exports(case_number, preserve_scan_records=False)
        result = self.media_detail(media_id)
        if result is None:
            raise RuntimeError("Medienakte konnte nicht geladen werden.")
        return result

    def media_detail(self, media_id: int) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT media.*, cases.case_number FROM media JOIN cases ON cases.id=media.case_id WHERE media.id=?",
                (media_id,),
            ).fetchone()
        if row is None:
            return None
        result_dir = self.root / str(row["result_path"])
        summary = _scan_summary(result_dir)
        try:
            hits_data = json.loads((result_dir / "hits.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            hits_data = {}
        device: dict[str, Any] = {}
        try:
            stored_device = json.loads((result_dir / "device.json").read_text(encoding="utf-8"))
            if isinstance(stored_device, dict):
                device = stored_device
        except (OSError, json.JSONDecodeError):
            # Older or incomplete records remain readable from their database fields.
            pass
        iphone: dict[str, Any] | None = None
        try:
            stored_iphone = json.loads((result_dir / "iphone.json").read_text(encoding="utf-8"))
            if isinstance(stored_iphone, dict):
                iphone = stored_iphone
        except (OSError, json.JSONDecodeError):
            pass
        android: dict[str, Any] | None = None
        try:
            stored_android = json.loads((result_dir / "android.json").read_text(encoding="utf-8"))
            if isinstance(stored_android, dict):
                android = stored_android
        except (OSError, json.JSONDecodeError):
            pass
        phone = iphone or android
        crypto: dict[str, Any] | None = None
        try:
            stored_crypto = json.loads((result_dir / "crypto-hints.json").read_text(encoding="utf-8"))
            if isinstance(stored_crypto, dict):
                crypto = stored_crypto
        except (OSError, json.JSONDecodeError):
            pass
        backup: dict[str, Any] | None = None
        try:
            stored_backup = json.loads((result_dir / "backup-hints.json").read_text(encoding="utf-8"))
            if isinstance(stored_backup, dict):
                backup = stored_backup
        except (OSError, json.JSONDecodeError):
            pass
        return {
            "media": self._media_dict(row),
            "device": device,
            "iphone": iphone,
            "android": android,
            "phone": phone,
            "crypto": crypto,
            "backup": backup,
            "summary": summary,
            "hits": {word: int(value.get("count", 0)) for word, value in hits_data.get("by_keyword", {}).items()},
            "archive": self._archive_info(str(row["case_number"]), result_dir),
        }

    def latest_media(self) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute("SELECT id FROM media ORDER BY id DESC LIMIT 1").fetchone()
        return self.media_detail(int(row["id"])) if row else None

    def _analysis_context(self, media_id: int, case_number: str | None = None):
        if not isinstance(media_id, int) or isinstance(media_id, bool) or not 0 < media_id <= 2**63 - 1:
            raise ValueError("Ungültige Medienkennung.")
        with self._connect() as connection:
            row = connection.execute("SELECT media.*, cases.case_number FROM media JOIN cases ON cases.id=media.case_id WHERE media.id=?", (media_id,)).fetchone()
        if row is None or (case_number is not None and row["case_number"] != case_number):
            raise KeyError("Medienakte gehört nicht zu dieser Fallakte.")
        if str(row["device_path"]).startswith(("iphone:", "android:")):
            raise ValueError("Nachträgliche Dateiauswertung ist nur für gespeicherte Dateiinventare vorgesehen.")
        relative = Path(str(row["result_path"]))
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Nicht freigegebener Quellpfad.")
        source = self.root / relative
        case = self.case_path(row["case_number"])
        if not source.resolve().is_relative_to(case.resolve()):
            raise ValueError("Quell-Snapshot liegt außerhalb der Fallakte.")
        current = self.root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError("Symlinks sind in der Quellzuordnung nicht zulässig.")
        return dict(row), source

    def _analysis_summary(self, source: Path):
        # Validate bounded structured input before the legacy quality interpreter reads it.
        analysis.read_json(source / "summary.json")
        analysis.read_json(source / "partitions.json", [])
        summary = _scan_summary(source)
        if summary.get("scan_inventory_present") is False:
            raise ValueError("Kein auswertbares Dateiinventar erstellt.")
        return summary

    def _evaluation_root(self, row: dict):
        base = self.case_path(row["case_number"]) / "period-evaluations" / str(row["id"])
        for candidate in (base.parent, base):
            if candidate.is_symlink():
                raise ValueError("Nicht freigegebener Auswertungspfad.")
        return base

    def list_period_evaluations(self, media_id: int, case_number: str | None = None):
        row, _source = self._analysis_context(media_id, case_number)
        with self._connect() as connection:
            events = connection.execute("SELECT details_json FROM audit_events WHERE media_id=? AND event_type='period_evaluation_created' ORDER BY id", (media_id,)).fetchall()
        results = []
        for event in events:
            details = json.loads(event["details_json"])
            # The audit is the committed registry; filesystem staging/orphans are never listed.
            results.append({key: details.get(key) for key in ("evaluation_id", "created_at", "operator", "period", "analysis_version", "source_scan_id", "source_csv_sha256", "statistics", "evaluation_sha256")})
        return results

    def _analysis_index(self, media_id: int, evaluation_id: str = "", case_number: str | None = None):
        import re
        row, source = self._analysis_context(media_id, case_number)
        manifest = analysis.snapshot_manifest(source)
        if evaluation_id:
            if not re.fullmatch(r"[0-9a-f]{32}", evaluation_id):
                raise ValueError("Ungültige Auswertungskennung.")
            registered = next((x for x in self.list_period_evaluations(media_id, row["case_number"]) if x["evaluation_id"] == evaluation_id), None)
            if registered is None:
                raise KeyError("Auswertung nicht registriert.")
            path = self._evaluation_root(row) / (evaluation_id + ".sqlite3")
            if path.is_symlink() or not path.is_file():
                raise ValueError("Gespeicherte Auswertung fehlt oder ist nicht freigegeben.")
            if analysis.file_sha256(path) != registered.get("evaluation_sha256"):
                raise ValueError("Gespeicherte Auswertung verändert.")
            info = analysis.metadata(path)
            if info.get("evaluation_id") != evaluation_id or info.get("analysis_version") != analysis.ANALYSIS_VERSION:
                raise ValueError("Auswertungskennung oder Version stimmt nicht überein.")
            if info.get("source_manifest") != manifest or info.get("source_scan_id") != row["scan_id"] or info.get("media_id") != media_id:
                raise ValueError("Quell-Snapshot verändert oder Auswertung nicht dieser Sichtung zugeordnet.")
            return path, info
        fingerprint = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
        key = (media_id, fingerprint)
        with self._analysis_lock:
            if key in self._analysis_cache:
                directory, info = self._analysis_cache.pop(key)
                self._analysis_cache[key] = (directory, info)
                return Path(directory.name) / "analysis.sqlite3", info
            directory = tempfile.TemporaryDirectory(prefix="triage-metadata-")
            path = Path(directory.name) / "analysis.sqlite3"
            try:
                summary = self._analysis_summary(source)
                info = analysis.build_index(path, source, summary, period=summary.get("case_period"), original=True,
                    metadata={"evaluation_id": "", "selection": "original", "source_scan_id": row["scan_id"], "media_id": media_id,
                              "source_csv_sha256": manifest["files.csv"], "source_manifest": manifest,
                              "assignment_origin": "Gespeicherte Originalzuordnung; Zusatzstatistiken aus dem Metadatensnapshot."})
                if analysis.snapshot_manifest(source) != manifest:
                    raise ValueError("Quell-Snapshot während der Auswertung verändert.")
            except Exception:
                directory.cleanup()
                raise
            self._analysis_cache[key] = (directory, info)
            while len(self._analysis_cache) > 8:
                _key, (old, _info) = self._analysis_cache.popitem(last=False)
                old.cleanup()
            return path, info

    def period_analysis(self, media_id: int, evaluation_id: str = "", case_number: str | None = None):
        with self._analysis_lock:
            _path, info = self._analysis_index(media_id, evaluation_id, case_number)
            return {**info, "evaluations": self.list_period_evaluations(media_id, case_number)}

    def create_period_evaluation(self, case_number: str, media_id: int, operator: str,
                                 date_from: str, date_to: str, timezone: str, *, date_warning_acknowledged=False):
        if not isinstance(operator, str) or not operator.strip() or len(operator) > 120 or any(ord(c) < 32 for c in operator):
            raise ValueError("Ein gültiges Bearbeiterkürzel ist erforderlich.")
        start, end = validate_period_submission(date_from, date_to, date_warning_acknowledged)
        if not start:
            raise ValueError("Beginn und Ende sind erforderlich.")
        timezone = require_iana_timezone(timezone)
        period = {"date_from": start, "date_to": end, "timezone": timezone, "timezone_reproducible": True,
                  "timezone_source": "explicit_evaluation_choice", "inclusive": True}
        # One metadata job per store; device discovery/scanning is not used here.
        if not self._analysis_lock.acquire(blocking=False):
            raise ValueError("Eine Metadatenauswertung läuft bereits.")
        staging = None; published = None
        try:
            row, source = self._analysis_context(media_id, case_number)
            manifest = analysis.snapshot_manifest(source)
            summary = self._analysis_summary(source)
            if summary.get("scan_inventory_present") is False:
                raise ValueError("Kein auswertbares Dateiinventar erstellt.")
            evaluation_id = uuid.uuid4().hex
            base = self._evaluation_root(row); base.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor, name = tempfile.mkstemp(prefix=".evaluation-", suffix=".tmp", dir=base)
            os.close(descriptor); staging = Path(name)
            info = analysis.build_index(staging, source, summary, period=period, original=False,
                metadata={"evaluation_id": evaluation_id, "selection": "reevaluation", "created_at": utc_now(),
                          "operator": operator.strip(), "source_scan_id": row["scan_id"], "media_id": media_id,
                          "source_csv_sha256": manifest["files.csv"], "source_manifest": manifest,
                          "date_warning_acknowledged": date_warning_acknowledged is True})
            if analysis.snapshot_manifest(source) != manifest:
                raise ValueError("Quell-Snapshot während der Auswertung verändert.")
            with staging.open("rb") as stream:
                os.fsync(stream.fileno())
            if staging.stat().st_size > 2 * 1024 * 1024 * 1024:
                raise ValueError("Auswertungsindex überschreitet 2 GiB; keine Version gespeichert.")
            info["evaluation_sha256"] = analysis.file_sha256(staging)
            target = base / (evaluation_id + ".sqlite3")
            with self._export_lock:
                with self._connect() as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    connection.execute("INSERT INTO audit_events(case_id,media_id,occurred_at,event_type,operator,details_json) VALUES (?,?,?,'period_evaluation_created',?,?)",
                        (row["case_id"], media_id, info["created_at"], operator.strip(), json.dumps({key:info[key] for key in (
                            "evaluation_id", "created_at", "operator", "period", "analysis_version", "source_scan_id", "source_csv_sha256", "source_manifest", "statistics", "evaluation_sha256")}, ensure_ascii=False)))
                    # Atomic no-replace publication. A UUID collision fails; never truncates a version.
                    os.link(staging, target); published = target
                    directory = os.open(base, os.O_RDONLY)
                    try: os.fsync(directory)
                    finally: os.close(directory)
                published = None  # committed version must never be removed/overwritten
                try:
                    self.refresh_exports(case_number)
                except Exception:
                    info = {**info, "export_warning": "Auswertung und Audit gespeichert; abgeleitete Berichte konnten nicht aktualisiert werden."}
            return info
        except Exception:
            if published is not None:
                published.unlink(missing_ok=True)  # uncommitted publication only
            raise
        finally:
            if staging is not None: staging.unlink(missing_ok=True)
            self._analysis_lock.release()

    def file_inventory(self, media_id: int, query: str = "", limit: int = 250, category: str = "", keyword: str = "",
                       offset: int = 0, exact_path: str | None = None, archive_status: str = "", period_filter: str = "",
                       sort_by: str = "", *, evaluation_id: str = "", source_filter: str = "", timestamp_filter: str = "",
                       hits_only: bool = False, originals_only: bool = False, analysis_view: bool = False):
        if not (analysis_view or evaluation_id or source_filter or timestamp_filter or hits_only or originals_only or period_filter == "unknown" or sort_by == "category"):
            return self._legacy_file_inventory(media_id, query, limit, category, keyword, offset, exact_path, archive_status, period_filter, sort_by)
        if not isinstance(media_id, int) or isinstance(media_id, bool) or not 0 < media_id <= 2**63 - 1:
            raise ValueError("Ungültige Medienkennung.")
        with self._connect() as connection:
            row = connection.execute("SELECT device_path FROM media WHERE id=?", (media_id,)).fetchone()
        if row and str(row["device_path"]).startswith(("iphone:", "android:")):
            return self._legacy_file_inventory(media_id, query, limit, category, keyword, offset, exact_path, archive_status, period_filter, sort_by)
        with self._analysis_lock:
            path, _info = self._analysis_index(media_id, evaluation_id)
            return analysis.query_index(path, query=query, limit=max(1,min(int(limit),500)), category=category,
                keyword=keyword, offset=offset, exact_path=exact_path, archive_status=archive_status,
                period_filter=period_filter, sort_by=sort_by, source_filter=source_filter,
                timestamp_filter=timestamp_filter, hits_only=hits_only, originals_only=originals_only)

    def _legacy_file_inventory(
        self,
        media_id: int,
        query: str = "",
        limit: int = 250,
        category: str = "",
        keyword: str = "",
        offset: int = 0,
        exact_path: str | None = None,
        archive_status: str = "",
        period_filter: str = "",
        sort_by: str = "",
    ) -> dict[str, Any]:
        if archive_status not in {"", "encrypted", "unknown"}:
            raise ValueError("Ungültiger Archivstatus.")
        if period_filter not in {"", "in", "out"}:
            raise ValueError("Ungültiger Zeitraumfilter.")
        if sort_by not in {"", "path", "size", "timestamp"}:
            raise ValueError("Ungültige Sortierung.")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT result_path, period_date_from FROM media WHERE id=?",
                (media_id,),
            ).fetchone()
        if row is None:
            raise KeyError("Medienakte nicht gefunden.")
        inventory_path = self.root / str(row["result_path"]) / "files.csv"
        if period_filter and not row["period_date_from"]:
            raise ValueError("Für diesen Scan ist kein Fallzeitraum gespeichert.")
        needle = query.casefold().strip()
        selected_category = category.casefold().strip()
        selected_keyword = keyword.strip()
        keyword_paths: set[str] | None = None
        if selected_keyword:
            hits_path = inventory_path.with_name("hits.json")
            hits_data = json.loads(hits_path.read_text(encoding="utf-8"))
            keyword_details = hits_data.get("by_keyword", {}).get(selected_keyword, {})
            keyword_paths = {str(path) for path in keyword_details.get("paths", [])}
        matches: list[dict[str, Any]] = []
        total = 0
        start = max(0, offset)
        capped = max(1, min(limit, 500))
        catalog = self._load_container_catalog(inventory_path.parent)
        container_records = list(catalog.get("containers", []))
        encryption_states = archive_encryption_states(catalog)

        def inventory_items():
            with inventory_path.open(encoding="utf-8", newline="") as handle:
                yield from csv.DictReader(handle)
            if not archive_status:
                yield from virtual_files(catalog)

        for item in inventory_items():
            path = str(item.get("path", ""))
            encryption_state = archive_encryption_state(item, encryption_states)
            if archive_status and encryption_state != archive_status:
                continue
            if period_filter == "in" and str(item.get("in_period", "")).casefold() != "true":
                continue
            if period_filter == "out" and str(item.get("in_period", "")).casefold() != "false":
                continue
            if exact_path is not None and path != exact_path:
                continue
            if needle and needle not in path.casefold():
                continue
            if selected_category and str(item.get("category", "Unbekannt")).casefold() != selected_category:
                continue
            if keyword_paths is not None and path not in keyword_paths:
                continue
            total += 1
            if not sort_by and total <= start:
                continue
            if sort_by or len(matches) < capped:
                record = {
                    "path": path,
                    "size": int(item.get("size", 0) or 0),
                    "extension": item.get("extension", ""),
                    "category": item.get("category", "Unbekannt"),
                    "mtime": item.get("mtime", ""),
                    "atime": _csv_optional(item.get("atime")),
                    "ctime": _csv_optional(item.get("ctime")),
                    "crtime": _csv_optional(item.get("crtime")),
                    "in_period": _csv_bool(item.get("in_period")),
                    "period_matches": item.get("period_matches", "") or "",
                    "latest_period_timestamp": _csv_optional(item.get("latest_period_timestamp")),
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
                matches.append(record)
        if sort_by:
            if sort_by == "path":
                matches.sort(key=lambda item: (item["path"].casefold(), item["path"]))
            elif sort_by == "size":
                matches.sort(key=lambda item: (-item["size"], item["path"].casefold(), item["path"]))
            else:
                def timestamp_key(item: dict[str, Any]) -> float:
                    selected = item.get("latest_period_timestamp")
                    if selected is not None:
                        return float(selected)
                    values = [_csv_optional(item.get(field)) for field in ("mtime", "atime", "ctime", "crtime")]
                    return max((float(value) for value in values if value is not None), default=float("-inf"))
                matches.sort(key=lambda item: (-timestamp_key(item), item["path"].casefold(), item["path"]))
            matches = matches[start:start + capped]
        next_offset = start + len(matches)
        return {
            "total": total,
            "shown": len(matches),
            "offset": start,
            "next_offset": next_offset,
            "has_more": next_offset < total,
            "files": matches,
        }

    def directory_inventory(self, media_id: int, prefix: str = "", limit: int = 300, offset: int = 0) -> dict[str, Any]:
        """Return one directory level for the lazy web explorer."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT result_path FROM media WHERE id=?",
                (media_id,),
            ).fetchone()
        if row is None:
            raise KeyError("Medienakte nicht gefunden.")
        normalized_prefix = "/".join(part for part in prefix.replace("\\", "/").split("/") if part)
        if any(part in {".", ".."} for part in normalized_prefix.split("/") if part):
            raise ValueError("Ungültiger Verzeichnispfad.")
        inventory_path = self.root / str(row["result_path"]) / "files.csv"
        catalog = self._load_container_catalog(inventory_path.parent)
        container_records = list(catalog.get("containers", []))
        encryption_states = archive_encryption_states(catalog)
        folders: dict[str, dict[str, Any]] = {}
        files: list[dict[str, Any]] = []
        base = f"{normalized_prefix}/" if normalized_prefix else ""
        with inventory_path.open(encoding="utf-8", newline="") as handle:
            for item in csv.DictReader(handle):
                path = str(item.get("path", "")).replace("\\", "/").strip("/")
                if base and not path.startswith(base):
                    continue
                remainder = path[len(base):] if base else path
                if not remainder:
                    continue
                first, separator, _rest = remainder.partition("/")
                child_path = f"{base}{first}" if base else first
                size = int(item.get("size", 0) or 0)
                if separator:
                    folder = folders.setdefault(child_path, {
                        "kind": "directory", "name": first, "path": child_path,
                        "file_count": 0, "size": 0,
                    })
                    folder["file_count"] += 1
                    folder["size"] += size
                else:
                    encryption_state = archive_encryption_state(item, encryption_states)
                    partition_slot = str(item.get("partition_slot", ""))
                    container = next((
                        record for record in container_records
                        if str(record.get("path", "")) == child_path
                        and (not record.get("partition_slot") or str(record.get("partition_slot")) == partition_slot)
                    ), None)
                    files.append({
                        "kind": "container" if container else "file", "name": first, "path": child_path,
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
                    })
        entries = sorted(folders.values(), key=lambda entry: entry["name"].casefold())
        entries.extend(sorted(files, key=lambda entry: entry["name"].casefold()))
        capped = max(1, min(limit, 500))
        start = max(0, offset)
        page = entries[start:start + capped]
        next_offset = start + len(page)
        return {
            "prefix": normalized_prefix, "total": len(entries), "shown": len(page),
            "offset": start, "next_offset": next_offset,
            "has_more": next_offset < len(entries), "entries": page,
        }

    def container_inventory(
        self,
        media_id: int,
        container_path: str,
        prefix: str = "",
        limit: int = 300,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Return one virtual directory level from a bounded container index."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT result_path FROM media WHERE id=?", (media_id,),
            ).fetchone()
        if row is None:
            raise KeyError("Medienakte nicht gefunden.")
        result_dir = self.root / str(row["result_path"])
        catalog = self._load_container_catalog(result_dir)
        container = next(
            (
                item for item in catalog.get("containers", [])
                if str(item.get("id", "")) == container_path or str(item.get("path", "")) == container_path
            ),
            None,
        )
        if container is None:
            raise KeyError("Container-Verzeichnis nicht gefunden.")
        normalized_prefix = "/".join(part for part in prefix.replace("\\", "/").split("/") if part)
        if any(part in {".", ".."} for part in normalized_prefix.split("/") if part):
            raise ValueError("Ungültiger Containerpfad.")

        folders: dict[str, dict[str, Any]] = {}
        files: list[dict[str, Any]] = []
        base = f"{normalized_prefix}/" if normalized_prefix else ""
        for item in container.get("entries", []):
            path = str(item.get("path", "")).replace("\\", "/").strip("/")
            if base and not path.startswith(base):
                continue
            remainder = path[len(base):] if base else path
            if not remainder:
                continue
            first, separator, _rest = remainder.partition("/")
            child_path = f"{base}{first}" if base else first
            size = int(item.get("size", 0) or 0)
            if separator or item.get("kind") == "directory":
                folders.setdefault(child_path, {
                    "kind": "directory", "name": first, "path": child_path,
                    "file_count": 0, "size": 0,
                })
            else:
                files.append({
                    "kind": "file", "name": first, "path": child_path,
                    "size": size, "extension": item.get("extension", ""),
                    "category": item.get("category", "Unbekannt"),
                    "encrypted": bool(item.get("encrypted", False)),
                    "size_known": bool(item.get("size_known", True)),
                })
        # Aggregate descendant file counts and sizes independently of explicit directory records.
        for folder in folders.values():
            folder_prefix = f"{folder['path']}/"
            descendants = [
                item for item in container.get("entries", [])
                if item.get("kind") == "file" and str(item.get("path", "")).startswith(folder_prefix)
            ]
            folder["file_count"] = len(descendants)
            folder["size"] = sum(int(item.get("size", 0) or 0) for item in descendants)
            folder["size_known"] = all(bool(item.get("size_known", True)) for item in descendants)

        entries = sorted(folders.values(), key=lambda entry: entry["name"].casefold())
        entries.extend(sorted(files, key=lambda entry: entry["name"].casefold()))
        capped = max(1, min(limit, 500))
        start = max(0, offset)
        page = entries[start:start + capped]
        next_offset = start + len(page)
        return {
            "container_path": str(container.get("path", container_path)),
            "container_id": str(container.get("id", container_path)),
            "container_format": container.get("format", "container"),
            "container_status": container.get("status", "unknown"),
            "truncated": bool(container.get("truncated", False)),
            "prefix": normalized_prefix,
            "total": len(entries), "shown": len(page), "offset": start,
            "next_offset": next_offset, "has_more": next_offset < len(entries),
            "entries": page,
        }

    @staticmethod
    def _load_container_catalog(result_dir: Path) -> dict[str, Any]:
        path = result_dir / "container-index.json"
        if not path.is_file():
            return empty_catalog("not_available_for_older_scan")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return empty_catalog("invalid_index")
        return data if isinstance(data, dict) else empty_catalog("invalid_index")

    def list_cases(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT cases.case_number, cases.created_at, cases.updated_at,
                       COUNT(media.id) AS media_count,
                       SUM(CASE WHEN media.decision='secure' THEN 1 ELSE 0 END) AS secure_count,
                       SUM(CASE WHEN media.decision='not_selected' THEN 1 ELSE 0 END) AS not_selected_count,
                       SUM(CASE WHEN media.decision IN ('open','review') THEN 1 ELSE 0 END) AS open_count
                FROM cases LEFT JOIN media ON media.case_id=cases.id
                GROUP BY cases.id ORDER BY cases.updated_at DESC
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def archive_case(self, case_number: str) -> dict[str, Any]:
        """Remove a case from active records while retaining a recoverable local copy."""
        safe_case = safe_component(case_number)
        with self._export_lock:
            with self._connect() as connection:
                case = connection.execute("SELECT id FROM cases WHERE case_number=?", (safe_case,)).fetchone()
            if case is None:
                raise KeyError("Fallakte nicht gefunden.")
            case_dir = self.case_path(safe_case)
            archived_path: Path | None = None
            if case_dir.exists():
                trash_dir = self.root / ".trash"
                trash_dir.mkdir(parents=True, exist_ok=True)
                stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
                archived_path = trash_dir / f"{stamp}-{safe_case}"
                sequence = 1
                while archived_path.exists():
                    archived_path = trash_dir / f"{stamp}-{safe_case}-{sequence}"
                    sequence += 1
                shutil.move(str(case_dir), str(archived_path))
            try:
                with self._connect() as connection:
                    case_id = int(case["id"])
                    connection.execute("DELETE FROM audit_events WHERE case_id=?", (case_id,))
                    connection.execute("DELETE FROM media WHERE case_id=?", (case_id,))
                    connection.execute("DELETE FROM cases WHERE id=?", (case_id,))
            except Exception:
                if archived_path is not None and archived_path.exists():
                    shutil.move(str(archived_path), str(case_dir))
                raise
        return {"case_number": safe_case, "archived": True, "recoverable": archived_path is not None}

    def case_detail(self, case_number: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            case = connection.execute("SELECT * FROM cases WHERE case_number=?", (safe_component(case_number),)).fetchone()
            if case is None:
                return None
            rows = connection.execute(
                "SELECT media.*, cases.case_number FROM media JOIN cases ON cases.id=media.case_id "
                "WHERE media.case_id=? ORDER BY media.id DESC",
                (int(case["id"]),),
            ).fetchall()
        case_dict = dict(case)
        case_dict["period_timezone_reproducible"] = optional_bool(case_dict.get("period_timezone_reproducible"))
        with self._connect() as connection:
            audit = connection.execute("SELECT * FROM audit_events WHERE case_id=? ORDER BY id", (int(case["id"]),)).fetchall()
        return {"case": case_dict, "media": [self._media_dict(row) for row in rows],
                "scan_attempts": scan_attempts(audit, rows), "archive": self._archive_info(str(case["case_number"]))}

    def _media_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        keys = {
            "id", "case_number", "sighting_number", "evidence_number", "scan_id", "scanned_at", "device_path",
            "vendor", "model", "serial", "media_identity", "size", "file_count", "directory_count",
            "keyword_matches", "duration_seconds", "decision", "reason_code", "reason_note",
            "decision_operator", "decided_at", "specialist_name",
            "period_date_from", "period_date_to", "period_timezone", "period_file_count",
            "period_timezone_source", "period_timezone_reproducible",
        }
        result = {key: row[key] for key in keys if key in row.keys()}
        if "period_timezone_reproducible" in result:
            result["period_timezone_reproducible"] = optional_bool(result["period_timezone_reproducible"])
        quality = _scan_summary(self.root / str(row["result_path"])) if "result_path" in row.keys() else {"scan_status": "unknown"}
        result.update(quality_fields(quality))
        if quality.get("scan_inventory_present") is False:
            result.update(file_count=None, directory_count=None, keyword_matches=None)
        return result

    def refresh_exports(self, case_number: str, *, preserve_scan_records: bool = True) -> None:
        with self._export_lock:
            self._refresh_exports(case_number, preserve_scan_records=preserve_scan_records)

    def _refresh_exports(self, case_number: str, *, preserve_scan_records: bool = True) -> None:
        case_number = safe_component(case_number)
        case_dir = self.case_path(case_number)
        case_dir.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            case = connection.execute("SELECT * FROM cases WHERE case_number=?", (case_number,)).fetchone()
            media = connection.execute(
                "SELECT media.*, cases.case_number FROM media JOIN cases ON cases.id=media.case_id "
                "WHERE media.case_id=? ORDER BY media.id",
                (int(case["id"]),),
            ).fetchall()
            audit = connection.execute(
                "SELECT occurred_at, event_type, media_id, operator, details_json FROM audit_events "
                "WHERE case_id=? ORDER BY id",
                (int(case["id"]),),
            ).fetchall()
        media = [{**dict(row), **quality_fields(_scan_summary(self.root / str(row["result_path"])))} for row in media]
        for row in media:
            if row.get("scan_inventory_present") is False:
                row.update(file_count=None, directory_count=None, keyword_matches=None)
        attempts = scan_attempts(audit, media)
        export_media = sorted([*media, *attempts], key=lambda row: row["sighting_number"])
        (case_dir / "case.json").write_text(
            json.dumps({"case_number": case_number, "created_at": case["created_at"], "updated_at": case["updated_at"], "media_count": len(media),
                        "case_period": ({"date_from": case["date_from"], "date_to": case["date_to"], "timezone": case["period_timezone"],
                                         "timezone_source": case["period_timezone_source"], "timezone_reproducible": optional_bool(case["period_timezone_reproducible"])}
                                        if case["date_from"] and case["date_to"] else None)}, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        fields = [
            "id", "sighting_number", "evidence_number", "scan_id", "scanned_at", "vendor", "model", "serial", "size",
            "file_count", "directory_count", "keyword_matches", "duration_seconds", "decision",
            "reason_code", "reason_note", "decision_operator", "decided_at", "specialist_name",
            "period_date_from", "period_date_to", "period_timezone", "period_file_count",
            "scan_status", "scan_quality_label", "scan_error_count", "scan_affected_partitions", "scan_inventory_present",
        ]
        with (case_dir / "media-register.csv").open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for row in export_media:
                writer.writerow({field: row.get(field) for field in fields})
        with (case_dir / "audit.log").open("w", encoding="utf-8") as handle:
            for event in audit:
                handle.write(json.dumps({**dict(event), "details": json.loads(event["details_json"])}, ensure_ascii=False) + "\n")
        report_lines = [
            "TRIAGE//BOX FALLPROTOKOLL",
            "=" * 72,
            f"Fallnummer: {case_number}",
            f"Erstellt: {case['created_at']}",
            f"Zuletzt aktualisiert: {case['updated_at']}",
            f"Erfasste Medien: {len(media)}",
            f"Aktueller Fallzeitraum: {case['date_from'] + ' – ' + case['date_to'] if case['date_from'] and case['date_to'] else 'nicht festgelegt'}",
            f"Fallzeitzone: {case['period_timezone'] or '—'}" + (" (Systemlokalzeit, keine eindeutige IANA-Zone)" if optional_bool(case["period_timezone_reproducible"]) is False else ""),
            "",
        ]
        for row in export_media:
            is_phone = str(row["device_path"]).startswith(("android:", "iphone:"))
            quality = row
            report_lines.append(f"{row['sighting_number']}: {row.get('scan_quality_label', LABELS['unknown'])}")
            report_lines.append(f"Inventarisierungsfehler: {row.get('scan_error_count', 'unbekannt')} · Partitionen: {', '.join(row.get('scan_affected_partitions', [])) or 'nicht dokumentiert'}")
            if row.get("attempt_only"):
                report_lines.extend([NO_INVENTORY, row.get("scan_quality_message", ""), ""])
                continue
            report_lines.extend(notice for notice in (row.get("scan_archive_notice"), row.get("scan_object_notice")) if notice)
            if row.get("scan_interruption"):
                report_lines.append(str(row.get("scan_quality_message", "")))
                report_lines.append("Alle Zahlen, Kategorien, Treffer und Zeiträume beziehen sich nur auf diese Teilmenge.")
            if quality.get("scan_status") != "complete" and not is_phone:
                report_lines.append("Sichtung unvollständig oder fehlgeschlagen. 0 Dateien belegt keinen leeren Datenträger.")
                report_lines.append(INCOMPLETE_NOTICE)
            period_label = (f"{row['period_date_from']} – {row['period_date_to']}" if row["period_date_from"] and row["period_date_to"] else "nicht festgelegt")
            report_lines.extend(
                [
                    f"SICHTUNGSMEDIUM: {row['sighting_number']}",
                    f"BEWEISMITTEL / ASSERVAT: {row['evidence_number'] or 'nicht vergeben'}",
                    f"Medium: {str(row['vendor']).strip()} {str(row['model']).strip()}",
                    f"Seriennummer: {row['serial'] or 'nicht gemeldet'}",
                    f"Größe (Byte): {row['size']}",
                    f"Scan: {row['scanned_at']} · {row['duration_seconds']} s",
                    (f"Dateien / Ordner / Treffer: {row['file_count']} / {row['directory_count']} / {row['keyword_matches']}" if row.get("scan_inventory_present") is not False else NO_INVENTORY),
                    f"Fallzeitraum beim Scan: {period_label}",
                    f"Zeitzone: {row['period_timezone'] or '—'}",
                    f"Dateien im Zeitraum: {'nicht anwendbar' if is_phone else (row['period_file_count'] if row['period_file_count'] is not None else 'nicht ausgewertet')}",
                    f"Entscheidung: {DECISION_LABELS.get(str(row['decision']), str(row['decision']))}",
                    f"Begründung: {REASON_LABELS.get(str(row['reason_code']), str(row['reason_code'] or '—'))}",
                    f"Notiz: {row['reason_note'] or '—'}",
                    f"Bearbeiter / Zeitpunkt: {row['decision_operator'] or '—'} / {row['decided_at'] or '—'}",
                    f"Hinzugezogene Fachperson: {row['specialist_name'] or '—'}",
                    "-" * 72,
                ]
            )
        evaluation_events = [event for event in audit if event["event_type"] == "period_evaluation_created"]
        if evaluation_events:
            report_lines.extend(["", "NACHTRÄGLICHE ZEITRAUMAUSWERTUNGEN (ORIGINALSCAN UNVERÄNDERT)", "=" * 72])
            for event in evaluation_events:
                evaluation = json.loads(event["details_json"])
                period = evaluation["period"]; stats = evaluation["statistics"]
                report_lines.extend([
                    f"Auswertung: {evaluation['evaluation_id']} · Version {evaluation['analysis_version']}",
                    f"Erstellt: {evaluation['created_at']} · Bearbeiter: {evaluation['operator']}",
                    f"Quell-Scan: {evaluation['source_scan_id']}",
                    f"Zeitraum: {period['date_from']} – {period['date_to']} · {period['timezone']}",
                    f"Quell-CSV SHA-256: {evaluation['source_csv_sha256']}",
                    f"Originaldateien: {stats['files_total']} · im Zeitraum: {stats['in_period']} · außerhalb: {stats['out_of_period']} · nicht bestimmbar: {stats['undetermined']}",
                    f"Originalqualität: {stats['source_scan_status']} · {stats['scope_notice']}",
                    "B/M/C/A-Beiträge überschneiden sich und sind nicht addierbar.",
                    json.dumps(stats['by_type'], ensure_ascii=False), "",
                ])
        report_lines.extend(
            [
                "HINWEIS",
                "Dieses Protokoll dokumentiert eine Metadaten-Grobsichtung und keine",
                "abschließende forensische Inhaltsanalyse oder fachliche Relevanzentscheidung.",
            ]
        )
        (case_dir / "case-report.txt").write_text("\n".join(report_lines) + "\n", encoding="utf-8")
        for row in media:
            media_dir = case_dir / "media" / safe_component(str(row["sighting_number"])) / "records"
            media_dir.mkdir(parents=True, exist_ok=True)
            record_path = media_dir / f"{safe_component(str(row['scan_id']))}.json"
            record_text = json.dumps(self._media_dict(row), ensure_ascii=False, indent=2) + "\n"
            if not record_path.exists() or (not preserve_scan_records and record_path.read_text(encoding="utf-8") != record_text):
                record_path.write_text(record_text, encoding="utf-8")
        build_case_pdf(
            case_dir / "case-report.pdf",
            {**dict(case), "period_timezone_reproducible": optional_bool(case["period_timezone_reproducible"])},
            [{**dict(row), "period_timezone_reproducible": optional_bool(row.get("period_timezone_reproducible"))} for row in export_media],
            [dict(event) for event in audit],
            self.root,
        )
        self._write_manifest(case_dir)

    @contextmanager
    def case_zip(self, case_number: str):
        """A complete case export as a temporary file on local disk."""
        directory = self.root / EXPORT_TEMP
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor, name = tempfile.mkstemp(prefix="export-", suffix=".zip", dir=directory)
        os.close(descriptor)
        target = Path(name)
        try:
            with self._export_lock:
                self.refresh_exports(case_number)
                case_dir = self.case_path(case_number)
                with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                    for path in sorted(self.exportable_files(case_dir)):
                        archive.write(path, arcname=f"TRIAGE-{case_number}/{path.relative_to(case_dir)}")
            yield target
        finally:
            target.unlink(missing_ok=True)

    def remove_abandoned_exports(self) -> None:
        """Only called at service start, when no export can be in progress."""
        for path in (self.root / EXPORT_TEMP).glob("export-*.zip"):
            path.unlink(missing_ok=True)

    def exportable_files(self, case_dir: Path):
        """Export only committed evaluations; exclude staging and symlinks."""
        with self._connect() as connection:
            registered = {(str(row["media_id"]), json.loads(row["details_json"])["evaluation_id"]) for row in connection.execute(
                "SELECT audit_events.media_id,audit_events.details_json FROM audit_events JOIN cases ON cases.id=audit_events.case_id "
                "WHERE event_type='period_evaluation_created' AND cases.case_number=?", (case_dir.name,))}
        for path in case_dir.rglob("*"):
            relative = path.relative_to(case_dir)
            if any(part.startswith(".evaluation-") for part in relative.parts):
                continue
            current = case_dir
            unsafe = current.is_symlink()
            for part in relative.parts:
                current = current / part
                unsafe = unsafe or current.is_symlink()
            if unsafe:
                continue
            if relative.parts[0] == "period-evaluations" and path.is_file():
                if len(relative.parts) != 3 or path.suffix != ".sqlite3" or (relative.parts[1], path.stem) not in registered:
                    continue
            if path.is_file() and not is_work_file(path):
                yield path

    def _write_manifest(self, case_dir: Path) -> None:
        lines = []
        for path in sorted(item for item in self.exportable_files(case_dir) if item.name != "manifest.sha256"):
            digest = analysis.file_sha256(path)
            lines.append(f"{digest}  {path.relative_to(case_dir).as_posix()}")
        (case_dir / "manifest.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _archive_info(self, case_number: str, result_dir: Path | None = None) -> dict[str, Any]:
        case_dir = self.case_path(case_number)
        manifest = case_dir / "manifest.sha256"
        return {
            "case_path": str(case_dir),
            "result_path": str(result_dir) if result_dir else None,
            "container_index": str(result_dir / "container-index.json") if result_dir else None,
            "database": str(self.db_path),
            "media_register": str(case_dir / "media-register.csv"),
            "case_report": str(case_dir / "case-report.txt"),
            "pdf_report": str(case_dir / "case-report.pdf"),
            "audit_log": str(case_dir / "audit.log"),
            "manifest": str(manifest),
            "manifest_entries": len(manifest.read_text(encoding="utf-8").splitlines()) if manifest.is_file() else 0,
        }
