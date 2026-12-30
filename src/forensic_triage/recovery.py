"""Reconstruct an interrupted sighting from its committed checkpoints.

Nothing here reads the examined medium. A sighting is never continued: what was
committed is written out as a clearly incomplete result, and a new examination
is always a new sighting.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path
from typing import Any

from .finalize import finalize, publish
from .reporting import write_json
from .work_inventory import WORK_NAME, ScanLock, WorkInventory, discard_work_files

# status -> operator facing explanation
OUTCOMES = {
    "recovered": "Teilinventar aus dem letzten Checkpoint wiederhergestellt.",
    "empty": "Kein Datensatz wurde bestätigt gespeichert; kein verwertbares Inventar.",
    "refused": "Die Medienidentität wurde nicht bestätigt; erfasste Daten werden nicht übernommen.",
    "damaged": "Die Arbeitsdatenbank ist nicht lesbar; Inventar nicht zuverlässig rekonstruierbar.",
    "busy": "Der Scanprozess ist noch aktiv; Wiederherstellung erfolgt später.",
    "none": "Keine Arbeitsdatenbank vorhanden.",
}


def pending(casefiles_root: Path) -> list[Path]:
    """Result directories that still carry a work inventory."""
    found = []
    for path in sorted(casefiles_root.glob(f"*/media/*/scans/[!.]*/{WORK_NAME}")):
        relative = path.relative_to(casefiles_root)
        current = casefiles_root
        if any((current := current / part).is_symlink() for part in relative.parts):
            continue
        found.append(path.parent)
    return found


def _identity_status(result_dir: Path) -> str | None:
    try:
        return str(json.loads((result_dir / "identity.json").read_text(encoding="utf-8")).get("status"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, AttributeError):
        return "unreadable"


def recover(result_dir: Path, reason: str) -> dict[str, Any]:
    """Finalize one interrupted sighting. Keeps the work inventory until it is registered."""
    if not (result_dir / WORK_NAME).is_file():
        return {"status": "none"}
    lock = ScanLock(result_dir)
    if not lock.acquire():
        return {"status": "busy"}
    work = None
    try:
        try:
            work = WorkInventory.open(result_dir)
            context = work.get_meta("context")
            if not isinstance(context, dict):
                raise ValueError("Arbeitsdatenbank ohne Auftragsdaten.")
        except (ValueError, sqlite3.Error, OSError) as exc:
            logging.warning("work inventory unreadable in %s: %s", result_dir, exc)
            return {"status": "damaged", "detail": str(exc)[:300]}
        identity_status = _identity_status(result_dir)
        if work.get_meta("refused") or identity_status not in (None, "confirmed", "confirmed_checkpoint"):
            work.discard()
            return {"status": "refused"}
        if not sum(work.counts.values()) and not work.get_meta("walked_partitions"):
            work.discard()
            return {"status": "empty"}
        identity = context.get("identity")
        if identity and identity_status is None:
            # Bound at the start and re-checked before every committed batch, not at the end.
            write_json(result_dir / "identity.json", {
                "identity_version": 1, "status": "confirmed_checkpoint", "expected": identity.get("expected"),
                "confirmed": identity.get("confirmed"), "strength": identity.get("strength"), "binding": None,
                "note": "Identität beim Start bestätigt und vor jedem Checkpoint geprüft; "
                        "keine Abschlussprüfung, da die Sichtung unterbrochen wurde.",
            })
        summary = finalize(work, interruption={"reason": reason, "recovered": True})
        summary["media_layout"] = work.get_meta("media_layout") or _layout(work)
        publish(result_dir, summary)
        return {"status": "recovered", "result_dir": str(result_dir), "files": summary["file_count"]}
    finally:
        if work is not None:
            work.close()
        lock.release()


def _layout(work: WorkInventory) -> str:
    if work.get_meta("context", {}).get("optical"):
        return "whole_medium"
    partitions = work.get_meta("partitions") or []
    direct = any(part.get("layout") == "direct_filesystem" for part in partitions)
    return "direct_filesystem" if direct else "partition_table"


def register(case_store: Any, result_dir: Path) -> dict[str, Any]:
    """Assign a recovered result to exactly the case and sighting it was reserved for."""
    work = WorkInventory.open(result_dir)
    try:
        context = work.get_meta("context")
    finally:
        work.close()
    registration = context.get("registration")
    if not isinstance(registration, dict):
        raise ValueError("Sichtung ohne Fallzuordnung; keine automatische Registrierung.")
    case_number = str(registration["case_number"])
    sighting = str(registration["sighting_number"])
    expected_root = case_store.scan_root(case_number, sighting).resolve()
    if result_dir.resolve().parent != expected_root or context.get("evidence") != sighting:
        raise ValueError("Ablageort passt nicht zur reservierten Sichtung.")
    if not case_store.has_reservation(case_number, sighting):
        raise ValueError("Keine passende Reservierung im Fallregister.")
    record = case_store.record_scan(
        case_number, sighting, str(registration.get("operator", "")), dict(registration.get("device") or {}),
        result_dir, require_confirmed_identity=bool(registration.get("is_block")),
    )
    discard_work_files(result_dir)
    return record
