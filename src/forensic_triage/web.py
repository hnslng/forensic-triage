"""Local-only web operator interface for the triage scanner."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
from datetime import date
from zoneinfo import available_timezones
import shlex
import shutil
import subprocess
import tempfile
import signal
import threading
import time
from collections import Counter
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .casefiles import CaseStore, safe_component
from . import privileged
from .crypto_rules import bundled_rules as bundled_crypto_rules, load_rules as load_crypto_rules, save_rules as save_crypto_rules, seed_rules as seed_crypto_rules
from . import diagnostics as diag
from .browser_access import JSON, OCTET_STREAM, content_type, validate_content_type, validate_csrf, validate_host_and_origin
from .web_auth import SESSION_COOKIE, Credential, LoginThrottle, SessionStore
from .actions import ACTIVITY_LOCK, HeldLocks, case_lock_name, device_lock_name, file_is_locked, lock_directory
from . import recovery
from . import helper_client
from .work_inventory import JOB_MARKER, WORK_NAME, ScanLock, discard_work_files
from .device import SafetyError, identity_snapshot, identity_strength
from .period import validate_period_submission
from .keywords import PROFILE_ID_PATTERN, list_profiles, load_profile, save_profile
from .iphone import discover_iphones
from .android import discover_androids
from .scan_process import ScanIdentityError, ScanProcessError, ScanTimeoutError, run_isolated_scan
from .safe_paths import offline_package_path
from .settings import SettingsConflict, atomic_write, default_catalog, load_catalog, prepare_profiles, save_catalog


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_WEB_ROOT = PROJECT_ROOT / "web"
EVIDENCE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
OPERATOR_PATTERN = re.compile(r"^[^\x00-\x1f]{0,120}$")
# The one lock under which every conflicting action is checked and reserved.
ACTIVE_DEVICES_LOCK = threading.RLock()
EJECTING_DEVICES: set[str] = set()
CASE_WORK: Counter[str] = Counter()  # case start, metadata evaluation, recovery
SCAN_PROCESSES: dict[str, Any] = {}
CANCELLED_SCANS: set[str] = set()
SAVING_DEVICES: set[str] = set()  # capture is over, the partial inventory is being stored
ACTIVE_SIGHTINGS: set[tuple[str, str]] = set()  # (case key, sighting) handled by a running request
NO_HELPER = "SYSTEMDIENST ANTWORTET NICHT – AKTION DERZEIT NICHT MÖGLICH"
OWNED_GUARDS: set[str] = set()  # update guard files this process currently holds itself
STALE_GUARD_SECONDS = 30.0
UPDATER_LOCK_FILE = Path("/run/forensic-triage-update.lock")  # as in scripts/update_triagebox.sh
ACTIVE_DEVICES: set[str] = set()
ACTIVE_SCAN_CASES: dict[str, str] = {}
DELETING_CASES: set[str] = set()
QUARANTINED_DEVICES: set[str] = set()
CASE_SESSION_LOCK = threading.Lock()
CASE_STATE_LOCK = threading.Lock()
ACTIVE_CASE_SESSION: dict[str, str] | None = None
DEVICE_DISCOVERY_LOCK = threading.Lock()
MEDIA_IDENTITY_LOCK = threading.Lock()
MEDIA_CONNECTIONS: dict[str, tuple[str, str]] = {}
DEVICE_DISCOVERY_UNHEALTHY_UNTIL = 0.0
LAST_DEVICE_DISCOVERY: list[dict[str, Any]] = []
LAST_DEVICE_DISCOVERY_ERROR = ""
IPHONE_DISCOVERY_LOCK = threading.Lock()
LAST_IPHONE_DISCOVERY: list[dict[str, Any]] = []
LAST_IPHONE_DISCOVERY_ERROR = ""
ANDROID_DISCOVERY_LOCK = threading.Lock()
LAST_ANDROID_DISCOVERY: list[dict[str, Any]] = []
LAST_ANDROID_DISCOVERY_ERROR = ""
POWER_STATUS_LOCK = threading.Lock()
LAST_POWER_STATUS: dict[str, Any] = {}
LAST_POWER_STATUS_AT = 0.0
LAST_LOGGED_POWER_STATE = ""
POWER_ACTION_REQUESTED = ""
DEVICE_STATE_LOCK = threading.Lock()
LAST_DEVICE_STATES: dict[str, dict[str, Any]] = {}


# Accepted JSON fields per state-changing route; anything else is refused.
JSON_ROUTE_FIELDS: dict[str, set[str]] = {
    "/api/logs/mode": {"mode"},
    "/api/settings/filetypes": {"categories", "base_sha256"},
    "/api/settings/crypto": {"rules", "base_sha256"},
    "/api/profiles": {"id", "name", "keywords"},
    "/api/cases/start": {"case_number", "operator", "date_from", "date_to", "date_warning_acknowledged"},
    "/api/cases/stop": set(),
    "/api/scans/cancel": {"device_path"},
    "/api/updates/check": set(),
    "/api/updates/install": {"confirmation"},
    "/api/system/power": {"action", "confirmation"},
    "/api/scans": {"case_number", "operator", "device_path", "profiles", "keywords", "expected_media_identity"},
    "/api/devices/eject": {"device_path"},
    "/api/devices/refresh": set(),
    "/api/auth/logout": set(),
}
DECISION_FIELDS = {"decision", "reason_code", "reason_note", "operator", "evidence_number",
                   "specialist_name", "quality_acknowledged", "quality_status"}
OFFLINE_UPDATE_CONFIRMATION = "offline-update"


def _device_logging_category(device: dict[str, Any]) -> str:
    media_type = str(device.get("media_type", ""))
    return {"android": "ANDROID", "iphone": "IPHONE"}.get(media_type, "USB")


def _device_label(device: dict[str, Any]) -> str:
    vendor = str(device.get("vendor") or "").strip()
    model = str(device.get("model") or "").strip()
    return " ".join(part for part in (vendor, model) if part) or str(device.get("path") or "Gerät")


def _device_state(device: dict[str, Any]) -> dict[str, Any]:
    return {
        "connection_state": str(device.get("connection_state", "")),
        "mounted": bool(device.get("mounted")),
        "read_only": bool(device.get("read_only")),
    }


def log_device_changes(devices: list[dict[str, Any]]) -> None:
    """Log device presence and state transitions, never unchanged repeats."""
    with DEVICE_STATE_LOCK:
        previous = dict(LAST_DEVICE_STATES)
    current: dict[str, dict[str, Any]] = {}
    for device in devices:
        path = str(device.get("path", ""))
        if not path:
            continue
        category = _device_logging_category(device)
        labels = {"label": _device_label(device), "category": category}
        current[path] = {**_device_state(device), **labels}
        details = {
            "vendor": str(device.get("vendor") or ""),
            "model": str(device.get("model") or ""),
            "serial": str(device.get("serial") or "")[:40],
            "media_type": str(device.get("media_type") or ""),
        }
        if device.get("media_type") in {"android", "iphone"}:
            # Telefonkennungen bleiben in NORMAL verborgen. Gezielte DEBUG-
            # Diagnose darf technische Kennungen separat ausgeben.
            details["serial"] = "(in DEBUG sichtbar)" if device.get("serial") else ""
        before = previous.get(path)
        if before is None:
            diag.event(category, f"{labels['label']} verbunden", details)
        elif before != current[path]:
            now_state = current[path]
            if before["connection_state"] != now_state["connection_state"]:
                diag.event(
                    category,
                    f"{labels['label']}: Status {before['connection_state'] or 'unbekannt'}"
                    f" → {now_state['connection_state'] or 'unbekannt'}",
                    details,
                )
            if before["mounted"] != now_state["mounted"]:
                detail = "Medium eingebunden" if now_state["mounted"] else "Medium nicht mehr eingebunden"
                diag.event(category, f"{labels['label']}: {detail}", details)
            if before["read_only"] != now_state["read_only"]:
                diag.event(
                    category,
                    f"{labels['label']}: {'Nur-Lesen aktiv' if now_state['read_only'] else 'Schreibschutz aus'}",
                    details, level="info" if now_state["read_only"] else "warning",
                )
    for path, before in previous.items():
        if path not in current:
            diag.event(before["category"], f"{before['label']} getrennt")
    with DEVICE_STATE_LOCK:
        LAST_DEVICE_STATES.clear()
        LAST_DEVICE_STATES.update(current)


def _env_float(name: str, default: float) -> float:
    try:
        value = float(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if math.isfinite(value) and value > 0 else default


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


def _query_int(query: dict[str, list[str]], name: str, *, default: int = 0,
               minimum: int | None = None, maximum: int | None = None) -> int:
    raw = (query.get(name) or [""])[0]
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"Parameter {name} muss eine Zahl sein.") from exc
    if minimum is not None and value < minimum:
        raise ValueError(f"Parameter {name} muss >= {minimum} sein.")
    if maximum is not None and value > maximum:
        raise ValueError(f"Parameter {name} darf höchstens {maximum} sein.")
    return value


def _query_choice(query: dict[str, list[str]], name: str, allowed: Any) -> str | None:
    raw = (query.get(name) or [""])[0]
    if not raw:
        return None
    normalized = raw.upper()
    if normalized not in allowed:
        raise ValueError(f"Parameter {name} hat einen unmöglichen Wert.")
    return normalized


def parse_throttled_status(output: str) -> dict[str, Any]:
    """Turn Raspberry Pi's get_throttled bitmask into an honest UI state."""
    match = re.fullmatch(r"\s*throttled=(0x[0-9a-fA-F]+)\s*", output)
    if not match:
        raise ValueError("Ungültige Spannungsstatus-Antwort.")
    mask = int(match.group(1), 16)
    current = bool(mask & 1)
    occurred = bool(mask & (1 << 16))
    throttled = bool(mask & (1 << 2))
    throttled_before = bool(mask & (1 << 18))
    state = "danger" if current or throttled else "warning" if occurred or throttled_before else "ok"
    if current:
        label = "UNTERSPANNUNG AKTIV"
    elif throttled:
        label = "LEISTUNG GEDROSSELT"
    elif occurred:
        label = "UNTERSPANNUNG AUFGETRETEN"
    elif throttled_before:
        label = "DROSSELUNG AUFGETRETEN"
    else:
        label = "STROM OK"
    return {
        "state": state,
        "label": label,
        "current_undervoltage": current,
        "undervoltage_since_boot": occurred,
        "current_throttling": throttled,
        "throttling_since_boot": throttled_before,
        "raw": match.group(1).lower(),
    }


def read_power_status(force: bool = False) -> dict[str, Any]:
    """Read and briefly cache Pi power health without delaying every status poll."""
    global LAST_POWER_STATUS, LAST_POWER_STATUS_AT, LAST_LOGGED_POWER_STATE
    now = time.monotonic()
    with POWER_STATUS_LOCK:
        if not force and LAST_POWER_STATUS and now - LAST_POWER_STATUS_AT < 5:
            return dict(LAST_POWER_STATUS)
        try:
            status = parse_throttled_status(privileged.power_supply_status())
        except (OSError, ValueError, subprocess.SubprocessError):
            status = {
                "state": "unknown", "label": "STROMSTATUS UNBEKANNT",
                "current_undervoltage": None, "undervoltage_since_boot": None,
                "current_throttling": None, "throttling_since_boot": None, "raw": "",
            }
        state_key = f"{status['state']}:{status.get('raw', '')}"
        if state_key != LAST_LOGGED_POWER_STATE:
            log = logging.warning if status["state"] in {"danger", "warning"} else logging.info
            log("power health changed: %s (%s)", status["label"], status.get("raw") or "unavailable",
                extra={"diag_category": "SYSTEM"})
            LAST_LOGGED_POWER_STATE = state_key
        LAST_POWER_STATUS = status
        LAST_POWER_STATUS_AT = now
        return dict(status)


def _mountpoints(node: dict[str, Any]) -> list[str]:
    points = [point for point in (node.get("mountpoints") or []) if point]
    for child in node.get("children") or []:
        points.extend(_mountpoints(child))
    return points


def parse_media_devices(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert lsblk nodes into operator-facing removable media records."""
    devices: list[dict[str, Any]] = []
    # Linux device names depend on discovery order. Never assume that /dev/sda
    # is the operating-system disk: exclude the top-level device that actually
    # contains the mounted root filesystem instead.
    system_device_paths = {
        str(node.get("path", ""))
        for node in nodes
        if "/" in _mountpoints(node)
    }
    for node in nodes:
        device_type = str(node.get("type", ""))
        transport = str(node.get("tran", ""))
        is_usb = (
            device_type == "disk"
            and transport == "usb"
            and str(node.get("path", "")) not in system_device_paths
            and int(node.get("size") or 0) > 0
        )
        # The field unit uses external USB optical drives. Ignore internal or
        # VM system discs (for example Proxmox cloud-init media on SATA).
        is_optical = device_type == "rom" and transport == "usb"
        if not (is_usb or is_optical):
            continue
        mounted = bool(_mountpoints(node))
        has_medium = int(node.get("size") or 0) > 0
        supported = (is_usb or (is_optical and has_medium)) and not mounted
        reason = ""
        if is_optical and not has_medium:
            reason = "Kein lesbares Medium im CD/DVD-Laufwerk"
        elif mounted:
            reason = "Medium ist bereits eingehängt"
        reported_serial = (node.get("serial") or "").strip()
        if is_optical and has_medium:
            volume_id = (node.get("uuid") or "").strip()
            volume_label = (node.get("label") or "").strip()
            reported_serial = "OPTICAL:" + ":".join(
                part for part in (volume_id, volume_label, str(node.get("size") or 0)) if part
            )
        devices.append({
            "path": node.get("path"),
            "size": node.get("size", 0),
            "vendor": (node.get("vendor") or "").strip(),
            "model": (node.get("model") or "").strip(),
            "serial": reported_serial,
            "read_only": bool(node.get("ro")),
            "mounted": mounted,
            "media_type": "optical" if is_optical else "usb",
            "scan_supported": supported,
            "unavailable_reason": reason,
        })
    return devices


def device_discovery_timeout_seconds() -> float:
    """Return the short deadline for dashboard device inventory commands."""
    return _env_float("FORENSIC_TRIAGE_DEVICE_DISCOVERY_TIMEOUT_SECONDS", 2.0)


def device_discovery_backoff_seconds() -> float:
    """Return the pause after a timed-out device inventory command."""
    return _env_float("FORENSIC_TRIAGE_DEVICE_DISCOVERY_BACKOFF_SECONDS", 10.0)


def list_block_devices(timeout: float | None = None) -> list[dict[str, Any]]:
    """Read the current kernel block-device inventory."""
    completed = privileged.inventory_query(
        [
            "lsblk", "--json", "--bytes", "--output",
            "NAME,PATH,TYPE,TRAN,SIZE,VENDOR,MODEL,SERIAL,UUID,LABEL,RO,MOUNTPOINTS",
        ],
        timeout=timeout if timeout is not None else device_discovery_timeout_seconds(),
    )
    return json.loads(completed.stdout).get("blockdevices", [])


def discover_media_devices() -> list[dict[str, Any]]:
    """Return USB media and visible optical drives without touching their contents."""
    with MEDIA_IDENTITY_LOCK:
        nodes = list_block_devices()
        devices = parse_media_devices(nodes)
        by_path = {str(node.get("path")): node for node in nodes}
        present = {str(device["path"]) for device in devices}
        for path in set(MEDIA_CONNECTIONS) - present:
            del MEDIA_CONNECTIONS[path]
        for device in devices:
            path = str(device["path"])
            node = by_path[path]

            def volumes(item):
                return [str(item.get("uuid") or ""), str(item.get("label") or ""),
                        *[volumes(child) for child in item.get("children") or []]]

            descriptor = json.dumps([device["serial"], device["vendor"], device["model"],
                                     device["size"], volumes(node)], sort_keys=True)
            device.pop("kernel_instance", None)
            try:
                # Kernel disk sequence changes on reconnect, even if a swap falls
                # between polls. Boot ID prevents reuse after a system reboot.
                sequence = (Path("/sys/class/block") / Path(path).name / "diskseq").read_text().strip()
                boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                if not sequence.isdecimal() or not boot:
                    raise ValueError("kernel connection identity unavailable")
                identity = "kernel:" + hashlib.sha256(f"{boot}:{sequence}:{descriptor}".encode()).hexdigest()
                device["kernel_instance"] = f"{boot}:{sequence}"
            except (OSError, ValueError):
                previous = MEDIA_CONNECTIONS.get(path)
                identity = previous[1] if previous and previous[0] == descriptor else "session:" + uuid.uuid4().hex
            MEDIA_CONNECTIONS[path] = (descriptor, identity)
            device["media_identity"] = identity
        return devices


def cached_iphone_discovery() -> tuple[list[dict[str, Any]], str]:
    """Keep Apple-service failures separate from block-device discovery."""
    global LAST_IPHONE_DISCOVERY, LAST_IPHONE_DISCOVERY_ERROR
    if not IPHONE_DISCOVERY_LOCK.acquire(blocking=False):
        return [dict(item) for item in LAST_IPHONE_DISCOVERY], "iPhone-Erkennung läuft; letzter Stand."
    try:
        try:
            devices = discover_iphones()
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            LAST_IPHONE_DISCOVERY_ERROR = f"iPhone-Erkennung nicht verfügbar: {exc}"
            diag.once("iphone.discovery", "IPHONE", LAST_IPHONE_DISCOVERY_ERROR[:300])
            return [dict(item) for item in LAST_IPHONE_DISCOVERY], LAST_IPHONE_DISCOVERY_ERROR
        LAST_IPHONE_DISCOVERY = [dict(item) for item in devices]
        LAST_IPHONE_DISCOVERY_ERROR = ""
        return devices, ""
    finally:
        IPHONE_DISCOVERY_LOCK.release()


def cached_android_discovery() -> tuple[list[dict[str, Any]], str]:
    """Detect Android USB presence independently from media and Apple tools."""
    global LAST_ANDROID_DISCOVERY, LAST_ANDROID_DISCOVERY_ERROR
    if not ANDROID_DISCOVERY_LOCK.acquire(blocking=False):
        return [dict(item) for item in LAST_ANDROID_DISCOVERY], "Android-Erkennung läuft; letzter Stand."
    try:
        try:
            devices = discover_androids()
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            LAST_ANDROID_DISCOVERY_ERROR = f"Android-Erkennung nicht verfügbar: {exc}"
            diag.once("android.discovery", "ANDROID", LAST_ANDROID_DISCOVERY_ERROR[:300])
            return [dict(item) for item in LAST_ANDROID_DISCOVERY], LAST_ANDROID_DISCOVERY_ERROR
        LAST_ANDROID_DISCOVERY = [dict(item) for item in devices]
        LAST_ANDROID_DISCOVERY_ERROR = ""
        return devices, ""
    finally:
        ANDROID_DISCOVERY_LOCK.release()


def cached_media_discovery(*, reactivate: bool = False) -> tuple[list[dict[str, Any]], str, list[str]]:
    """Return media inventory without hammering a blocked USB/SCSI stack."""
    global DEVICE_DISCOVERY_UNHEALTHY_UNTIL, LAST_DEVICE_DISCOVERY, LAST_DEVICE_DISCOVERY_ERROR
    if not DEVICE_DISCOVERY_LOCK.acquire(blocking=False):
        return [dict(item) for item in LAST_DEVICE_DISCOVERY], "Datenträgererkennung läuft noch; letzter bekannter Stand.", []
    try:
        if time.monotonic() < DEVICE_DISCOVERY_UNHEALTHY_UNTIL:
            return [dict(item) for item in LAST_DEVICE_DISCOVERY], LAST_DEVICE_DISCOVERY_ERROR, []
        reactivated = []
        try:
            if reactivate:
                for path in ejected_usb_paths(list_block_devices()):
                    privileged.reactivate_ejected(path)
                    reactivated.append(path)
                if reactivated:
                    privileged.settle_devices()
            devices = discover_media_devices()
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            LAST_DEVICE_DISCOVERY_ERROR = f"Datenträgererkennung blockiert oder nicht verfügbar: {exc}"
            DEVICE_DISCOVERY_UNHEALTHY_UNTIL = time.monotonic() + device_discovery_backoff_seconds()
            diag.once("media.discovery", "USB", LAST_DEVICE_DISCOVERY_ERROR[:300])
            return [dict(item) for item in LAST_DEVICE_DISCOVERY], LAST_DEVICE_DISCOVERY_ERROR, reactivated
        LAST_DEVICE_DISCOVERY = [dict(item) for item in devices]
        LAST_DEVICE_DISCOVERY_ERROR = ""
        DEVICE_DISCOVERY_UNHEALTHY_UNTIL = 0.0
        return devices, "", reactivated
    finally:
        DEVICE_DISCOVERY_LOCK.release()


def ejected_usb_paths(nodes: list[dict[str, Any]]) -> list[str]:
    """Return validated USB disk nodes whose medium was software-ejected."""
    system_device_paths = {
        str(node.get("path", ""))
        for node in nodes
        if "/" in _mountpoints(node)
    }
    return [
        str(node["path"])
        for node in nodes
        if node.get("type") == "disk"
        and node.get("tran") == "usb"
        and int(node.get("size") or 0) == 0
        and re.fullmatch(r"/dev/sd[a-z]+", str(node.get("path", "")))
        and str(node.get("path", "")) not in system_device_paths
    ]


def _device_ejectable(device: dict[str, Any]) -> bool:
    """Allow an empty external optical tray to open without weakening USB checks."""
    if device.get("mounted") or device.get("media_type") in {"iphone", "android"}:
        return False
    return bool(device.get("scan_supported") or device.get("media_type") == "optical")


def active_device_paths() -> list[str]:
    with ACTIVE_DEVICES_LOCK:
        return sorted(ACTIVE_DEVICES)


def saving_device_paths() -> list[str]:
    with ACTIVE_DEVICES_LOCK:
        return sorted(SAVING_DEVICES)


def case_key(case_number: str) -> str:
    """The identity under which a case is stored; "FALL." and "FALL" are the same folder."""
    return safe_component(case_number).casefold() if case_number else ""


def claim_device(path: str, case_number: str = "") -> bool:
    key = case_key(case_number)
    with ACTIVE_DEVICES_LOCK:
        if path in ACTIVE_DEVICES or path in EJECTING_DEVICES or (key and key in DELETING_CASES):
            return False
        ACTIVE_DEVICES.add(path)
        ACTIVE_SCAN_CASES[path] = key
        return True


def release_device(path: str) -> None:
    with ACTIVE_DEVICES_LOCK:
        ACTIVE_DEVICES.discard(path)
        ACTIVE_SCAN_CASES.pop(path, None)


def begin_case_deletion(case_number: str) -> str:
    """Reserve a case for deletion; refuse while one of its scans runs. Returns '' or an error."""
    key = case_key(case_number)
    with ACTIVE_DEVICES_LOCK:
        if key in ACTIVE_SCAN_CASES.values():
            return "Aktion während laufender Sichtung nicht zulässig."
        if CASE_WORK[key] > 0:
            return "Dieser Fall wird gerade ausgewertet oder wiederhergestellt."
        if key in DELETING_CASES:
            return "Diese Fallentfernung läuft bereits."
        DELETING_CASES.add(key)
    return ""


def end_case_deletion(case_number: str) -> None:
    with ACTIVE_DEVICES_LOCK:
        DELETING_CASES.discard(case_key(case_number))


def case_deletion_running(case_number: str) -> bool:
    with ACTIVE_DEVICES_LOCK:
        return case_key(case_number) in DELETING_CASES


def quarantine_device(path: str) -> None:
    with ACTIVE_DEVICES_LOCK:
        QUARANTINED_DEVICES.add(path)


def quarantined_device_paths() -> list[str]:
    with ACTIVE_DEVICES_LOCK:
        return sorted(QUARANTINED_DEVICES)


def clear_absent_quarantines(devices: list[dict[str, Any]]) -> None:
    """A timed-out path becomes eligible again only after it disappeared once."""
    present = {str(device.get("path", "")) for device in devices}
    with ACTIVE_DEVICES_LOCK:
        QUARANTINED_DEVICES.intersection_update(present)


# ---------------------------------------------------------------------------
# Action coordination: check and reservation happen atomically under
# ACTIVE_DEVICES_LOCK; file locks extend each reservation across processes.
# ---------------------------------------------------------------------------

def _locks(server: Any) -> HeldLocks:
    return HeldLocks(lock_directory(server.update_guard_file))


def _power_marker(server: Any) -> Path:
    return lock_directory(server.update_guard_file) / "power-requested"


def power_requested(server: Any) -> bool:
    return bool(POWER_ACTION_REQUESTED) or _power_marker(server).exists()


def update_guard_active(server: Any) -> bool:
    """The guard blocks work while an installation is pending; abandoned guards expire."""
    guard = server.update_guard_file
    if str(guard) in OWNED_GUARDS:
        return True
    try:
        age = time.time() - guard.stat().st_mtime
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if age < STALE_GUARD_SECONDS:
        return True
    helper = helper_client.service_socket()
    if helper:  # the guard belongs to root; the helper removes it once nobody owns it any more
        try:
            return helper_client.update_state(helper)["pending"]
        except helper_client.HelperError:
            return True
    states = update_job_states()
    if states.get("install") or states.get("offline") or file_is_locked(UPDATER_LOCK_FILE):
        return True
    logging.warning("removing abandoned update guard %s", guard)
    guard.unlink(missing_ok=True)
    return False


class Reservation:
    def __init__(self, locks: HeldLocks, undo: Callable[[], None]) -> None:
        self.locks, self._undo = locks, undo

    @property
    def descriptors(self) -> tuple[int, ...]:
        return tuple(self.locks.descriptors)

    def release(self) -> None:
        if self._undo is not None:
            undo, self._undo = self._undo, None
            # File locks first, in-memory state second: whoever sees the in-memory state cleared can
            # immediately take the locks (other processes, e.g. the updater). In the short window in
            # between, this service itself still refuses - the conservative direction.
            self.locks.release()
            undo()


def _system_refusal(server: Any) -> str:
    if power_requested(server):
        return "AKTION WÄHREND EINER SYSTEMAKTION NICHT ZULÄSSIG"
    if update_guard_active(server):
        return "AKTION WÄHREND EINER UPDATE-INSTALLATION GESPERRT"
    return ""


def reserve_scan(server: Any, path: str, case_number: str) -> tuple[Reservation | None, str]:
    """A disk that the root helper examines is locked by the helper itself, for as long as its units live."""
    by_helper = bool(helper_client.service_socket()) and path.startswith("/dev/")
    busy = "Dieser Datenträger wird bereits gesichtet oder der Fall wird gerade entfernt."
    with ACTIVE_DEVICES_LOCK:
        refusal = _system_refusal(server)
        if refusal:
            return None, refusal
        if path in QUARANTINED_DEVICES:
            return None, "Datenträger ist nach einem Zeitlimit gesperrt. Medium abziehen und neu verbinden."
        locks = _locks(server)
        if not locks.acquire(ACTIVITY_LOCK, shared=True):
            return None, "AKTION WÄHREND EINER SYSTEMAKTION ODER EINES UPDATES GESPERRT"
        if not ((by_helper or locks.acquire(device_lock_name(path), shared=False))
                and locks.acquire(case_lock_name(case_key(case_number)), shared=True)
                and claim_device(path, case_number)):
            locks.release()
            return None, busy
        return Reservation(locks, lambda: release_device(path)), ""


def reserve_eject(server: Any, path: str) -> tuple[Reservation | None, str]:
    with ACTIVE_DEVICES_LOCK:
        if power_requested(server):
            return None, "AKTION WÄHREND EINER SYSTEMAKTION NICHT ZULÄSSIG"
        locks = _locks(server)
        if path in ACTIVE_DEVICES or path in EJECTING_DEVICES or not (
                locks.acquire(ACTIVITY_LOCK, shared=True) and locks.acquire(device_lock_name(path), shared=False)):
            locks.release()
            return None, "Scan läuft noch; Datenträger nicht abziehen."
        EJECTING_DEVICES.add(path)

        def undo() -> None:
            with ACTIVE_DEVICES_LOCK:
                EJECTING_DEVICES.discard(path)
        return Reservation(locks, undo), ""


def reserve_case_work(server: Any, case_number: str) -> tuple[Reservation | None, str]:
    key = case_key(case_number)
    with ACTIVE_DEVICES_LOCK:
        refusal = _system_refusal(server)
        if refusal:
            return None, refusal
        if key in DELETING_CASES:
            return None, "Dieser Fall wird gerade entfernt."
        locks = _locks(server)
        if not (locks.acquire(ACTIVITY_LOCK, shared=True) and locks.acquire(case_lock_name(key), shared=True)):
            locks.release()
            return None, "Dieser Fall oder das System ist gerade gesperrt."
        CASE_WORK[key] += 1

        def undo() -> None:
            with ACTIVE_DEVICES_LOCK:
                CASE_WORK[key] -= 1
                if CASE_WORK[key] <= 0:
                    del CASE_WORK[key]
        return Reservation(locks, undo), ""


def exclusive_refusal(server: Any, *, power: bool) -> str:
    """Why an update installation or a power action must not start now.

    Must be called under ACTIVE_DEVICES_LOCK, together with claiming the action.
    """
    if power_requested(server):
        return "SYSTEMAKTION WURDE BEREITS ANGEFORDERT" if power else "AKTION WÄHREND EINER SYSTEMAKTION NICHT ZULÄSSIG"
    if active_device_paths():
        return "SYSTEMAKTION WÄHREND EINES SCANS GESPERRT" if power else "UPDATE WÄHREND EINES SCANS GESPERRT"
    if active_case_session():
        return "FALL ZUERST BEENDEN" if power else "FALL ZUERST BEENDEN, DANN UPDATE INSTALLIEREN"
    if EJECTING_DEVICES or CASE_WORK or DELETING_CASES:
        return "AKTION WÄHREND LAUFENDER FALL- ODER DATENTRÄGERARBEIT GESPERRT"
    if update_guard_active(server):
        return ("SYSTEMAKTION WÄHREND EINES UPDATES GESPERRT" if power
                else "EINE UPDATE-INSTALLATION WURDE BEREITS ANGEFORDERT")
    jobs = update_job_states()
    if jobs.get("unknown"):
        return NO_HELPER
    if (any(jobs.values()) if power else jobs.get("install") or jobs.get("offline") or jobs.get("check")):
        return "SYSTEMAKTION WÄHREND EINES UPDATES GESPERRT" if power else "EINE UPDATE-AKTION LÄUFT BEREITS"
    with _locks(server) as locks:
        # Fails while any scan worker lives, even one that outlived an earlier web service.
        if not locks.acquire(ACTIVITY_LOCK, shared=False):
            return "SYSTEMAKTION WÄHREND EINES SCANS GESPERRT" if power else "UPDATE WÄHREND EINES SCANS GESPERRT"
    return ""


def claim_update_guard(server: Any) -> str:
    """Atomically reserve the system for an update installation."""
    with ACTIVE_DEVICES_LOCK:
        refusal = exclusive_refusal(server, power=False)
        if refusal:
            return refusal
        if helper_client.service_socket():
            # Reserved in this process only; the helper writes the guard file when it starts the updater.
            OWNED_GUARDS.add(str(server.update_guard_file))
            return ""
        server.update_guard_file.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        try:
            os.close(os.open(server.update_guard_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            return "EINE UPDATE-INSTALLATION WURDE BEREITS ANGEFORDERT"
        OWNED_GUARDS.add(str(server.update_guard_file))
    return ""


def give_up_update_guard(server: Any) -> None:
    """The updater was not started. With the helper, there is no guard file of this process."""
    if not helper_client.service_socket():
        server.update_guard_file.unlink(missing_ok=True)


def cancel_scan(path: str) -> bool:
    with ACTIVE_DEVICES_LOCK:
        process = SCAN_PROCESSES.get(path)
        if process is None or process.poll() is not None:
            return False
        CANCELLED_SCANS.add(path)

    def stop() -> None:
        if isinstance(process, helper_client.ScanJob):
            process.cancel()
            return
        for sig, grace in ((signal.SIGTERM, 3.0), (signal.SIGKILL, 0.0)):
            if process.poll() is not None:
                return
            try:
                os.killpg(process.pid, sig)
            except (ProcessLookupError, PermissionError):
                return
            deadline = time.monotonic() + grace
            while time.monotonic() < deadline and process.poll() is None:
                time.sleep(0.05)

    threading.Thread(target=stop, daemon=True).start()
    return True


def record_failure(server: Any, *args: Any, **kwargs: Any) -> None:
    """Audit a failed sighting. A full or failing local disk must not hide the answer."""
    try:
        server.case_store.record_scan_failure(*args, **kwargs)
    except (OSError, sqlite3.Error):
        logging.exception("failed sighting could not be audited; the reservation remains in the register")


def recover_sighting(server: Any, case_number: str, sighting_number: str, operator: str, result_dir: Path,
                     reason: str, *, audit_failure: bool = False) -> tuple[dict[str, Any] | None, str]:
    """Reconstruct and register one interrupted sighting; return (record, status).

    ``audit_failure`` records unusable results; a running scan request does that itself.
    """
    registered = server.case_store.registered_media(case_number, result_dir.name)
    if registered is not None:
        # A registered snapshot is never rewritten, even if later steps (exports) failed.
        discard_work_files(result_dir)
        return server.case_store.media_detail(registered), "registered"
    try:
        # A separate process keeps memory use of large reconstructions out of the web service.
        run_isolated_scan({"scan_kind": "recover", "result_dir": str(result_dir), "reason": reason},
                          timeout_seconds=server.recovery_timeout_seconds,
                          command_timeout_seconds=server.command_timeout_seconds)
        record = recovery.register(server.case_store, result_dir)
    except ScanProcessError as exc:
        status = getattr(exc, "recovery_status", None) or "failed"
        logging.warning("recovery of %s: %s (%s)", result_dir, status, exc)
        if audit_failure and status in {"empty", "refused", "damaged"}:
            record_failure(
                server, case_number, sighting_number, operator, "", recovery.OUTCOMES[status],
                details={"scan_status": "unknown" if status == "damaged" else "failed",
                         "recovery_status": status, "interruption_reason": reason})
        return None, status
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        logging.exception("recovered sighting could not be registered: %s", result_dir)
        return None, f"failed: {exc}"[:200]
    diag.event("SCAN", f"Teilinventar wiederhergestellt: {sighting_number}", {
        "case": case_number, "reason": reason,
        "files": record.get("summary", {}).get("file_count"),
    }, level="warning")
    return record, "recovered"


def take_over_pending_jobs(server: Any) -> int:
    """Fetch what scan jobs left behind when this service was interrupted; return how many have to be retried."""
    helper = helper_client.service_socket()
    if not helper:
        return 0
    retry = 0
    for marker in helper_client.pending_markers(server.case_store.root):
        case_number, sighting_number = marker.parents[3].name, marker.parents[1].name
        with ACTIVE_DEVICES_LOCK:
            if (case_key(case_number), sighting_number) in ACTIVE_SIGHTINGS:
                continue
        job = helper_client.read_marker(marker)
        if not job:
            logging.error("unreadable job marker removed: %s", marker)
            marker.unlink(missing_ok=True)
            continue
        reservation, _refusal = reserve_case_work(server, case_number)
        if reservation is None:
            retry += 1
            continue
        try:
            if helper_client.finish(helper, job, marker.parent, 0) is None:
                record_failure(server, case_number, sighting_number, "", "", recovery.OUTCOMES["empty"],
                               details={"scan_status": "failed", "recovery_status": "empty",
                                        "interruption_reason": "service_restart"})
        except helper_client.RefusedResult as exc:
            logging.error("result of scan job %s refused: %s", job, exc)
            record_failure(server, case_number, sighting_number, "", "", f"Ergebnis der Sichtung abgelehnt: {exc}",
                           details={"scan_status": "failed"})
            helper_client.discard(helper, job, marker.parent)
        except Exception:
            logging.exception("scan job %s could not be taken over yet", job)
            retry += 1
        finally:
            reservation.release()
    return retry


def recover_pending_sightings(server: Any) -> int:
    """Handle all work inventories left behind; return how many have to be retried."""
    retry = take_over_pending_jobs(server)
    for result_dir in recovery.pending(server.case_store.root):
        case_number, sighting_number = result_dir.parents[3].name, result_dir.parents[1].name
        with ACTIVE_DEVICES_LOCK:
            if (case_key(case_number), sighting_number) in ACTIVE_SIGHTINGS:
                continue  # its own scan request handles it
        reservation, _refusal = reserve_case_work(server, case_number)
        if reservation is None:
            retry += 1
            continue
        try:
            if server.case_store.case_detail(case_number) is None:
                continue
            lock = ScanLock(result_dir)
            if not lock.acquire():
                retry += 1  # its worker is still alive
                continue
            lock.release()
            recover_sighting(server, case_number, sighting_number, "", result_dir, "service_restart",
                             audit_failure=True)
        except Exception:
            logging.exception("recovery failed for %s", result_dir)
        finally:
            reservation.release()
    return retry


def recovery_loop(server: Any, pause: float = 60.0) -> None:
    while recover_pending_sightings(server):
        time.sleep(pause)


def active_case_session() -> dict[str, str] | None:
    with CASE_SESSION_LOCK:
        return dict(ACTIVE_CASE_SESSION) if ACTIVE_CASE_SESSION else None


def set_active_case_session(case_number: str, operator: str) -> None:
    global ACTIVE_CASE_SESSION
    with CASE_SESSION_LOCK:
        ACTIVE_CASE_SESSION = {"case_number": case_number, "operator": operator}


def clear_active_case_session() -> None:
    global ACTIVE_CASE_SESSION
    with CASE_SESSION_LOCK:
        ACTIVE_CASE_SESSION = None


def read_update_status() -> dict[str, str]:
    """Read the root-only updater result without evaluating its shell syntax."""
    helper = helper_client.service_socket()
    state_file = Path(os.environ.get(
        "FORENSIC_TRIAGE_UPDATE_STATE_FILE", "/var/lib/forensic-triage/update-status.env",
    ))
    default = {
        "state": "unknown", "message": "UPDATE NOCH NICHT GEPRÜFT",
        "available_version": "", "current_version": __version__, "updated_at": "",
    }
    try:
        text = ((helper_client.last_update_state(helper) or {}).get("status", "") if helper
                else state_file.read_text(encoding="utf-8"))
        for line in text.splitlines():
            if "=" not in line:
                continue
            parsed = shlex.split(line, comments=False, posix=True)
            if len(parsed) != 1 or "=" not in parsed[0]:
                continue
            key, value = parsed[0].split("=", 1)
            mapped = {
                "STATE": "state", "MESSAGE": "message", "AVAILABLE_VERSION": "available_version",
                "CURRENT_VERSION": "current_version", "UPDATED_AT": "updated_at",
            }.get(key)
            if mapped:
                if mapped == "current_version" and not value:
                    continue
                default[mapped] = value
    except (OSError, ValueError):
        pass
    signature = f"{default['state']}:{default.get('available_version', '')}"
    diag.change(
        "update.status", "UPDATE", f"Update-Status: {default['state']}",
        {"state": default["state"], "available_version": default.get("available_version", "")},
        signature=signature,
    )
    return default


def refusal_status(exc: Exception, other: HTTPStatus = HTTPStatus.SERVICE_UNAVAILABLE) -> HTTPStatus:
    """409 if the root helper found a conflicting action, otherwise *other*."""
    return HTTPStatus.CONFLICT if getattr(exc, "code", "") in helper_client.CONFLICTS else other


def update_job_states() -> dict[str, bool]:
    """Return whether a deliberate update worker is currently active."""
    helper = helper_client.service_socket()
    if helper:
        # Without an answer everything counts as running, so nothing conflicting is started.
        unknown = {"check": True, "install": True, "offline": True}
        try:
            return {**unknown, **helper_client.update_state(helper)["jobs"]}
        except helper_client.HelperError:
            return {**unknown, "unknown": True}
    states: dict[str, bool] = {}
    for action in ("check", "install", "offline"):
        try:
            completed = privileged.update_unit_state(action)
            # A running oneshot unit reports "activating", which is-active counts as inactive.
            states[action] = (completed.returncode == 0
                              or str(getattr(completed, "stdout", "") or "").strip() in {"activating", "reloading"})
        except (OSError, subprocess.SubprocessError):
            states[action] = False
    return states


def latest_result(results_root: Path) -> dict[str, Any] | None:
    """Load the newest complete result set, if one exists."""
    candidates = sorted(
        (path for path in results_root.iterdir() if path.is_dir()),
        reverse=True,
    ) if results_root.exists() else []
    for result_dir in candidates:
        summary_path = result_dir / "summary.json"
        hits_path = result_dir / "hits.json"
        if summary_path.is_file() and hits_path.is_file():
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            hits_data = json.loads(hits_path.read_text(encoding="utf-8"))
            return {
                "id": result_dir.name,
                "summary": summary,
                "hits": {
                    word: int(details.get("count", 0))
                    for word, details in hits_data.get("by_keyword", {}).items()
                },
            }
    return None


class TriageHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(
        self,
        address: tuple[str, int],
        web_root: Path,
        results_root: Path,
        profile_path: Path,
        casefiles_root: Path,
        scan_timeout_seconds: float,
        command_timeout_seconds: float,
    ) -> None:
        super().__init__(address, TriageHandler)
        self.web_root = web_root
        self.results_root = results_root
        self.settings_root = Path(os.environ.get("FORENSIC_TRIAGE_SETTINGS_ROOT", str(casefiles_root.parent / "settings")))
        # The updater before Alpha 44 cannot run the new migration helper. On
        # first start, therefore, prefer profiles from the newest prior release
        # before falling back to the original checkout and bundled defaults.
        configured_profile_dir = profile_path.parent.resolve()
        current_release_profile_dir = (PROJECT_ROOT / "profiles").resolve()
        releases_value = os.environ.get("FORENSIC_TRIAGE_RELEASES_ROOT", "").strip()
        if releases_value:
            releases_root = Path(releases_value)
            if releases_root.is_dir() and releases_root != Path("/"):
                release_profile_dirs = sorted(
                    (
                        path
                        for path in releases_root.glob("*/profiles")
                        if path.is_dir()
                        and path.resolve() not in {configured_profile_dir, current_release_profile_dir}
                    ),
                    key=lambda path: path.stat().st_mtime_ns,
                    reverse=True,
                )
                for release_profile_dir in release_profile_dirs:
                    candidate = release_profile_dir / profile_path.name
                    if candidate.is_file():
                        prepare_profiles(self.settings_root, candidate)
        original = casefiles_root.parent / "profiles" / profile_path.name
        if (original.is_file() and original.parent != profile_path.parent
                and configured_profile_dir == current_release_profile_dir):
            prepare_profiles(self.settings_root, original)
        self.profile_path = prepare_profiles(self.settings_root, profile_path)
        self.catalog_path = self.settings_root / "filetypes.json"
        if not self.catalog_path.exists():
            atomic_write(self.catalog_path, json.dumps(default_catalog(), ensure_ascii=False, indent=2).encode())
        self.iphone_rules_path = self.settings_root / "iphone-triage.json"
        self.crypto_rules_path = self.settings_root / "crypto-rules.json"
        seed_crypto_rules(self.crypto_rules_path, self.iphone_rules_path)
        self.settings_lock = threading.Lock()
        # Uploads have a spool of their own; the private update area is written by root only.
        self.offline_update_file = offline_package_path(os.environ.get("FORENSIC_TRIAGE_OFFLINE_UPDATE_FILE"))
        self.offline_update_max_bytes = _env_int(
            "FORENSIC_TRIAGE_OFFLINE_UPDATE_MAX_BYTES", 256 * 1024 * 1024,
        )
        self.update_guard_file = Path(os.environ.get(
            "FORENSIC_TRIAGE_UPDATE_GUARD_FILE", "/run/forensic-triage-update-requested",
        ))
        self.credential = Credential()
        self.sessions = SessionStore(
            idle_seconds=_env_float("FORENSIC_TRIAGE_SESSION_IDLE_SECONDS", 1800.0),
            absolute_seconds=_env_float("FORENSIC_TRIAGE_SESSION_MAX_SECONDS", 12 * 3600.0),
        )
        self.login_throttle = LoginThrottle()
        # scrypt needs 16 MB per attempt; never run more than two at once.
        self.login_slots = threading.BoundedSemaphore(2)
        self.recovery_timeout_seconds = _env_float("FORENSIC_TRIAGE_RECOVERY_TIMEOUT_SECONDS", 900.0)
        self.case_store = CaseStore(casefiles_root)
        self.scan_timeout_seconds = scan_timeout_seconds
        self.command_timeout_seconds = command_timeout_seconds


class TriageHandler(BaseHTTPRequestHandler):
    server: TriageHTTPServer
    timeout = 60  # a silent connection must not occupy a thread for ever

    def log_message(self, format: str, *args: object) -> None:
        # Plain request lines are deliberately excluded from the diagnostics
        # console (diag_silent): they would flood the bounded ring buffer.
        logging.info("web %s", format % args, extra={"diag_silent": True})

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")

    def _json(self, status: HTTPStatus, payload: dict[str, Any], headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _asset(self, filename: str, content_type: str) -> None:
        path = self.server.web_root / filename
        if not path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        body = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _case_zip(self, case_number: str) -> None:
        detail = self.server.case_store.case_detail(case_number)
        if detail is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "Fallakte nicht gefunden."})
            return
        safe_case = str(detail["case"]["case_number"])
        # Built on local disk, never completely in memory; incomplete files are removed.
        with self.server.case_store.case_zip(safe_case) as archive:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f'attachment; filename="TRIAGE-{safe_case}.zip"')
            self.send_header("Content-Length", str(archive.stat().st_size))
            self.send_header("Cache-Control", "no-store")
            self._security_headers()
            self.end_headers()
            with archive.open("rb") as stream:
                shutil.copyfileobj(stream, self.wfile, 1024 * 1024)

    def _case_pdf(self, case_number: str) -> None:
        detail = self.server.case_store.case_detail(case_number)
        if detail is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "Fallakte nicht gefunden."})
            return
        safe_case = str(detail["case"]["case_number"])
        self.server.case_store.refresh_exports(safe_case)
        report_path = self.server.case_store.case_path(safe_case) / "case-report.pdf"
        body = report_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", f'attachment; filename="TRIAGE-{safe_case}-BERICHT.pdf"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _metadata_request(self, route: str, *, mutation=False):
        import re
        match = re.fullmatch(r"/api/cases/([A-Za-z0-9][A-Za-z0-9_.-]{0,79})/media/([1-9][0-9]*)/period-evaluations", route)
        detail = re.fullmatch(r"/api/media/([1-9][0-9]*)/analysis", route)
        if route != "/api/evaluation-context" and not match and not detail:
            return False
        # Host/Origin, session, Content-Type and CSRF were already enforced by _guard.
        try:
            if route == "/api/evaluation-context" and not mutation:
                self._json(HTTPStatus.OK, {"csrf_token": self._session.csrf if self._session else "",
                    "date_policy": {"early_year": 1900, "future_year": date.today().year + 1},
                    "timezones": sorted(available_timezones())})
            elif match and mutation:
                payload = self._read_payload()
                expected = {"operator", "date_from", "date_to", "timezone", "date_warning_acknowledged"}
                if set(payload) - expected:
                    raise ValueError("Unzulässige Auswertungsfelder; keine lokalen Pfade erlaubt.")
                reservation, refusal = reserve_case_work(self.server, match[1])
                if reservation is None:
                    self._json(HTTPStatus.CONFLICT, {"error": refusal})
                    return True
                try:
                    result = self.server.case_store.create_period_evaluation(match[1], int(match[2]),
                        payload.get("operator"), payload.get("date_from"), payload.get("date_to"), payload.get("timezone"),
                        date_warning_acknowledged=payload.get("date_warning_acknowledged") is True)
                finally:
                    reservation.release()
                self._json(HTTPStatus.CREATED, result)
            elif match:
                self._json(HTTPStatus.OK, {"evaluations": self.server.case_store.list_period_evaluations(int(match[2]), match[1])})
            elif detail and not mutation:
                query = parse_qs(urlsplit(self.path).query)
                self._json(HTTPStatus.OK, self.server.case_store.period_analysis(int(detail[1]), query.get("evaluation_id", [""])[0]))
            else:
                self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "Methode nicht zulässig."})
        except KeyError:
            self._json(HTTPStatus.NOT_FOUND, {"error": "Fall, Sichtung oder Auswertung nicht gefunden."})
        except (ValueError, json.JSONDecodeError, RecursionError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except (OSError, sqlite3.DatabaseError):
            self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Metadatenauswertung nicht verfügbar; Quelle oder Ablage prüfen."})
        return True

    # ------------------------------------------------------------------
    # Central access control (Alpha 87): runs before any route logic.
    # ------------------------------------------------------------------
    _session = None
    _session_token = None

    def _client_key(self) -> str:
        peer = str(self.client_address[0]) if self.client_address else ""
        if peer in {"127.0.0.1", "::1"}:
            forwarded = (self.headers.get("X-Real-IP") or "").strip()
            if forwarded and len(forwarded) <= 64:
                return forwarded  # only trusted from the local nginx reverse proxy
        return peer

    def _cookie_token(self) -> str | None:
        # Only our own cookie is parsed: a malformed foreign cookie of the same
        # host must not make the browser's whole header unreadable.
        for part in str(self.headers.get("Cookie") or "").split(";"):
            name, separator, value = part.strip().partition("=")
            if separator and name == SESSION_COOKIE:
                return value.strip().strip('"') or None
        return None

    def _deny(self, status: HTTPStatus, message: str, **extra: Any) -> bool:
        self.close_connection = True
        self._json(status, {"error": message, **extra})
        return False

    def _guard(self, method: str) -> bool:
        route = urlsplit(self.path).path
        self._session = None
        self._session_token = None
        try:
            validate_host_and_origin(self.headers)
        except ValueError as exc:
            return self._deny(HTTPStatus.FORBIDDEN, str(exc))
        if "Transfer-Encoding" in self.headers:
            return self._deny(HTTPStatus.LENGTH_REQUIRED, "Anfrage benötigt eine feste Content-Length.")
        if not route.startswith("/api/"):
            return True  # static UI assets only; they contain no case data
        if method == "GET" and route == "/api/auth/status":
            return True
        if method == "POST" and route == "/api/auth/login":
            try:
                validate_content_type(self.headers, JSON)
            except ValueError as exc:
                return self._deny(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
            return True
        token = self._cookie_token()
        # Only requests made while a person is operating the dashboard extend the
        # session; the automatic status polling must not keep it open forever.
        session, state = self.server.sessions.get(token, touch=self.headers.get("X-Triage-Activity") == "1")
        if session is not None and session.meta.get("credential") != self.server.credential.fingerprint():
            self.server.sessions.revoke(token)  # the passphrase was changed on the device
            session, state = None, "expired"
        if session is None:
            message = ("Sitzung abgelaufen. Bitte erneut entsperren." if state == "expired"
                       else "TRIAGE//BOX ist gesperrt. Bitte entsperren.")
            return self._deny(HTTPStatus.UNAUTHORIZED, message, auth_required=True, auth_state=state)
        self._session = session
        self._session_token = token
        if method in {"POST", "DELETE"}:
            expected = OCTET_STREAM if route == "/api/updates/offline" else JSON
            try:
                validate_content_type(self.headers, expected)
            except ValueError as exc:
                return self._deny(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, str(exc))
            try:
                validate_csrf(self.headers, session.csrf)
            except ValueError as exc:
                return self._deny(HTTPStatus.FORBIDDEN, str(exc), csrf_required=True)
        return True

    def _session_cookie(self, token: str, max_age: int) -> str:
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" and self._client_key() != self.client_address[0] else ""
        return f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"

    def _get_auth_status(self) -> None:
        token = self._cookie_token()
        session, state = self.server.sessions.get(token, touch=False)
        if session is not None and session.meta.get("credential") != self.server.credential.fingerprint():
            self.server.sessions.revoke(token)
            session, state = None, "expired"
        payload: dict[str, Any] = {"configured": self.server.credential.configured(),
                                   "authenticated": session is not None, "state": state}
        if session is not None:
            payload.update(csrf_token=session.csrf, expires_in=self.server.sessions.remaining(session))
        self._json(HTTPStatus.OK, payload)

    def _post_login(self) -> None:
        client = self._client_key()
        wait = self.server.login_throttle.retry_after(client)
        if wait:
            self._json(HTTPStatus.TOO_MANY_REQUESTS,
                       {"error": f"Zu viele Fehlversuche. Erneut versuchen in {wait} s.", "retry_after": wait},
                       {"Retry-After": str(wait)})
            return
        try:
            payload = self._read_payload(max_bytes=4096, allowed={"passphrase"})
        except (ValueError, json.JSONDecodeError, RecursionError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        if not self.server.credential.configured():
            self.server.credential.verify("")  # uniform timing
            self._json(HTTPStatus.SERVICE_UNAVAILABLE, {
                "error": "Web-Entsperrung ist nicht eingerichtet. Am Gerät "
                         "'sudo /opt/triagebox-current/.venv/bin/forensic-triage-web-passphrase' ausführen.",
                "configured": False})
            return
        # Check, derivation and booking of one attempt are atomic per client.
        if not self.server.login_throttle.begin(client):
            self._json(HTTPStatus.TOO_MANY_REQUESTS,
                       {"error": "Ein Entsperrversuch läuft bereits. Erneut versuchen.", "retry_after": 1},
                       {"Retry-After": "1"})
            return
        try:
            wait = self.server.login_throttle.retry_after(client)
            if wait or not self.server.login_slots.acquire(timeout=10):
                self._json(HTTPStatus.TOO_MANY_REQUESTS,
                           {"error": "Zu viele Entsperrversuche. Erneut versuchen.", "retry_after": wait or 1},
                           {"Retry-After": str(wait or 1)})
                return
            try:
                fingerprint = self.server.credential.fingerprint()
                accepted = self.server.credential.verify(payload.get("passphrase"))
            finally:
                self.server.login_slots.release()
            if not accepted:
                delay = self.server.login_throttle.failure(client)
                diag.event("SYSTEM", "Web-Entsperrung fehlgeschlagen", {"client": client}, level="warning")
                self._json(HTTPStatus.UNAUTHORIZED, {"error": "Entsperrung fehlgeschlagen.", "retry_after": delay},
                           {"Retry-After": str(delay)} if delay else None)
                return
            self.server.login_throttle.success(client)
        finally:
            self.server.login_throttle.end(client)
        token, session = self.server.sessions.create(client)
        session.meta["credential"] = fingerprint
        diag.event("SYSTEM", "Web-Oberfläche entsperrt", {"client": client})
        self._json(HTTPStatus.OK, {"authenticated": True, "csrf_token": session.csrf,
                                   "expires_in": self.server.sessions.remaining(session)},
                   {"Set-Cookie": self._session_cookie(token, int(self.server.sessions.absolute_seconds))})

    def _post_logout(self) -> None:
        try:
            self._read_payload()
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self.server.sessions.revoke(self._session_token)
        diag.event("SYSTEM", "Web-Oberfläche gesperrt", {"client": self._client_key()})
        self._json(HTTPStatus.OK, {"authenticated": False}, {"Set-Cookie": self._session_cookie("", 0)})

    def do_GET(self) -> None:  # noqa: N802
        if not self._guard("GET"):
            return
        route = urlsplit(self.path).path
        if route == "/api/auth/status":
            self._get_auth_status()
            return
        if self._metadata_request(route):
            return
        if route == "/api/status":
            try:
                devices, device_error, _ = cached_media_discovery()
                iphones, iphone_error = cached_iphone_discovery()
                androids, android_error = cached_android_discovery()
                devices = [*devices, *iphones, *androids]
                if not device_error:
                    clear_absent_quarantines(devices)
                log_device_changes(devices)
                latest = self.server.case_store.latest_media() or latest_result(self.server.results_root)
                self._json(HTTPStatus.OK, {
                    "devices": devices,
                    "device_error": device_error,
                    "iphone_error": iphone_error,
                    "android_error": android_error,
                    "latest": latest,
                    "cases": self.server.case_store.list_cases(),
                    "active_devices": active_device_paths(),
                    "saving_devices": saving_device_paths(),
                    "quarantined_devices": quarantined_device_paths(),
                    "scan_running": bool(active_device_paths()),
                    "active_case": active_case_session(),
                    "update": read_update_status(),
                    "power": read_power_status(),
                })
            except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Systemstatus nicht verfügbar: {exc}"})
            return
        if route == "/api/cases":
            self._json(HTTPStatus.OK, {"cases": self.server.case_store.list_cases()})
            return
        if route == "/api/profiles":
            try:
                self._json(HTTPStatus.OK, {"profiles": list_profiles(self.server.profile_path.parent)})
            except (OSError, ValueError) as exc:
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Profile nicht verfügbar: {exc}"})
            return
        if route == "/api/settings/filetypes":
            try:
                with self.server.settings_lock:
                    catalog = load_catalog(self.server.catalog_path)
                self._json(HTTPStatus.OK, {"catalog": catalog, "defaults": default_catalog()})
            except (OSError, ValueError) as exc:
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return
        if route == "/api/settings/crypto":
            try:
                with self.server.settings_lock:
                    rules = load_crypto_rules(self.server.crypto_rules_path)
                self._json(HTTPStatus.OK, {"rules": rules, "defaults": bundled_crypto_rules()})
            except (OSError, ValueError) as exc:
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return
        if route == "/api/updates":
            self._json(HTTPStatus.OK, {"update": read_update_status(), "jobs": update_job_states()})
            return
        if route == "/api/logs/recent":
            self._get_logs_recent()
            return
        if route == "/api/profile":
            try:
                profile_id = str(parse_qs(urlsplit(self.path).query).get("id", [self.server.profile_path.stem])[0])
                if not PROFILE_ID_PATTERN.fullmatch(profile_id):
                    raise ValueError("Ungültiges Profil.")
                profile = load_profile(self.server.profile_path.parent / f"{profile_id}.yaml")
                self._json(HTTPStatus.OK, {
                    "id": profile["id"],
                    "name": profile["name"],
                    "version": profile["version"],
                    "keywords": profile["keywords"],
                })
            except (OSError, ValueError) as exc:
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Profil nicht verfügbar: {exc}"})
            return
        report_match = re.fullmatch(r"/api/cases/([^/]+)/report\.pdf", route)
        if report_match:
            try:
                self._case_pdf(report_match.group(1))
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        export_match = re.fullmatch(r"/api/cases/([^/]+)/export\.zip", route)
        if export_match:
            try:
                self._case_zip(export_match.group(1))
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        if route.startswith("/api/cases/"):
            case_number = route.removeprefix("/api/cases/")
            try:
                result = self.server.case_store.case_detail(case_number)
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if result is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "Fallakte nicht gefunden."})
            else:
                self._json(HTTPStatus.OK, result)
            return
        inventory_match = re.fullmatch(r"/api/media/(\d+)/files", route)
        if inventory_match:
            query = parse_qs(urlsplit(self.path).query)
            if any(key in query for key in ("evaluation_id", "source_filter", "timestamp_filter", "hits_only", "originals_only", "analysis_view")) and self._session is None:
                return
            try:
                result = self.server.case_store.file_inventory(
                    int(inventory_match.group(1)),
                    str(query.get("q", [""])[0]),
                    int(query.get("limit", ["250"])[0]),
                    str(query.get("category", [""])[0]),
                    str(query.get("keyword", [""])[0]),
                    int(query.get("offset", ["0"])[0]),
                    exact_path=query.get("exact_path", [None])[0],
                    archive_status=str(query.get("archive_status", [""])[0]),
                    period_filter=str(query.get("period_filter", [""])[0]),
                    sort_by=str(query.get("sort_by", [""])[0]),
                    **{key: (query[key][0] == "1" if key in ("hits_only", "originals_only", "analysis_view") else query[key][0])
                       for key in ("evaluation_id", "source_filter", "timestamp_filter", "hits_only", "originals_only", "analysis_view") if key in query},
                )
                self._json(HTTPStatus.OK, result)
            except KeyError as exc:
                self._json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except (OSError, sqlite3.DatabaseError):
                self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Gespeichertes Dateiinventar nicht verfügbar."})
            return
        tree_match = re.fullmatch(r"/api/media/(\d+)/tree", route)
        if tree_match:
            query = parse_qs(urlsplit(self.path).query)
            try:
                result = self.server.case_store.directory_inventory(
                    int(tree_match.group(1)),
                    str(query.get("prefix", [""])[0]),
                    int(query.get("limit", ["300"])[0]),
                    int(query.get("offset", ["0"])[0]),
                )
                self._json(HTTPStatus.OK, result)
            except KeyError as exc:
                self._json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        container_match = re.fullmatch(r"/api/media/(\d+)/container", route)
        if container_match:
            query = parse_qs(urlsplit(self.path).query)
            try:
                result = self.server.case_store.container_inventory(
                    int(container_match.group(1)),
                    str(query.get("path", [""])[0]),
                    str(query.get("prefix", [""])[0]),
                    int(query.get("limit", ["300"])[0]),
                    int(query.get("offset", ["0"])[0]),
                )
                self._json(HTTPStatus.OK, result)
            except KeyError as exc:
                self._json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        media_match = re.fullmatch(r"/api/media/(\d+)", route)
        if media_match:
            result = self.server.case_store.media_detail(int(media_match.group(1)))
            if result is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "Medienakte nicht gefunden."})
            else:
                self._json(HTTPStatus.OK, result)
            return
        assets = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/styles.css": ("styles.css", "text/css; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
        }
        if route not in assets:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self._asset(*assets[route])

    def do_POST(self) -> None:  # noqa: N802
        if not self._guard("POST"):
            return
        route = urlsplit(self.path).path
        if route == "/api/auth/login":
            self._post_login()
            return
        if route == "/api/auth/logout":
            self._post_logout()
            return
        if self._metadata_request(route, mutation=True):
            return
        if route == "/api/logs/mode":
            self._post_logs_mode()
            return
        if route == "/api/settings/filetypes":
            self._post_filetypes()
            return
        if route == "/api/settings/crypto":
            self._post_crypto_rules()
            return
        if route == "/api/profiles":
            self._post_profile()
            return
        if route == "/api/cases/start":
            self._post_case_start()
            return
        if route == "/api/cases/stop":
            self._post_case_stop()
            return
        if route in {"/api/updates/check", "/api/updates/install"}:
            self._post_update(route.rsplit("/", 1)[-1])
            return
        if route == "/api/updates/offline":
            self._post_offline_update()
            return
        if route == "/api/system/power":
            self._post_power()
            return
        if route == "/api/scans":
            self._post_scan()
            return
        if route == "/api/scans/cancel":
            self._post_scan_cancel()
            return
        if route == "/api/devices/eject":
            self._post_eject()
            return
        if route == "/api/devices/refresh":
            self._post_device_refresh()
            return
        decision_match = re.fullmatch(r"/api/media/(\d+)/decision", route)
        if decision_match:
            self._post_decision(int(decision_match.group(1)))
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def _get_logs_recent(self) -> None:
        """Read-only structured diagnostics log from the in-memory ring."""
        try:
            query = parse_qs(urlsplit(self.path).query)
            since = _query_int(query, "since", minimum=0)
            limit = _query_int(query, "limit", default=200, minimum=1, maximum=diag.LOG_BUFFER_MAX)
            level = _query_choice(query, "level", diag.LEVEL_ORDER)
            category = _query_choice(query, "category", diag.CATEGORIES)
        except ValueError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        entries, latest = diag.recent(since=since, limit=limit, min_level=level, category=category)
        self._json(HTTPStatus.OK, {
            "entries": entries, "mode": diag.mode(), "count": len(entries), "latest": latest,
        })

    def _post_logs_mode(self) -> None:
        try:
            payload = self._read_payload()
        except (ValueError, json.JSONDecodeError):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Ungültige Anfrage."})
            return
        request_mode = str(payload.get("mode", "")).casefold()
        if request_mode not in diag.MODES:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Diagnosemodus darf nur 'normal' oder 'debug' sein."})
            return
        diag.set_mode(request_mode)
        diag.event(
            "SYSTEM", f"Diagnosemodus umgeschaltet: {request_mode.upper()}",
            level="info" if request_mode == "normal" else "warning",
        )
        self._json(HTTPStatus.OK, {"mode": diag.mode()})

    def _post_filetypes(self) -> None:
        try:
            payload = self._read_payload(max_bytes=65536)
            with self.server.settings_lock:
                catalog = save_catalog(self.server.catalog_path, payload.get("categories"), str(payload.get("base_sha256", "")))
            self._json(HTTPStatus.OK, {"catalog": catalog})
        except SettingsConflict as exc:
            self._json(HTTPStatus.CONFLICT, {"error": str(exc)})
        except (OSError, ValueError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _post_crypto_rules(self) -> None:
        try:
            payload = self._read_payload(max_bytes=786432)
            defaults = bundled_crypto_rules()
            default_ids = frozenset(
                rule["id"] for kind in ("app_rules", "file_rules", "backup_rules") for rule in defaults.get(kind, [])
            )
            with self.server.settings_lock:
                rules = save_crypto_rules(
                    self.server.crypto_rules_path, payload.get("rules"), str(payload.get("base_sha256", "")),
                    default_rule_ids=default_ids,
                )
            self._json(HTTPStatus.OK, {"rules": rules, "defaults": bundled_crypto_rules()})
        except SettingsConflict as exc:
            self._json(HTTPStatus.CONFLICT, {"error": str(exc)})
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _post_profile(self) -> None:
        try:
            payload = self._read_payload(max_bytes=65536)
            profile_id = payload.get("id")
            if profile_id is not None and not isinstance(profile_id, str):
                raise ValueError("Ungültiges Profil.")
            name = str(payload.get("name", ""))
            keywords = payload.get("keywords", [])
            if not isinstance(keywords, list):
                raise ValueError("Stichwörter müssen als Liste übergeben werden.")
            with self.server.settings_lock:
                profile = save_profile(self.server.profile_path.parent, profile_id, name, keywords)
            self._json(HTTPStatus.CREATED, {
                "profile": {
                    "id": profile["id"], "name": profile["name"],
                    "version": profile["version"], "keywords": profile["keywords"],
                },
                "profiles": list_profiles(self.server.profile_path.parent),
            })
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _post_case_start(self) -> None:
        if self.server.update_guard_file.exists():
            self.close_connection = True
            self._json(HTTPStatus.CONFLICT, {"error": "FALLSTART WÄHREND EINER UPDATE-INSTALLATION GESPERRT"})
            return
        try:
            payload = self._read_payload()
            case_number = str(payload.get("case_number", "")).strip()
            operator = str(payload.get("operator", "")).strip()
            date_from = payload.get("date_from")
            date_to = payload.get("date_to")
        except (ValueError, json.JSONDecodeError):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Ungültige Anfrage."})
            return
        if not EVIDENCE_PATTERN.fullmatch(case_number):
            self._json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Fallnummer: 1–80 Zeichen; erlaubt sind Buchstaben, Ziffern, Punkt, Minus und Unterstrich."},
            )
            return
        if not operator or not OPERATOR_PATTERN.fullmatch(operator):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Bearbeiterkürzel ist erforderlich."})
            return
        try:
            validate_period_submission(date_from, date_to, payload.get("date_warning_acknowledged") is True)
            with CASE_STATE_LOCK:  # start and removal of a case never interleave
                if case_deletion_running(case_number):
                    self._json(HTTPStatus.CONFLICT, {"error": "Dieser Fall wird gerade entfernt."})
                    return
                reservation, refusal = reserve_case_work(self.server, case_number)
                if reservation is None:
                    self._json(HTTPStatus.CONFLICT, {"error": refusal})
                    return
                try:
                    result = self.server.case_store.start_case(case_number, operator, date_from, date_to)
                    set_active_case_session(result["case"]["case_number"], operator)
                finally:
                    reservation.release()
            self._json(HTTPStatus.OK, result)
        except ValueError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _post_case_stop(self) -> None:
        try:
            self._read_payload()
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        with ACTIVE_DEVICES_LOCK:
            if active_device_paths():
                self._json(HTTPStatus.CONFLICT, {"error": "Ein Scan läuft noch."})
                return
            clear_active_case_session()
        self._json(HTTPStatus.OK, {"active_case": None})

    def _post_power(self) -> None:
        global POWER_ACTION_REQUESTED
        try:
            payload = self._read_payload()
        except (ValueError, json.JSONDecodeError, RecursionError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        action = str(payload.get("action", ""))
        if action not in {"reboot", "poweroff"}:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "UNGÜLTIGE SYSTEMAKTION"})
            return
        if payload.get("confirmation") != action:
            # The dashboard asks twice; a direct API call must confirm explicitly too.
            self._json(HTTPStatus.CONFLICT, {"error": "SYSTEMAKTION NICHT AUSDRÜCKLICH BESTÄTIGT"})
            return
        with ACTIVE_DEVICES_LOCK:
            refusal = exclusive_refusal(self.server, power=True)
            if not refusal:
                POWER_ACTION_REQUESTED = action
                if not helper_client.service_socket():  # the helper keeps the system locked by itself
                    marker = _power_marker(self.server)
                    marker.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    marker.write_text(action + "\n", encoding="utf-8")
        if refusal:
            self._json(HTTPStatus.CONFLICT, {"error": refusal})
            return
        try:
            # The transient root unit survives the web process and gives the
            # accepted response time to reach the browser before shutdown.
            privileged.schedule_power_action(action)
            logging.warning("operator requested system power action: %s", action)
            self._json(HTTPStatus.ACCEPTED, {"action": action, "scheduled_in_seconds": 3})
        except (OSError, subprocess.SubprocessError) as exc:
            with ACTIVE_DEVICES_LOCK:
                POWER_ACTION_REQUESTED = ""
                if not helper_client.service_socket():
                    _power_marker(self.server).unlink(missing_ok=True)
            self._json(refusal_status(exc), {"error": f"SYSTEMAKTION NICHT VERFÜGBAR: {exc}"})

    def _post_update(self, action: str) -> None:
        guard_claimed = False
        try:
            payload = self._read_payload()
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        if action == "install":
            if payload.get("confirmation") != "install":
                self._json(HTTPStatus.CONFLICT, {"error": "UPDATE-INSTALLATION NICHT AUSDRÜCKLICH BESTÄTIGT"})
                return
            try:
                refusal = claim_update_guard(self.server)
            except OSError as exc:
                self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": f"UPDATE-SPERRE NICHT VERFÜGBAR: {exc}"})
                return
            if refusal:
                self._json(HTTPStatus.CONFLICT, {"error": refusal})
                return
            guard_claimed = True
        else:
            with ACTIVE_DEVICES_LOCK:
                jobs = update_job_states()
                refusal = _system_refusal(self.server) or (NO_HELPER if jobs.get("unknown") else "") or (
                    "EINE UPDATE-AKTION LÄUFT BEREITS" if jobs.get("install") or jobs.get("offline") else "")
            if refusal:
                self._json(HTTPStatus.CONFLICT, {"error": refusal})
                return
        # Answered only after the reservation is settled.
        try:
            privileged.start_update_unit(action)
            diag.event(
                "UPDATE",
                "Update-Installation angefordert" if action == "install" else "Update-Prüfung angefordert",
                level="info" if action == "check" else "warning",
            )
            status, answer = HTTPStatus.ACCEPTED, {"update": read_update_status(), "action": action}
        except (OSError, subprocess.SubprocessError) as exc:
            if guard_claimed:
                give_up_update_guard(self.server)
            status, answer = refusal_status(exc), {"error": f"UPDATE-DIENST NICHT VERFÜGBAR: {exc}"}
        finally:
            if guard_claimed:
                OWNED_GUARDS.discard(str(self.server.update_guard_file))  # now held by the updater
        self._json(status, answer)

    def _post_offline_update(self) -> None:
        if self.headers.get("X-Triage-Confirm") != OFFLINE_UPDATE_CONFIRMATION:
            self.close_connection = True
            self._json(HTTPStatus.CONFLICT, {"error": "OFFLINE-UPDATE NICHT AUSDRÜCKLICH BESTÄTIGT"})
            return
        temporary: Path | None = None
        worker_started = False
        guard_claimed = False
        # Answered only after temporary files and the reservation are settled.
        status, answer = HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "OFFLINE-UPDATE FEHLGESCHLAGEN"}
        try:
            refusal = claim_update_guard(self.server)
            if refusal:
                self.close_connection = True
                self._json(HTTPStatus.CONFLICT, {"error": refusal})
                return
            guard_claimed = True
            length = self._content_length(self.server.offline_update_max_bytes)
            if not 1 <= length <= self.server.offline_update_max_bytes:
                self.close_connection = True
                maximum = self.server.offline_update_max_bytes // (1024 * 1024)
                raise ValueError(f"OFFLINE-PAKET IST LEER ODER GRÖSSER ALS {maximum} MB")
            target = self.server.offline_update_file
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor, name = tempfile.mkstemp(prefix=".offline-update-", dir=target.parent)
            temporary = Path(name)
            remaining = length
            with os.fdopen(descriptor, "wb") as stream:
                while remaining:
                    chunk = self.rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError("UPLOAD WURDE VORZEITIG UNTERBROCHEN")
                    stream.write(chunk)
                    remaining -= len(chunk)
                stream.flush()
                os.fsync(stream.fileno())
            with temporary.open("rb") as stream:
                signature = stream.read(4)
            if signature != b"PK\x03\x04":
                raise ValueError("DATEI IST KEIN TRIAGE//BOX-UPDATEPAKET")
            temporary.chmod(0o600)
            os.replace(temporary, target)
            temporary = None
            try:
                privileged.start_update_unit("offline")
            except (OSError, subprocess.SubprocessError):
                target.unlink(missing_ok=True)
                raise
            worker_started = True
            diag.event("UPDATE", "Offline-Update-Paket angenommen", level="warning")
            status, answer = HTTPStatus.ACCEPTED, {"update": read_update_status(), "action": "offline"}
        except ValueError as exc:
            status, answer = HTTPStatus.BAD_REQUEST, {"error": str(exc)}
        except (OSError, subprocess.SubprocessError) as exc:
            status, answer = refusal_status(exc), {"error": f"OFFLINE-UPDATE NICHT VERFÜGBAR: {exc}"}
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
            if guard_claimed:
                if not worker_started:
                    give_up_update_guard(self.server)
                OWNED_GUARDS.discard(str(self.server.update_guard_file))
        self._json(status, answer)

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._guard("DELETE"):
            return
        route = urlsplit(self.path).path
        case_match = re.fullmatch(r"/api/cases/([^/]+)", route)
        if not case_match:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        reserved = ""
        locks = _locks(self.server)
        try:
            payload = self._read_payload()
            case_number = case_match.group(1)
            if str(payload.get("confirmation", "")) != case_number:
                self._json(HTTPStatus.CONFLICT, {"error": "Fallentfernung wurde nicht eindeutig bestätigt."})
                return
            detail = self.server.case_store.case_detail(case_number)
            if detail is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "Fallakte nicht gefunden."})
                return
            canonical = str(detail["case"]["case_number"])
            with CASE_STATE_LOCK:
                active = active_case_session()
                if active and case_key(str(active.get("case_number", ""))) == case_key(canonical):
                    self._json(HTTPStatus.CONFLICT, {"error": "Aktiver Fall kann nicht entfernt werden. Fall zuerst beenden."})
                    return
                with ACTIVE_DEVICES_LOCK:
                    refusal = _system_refusal(self.server) or begin_case_deletion(canonical)
            if refusal:
                self._json(HTTPStatus.CONFLICT, {"error": refusal})
                return
            reserved = canonical
            if not locks.acquire(case_lock_name(case_key(canonical)), shared=False):
                self._json(HTTPStatus.CONFLICT, {"error": "Aktion während laufender Sichtung nicht zulässig."})
                return
            result = self.server.case_store.archive_case(canonical)
            self._json(HTTPStatus.OK, result)
        except KeyError as exc:
            self._json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        finally:
            locks.release()
            if reserved:
                end_case_deletion(reserved)

    def do_PUT(self) -> None:  # noqa: N802
        if self._guard("PUT"):
            self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "Methode nicht zulässig."})

    do_PATCH = do_PUT

    def _post_eject(self) -> None:
        try:
            payload = self._read_payload()
            path = str(payload.get("device_path", ""))
            device = next((item for item in discover_media_devices() if item.get("path") == path), None)
            if device is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "Datenträger ist nicht mehr online."})
                return
            if path in active_device_paths():
                self._json(HTTPStatus.CONFLICT, {"error": "Scan läuft noch; Datenträger nicht abziehen."})
                return
            if path in quarantined_device_paths():
                self._json(HTTPStatus.CONFLICT, {"error": "Datenträger reagierte nicht. Vor dem Auswerfen physisch trennen und erneut verbinden."})
                return
            if not _device_ejectable(device):
                self._json(HTTPStatus.CONFLICT, {"error": "Datenträger ist noch eingebunden oder nicht auswerfbar."})
                return
            reservation, refusal = reserve_eject(self.server, path)
            if reservation is None:
                self._json(HTTPStatus.CONFLICT, {"error": refusal})
                return
            try:
                privileged.flush_buffers()
                privileged.eject(path)
            finally:
                reservation.release()
            self._json(HTTPStatus.OK, {
                "device_path": path,
                "media_type": device.get("media_type", "usb"),
                "ejected": True,
            })
        except (OSError, subprocess.SubprocessError) as exc:
            self._json(refusal_status(exc, HTTPStatus.INTERNAL_SERVER_ERROR), {"error": f"Auswerfen fehlgeschlagen: {exc}"})
        except (json.JSONDecodeError, ValueError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _post_device_refresh(self) -> None:
        """Reactivate software-ejected USB media, then return fresh hardware state."""
        try:
            self._read_payload()
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        try:
            devices, device_error, paths = cached_media_discovery(reactivate=True)
            iphones, iphone_error = cached_iphone_discovery()
            androids, android_error = cached_android_discovery()
            devices = [*devices, *iphones, *androids]
            if not device_error:
                clear_absent_quarantines(devices)
            self._json(HTTPStatus.OK, {
                "devices": devices,
                "device_error": device_error,
                "iphone_error": iphone_error,
                "android_error": android_error,
                "reactivated": paths,
                "active_devices": active_device_paths(),
                "saving_devices": saving_device_paths(),
                "quarantined_devices": quarantined_device_paths(),
            })
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Datenträger konnten nicht aktualisiert werden: {exc}"})

    def _content_length(self, max_bytes: int) -> int:
        raw = self.headers.get("Content-Length")
        if raw is None or raw == "":
            return 0
        if not raw.isdigit() or len(raw) > 12:
            self.close_connection = True
            raise ValueError("Ungültige Content-Length.")
        length = int(raw)
        if length > max_bytes:
            self.close_connection = True
            raise ValueError("Anfrage ist zu groß.")
        return length

    def _read_payload(self, max_bytes: int = 8192, allowed: set[str] | None = None) -> dict[str, Any]:
        if content_type(self.headers) != JSON:
            self.close_connection = True
            raise ValueError("Anfrage benötigt Content-Type application/json.")
        length = self._content_length(max_bytes)
        payload = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(payload, dict):
            raise ValueError("Ungültige Anfrage.")
        fields = allowed if allowed is not None else self._allowed_fields()
        if fields is not None:
            unexpected = sorted(str(key) for key in payload if key not in fields)
            if unexpected:
                raise ValueError(f"Unzulässige Anfragefelder: {', '.join(unexpected)[:200]}")
        return payload

    def _allowed_fields(self) -> set[str] | None:
        route = urlsplit(self.path).path
        if self.command == "DELETE":
            return {"confirmation"}
        if re.fullmatch(r"/api/media/\d+/decision", route):
            return DECISION_FIELDS
        return JSON_ROUTE_FIELDS.get(route)

    def _post_scan_cancel(self) -> None:
        try:
            payload = self._read_payload()
        except (ValueError, json.JSONDecodeError, RecursionError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        path = str(payload.get("device_path", ""))
        if not cancel_scan(path):
            self._json(HTTPStatus.CONFLICT, {"error": "Für diesen Datenträger läuft keine abbrechbare Sichtung."})
            return
        diag.event("SCAN", "Sichtung wird abgebrochen", {"device": path}, level="warning")
        self._json(HTTPStatus.ACCEPTED, {"device_path": path, "cancelling": True})

    def _post_scan(self) -> None:
        if power_requested(self.server):
            self.close_connection = True
            self._json(HTTPStatus.CONFLICT, {"error": "AKTION WÄHREND EINER SYSTEMAKTION NICHT ZULÄSSIG"})
            return
        if update_guard_active(self.server):
            self.close_connection = True
            self._json(HTTPStatus.CONFLICT, {"error": "SCANSTART WÄHREND EINER UPDATE-INSTALLATION GESPERRT"})
            return
        try:
            payload = self._read_payload()
            case_number = str(payload.get("case_number", "")).strip()
            operator = str(payload.get("operator", "")).strip()
            device_path = str(payload.get("device_path", "")).strip()
            requested_keywords = payload.get("keywords")
            requested_profiles = payload.get("profiles")
            selected_identity = payload.get("expected_media_identity")
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": f"Ungültige Anfrage. {exc}"[:300]})
            return
        if not EVIDENCE_PATTERN.fullmatch(case_number):
            self._json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Fallnummer: 1–80 Zeichen; erlaubt sind Buchstaben, Ziffern, Punkt, Minus und Unterstrich."},
            )
            return
        if not OPERATOR_PATTERN.fullmatch(operator):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Ungültiges Bearbeiterkürzel."})
            return
        case_detail = self.server.case_store.case_detail(case_number)
        if case_detail is None:
            self._json(HTTPStatus.CONFLICT, {"error": "Fall muss zuerst gestartet werden."})
            return
        current_case = case_detail["case"]
        case_number = str(current_case["case_number"])  # never the caller's spelling
        case_period = {"date_from": current_case.get("date_from"), "date_to": current_case.get("date_to"),
                       "timezone": current_case.get("period_timezone"),
                       "timezone_source": current_case.get("period_timezone_source"),
                       "timezone_reproducible": current_case.get("period_timezone_reproducible")}
        if requested_profiles is None:
            profile_ids = [self.server.profile_path.stem]
        elif (
            not isinstance(requested_profiles, list)
            or not requested_profiles
            or len(requested_profiles) > 20
            or not all(isinstance(item, str) and PROFILE_ID_PATTERN.fullmatch(item) for item in requested_profiles)
            or len(requested_profiles) != len(set(requested_profiles))
        ):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Ungültige Sichtungsprofile."})
            return
        else:
            profile_ids = sorted(requested_profiles)
        try:
            loaded_profiles = [
                load_profile(self.server.profile_path.parent / f"{profile_id}.yaml")
                for profile_id in profile_ids
            ]
            configured_keywords = []
            seen_keywords: set[str] = set()
            for profile in loaded_profiles:
                for keyword in profile["keywords"]:
                    key = keyword.casefold()
                    if key not in seen_keywords:
                        configured_keywords.append(keyword)
                        seen_keywords.add(key)
        except (OSError, ValueError) as exc:
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Profil nicht verfügbar: {exc}"})
            return
        if requested_keywords is None:
            selected_keywords = configured_keywords
        elif (
            not isinstance(requested_keywords, list)
            or not all(isinstance(item, str) for item in requested_keywords)
            or len(requested_keywords) != len(set(requested_keywords))
            or any(item not in configured_keywords for item in requested_keywords)
        ):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "Ungültige Stichwortauswahl."})
            return
        else:
            selected_keywords = requested_keywords
        try:
            with self.server.settings_lock:
                filetype_catalog = load_catalog(self.server.catalog_path)
                crypto_rules = load_crypto_rules(self.server.crypto_rules_path)
            if device_path.startswith("iphone:"):
                devices, _iphone_error = cached_iphone_discovery()
            elif device_path.startswith("android:"):
                devices, _android_error = cached_android_discovery()
            else:
                devices = discover_media_devices()
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Datenträgerstatus nicht verfügbar: {exc}"})
            return
        device = next(
            (item for item in devices if item.get("path") == device_path and item.get("scan_supported")),
            None,
        )
        if device is None:
            self._json(HTTPStatus.CONFLICT, {"error": "Datenträger ist nicht mehr verfügbar oder nicht scanbereit."})
            return
        if device_path in quarantined_device_paths():
            self._json(
                HTTPStatus.CONFLICT,
                {"error": "Datenträger ist nach einem Zeitlimit gesperrt. Medium abziehen und neu verbinden."},
            )
            return
        expected_identity = None
        is_block = device.get("media_type") not in {"iphone", "android"}
        if is_block:
            # The operator chose a medium from a listing; that exact connection must still be present.
            if not isinstance(selected_identity, str) or selected_identity != device.get("media_identity"):
                self._json(HTTPStatus.CONFLICT, {"error": "Datenträgeridentität hat sich geändert. Medienliste neu laden und Medium erneut auswählen.",
                                                 "identity_changed": True})
                return
            try:
                expected_identity = identity_snapshot(Path(device_path))
            except (OSError, ValueError, SafetyError, subprocess.SubprocessError) as exc:
                self._json(HTTPStatus.CONFLICT, {"error": f"Datenträgeridentität nicht bestimmbar: {exc}"[:300]})
                return
            discovered = {"vendor": device.get("vendor", ""), "model": device.get("model", ""),
                          "size": int(device.get("size") or 0), "path": device.get("path")}
            if device.get("media_type") != "optical":
                discovered["serial"] = device.get("serial", "")
            drift = [key for key, value in discovered.items() if expected_identity.get(key) != value]
            instance = f"{expected_identity.get('boot_id')}:{expected_identity.get('diskseq')}"
            if device.get("kernel_instance") and device["kernel_instance"] != instance:
                drift.append("diskseq")  # reconnected between the listing and this snapshot
            if drift:
                self._json(HTTPStatus.CONFLICT, {"error": "Datenträgeridentität hat sich geändert. Medienliste neu laden.",
                                                 "identity_changed": True, "fields": drift})
                return
            if identity_strength(expected_identity)["level"] == "insufficient":
                self._json(HTTPStatus.CONFLICT, {"error": "Medienidentität nicht ausreichend bestimmbar. Keine Inhaltsanalyse durchgeführt."})
                return
        reservation, refusal = reserve_scan(self.server, device_path, case_number)
        if reservation is None:
            self._json(HTTPStatus.CONFLICT, {"error": refusal})
            return
        sighting_number = ""
        scan_started = time.monotonic()
        record = None

        def started(process: Any) -> None:
            with ACTIVE_DEVICES_LOCK:
                SCAN_PROCESSES[device_path] = process

        def interrupted(reason: str, error: str, details: dict[str, Any] | None = None) -> bool:
            """Answer with the stored partial inventory if there is one; else audit the failure."""
            nonlocal record
            if not sighting_number or record is not None:
                return False
            status = "none"
            for work_file in sorted(self.server.case_store.scan_root(case_number, sighting_number).glob(f"[!.]*/{WORK_NAME}")):
                with ACTIVE_DEVICES_LOCK:
                    SAVING_DEVICES.add(device_path)  # reported until the result is registered
                record, status = recover_sighting(self.server, case_number, sighting_number, operator,
                                                  work_file.parent, reason)
            with ACTIVE_DEVICES_LOCK:
                SAVING_DEVICES.discard(device_path)
            if status == "busy":  # a worker blocked in the kernel; retry once it is gone
                threading.Timer(60.0, recovery_loop, args=(self.server,)).start()
            if record is not None:
                record["cases"] = self.server.case_store.list_cases()
                self._json(HTTPStatus.CREATED, {**record, "interrupted": reason})
                return True
            record_failure(
                self.server, case_number, sighting_number, operator, device_path, error,
                details={**(details or {}), **({"recovery_status": status} if status != "none" else {})})
            return False

        try:
            diag.event("SCAN", f"Scan gestartet: {case_number} · {_device_label(device)}", {
                "device": device_path, "scan_kind": str(device.get("media_type") or "block"),
                "profiles": ",".join(profile_ids),
            })
            sighting_number = self.server.case_store.allocate_sighting_number(
                case_number, operator, device_path, device,
            )
            with ACTIVE_DEVICES_LOCK:
                ACTIVE_SIGHTINGS.add((case_key(case_number), sighting_number))
            result_dir = run_isolated_scan({
                "device": device_path,
                "scan_kind": device.get("media_type") if device.get("media_type") in {"iphone", "android"} else "block",
                "udid": device.get("udid", ""),
                "adb_serial": device.get("adb_serial", ""),
                "crypto_rules": crypto_rules,
                "profile_path": str(self.server.profile_path.parent / f"{profile_ids[0]}.yaml"),
                "evidence": sighting_number,
                "results_root": str(self.server.case_store.scan_root(case_number, sighting_number)),
                "mode": "fast",
                "keywords": selected_keywords,
                "filetype_catalog": filetype_catalog,
                "profile_sources": [{
                    "id": profile["id"], "name": profile["name"],
                    "version": profile["version"], "sha256": profile["sha256"],
                } for profile in loaded_profiles],
                "case_period": case_period,
                "expected_identity": expected_identity,
                "registration": {"case_number": case_number, "sighting_number": sighting_number,
                                 "operator": operator, "device": device, "is_block": is_block},
            }, timeout_seconds=self.server.scan_timeout_seconds,
                command_timeout_seconds=self.server.command_timeout_seconds,
                on_start=started, pass_fds=reservation.descriptors)
            record = self.server.case_store.record_scan(
                case_number, sighting_number, operator, device, result_dir,
                require_confirmed_identity=is_block,
            )
            discard_work_files(Path(result_dir))
            if record.get("summary", {}).get("scan_cleanup_failed") or record.get("summary", {}).get("scan_interrupted"):
                quarantine_device(device_path)
            period_detail = ""
            if record.get("summary", {}).get("period_evaluation") == "configured":
                period_detail = (f" · Zeitraum: {current_case['date_from']} → {current_case['date_to']} · "
                                 f"{record['summary'].get('period_file_count', 0)} / {record['summary'].get('file_count', 0)} Dateien")
            scan_status = record.get("summary", {}).get("scan_status", "unknown")
            scan_label = {"partial": "Sichtung unvollständig", "failed": "Sichtung fehlgeschlagen"}.get(scan_status, "Scan abgeschlossen")
            diag.event("SCAN", f"{scan_label}: {sighting_number} in {time.monotonic() - scan_started:.1f} s{period_detail}", {
                "case": case_number, "device": device_path, "scan_status": scan_status,
            }, level="warning" if scan_status in {"partial", "failed"} else "info")
            record["cases"] = self.server.case_store.list_cases()
            self._json(HTTPStatus.CREATED, record)
        except ScanIdentityError as exc:
            quarantine_device(device_path)
            diag.event("SCAN", f"Datenträgeridentität abgelehnt: {sighting_number or case_number}", {
                "case": case_number, "device": device_path, "kind": exc.kind, "stage": exc.stage,
            }, level="error")
            if sighting_number and record is None:
                record_failure(
                    self.server, case_number, sighting_number, operator, device_path, str(exc),
                    details={"failure_kind": exc.kind, "identity_stage": exc.stage,
                             "identity_mismatches": exc.mismatches,
                             "selected_identity": {key: device.get(key) for key in ("vendor", "model", "serial", "size", "path", "media_identity")},
                             "evidence_dir": exc.evidence_dir},
                )
            self._json(HTTPStatus.CONFLICT, {"error": str(exc), "identity_changed": exc.kind == "identity_mismatch",
                                             "quarantined": True})
        except ScanTimeoutError as exc:
            quarantine_device(device_path)
            logging.exception("scan request timed out", extra={"diag_silent": True})
            diag.event("SCAN", f"Scan-Zeitlimit: {sighting_number or case_number}", {
                "case": case_number, "device": device_path,
            }, level="error")
            reason = "cancelled" if device_path in CANCELLED_SCANS else "timeout"
            if not interrupted(reason, str(exc)):
                self._json(HTTPStatus.GATEWAY_TIMEOUT, {"error": str(exc), "timed_out": True})
        except Exception as exc:  # Scanner errors must reach the operator cleanly.
            logging.exception("scan request failed", extra={"diag_silent": True})
            diag.event("SCAN", f"Scan fehlgeschlagen: {sighting_number or case_number}", {
                "case": case_number, "device": device_path, "error": str(exc)[:200],
            }, level="error")
            cancelled = device_path in CANCELLED_SCANS
            reason = ("cancelled" if cancelled else
                      "storage_full" if any(text in str(exc).casefold() for text in ("disk is full", "no space left"))
                      else "worker_failed")
            if interrupted(reason, "Sichtung durch Bedienperson abgebrochen." if cancelled else str(exc)):
                return
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Die Sichtung konnte nicht vollständig abgeschlossen werden. Verbindung prüfen und Fallregister beachten.", "details": str(exc)[:1000]})
        finally:
            with ACTIVE_DEVICES_LOCK:
                ACTIVE_SIGHTINGS.discard((case_key(case_number), sighting_number))
                SCAN_PROCESSES.pop(device_path, None)
                CANCELLED_SCANS.discard(device_path)
                SAVING_DEVICES.discard(device_path)
            reservation.release()
            if sighting_number and (self.server.case_store.scan_root(case_number, sighting_number) / JOB_MARKER).exists():
                # The job did not end in time or its result did not fit; it is fetched later.
                threading.Timer(60.0, recovery_loop, args=(self.server,)).start()

    def _post_decision(self, media_id: int) -> None:
        try:
            payload = self._read_payload()
            record = self.server.case_store.record_decision(
                media_id,
                str(payload.get("decision", "")),
                str(payload["reason_code"]) if payload.get("reason_code") else None,
                str(payload.get("reason_note", "")),
                str(payload.get("operator", "")),
                str(payload.get("evidence_number", "")) or None,
                str(payload.get("specialist_name", "")) or None,
                quality_acknowledged=payload.get("quality_acknowledged") is True,
                quality_status=payload.get("quality_status"),
            )
            record["cases"] = self.server.case_store.list_cases()
            self._json(HTTPStatus.OK, record)
        except KeyError as exc:
            self._json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
        except (ValueError, json.JSONDecodeError, RecursionError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})


def serve(
    host: str, port: int, web_root: Path, results_root: Path, profile_path: Path,
    casefiles_root: Path, scan_timeout_seconds: float, command_timeout_seconds: float,
) -> None:
    if not web_root.is_dir():
        raise FileNotFoundError(f"web interface not found: {web_root}")
    diag.install()
    diag.event("SYSTEM", f"TRIAGE//BOX Weboberfläche bereit (v{__version__})", {"host": host, "port": port})
    server = TriageHTTPServer(
        (host, port), web_root, results_root, profile_path, casefiles_root,
        scan_timeout_seconds, command_timeout_seconds,
    )
    server.case_store.remove_abandoned_exports()
    threading.Thread(target=recovery_loop, args=(server,), daemon=True, name="triage-recovery").start()
    print(f"TRIAGE//BOX ready at http://{host}:{port}")
    server.serve_forever()


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="forensic-triage-web")
    result.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    result.add_argument("--host", default=os.environ.get("FORENSIC_TRIAGE_WEB_HOST", "127.0.0.1"))
    result.add_argument("--port", type=int, default=os.environ.get("FORENSIC_TRIAGE_WEB_PORT", "8787"))
    result.add_argument(
        "--web-root", type=Path,
        default=Path(os.environ.get("FORENSIC_TRIAGE_WEB_ROOT", DEFAULT_WEB_ROOT)),
    )
    result.add_argument(
        "--results", type=Path,
        default=Path(os.environ.get("FORENSIC_TRIAGE_RESULTS_ROOT", PROJECT_ROOT / "results")),
    )
    result.add_argument(
        "--casefiles", type=Path,
        default=Path(os.environ.get("FORENSIC_TRIAGE_CASEFILES_ROOT", PROJECT_ROOT / "casefiles")),
    )
    result.add_argument(
        "--profile", type=Path,
        default=Path(os.environ.get("FORENSIC_TRIAGE_PROFILE", PROJECT_ROOT / "profiles/default.yaml")),
    )
    result.add_argument(
        "--scan-timeout", type=float,
        default=float(os.environ.get("FORENSIC_TRIAGE_SCAN_TIMEOUT_SECONDS", "180")),
        help="maximum wall-clock seconds for one complete media scan",
    )
    result.add_argument(
        "--command-timeout", type=float,
        default=float(os.environ.get("FORENSIC_TRIAGE_COMMAND_TIMEOUT_SECONDS", "15")),
        help="maximum seconds for one external device command",
    )
    return result


def _refuse_unready_release() -> None:
    """Do not start a release whose required system migrations are missing (Alpha 90).

    An updater before generation 2 cannot run migrations; if it installed such a release
    anyway, the service exits here and that updater restores the previous release.
    """
    from .system_migrations import DEFAULT_STATE, readiness

    release_root = Path(__file__).resolve().parents[2]
    state = Path(os.environ.get("FORENSIC_TRIAGE_MIGRATION_STATE", str(DEFAULT_STATE)))
    try:
        ready, reason = readiness(release_root, state)
    except Exception as exc:  # an unreadable policy is a broken release, not a reason to run
        ready, reason = False, f"Release-Richtlinie unlesbar: {exc}"
    if not ready:
        import sys

        print(f"TRIAGE//BOX startet nicht: {reason}", file=sys.stderr, flush=True)
        raise SystemExit(78)


def main() -> None:
    args = parser().parse_args()
    if os.environ.get("FORENSIC_TRIAGE_PARSER_SANDBOX"):
        raise SystemExit("FORENSIC_TRIAGE_PARSER_SANDBOX ist ein reiner Testschalter; Dienststart verweigert.")
    if args.scan_timeout <= 0 or args.command_timeout <= 0:
        raise SystemExit("Zeitlimits müssen größer als null sein.")
    if helper_client.service_socket():
        # Installed service: the unit has checked the migrations already, with the rights that takes.
        if os.geteuid() == 0:
            raise SystemExit("Der Webdienst läuft nie als root; Dienstdatei der installierten Version prüfen.")
    else:
        _refuse_unready_release()
    serve(
        args.host, args.port, args.web_root, args.results, args.profile, args.casefiles,
        args.scan_timeout, args.command_timeout,
    )


if __name__ == "__main__":
    main()
