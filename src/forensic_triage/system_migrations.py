"""Versioned, declarative system migrations (updater generation 2, Alpha 90).

A migration is a JSON document in ``deploy/migrations/<id>.json`` of a *verified*
release. It never contains shell commands: every step is one operation from the fixed
vocabulary below, every name and path is checked against a strict pattern, and every
operation is idempotent (it first inspects the system and only changes what differs).

State is kept in one JSON file (default ``/var/lib/forensic-triage/system-migrations.json``)
that is replaced atomically after each state transition, so an interruption (power loss,
SIGKILL) is detected on the next run:

``pending`` → ``preparing`` (preconditions, backups) → ``running`` (one step at a time)
→ ``succeeded`` only after all verification steps passed. ``failed`` means the migration
stopped **before** it changed anything; ``recovery_required`` means it stopped after a
change that could not be undone and verified. ``recovery_required`` blocks every further
update until an operator has followed docs/system-migrations.md.

Operating-system changes are not fully transactional. The runner restores files it
replaced from its backups; created users, groups and directories are left in place and
listed in the history (they do not harm older releases, which ignore them).
"""

from __future__ import annotations

import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from .offline_update import _version_order
from .release_trust import POLICY_PATH, ReleaseTrustError, legacy_policy, load_policy


STATE_FORMAT = "triagebox-system-migrations-v1"
MIGRATION_FORMAT = "triagebox-system-migration-v1"
DEFAULT_STATE = Path("/var/lib/forensic-triage/system-migrations.json")
STATES = ("pending", "preparing", "running", "succeeded", "failed", "recovery_required")
ID_PATTERN = re.compile(r"\d{4}-[a-z0-9][a-z0-9-]{0,48}")
NAME_PATTERN = re.compile(r"triagebox-[a-z][a-z0-9-]{0,21}")
UNIT_PATTERN = re.compile(r"triagebox-[a-z][a-z0-9-]{0,40}(@)?\.(service|socket|timer)")
# Targets a migration may create or replace. Everything else is refused.
ALLOWED_DIRECTORY_PREFIXES = ("/var/lib/triagebox-", "/etc/forensic-triage/", "/var/lib/forensic-triage/")
ALLOWED_FILE_TARGETS = (
    re.compile(r"/etc/forensic-triage/[a-z0-9][a-z0-9.-]{0,60}\.(conf|json|env)"),
    re.compile(r"/etc/systemd/system/" + UNIT_PATTERN.pattern),
    re.compile(r"/etc/systemd/system/forensic-triage-[a-z-]{1,30}\.service\.d/[a-z0-9-]{1,40}\.conf"),
)
ALLOWED_COMMANDS = {"useradd", "groupadd", "systemctl", "7z", "7zz", "ssh-keygen", "nginx", "setpriv",
                    "systemd-run", "unshare", "mount", "blkid", "fls", "mmls", "fsstat"}
DEFAULT_RUNTIME_ROOT = "/opt/triagebox-current"
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
MAX_MIGRATION_BYTES = 64 * 1024


class MigrationError(RuntimeError):
    """A migration was refused or failed; ``changed`` tells whether the system was touched."""

    def __init__(self, message: str, changed: bool = False):
        super().__init__(message)
        self.changed = changed


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------- state file

def empty_state() -> dict[str, Any]:
    return {"format": STATE_FORMAT, "system_generation": 1, "migrations": {}, "events": []}


def load_state(path: Path) -> dict[str, Any]:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return empty_state()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 4 * 1024 * 1024:
        raise MigrationError("Migrationshistorie ist kein reguläres Objekt oder zu groß.")
    state = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(state, dict) or state.get("format") != STATE_FORMAT or \
            not isinstance(state.get("migrations"), dict):
        raise MigrationError("Migrationshistorie hat ein unbekanntes Format.")
    state.setdefault("events", [])
    return state


def save_state(path: Path, state: dict[str, Any]) -> None:
    """Replace the history atomically and durably (temporary file in the same directory)."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    state["events"] = state.get("events", [])[-200:]
    descriptor, temporary = tempfile.mkstemp(prefix=".system-migrations.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(state, stream, ensure_ascii=False, indent=1, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o640)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _event(state: dict[str, Any], migration: str, message: str) -> None:
    state["events"].append({"at": _now(), "migration": migration, "message": message[:300]})


def blocking_migrations(state: dict[str, Any]) -> list[str]:
    blocked = [key for key, value in state["migrations"].items() if value.get("state") == "recovery_required"]
    if state.get("blocked"):
        blocked.append(f"Updater: {state['blocked'].get('reason', '')}")
    return sorted(blocked)


# ---------------------------------------------------------------- validation

def _check_name(value: object) -> str:
    if not isinstance(value, str) or not NAME_PATTERN.fullmatch(value):
        raise MigrationError(f"Unzulässiger Benutzer- oder Gruppenname: {str(value)[:40]}")
    return value


def _check_mode(value: object) -> int:
    if type(value) is not int or value & ~0o2775 or value & 0o002:
        raise MigrationError("Unzulässige Dateirechte in der Migration.")
    return value


def _check_directory(value: object) -> str:
    if not isinstance(value, str) or not value.startswith(ALLOWED_DIRECTORY_PREFIXES) or \
            PurePosixPath(value).as_posix() != value or ".." in value.split("/") or len(value) > 120 or \
            not re.fullmatch(r"[/a-z0-9._-]+", value):
        raise MigrationError(f"Unzulässiges Zielverzeichnis: {str(value)[:80]}")
    return value


def _check_target(value: object) -> str:
    if not isinstance(value, str) or not any(pattern.fullmatch(value) for pattern in ALLOWED_FILE_TARGETS):
        raise MigrationError(f"Unzulässiges Dateiziel: {str(value)[:80]}")
    return value


def _check_source(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"deploy/migrations/files/[a-z0-9][a-z0-9._-]{0,60}", value):
        raise MigrationError(f"Unzulässige Quelldatei: {str(value)[:80]}")
    return value


def _check_unit_target(value: object) -> str:
    target = _check_target(value)
    if not target.startswith("/etc/systemd/system/triagebox-"):
        raise MigrationError(f"Unzulässige Unit: {target[:80]}")
    return target


def _check_unit(value: object) -> str:
    if not isinstance(value, str) or "@" in value or not UNIT_PATTERN.fullmatch(value):
        raise MigrationError(f"Unzulässiger Unit-Name: {str(value)[:60]}")
    return value


OPERATIONS: dict[str, dict[str, Callable[[object], Any]]] = {
    "ensure_group": {"name": _check_name},
    "ensure_user": {"name": _check_name, "group": _check_name},
    "ensure_directory": {"path": _check_directory, "owner": _check_name, "group": _check_name, "mode": _check_mode},
    "install_file": {"source": _check_source, "target": _check_target, "mode": _check_mode},
    # Unit file; @RUNTIME_ROOT@ is replaced by the runtime link of this device.
    "install_unit": {"source": _check_source, "target": _check_unit_target},
    "daemon_reload": {},
    "enable_unit": {"name": _check_unit},
}
CHECKS: dict[str, dict[str, Callable[[object], Any]]] = {
    "group_exists": {"name": _check_name},
    "user_exists": {"name": _check_name, "group": _check_name},
    "directory": {"path": _check_directory, "owner": _check_name, "group": _check_name, "mode": _check_mode},
    "file_matches": {"source": _check_source, "target": _check_target, "mode": _check_mode},
    "unit_matches": {"source": _check_source, "target": _check_unit_target},
    "unit_active": {"name": _check_unit},
}


def _validate_items(items: object, vocabulary: dict[str, dict[str, Callable[[object], Any]]], label: str) -> list[dict]:
    if not isinstance(items, list) or not 1 <= len(items) <= 40:
        raise MigrationError(f"Migration: {label} fehlen oder sind zu zahlreich.")
    clean = []
    for item in items:
        if not isinstance(item, dict) or item.get("op") not in vocabulary:
            raise MigrationError(f"Migration: unbekannte Operation in {label}.")
        fields = vocabulary[item["op"]]
        if set(item) != {"op", *fields}:
            raise MigrationError(f"Migration: unerwartete Felder in {item['op']}.")
        clean.append({"op": item["op"], **{key: check(item[key]) for key, check in fields.items()}})
    return clean


def validate_migration(document: dict[str, Any], migration_id: str, release_version: str) -> dict[str, Any]:
    expected = {"format", "id", "description", "introduced_in", "minimum_installed_version",
                "target_system_generation", "backward_compatible", "requires", "steps", "verify", "recovery"}
    if not isinstance(document, dict) or set(document) != expected or document["format"] != MIGRATION_FORMAT:
        raise MigrationError(f"Migration {migration_id}: unbekanntes Format oder unerwartete Felder.")
    if document["id"] != migration_id:
        raise MigrationError(f"Migration {migration_id}: Dateiname und ID stimmen nicht überein.")
    for key in ("description", "recovery"):
        if not isinstance(document[key], str) or not 10 <= len(document[key]) <= 2000:
            raise MigrationError(f"Migration {migration_id}: {key} fehlt.")
    try:
        if _version_order(document["minimum_installed_version"]) > _version_order(release_version) or \
                _version_order(document["introduced_in"]) > _version_order(release_version):
            raise MigrationError(f"Migration {migration_id} gehört nicht zu Release {release_version}.")
    except (ValueError, TypeError) as exc:
        raise MigrationError(f"Migration {migration_id}: ungültige Versionsangabe.") from exc
    if type(document["target_system_generation"]) is not int or document["target_system_generation"] < 1 or \
            type(document["backward_compatible"]) is not bool:
        raise MigrationError(f"Migration {migration_id}: ungültige Generation oder Kompatibilitätsangabe.")
    requires = document["requires"]
    if not isinstance(requires, dict) or set(requires) - {"commands", "free_mb"}:
        raise MigrationError(f"Migration {migration_id}: ungültige Voraussetzungen.")
    commands = requires.get("commands", [])
    if not isinstance(commands, list) or any(c not in ALLOWED_COMMANDS for c in commands):
        raise MigrationError(f"Migration {migration_id}: unbekanntes Systemprogramm als Voraussetzung.")
    free_mb = requires.get("free_mb", 0)
    if type(free_mb) is not int or not 0 <= free_mb <= 100_000:
        raise MigrationError(f"Migration {migration_id}: ungültiger Speicherplatzbedarf.")
    return {**document, "steps": _validate_items(document["steps"], OPERATIONS, "Schritte"),
            "verify": _validate_items(document["verify"], CHECKS, "Prüfschritte"),
            "requires": {"commands": list(commands), "free_mb": free_mb}}


# ---------------------------------------------------------------- system access

@dataclass
class SystemOps:
    """All privileged effects in one place so tests can substitute them."""

    root: Path = Path("/")

    def _path(self, absolute: str) -> Path:
        return self.root / absolute.lstrip("/")

    def command_available(self, name: str) -> bool:
        return shutil.which(name, path=SAFE_PATH) is not None

    def free_mb(self, path: str) -> int:
        probe = self._path(path)
        while not probe.exists():
            probe = probe.parent
        usage = shutil.disk_usage(probe)
        return usage.free // (1024 * 1024)

    def group(self, name: str) -> grp.struct_group | None:
        try:
            return grp.getgrnam(name)
        except KeyError:
            return None

    def user(self, name: str) -> pwd.struct_passwd | None:
        try:
            return pwd.getpwnam(name)
        except KeyError:
            return None

    def supplementary_groups(self, name: str) -> list[str]:
        return sorted(entry.gr_name for entry in grp.getgrall() if name in entry.gr_mem)

    def run(self, command: list[str]) -> None:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False,
                                   env={"PATH": SAFE_PATH, "LC_ALL": "C"})
        if completed.returncode != 0:
            raise MigrationError(f"{command[0]} schlug fehl: {(completed.stderr or completed.stdout).strip()[:200]}",
                                 changed=True)

    def unit_state(self, name: str) -> tuple[bool, bool]:
        """(enabled, active) of a unit."""
        enabled, active = (subprocess.run(["systemctl", query, "--quiet", name], capture_output=True, timeout=60,
                                          check=False, env={"PATH": SAFE_PATH, "LC_ALL": "C"}).returncode == 0
                           for query in ("is-enabled", "is-active"))
        return enabled, active

    def lstat(self, absolute: str) -> os.stat_result | None:
        try:
            return os.lstat(self._path(absolute))
        except FileNotFoundError:
            return None

    def no_symlink_parents(self, absolute: str) -> None:
        current = self.root
        for part in PurePosixPath(absolute).parts[1:-1]:
            current = current / part
            if current.is_symlink():
                raise MigrationError(f"Symbolischer Link im Zielpfad: {absolute[:80]}")

    def make_directory(self, absolute: str, uid: int, gid: int, mode: int) -> None:
        self.no_symlink_parents(absolute)
        target = self._path(absolute)
        try:
            os.mkdir(target, mode)
        except FileExistsError:
            pass
        info = os.lstat(target)
        if not stat.S_ISDIR(info.st_mode):
            raise MigrationError(f"{absolute} existiert und ist kein Verzeichnis.", changed=True)
        descriptor = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchown(descriptor, uid, gid)
            os.fchmod(descriptor, mode)
        finally:
            os.close(descriptor)

    def read_file(self, absolute: str) -> bytes | None:
        info = self.lstat(absolute)
        if info is None:
            return None
        if not stat.S_ISREG(info.st_mode):
            raise MigrationError(f"{absolute} ist kein reguläres Objekt.")
        return self._path(absolute).read_bytes()

    def write_file(self, absolute: str, content: bytes, mode: int) -> None:
        self.no_symlink_parents(absolute)
        target = self._path(absolute)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        descriptor, temporary = tempfile.mkstemp(prefix=".triagebox-migration.", dir=target.parent)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, mode)
            os.replace(temporary, target)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def remove_file(self, absolute: str) -> None:
        self.no_symlink_parents(absolute)
        self._path(absolute).unlink(missing_ok=True)


# ---------------------------------------------------------------- runner

class Runner:
    def __init__(self, release_root: Path, state_path: Path, release_version: str, installed_version: str,
                 trusted_files: dict[str, str] | None, ops: SystemOps | None = None,
                 log: Callable[[str], None] | None = None, backup_root: Path | None = None,
                 runtime_root: str | None = None):
        self.release_root = Path(release_root)
        self.state_path = state_path
        self.release_version = release_version
        self.installed_version = installed_version
        # SHA-256 of every file the verified release manifest covers; None = installer (local checkout).
        self.trusted_files = trusted_files
        self.ops = ops or SystemOps()
        self.log = log or (lambda message: print(message, flush=True))
        self.backup_root = backup_root or state_path.parent / "migration-backups"
        self.runtime_root = runtime_root or os.environ.get("FORENSIC_TRIAGE_RUNTIME_LINK", "").strip() or \
            DEFAULT_RUNTIME_ROOT

    # -- loading
    def _trusted_bytes(self, relative: str, limit: int) -> bytes:
        path = self.release_root / relative
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise MigrationError(f"{relative} fehlt oder ist kein reguläres Objekt.")
        raw = path.read_bytes()
        if self.trusted_files is not None and self.trusted_files.get(relative) != hashlib.sha256(raw).hexdigest():
            raise MigrationError(f"{relative} ist nicht durch die Release-Signatur gedeckt.")
        return raw

    def policy(self) -> dict[str, Any]:
        if not (self.release_root / POLICY_PATH).exists():
            return legacy_policy()
        try:
            return load_policy(self._trusted_bytes(POLICY_PATH, 64 * 1024))
        except ReleaseTrustError as exc:
            raise MigrationError(str(exc)) from exc

    def load(self, migration_id: str) -> tuple[dict[str, Any], str]:
        if not ID_PATTERN.fullmatch(migration_id):
            raise MigrationError(f"Unbekannte Migrations-ID: {migration_id[:60]}")
        relative = f"deploy/migrations/{migration_id}.json"
        try:
            raw = self._trusted_bytes(relative, MAX_MIGRATION_BYTES)
        except FileNotFoundError as exc:
            raise MigrationError(f"Unbekannte Migrations-ID: {migration_id}") from exc
        try:
            document = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise MigrationError(f"Migration {migration_id} ist kein gültiges JSON.") from exc
        return validate_migration(document, migration_id, _pep(self.release_version)), hashlib.sha256(raw).hexdigest()

    def source(self, relative: str) -> bytes:
        return self._trusted_bytes(relative, 1024 * 1024)

    def content(self, item: dict[str, Any]) -> tuple[bytes, int]:
        """Bytes and mode of the file that a step installs or a check expects."""
        raw = self.source(item["source"])
        if item["op"] in {"install_unit", "unit_matches"}:
            return raw.replace(b"@RUNTIME_ROOT@", self.runtime_root.encode()), 0o644
        return raw, item["mode"]

    # -- checks
    def preconditions(self, migration: dict[str, Any]) -> None:
        if _version_order(_pep(self.installed_version)) < _version_order(migration["minimum_installed_version"]):
            raise MigrationError(f"Migration {migration['id']} setzt mindestens {migration['minimum_installed_version']} "
                                 f"voraus, installiert ist {self.installed_version}.")
        missing = [c for c in migration["requires"]["commands"] if not self.ops.command_available(c)]
        if missing:
            raise MigrationError(f"Erforderliches Systemprogramm fehlt: {', '.join(missing)}. Die Migration wurde "
                                 "vor jeder Änderung abgebrochen; ein Offline-Update installiert keine Systempakete.")
        needed = migration["requires"]["free_mb"]
        if needed and self.ops.free_mb("/var/lib/forensic-triage") < needed:
            raise MigrationError(f"Zu wenig freier Speicher für Migration {migration['id']} "
                                 f"({needed} MB erforderlich).")
        for step in migration["steps"]:
            self._precheck_step(step)

    def _precheck_step(self, step: dict[str, Any]) -> None:
        """Refuse before any change when an existing object conflicts with the step."""
        op = step["op"]
        if op == "ensure_user":
            existing = self.ops.user(step["name"])
            if existing is not None and (existing.pw_uid == 0 or existing.pw_uid >= 60000 or existing.pw_uid < 100):
                raise MigrationError(f"Benutzer {step['name']} existiert mit unzulässiger UID {existing.pw_uid}.")
        elif op == "ensure_directory":
            info = self.ops.lstat(step["path"])
            if info is not None and not stat.S_ISDIR(info.st_mode):
                raise MigrationError(f"{step['path']} existiert und ist kein Verzeichnis.")
            self.ops.no_symlink_parents(step["path"])
        elif op in {"install_file", "install_unit"}:
            self.ops.no_symlink_parents(step["target"])
            self.ops.read_file(step["target"])  # refuses symbolic links and special files
            self.source(step["source"])
            if op == "install_unit":
                runtime = self.runtime_root
                info = self.ops.lstat(runtime) if re.fullmatch(r"(/[A-Za-z0-9_][A-Za-z0-9._-]*)+", runtime) else None
                if info is None or not stat.S_ISLNK(info.st_mode):
                    raise MigrationError(f"Laufzeitlink der Installation fehlt: {runtime[:80]}")

    def check(self, item: dict[str, Any]) -> str | None:
        op = item["op"]
        if op == "group_exists":
            return None if self.ops.group(item["name"]) else f"Gruppe {item['name']} fehlt"
        if op == "user_exists":
            user = self.ops.user(item["name"])
            group = self.ops.group(item["group"])
            if user is None or group is None:
                return f"Benutzer {item['name']} fehlt"
            if user.pw_gid != group.gr_gid or user.pw_shell not in {"/usr/sbin/nologin", "/sbin/nologin"}:
                return f"Benutzer {item['name']} hat falsche Gruppe oder eine Login-Shell"
            if self.ops.supplementary_groups(item["name"]):
                return f"Benutzer {item['name']} gehört zusätzlichen Gruppen an"
            return None
        if op == "directory":
            info = self.ops.lstat(item["path"])
            user, group = self.ops.user(item["owner"]), self.ops.group(item["group"])
            if info is None or not stat.S_ISDIR(info.st_mode) or user is None or group is None:
                return f"Verzeichnis {item['path']} fehlt"
            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (user.pw_uid, group.gr_gid, item["mode"]):
                return f"Verzeichnis {item['path']} hat falsche Rechte"
            return None
        if op in {"file_matches", "unit_matches"}:
            content, mode = self.content(item)
            current = self.ops.read_file(item["target"])
            info = self.ops.lstat(item["target"])
            if current != content or info is None or stat.S_IMODE(info.st_mode) != mode:
                return f"Datei {item['target']} entspricht nicht dem Release"
            return None
        if op == "unit_active":
            return None if self.ops.unit_state(item["name"]) == (True, True) else f"Dienst {item['name']} ist nicht aktiv"
        return f"unbekannte Prüfung {op}"

    # -- steps
    def _backup(self, migration_id: str, target: str) -> dict[str, Any]:
        current = self.ops.read_file(target)
        record: dict[str, Any] = {"target": target, "existed": current is not None}
        if current is not None:
            folder = self.backup_root / migration_id
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            name = hashlib.sha256(target.encode()).hexdigest()[:16]
            backup = folder / name
            if not backup.exists():  # never overwrite the original after an interrupted run
                backup.write_bytes(current)
                os.chmod(backup, 0o600)
            info = self.ops.lstat(target)
            record.update({"backup": str(backup), "mode": stat.S_IMODE(info.st_mode) if info else 0o644,
                           "sha256": hashlib.sha256(current).hexdigest()})
        return record

    def step(self, migration_id: str, step: dict[str, Any], record: dict[str, Any]) -> None:
        op = step["op"]
        if op == "ensure_group":
            if self.ops.group(step["name"]) is None:
                self.ops.run(["groupadd", "--system", step["name"]])
                record.setdefault("created", []).append(f"group:{step['name']}")
        elif op == "ensure_user":
            if self.ops.user(step["name"]) is None:
                self.ops.run(["useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
                              "--shell", "/usr/sbin/nologin", "--gid", step["group"], "--no-user-group",
                              step["name"]])
                record.setdefault("created", []).append(f"user:{step['name']}")
        elif op == "ensure_directory":
            user, group = self.ops.user(step["owner"]), self.ops.group(step["group"])
            if user is None or group is None:
                raise MigrationError(f"Eigentümer für {step['path']} fehlt.", changed=True)
            existed = self.ops.lstat(step["path"]) is not None
            self.ops.make_directory(step["path"], user.pw_uid, group.gr_gid, step["mode"])
            if not existed:
                record.setdefault("created", []).append(f"directory:{step['path']}")
        elif op in {"install_file", "install_unit"}:
            content, mode = self.content(step)
            if self.ops.read_file(step["target"]) != content:
                backups = record.setdefault("backups", [])
                if not any(b["target"] == step["target"] for b in backups):
                    backups.append(self._backup(migration_id, step["target"]))
                self.ops.write_file(step["target"], content, mode)
            else:
                info = self.ops.lstat(step["target"])
                if info and stat.S_IMODE(info.st_mode) != mode:
                    self.ops.write_file(step["target"], content, mode)
        elif op == "daemon_reload":
            self.ops.run(["systemctl", "daemon-reload"])
        elif op == "enable_unit":
            if self.ops.unit_state(step["name"]) != (True, True):
                record.setdefault("created", []).append(f"unit:{step['name']}")
                self.ops.run(["systemctl", "enable", "--now", step["name"]])

    def restore_files(self, record: dict[str, Any]) -> bool:
        """Put replaced files back; True when every replaced file is verifiably original again."""
        ok = True
        for backup in record.get("backups", []):
            try:
                if backup["existed"]:
                    content = Path(backup["backup"]).read_bytes()
                    if hashlib.sha256(content).hexdigest() != backup["sha256"]:
                        ok = False
                        continue
                    self.ops.write_file(backup["target"], content, backup["mode"])
                else:
                    self.ops.remove_file(backup["target"])
            except (OSError, MigrationError):
                ok = False
        return ok

    # -- main entry
    def apply(self, dry_run: bool = False) -> dict[str, Any]:
        self.state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        lock_path = self.state_path.with_name(self.state_path.name + ".lock")
        with open(lock_path, "a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise MigrationError("Eine andere Systemmigration läuft bereits.") from exc
            return self._apply_locked(dry_run)

    def _apply_locked(self, dry_run: bool) -> dict[str, Any]:
        state = load_state(self.state_path)
        blocked = blocking_migrations(state)
        if blocked:
            raise MigrationError("Systemmigration erfordert Wiederherstellung: " + ", ".join(blocked) +
                                 ". Weitere Updates sind gesperrt (siehe docs/system-migrations.md).")
        policy = self.policy()
        loaded = []
        for migration_id in policy["migrations"]:
            migration, digest = self.load(migration_id)  # unknown, manipulated or invalid: refuse all
            entry = state["migrations"].get(migration_id, {})
            if entry.get("state") == "succeeded":
                if entry.get("sha256") != digest:
                    raise MigrationError(f"Migration {migration_id} wurde bereits mit anderem Inhalt ausgeführt.")
                self.log(f"Migration {migration_id}: bereits erfolgreich, wird nicht erneut ausgeführt")
                continue
            loaded.append((migration, digest))
        # All preconditions of all pending migrations are checked before the first change.
        for migration, _digest in loaded:
            self.preconditions(migration)
        if dry_run or not loaded:
            return {"applied": [], "pending": [m["id"] for m, _d in loaded], "state": state,
                    "system_generation": state["system_generation"]}
        applied: list[str] = []
        for migration, digest in loaded:
            self._run_one(state, migration, digest)
            applied.append(migration["id"])
        return {"applied": applied, "pending": [], "state": state, "system_generation": state["system_generation"]}

    def _run_one(self, state: dict[str, Any], migration: dict[str, Any], digest: str) -> None:
        migration_id = migration["id"]
        previous = state["migrations"].get(migration_id, {})
        if previous.get("state") in {"preparing", "running"}:
            _event(state, migration_id, f"Unterbrochene Ausführung erkannt (Zustand {previous['state']}, "
                                        f"Schritt {previous.get('step', 0)}); idempotente Schritte werden wiederholt")
            self.log(f"Migration {migration_id}: unterbrochene Ausführung erkannt, wird fortgesetzt")
        record = {**previous, "state": "preparing", "sha256": digest, "release": self.release_version,
                  "description": migration["description"], "backward_compatible": migration["backward_compatible"],
                  "started_at": previous.get("started_at") or _now(), "step": 0,
                  "interruptions": previous.get("interruptions", 0) + (1 if previous.get("state") in {"preparing", "running"} else 0)}
        state["migrations"][migration_id] = record
        save_state(self.state_path, state)
        changed = bool(previous.get("created") or previous.get("backups"))
        try:
            for index, step in enumerate(migration["steps"], start=1):
                record.update({"state": "running", "step": index})
                save_state(self.state_path, state)
                self.log(f"Migration {migration_id}: Schritt {index}/{len(migration['steps'])} {step['op']}")
                try:
                    self.step(migration_id, step, record)
                finally:
                    changed = changed or bool(record.get("created") or record.get("backups"))
                    save_state(self.state_path, state)
            failures = [message for item in migration["verify"] if (message := self.check(item))]
            if failures:
                raise MigrationError("Prüfschritt fehlgeschlagen: " + "; ".join(failures), changed=True)
        except Exception as exc:  # every failure leaves a defined, recorded state
            changed = changed or getattr(exc, "changed", False)
            restored = self.restore_files(record)
            only_files = not record.get("created")
            if not changed or (restored and only_files):
                record.update({"state": "failed", "error": str(exc)[:300], "finished_at": _now()})
            else:
                record.update({"state": "recovery_required", "error": str(exc)[:300], "finished_at": _now()})
            _event(state, migration_id, f"{record['state']}: {exc}")
            save_state(self.state_path, state)
            raise MigrationError(f"Migration {migration_id}: {exc}", changed=record["state"] == "recovery_required") from exc
        record.update({"state": "succeeded", "finished_at": _now(), "error": ""})
        state["system_generation"] = max(state["system_generation"], migration["target_system_generation"])
        _event(state, migration_id, "erfolgreich, alle Prüfschritte bestanden")
        save_state(self.state_path, state)
        self.log(f"Migration {migration_id}: erfolgreich")


def _pep(version: str) -> str:
    """Accept a tag (v0.2.0-alpha.90) or a PEP 440 version (0.2.0a90)."""
    from .offline_update import tag_to_pep440

    return tag_to_pep440(version) if version.startswith("v") else version


def readiness(release_root: Path, state_path: Path = DEFAULT_STATE) -> tuple[bool, str]:
    """Whether this release may start: all of its required migrations have succeeded and
    the system generation is one the release supports."""
    policy_file = Path(release_root) / POLICY_PATH
    policy = load_policy(policy_file.read_bytes()) if policy_file.exists() else legacy_policy()
    try:
        state = load_state(state_path)
    except (MigrationError, json.JSONDecodeError) as exc:
        return False, f"Migrationshistorie unlesbar: {exc}"
    missing = [m for m in policy["migrations"] if state["migrations"].get(m, {}).get("state") != "succeeded"]
    if missing:
        return False, "Systemmigration fehlt oder ist unvollständig: " + ", ".join(missing)
    low, high = policy["compatible_system_generations"]
    if not low <= state["system_generation"] <= high:
        return False, (f"Systemgeneration {state['system_generation']} wird von diesem Release nicht unterstützt "
                       f"({low}–{high})")
    return True, ""


def rollback_allowed(previous_root: Path, applied: list[str], state_path: Path = DEFAULT_STATE) -> tuple[bool, str]:
    """May the updater switch back to *previous_root* after migrations ran in this update?

    Only when every migration of this update declared itself backward compatible and the
    previous release supports the resulting system generation.
    """
    state = load_state(state_path)
    incompatible = [m for m in applied if not state["migrations"].get(m, {}).get("backward_compatible", False)]
    if incompatible:
        return False, "nicht rückwärtskompatible Migration: " + ", ".join(incompatible)
    policy_file = Path(previous_root) / POLICY_PATH
    policy = load_policy(policy_file.read_bytes()) if policy_file.exists() else legacy_policy()
    low, high = policy["compatible_system_generations"]
    if not low <= state["system_generation"] <= high:
        return False, f"Vorversion unterstützt Systemgeneration {state['system_generation']} nicht"
    return True, ""


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="python -m forensic_triage.system_migrations")
    parser.add_argument("--state", type=Path, default=Path(os.environ.get(
        "FORENSIC_TRIAGE_MIGRATION_STATE", str(DEFAULT_STATE))))
    commands = parser.add_subparsers(dest="command", required=True)
    apply = commands.add_parser("apply")
    apply.add_argument("--release-root", type=Path, required=True)
    apply.add_argument("--release-version", required=True)
    apply.add_argument("--installed-version", required=True)
    group = apply.add_mutually_exclusive_group(required=True)
    group.add_argument("--allowed-signers", type=Path, help="Prüfschlüssel des Geräts (Updater)")
    group.add_argument("--installer", action="store_true", help="lokale Neuinstallation durch den Betreiber")
    apply.add_argument("--dry-run", action="store_true")
    apply.add_argument("--applied-out", type=Path)
    ready = commands.add_parser("ready")
    ready.add_argument("--release-root", type=Path, required=True)
    rollback = commands.add_parser("rollback-allowed")
    rollback.add_argument("--previous-root", type=Path, required=True)
    rollback.add_argument("applied", nargs="*")
    commands.add_parser("status")
    commands.add_parser("blockers", help="Rückgabewert 8, wenn Updates gesperrt sind")
    block = commands.add_parser("block", help="Updates sperren (vom Updater bei unzulässigem Rückfall)")
    block.add_argument("reason")
    acknowledge = commands.add_parser("acknowledge-recovery",
                                      help="nach manueller Wiederherstellung (docs/system-migrations.md)")
    acknowledge.add_argument("migration")
    args = parser.parse_args(argv)
    try:
        if args.command == "status":
            print(json.dumps(load_state(args.state), ensure_ascii=False, indent=1))
            return 0
        if args.command == "blockers":
            blocked = blocking_migrations(load_state(args.state))
            print("\n".join(blocked) or "keine")
            return 8 if blocked else 0
        if args.command == "block":
            state = load_state(args.state)
            state["blocked"] = {"reason": args.reason[:300], "at": _now()}
            _event(state, "updater", f"Updates gesperrt: {args.reason}")
            save_state(args.state, state)
            return 0
        if args.command == "ready":
            ok, reason = readiness(args.release_root, args.state)
            print("bereit" if ok else reason)
            return 0 if ok else 5
        if args.command == "rollback-allowed":
            ok, reason = rollback_allowed(args.previous_root, args.applied, args.state)
            print("erlaubt" if ok else reason)
            return 0 if ok else 6
        if args.command == "acknowledge-recovery":
            if os.geteuid() != 0:
                print("nur root", file=sys.stderr)
                return 2
            state = load_state(args.state)
            if args.migration == "updater" and state.get("blocked"):
                state.pop("blocked")
                _event(state, "updater", "Sperre vom Betreiber nach Wiederherstellung aufgehoben")
                save_state(args.state, state)
                return 0
            entry = state["migrations"].get(args.migration)
            if not entry or entry.get("state") != "recovery_required":
                print("keine Wiederherstellung für diese Migration offen", file=sys.stderr)
                return 2
            entry["state"] = "failed"
            _event(state, args.migration, "Wiederherstellung vom Betreiber bestätigt; erneuter Versuch erlaubt")
            save_state(args.state, state)
            return 0
        trusted = None
        if not args.installer:
            from .release_trust import verify_release_tree
            verified = verify_release_tree(args.release_root, args.allowed_signers, args.release_version)
            trusted = verified["files"]
        runner = Runner(args.release_root, args.state, args.release_version, args.installed_version, trusted)
        result = runner.apply(dry_run=args.dry_run)
        if args.applied_out:
            args.applied_out.write_text(" ".join(result["applied"]) + "\n", encoding="ascii")
        print(f"Systemmigrationen: angewendet {result['applied'] or 'keine'}, Systemgeneration "
              f"{result['system_generation']}" + (f", ausstehend {result['pending']}" if result["pending"] else ""))
        return 0
    except MigrationError as exc:
        print(f"SYSTEMMIGRATION ABGELEHNT ODER FEHLGESCHLAGEN: {exc}", file=sys.stderr)
        return 7 if exc.changed else 4
    except (ReleaseTrustError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"SYSTEMMIGRATION ABGELEHNT: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
