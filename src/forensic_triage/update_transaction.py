"""Journalled release switch with recovery at boot (updater generation 3, Alpha 91 AP4).

An update changes unit files, the nginx and journald configuration, the signature key, users and
groups, ownership, the migration history and the runtime link. None of this is atomic as a whole.
This module makes the *outcome* atomic: after any interruption (exception, SIGKILL, power loss)
the device ends up completely in the old or completely in the new state.

    begin    install the recovery unit, save everything an update may change, then write the
             journal (state ``prepared``). Nothing has been changed before the journal is durable.
    mark     ``switching``: from now on the new release may be running.
    commit   the new release passed its health check. This single durable write decides.
    recover  journal ``committed`` -> finish; any other state -> put the saved state back, verify
             it, then remove the journal. Safe to interrupt and to repeat.

``recover`` runs in the updater after an error, as ``ExecStopPost`` of the update unit after the
updater was killed, and at boot before the web service. At boot it runs from a copy in the private
update area, because neither the old nor the new release tree can be assumed to be usable; the web
service requires that unit, so it never starts in a mixed state.

Standard library only, no imports from the package, started with ``python3 -I``.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

FORMAT = "triagebox-update-transaction-v1"
PRIVATE = "/var/lib/forensic-triage"
UNITS = "/etc/systemd/system"
WEB_UNIT = "forensic-triage-web.service"
RECOVERY_UNIT = "triagebox-update-recovery.service"
LOCK_FILE = "/run/forensic-triage-update.lock"
OWN_NAME = re.compile(r"(forensic-triage|triagebox)[-@.].*")
ACCOUNT = re.compile(r"triagebox-[a-z][a-z0-9-]{0,21}")
SAFE_ROOT = re.compile(r"/[A-Za-z0-9._/@+-]+")
# Migration steps whose effects the saved state covers completely.
COVERED_OPERATIONS = {"ensure_group", "ensure_user", "ensure_directory", "install_file", "install_unit",
                      "daemon_reload", "enable_unit"}
# Left behind by a write that was cut off: this module and system_migrations (mkstemp).
TEMPORARY = re.compile(r"\..+\.tbx-[0-9a-f]{12}|\.(system-migrations|triagebox-migration)\.[a-z0-9_]{8}")
MAX_SAVED_BYTES = 64 * 1024 * 1024
RESERVE_BYTES = 4 * 1024 * 1024
TOOL_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class TransactionError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class System:
    """Durable file operations and service control; *root* lets tests use a private tree."""

    def __init__(self, root: Path | str = "/") -> None:
        self.root = Path(root)

    def path(self, absolute: str) -> Path:
        return self.root / absolute.lstrip("/")

    # -- files
    def lstat(self, absolute: str) -> os.stat_result | None:
        try:
            return os.lstat(self.path(absolute))
        except (FileNotFoundError, NotADirectoryError):
            return None

    def listdir(self, absolute: str) -> list[str]:
        try:
            return sorted(os.listdir(self.path(absolute)))
        except (FileNotFoundError, NotADirectoryError):
            return []

    def fsync_directory(self, absolute: str) -> None:
        descriptor = os.open(self.path(absolute), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def make_directory(self, absolute: str, mode: int) -> None:
        if self.lstat(absolute) is None:
            parent = os.path.dirname(absolute)
            if self.lstat(parent) is None:
                self.make_directory(parent, 0o755)
            os.mkdir(self.path(absolute), mode)
            os.chmod(self.path(absolute), mode)
            self.fsync_directory(parent)

    def write(self, absolute: str, raw: bytes, mode: int, owner: tuple[int, int] | None = None) -> None:
        parent = os.path.dirname(absolute)
        temporary = f"{parent}/.{os.path.basename(absolute)}.tbx-{secrets.token_hex(6)}"
        descriptor = os.open(self.path(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
                stream.flush()
                if owner is not None:
                    os.fchown(stream.fileno(), *owner)
                os.fchmod(stream.fileno(), mode)
                os.fsync(stream.fileno())
            os.replace(self.path(temporary), self.path(absolute))
        except BaseException:
            self.path(temporary).unlink(missing_ok=True)
            raise
        self.fsync_directory(parent)

    def link(self, absolute: str, target: str, owner: tuple[int, int] | None = None) -> None:
        parent = os.path.dirname(absolute)
        temporary = f"{parent}/.{os.path.basename(absolute)}.tbx-{secrets.token_hex(6)}"
        os.symlink(target, self.path(temporary))
        try:
            if owner is not None:
                os.lchown(self.path(temporary), *owner)
            os.replace(self.path(temporary), self.path(absolute))
        except BaseException:
            self.path(temporary).unlink(missing_ok=True)
            raise
        self.fsync_directory(parent)

    def remove(self, absolute: str) -> None:
        try:
            os.unlink(self.path(absolute))
        except FileNotFoundError:
            return
        self.fsync_directory(os.path.dirname(absolute))

    def remove_tree(self, absolute: str) -> None:
        if self.lstat(absolute) is not None:
            shutil.rmtree(self.path(absolute))
            self.fsync_directory(os.path.dirname(absolute))

    def sync(self) -> None:
        os.sync()

    # -- accounts and services
    def accounts(self) -> dict[str, dict[str, int]]:
        found: dict[str, dict[str, int]] = {"passwd": {}, "group": {}}
        for name, entries in found.items():
            for line in self.path(f"/etc/{name}").read_text(encoding="utf-8", errors="replace").splitlines():
                fields = line.split(":")
                if len(fields) > 2 and ACCOUNT.fullmatch(fields[0]) and fields[2].isdigit():
                    entries[fields[0]] = int(fields[2])
        return found

    def run(self, *command: str, timeout: float = 90) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False, env=TOOL_ENV)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess(command, 124, "", str(exc))

    def answers(self, port: int) -> bool:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/auth/status", timeout=3) as response:
                return response.status == 200
        except (OSError, ValueError):
            return False


# ------------------------------------------------------------------ recovery unit

def recovery_unit(private: str) -> str:
    return f"""# Written by the TRIAGE//BOX updater (update_transaction.py). Do not edit.
[Unit]
Description=TRIAGE//BOX recovery of an interrupted update
Documentation=file:/opt/triagebox-current/docs/update-recovery.md
After=local-fs.target
Before={WEB_UNIT} nginx.service forensic-triage-update-check.timer
# Recovery must never be refused because it was started often.
StartLimitIntervalSec=0

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -I {private}/recovery/triagebox-update-recovery.py --private {private} recover --boot
TimeoutStartSec=5min
StandardOutput=journal+console

[Install]
WantedBy=multi-user.target
RequiredBy={WEB_UNIT}
"""


class Transaction:
    def __init__(self, private: str = PRIVATE, system: System | None = None,
                 log: Callable[[str], None] | None = None, sleep: Callable[[float], None] = time.sleep) -> None:
        if not SAFE_ROOT.fullmatch(private) or ".." in private.split("/"):
            raise TransactionError(f"Unzulässiger Bereich für das Journal: {private[:80]}")
        self.private = private.rstrip("/")
        self.system = system or System()
        self.log = log or (lambda message: print(message, flush=True))
        self.sleep = sleep
        self.directory = f"{self.private}/update-transaction"
        self.journal_path = f"{self.directory}/journal.json"
        self.notes: list[str] = []

    # -------------------------------------------------------------- journal
    def load(self) -> dict[str, Any] | None:
        info = self.system.lstat(self.journal_path)
        if info is None:
            if self.system.lstat(self.directory) is not None:
                raise TransactionError("Transaktionsverzeichnis ohne Journal")
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_size > 16 * 1024 * 1024:
            raise TransactionError("Transaktionsjournal ist keine gültige Datei")
        try:
            journal = json.loads(self.system.path(self.journal_path).read_text(encoding="utf-8"))
        except ValueError as exc:
            raise TransactionError("Transaktionsjournal ist unlesbar") from exc
        if not isinstance(journal, dict) or journal.get("format") != FORMAT or not isinstance(journal.get("entries"), dict):
            raise TransactionError("Transaktionsjournal hat ein unbekanntes Format")
        return journal

    def _save(self, journal: dict[str, Any], state: str, directory: str | None = None) -> None:
        journal["state"] = state
        journal.setdefault("history", []).append([_now(), state])
        raw = json.dumps(journal, ensure_ascii=False, sort_keys=True).encode()
        self.system.write(f"{directory or self.directory}/journal.json", raw, 0o600)

    def _close(self) -> None:
        """Remove the journal in one step; the saved files are cleaned up afterwards."""
        done = f"{self.directory}.done"
        self.system.remove_tree(done)
        os.rename(self.system.path(self.directory), self.system.path(done))
        self.system.fsync_directory(self.private)
        self.system.remove_tree(done)

    # -------------------------------------------------------------- saved state
    def _record(self, path: str, content: bool = True) -> dict[str, Any] | None:
        info = self.system.lstat(path)
        if info is None:
            return None
        record: dict[str, Any] = {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}
        if stat.S_ISLNK(info.st_mode):
            record.update(type="link", target=os.readlink(self.system.path(path)), mode=0)
        elif stat.S_ISDIR(info.st_mode):
            record["type"] = "directory"
        elif not stat.S_ISREG(info.st_mode):
            raise TransactionError(f"Unerwartetes Objekt: {path}")
        elif content:
            record.update(type="file", sha256=hashlib.sha256(self.system.path(path).read_bytes()).hexdigest())
        else:
            record["type"] = "owner"  # credentials: owner and mode only, never the content
        return record

    def _walk(self, path: str, found: dict[str, Any], skip: set[str]) -> None:
        record = self._record(path, content=path not in skip)
        if record is None:
            return
        found[path] = record
        if record["type"] == "directory":
            for name in self.system.listdir(path):
                self._walk(f"{path}/{name}", found, skip)

    def scan(self, paths: dict[str, Any]) -> dict[str, dict[str, Any]]:
        """Everything an update may change, as it is now."""
        found: dict[str, dict[str, Any]] = {}
        credentials = set(paths["credentials"])
        for name in self.system.listdir(UNITS):
            if OWN_NAME.fullmatch(name):
                self._walk(f"{UNITS}/{name}", found, credentials)
            elif name.endswith((".wants", ".requires")):
                for entry in self.system.listdir(f"{UNITS}/{name}"):
                    if OWN_NAME.fullmatch(entry):
                        self._walk(f"{UNITS}/{name}/{entry}", found, credentials)
        self._walk(paths["config"], found, credentials)
        for path in paths["files"]:
            if path not in found and (record := self._record(path)) is not None:
                found[path] = record
        owned = [f"/var/lib/{name}" for name in self.system.listdir("/var/lib") if name.startswith("triagebox-")]
        backups = [f"{self.private}/migration-backups/{name}"
                   for name in self.system.listdir(f"{self.private}/migration-backups")]
        for path in [*owned, *backups, *paths["directories"]]:
            # The directory itself; its content belongs to the service or the operator.
            if path not in found and (record := self._record(path, content=False)) is not None:
                found[path] = record
        return found

    def install_recovery(self, source: bytes) -> None:
        """Put the recovery in place before anything can be interrupted. Idempotent."""
        script = f"{self.private}/recovery/triagebox-update-recovery.py"
        self.system.make_directory(self.private, 0o750)
        self.system.make_directory(f"{self.private}/recovery", 0o700)
        for path, raw, mode in ((script, source, 0o600), (f"{UNITS}/{RECOVERY_UNIT}",
                                                          recovery_unit(self.private).encode(), 0o644)):
            info = self.system.lstat(path)
            if info is None or not stat.S_ISREG(info.st_mode) or self.system.path(path).read_bytes() != raw:
                self.system.write(path, raw, mode)
        for directory in ("multi-user.target.wants", f"{WEB_UNIT}.requires"):
            self.system.make_directory(f"{UNITS}/{directory}", 0o755)
            link = f"{UNITS}/{directory}/{RECOVERY_UNIT}"
            if self.system.lstat(link) is None:
                self.system.link(link, f"{UNITS}/{RECOVERY_UNIT}")
        for command in (("daemon-reload",), ("start", RECOVERY_UNIT)):
            done = self.system.run("systemctl", *command)
            if done.returncode != 0:
                raise TransactionError(f"Wiederherstellungsdienst nicht einsatzbereit: {done.stderr.strip()[:200]}")

    def _sweep(self, entries: dict[str, Any]) -> None:
        """Remove temporary files of a write that was cut off (only next to saved files and links)."""
        parents = {UNITS, f"{UNITS}/multi-user.target.wants", f"{UNITS}/{WEB_UNIT}.requires", self.private,
                   f"{self.private}/recovery"}
        parents |= {os.path.dirname(path) for path, record in entries.items() if record["type"] in {"file", "link"}}
        for parent in sorted(parents):
            for name in self.system.listdir(parent):
                if TEMPORARY.fullmatch(name):
                    self.system.remove(f"{parent}/{name}")

    def _uncovered(self, candidate: str, migration_state: str) -> list[str]:
        """Pending migrations of the verified candidate that do more than the saved state covers."""
        policy_path = self.system.path(f"{candidate}/deploy/release-policy.json")
        policy = json.loads(policy_path.read_text(encoding="utf-8")) if policy_path.exists() else {}
        done: dict[str, Any] = {}
        if self.system.lstat(migration_state) is not None:
            done = json.loads(self.system.path(migration_state).read_text(encoding="utf-8")).get("migrations", {})
        uncovered = []
        for identifier in policy.get("migrations", []):
            if done.get(identifier, {}).get("state") == "succeeded":
                continue
            if not re.fullmatch(r"\d{4}-[a-z0-9][a-z0-9-]{0,48}", identifier):
                raise TransactionError("Ungültige Migrationsliste im neuen Release")
            document = self.system.path(f"{candidate}/deploy/migrations/{identifier}.json")
            steps = json.loads(document.read_text(encoding="utf-8")).get("steps", []) if document.exists() else []
            if any(step.get("op") not in COVERED_OPERATIONS for step in steps):
                uncovered.append(identifier)
        return uncovered

    def begin(self, paths: dict[str, Any], target: str, previous_version: str, source: bytes) -> dict[str, Any]:
        if self.load() is not None:
            raise TransactionError("Eine frühere Aktualisierung ist noch nicht abgeschlossen")
        self._sweep({})
        self.install_recovery(source)
        uncovered = self._uncovered(paths["candidate"], paths["migration_state"])
        staging = f"{self.directory}.new"
        self.system.remove_tree(staging)
        self.system.make_directory(staging, 0o700)
        self.system.make_directory(f"{staging}/saved", 0o700)
        entries, total = self.scan(paths), 0
        for index, (path, record) in enumerate(sorted(entries.items())):
            if record["type"] != "file":
                continue
            raw = self.system.path(path).read_bytes()
            total += len(raw)
            if total > MAX_SAVED_BYTES:
                raise TransactionError("Dienstkonfiguration ist unerwartet groß")
            if hashlib.sha256(raw).hexdigest() != record["sha256"]:
                raise TransactionError(f"Datei ändert sich während der Sicherung: {path}")
            record["saved"] = f"{index:05d}"
            self.system.write(f"{staging}/saved/{record['saved']}", raw, 0o600)
        # Released before a rollback, so that a full disk cannot prevent it.
        self.system.write(f"{staging}/reserve", b"\0" * RESERVE_BYTES, 0o600)
        self.system.sync()  # the prepared release tree must survive a power loss as well
        journal = {"format": FORMAT, "id": secrets.token_hex(8), "target": target, "previous_version": previous_version,
                   "started_at": _now(), "paths": paths, "entries": entries, "accounts": self.system.accounts(),
                   "active_units": self._active_units(entries), "uncovered": uncovered}
        self._save(journal, "prepared", staging)
        os.rename(self.system.path(staging), self.system.path(self.directory))
        self.system.fsync_directory(self.private)
        return journal

    def mark(self, state: str) -> None:
        journal = self.load()
        if journal is None or state != "switching" or journal["state"] != "prepared":
            raise TransactionError("Transaktion ist nicht im erwarteten Zustand")
        self._save(journal, state)

    def commit(self) -> None:
        journal = self.load()
        if journal is None or journal["state"] != "switching":
            raise TransactionError("Transaktion ist nicht im erwarteten Zustand")
        paths = journal["paths"]
        previous = journal["entries"].get(paths["runtime_link"], {}).get("target")
        if previous:
            self.system.link(f"{paths['runtime_link']}.previous", previous)
        self.system.sync()
        self._save(journal, "committed")
        self.finish(journal)

    def finish(self, journal: dict[str, Any]) -> None:
        self.write_status(journal["paths"], "installed", "UPDATE ERFOLGREICH INSTALLIERT", journal["target"],
                          journal["paths"].get("target_version", ""))
        self._close()

    # -------------------------------------------------------------- status and history
    def write_status(self, paths: dict[str, Any], state: str, message: str, available: str, current: str) -> None:
        fields = {"STATE": state, "MESSAGE": message, "AVAILABLE_VERSION": available, "CURRENT_VERSION": current,
                  "UPDATED_AT": _now()}
        raw = "".join(f"{key}={shlex.quote(value)}\n" for key, value in fields.items())
        self.system.make_directory(os.path.dirname(paths["status"]), 0o750)
        self.system.write(paths["status"], raw.encode(), 0o600)

    def close_stale_status(self, status: str) -> None:
        """A run that was cut off before the transaction leaves 'installing' behind for ever."""
        info = self.system.lstat(status)
        if info is None or not stat.S_ISREG(info.st_mode):
            return
        fields: dict[str, str] = {}
        for line in self.system.path(status).read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                parsed = shlex.split(line)
            except ValueError:
                continue
            if len(parsed) == 1 and "=" in parsed[0]:
                key, _, fields[key] = parsed[0].partition("=")
        # Without a state: the write itself was cut off (updaters before Alpha 92 did not force it to disk).
        if fields.get("STATE", "") in {"", "installing", "checking"}:
            self.write_status({"status": status}, "error", "UPDATE UNTERBROCHEN – BISHERIGE VERSION UNVERÄNDERT",
                              fields.get("AVAILABLE_VERSION", ""), fields.get("CURRENT_VERSION", ""))
            self.log("Unterbrochene Vorbereitung eines Updates erkannt; am System wurde nichts geändert.")

    def _note_history(self, path: str, message: str) -> None:
        """Keep the reason in the restored migration history (its own format, best effort)."""
        try:
            state = json.loads(self.system.path(path).read_text(encoding="utf-8"))
            info = self.system.lstat(path)
            state.setdefault("events", []).append({"at": _now(), "migration": "updater", "message": message[:300]})
            state["events"] = state["events"][-200:]
            raw = json.dumps(state, ensure_ascii=False, indent=1, sort_keys=True).encode()
            self.system.write(path, raw, stat.S_IMODE(info.st_mode) if info else 0o640)
        except (OSError, ValueError, AttributeError, TypeError):
            self.log(message)

    # -------------------------------------------------------------- rollback
    def _started_uncovered(self, journal: dict[str, Any]) -> list[str]:
        path = journal["paths"]["migration_state"]
        if not journal["uncovered"] or self.system.lstat(path) is None:
            return []
        try:
            now = json.loads(self.system.path(path).read_text(encoding="utf-8")).get("migrations", {})
        except (OSError, ValueError, AttributeError):
            return list(journal["uncovered"])
        return [name for name in journal["uncovered"] if now.get(name, {}).get("state") not in {None, "failed"}]

    def _own_units(self, entries: dict[str, Any]) -> list[str]:
        """Saved units of this project that can run, sockets first (a socket would restart its service)."""
        names = [os.path.basename(path) for path in entries if os.path.dirname(path) == UNITS]
        return sorted((name for name in names if name.startswith("triagebox-") and name != RECOVERY_UNIT and "@" not in name
                       and name.endswith((".service", ".socket", ".timer"))),
                      key=lambda name: (not name.endswith(".socket"), name))

    def _active_units(self, entries: dict[str, Any]) -> list[str]:
        return [name for name in self._own_units(entries)
                if self.system.run("systemctl", "is-active", "--quiet", name).returncode == 0]

    def _new_units(self, entries: dict[str, Any], current: dict[str, Any]) -> list[str]:
        return [os.path.basename(path) for path in current
                if path not in entries and os.path.dirname(path) == UNITS
                and path.endswith((".service", ".socket", ".timer")) and "@" not in path]

    def restore(self, journal: dict[str, Any]) -> set[str]:
        """Put the saved state back; returns the changed paths. Every step may be repeated."""
        entries, paths = journal["entries"], journal["paths"]
        current = self.scan(paths)
        for unit in self._new_units(entries, current):
            self.system.run("systemctl", "stop", unit)
        changed: set[str] = set()
        kept: list[dict[str, Any]] = []
        for path in sorted(set(current) - set(entries), key=lambda item: (-item.count("/"), item)):
            if current[path]["type"] == "directory":
                try:
                    os.rmdir(self.system.path(path))
                    self.system.fsync_directory(os.path.dirname(path))
                except OSError as exc:
                    if exc.errno not in {errno.ENOTEMPTY, errno.EEXIST}:
                        raise
                    if path.startswith(f"{self.private}/migration-backups/"):
                        self.system.remove_tree(path)
                    else:
                        kept.append(current[path])
                        self.notes.append(f"{path} enthält Daten und bleibt bestehen")
            elif current[path]["type"] != "owner":
                self.system.remove(path)
            changed.add(path)
        for path, wanted in sorted(entries.items()):
            present = current.get(path)
            owner = (wanted["uid"], wanted["gid"])
            if wanted["type"] == "owner":
                if present is None:
                    continue
            elif present is not None and present["type"] != wanted["type"]:
                if present["type"] == "directory" or wanted["type"] == "directory":
                    raise TransactionError(f"Objekttyp hat sich geändert: {path}")
            if wanted["type"] == "directory" and present is None:
                if path in paths["directories"]:
                    self.notes.append(f"{path} ist derzeit nicht vorhanden (nicht eingehängt?)")
                    continue
                self.system.make_directory(path, wanted["mode"])
                present = self._record(path, content=False)
                changed.add(path)
            if wanted["type"] == "file" and (present is None or present.get("sha256") != wanted["sha256"]):
                raw = self.system.path(f"{self.directory}/saved/{wanted['saved']}").read_bytes()
                if hashlib.sha256(raw).hexdigest() != wanted["sha256"]:
                    raise TransactionError(f"Sicherung ist beschädigt: {path}")
                self.system.write(path, raw, wanted["mode"], owner)
                changed.add(path)
                continue
            if wanted["type"] == "link":
                if present is None or present.get("target") != wanted["target"] or \
                        (present["uid"], present["gid"]) != owner:
                    self.system.link(path, wanted["target"], owner)
                    changed.add(path)
                continue
            if present is not None and (present["uid"], present["gid"], present["mode"]) != (*owner, wanted["mode"]):
                os.chown(self.system.path(path), *owner, follow_symlinks=False)
                os.chmod(self.system.path(path), wanted["mode"])
                changed.add(path)
        self._restore_accounts(journal, kept)
        self.system.sync()
        self._verify(journal)
        return changed

    def _restore_accounts(self, journal: dict[str, Any], kept: list[dict[str, Any]]) -> None:
        for kind, tool, key in (("passwd", "userdel", "uid"), ("group", "groupdel", "gid")):
            for name, number in self.system.accounts()[kind].items():
                if name in journal["accounts"][kind]:
                    continue
                if any(record[key] == number for record in kept):
                    self.notes.append(f"{name} bleibt, weil noch Daten dazu gehören")
                    continue
                done = self.system.run(tool, name)
                if done.returncode != 0 and name in self.system.accounts()[kind]:
                    # Without login and without rights; older releases ignore such an account.
                    self.notes.append(f"{name} konnte nicht entfernt werden: {done.stderr.strip()[:80]}")

    def _verify(self, journal: dict[str, Any]) -> None:
        now, entries = self.scan(journal["paths"]), journal["entries"]
        for path, wanted in entries.items():
            present = now.get(path)
            if present is None and (wanted["type"] == "owner" or path in journal["paths"]["directories"]):
                continue
            if present != {key: value for key, value in wanted.items() if key != "saved"}:
                raise TransactionError(f"Nach der Wiederherstellung abweichend: {path}")
        extra = [path for path in now if path not in entries and now[path]["type"] not in {"directory", "owner"}]
        if extra:
            raise TransactionError(f"Nach der Wiederherstellung noch vorhanden: {extra[0]}")

    def _restart_services(self, journal: dict[str, Any], changed: set[str], live: bool) -> str:
        """Make the running system use the restored files; returns a problem or an empty string."""
        run, paths = self.system.run, journal["paths"]
        run("systemctl", "daemon-reload")
        if any("journald.conf" in path for path in changed):
            run("systemctl", "restart", "--no-block", "systemd-journald.service")
        # Units the update switched on; at boot systemd may already have started them.
        active = journal.get("active_units")
        for name in self._own_units(journal["entries"]):
            if active is not None and name not in active:
                run("systemctl", "stop", *([] if live else ["--no-block"]), name)
        if not live:
            # Boot: the web service is ordered after this unit; waiting for it here would block.
            run("systemctl", "start", "--no-block", WEB_UNIT, "nginx.service", "forensic-triage-update-check.timer")
            return ""
        run("systemctl", "start", "forensic-triage-update-check.timer")
        if run("nginx", "-t").returncode == 0:
            run("systemctl", "reload-or-restart", "nginx.service")
        for name in self._own_units(journal["entries"]):
            if not name.endswith(".timer"):
                run("systemctl", "try-restart", name)
        active = run("systemctl", "is-active", "--quiet", WEB_UNIT).returncode == 0
        if journal.get("reached") != "prepared" or not active:
            run("systemctl", "restart", WEB_UNIT)
        root = journal["entries"].get(paths["runtime_link"], {}).get("target", "")
        return "" if self.healthy(paths["web_port"], paths["health_seconds"], root) else "ANTWORTET ABER NICHT"

    def recover(self, *, live: bool, status: str, reason: str = "") -> int:
        for name in self.system.listdir(self.private):
            if name in {"update-transaction.new", "update-transaction.done"} or name.startswith("update-work."):
                self.system.remove_tree(f"{self.private}/{name}")
        journal = self.load()
        if journal is None:
            self.close_stale_status(status)
            return 0
        paths = journal["paths"]
        self._sweep(journal["entries"])
        if journal["state"] == "committed":
            self.finish(journal)
            self.log(f"Update auf {journal['target']} war bereits vollständig; Abschluss nachgeholt.")
            return 0
        journal.setdefault("reached", journal["state"])
        journal.setdefault("reason", reason or "UPDATE UNTERBROCHEN")
        self.log(f"Update auf {journal['target']} nicht abgeschlossen (Stand {journal['reached']}); stelle "
                 f"{journal['previous_version']} wieder her.")
        try:
            self.system.remove(f"{self.directory}/reserve")
            blocked = self._started_uncovered(journal)
            if blocked:
                raise TransactionError("Systemmigration ist nicht umkehrbar: " + ", ".join(blocked))
            self._save(journal, "rolling_back")
            problem = self._restart_services(journal, self.restore(journal), live)
        except (TransactionError, OSError, KeyError, TypeError) as exc:
            self.log(f"WIEDERHERSTELLUNG FEHLGESCHLAGEN: {exc}")
            if live:
                self.system.run("systemctl", "stop", WEB_UNIT)
            try:
                journal["error"] = str(exc)[:300]
                self._save(journal, "rollback_failed")
                self.write_status(paths, "error", f"{journal['reason']} – WIEDERHERSTELLUNG FEHLGESCHLAGEN, "
                                  "EINGRIFF AM GERÄT ERFORDERLICH", journal["target"], journal["previous_version"])
            except (OSError, KeyError, TypeError) as second:
                self.log(f"Status nicht schreibbar: {second}")
            return 1
        outcome = "VORVERSION WIEDERHERGESTELLT" + (f", {problem}" if problem else "")
        self._note_history(paths["migration_state"], f"{journal['target']}: {journal['reason']}; {outcome}")
        self.write_status(paths, "error", f"{journal['reason']} — {outcome}", journal["target"],
                          journal["previous_version"])
        self._close()
        for note in self.notes:
            self.log(f"Hinweis: {note}")
        self.log(outcome)
        return 0

    # -------------------------------------------------------------- health
    def _main_process(self, root: str) -> str:
        """Main process of the active web service, if it runs from *root*."""
        if self.system.run("systemctl", "is-active", "--quiet", WEB_UNIT).returncode != 0:
            return ""
        process = self.system.run("systemctl", "show", "-p", "MainPID", "--value", WEB_UNIT).stdout.strip()
        if not process.isdigit() or process == "0":
            return ""
        try:
            directory = os.readlink(self.system.path(f"/proc/{process}/cwd"))
        except OSError:
            return ""
        return process if not root or directory == os.path.realpath(root) else ""

    def healthy(self, port: int, seconds: float, root: str = "", units: list[str] | None = None) -> bool:
        """The service runs from the expected release, answers, and still does two seconds later."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            process = self._main_process(root)
            if process and self.system.answers(port):
                self.sleep(2)
                if self._main_process(root) == process and self.system.answers(port) and all(
                        self.system.run("systemctl", "is-active", "--quiet", unit).returncode == 0
                        for unit in ["nginx.service", *(units or [])]):
                    return True
            self.sleep(1)
        return False


# ------------------------------------------------------------------ command line

def _lock(system: System) -> int | None:
    descriptor = os.open(system.path(LOCK_FILE), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(descriptor)
        return None
    return descriptor


def _absolute(value: str) -> str:
    if not value.startswith("/") or ".." in value.split("/") or "\n" in value:
        raise argparse.ArgumentTypeError("absoluter Pfad erwartet")
    return "/" + "/".join(part for part in value.split("/") if part)


def health_units(candidate: str, system: System) -> list[str]:
    policy = system.path(f"{candidate}/deploy/release-policy.json")
    return list(json.loads(policy.read_text(encoding="utf-8")).get("health_units", [])) if policy.exists() else []


def main(argv: list[str] | None = None, system: System | None = None) -> int:
    parser = argparse.ArgumentParser(prog="update_transaction.py")
    parser.add_argument("--private", type=_absolute, default=os.path.dirname(
        os.environ.get("FORENSIC_TRIAGE_MIGRATION_STATE", f"{PRIVATE}/system-migrations.json")))
    commands = parser.add_subparsers(dest="command", required=True)
    begin = commands.add_parser("begin")
    for name in ("--candidate", "--runtime-link", "--config", "--signers", "--migration-state", "--status"):
        begin.add_argument(name, type=_absolute, required=True)
    begin.add_argument("--credentials", type=_absolute, action="append", default=[])
    begin.add_argument("--directory", type=_absolute, action="append", default=[])
    begin.add_argument("--target", required=True)
    begin.add_argument("--target-version", required=True)
    begin.add_argument("--previous-version", required=True)
    for name in ("mark-switching", "commit", "install-recovery", "status"):
        commands.add_parser(name)
    health = commands.add_parser("health")
    health.add_argument("--candidate", type=_absolute, required=True)
    for item in (begin, health):
        item.add_argument("--web-port", type=int, required=True)
        item.add_argument("--health-seconds", type=float, default=30)
    recover = commands.add_parser("recover")
    where = recover.add_mutually_exclusive_group(required=True)
    where.add_argument("--live", action="store_true")
    where.add_argument("--boot", action="store_true")
    recover.add_argument("--lock-held", action="store_true", help="nur für den Updater, der die Sperre selbst hält")
    recover.add_argument("--reason", default="")
    args = parser.parse_args(argv)
    system = system or System()
    transaction = Transaction(args.private, system)
    try:
        if args.command == "begin":
            paths = {
                "candidate": args.candidate, "runtime_link": args.runtime_link, "config": args.config,
                "migration_state": args.migration_state, "status": args.status, "target_version": args.target_version,
                "credentials": args.credentials, "directories": args.directory,
                "web_port": args.web_port, "health_seconds": args.health_seconds,
                "files": ["/etc/nginx/sites-available/forensic-triage", "/etc/nginx/sites-enabled/forensic-triage",
                          "/etc/systemd/journald.conf.d/forensic-triage.conf", args.signers, args.migration_state,
                          args.runtime_link, f"{args.runtime_link}.previous", f"{args.runtime_link}.next"],
            }
            transaction.begin(paths, args.target, args.previous_version, Path(__file__).read_bytes())
        elif args.command == "mark-switching":
            transaction.mark("switching")
        elif args.command == "commit":
            transaction.commit()
        elif args.command == "install-recovery":
            transaction.install_recovery(Path(__file__).read_bytes())
        elif args.command == "health":
            return 0 if transaction.healthy(args.web_port, args.health_seconds, args.candidate,
                                            health_units(args.candidate, system)) else 1
        elif args.command == "status":
            journal = transaction.load()
            print(json.dumps({key: journal.get(key) for key in ("state", "target", "previous_version", "reason", "error",
                                                                "history")} if journal else None, ensure_ascii=False, indent=1))
        else:
            if not args.lock_held and _lock(system) is None:
                print("Ein Update läuft gerade; keine Wiederherstellung nötig.")
                return 0
            status = os.environ.get("FORENSIC_TRIAGE_UPDATE_STATE_FILE", f"{args.private}/update-status.env")
            return transaction.recover(live=args.live, status=status, reason=args.reason)
        return 0
    except (TransactionError, OSError, ValueError, KeyError) as exc:
        print(f"UPDATE-TRANSAKTION FEHLGESCHLAGEN: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
