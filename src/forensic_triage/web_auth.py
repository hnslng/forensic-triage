"""Local web unlock for a single-operator forensic appliance.

* The operator passphrase is set **on the device** with
  ``forensic-triage-web-passphrase`` (no default password, nothing in Git,
  no plaintext in configuration). Only a scrypt hash (``hashlib.scrypt``,
  RFC 7914) with a random salt is stored, by default in
  ``/etc/forensic-triage/web-auth.json``: owned by root, readable by the web service, by nobody else.
* Without a configured passphrase the web API stays locked (fail closed).
* Sessions are random 256-bit tokens in an ``HttpOnly; SameSite=Strict``
  cookie. The server keeps only their SHA-256, an idle and an absolute
  expiry and a per-session CSRF token. Sessions live in RAM: a service
  restart logs everybody out.
* Failed unlock attempts are slowed down per client and globally.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

AUTH_FILE_ENV = "FORENSIC_TRIAGE_WEB_AUTH_FILE"
DEFAULT_AUTH_FILE = Path("/etc/forensic-triage/web-auth.json")
SESSION_COOKIE = "triage_session"
SERVICE_GROUP = "triagebox-web"
MIN_PASSPHRASE_LENGTH = 10
MAX_PASSPHRASE_LENGTH = 1024
SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN = 2**14, 8, 1, 32


def auth_file_path() -> Path:
    return Path(os.environ.get(AUTH_FILE_ENV) or DEFAULT_AUTH_FILE)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=dklen,
                          maxmem=128 * r * (n + p + 2) * 2)


def validate_new_passphrase(passphrase: str) -> None:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(f"Passphrase muss mindestens {MIN_PASSPHRASE_LENGTH} Zeichen haben.")
    if len(passphrase) > MAX_PASSPHRASE_LENGTH:
        raise ValueError("Passphrase ist zu lang.")


def hash_passphrase(passphrase: str) -> dict[str, Any]:
    validate_new_passphrase(passphrase)
    salt = secrets.token_bytes(16)
    digest = _derive(passphrase, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN)
    return {"version": 1, "algorithm": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
            "dklen": SCRYPT_DKLEN, "salt": _b64(salt), "hash": _b64(digest),
            "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}


def service_group() -> int | None:
    """Group of the installed, unprivileged web service; only root can grant it access."""
    if os.geteuid() != 0:
        return None
    import grp

    try:
        return grp.getgrnam(SERVICE_GROUP).gr_gid
    except KeyError:
        return None


def write_auth_file(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".web-auth-", dir=path.parent)
    try:
        group = service_group()
        if group is not None:
            os.fchown(descriptor, -1, group)
        os.fchmod(descriptor, 0o600 if group is None else 0o640)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(record, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


class Credential:
    """Loaded passphrase verifier; reloaded when the file changes."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or auth_file_path()
        self._lock = threading.Lock()
        self._loaded: tuple[float, dict[str, Any]] | None = None
        self._dummy_salt = secrets.token_bytes(16)

    def _load(self) -> dict[str, Any] | None:
        try:
            info = self.path.stat()
        except OSError:
            return None
        if stat.S_IMODE(info.st_mode) & 0o022:
            return None  # group/world-writable verifier is not trusted
        with self._lock:
            if self._loaded and self._loaded[0] == info.st_mtime:
                return self._loaded[1]
            try:
                record = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
            if not isinstance(record, dict) or record.get("algorithm") != "scrypt":
                return None
            self._loaded = (info.st_mtime, record)
            return record

    def configured(self) -> bool:
        return self._load() is not None

    def fingerprint(self) -> str:
        """Changes whenever a new passphrase is set."""
        record = self._load() or {}
        return f"{record.get('salt', '')}:{record.get('hash', '')}"

    def verify(self, passphrase: object) -> bool:
        record = self._load()
        text = passphrase if isinstance(passphrase, str) and len(passphrase) <= MAX_PASSPHRASE_LENGTH else ""
        if record is None:
            _derive(text, self._dummy_salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN)  # uniform cost
            return False
        try:
            salt = base64.b64decode(record["salt"])
            expected = base64.b64decode(record["hash"])
            n, r, p = int(record["n"]), int(record["r"]), int(record["p"])
            if n < 2**14 or r < 8 or p < 1:
                return False
            actual = _derive(text, salt, n, r, p, len(expected))
        except (KeyError, TypeError, ValueError):
            return False
        return bool(text) and hmac.compare_digest(actual, expected)


@dataclass
class Session:
    csrf: str
    created: float
    last_seen: float
    client: str
    expires_idle: float = 0.0
    meta: dict[str, Any] = field(default_factory=dict)


class SessionStore:
    def __init__(self, idle_seconds: float = 1800, absolute_seconds: float = 12 * 3600,
                 max_sessions: int = 8, clock=time.monotonic) -> None:
        self.idle_seconds = idle_seconds
        self.absolute_seconds = absolute_seconds
        self.max_sessions = max_sessions
        self.clock = clock
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode("ascii", "replace")).hexdigest()

    def create(self, client: str) -> tuple[str, Session]:
        token = secrets.token_urlsafe(32)
        now = self.clock()
        session = Session(csrf=secrets.token_urlsafe(32), created=now, last_seen=now, client=client)
        with self._lock:
            self._purge(now)
            while len(self._sessions) >= self.max_sessions:
                oldest = min(self._sessions, key=lambda key: self._sessions[key].last_seen)
                del self._sessions[oldest]
            self._sessions[self._key(token)] = session
        return token, session

    def _purge(self, now: float) -> None:
        for key in [key for key, item in self._sessions.items() if self._expired(item, now)]:
            del self._sessions[key]

    def _expired(self, session: Session, now: float) -> bool:
        return now - session.last_seen > self.idle_seconds or now - session.created > self.absolute_seconds

    def get(self, token: str | None, *, touch: bool = True) -> tuple[Session | None, str]:
        """Return (session, state) with state in ok / missing / expired / invalid."""
        if not token:
            return None, "missing"
        if len(token) > 128 or not token.isascii():
            return None, "invalid"
        key = self._key(token)
        now = self.clock()
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                return None, "invalid"
            if self._expired(session, now):
                del self._sessions[key]
                return None, "expired"
            if touch:
                session.last_seen = now
            return session, "ok"

    def revoke(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._sessions.pop(self._key(token), None)

    def remaining(self, session: Session) -> int:
        now = self.clock()
        return max(0, int(min(self.idle_seconds - (now - session.last_seen),
                              self.absolute_seconds - (now - session.created))))


LOCAL_CLIENTS = {"127.0.0.1", "::1"}


class LoginThrottle:
    """Per-client exponential delay; many failures overall tighten it further.

    There is deliberately no global block: other network participants must not be
    able to lock out the operator. While the global limit is exceeded, a client
    that has already failed has to wait, a client without failures still gets one
    attempt, and the local console is never affected by other clients.
    """

    def __init__(self, free_attempts: int = 3, base_delay: float = 5.0, max_delay: float = 900.0,
                 global_window: float = 600.0, global_limit: int = 30, clock=time.monotonic) -> None:
        self.free_attempts = free_attempts
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.global_window = global_window
        self.global_limit = global_limit
        self.clock = clock
        self._clients: dict[str, tuple[int, float]] = {}
        self._global: list[float] = []
        self._in_flight: set[str] = set()
        self._lock = threading.Lock()

    def begin(self, client: str) -> bool:
        """Reserve the one running attempt of a client."""
        with self._lock:
            if client in self._in_flight:
                return False
            self._in_flight.add(client)
            return True

    def end(self, client: str) -> None:
        with self._lock:
            self._in_flight.discard(client)

    def retry_after(self, client: str) -> int:
        now = self.clock()
        with self._lock:
            self._global = [item for item in self._global if now - item < self.global_window]
            failures, blocked_until = self._clients.get(client, (0, 0.0))
            wait = max(0, int(blocked_until - now + 0.999))
            if failures and client not in LOCAL_CLIENTS and len(self._global) >= self.global_limit:
                wait = max(wait, int(self.global_window - (now - self._global[0])), 1)
            return wait

    def failure(self, client: str) -> int:
        now = self.clock()
        with self._lock:
            failures, _blocked = self._clients.get(client, (0, 0.0))
            failures += 1
            delay = 0.0
            if failures > self.free_attempts:
                delay = min(self.max_delay, self.base_delay * 2 ** (failures - self.free_attempts - 1))
            self._clients[client] = (failures, now + delay)
            self._global.append(now)
            if len(self._clients) > 1024:
                self._clients.pop(next(iter(self._clients)))
            return int(delay + 0.999)

    def success(self, client: str) -> None:
        with self._lock:
            self._clients.pop(client, None)


def passphrase_cli() -> None:
    """``forensic-triage-web-passphrase``: set the web unlock passphrase on the device."""
    parser = argparse.ArgumentParser(prog="forensic-triage-web-passphrase",
                                     description="Web-Entsperrung der TRIAGE//BOX setzen oder ändern.")
    parser.add_argument("--file", type=Path, default=auth_file_path(),
                        help=f"Verifier-Datei (Standard: {auth_file_path()})")
    parser.add_argument("--status", action="store_true", help="nur anzeigen, ob eine Passphrase eingerichtet ist")
    args = parser.parse_args()
    if args.status:
        print("eingerichtet" if Credential(args.file).configured() else "nicht eingerichtet")
        return
    if not sys.stdin.isatty():
        raise SystemExit("Passphrase nur interaktiv am Gerät eingeben (kein Pipe-/Skriptbetrieb).")
    first = getpass.getpass("Neue Passphrase (mind. 10 Zeichen): ")
    second = getpass.getpass("Passphrase wiederholen: ")
    if first != second:
        raise SystemExit("Eingaben stimmen nicht überein. Nichts geändert.")
    try:
        record = hash_passphrase(first)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    write_auth_file(args.file, record)
    print(f"Web-Entsperrung gespeichert: {args.file} (nur scrypt-Hash, nur für root und den Webdienst lesbar). "
          "Laufende Sitzungen enden beim nächsten Dienstneustart.")


if __name__ == "__main__":
    passphrase_cli()
