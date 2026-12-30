"""Cross-process side of the action coordination: advisory file locks.

The web service decides atomically under one in-process lock *and* holds one of
these locks for as long as an action runs. A scan worker inherits the locks of
its sighting, so they stay held while the worker lives, even if the web service
is restarted. The updater script takes the same activity lock.

* ``activity.lock``  shared: any sighting, recovery or ejection; exclusive: update, power
* ``device-*.lock``  exclusive: one device
* ``case-*.lock``    shared: sighting, recovery, evaluation; exclusive: removal

Since Alpha 92 the installed service runs without rights. The activity lock then belongs to root: the
service opens it read-only (enough for ``flock``) and cannot create or replace it. Its other locks concern
only the service and its workers and lie in its own runtime directory (``FORENSIC_TRIAGE_OWN_LOCK_DIR``).
"""

from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - not a POSIX platform
    fcntl = None


def lock_directory(guard_file: Path) -> Path:
    configured = os.environ.get("FORENSIC_TRIAGE_LOCK_DIR", "").strip()
    return Path(configured) if configured else guard_file.parent / "forensic-triage-locks"


def _name(prefix: str, key: str) -> str:
    return f"{prefix}-{hashlib.sha256(key.encode('utf-8', 'surrogateescape')).hexdigest()[:32]}.lock"


def device_lock_name(device: str) -> str:
    return _name("device", device)


def case_lock_name(case_key: str) -> str:
    return _name("case", case_key)


ACTIVITY_LOCK = "activity.lock"


class HeldLocks:
    """A set of locks that is acquired step by step and released together."""

    def __init__(self, directory: Path) -> None:
        own = os.environ.get("FORENSIC_TRIAGE_OWN_LOCK_DIR", "").strip()
        self.shared = directory if own else None  # directory of root with the activity lock
        self.directory = Path(own) if own else directory
        self.descriptors: list[int] = []

    def acquire(self, name: str, *, shared: bool) -> bool:
        """Non-blocking; ``False`` if another process or action holds a conflicting lock."""
        if self.shared is not None and name == ACTIVITY_LOCK:
            try:
                descriptor = os.open(self.shared / name, os.O_RDONLY)
            except OSError as exc:
                logging.error("activity lock is not available: %s", exc)
                return False
        else:
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor = os.open(self.directory / name, os.O_RDWR | os.O_CREAT, 0o600)
        if fcntl is not None:
            try:
                fcntl.flock(descriptor, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
            except OSError:
                os.close(descriptor)
                return False
        self.descriptors.append(descriptor)
        return True

    def release(self) -> None:
        while self.descriptors:
            os.close(self.descriptors.pop())

    def __enter__(self) -> "HeldLocks":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()


def file_is_locked(path: Path) -> bool:
    """Whether another holder keeps an exclusive flock (used for the updater lock)."""
    if fcntl is None:
        return False
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    try:
        fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except OSError:
        return True
    finally:
        os.close(descriptor)
