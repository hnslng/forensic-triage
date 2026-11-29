"""Descriptor-based, read-only access to regular files on a verified evidence mount.

This is the only sanctioned way for TRIAGE//BOX code to open file *contents* on
an evidence medium (container directory indexing today, a later targeted file
preview). It is deliberately narrow:

* Callers pass an inventory-relative path, never an arbitrary host path.
* Every path component is opened relative to an already opened directory
  descriptor with ``O_NOFOLLOW``. A symlink anywhere in the path is rejected,
  never followed, and a component swapped between check and open cannot
  redirect the access, because no path string is ever resolved twice.
* Each opened component must stay on the device (``st_dev``) of the verified
  mount root. Bind or nested mounts below the root are rejected.
* The final object must be a regular file. FIFOs, sockets, device nodes and
  directories are refused (the final open uses ``O_NONBLOCK`` so a FIFO cannot
  block before it is rejected).

The component walk uses only POSIX ``openat`` semantics (``dir_fd``), which are
available on every supported Linux and also on macOS for synthetic tests.
Linux ``openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`` would give the same
guarantee in one call; the walk is used everywhere so that one audited
implementation exists and there is no weaker fallback path.
"""

from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass

ACCESS_LAYER_VERSION = 1

# Stable, documented error codes. They appear in container index records.
INVALID_PATH = "invalid_path"
SYMLINK_REJECTED = "symlink_rejected"
NOT_REGULAR = "not_regular_file"
OUTSIDE_FILESYSTEM = "outside_evidence_filesystem"
NOT_FOUND = "not_found"
TOO_LARGE = "too_large"
IO_ERROR = "io_error"
ROOT_INVALID = "root_invalid"

ERROR_MESSAGES = {
    INVALID_PATH: "Unzulässiger Pfad; Dateizugriff aus Sicherheitsgründen verweigert.",
    SYMLINK_REJECTED: "Symbolischer Link; Dateizugriff aus Sicherheitsgründen verweigert.",
    NOT_REGULAR: "Keine reguläre Datei; Dateizugriff aus Sicherheitsgründen verweigert.",
    OUTSIDE_FILESYSTEM: "Pfad verlässt das Dateisystem des Beweismediums; Zugriff verweigert.",
    NOT_FOUND: "Datei nicht mehr vorhanden.",
    TOO_LARGE: "Datei überschreitet die zulässige Größe für diesen Zugriff.",
    IO_ERROR: "Lesefehler beim sicheren Öffnen.",
    ROOT_INVALID: "Beweismedium-Wurzel ist kein verifiziertes Verzeichnis.",
}

MAX_COMPONENTS = 256
MAX_COMPONENT_BYTES = 255
MAX_PATH_BYTES = 4096

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_NOCTTY = getattr(os, "O_NOCTTY", 0)


class EvidenceAccessError(OSError):
    """A refused or failed evidence access with a stable ``code``."""

    def __init__(self, code: str, relative: str = "", detail: str = "") -> None:
        super().__init__(ERROR_MESSAGES.get(code, code))
        self.code = code
        self.relative = relative
        self.detail = detail

    def as_record(self) -> dict[str, str]:
        return {"access_error": self.code, "error": ERROR_MESSAGES.get(self.code, self.code)}


def validate_relative_path(value: object) -> tuple[str, ...]:
    """Split an inventory path into safe components or raise ``INVALID_PATH``."""
    if not isinstance(value, str) or not value:
        raise EvidenceAccessError(INVALID_PATH, str(value))
    # A backslash is an ordinary filename character on Linux (ext4); only "/" separates.
    if "\x00" in value or value.startswith("/"):
        raise EvidenceAccessError(INVALID_PATH, value)
    try:
        encoded = os.fsencode(value)
    except (UnicodeError, ValueError) as exc:
        raise EvidenceAccessError(INVALID_PATH, value) from exc
    if len(encoded) > MAX_PATH_BYTES:
        raise EvidenceAccessError(INVALID_PATH, value)
    parts = value.split("/")
    if len(parts) > MAX_COMPONENTS:
        raise EvidenceAccessError(INVALID_PATH, value)
    for part in parts:
        if part in {"", ".", ".."} or len(os.fsencode(part)) > MAX_COMPONENT_BYTES:
            raise EvidenceAccessError(INVALID_PATH, value)
    return tuple(parts)


@dataclass(frozen=True)
class OpenedEvidenceFile:
    """An open, verified regular file. The caller owns ``fd`` until closed."""

    fd: int
    relative: str
    size: int
    st_dev: int
    st_ino: int

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass


class EvidenceRoot:
    """A held descriptor for a verified, read-only mounted evidence filesystem."""

    def __init__(self, mount_root: os.PathLike[str] | str, *, partition_slot: str = "",
                 expected_st_dev: int | None = None) -> None:
        self.mount_root = os.fspath(mount_root)
        self.partition_slot = partition_slot
        try:
            fd = os.open(self.mount_root, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        except OSError as exc:
            raise EvidenceAccessError(ROOT_INVALID, ".", str(exc)) from exc
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or (expected_st_dev is not None and info.st_dev != expected_st_dev):
            os.close(fd)
            raise EvidenceAccessError(ROOT_INVALID, ".")
        self._fd: int | None = fd
        self.st_dev = info.st_dev

    def __enter__(self) -> "EvidenceRoot":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None

    def open_regular(self, relative: str, *, max_bytes: int | None = None) -> OpenedEvidenceFile:
        """Open one regular file below the root without following any symlink."""
        if self._fd is None:
            raise EvidenceAccessError(ROOT_INVALID, relative)
        parts = validate_relative_path(relative)
        current = self._fd
        opened: list[int] = []
        try:
            for index, part in enumerate(parts):
                final = index == len(parts) - 1
                flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NOCTTY
                flags |= _O_NONBLOCK if final else _O_DIRECTORY
                try:
                    fd = os.open(part, flags, dir_fd=current)
                except OSError as exc:
                    raise _classify_open_error(exc, relative, current, part) from exc
                opened.append(fd)
                info = os.fstat(fd)
                if info.st_dev != self.st_dev:
                    raise EvidenceAccessError(OUTSIDE_FILESYSTEM, relative)
                if stat.S_ISLNK(info.st_mode):  # defensive; O_NOFOLLOW already refuses
                    raise EvidenceAccessError(SYMLINK_REJECTED, relative)
                if final:
                    if not stat.S_ISREG(info.st_mode):
                        raise EvidenceAccessError(NOT_REGULAR, relative)
                    if max_bytes is not None and info.st_size > max_bytes:
                        raise EvidenceAccessError(TOO_LARGE, relative)
                    if _O_NONBLOCK:
                        os.set_blocking(fd, True)
                    opened.pop()
                    return OpenedEvidenceFile(fd, relative, int(info.st_size), info.st_dev, info.st_ino)
                if not stat.S_ISDIR(info.st_mode):
                    raise EvidenceAccessError(NOT_REGULAR, relative)
                current = fd
            raise EvidenceAccessError(INVALID_PATH, relative)
        finally:
            for fd in opened:
                os.close(fd)


def _classify_open_error(exc: OSError, relative: str, parent_fd: int, part: str) -> EvidenceAccessError:
    if exc.errno in {errno.ELOOP, getattr(errno, "EMLINK", -1), errno.ENOTDIR}:
        # O_NOFOLLOW on a symlink yields ELOOP (Linux) or EMLINK/ELOOP (BSD);
        # O_DIRECTORY on a non-directory yields ENOTDIR. Distinguish via lstat.
        try:
            info = os.stat(part, dir_fd=parent_fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                return EvidenceAccessError(SYMLINK_REJECTED, relative)
            return EvidenceAccessError(NOT_REGULAR, relative)
        except OSError:
            return EvidenceAccessError(SYMLINK_REJECTED, relative)
    if exc.errno == errno.ENOENT:
        return EvidenceAccessError(NOT_FOUND, relative)
    if exc.errno in {errno.ENXIO, errno.EACCES, errno.EPERM, getattr(errno, "EOPNOTSUPP", -1)}:
        # ENXIO: socket/FIFO without peer; EACCES on device nodes of a nodev mount.
        try:
            info = os.stat(part, dir_fd=parent_fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                return EvidenceAccessError(NOT_REGULAR, relative)
        except OSError:
            pass
    return EvidenceAccessError(IO_ERROR, relative, f"errno {exc.errno}")


def object_type_for_mode(mode: int) -> str:
    """Map an lstat mode to the documented inventory object type."""
    if stat.S_ISREG(mode):
        return "regular"
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISBLK(mode) or stat.S_ISCHR(mode):
        return "device"
    return "other"


TSK_TYPE_FOR_OBJECT = {
    "regular": "r/r", "directory": "d/d", "symlink": "l/l",
    "fifo": "p/p", "socket": "s/s", "device": "b/b", "other": "-/-",
}


def object_type_for_tsk(mode: str) -> str:
    """Map a TSK bodyfile mode string (e.g. ``r/rrwxr-xr-x``) to an object type."""
    kind = (mode.split("/", 1)[1][:1] if "/" in mode else mode[:1]) or "-"
    return {"r": "regular", "d": "directory", "l": "symlink", "p": "fifo", "s": "socket",
            "b": "device", "c": "device", "h": "other", "w": "other", "v": "other"}.get(kind, "other")
