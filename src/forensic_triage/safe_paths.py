"""Path access for root code that shares directories with a less trusted service (Alpha 91, AP3).

Three areas are kept apart:

* **spool** (``/var/lib/triagebox-spool``): uploads. Written by the web service.
* **settings** (``FORENSIC_TRIAGE_SETTINGS_ROOT``): operator profiles. Written by the web service.
* **private** (``/var/lib/forensic-triage``, ``/etc/forensic-triage``): update status, migration
  history, backups, update journal, keys. Written by root only.

From Alpha 92 on the web service is no longer root. A process that owns a directory can replace
anything in it by a symbolic link, so root must never resolve a path component that somebody else
controls. The rule implemented here: symbolic links are followed only while every directory passed
so far is controlled by root (or by the calling user). After the first other directory any
symbolic link is an error. All accesses use directory descriptors, so a later swap has no effect.

Standard library only: the updater runs this file with ``python3 -I`` before anything else.
"""

from __future__ import annotations

import argparse
import errno
import os
import re
import secrets
import stat
import sys
from pathlib import Path, PurePosixPath

DEFAULT_SPOOL = "/var/lib/triagebox-spool"
DEFAULT_PACKAGE = f"{DEFAULT_SPOOL}/offline-update.tbu"
# Until Alpha 90 the upload shared the directory of the migration history. Existing
# configurations name that path explicitly; it is mapped, the file itself stays unchanged.
LEGACY_PACKAGE = "/var/lib/forensic-triage/offline-update.tbu"
MAX_LINKS = 40
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_TRAVERSE = _DIRECTORY | getattr(os, "O_PATH", 0)


class UnsafePathError(OSError):
    """A path leads through a component that somebody else controls."""

    def __init__(self, message: str) -> None:
        super().__init__(errno.EPERM, message)

    def __str__(self) -> str:
        return str(self.strerror)


def offline_package_path(configured: str | None) -> Path:
    """Upload location; the shared location of Alpha 90 and earlier is replaced by the spool."""
    value = (configured or "").strip()
    return Path(DEFAULT_PACKAGE if value in {"", LEGACY_PACKAGE} else value)


def _trusted_uid(uid: int) -> bool:
    return uid == 0 or uid == os.geteuid()


def _entry_controlled(directory: os.stat_result, entry: os.stat_result) -> bool:
    """Only trusted users can replace *entry* inside *directory*."""
    if not _trusted_uid(directory.st_uid):
        return False
    if directory.st_mode & 0o022 == 0:
        return True
    return bool(directory.st_mode & stat.S_ISVTX) and _trusted_uid(entry.st_uid)


def _parts(path: Path | str) -> list[str]:
    text = str(path)
    parts = text.split("/")
    if not text.startswith("/") or "\0" in text or "\n" in text or ".." in parts:
        raise UnsafePathError(f"Unzulässiger Pfad: {text[:120]}")
    return [part for part in parts if part not in {"", "."}]


def open_directory(path: Path | str) -> tuple[int, bool]:
    """Open a directory; return its descriptor and whether only trusted users control the way to it."""
    pending, resolved, links, trusted = _parts(path), [], 0, True
    descriptor = os.open("/", _TRAVERSE)
    try:
        while pending:
            name = pending.pop(0)
            entry = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            trusted = trusted and _entry_controlled(os.fstat(descriptor), entry)
            if stat.S_ISLNK(entry.st_mode):
                links += 1
                if not trusted or links > MAX_LINKS:
                    raise UnsafePathError(f"Symbolischer Link in fremd beschreibbarem Pfad: {str(path)[:120]}")
                target = os.readlink(name, dir_fd=descriptor)
                # *resolved* contains no links, so a textual ".." is exact here.
                absolute = os.path.normpath("/" + "/".join(resolved + [target]) if not target.startswith("/") else target)
                pending, resolved = _parts(absolute) + pending, []
                following = os.open("/", _TRAVERSE)
            else:
                following = os.open(name, _TRAVERSE, dir_fd=descriptor)
                resolved.append(name)
            os.close(descriptor)
            descriptor = following
        info = os.fstat(descriptor)
        own = _trusted_uid(info.st_uid) and info.st_mode & 0o022 == 0
        readable = os.open(".", _DIRECTORY, dir_fd=descriptor)
        os.close(descriptor)
        descriptor = -1
        return readable, trusted and own
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def require_private(path: Path | str) -> None:
    """Refuse unless the nearest existing directory at or above *path* is controlled by root only."""
    current = PurePosixPath("/" + "/".join(_parts(path)))
    while True:
        try:
            descriptor, trusted = open_directory(str(current))
        except FileNotFoundError:
            current = current.parent
            continue
        os.close(descriptor)
        if not trusted:
            raise UnsafePathError(f"Bereich ist nicht ausschließlich durch root beschreibbar: {current}")
        return


def open_regular(path: Path | str, limit: int) -> int:
    """Open a regular file for reading. The file itself is never a link, FIFO, device or hard link."""
    parent, name = os.path.split(str(path))
    directory, _trusted = open_directory(parent)
    try:
        # O_NONBLOCK: a planted FIFO must not block the updater.
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        except OSError as exc:
            if exc.errno in {errno.ELOOP, errno.EMLINK}:
                raise UnsafePathError(f"Symbolischer Link statt Datei: {str(path)[:120]}") from exc
            raise
    finally:
        os.close(directory)
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
        os.close(descriptor)
        raise UnsafePathError(f"Keine einfache reguläre Datei oder zu groß: {str(path)[:120]}")
    return descriptor


def read_regular(path: Path | str, limit: int) -> bytes:
    with os.fdopen(open_regular(path, limit), "rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise UnsafePathError(f"Datei ist zu groß: {str(path)[:120]}")
    return raw


def create_file(directory: int, name: str, mode: int = 0o600) -> tuple[int, str]:
    """Create a fresh temporary file next to *name*; returns descriptor and temporary name."""
    temporary = f".{name}.{secrets.token_hex(8)}"
    return os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode,
                   dir_fd=directory), temporary


def write_new(directory: int, name: str, raw: bytes, mode: int = 0o600) -> bool:
    """Write *name* into an open directory unless something of that name exists already."""
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
        return False
    except FileNotFoundError:
        pass
    descriptor, temporary = create_file(directory, name, mode)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        temporary = ""
        os.fsync(directory)
    finally:
        if temporary:
            os.unlink(temporary, dir_fd=directory)
    return True


def discard(path: Path | str) -> None:
    """Remove one directory entry (never what a link points to)."""
    parent, name = os.path.split(str(path))
    try:
        directory, _trusted = open_directory(parent)
    except FileNotFoundError:
        return
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode):
            os.unlink(name, dir_fd=directory)
    except FileNotFoundError:
        pass
    finally:
        os.close(directory)


def ingest(source: Path | str, destination: Path | str, limit: int) -> int:
    """Copy an upload out of the spool into the private area; afterwards nobody else can change it."""
    require_private(os.path.dirname(str(destination)))
    os.makedirs(os.path.dirname(str(destination)), mode=0o700, exist_ok=True)
    incoming = open_regular(source, limit)
    with os.fdopen(incoming, "rb") as reader:
        directory, _trusted = open_directory(os.path.dirname(str(destination)))
        try:
            descriptor, temporary = create_file(directory, os.path.basename(str(destination)))
            try:
                total = 0
                with os.fdopen(descriptor, "wb") as writer:
                    while chunk := reader.read(1024 * 1024):
                        total += len(chunk)
                        if total > limit:
                            raise UnsafePathError("Offline-Paket überschreitet die erlaubte Größe.")
                        writer.write(chunk)
                    writer.flush()
                    os.fsync(writer.fileno())
                os.rename(temporary, os.path.basename(str(destination)), src_dir_fd=directory, dst_dir_fd=directory)
                temporary = ""
            finally:
                if temporary:
                    os.unlink(temporary, dir_fd=directory)
        finally:
            os.close(directory)
    return total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safe_paths.py")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("package-path").add_argument("configured", nargs="?", default="")
    commands.add_parser("require-private").add_argument("paths", nargs="+")
    take = commands.add_parser("ingest")
    take.add_argument("source")
    take.add_argument("destination")
    take.add_argument("limit")
    commands.add_parser("discard").add_argument("path")
    args = parser.parse_args(argv)
    try:
        if args.command == "package-path":
            print(offline_package_path(args.configured))
        elif args.command == "require-private":
            for path in args.paths:
                require_private(path)
        elif args.command == "ingest":
            if not re.fullmatch(r"[1-9][0-9]{0,11}", args.limit):
                raise UnsafePathError("Ungültige Größengrenze.")
            ingest(args.source, args.destination, int(args.limit))
        else:
            discard(args.path)
        return 0
    except OSError as exc:
        print(f"PFADPRÜFUNG FEHLGESCHLAGEN: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
