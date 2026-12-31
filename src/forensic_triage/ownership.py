"""Recorded change of ownership of the stored data (Alpha 92 AP10).

``web_prepare.py`` uses this as root while the web service is stopped. Before anything changes hands, a
protocol of everything concerned is on disk: previous owner, mode, size, time, inode and - as far as the time
allows - the SHA-256 of the content. Only then the owners change, then every object is compared with the protocol.

* Cut off at any point, the next start continues from the protocol. The previous owners are never lost.
* ``give_back`` returns everything to the previous owners; later files get the owner of their directory.
* Contents are read, never written. Links are not followed, other file systems are not entered.

A protocol is a file with one JSON document per line, readable for root only:
``NNNNNN.new`` being written, nothing changed yet - ``.open`` complete, change under way - ``.done`` finished.

Standard library only; the file is started with ``python3 -I`` by way of ``web_prepare.py``.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import signal
import stat
import time
from typing import Any, Callable, Iterator

import safe_paths

FORMAT = "triagebox-ownership-v1"
STORE = "/var/lib/triagebox-ownership"
NAME = re.compile(r"(\d{6})\.(open|done)")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
QUIET = getattr(os, "O_NOATIME", 0)
HASH_SECONDS = 60.0   # an updater of Alpha 91 ends the whole update after 15 minutes
STALLED_SECONDS = 300
CHUNK = 1024 * 1024
_LINK_ERRORS = {errno.ELOOP, errno.EMLINK}


class OwnershipError(RuntimeError):
    pass


def say(text: str) -> None:
    print(text, flush=True)


class Progress:
    """Shows progress and ends the process if a storage device stops answering.

    The unit itself has no time limit: a large store may take long, but it must keep moving."""

    def __init__(self, stalled: int = STALLED_SECONDS, every: float = 15.0) -> None:
        self.stalled, self.every = stalled, every
        self.told = time.monotonic()
        self.armed = 0.0
        self.guarding = False

    def __enter__(self) -> "Progress":
        self.guarding = True
        signal.alarm(self.stalled)
        return self

    def __exit__(self, *_exc: object) -> None:
        self.guarding = False
        signal.alarm(0)

    def step(self, text: str = "") -> None:
        now = time.monotonic()
        if self.guarding and now - self.armed >= 1:
            self.armed = now
            signal.alarm(self.stalled)
        if text and now - self.told >= self.every:
            self.told = now
            say(text)


def _mount(descriptor: int) -> str:
    """Mount of an open directory: st_dev alone misses a bind mount of the same file system."""
    try:
        with open(f"/proc/self/fdinfo/{descriptor}", encoding="ascii") as stream:
            return next((line for line in stream if line.startswith("mnt_id:")), "")
    except OSError:
        return ""


def _open(name: str, flags: int, folder: int) -> int:
    try:
        return os.open(name, flags | QUIET, dir_fd=folder)
    except PermissionError:
        return os.open(name, flags, dir_fd=folder)


def _digest(descriptor: int, progress: Progress) -> str:
    value = hashlib.sha256()
    offset = 0
    while chunk := os.pread(descriptor, CHUNK, offset):
        value.update(chunk)
        offset += len(chunk)
        progress.step()
    return value.hexdigest()


def _sync_directory(path: str) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def owners_can_change(folder: int, uid: int, gid: int) -> bool:
    """exFAT and some network shares know no owners. Tried with a file of our own."""
    name = f".triagebox-owner-{os.getpid()}"
    before = os.fstat(folder)
    try:
        descriptor = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
    except PermissionError:
        return False
    try:
        os.fchown(descriptor, uid, gid)
        info = os.fstat(descriptor)
        return (info.st_uid, info.st_gid) == (uid, gid)
    except PermissionError:
        return False
    finally:
        os.close(descriptor)
        os.unlink(name, dir_fd=folder)
        try:
            os.utime(folder, ns=(before.st_atime_ns, before.st_mtime_ns))
        except OSError:
            pass


class Way:
    """Opens the parents of listed names. Consecutive names mostly share them; links are never followed."""

    def __init__(self, top: int) -> None:
        self.top = top
        self.open: list[tuple[str, int]] = []

    def parent(self, relative: str) -> tuple[int, str]:
        *folders, name = relative.split("/")
        if name in {"", ".", ".."} or ".." in folders:
            raise OwnershipError(f"Ungültiger Name im Protokoll: {relative[:120]!r}")
        same = 0
        while same < min(len(folders), len(self.open)) and self.open[same][0] == folders[same]:
            same += 1
        self.close(same)
        for folder in folders[same:]:
            self.open.append((folder, os.open(folder, DIRECTORY, dir_fd=self.open[-1][1] if self.open else self.top)))
        return (self.open[-1][1] if self.open else self.top), name

    def close(self, keep: int = 0) -> None:
        while len(self.open) > keep:
            os.close(self.open.pop()[1])


class Protocol:
    """Reads one complete protocol."""

    def __init__(self, path: str) -> None:
        self.path = path
        with open(path, encoding="utf-8") as stream:
            self.head = json.loads(stream.readline())
        if not isinstance(self.head, dict) or self.head.get("format") != FORMAT or \
                not isinstance(self.head.get("directory"), str):
            raise OwnershipError(f"Übergabeprotokoll ist nicht lesbar: {path}")

    def intact(self) -> bool:
        """The closing line of the inventory proves that everything before it is as written."""
        summary = hashlib.sha256()
        try:
            with open(self.path, "rb") as stream:
                for line in stream:
                    if line.startswith(b'{"objects":'):
                        return json.loads(line).get("lines_sha256") == summary.hexdigest()
                    summary.update(line)
        except ValueError:
            pass
        return False

    def rows(self) -> Iterator[dict[str, Any]]:
        with open(self.path, encoding="utf-8") as stream:
            next(stream)
            for line in stream:
                row = json.loads(line)
                if "objects" in row:
                    return  # results follow; the last one may have been cut off
                yield row


class Handover:
    """Hands data directories over to one user and keeps the protocols in *store*."""

    def __init__(self, uid: int, gid: int, store: str = STORE, going_back: Callable[[], bool] = lambda: False,
                 progress: Progress | None = None, hash_seconds: float = HASH_SECONDS) -> None:
        self.uid, self.gid, self.store = uid, gid, store
        self.going_back = going_back
        self.progress = progress or Progress()
        self.hash_seconds = hash_seconds

    # ---------------------------------------------------------------- store
    def _prepare_store(self) -> None:
        try:
            os.mkdir(self.store, 0o700)
            _sync_directory(os.path.dirname(self.store))
        except FileExistsError:
            pass
        info = os.lstat(self.store)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise OwnershipError(f"Protokollverzeichnis gehört nicht root: {self.store}")
        os.chmod(self.store, 0o700)

    def protocols(self, *states: str) -> list[str]:
        try:
            names = sorted(os.listdir(self.store))
        except FileNotFoundError:
            return []
        return [f"{self.store}/{name}" for name in names if (found := NAME.fullmatch(name)) and found[2] in states]

    # ------------------------------------------------------------ inventory
    def _foreign(self, info: os.stat_result) -> bool:
        return (info.st_uid, info.st_gid) != (self.uid, self.gid)

    def _walk(self, folder: int, device: int, mount: str, prefix: str,
              found: Callable[[str, os.stat_result, int], None]) -> None:
        """Report everything that belongs to somebody else, contents before their directory."""
        with os.scandir(folder) as entries:
            names = sorted(entry.name for entry in entries)
        for name in names:
            self.progress.step()
            info = os.stat(name, dir_fd=folder, follow_symlinks=False)
            regular = stat.S_ISREG(info.st_mode)
            if info.st_dev != device or not (regular or stat.S_ISDIR(info.st_mode)) or \
                    regular and not self._foreign(info):
                continue
            descriptor = _open(name, FILE if regular else DIRECTORY, folder)
            try:
                opened = os.fstat(descriptor)
                if regular:
                    if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                        # A second name could lie anywhere on this file system.
                        say(f"übersprungen (mehrere Namen oder kein Dateiobjekt): {name[:80]!r}")
                        continue
                elif _mount(descriptor) != mount:
                    say(f"übersprungen (eigene Einbindung): {name[:80]!r}")
                    continue
                else:
                    self._walk(descriptor, device, mount, f"{prefix}{name}/", found)
                if self._foreign(opened):
                    found(prefix + name, opened, descriptor)
            finally:
                os.close(descriptor)

    def _inventory(self, path: str, folder: int) -> str | None:
        """Write the protocol of everything that has to change hands; ``None`` if there is nothing to do."""
        info = os.fstat(folder)
        stream = None
        target = temporary = ""
        count = hashed = 0
        until = 0.0
        summary = hashlib.sha256()
        changeable = True

        def write(document: dict[str, Any]) -> None:
            # ASCII with escapes: names that are not valid UTF-8 survive the way there and back.
            line = json.dumps(document, separators=(",", ":")) + "\n"
            summary.update(line.encode("ascii"))
            stream.write(line)

        def found(relative: str, entry: os.stat_result, descriptor: int) -> None:
            nonlocal stream, target, temporary, count, hashed, until, changeable
            if stream is None and changeable:
                changeable = owners_can_change(folder, self.uid, self.gid)
                if not changeable:
                    say(f"Eigentümer nicht änderbar: {path}")
                else:
                    self._prepare_store()
                    numbers = [int(NAME.fullmatch(os.path.basename(item))[1]) for item in self.protocols("open", "done")]
                    target = f"{self.store}/{max(numbers, default=0) + 1:06d}.open"
                    temporary = target[:-4] + "new"
                    stream = open(temporary, "w", encoding="ascii", opener=lambda name, flags: os.open(
                        name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
                    until = time.monotonic() + self.hash_seconds
                    write({"format": FORMAT, "directory": path, "uid": self.uid, "gid": self.gid,
                           "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            if not changeable:
                return
            row: dict[str, Any] = {"path": relative, "uid": entry.st_uid, "gid": entry.st_gid,
                                   "mode": stat.S_IMODE(entry.st_mode), "ino": entry.st_ino}
            if stat.S_ISREG(entry.st_mode):
                row.update(size=entry.st_size, mtime_ns=entry.st_mtime_ns)
                if time.monotonic() < until:
                    row["sha256"] = _digest(descriptor, self.progress)
                    hashed += 1
            write(row)
            count += 1
            self.progress.step(f"{path}: {count} Objekte aufgenommen")

        try:
            self._walk(folder, info.st_dev, _mount(folder), "", found)
            if self._foreign(info):
                found(".", info, folder)
            if stream is None:
                return None
            total = summary.hexdigest()
            write({"objects": count, "hashed": hashed, "lines_sha256": total})
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.rename(temporary, target)
            temporary = ""
            _sync_directory(self.store)
            return target
        finally:
            if stream is not None:
                stream.close()
            if temporary:
                os.unlink(temporary)

    # ---------------------------------------------------------- change, check
    def _apply(self, protocol: Protocol, folder: int) -> tuple[int, int]:
        way, changed, refused = Way(folder), 0, 0
        path = protocol.head["directory"]
        try:
            for row in protocol.rows():
                self.progress.step(f"{path}: {changed} Objekte übergeben")
                if row["path"] == ".":
                    if self.going_back():
                        raise OwnershipError("Ein Update wird gerade zurückgenommen")
                    descriptor = os.dup(folder)
                else:
                    descriptor = self._listed(way, row)
                    if descriptor is None:
                        continue
                try:
                    if self._foreign(os.fstat(descriptor)):
                        os.fchown(descriptor, self.uid, self.gid)
                        changed += 1
                except PermissionError:  # e.g. chattr +i; the access check decides whether the service can work
                    refused += 1
                    say(f"Eigentümer nicht änderbar: {row['path'][:200]!r}")
                finally:
                    os.close(descriptor)
        finally:
            way.close()
        return changed, refused

    @staticmethod
    def _listed(way: Way, row: dict[str, Any], same: bool = True) -> int | None:
        """Open a listed object; ``None`` if it no longer exists or something else has taken its place."""
        try:
            folder, name = way.parent(row["path"])
            descriptor = _open(name, FILE if "size" in row else DIRECTORY, folder)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:
            if exc.errno in _LINK_ERRORS:
                return None
            raise
        info = os.fstat(descriptor)
        fits = stat.S_ISREG(info.st_mode) and info.st_nlink == 1 if "size" in row else stat.S_ISDIR(info.st_mode)
        if fits and (not same or info.st_ino == row["ino"]):
            return descriptor
        os.close(descriptor)
        return None

    def _check(self, protocol: Protocol, folder: int) -> dict[str, int]:
        """Compare every object with the protocol.

        ``later``: gone, replaced or written since the protocol was made (possible after an interruption, when
        the previous release has been at work in between). ``different``: must not happen."""
        result = {"checked": 0, "content": 0, "later": 0, "different": 0}
        way, until = Way(folder), time.monotonic() + self.hash_seconds * 2
        try:
            for row in protocol.rows():
                self.progress.step(f"{protocol.head['directory']}: {result['checked']} Objekte geprüft")
                descriptor = os.dup(folder) if row["path"] == "." else self._listed(way, row)
                if descriptor is None:
                    result["later"] += 1
                    continue
                try:
                    info = os.fstat(descriptor)
                    # The kernel takes set-uid and set-gid from a file that changes hands.
                    kept = 0o1777 if "size" in row else 0o7777
                    wrong = stat.S_IMODE(info.st_mode) & kept != row["mode"] & kept
                    if "size" in row:
                        if (info.st_size, info.st_mtime_ns) != (row["size"], row["mtime_ns"]):
                            result["later"] += 1
                            continue
                        if "sha256" in row and time.monotonic() < until:
                            wrong = _digest(descriptor, self.progress) != row["sha256"] or wrong
                            result["content"] += 1
                    result["checked"] += 1
                    if wrong:
                        result["different"] += 1
                        say(f"WEICHT VOM PROTOKOLL AB: {row['path'][:200]!r}")
                finally:
                    os.close(descriptor)
        finally:
            way.close()
        return result

    def _finish(self, path: str, folder: int) -> int:
        protocol = Protocol(path)
        changed, refused = self._apply(protocol, folder)
        result = self._check(protocol, folder)
        with open(path, "a", encoding="ascii") as stream:
            # A closing line that was cut off must not swallow this one.
            stream.write("\n" if not _ends_with_newline(path) else "")
            stream.write(json.dumps({"finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "changed": changed,
                                     "refused": refused, **result}, separators=(",", ":")) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(path, path[:-4] + "done")
        _sync_directory(self.store)
        say(f"{protocol.head['directory']}: {changed} Objekte übergeben, {result['checked']} geprüft, davon "
            f"{result['content']} mit Prüfsumme; {result['later']} seit dem Protokoll verändert, "
            f"{result['different']} abweichend ({os.path.basename(path)[:6]})")
        return changed

    def hand_over(self, path: str) -> int:
        """Everything below *path* belongs to the user afterwards. Returns the number of changed objects."""
        folder, _trusted = safe_paths.open_directory(path)
        try:
            changed = 0
            for item in self.protocols("open"):
                if not self._usable(item):
                    continue
                if Protocol(item).head["directory"] == path:
                    say(f"{path}: unterbrochene Übergabe wird fortgesetzt ({os.path.basename(item)[:6]})")
                    changed += self._finish(item, folder)
            written = self._inventory(path, folder)
            return changed + (self._finish(written, folder) if written else 0)
        finally:
            os.close(folder)

    def _usable(self, item: str) -> bool:
        """A damaged protocol must not keep the service from starting; it is put aside, not deleted."""
        try:
            if Protocol(item).intact():
                return True
        except (OwnershipError, ValueError):
            pass
        os.rename(item, f"{item.rsplit('.', 1)[0]}-{int(time.time())}.damaged")
        _sync_directory(self.store)
        say(f"ACHTUNG: Übergabeprotokoll ist beschädigt und wurde beiseitegelegt: {item}")
        return False

    # ------------------------------------------------------------- way back
    def give_back(self) -> int:
        """Restore the previous owners. May be repeated; the oldest protocol decides, so it comes last."""
        listed = self.protocols("open", "done")
        changed = 0
        directories: list[str] = []
        for item in listed:  # first of all: nothing changes if one of them cannot be read
            if not Protocol(item).intact():
                raise OwnershipError(f"Übergabeprotokoll ist beschädigt: {item}")
        for name in sorted(os.listdir(self.store)) if listed else []:
            if name.endswith(".damaged"):
                say(f"ACHTUNG: {self.store}/{name} ist beschädigt. Nur dort genannte Dateien erhalten den "
                    "Eigentümer ihres Verzeichnisses.")
        for item in reversed(listed):
            protocol = Protocol(item)
            path = protocol.head["directory"]
            try:
                folder, _trusted = safe_paths.open_directory(path)
            except FileNotFoundError:
                raise OwnershipError(f"{path} ist nicht vorhanden (nicht eingehängt?)") from None
            way = Way(folder)
            if path not in directories:
                directories.append(path)
            try:
                for row in protocol.rows():
                    self.progress.step(f"{path}: {changed} Objekte zurückgegeben")
                    descriptor = os.dup(folder) if row["path"] == "." else self._listed(way, row, same=False)
                    if descriptor is None:
                        continue
                    try:
                        info = os.fstat(descriptor)
                        if (info.st_uid, info.st_gid) != (row["uid"], row["gid"]):
                            os.fchown(descriptor, row["uid"], row["gid"])
                            changed += 1
                    finally:
                        os.close(descriptor)
            finally:
                way.close()
                os.close(folder)
        for path in directories:
            folder, _trusted = safe_paths.open_directory(path)
            try:
                info = os.fstat(folder)
                if info.st_uid == self.uid:
                    os.fchown(folder, 0, 0)
                    changed += 1
                changed += self._inherit(folder, info.st_dev, _mount(folder))
            finally:
                os.close(folder)
        for item in reversed(listed):  # if cut off here, the oldest one is still in force
            os.rename(item, f"{item.rsplit('.', 1)[0]}-{int(time.time())}.returned")
        if listed:
            _sync_directory(self.store)
        return changed

    def _inherit(self, folder: int, device: int, mount: str) -> int:
        """What the service has created since then gets the owner of the directory it lies in."""
        owner, changed = os.fstat(folder), 0
        with os.scandir(folder) as entries:
            names = [entry.name for entry in entries]
        for name in names:
            self.progress.step()
            info = os.stat(name, dir_fd=folder, follow_symlinks=False)
            regular = stat.S_ISREG(info.st_mode)
            if info.st_dev != device or not (regular or stat.S_ISDIR(info.st_mode)) or \
                    regular and info.st_uid != self.uid:
                continue
            descriptor = _open(name, FILE if regular else DIRECTORY, folder)
            try:
                opened = os.fstat(descriptor)
                if regular and (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1) or \
                        not regular and _mount(descriptor) != mount:
                    continue
                if opened.st_uid == self.uid:
                    os.fchown(descriptor, owner.st_uid, owner.st_gid)
                    changed += 1
                if not regular:
                    changed += self._inherit(descriptor, device, mount)
            finally:
                os.close(descriptor)
        return changed


def _ends_with_newline(path: str) -> bool:
    with open(path, "rb") as stream:
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            return True
        stream.seek(-1, os.SEEK_END)
        return stream.read(1) == b"\n"
