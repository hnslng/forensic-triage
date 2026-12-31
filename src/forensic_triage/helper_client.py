"""Client of the root helper and take-over of finished scan jobs (Alpha 92 AP8). Starts no process."""

from __future__ import annotations

import array
import errno
import json
import logging
import os
import re
import shutil
import socket
import stat
import threading
import time
from pathlib import Path
from typing import Any

from . import job_channel
from .work_inventory import JOB_MARKER, LOCK_NAME

SOCKET_VARIABLE = "FORENSIC_TRIAGE_HELPER_SOCKET"
JOBS = Path("/var/lib/triagebox-jobs")
JOB_ID = re.compile(r"[0-9a-f]{32}")
RESULT_NAME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{6}Z_[\w-]{1,120}")
ANSWER_SECONDS = 30.0
MESSAGES = {
    "E_SYSTEM_DISK": "Dieser Datenträger gehört zum laufenden System.",
    "E_NOT_REMOVABLE": "Kein Wechseldatenträger.",
    "E_IDENTITY_CHANGED": "Datenträgeridentität hat sich geändert. Keine Inhaltsanalyse durchgeführt. (Prüfpunkt: helfer)",
    "E_LOCKED": "Datenträger oder System ist gerade durch eine andere Aktion gesperrt.",
    "E_BUSY": "Datenträger ist eingehängt oder in Benutzung, oder es laufen bereits zu viele Sichtungen.",
}

# The same code means something else for an update: the helper starts each action at most every ten seconds.
UPDATE_BUSY = "Die Aktion wurde gerade erst gestartet. Bitte zehn Sekunden warten und erneut versuchen."


class HelperError(OSError):
    """The helper refused or is not available. Nothing is done here with own rights instead."""

    def __init__(self, code: str, command: str = "") -> None:
        super().__init__(UPDATE_BUSY if (command, code) == ("update", "E_BUSY") else
                         MESSAGES.get(code, f"Root-Helfer hat die Aktion nicht ausgeführt ({code})."))
        self.code = code


def service_socket() -> str:
    """Path of the helper socket; empty in development and tests, where the process acts itself."""
    return os.environ.get(SOCKET_VARIABLE, "").strip()


def ask(path: str, command: str, *, descriptor: int | None = None, seconds: float = ANSWER_SECONDS,
        **fields: Any) -> dict[str, Any]:
    raw = json.dumps({"v": 1, "cmd": command, **fields}).encode()
    ancillary = [] if descriptor is None else [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [descriptor]))]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
            connection.settimeout(seconds)
            connection.connect(path)
            connection.sendmsg([raw], ancillary)
            reply = json.loads(connection.recv(16 * 1024) or b"{}")
    except (OSError, ValueError) as exc:
        logging.error("root helper: %s", exc)
        raise HelperError("E_UNAVAILABLE") from exc
    if type(reply) is not dict or reply.get("ok") is not True:
        raise HelperError(str(reply.get("error", "E_INTERNAL")) if type(reply) is dict else "E_INTERNAL", command)
    return reply


CONFLICTS = ("E_LOCKED", "E_BUSY")
STATE_SECONDS = 2.0  # the dashboard must not wait for a helper that is busy with a slow disk
_STATE_LOCK = threading.Lock()
_STATE: dict[str, Any] = {}


def update_state(path: str, *, max_age: float = 0.0) -> dict[str, Any]:
    """Update status, running update units and a pending installation. Raises if the helper does not answer."""
    with _STATE_LOCK:
        if _STATE.get("path") == path and time.monotonic() - _STATE["at"] < max_age:
            return _STATE["value"]
    reply = ask(path, "update_state", seconds=STATE_SECONDS)
    jobs = reply.get("jobs")
    value = {"status": str(reply.get("status", "")), "pending": reply.get("pending") is not False,
             "jobs": {name: jobs.get(name) is not False for name in ("check", "install", "offline")}
             if type(jobs) is dict else {}}
    with _STATE_LOCK:
        _STATE.update(path=path, at=time.monotonic(), value=value)
    return value


def last_update_state(path: str) -> dict[str, Any] | None:
    """For display only: the current state or, while the helper is busy, the last known one."""
    try:
        return update_state(path, max_age=1.0)
    except HelperError:
        with _STATE_LOCK:
            return _STATE.get("value") if _STATE.get("path") == path else None


def medium(device: Path | str) -> dict[str, Any]:
    """Name, connection number and size of a disk as the kernel reports them now."""
    name = Path(device).name
    node = Path("/sys/class/block") / name
    try:
        return {"device": name, "diskseq": int((node / "diskseq").read_text()),
                "size": int((node / "size").read_text()) * 512}
    except (OSError, ValueError) as exc:
        raise HelperError("E_IDENTITY_CHANGED") from exc


def running(path: str, job: str) -> bool:
    return ask(path, "job_status", job_id=job).get("state") == "running"


class RefusedResult(ValueError):
    """The job directory holds something a sighting never writes. Trying again would not help."""


# ------------------------------------------------------------------ marker in the case folder

def write_marker(results_root: Path, job: str) -> Path:
    """Remember which job belongs to this sighting, before the job gets its order."""
    results_root.mkdir(parents=True, exist_ok=True)
    marker = results_root / JOB_MARKER
    with open(marker, "w", encoding="ascii") as stream:
        json.dump({"job_id": job}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    return marker


def read_marker(marker: Path) -> str:
    try:
        job = json.loads(marker.read_text(encoding="ascii")).get("job_id")
    except (OSError, ValueError, AttributeError):
        return ""
    return job if type(job) is str and JOB_ID.fullmatch(job) else ""


def pending_markers(casefiles_root: Path) -> list[Path]:
    return [path for path in sorted(casefiles_root.glob(f"*/media/*/scans/{JOB_MARKER}")) if not path.is_symlink()]


# ------------------------------------------------------------------ take-over

def _open(name: str | Path, flags: int, folder: int | None = None) -> int:
    try:
        return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | flags, dir_fd=folder)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENXIO, errno.EOPNOTSUPP):
            raise RefusedResult(f"unzulässiges Objekt im Ergebnis: {str(name)[:80]!r}") from exc
        raise


def _copy_file(folder: int, name: str, target: Path) -> None:
    """Copy one plain file. The job directory was written by the scan process and is not trusted."""
    source = _open(name, os.O_NONBLOCK, folder)
    with os.fdopen(source, "rb") as reader:
        info = os.fstat(source)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise RefusedResult(f"unzulässiges Objekt im Ergebnis: {name[:80]!r}")
        with open(target, "xb") as writer:
            shutil.copyfileobj(reader, writer, 1 << 20)
            writer.flush()
            os.fsync(writer.fileno())
    os.utime(target, ns=(info.st_mtime_ns, info.st_mtime_ns))


def _copy_folder(folder: int, target: Path, depth: int = 0) -> None:
    target.mkdir()
    for name in sorted(os.listdir(folder)):
        if name == LOCK_NAME or not re.fullmatch(r"[\w.-]{1,200}", name) or name in (".", ".."):
            if name != LOCK_NAME:
                raise RefusedResult(f"unzulässiger Name im Ergebnis: {name[:80]!r}")
            continue
        if stat.S_ISDIR(os.stat(name, dir_fd=folder, follow_symlinks=False).st_mode):
            if depth >= 2:
                raise RefusedResult("Ergebnis ist zu tief verschachtelt")
            inner = _open(name, os.O_DIRECTORY, folder)
            try:
                _copy_folder(inner, target / name, depth + 1)
            finally:
                os.close(inner)
        else:
            _copy_file(folder, name, target / name)


def take_over(job: str, results_root: Path, jobs: Path | None = None) -> Path | None:
    """Copy the result directory of an ended job into the case folder; ``None`` if there is none.

    The copy gets its final name last, so an interrupted take-over never looks like a result."""
    if not JOB_ID.fullmatch(job):
        raise ValueError("ungültige Auftragsnummer")
    directory = (jobs or JOBS) / job
    try:
        names = [name for name in os.listdir(directory) if RESULT_NAME.fullmatch(name)]
    except FileNotFoundError:
        return None
    if len(names) != 1:
        return None
    final = results_root / names[0]
    if final.exists():
        return final  # taken over before; the service was interrupted before the job was discarded
    temporary = results_root / f".{job}.partial"
    if temporary.exists():
        shutil.rmtree(temporary)
    results_root.mkdir(parents=True, exist_ok=True)
    folder = _open(directory / names[0], os.O_DIRECTORY)
    try:
        _copy_folder(folder, temporary)
        for path in (temporary, *(item for item in temporary.iterdir() if item.is_dir())):
            _sync(path)
        os.rename(temporary, final)
        _sync(results_root)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    finally:
        os.close(folder)
    return final


def _sync(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def finish(path: str, job: str, results_root: Path, wait: float) -> Path | None:
    """Wait for the end of a job, take its result over and have the job directory removed."""
    deadline = time.monotonic() + wait
    while running(path, job):
        if time.monotonic() > deadline:
            raise HelperError("E_JOB_RUNNING")
        time.sleep(0.05)
    result = take_over(job, results_root)
    discard(path, job, results_root)
    return result


def discard(path: str, job: str, results_root: Path) -> None:
    ask(path, "discard_job", job_id=job)
    (results_root / JOB_MARKER).unlink(missing_ok=True)


# ------------------------------------------------------------------ one running job

class ScanJob:
    """Handle of a running sighting; the web service keeps it to be able to cancel."""

    def __init__(self, path: str, request: dict[str, Any], results_root: Path) -> None:
        identity = request["expected_identity"]
        if not identity.get("diskseq"):
            raise HelperError("E_IDENTITY_CHANGED")
        self.path, self.results_root, self.ended = path, results_root, False
        own, other = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            with other:
                self.job = ask(path, "start_scan", descriptor=other.fileno(), device=Path(identity["path"]).name,
                               diskseq=int(identity["diskseq"]), size=int(identity["size"]),
                               scan_id=str(request["evidence"]))["job_id"]
            if not JOB_ID.fullmatch(self.job):
                raise HelperError("E_INTERNAL")
            write_marker(results_root, self.job)
            own.settimeout(ANSWER_SECONDS)
            job_channel.send(own, request)
        except BaseException:
            own.close()
            raise
        self.channel = own

    def poll(self) -> int | None:
        return 0 if self.ended else None

    def cancel(self) -> None:
        try:
            ask(self.path, "cancel_scan", job_id=self.job)
        except HelperError as exc:
            logging.warning("cancel: %s", exc)

    def wait(self, seconds: float) -> dict[str, Any]:
        self.channel.settimeout(seconds)
        try:
            return job_channel.receive(self.channel, limit=4 * 1024 * 1024)[0]
        finally:
            self.ended = True
            self.channel.close()
