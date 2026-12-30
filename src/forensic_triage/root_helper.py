"""Root helper with a fixed command list (in use since Alpha 92).

The web service runs without any rights and requests the few actions that need root here, over a local
socket. The helper assumes that the web service is completely taken over: it accepts only the commands in ``COMMANDS``, only values of a fixed shape, and never a path, program,
option, mount option or environment variable.

One connection carries one request (``SOCK_SEQPACKET``, JSON object, at most 16 KiB) and gets one
answer: ``{"v": 1, "ok": true, ...}`` or ``{"v": 1, "ok": false, "error": "E_..."}``.

* **Peer:** the user ``triagebox-web`` and root (``SO_PEERCRED``).
* **Medium:** kernel name plus ``diskseq`` and size, checked under the device lock; disks of the
  running system, disks in use and disks that are neither USB nor optical are refused.
* **Locks:** the same lock files as ``actions.py`` and the updater.
* **Audit:** one JSON line per request in the journal, without unchecked input.

``start_scan`` brings one descriptor: the channel over which the web service gives its order to the scan
broker and gets the result (``scan_broker.py``). The helper passes it on unread, together with the locks.

Standard library only, no imports from the package, started with ``python3 -I``.
"""

from __future__ import annotations

import array
import fcntl
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any, Callable

PROTOCOL = 1
MAX_REQUEST = 16 * 1024
RECEIVE_SECONDS = 5.0
TICK_SECONDS = 5.0
PEER_USER = "triagebox-web"
UPDATER_LOCK = "/run/forensic-triage-update.lock"
DEFAULT_GUARD = "/run/forensic-triage-update-requested"
DEFAULT_STATUS = "/var/lib/forensic-triage/update-status.env"
UPDATE_ACTIONS = ("check", "install", "offline")
# A guard younger than this counts even if no updater is visible yet.
STALE_GUARD_SECONDS = 30.0
MAX_STATUS = 4096
# A granted reboot keeps everything else locked; released if the system is still up afterwards.
POWER_HOLD_SECONDS = 60.0
REPEAT_SECONDS = 10.0
# Mountpoints of media that an operator or a desktop attached; all others belong to the system.
MEDIA_MOUNTS = ("/media/", "/run/media/", "/mnt/")
TOOL_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
ERRORS = {
    "E_SCHEMA": "request does not have the fixed shape",
    "E_PEER": "caller is not the web service",
    "E_SYSTEM_DISK": "disk belongs to the running system",
    "E_NOT_REMOVABLE": "disk is neither USB nor optical",
    "E_IDENTITY_CHANGED": "medium is not the one that was selected",
    "E_LOCKED": "conflicting action is running",
    "E_BUSY": "medium is in use, or the action was repeated too quickly",
    "E_UNKNOWN_JOB": "no such job",
    "E_INTERNAL": "action failed",
}


class Refused(Exception):
    """The request is answered with a fixed error code; *detail* goes to the journal only."""

    def __init__(self, code: str, detail: str = "") -> None:
        assert code in ERRORS
        super().__init__(code)
        self.code, self.detail = code, detail


# ------------------------------------------------------------------ protocol

def _text(pattern: str) -> Callable[[Any], bool]:
    compiled = re.compile(pattern)
    return lambda value: type(value) is str and compiled.fullmatch(value) is not None


def _number(low: int, high: int = 2**63 - 1) -> Callable[[Any], bool]:
    return lambda value: type(value) is int and low <= value <= high


MEDIUM = {"device": _text(r"sd[a-z]{1,2}|sr[0-9]{1,2}"), "diskseq": _number(1), "size": _number(0)}
COMMANDS: dict[str, dict[str, Callable[[Any], bool]]] = {
    "start_scan": {**MEDIUM, "scan_id": _text(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}")},
    "job_status": {"job_id": _text(r"[0-9a-f]{32}")},
    "cancel_scan": {"job_id": _text(r"[0-9a-f]{32}")},
    "discard_job": {"job_id": _text(r"[0-9a-f]{32}")},
    "eject": MEDIUM,
    "reactivate": MEDIUM,
    "power": {"action": _text(r"reboot|poweroff")},
    "update": {"action": _text(r"check|install|offline")},
    "update_state": {},
}


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("duplicate field")
    return found


def _no_number(_value: str) -> Any:
    raise ValueError("only integers are allowed")


def parse_request(raw: bytes) -> dict[str, Any]:
    """Return the request, or refuse everything that is not exactly one known command."""
    if not raw or len(raw) > MAX_REQUEST:
        raise Refused("E_SCHEMA", f"{len(raw)} bytes")
    try:
        request = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_float=_no_number,
                             parse_constant=_no_number)
    except (ValueError, RecursionError) as exc:
        raise Refused("E_SCHEMA", type(exc).__name__) from None
    if type(request) is not dict or type(request.get("v")) is not int or request["v"] != PROTOCOL:
        raise Refused("E_SCHEMA", "envelope")
    command = request.get("cmd")
    if type(command) is not str or command not in COMMANDS:
        raise Refused("E_SCHEMA", "command")
    fields = COMMANDS[command]
    if set(request) != {"v", "cmd", *fields} or not all(check(request[name]) for name, check in fields.items()):
        raise Refused("E_SCHEMA", f"fields of {command}")
    return request


# ------------------------------------------------------------------ system access

@dataclass(frozen=True)
class Disk:
    number: str     # major:minor
    diskseq: int
    size: int
    topology: str   # sysfs path of this connection
    serial: str
    usb: bool

    def same_connection(self, other: "Disk | None") -> bool:
        return other is not None and (self.number, self.topology, self.serial) == \
            (other.number, other.topology, other.serial)


class Host:
    """Everything the helper reads from or does to the system; *root* lets tests use a private tree."""

    def __init__(self, root: str = "/") -> None:
        self.root = root.rstrip("/")

    def path(self, absolute: str) -> str:
        return self.root + absolute

    def read(self, absolute: str) -> str:
        with open(self.path(absolute), encoding="utf-8", errors="replace") as stream:
            return stream.read().strip()

    def names(self, absolute: str) -> list[str]:
        try:
            return sorted(os.listdir(self.path(absolute)))
        except (FileNotFoundError, NotADirectoryError):
            return []

    # -- disks
    def disk(self, name: str) -> Disk | None:
        node = self._real(f"/sys/block/{name}")
        try:
            return Disk(self.read(f"{node}/dev"), int(self.read(f"{node}/diskseq")),
                        int(self.read(f"{node}/size")) * 512, node, self._serial(node),
                        re.search(r"/usb[0-9]+/", node) is not None)
        except (OSError, ValueError):
            return None  # absent, just removed, or without a connection number: never usable

    def _real(self, absolute: str) -> str:
        """Resolve links; the result is relative to the root again."""
        return os.path.realpath(self.path(absolute)).removeprefix(os.path.realpath(self.root or "/").rstrip("/"))

    def _serial(self, topology: str) -> str:
        """Serial number of the USB device above the disk (empty if it reports none)."""
        parent = topology
        while parent.startswith("/sys/devices/"):
            if os.path.exists(self.path(f"{parent}/idVendor")):
                return self.read(f"{parent}/serial") if os.path.exists(self.path(f"{parent}/serial")) else ""
            parent = os.path.dirname(parent)
        return ""

    def base_disks(self, number: str, depth: int = 0) -> set[str]:
        """Names of the whole disks below a partition, LVM, dm-crypt or md device."""
        node = self._real(f"/sys/dev/block/{number}")
        if depth > 10 or not os.path.isdir(self.path(node)):
            return set()
        below = self.names(f"{node}/slaves")
        if below:
            return {disk for name in below for disk in
                    self.base_disks(self.read(f"/sys/class/block/{name}/dev"), depth + 1)}
        return {os.path.basename(os.path.dirname(node) if os.path.exists(self.path(f"{node}/partition")) else node)}

    def device_number(self, path: str) -> str:
        """Number of a block device node, or an empty string."""
        try:
            info = os.stat(self.path(path))
        except OSError:
            return ""
        return f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}" if stat.S_ISBLK(info.st_mode) else ""

    def usage(self) -> tuple[set[str], set[str]]:
        """(disks of the running system, disks of other mounts), as seen by PID 1.

        The mount source counts as well as the device number: btrfs and ntfs-3g mounts carry an
        anonymous number.
        """
        system: set[str] = set()
        media: set[str] = set()
        for line in self.read("/proc/1/mountinfo").splitlines():
            fields = line.split(" ")
            tail = fields[fields.index("-") + 1:]
            numbers = {fields[2], self.device_number(tail[1]) if tail[1].startswith("/dev/") else ""}
            disks = {disk for number in numbers if number for disk in self.base_disks(number)}
            (media if fields[4].startswith(MEDIA_MOUNTS) else system).update(disks)
        for line in self.read("/proc/swaps").splitlines()[1:]:
            number = self.device_number(line.split()[0])
            if number:
                system |= self.base_disks(number)
        return system, media

    def has_holders(self, name: str) -> bool:
        """Whether LVM, dm-crypt or md sits on the disk or on one of its partitions."""
        parts = [f"/sys/class/block/{name}"] + [f"/sys/class/block/{name}/{entry}" for entry in
                                              self.names(f"/sys/class/block/{name}") if entry.startswith(name)]
        return any(self.names(f"{part}/holders") for part in parts)

    # -- files
    def exists(self, absolute: str) -> bool:
        """An unreadable marker counts as present."""
        try:
            os.lstat(self.path(absolute))
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return True

    def allowed_uids(self) -> set[int]:
        """Root (which could do all of this itself) and the web service."""
        uid = self.web_uid()
        return {0} if uid is None else {0, uid}

    def web_uid(self) -> int | None:
        try:
            uid = pwd.getpwnam(PEER_USER).pw_uid
        except KeyError:
            return None
        return uid or None

    def file_age(self, absolute: str) -> float | None:
        """Seconds since the last change; ``None`` if there is no such file."""
        try:
            return time.time() - os.lstat(self.path(absolute)).st_mtime
        except FileNotFoundError:
            return None

    def create(self, absolute: str) -> bool:
        try:
            os.close(os.open(self.path(absolute), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600))
        except FileExistsError:
            return False
        except OSError as exc:
            raise Refused("E_INTERNAL", f"guard: {exc}") from exc
        return True

    def unlink(self, absolute: str) -> None:
        try:
            os.unlink(self.path(absolute))
        except FileNotFoundError:
            pass

    def short_text(self, absolute: str) -> str:
        """Start of a small regular file of root; empty if there is none."""
        try:
            descriptor = os.open(self.path(absolute), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            return ""
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                return ""
            return stream.read(MAX_STATUS).decode("utf-8", "replace")

    def update_jobs(self) -> dict[str, bool]:
        """Which update units are at work (a running oneshot unit reports "activating")."""
        states = self.run("/usr/bin/systemctl", "show", "--property=ActiveState", "--value",
                          *(f"forensic-triage-update@{action}.service" for action in UPDATE_ACTIONS), timeout=5).split()
        if len(states) != len(UPDATE_ACTIONS):
            raise Refused("E_INTERNAL", "state of the update units unknown")
        return {action: state not in ("inactive", "failed") for action, state in zip(UPDATE_ACTIONS, states)}

    # -- sightings
    def start(self, command: list[str], channel: int, control: int) -> "subprocess.Popen[bytes]":
        """Start the broker unit; its first two descriptors are the channels, its messages go to this journal."""
        try:
            return subprocess.Popen(command, stdin=channel, stdout=control, stderr=sys.stderr, env=TOOL_ENV,
                                    start_new_session=True)
        except OSError as exc:
            raise Refused("E_INTERNAL", f"{command[0]}: {exc}") from exc

    def units_active(self, units: list[str]) -> bool:
        states = self.run("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", *units, timeout=5).split()
        return len(states) != len(units) or any(state not in ("inactive", "failed") for state in states)

    def remove_tree(self, absolute: str) -> bool:
        path = self.path(absolute)
        if not os.path.lexists(path):
            return False
        try:
            shutil.rmtree(path)  # works on descriptors and follows no link
        except OSError as exc:
            raise Refused("E_INTERNAL", f"remove: {exc}") from exc
        return True

    # -- programs
    def run(self, *command: str, timeout: float) -> str:
        """Run one fixed program; every failure is a refusal."""
        try:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, env=TOOL_ENV, start_new_session=True)
        except OSError as exc:
            raise Refused("E_INTERNAL", f"{command[0]}: {exc}") from exc
        try:
            output, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.communicate(timeout=0.5)
            except subprocess.TimeoutExpired:
                pass  # blocked in the kernel by a defective medium; never wait for it
            raise Refused("E_INTERNAL", f"{command[0]}: timeout") from None
        text = output.decode("utf-8", "replace").strip()
        if process.returncode != 0:
            raise Refused("E_INTERNAL", f"{command[0]}: exit {process.returncode}: {text[-200:]}")
        return text


# ------------------------------------------------------------------ locks (same files as actions.py)

ACTIVITY_LOCK = "activity.lock"


def device_lock_name(device: str) -> str:
    return f"device-{hashlib.sha256(device.encode()).hexdigest()[:32]}.lock"


class Locks:
    """Locks of one action. The directory must belong to root; no link in it is followed."""

    def __init__(self, directory: str) -> None:
        self.directory = directory
        self.held: list[int] = []

    def take(self, name: str, *, shared: bool) -> None:
        folder = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(folder)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise Refused("E_INTERNAL", "lock directory is not private")
            descriptor = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
        finally:
            os.close(folder)
        try:
            fcntl.flock(descriptor, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        except OSError:
            os.close(descriptor)
            raise Refused("E_LOCKED", name.split("-")[0]) from None
        self.held.append(descriptor)

    def release(self) -> None:
        while self.held:
            os.close(self.held.pop())

    def __enter__(self) -> "Locks":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()


def updater_running(path: str) -> bool:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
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


# ------------------------------------------------------------------ sightings

JOBS = "/var/lib/triagebox-jobs"
MAX_JOBS = 4
JOB_UNITS = ("scan", "scan-job", "tsk")
# The broker mounts, sets media read-only and starts the unprivileged units. It never reads file contents.
BROKER_PROPERTIES = (
    "PrivateMounts=yes", "PrivateTmp=yes", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
    "ProtectSystem=strict", f"ReadWritePaths=/run {JOBS}", "ProtectHome=read-only", "NoNewPrivileges=yes",
    # SYS_ADMIN: mount and blockdev --setro. SETUID, SETGID: ntfs-3g. CHOWN: directory of the job.
    # DAC_READ_SEARCH and FOWNER: enter and set up that directory although it belongs to the scan user.
    "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER CAP_DAC_READ_SEARCH",
    "DevicePolicy=closed", "DeviceAllow=block-sd r", "DeviceAllow=block-sr r", "DeviceAllow=/dev/fuse rw",
    "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectClock=yes",
    "ProtectHostname=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes",
    "LockPersonality=yes", "SystemCallArchitectures=native", "SystemCallFilter=@system-service @mount",
    "SystemCallErrorNumber=EPERM", "UMask=0077", "MemoryMax=512M", "TasksMax=64", "TimeoutStopSec=5",
    "RuntimeMaxSec=90000",
)


def job_unit(kind: str, job: str) -> str:
    return f"triagebox-{kind}-{job}.service"


def broker_command(job: str, request: dict[str, Any]) -> list[str]:
    code = os.path.dirname(os.path.realpath(__file__))
    release = os.path.dirname(os.path.dirname(code))
    command = ["/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--service-type=exec",
               f"--unit={job_unit('scan', job)}", "--description=TRIAGE//BOX Scan-Vermittler"]
    for item in BROKER_PROPERTIES:
        command += ["-p", item]
    return [*command, "--", f"{release}/.venv/bin/python", "-I", f"{code}/scan_broker.py", job, request["device"],
            str(request["diskseq"]), str(request["size"])]


def send_locks(control: socket.socket, descriptors: list[int]) -> None:
    """Same framing as ``job_channel`` (this file imports nothing from the package)."""
    raw = json.dumps({"locks": len(descriptors)}).encode()
    control.sendmsg([len(raw).to_bytes(4, "big") + raw],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", descriptors))])


# ------------------------------------------------------------------ commands

class Helper:
    def __init__(self, host: Host | None = None, environment: dict[str, str] | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 log: Callable[[str], None] | None = None) -> None:
        self.host = host or Host()
        settings = os.environ if environment is None else environment
        self.guard = settings.get("FORENSIC_TRIAGE_UPDATE_GUARD_FILE", "").strip() or DEFAULT_GUARD
        self.lock_directory = settings.get("FORENSIC_TRIAGE_LOCK_DIR", "").strip() or \
            os.path.join(os.path.dirname(self.guard), "forensic-triage-locks")
        self.status = settings.get("FORENSIC_TRIAGE_UPDATE_STATE_FILE", "").strip() or DEFAULT_STATUS
        self.clock = clock
        self.log = log or (lambda line: print(line, flush=True))
        self.last: dict[tuple[str, str], float] = {}
        self.power: tuple[Locks, float] | None = None
        self.jobs: dict[str, subprocess.Popen[bytes]] = {}

    # -- common checks
    def _locks(self) -> Locks:
        return Locks(self.host.path(self.lock_directory))

    def _refuse_during(self, *, update: bool) -> None:
        """Pending reboot (and, with *update*, a pending or running update)."""
        if self.power or self.host.exists(f"{self.lock_directory}/power-requested"):
            raise Refused("E_LOCKED", "power action pending")
        if update and self._update_pending():
            raise Refused("E_LOCKED", "update pending")

    def _update_pending(self) -> bool:
        """An installation is requested or running. A guard that nobody owns any more is removed."""
        if updater_running(self.host.path(UPDATER_LOCK)):
            return True
        age = self.host.file_age(self.guard)
        if age is None:
            return False
        if age < STALE_GUARD_SECONDS:
            return True
        jobs = self.host.update_jobs()
        if jobs["install"] or jobs["offline"]:
            return True
        self.log("abandoned update guard removed")
        self.host.unlink(self.guard)
        return False

    def update_state(self, _request: dict[str, Any]) -> dict[str, Any]:
        """What the dashboard shows about updates; the status file is readable by root only."""
        return {"status": self.host.short_text(self.status), "jobs": self.host.update_jobs(),
                "pending": self._update_pending()}

    def _not_repeated(self, command: str, action: str) -> None:
        before = self.last.get((command, action))
        if before is not None and self.clock() - before < REPEAT_SECONDS:
            raise Refused("E_BUSY", "repeated too quickly")

    def medium(self, request: dict[str, Any]) -> Disk:
        """The selected medium, or a refusal. Call with the device lock held."""
        name = request["device"]
        disk = self.host.disk(name)
        if disk is None:
            raise Refused("E_IDENTITY_CHANGED", "absent")
        system, media = self.host.usage()
        if not system:
            raise Refused("E_INTERNAL", "system disk unknown")
        if name in system:
            raise Refused("E_SYSTEM_DISK")
        if not disk.usb and not name.startswith("sr"):
            raise Refused("E_NOT_REMOVABLE")
        if (disk.diskseq, disk.size) != (request["diskseq"], request["size"]):
            raise Refused("E_IDENTITY_CHANGED", "diskseq or size")
        if name in media or self.host.has_holders(name):
            raise Refused("E_BUSY", "mounted or held")
        if self.host.device_number(f"/dev/{name}") != disk.number:
            raise Refused("E_IDENTITY_CHANGED", "device node")
        return disk

    # -- commands
    def _with_medium(self, request: dict[str, Any], action: Callable[[Disk], None]) -> dict[str, Any]:
        self._refuse_during(update=False)
        with self._locks() as locks:
            locks.take(ACTIVITY_LOCK, shared=True)
            locks.take(device_lock_name(f"/dev/{request['device']}"), shared=False)
            before = self.medium(request)
            action(before)
            # Ejecting may change size and diskseq, but never the connection itself.
            after = self.host.disk(request["device"])
            if after is not None and not before.same_connection(after):
                raise Refused("E_IDENTITY_CHANGED", "after the action")
            return {"present": after is not None}

    def eject(self, request: dict[str, Any]) -> dict[str, Any]:
        def action(_disk: Disk) -> None:
            self.host.run("/usr/bin/sync", timeout=15)
            self.medium(request)  # sync can take seconds
            # Without this option eject would unmount whatever uses the medium.
            self.host.run("/usr/bin/eject", "--no-unmount", f"/dev/{request['device']}", timeout=15)
        return self._with_medium(request, action)

    def reactivate(self, request: dict[str, Any]) -> dict[str, Any]:
        def action(disk: Disk) -> None:
            if disk.usb and request["device"].startswith("sd") and disk.size != 0:
                raise Refused("E_BUSY", "medium is active")
            self.host.run("/usr/bin/eject", "-t", f"/dev/{request['device']}", timeout=2)
            self.host.run("/usr/bin/udevadm", "settle", "--timeout=2", timeout=3)
        return self._with_medium(request, action)

    def start_scan(self, request: dict[str, Any], channel: int | None = None) -> dict[str, Any]:
        self._refuse_during(update=True)
        if channel is None:
            raise Refused("E_SCHEMA", "channel missing")
        self._reap()
        if len(self.jobs) >= MAX_JOBS:
            raise Refused("E_BUSY", "too many sightings")
        job = os.urandom(16).hex()
        with self._locks() as locks:
            locks.take(ACTIVITY_LOCK, shared=True)
            locks.take(device_lock_name(f"/dev/{request['device']}"), shared=False)
            self.medium(request)
            control, other = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            with control, other:
                # The broker takes the locks over and holds them until it ends, also if this process restarts.
                send_locks(control, locks.held)
                self.jobs[job] = self.host.start(broker_command(job, request), channel, other.fileno())
        return {"job_id": job}

    def _reap(self) -> None:
        for job, process in list(self.jobs.items()):
            if process.poll() is not None:
                del self.jobs[job]
                if process.returncode:
                    self.log(f"scan {job}: exit {process.returncode}")

    def _running(self, job: str) -> bool:
        self._reap()
        return job in self.jobs or self.host.units_active([job_unit(kind, job) for kind in JOB_UNITS])

    def job_status(self, request: dict[str, Any]) -> dict[str, Any]:
        if self._running(request["job_id"]):
            return {"state": "running"}
        return {"state": "ended" if self.host.exists(f"{JOBS}/{request['job_id']}") else "unknown"}

    def cancel_scan(self, request: dict[str, Any]) -> dict[str, Any]:
        if not self._running(request["job_id"]):
            raise Refused("E_UNKNOWN_JOB")
        self.host.run("/usr/bin/systemctl", "stop", "--no-block", job_unit("scan", request["job_id"]), timeout=5)
        return {}

    def discard_job(self, request: dict[str, Any]) -> dict[str, Any]:
        """Remove the working directory of an ended job, after the web service took the result over."""
        if self._running(request["job_id"]):
            raise Refused("E_LOCKED", "job is running")
        return {"removed": self.host.remove_tree(f"{JOBS}/{request['job_id']}")}

    def power_action(self, request: dict[str, Any]) -> dict[str, Any]:
        self._refuse_during(update=True)
        locks = self._locks()
        try:
            locks.take(ACTIVITY_LOCK, shared=False)
            self.host.run("/usr/bin/systemd-run", "--quiet", "--collect", "--unit=triagebox-power-action",
                          "--on-active=3s", "/usr/bin/systemctl", "--no-wall", request["action"], timeout=5)
        except BaseException:
            locks.release()
            raise
        self.power = (locks, self.clock() + POWER_HOLD_SECONDS)
        return {"scheduled_in_seconds": 3}

    def update(self, request: dict[str, Any]) -> dict[str, Any]:
        action = request["action"]
        self._refuse_during(update=True)
        self._not_repeated("update", action)
        with self._locks() as locks:
            if action != "check":
                locks.take(ACTIVITY_LOCK, shared=False)
                # From here on nothing new starts. The updater takes the guard over and removes it at its end.
                if not self.host.create(self.guard):
                    raise Refused("E_LOCKED", "update pending")
        try:
            self.host.run("/usr/bin/systemctl", "start", "--no-block", f"forensic-triage-update@{action}.service",
                          timeout=5)
        except Refused:
            if action != "check":
                self.host.unlink(self.guard)
            raise
        self.last["update", action] = self.clock()
        return {}

    def dispatch(self, request: dict[str, Any], channel: int | None = None) -> dict[str, Any]:
        if request["cmd"] == "start_scan":
            return self.start_scan(request, channel)
        if channel is not None:
            raise Refused("E_SCHEMA", "unexpected descriptor")
        handlers = {"job_status": self.job_status, "cancel_scan": self.cancel_scan, "discard_job": self.discard_job,
                    "eject": self.eject, "reactivate": self.reactivate, "power": self.power_action,
                    "update": self.update, "update_state": self.update_state}
        return handlers[request["cmd"]](request)

    def tick(self) -> None:
        self._reap()
        if self.power and self.clock() >= self.power[1]:
            self.power[0].release()
            self.power = None

    # -- one request
    def answer(self, raw: bytes, *, intact: bool = True, channel: int | None = None) -> tuple[bytes, dict[str, Any]]:
        """Answer and audit record of one message; never raises for any input."""
        record: dict[str, Any] = {}
        try:
            if not intact:
                raise Refused("E_SCHEMA", "too large or with wrong descriptors")
            request = parse_request(raw)
            record = {key: value for key, value in request.items() if key != "v"}
            reply = {"v": PROTOCOL, "ok": True, **self.dispatch(request, channel)}
            record["result"] = "ok"
            if "job_id" in reply:
                record["job_id"] = reply["job_id"]
        except Refused as exc:
            reply = {"v": PROTOCOL, "ok": False, "error": exc.code}
            record["result"] = exc.code
            if exc.detail:
                record["detail"] = exc.detail[:300]
        except Exception as exc:  # noqa: BLE001 - the helper must survive and must not explain itself to the caller
            reply = {"v": PROTOCOL, "ok": False, "error": "E_INTERNAL"}
            record.update(result="E_INTERNAL", detail=f"{type(exc).__name__}: {exc}"[:300])
        return json.dumps(reply).encode(), record

    @staticmethod
    def _discard(connection: socket.socket) -> None:
        """Drop a waiting message unseen; closing with unread data would destroy the answer."""
        try:
            connection.recv(1, socket.MSG_DONTWAIT)
        except OSError:
            pass

    def serve(self, connection: socket.socket) -> None:
        """Handle one connection: check the peer first, then read at most one message."""
        pid, uid, _gid = struct.unpack("iII", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        connection.settimeout(RECEIVE_SECONDS)
        descriptors = array.array("i")
        try:
            if uid not in self.host.allowed_uids():
                reply = json.dumps({"v": PROTOCOL, "ok": False, "error": "E_PEER"}).encode()
                record: dict[str, Any] = {"result": "E_PEER"}
                self._discard(connection)
            else:
                # Room for one descriptor; the kernel discards more and sets MSG_CTRUNC.
                raw, ancillary, flags, _address = connection.recvmsg(MAX_REQUEST + 1, socket.CMSG_LEN(4))
                for level, kind, payload in ancillary:
                    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                        descriptors.frombytes(payload[: len(payload) - len(payload) % descriptors.itemsize])
                intact = len(raw) <= MAX_REQUEST and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) and \
                    (not descriptors or (len(descriptors) == 1 and is_stream_socket(descriptors[0])))
                reply, record = self.answer(raw, intact=intact, channel=descriptors[0] if descriptors else None)
        except OSError as exc:
            reply, record = b"", {"result": "no request", "detail": type(exc).__name__}
        finally:
            for descriptor in descriptors:
                os.close(descriptor)
        if (record.get("cmd"), record["result"]) != ("update_state", "ok"):  # asked for every few seconds
            self.log("audit " + json.dumps({"peer_uid": uid, "peer_pid": pid, **record}, sort_keys=True))
        if reply:
            try:
                connection.send(reply)
            except OSError:
                pass  # the caller is gone; the action is finished and recorded

    def run(self, listener: socket.socket) -> None:
        listener.settimeout(TICK_SECONDS)
        while True:
            self.tick()
            try:
                connection, _address = listener.accept()
            except TimeoutError:
                continue
            except OSError as exc:
                self.log(f"accept: {exc}")
                time.sleep(0.5)
                continue
            with connection:
                try:
                    self.serve(connection)
                except OSError as exc:
                    self.log(f"connection: {exc}")


# ------------------------------------------------------------------ start

def unprotected_component(path: str, peer: int | None) -> str:
    """First part of the path to this code that somebody other than its owner could change."""
    current = os.path.realpath(path)
    while True:
        info = os.lstat(current)
        shared = stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
        if (info.st_mode & 0o002 and not shared) or (peer is not None and info.st_uid == peer):
            return current
        if current == "/":
            return ""
        current = os.path.dirname(current)


def is_stream_socket(descriptor: int) -> bool:
    if not stat.S_ISSOCK(os.fstat(descriptor).st_mode):
        return False  # the socket class would not close the copy of anything else
    try:
        with socket.socket(fileno=os.dup(descriptor)) as probe:
            return probe.family == socket.AF_UNIX and probe.type == socket.SOCK_STREAM and \
                not probe.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
    except OSError:
        return False


def activated_socket() -> socket.socket:
    """The listening socket passed by systemd; nothing else is accepted."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("Start nur über triagebox-helper.socket")
    listener = socket.socket(fileno=3)
    if listener.family != socket.AF_UNIX or listener.type != socket.SOCK_SEQPACKET or \
            not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
        raise SystemExit("Unerwarteter Socket")
    listener.set_inheritable(False)
    return listener


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("nur als root")
    helper = Helper()
    weak = unprotected_component(__file__, helper.host.web_uid())
    if weak:
        raise SystemExit(f"Programmcode ist nicht geschützt: {weak}")
    helper.run(activated_socket())


if __name__ == "__main__":
    sys.exit(main())
