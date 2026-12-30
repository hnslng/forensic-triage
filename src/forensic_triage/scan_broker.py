"""Root side of one sighting: verifies and mounts the medium, never interprets it (Alpha 92 AP8).

The root helper starts one broker unit per sighting. The broker

* binds the sighting to the medium that was selected and sets it read-only,
* mounts a volume read-only in its own mount namespace, detaches the mount at once and hands only the
  descriptor of its root directory to the scan process,
* starts three kinds of unprivileged units: the scan process (user ``triagebox-scan``, may read files of
  any owner, sees no device and nothing of this system), the Sleuth Kit sandbox and the archive parsers.

It treats the scan process as taken over by the medium: only the operations in ``Broker.OPERATIONS``,
no paths, no options, one medium. File names, archives and Sleuth Kit output are never parsed here.

Descriptors at the start: 0 = channel to the web service, 1 = channel to the root helper (locks).
Started as ``python -I scan_broker.py <job> <device> <diskseq> <size>``.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import pwd
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

if __package__ in (None, ""):  # started by path, isolated from the environment
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    __package__ = "forensic_triage"

from . import job_channel, parser_sandbox, privileged  # noqa: E402
from .device import (  # noqa: E402
    DeviceBinding, ForeignMountError, IdentityInsufficientError, IdentityMismatchError, SafetyError,
    confirm_identity, enforce_read_only, host_mounts_for, inspect_device,
)
from .layout import UnsupportedLayoutError  # noqa: E402
from .readonly_mount import mount_options, partition_path_for_start, verified_mount  # noqa: E402

JOBS = Path("/var/lib/triagebox-jobs")
SANDBOX_ROOT = Path("/run/triagebox-scan-root")
SCAN_USER = "triagebox-scan"
JOB_LIMIT = 32 * 1024 * 1024        # request of the web service: catalogues, rules, keywords
REQUEST_LIMIT = 4 * 1024 * 1024     # one message of the scan process
MAX_SCAN_SECONDS = 24 * 3600.0
RELEASE_SECONDS = 5.0
# Settings of the installation that the scan process may know. Nothing else of the environment is passed.
SETTINGS = frozenset("FORENSIC_TRIAGE_" + name for name in (
    "CHECKPOINT_RECORDS", "CHECKPOINT_SECONDS", "COMMAND_TIMEOUT_SECONDS", "CONTAINER_INDEX_SECONDS",
    "CONTAINER_MAX_ENTRIES", "CONTAINER_MAX_FILES", "CONTAINER_MAX_TOTAL_ENTRIES", "MIN_FREE_MB",
    "PARSER_MEMORY_MB"))
_STAGE = re.compile(r"[\w:./ -]{1,120}")


class Stopped(Exception):
    """The web service is gone, cancelled, or the time is up."""


def unit_name(kind: str, job: str) -> str:
    return f"triagebox-{kind}-{job}.service"


def error_record(exc: BaseException) -> dict[str, Any]:
    """An error the scan process can raise again as the same type."""
    record: dict[str, Any] = {"type": type(exc).__name__, "message": str(exc)[:1000]}
    if isinstance(exc, IdentityMismatchError):
        record.update(stage=exc.stage, mismatches=exc.mismatches, expected=exc.expected, observed=exc.observed)
    elif isinstance(exc, UnsupportedLayoutError):
        record["layout"] = exc.layout
    elif isinstance(exc, subprocess.TimeoutExpired):
        record.update(command=[str(item) for item in exc.cmd][:20], timeout=float(exc.timeout))
    elif isinstance(exc, subprocess.CalledProcessError):
        record.update(command=[str(item) for item in exc.cmd][:20], code=exc.returncode,
                      stderr=str(exc.stderr or "")[-2000:])
    elif not isinstance(exc, (SafetyError, OSError)):
        record["type"] = "SafetyError"
    return record


# ------------------------------------------------------------------ unprivileged units

def _bindings(locations: dict[str, Any]) -> tuple[list[str], str]:
    """Release code and Python packages under neutral names, and the matching PYTHONPATH.

    A bind mount shows the directory itself, so the user inside needs no access to its parents."""
    properties, names = [f"BindReadOnlyPaths={locations['code']}:/code"], ["/code"]
    for index, package in enumerate(locations["packages"]):
        if not str(package).startswith("/usr/"):
            properties.append(f"BindReadOnlyPaths={package}:/packages{index}")
            names.append(f"/packages{index}")
        else:
            names.append(str(package))
    return properties, ":".join(names)


def _common(job: str) -> list[str]:
    zone = os.path.realpath("/etc/localtime")
    return [
        f"RootDirectory={SANDBOX_ROOT}", "BindReadOnlyPaths=/usr", "BindReadOnlyPaths=/usr/bin:/bin",
        "BindReadOnlyPaths=/usr/lib:/lib", "BindReadOnlyPaths=-/usr/lib64:/lib64",
        # Sleuth Kit converts FAT times with the local time zone; without the file they would shift silently.
        *([f"BindReadOnlyPaths={zone}:/etc/localtime"] if os.path.isfile(zone) else []),
        # The unit never outlives its broker.
        f"BindsTo={unit_name('scan', job)}", f"After={unit_name('scan', job)}", "TimeoutStopSec=5",
    ]


def scan_properties(job: str, directory: Path, seconds: float, locations: dict[str, Any]) -> tuple[list[str], str]:
    dropped = ("DynamicUser=", "LimitFSIZE=", "PrivateTmp=")
    code, path = _bindings(locations)
    return [item for item in parser_sandbox.BASE_PROPERTIES if not item.startswith(dropped)] + _common(job) + code + [
        f"User={SCAN_USER}", f"Group={SCAN_USER}", "PrivateTmp=yes",
        # Only this sighting's directory is writable.
        f"BindPaths={directory}:/job", "ReadWritePaths=/job",
        # Files of any owner on the medium. There is nothing else to read in this root directory.
        "CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "AmbientCapabilities=CAP_DAC_READ_SEARCH",
        # Measured in DEV: about 200 MB peak for 100,000 files, 720 MB for 400,000 (with file cache).
        "UMask=0027", "MemoryMax=75%", "TasksMax=16", "LimitNOFILE=1024", f"RuntimeMaxSec={int(seconds) + 60}",
    ], path


def tsk_properties(job: str, device: str, seconds: float, locations: dict[str, Any]) -> tuple[list[str], str]:
    code, path = _bindings(locations)
    group = "cdrom" if device.startswith("/dev/sr") else "disk"
    return [*parser_sandbox.BASE_PROPERTIES, *_common(job), *code,
            f"SupplementaryGroups={group}", "DevicePolicy=closed", f"DeviceAllow={device} r",
            f"BindReadOnlyPaths={device}", "BindReadOnlyPaths=-/dev/fuse", "BindReadOnlyPaths=-/dev/net/tun",
            "CapabilityBoundingSet=", "AmbientCapabilities=", "MemoryMax=512M", "TasksMax=16",
            f"RuntimeMaxSec={int(seconds) + 60}"], path


def start_unit(unit: str, description: str, properties: list[str], environment: dict[str, str],
               command: list[str], channel: socket.socket) -> subprocess.Popen[bytes]:
    launcher = ["/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--service-type=exec",
                f"--unit={unit}", f"--description={description}"]
    launcher += [f"--setenv={name}={value}" for name, value in environment.items()]
    for item in properties:
        launcher += ["-p", item]
    # Standard output of the unit goes to the journal like its errors; answers use the socket only.
    return subprocess.Popen([*launcher, "--", *command], stdin=channel, stdout=sys.stderr, stderr=sys.stderr,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, cwd="/", start_new_session=True)


# ------------------------------------------------------------------ operations for the scan process

class Broker:
    def __init__(self, job: str, device: str, diskseq: int, size: int, request: dict[str, Any],
                 log: Callable[[str], None] = lambda text: print(text, file=sys.stderr, flush=True)) -> None:
        self.job, self.device, self.log = job, Path(device), log
        self.selected = {"path": device, "diskseq": str(diskseq), "size": size}
        expected = request.get("expected_identity")
        self.expected: dict[str, Any] = expected if isinstance(expected, dict) else {}
        settings = request.get("settings")
        self.settings = {name: str(value)[:40] for name, value in (settings if isinstance(settings, dict) else {}).items()
                         if name in SETTINGS}
        self.command_seconds = self._number("COMMAND_TIMEOUT_SECONDS", 15.0, 1.0, 600.0)
        self.parser_memory = int(self._number("PARSER_MEMORY_MB", 256.0, 32.0, 1024.0))
        self.seconds = MAX_SCAN_SECONDS
        self.binding: DeviceBinding | None = None
        self.partitions: dict[int, tuple[Path, str]] = {}
        self.mounted: tuple[Path, int] | None = None   # node and st_dev of the volume handed out last
        self.tsk: tuple[socket.socket, subprocess.Popen[bytes]] | None = None
        self.locations = parser_sandbox.code_locations()

    def _number(self, name: str, default: float, low: float, high: float) -> float:
        try:
            return min(high, max(low, float(self.settings.get("FORENSIC_TRIAGE_" + name, default))))
        except ValueError:
            return default

    # -- identity
    def inspect(self, _message: dict[str, Any], _fds: list[int]) -> Any:
        return inspect_device(self.device)

    def confirm(self, _message: dict[str, Any], _fds: list[int]) -> Any:
        if self.binding is not None:
            raise SafetyError("Identität wurde bereits bestätigt")
        if not self.expected.get("maj_min"):
            raise IdentityInsufficientError("Scanauftrag ohne erwartete Medienidentität abgelehnt.")
        # The helper checked and locked this medium; the order must be about the same one.
        problems = [{"field": name, "expected": value, "observed": self.expected.get(name)}
                    for name, value in self.selected.items() if self.expected.get(name) != value]
        if problems:
            raise IdentityMismatchError("auftrag", problems, self.expected)
        confirmed, self.binding, strength = confirm_identity(self.device, self.expected)
        return {"identity": confirmed, "strength": strength, "anchor": self.binding.anchor_maj_min}

    def _bound(self) -> DeviceBinding:
        if self.binding is None:
            raise SafetyError("Medienidentität ist nicht bestätigt")
        return self.binding

    def _unchanged(self) -> DeviceBinding:
        """Check without an entry in the list of checkpoints, which describes the scan itself."""
        binding = self._bound()
        binding.verify("checkpoint:vermittler")
        return binding

    def verify(self, message: dict[str, Any], _fds: list[int]) -> Any:
        stage, full = message.get("stage"), message.get("full")
        if type(stage) is not str or not _STAGE.fullmatch(stage) or type(full) is not bool:
            raise SafetyError("unzulässiger Prüfpunkt")
        self._bound().verify(stage, full=full)
        return None

    def host_mounts(self, _message: dict[str, Any], _fds: list[int]) -> Any:
        binding = self._bound()
        numbers = {binding.anchor_maj_min, *(item.get("maj_min") for item in binding.confirmed.get("partitions", []))}
        return host_mounts_for({item for item in numbers if item})

    def record(self, _message: dict[str, Any], _fds: list[int]) -> Any:
        return self._bound().record()

    # -- Sleuth Kit
    def _tsk(self, request: dict[str, Any], wait: float) -> dict[str, Any]:
        self._unchanged()
        if self.tsk is None:
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            properties, path = tsk_properties(self.job, str(self.device), self.seconds, self.locations)
            environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "PYTHONPATH": path,
                           "PYTHONDONTWRITEBYTECODE": "1",
                           "FORENSIC_TRIAGE_COMMAND_TIMEOUT_SECONDS": str(self.command_seconds)}
            with child:
                process = start_unit(unit_name("tsk", self.job), "TRIAGE//BOX Sleuth-Kit-Sandbox", properties, environment,
                                     [str(self.locations["interpreter"]), "-sP", "/code/forensic_triage/tsk_sandbox.py",
                                      str(self.device)], child)
            self.tsk = parent, process
            hello = self._tsk_reply(20.0)
            if hello.get("ready") is not True:
                problem = str(hello.get("problem") or "kein Ergebnis")[:200]
                self.log(f"Sleuth-Kit-Sandbox abgelehnt: {problem}")
                self._stop_tsk()
                raise SafetyError(f"Sleuth-Kit-Sandbox nicht verfügbar: {problem}")
        job_channel.send(self.tsk[0], request)
        reply = self._tsk_reply(wait)
        self._unchanged()
        return reply

    def _tsk_reply(self, wait: float) -> dict[str, Any]:
        assert self.tsk is not None
        self.tsk[0].settimeout(wait)
        try:
            return job_channel.receive(self.tsk[0], limit=job_channel.HARD_LIMIT)[0]
        except TimeoutError:
            self._stop_tsk()
            raise subprocess.TimeoutExpired(["sleuthkit"], wait) from None
        except (OSError, job_channel.ChannelError) as exc:
            self._stop_tsk()
            raise SafetyError("Sleuth-Kit-Sandbox unerwartet beendet") from exc

    def _stop_tsk(self) -> None:
        if self.tsk is not None:
            channel, process = self.tsk
            channel.close()
            try:
                process.wait(timeout=2)  # it ends by itself, unless a tool is still reading
            except subprocess.TimeoutExpired:
                stop_units(unit_name("tsk", self.job))
            self.tsk = None

    def _tool_result(self, reply: dict[str, Any], key: str) -> Any:
        if reply.get("ok") is True:
            return str(reply.get(key, ""))
        command = [str(item)[:200] for item in reply.get("command") or []][:20]
        if reply.get("error") == "timeout":
            raise subprocess.TimeoutExpired(command, float(reply.get("timeout") or 0))
        if reply.get("error") == "exit":
            raise subprocess.CalledProcessError(int(reply.get("code") or 1), command, stderr=str(reply.get("stderr") or ""))
        if reply.get("error") == "layout":
            raise UnsupportedLayoutError(str(reply.get("layout"))[:60], str(reply.get("message"))[:500])
        raise SafetyError(str(reply.get("message") or "Sleuth Kit fehlgeschlagen")[:500])

    def sleuthkit(self, message: dict[str, Any], _fds: list[int]) -> Any:
        tool, offset = message.get("tool"), message.get("offset")
        if tool not in ("mmls", "fsstat", "fls") or not (offset is None or type(offset) is int and offset >= 0):
            raise SafetyError("unzulässiger Aufruf")
        return self._tool_result(self._tsk({"op": "tool", "tool": tool, "offset": offset},
                                           self.command_seconds + 10), "output")

    def direct_filesystem(self, _message: dict[str, Any], _fds: list[int]) -> Any:
        return self._tool_result(self._tsk({"op": "layout"}, self.command_seconds + 10), "type")

    # -- volumes
    def partition(self, message: dict[str, Any], _fds: list[int]) -> Any:
        start = message.get("start")
        if type(start) is not int or start < 0:
            raise SafetyError("unzulässige Partition")
        binding = self._bound()
        path = partition_path_for_start(self.device, start)
        self.partitions[start] = path, binding.verify_partition(path, start)
        return str(path)

    def mount(self, message: dict[str, Any], _fds: list[int]) -> Any:
        start, extra = message.get("start"), message.get("extra")
        if self.mounted is not None:
            raise SafetyError("Es ist bereits ein Dateisystem eingebunden")
        if type(extra) is not str or not (start is None or type(start) is int):
            raise SafetyError("unzulässiger Einbindeauftrag")
        options = mount_options(extra)
        binding = self._unchanged()
        if start is None:
            if binding.confirmed.get("partitions"):
                raise SafetyError("Das Medium hat Partitionen")
            node, number = self.device, binding.anchor_maj_min
        elif start in self.partitions:
            node, number = self.partitions[start]
        else:
            raise SafetyError("Partition wurde nicht geprüft")
        enforce_read_only(node)
        mountpoint = Path(tempfile.mkdtemp(prefix="medium-"))  # private /tmp of this unit
        try:
            privileged.mount_readonly(node, mountpoint, options)
            info = verified_mount(mountpoint, number)
            info["mount_options_requested"] = options
            descriptor = os.open(mountpoint, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except BaseException:
            # A failed ntfs-3g mount can stay half attached.
            self._detach(mountpoint, check=False)
            raise
        try:
            # While attached, ".." of this descriptor would lead into the file system of this device.
            self._detach(mountpoint, check=True)
            self._unchanged()
            self.mounted = node, os.fstat(descriptor).st_dev
        except BaseException:
            os.close(descriptor)
            raise
        return info, descriptor

    @staticmethod
    def _detach(mountpoint: Path, *, check: bool) -> None:
        try:
            privileged.detach_mount(mountpoint)
        except (OSError, subprocess.SubprocessError):
            if check:
                raise
        if os.path.ismount(mountpoint):
            if check:
                raise SafetyError("Einbindung ließ sich nicht abhängen")
            return
        os.rmdir(mountpoint)

    def release(self, _message: dict[str, Any], _fds: list[int]) -> Any:
        """Empty text if nothing uses the volume any more. Detached mounts are in no mount table."""
        if self.mounted is None:
            return ""
        node = self.mounted[0]
        deadline = time.monotonic() + RELEASE_SECONDS
        while True:
            try:
                os.close(os.open(node, os.O_RDONLY | os.O_EXCL | os.O_NONBLOCK | os.O_CLOEXEC))
                self.mounted = None
                return ""
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ENXIO, errno.ENODEV, getattr(errno, "ENOMEDIUM", errno.ENXIO)):
                    self.mounted = None  # removed; the next checkpoint reports it
                    return ""
                if exc.errno != errno.EBUSY or time.monotonic() > deadline:
                    return f"Dateisystem nicht freigegeben: {exc.strerror}"
            time.sleep(0.02)

    # -- archives
    def parse(self, message: dict[str, Any], fds: list[int]) -> Any:
        kind, seconds, request = message.get("kind"), message.get("seconds"), message.get("request")
        if kind not in ("python", "7zip") or type(seconds) not in (int, float) or not 0 < seconds <= 3600 \
                or type(request) is not dict:
            raise SafetyError("unzulässiger Parserauftrag")
        if self.mounted is None:
            raise SafetyError("Kein Medium eingebunden")
        for descriptor in fds:
            info, flags = os.fstat(descriptor), fcntl.fcntl(descriptor, fcntl.F_GETFL)
            if not stat.S_ISREG(info.st_mode) or flags & os.O_ACCMODE != os.O_RDONLY or \
                    flags & getattr(os, "O_PATH", 0) or info.st_dev != self.mounted[1]:
                raise SafetyError("unzulässiger Deskriptor für den Archivparser")
        messages, timed_out, error = parser_sandbox.run(
            kind, request, fds, float(seconds), self.parser_memory,
            command=[str(self.locations["interpreter"]), "-s", "-m", "forensic_triage.container_parser"],
            extra_properties=(f"BindsTo={unit_name('scan', self.job)}",))
        return {"messages": messages, "timed_out": timed_out, "error": error}

    OPERATIONS = {"inspect": inspect, "confirm": confirm, "verify": verify, "host_mounts": host_mounts, "record": record,
                  "sleuthkit": sleuthkit, "direct_filesystem": direct_filesystem, "partition": partition,
                  "mount": mount, "release": release, "parse": parse}

    def handle(self, message: dict[str, Any], fds: list[int]) -> tuple[dict[str, Any], list[int]]:
        """Answer one request of the scan process; errors are answers."""
        operation = message.get("op")
        try:
            if type(operation) is not str or operation not in self.OPERATIONS or (fds and operation != "parse"):
                raise SafetyError("unbekannte Anfrage")
            value = self.OPERATIONS[operation](self, message, fds)
        except Exception as exc:  # noqa: BLE001 - every failure is reported to the scan process
            self.log(f"{str(operation)[:20]}: {type(exc).__name__}: {str(exc)[:300]}")
            return {"error": error_record(exc)}, []
        if operation == "mount":
            return {"value": value[0]}, [value[1]]
        return {"value": value}, []

    def close(self) -> None:
        self._stop_tsk()
        if self.binding is not None:
            self.binding.close()


def stop_units(*units: str) -> None:
    for action in (["kill", "--signal=SIGKILL"], ["stop"]):
        try:
            subprocess.run(["/usr/bin/systemctl", *action, *units], capture_output=True, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass


# ------------------------------------------------------------------ one sighting

def run(broker: Broker, web: socket.socket, request: dict[str, Any], jobs: Path = JOBS) -> dict[str, Any]:
    """Start the scan process, serve it until it reports its result, and return that result."""
    account = pwd.getpwnam(SCAN_USER)
    parser_sandbox.prepare_root(SANDBOX_ROOT)
    directory = jobs / broker.job
    directory.mkdir(mode=0o700)
    os.chown(directory, account.pw_uid, account.pw_gid)
    directory.chmod(0o750)
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    properties, path = scan_properties(broker.job, directory, broker.seconds, broker.locations)
    environment = {**broker.settings, "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "PYTHONPATH": path, "HOME": "/job",
                   "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1", "SQLITE_TMPDIR": "/job"}
    unit = unit_name("scan-job", broker.job)
    with child:
        process = start_unit(unit, "TRIAGE//BOX Sichtung", properties, environment,
                             [str(broker.locations["interpreter"]), "-sP", "-m", "forensic_triage.scan_job"], child)
    deadline = time.monotonic() + broker.seconds
    result: dict[str, Any] | None = None
    try:
        with parent:
            parent.settimeout(30)
            job_channel.send(parent, {"job": {key: value for key, value in request.items() if key != "settings"}})
            while result is None:
                remaining = deadline - time.monotonic()
                ready, _w, _x = select.select([parent, web], [], [], max(0.0, min(remaining, 60.0)))
                if web in ready:  # the web service sends nothing more: this is its end
                    raise Stopped("web service closed the connection")
                if remaining <= 0:
                    raise Stopped("time limit")
                if parent not in ready:
                    continue
                message, fds = job_channel.receive(parent, limit=REQUEST_LIMIT, max_fds=200)
                try:
                    if message.get("op") == "finished":
                        result = message.get("result") if type(message.get("result")) is dict else {}
                        break
                    reply, handed = broker.handle(message, fds)
                    try:
                        job_channel.send(parent, reply, handed)
                    finally:
                        job_channel.close_all(handed)
                finally:
                    job_channel.close_all(fds)
        process.wait(timeout=20)
    except (job_channel.ChannelClosed, job_channel.ChannelError, TimeoutError) as exc:
        broker.log(f"Scanprozess: {type(exc).__name__}: {exc}")
        result = {"ok": False, "error": "Scanprozess unerwartet beendet."}
    except subprocess.TimeoutExpired:
        pass
    finally:
        broker.close()
        stop_units(unit)
    return result or {"ok": False, "error": "Scanprozess ohne Ergebnis beendet."}


def receive_locks(control: socket.socket) -> list[int]:
    """The helper's locks on medium and system; held until this process ends."""
    control.settimeout(20)
    with control:
        message, locks = job_channel.receive(control, limit=4096, max_fds=8)
    if message.get("locks") != len(locks) or not locks:
        raise SystemExit("Sperren wurden nicht übergeben")
    return locks


def main(argv: list[str]) -> None:
    if os.geteuid() != 0:
        raise SystemExit("nur als root")
    job, device, diskseq, size = argv
    if not re.fullmatch(r"[0-9a-f]{32}", job) or not re.fullmatch(r"sd[a-z]{1,2}|sr[0-9]{1,2}", device):
        raise SystemExit("unzulässiger Auftrag")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    web, control = socket.socket(fileno=os.dup(0)), socket.socket(fileno=os.dup(1))
    # Nothing printed by a tool may reach a channel.
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.dup2(2, 1)
    locks = receive_locks(control)
    web.settimeout(30)
    try:
        request, _fds = job_channel.receive(web, limit=JOB_LIMIT)
    except (job_channel.ChannelClosed, job_channel.ChannelError, TimeoutError) as exc:
        raise SystemExit(f"kein Auftrag: {exc}") from None
    broker = Broker(job, f"/dev/{device}", int(diskseq), int(size), request)
    seconds = request.get("timeout_seconds")
    if type(seconds) in (int, float) and seconds > 0:
        broker.seconds = min(float(seconds), MAX_SCAN_SECONDS)
    # The tools started here (mount, blockdev, lsblk) use the same limit as the scan.
    os.environ["FORENSIC_TRIAGE_COMMAND_TIMEOUT_SECONDS"] = str(broker.command_seconds)
    started = time.monotonic()
    try:
        result = run(broker, web, request)
    except Stopped as exc:
        broker.log(f"abgebrochen: {exc}")
        result = {"ok": False, "stopped": True, "error": "Sichtung abgebrochen."}
    print("audit " + json.dumps({"job": job, "device": device, "ok": result.get("ok") is True,
                                 "seconds": round(time.monotonic() - started, 1)}), file=sys.stderr, flush=True)
    try:
        job_channel.send(web, result)
    except OSError:
        pass  # the web service takes the stored part over later
    del locks


if __name__ == "__main__":
    main(sys.argv[1:])
