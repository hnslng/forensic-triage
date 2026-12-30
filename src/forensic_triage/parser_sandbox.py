"""Start archive parsers in a transient, unprivileged systemd sandbox (Alpha 90).

Why systemd-run: the Alpha 90 feasibility probes on Debian 13 (kernel 6.12, systemd 257)
showed that

* an unprivileged process cannot re-open ``/proc/self/fd/N`` of an evidence file it may
  not read (ext4 ``0600`` of a foreign owner; FAT/exFAT under the service umask ``0027``),
  and 7-Zip cannot list an archive from standard input. 7-Zip therefore needs exactly
  ``CAP_DAC_READ_SEARCH`` – nothing else – to open the descriptor it was handed;
* ``TemporaryFileSystem=/`` is accepted for transient units but has no effect, while an
  empty ``RootDirectory=`` with explicit read-only binds hides the host completely;
* ``RestrictAddressFamilies=none`` cannot be set through D-Bus, ``AF_UNIX`` is used
  instead; name resolution through systemd-resolved is impossible because ``/run`` is
  empty inside the sandbox.

Every parser run gets a fresh dynamic UID, an empty root with ``/usr`` and the release
code read-only, no network namespace access, a seccomp filter that also forbids
``open_by_handle_at``/``name_to_handle_at`` (otherwise ``CAP_DAC_READ_SEARCH`` would allow
opening arbitrary files by handle), cgroup memory and task limits and a hard runtime.

The archive descriptors are opened by the scan worker through ``EvidenceRoot`` and sent
over a Unix socket (``SCM_RIGHTS``); the sandbox never receives a path on the medium.
If the sandbox cannot be started, nothing is parsed – there is no root fallback.
"""

from __future__ import annotations

import array
import itertools
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from . import medium_access

SANDBOX_VERSION = 3
SANDBOX_ROOT = Path(os.environ.get("FORENSIC_TRIAGE_PARSER_SANDBOX_ROOT", "/run/forensic-triage-parser-root"))
SYSTEMD_RUN_CANDIDATES = ("/usr/bin/systemd-run", "/bin/systemd-run")
SYSTEMCTL_CANDIDATES = ("/usr/bin/systemctl", "/bin/systemctl")
MAX_REQUEST_BYTES = 256 * 1024
MAX_PROTOCOL_BYTES = 64 * 1024 * 1024
_counter = itertools.count(1)

# Properties shared by every parser unit. Each one was checked on systemd 257 (Debian 13).
BASE_PROPERTIES = (
    "DynamicUser=yes",
    "NoNewPrivileges=yes",
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "IPAddressDeny=any",
    "MountAPIVFS=yes",
    "PrivateDevices=yes",
    "PrivateTmp=yes",
    "ProtectProc=invisible",
    "ProcSubset=pid",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "RemoveIPC=yes",
    "UMask=0077",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "SystemCallFilter=~open_by_handle_at name_to_handle_at @mount @privileged @debug @module @raw-io @reboot @swap",
    "SystemCallErrorNumber=EPERM",
    "MemorySwapMax=0",
    "LimitCORE=0",
    "LimitFSIZE=0",
    "KeyringMode=private",
)


class SandboxUnavailable(RuntimeError):
    """The isolated parser cannot run here; the caller must refuse, never fall back to root."""


def _first_executable(candidates: tuple[str, ...]) -> str | None:
    return next((path for path in candidates if os.access(path, os.X_OK)), None)


# Explicit, test-only switch: lets the unit tests (unprivileged, often on macOS) run the
# parser as a plain child process. The web service refuses to start with it (web.main).
UNSANDBOXED_TEST_SWITCH = "unsandboxed-test-only"


def mode() -> str:
    """``systemd`` (root on a systemd host: isolated transient unit), ``unprivileged`` (only with
    the explicit test switch) or ``unavailable`` (archives are not parsed).

    Alpha 91: an unprivileged caller is no longer assumed to be safe. Without root there is no
    way to start the sandbox here, so parsing is refused instead of running unprotected (in
    Alpha 92 the request goes to the root helper)."""
    if medium_access.ACTIVE is not None:
        return "broker"
    switch = os.environ.get("FORENSIC_TRIAGE_PARSER_SANDBOX", "")
    if switch == "disabled-for-test":
        return "unavailable"
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return "unprivileged" if switch == UNSANDBOXED_TEST_SWITCH and os.geteuid() != 0 else "unavailable"
    if _first_executable(SYSTEMD_RUN_CANDIDATES) and Path("/run/systemd/system").is_dir():
        return "systemd"
    return "unavailable"


def code_locations() -> dict[str, Any]:
    """Real (symlink-free) locations of the interpreter, its packages and this package.

    The sandbox executes the resolved base interpreter (for example ``/usr/bin/python3.13``)
    instead of the virtual environment's symlink: a release or test copy may sit below a
    directory that only root can traverse, and systemd resolves the executable before the
    parser receives any capability.
    """
    import site

    package_parent = Path(__file__).resolve().parent.parent
    prefix = Path(sys.prefix).resolve()
    base_prefix = Path(sys.base_prefix).resolve()
    interpreter = Path(sys.executable).resolve()
    packages = [Path(path).resolve() for path in site.getsitepackages() if Path(path).is_dir()]
    return {"code": package_parent, "prefix": prefix, "base_prefix": base_prefix, "interpreter": interpreter,
            "packages": packages, "python_path": [package_parent, *packages]}


def _world_readable(path: Path) -> bool:
    """True when the dynamic sandbox user could traverse to and read *path* without capabilities."""
    current = Path("/")
    for part in path.parts[1:]:
        current = current / part
        try:
            info = current.stat()
        except OSError:
            return False
        if stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o001:
            return False
    return True


def prepare_root(root: Path) -> None:
    """Empty, root-owned directory used as the sandbox root (on tmpfs below /run)."""
    try:
        root.mkdir(mode=0o755, exist_ok=True)
        info = os.lstat(root)
        if stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) != 0o755:
            # The web service runs with UMask=0027; the dynamic parser user must be able to enter "/".
            os.chmod(root, 0o755, follow_symlinks=False)
            info = os.lstat(root)
    except OSError as exc:
        raise SandboxUnavailable(f"Sandbox-Wurzel nicht anlegbar: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755:
        raise SandboxUnavailable("Sandbox-Wurzel hat unsichere Eigentümer oder Rechte")


def unit_properties(kind: str, memory_mb: int, runtime_seconds: float, descriptors: int,
                    locations: dict[str, Path]) -> tuple[list[str], list[str]]:
    """systemd properties for one parser run and the capabilities it receives."""
    capabilities: list[str] = []
    if kind == "7zip":
        # Measured necessity: 7-Zip re-opens /proc/self/fd/N, which checks file permissions.
        capabilities.append("CAP_DAC_READ_SEARCH")
    elif not all(_world_readable(path) for path in locations["python_path"]):
        # Release or test copy readable by root only (lesson N2/N18): the parser may read
        # its own code, nothing else is visible inside the sandbox.
        capabilities.append("CAP_DAC_READ_SEARCH")
    properties = list(BASE_PROPERTIES)
    properties += [
        f"RootDirectory={SANDBOX_ROOT}",
        "BindReadOnlyPaths=/usr",
        "BindReadOnlyPaths=/usr/bin:/bin",
        "BindReadOnlyPaths=/usr/lib:/lib",
        "BindReadOnlyPaths=-/usr/lib64:/lib64",
        f"MemoryMax={int(memory_mb) + 64}M",
        f"TasksMax={32 if kind == '7zip' else 8}",
        f"RuntimeMaxSec={max(2, int(runtime_seconds) + 3)}",
        f"LimitNOFILE={max(64, descriptors + 32)}",
        f"LimitCPU={max(2, int(runtime_seconds) + 2)}",
        "CapabilityBoundingSet=" + " ".join(capabilities),
        "AmbientCapabilities=" + " ".join(capabilities),
    ]
    bound: list[Path] = []
    for path in (locations["base_prefix"], locations["interpreter"].parent, *locations["python_path"]):
        if path == Path("/usr") or str(path).startswith("/usr/") or any(path == b or b in path.parents for b in bound):
            continue
        bound.append(path)
        properties.append(f"BindReadOnlyPaths={path}")
    return properties, capabilities


def _send_request(sock: socket.socket, request: dict[str, Any], fds: list[int]) -> None:
    payload = json.dumps(request, ensure_ascii=True).encode()
    if len(payload) > MAX_REQUEST_BYTES or len(fds) > 200:
        raise SandboxUnavailable("Parserauftrag zu groß")
    header = len(payload).to_bytes(4, "big")
    sock.sendmsg([header + payload], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else [])
    sock.shutdown(socket.SHUT_WR)


def receive_request(sock: socket.socket) -> tuple[dict[str, Any], list[int]]:
    """Sandbox side: read the request and the descriptors that came with it."""
    fds = array.array("i")
    data, ancillary, _flags, _address = sock.recvmsg(MAX_REQUEST_BYTES + 4, socket.CMSG_SPACE(200 * fds.itemsize))
    for level, kind, payload in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            fds.frombytes(payload[: len(payload) - (len(payload) % fds.itemsize)])
    while len(data) < 4 or len(data) < 4 + int.from_bytes(data[:4], "big"):
        chunk = sock.recv(MAX_REQUEST_BYTES)
        if not chunk:
            break
        data += chunk
    size = int.from_bytes(data[:4], "big")
    if size > MAX_REQUEST_BYTES or len(data) < 4 + size:
        raise ValueError("unvollständiger Parserauftrag")
    return json.loads(data[4:4 + size]), list(fds)


def _parse_lines(stdout: bytes) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    for line in stdout[:MAX_PROTOCOL_BYTES].decode("utf-8", errors="replace").splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(message, dict):
            messages.append(message)
    return messages


def _stop_unit(unit: str) -> None:
    systemctl = _first_executable(SYSTEMCTL_CANDIDATES)
    if systemctl:
        subprocess.run([systemctl, "kill", "--signal=SIGKILL", unit], capture_output=True, timeout=5, check=False)
        subprocess.run([systemctl, "stop", unit], capture_output=True, timeout=10, check=False)


def run(kind: str, request: dict[str, Any], fds: list[int], seconds: float,
        memory_mb: int, command: list[str] | None = None,
        extra_properties: tuple[str, ...] = ()) -> tuple[list[dict[str, Any]], bool, str]:
    """Run one parser process for *fds*; return protocol messages, timeout flag, start error."""
    if kind not in {"python", "7zip"}:
        raise ValueError("unbekannter Parsertyp")
    if medium_access.ACTIVE is not None:
        # The scan process has no right to start units; the broker starts the same sandbox for it.
        return medium_access.ACTIVE.parse(kind, request, fds, seconds)
    current = mode()
    if current == "unavailable":
        return [], False, ("Parser-Sandbox (systemd) nicht verfügbar; Archive werden weder mit "
                           "Root-Rechten noch ungeschützt analysiert")
    locations = code_locations()
    environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
                   "PYTHONNOUSERSITE": "1",
                   "PYTHONPATH": ":".join(str(path) for path in locations["python_path"])}
    parser_command = list(command or [str(locations["interpreter"]), "-m", "forensic_triage.container_parser"])
    if current == "systemd" and os.path.isabs(parser_command[0]):
        parser_command[0] = str(Path(parser_command[0]).resolve())  # see code_locations()
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    unit = f"triagebox-parser-{kind}-{os.getpid()}-{next(_counter)}"
    try:
        if current == "systemd":
            prepare_root(SANDBOX_ROOT)
            properties, capabilities = unit_properties(kind, memory_mb, seconds, len(fds), locations)
            request = {**request, "sandbox": {"kind": "systemd", "unit": unit, "version": SANDBOX_VERSION,
                                              "granted_capabilities": capabilities}}
            launcher = [_first_executable(SYSTEMD_RUN_CANDIDATES) or "systemd-run", "--quiet", "--pipe", "--wait",
                       "--collect", "--service-type=exec", f"--unit={unit}", "--description=TRIAGE//BOX Archivparser"]
            for name, value in environment.items():
                launcher.append(f"--setenv={name}={value}")
            for item in (*properties, *extra_properties):
                launcher += ["-p", item]
            launcher += ["--", *parser_command]
            popen_env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
        else:
            request = {**request, "sandbox": {"kind": "none", "reason": "Aufrufer ist bereits unprivilegiert",
                                              "version": SANDBOX_VERSION, "granted_capabilities": []}}
            launcher = parser_command
            popen_env = environment
        try:
            process = subprocess.Popen(launcher, stdin=child, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       cwd="/", env=popen_env, start_new_session=True)
        except OSError as exc:
            return [], False, f"Parserprozess nicht startbar: {exc}"[:300]
        finally:
            child.close()
        try:
            _send_request(parent, request, fds)
        except (OSError, SandboxUnavailable) as exc:
            process.kill()
            process.communicate()
            if current == "systemd":
                _stop_unit(unit)
            return [], False, f"Sichere Übergabe der Archive fehlgeschlagen: {exc}"[:300]
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=seconds + 3.0)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            if current == "systemd":
                _stop_unit(unit)
            stdout, stderr = process.communicate()
        messages = _parse_lines(stdout or b"")
        if not messages and process.returncode not in (0, None) and not timed_out:
            detail = (stderr or b"").decode("utf-8", errors="replace").strip().splitlines()
            reason = detail[-1] if detail else f"Rückgabewert {process.returncode}"
            return [], False, f"Parser-Sandbox ohne Ergebnis beendet: {reason}"[:300]
        return messages, timed_out, ""
    except SandboxUnavailable as exc:
        return [], False, str(exc)[:300]
    finally:
        parent.close()


def describe_process() -> dict[str, Any]:
    """Evidence about the running parser process, reported in every catalog."""
    details: dict[str, Any] = {"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(),
                               "groups": os.getgroups()}
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            key, _sep, value = line.partition(":")
            if key in {"CapEff", "CapPrm", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"}:
                details[key] = value.strip()
    except OSError:
        pass
    try:
        details["visible_root"] = sorted(os.listdir("/"))[:30]
    except OSError:
        pass
    try:
        details["network_interfaces"] = [name for _index, name in socket.if_nameindex()]
    except OSError:
        details["network_interfaces"] = []
    return details


def seven_zip_binary() -> str | None:
    return shutil.which("7zz", path="/usr/bin:/bin") or shutil.which("7z", path="/usr/bin:/bin")


def bounded_run(command: list[str], pass_fds: tuple[int, ...], timeout: float, output_limit: int,
                preexec: Any = None) -> tuple[int | None, bytes, str]:
    """Run *command*; return (returncode, output, problem) with output and time bounded."""
    import selectors

    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               pass_fds=pass_fds, cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                               preexec_fn=preexec, start_new_session=True)
    selector = selectors.DefaultSelector()
    assert process.stdout is not None
    selector.register(process.stdout, selectors.EVENT_READ)
    chunks: list[bytes] = []
    size = 0
    problem = ""
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                problem = "timeout"
                break
            if not selector.select(remaining):
                continue
            chunk = os.read(process.stdout.fileno(), 65536)
            if not chunk:
                break
            size += len(chunk)
            if size > output_limit:
                problem = "output_limit"
                break
            chunks.append(chunk)
    finally:
        selector.close()
        if problem:
            try:
                os.killpg(process.pid, 9)
            except ProcessLookupError:
                pass
        process.stdout.close()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    return (None if problem else process.returncode), b"".join(chunks), problem


def expected_root_entries() -> set[str]:
    """Top-level names a parser may see: API filesystems, /usr links and the bound code paths."""
    locations = code_locations()
    allowed = {"bin", "dev", "etc", "lib", "lib64", "proc", "root", "run", "sys", "tmp", "usr", "var"}
    for path in (locations["base_prefix"], locations["interpreter"].parent, *locations["python_path"]):
        if len(path.parts) > 1:
            allowed.add(path.parts[1])
    return allowed | stale_mountpoints()


def stale_mountpoints() -> set[str]:
    """Top-level names in the sandbox root that hold only root-owned *directories* (no files,
    links or devices): mountpoint trees systemd left from earlier runs, for example
    ``opt/tbx-candidate/src`` after a release under ``/opt``. They expose no content. Anything
    else is not returned and therefore still fails the isolation check."""

    def only_directories(path: str, budget: list[int]) -> bool:
        try:
            entries = list(os.scandir(path))
        except OSError:
            return False
        for entry in entries:
            budget[0] -= 1
            if budget[0] < 0:
                return False
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                return False
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or not only_directories(entry.path, budget):
                return False
        return True

    names: set[str] = set()
    try:
        entries = list(os.scandir(SANDBOX_ROOT))
    except OSError:
        return names
    for entry in entries:
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and only_directories(entry.path, [500]):
            names.add(entry.name)
    return names


def selftest() -> int:
    """Start both sandbox kinds and check identity and isolation; used by CI under the web service sandbox."""
    code = ("import json, socket; from forensic_triage.parser_sandbox import describe_process as d; "
            "r = {}\n"
            "try:\n socket.create_connection(('127.0.0.1', 80), 1); r['net'] = 'allowed'\n"
            "except OSError as e:\n r['net'] = type(e).__name__\n"
            "print(json.dumps({'p': d(), **r}))")
    if mode() != "systemd":
        print(json.dumps({"mode": mode(), "result": "FAIL"}))
        return 1
    failures: list[str] = []
    for kind in ("python", "7zip"):
        messages, timed_out, error = run(kind, {"kind": kind, "items": [], "seconds": 5, "limits": {}}, [], 5, 128,
                                         command=[str(code_locations()["interpreter"]), "-c", code])
        found = next((m for m in messages if "p" in m), None)
        if error or timed_out or found is None:
            failures.append(f"{kind}: {error or 'kein Ergebnis'}")
            continue
        process = found["p"]
        print(json.dumps({"kind": kind, "uid": process.get("uid"), "CapEff": process.get("CapEff"),
                          "NoNewPrivs": process.get("NoNewPrivs"), "Seccomp": process.get("Seccomp"),
                          "root": process.get("visible_root"), "network": found.get("net")}, ensure_ascii=False))
        if process.get("uid") == 0 or process.get("NoNewPrivs") != "1" or process.get("Seccomp") != "2" \
                or int(process.get("CapEff", "0"), 16) & ~(1 << 2) or found.get("net") == "allowed" \
                or set(process.get("visible_root", [])) - expected_root_entries():
            failures.append(f"{kind}: Isolation unvollständig")
    print("parser sandbox selftest:", "ok" if not failures else "FAIL " + "; ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        raise SystemExit(selftest())
    raise SystemExit("Verwendung: python -m forensic_triage.parser_sandbox selftest")
