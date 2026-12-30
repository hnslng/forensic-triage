"""Phone service with its own user and a fixed command list (Alpha 92 AP7).

``adb`` and the libimobiledevice tools talk to connected, possibly hostile phones. They no longer run
in the root web service but here, as user ``triagebox-mobile`` without capabilities, without network
and without access to disks. The web service names a command from ``COMMANDS`` and the values for its
placeholders; program names, options and shell text for the phone are never taken from the request.

One connection carries one request (``SOCK_STREAM``, one JSON line, at most 4 KiB) and gets one answer:
``{"v": 1, "ok": true, "returncode": 0, "stdout": "", "stderr": ""}`` or
``{"v": 1, "ok": false, "error": "E_..."}``.

* **prepare** (root, before every start): copies this file and a phone key that an older release created
  for root into a root-owned directory under ``/run``, and installs a udev rule at run time that gives
  USB devices with an ADB interface to the service group. Nothing of this survives a reboot or a stop, so
  an update that is rolled back leaves no rule behind.
* **serve** (user ``triagebox-mobile``): answers requests of root and of the web service.

The ADB server listens on a socket that only this user can reach, not on TCP port 5037, which every
local user could use.

Standard library only, no imports from the package, started with ``python3 -I``.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import re
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable

PROTOCOL = 1
SOCKET_VARIABLE = "FORENSIC_TRIAGE_MOBILE_SOCKET"
USER = "triagebox-mobile"
WEB_USER = "triagebox-web"
HOME = "/var/lib/triagebox-mobile"
RUNTIME = "/run/triagebox-mobile"
SETUP = "/run/triagebox-mobile-setup"
ROOT_KEY = "/root/.android/adbkey"
UDEV_RULE = "/run/udev/rules.d/70-triagebox-mobile.rules"
# ff/42/01 is the ADB interface; every other USB device keeps its owner.
UDEV_TEXT = ('# TRIAGE//BOX: phones with USB debugging belong to the phone service (removed when it stops).\n'
             'SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ENV{ID_USB_INTERFACES}=="*:ff4201:*", '
             f'GROUP="{USER}", MODE="0660"\n')
MAX_REQUEST = 4 * 1024
MAX_OUTPUT = 16 * 1024 * 1024
MAX_KEY = 16 * 1024
RECEIVE_SECONDS = 5.0
MAX_PARALLEL = 8
CLIENT_MARGIN_SECONDS = 20.0  # start of the service and of the ADB server
TOOL_PATH = "/usr/bin:/bin"

_SERIAL = r"[A-Za-z0-9._:@/+=,][A-Za-z0-9._:@/+=,-]{0,199}"
_UDID = r"[A-Za-z0-9][A-Za-z0-9-]{0,63}"
FIELDS = {
    "serial": re.compile(_SERIAL),
    "udid": re.compile(_UDID),
    "property": re.compile(r"ro\.(serialno|product\.manufacturer|product\.model|build\.version\.release|build\.display\.id)"),
    "user": re.compile(r"[0-9]{1,10}"),
    "package": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.]{0,254}"),
}
_ADB = ("adb", "-s", "{serial}")
# command -> (seconds, fixed command line with placeholders)
COMMANDS: dict[str, tuple[float, tuple[str, ...]]] = {
    "android_devices": (4, ("adb", "devices", "-l")),
    "android_state": (6, (*_ADB, "get-state")),
    "android_property": (6, (*_ADB, "shell", "getprop", "{property}")),
    "android_profiles": (8, (*_ADB, "shell", "pm", "list", "users")),
    "android_packages": (20, (*_ADB, "shell", "cmd", "package", "list", "packages", "--user", "{user}", "-3")),
    "android_packages_legacy": (20, (*_ADB, "shell", "pm", "list", "packages", "--user", "{user}", "-3")),
    "android_package_details": (8, (*_ADB, "shell", "dumpsys", "package", "{package}")),
    "iphone_devices": (3, ("idevice_id", "-l")),
    "iphone_validate": (4, ("idevicepair", "-u", "{udid}", "validate")),
    "iphone_pair": (6, ("idevicepair", "-u", "{udid}", "pair")),
    "iphone_information": (5, ("ideviceinfo", "-u", "{udid}", "-x")),
    "iphone_apps": (20, ("ideviceinstaller", "-u", "{udid}", "list", "--user", "--xml")),
    "iphone_apps_legacy": (20, ("ideviceinstaller", "-u", "{udid}", "-l", "-o", "list_user", "-o", "xml")),
}
# Commands that show an operator's intention; the polling every few seconds would flood the journal.
AUDITED = {"iphone_pair", "iphone_apps", "iphone_apps_legacy", "android_packages", "android_packages_legacy"}
ERRORS = {
    "E_SCHEMA": "Anfrage abgewiesen",
    "E_PEER": "Aufrufer nicht zugelassen",
    "E_TOOL_MISSING": "Telefonwerkzeug nicht installiert",
    "E_TIMEOUT": "Zeitüberschreitung",
    "E_TOO_LARGE": "Antwort des Telefons ist zu groß",
    "E_INTERNAL": "interner Fehler",
}


class Refused(Exception):
    def __init__(self, code: str) -> None:
        assert code in ERRORS
        super().__init__(code)
        self.code = code


class MobileServiceError(ConnectionError):
    """The phone service did not answer or refused; there is no fallback to running tools as root."""


# ------------------------------------------------------------------ command list

def _placeholders(template: tuple[str, ...]) -> list[str]:
    return [part[1:-1] for part in template if part.startswith("{")]


def build(command: str, values: dict[str, str]) -> list[str]:
    """Command line of one request; refuses unknown commands and every unexpected value."""
    if type(command) is not str or command not in COMMANDS or type(values) is not dict:
        raise Refused("E_SCHEMA")
    template = COMMANDS[command][1]
    if set(values) != set(_placeholders(template)) or not all(
            type(value) is str and FIELDS[name].fullmatch(value) for name, value in values.items()):
        raise Refused("E_SCHEMA")
    return [values[part[1:-1]] if part.startswith("{") else part for part in template]


def recognise(args: list[str]) -> tuple[str, dict[str, str]] | None:
    """Command and values for a command line of ``android.py`` / ``iphone.py``; None if not offered."""
    for command, (_seconds, template) in COMMANDS.items():
        if len(template) != len(args):
            continue
        values = {part[1:-1]: value for part, value in zip(template, args) if part.startswith("{")}
        try:
            if build(command, values) == list(args):
                return command, values
        except Refused:
            continue
    return None


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("duplicate field")
    return found


def parse_request(raw: bytes) -> tuple[str, dict[str, str]]:
    if not raw.endswith(b"\n") or len(raw) > MAX_REQUEST:
        raise Refused("E_SCHEMA")
    try:
        request = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise Refused("E_SCHEMA") from None
    if type(request) is not dict or set(request) != {"v", "cmd", "values"} or type(request["v"]) is not int \
            or request["v"] != PROTOCOL:
        raise Refused("E_SCHEMA")
    build(request["cmd"], request["values"])
    return request["cmd"], request["values"]


# ------------------------------------------------------------------ client (web service and scan worker)

def call(path: str, command: str, values: dict[str, str]) -> tuple[int, str, str]:
    """Ask the phone service; returns exit code, output and error output of the tool."""
    seconds = COMMANDS[command][0]
    deadline = time.monotonic() + seconds + CLIENT_MARGIN_SECONDS
    raw = bytearray()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(seconds + CLIENT_MARGIN_SECONDS)
            connection.connect(path)
            connection.sendall(json.dumps({"v": PROTOCOL, "cmd": command, "values": values}).encode() + b"\n")
            while chunk := connection.recv(1 << 16):
                raw += chunk
                if len(raw) > 4 * MAX_OUTPUT:
                    raise MobileServiceError("Telefon-Dienst: Antwort ist zu groß")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                connection.settimeout(remaining)
        reply = json.loads(raw)
        if reply["ok"] is True:
            return int(reply["returncode"]), str(reply["stdout"]), str(reply["stderr"])
        error = str(reply["error"])
    except MobileServiceError:
        raise
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise MobileServiceError(f"Telefon-Dienst nicht erreichbar ({type(exc).__name__})") from exc
    if error == "E_TIMEOUT":
        raise subprocess.TimeoutExpired(COMMANDS[command][1][0], seconds)
    raise MobileServiceError(f"Telefon-Dienst: {ERRORS.get(error, 'unbekannter Fehler')}")


# ------------------------------------------------------------------ service

def tool_environment() -> dict[str, str]:
    return {"PATH": TOOL_PATH, "LC_ALL": "C.UTF-8", "HOME": HOME, "TMPDIR": "/tmp",
            "ADB_SERVER_SOCKET": f"localfilesystem:{RUNTIME}/adb.sock"}


def run_tool(args: list[str], seconds: float, environment: dict[str, str]) -> tuple[int, bytes, bytes]:
    """Run one tool with a deadline and a limit for what a phone may send."""
    program = shutil.which(args[0], path=environment["PATH"])
    if program is None:
        raise Refused("E_TOOL_MISSING")
    process = subprocess.Popen([program, *args[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True, env=environment, cwd="/")
    assert process.stdout is not None and process.stderr is not None
    output: dict[Any, bytearray] = {process.stdout: bytearray(), process.stderr: bytearray()}
    deadline = time.monotonic() + seconds
    try:
        with selectors.DefaultSelector() as selector:
            for stream in output:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map():
                exited = process.poll() is not None
                if time.monotonic() >= deadline and not exited:
                    raise Refused("E_TIMEOUT")
                ready = selector.select(0.05)
                if exited and not ready:
                    break  # a background ADB server may keep the pipe open; the tool itself is done
                for key, _events in ready:
                    chunk = os.read(key.fd, 1 << 16)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    output[key.fileobj] += chunk
                    if len(output[key.fileobj]) > MAX_OUTPUT:
                        raise Refused("E_TOO_LARGE")
        try:
            process.wait(max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise Refused("E_TIMEOUT") from None
        return process.returncode, bytes(output[process.stdout]), bytes(output[process.stderr])
    finally:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        process.stdout.close()
        process.stderr.close()


def allowed_users() -> set[int]:
    """Root (the web service until AP9) and the future unprivileged web service."""
    allowed = {0}
    try:
        allowed.add(pwd.getpwnam(WEB_USER).pw_uid)
    except KeyError:
        pass
    return allowed


def peer_uid(connection: socket.socket) -> int:
    return struct.unpack("iII", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


class Service:
    def __init__(self, *, runner: Callable[..., tuple[int, bytes, bytes]] = run_tool,
                 users: Callable[[], set[int]] = allowed_users, peer: Callable[[socket.socket], int] = peer_uid,
                 log: Callable[[str], None] = lambda text: print(text, flush=True)) -> None:
        self.runner, self.users, self.peer, self.log = runner, users, peer, log
        self.slots = threading.BoundedSemaphore(MAX_PARALLEL)

    def answer(self, raw: bytes) -> tuple[dict[str, Any], str]:
        """Answer and audit text of one request; never raises for any input."""
        command = "-"
        try:
            command, values = parse_request(raw)
            code, stdout, stderr = self.runner(build(command, values), COMMANDS[command][0], tool_environment())
            reply = {"v": PROTOCOL, "ok": True, "returncode": code, "stdout": stdout.decode("utf-8", "replace"),
                     "stderr": stderr.decode("utf-8", "replace")}
            return reply, f"{command}: {code}" if command in AUDITED else ""
        except Refused as exc:
            return {"v": PROTOCOL, "ok": False, "error": exc.code}, f"{command}: {exc.code}"
        except Exception as exc:  # noqa: BLE001 - the service must survive and does not explain itself to the caller
            return {"v": PROTOCOL, "ok": False, "error": "E_INTERNAL"}, f"{command}: {type(exc).__name__}: {exc}"[:300]

    @staticmethod
    def _receive(connection: socket.socket) -> bytes:
        raw, deadline = bytearray(), time.monotonic() + RECEIVE_SECONDS
        while not raw.endswith(b"\n") and len(raw) <= MAX_REQUEST:
            connection.settimeout(max(0.01, deadline - time.monotonic()))
            chunk = connection.recv(MAX_REQUEST + 1)
            if not chunk:
                break
            raw += chunk
        return bytes(raw)

    def serve(self, connection: socket.socket) -> None:
        try:
            uid = self.peer(connection)
            if uid not in self.users():
                reply, audit = {"v": PROTOCOL, "ok": False, "error": "E_PEER"}, "E_PEER"
            else:
                reply, audit = self.answer(self._receive(connection))
            if audit:
                self.log("audit " + json.dumps({"peer_uid": uid, "result": audit}, ensure_ascii=False))
            connection.settimeout(RECEIVE_SECONDS)
            connection.sendall(json.dumps(reply, ensure_ascii=False).encode())
        except OSError as exc:
            self.log(f"connection: {type(exc).__name__}")

    def _worker(self, connection: socket.socket) -> None:
        try:
            with connection:
                self.serve(connection)
        finally:
            self.slots.release()

    def run(self, listener: socket.socket) -> None:
        while True:
            self.slots.acquire()
            try:
                connection, _address = listener.accept()
            except OSError as exc:
                self.slots.release()
                self.log(f"accept: {exc}")
                time.sleep(0.5)
                continue
            threading.Thread(target=self._worker, args=(connection,), daemon=True).start()


def import_key(setup: str = SETUP, home: str = HOME) -> bool:
    """Take over the key phones already trust. Runs as the service user, never replaces an own key."""
    folder = f"{home}/.android"
    try:
        with open(f"{setup}/adbkey", "rb") as stream:
            raw = stream.read(MAX_KEY + 1)
    except FileNotFoundError:
        return False
    if not raw or len(raw) > MAX_KEY or os.path.lexists(f"{folder}/adbkey"):
        return False
    os.makedirs(folder, mode=0o700, exist_ok=True)
    temporary = f"{folder}/.adbkey.new"
    if os.path.lexists(temporary):
        os.unlink(temporary)
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, f"{folder}/adbkey")
    return True


# ------------------------------------------------------------------ root part before the start

def _put(path: str, raw: bytes, mode: int, gid: int) -> None:
    temporary = f"{path}.new"
    if os.path.lexists(temporary):
        os.unlink(temporary)
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        os.fchown(stream.fileno(), -1, gid)
        stream.write(raw)
        os.fchmod(stream.fileno(), mode)
    os.replace(temporary, path)


def read_root_key(path: str = ROOT_KEY, owner: int = 0) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return b""
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_size > MAX_KEY:
            return b""
        return stream.read(MAX_KEY)


def stop_root_servers(proc: str = "/proc", kill: Callable[[int, int], None] = os.kill) -> list[int]:
    """End ADB servers of root. Older releases left one behind after an installation or update (started by
    their tests); it keeps every phone to itself until the next reboot."""
    found = []
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        try:
            if os.stat(f"{proc}/{name}").st_uid != 0 or os.path.basename(os.readlink(f"{proc}/{name}/exe")) != "adb":
                continue
            with open(f"{proc}/{name}/cmdline", "rb") as stream:
                if b"fork-server" not in stream.read(4096).split(b"\0"):
                    continue
            kill(int(name), signal.SIGTERM)
            found.append(int(name))
        except OSError:
            continue  # ended in the meantime
    return found


def prepare(*, setup: str = SETUP, rule: str = UDEV_RULE, key: str = ROOT_KEY, gid: int | None = None, owner: int = 0,
            run: Callable[..., Any] = subprocess.run, stop: Callable[[], list[int]] = stop_root_servers) -> None:
    """Root part. Writes only below root-owned directories in ``/run``."""
    if stop():
        print("ADB-Server von root beendet (Rest einer früheren Version oder von Hand gestartet)", flush=True)
    group = grp.getgrnam(USER).gr_gid if gid is None else gid
    os.makedirs(setup, mode=0o750, exist_ok=True)
    os.chown(setup, -1, group)
    os.chmod(setup, 0o750)
    with open(__file__, "rb") as stream:
        _put(f"{setup}/mobile_service.py", stream.read(), 0o640, group)
    raw = read_root_key(key, owner)
    if raw:
        _put(f"{setup}/adbkey", raw, 0o640, group)
    os.makedirs(os.path.dirname(rule), mode=0o755, exist_ok=True)
    # udev reads *.rules only, so the temporary file is never evaluated.
    _put(rule, UDEV_TEXT.encode(), 0o644, -1)
    environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    for command in (["udevadm", "control", "--reload"],
                    # Without --settle: the unit has no network, so the end of the events is not visible here.
                    # adb looks for devices every second and finds them as soon as udev is done.
                    ["udevadm", "trigger", "--action=change", "--subsystem-match=usb",
                     "--property-match=ID_USB_INTERFACES=*:ff4201:*"]):
        try:
            done = run(command, capture_output=True, text=True, timeout=10, check=False, env=environment)
            if done.returncode:
                print(f"{command[1]}: {done.stderr.strip()[:200]}", flush=True)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"{command[1]}: {type(exc).__name__}", flush=True)  # phones already connected need replugging


def activated_socket() -> socket.socket:
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("Start nur über triagebox-mobile.socket")
    listener = socket.socket(fileno=3)
    if listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM or \
            not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
        raise SystemExit("Unerwarteter Socket")
    listener.set_inheritable(False)
    return listener


def main(argv: list[str] | None = None) -> None:
    arguments = sys.argv[1:] if argv is None else argv
    if arguments == ["prepare"]:
        if os.geteuid() != 0:
            raise SystemExit("nur als root")
        prepare()
        return
    if arguments != ["serve"]:
        raise SystemExit("Verwendung: mobile_service.py prepare | serve")
    if os.geteuid() == 0:
        raise SystemExit("Der Telefon-Dienst läuft nie als root")
    listener = activated_socket()
    service = Service()
    if import_key():
        service.log("vorhandener ADB-Schlüssel übernommen")
    try:
        # Once here, so that a short deadline of the first request cannot kill the starting server.
        run_tool(["adb", "start-server"], 15, tool_environment())
    except (Refused, OSError) as exc:
        service.log(f"ADB-Server: {exc}")
    service.run(listener)


if __name__ == "__main__":
    main()
