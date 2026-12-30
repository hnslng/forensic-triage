"""Alpha 92 AP7: phone tools run in their own service with a fixed command list, never as root."""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from forensic_triage import android, iphone, privileged
from forensic_triage import mobile_service as ms

ROOT = Path(__file__).resolve().parents[1]
UNITS = ROOT / "deploy/migrations/files"
UDID = "00008110-001A2B3C4D5E001E"


def line(command, values=None, **changes):
    return json.dumps({"v": 1, "cmd": command, "values": values or {}, **changes}).encode() + b"\n"


# ------------------------------------------------------------------ command list

def test_every_command_line_of_the_collectors_is_offered_with_its_deadline(monkeypatch):
    seen = []

    def record(args, *, timeout, check=False):
        seen.append((args, timeout))
        return subprocess.CompletedProcess(args, 0, "", "")
    monkeypatch.setattr(privileged, "mobile_tool", record)
    monkeypatch.setattr(android.shutil, "which", lambda _name: "/usr/bin/adb")
    monkeypatch.setattr(iphone.shutil, "which", lambda _name: "/usr/bin/tool")
    monkeypatch.setattr(android, "_usb_candidates", lambda: [])
    android.discover_androids()
    android._adb("R58M123", "get-state", timeout=6)
    for name in ("ro.serialno", "ro.product.manufacturer", "ro.product.model", "ro.build.version.release",
                 "ro.build.display.id"):
        android._prop("R58M123", name)
    android._profiles("R58M123")
    monkeypatch.setattr(privileged, "mobile_tool", lambda args, *, timeout, check=False: (
        seen.append((args, timeout)), subprocess.CompletedProcess(args, 1, "", "x"))[1])
    android._packages_for_user("R58M123", "10")
    android._matched_version("R58M123", "org.example.wallet_2")
    iphone.list_iphone_udids()
    iphone._application_plist(UDID)
    monkeypatch.setattr(iphone, "_limit", lambda _name, _default: 0.01)
    monkeypatch.setattr(iphone.time, "sleep", lambda _s: None)
    with pytest.raises(RuntimeError):
        iphone.ensure_paired(UDID)
    monkeypatch.setattr(privileged, "mobile_tool", record)
    iphone.probe_iphone(UDID)
    offered = set()
    for args, timeout in seen:
        found = ms.recognise(args)
        assert found, args
        assert ms.build(*found) == args and ms.COMMANDS[found[0]][0] == timeout, args
        offered.add(found[0])
    assert offered == set(ms.COMMANDS)  # nothing is offered that the product does not use


def test_scan_asks_only_for_offered_properties():
    source = (ROOT / "src/forensic_triage/android.py").read_text(encoding="utf-8")
    names = re.findall(r'_prop\(serial, "([^"]+)"\)', source)
    assert len(names) == 5 and all(ms.FIELDS["property"].fullmatch(name) for name in names)


@pytest.mark.parametrize("raw", [
    b"", b"\n", b"{}\n", b"[]\n", b"null\n", b"\xff\xfe\n", b"[" * 3000 + b"\n", b'{"v":1}\n',
    line("android_devices")[:-1], line("android_devices", v=2), line("android_devices", v=True), line("android_devices", extra=1),
    line("sh"), line("ifuse"), line("android_devices", {"serial": "x"}), line("android_state"),
    line("android_state", {"serial": 5}), line("android_state", {"serial": "--output=/etc/x"}),
    line("android_state", {"serial": "a b"}), line("android_state", {"serial": "a\n"}),
    line("android_state", {"serial": "A" * 201}),
    line("android_state", {"serial": "x"}) + b"x",
    line("android_property", {"serial": "x", "property": "persist.sys.usb.config"}),
    line("android_packages", {"serial": "x", "user": "0;id"}),
    line("android_package_details", {"serial": "x", "package": "a;reboot"}),
    line("android_package_details", {"serial": "x", "package": "-a"}),
    line("iphone_pair", {"udid": "../x"}), line(["android_devices"]),
    b'{"v":1,"cmd":"iphone_devices","cmd":"android_devices","values":{}}\n',
    line("android_state", {"serial": "x"}, pad="x" * 5000),
])
def test_requests_outside_the_command_list_start_nothing(raw):
    service = ms.Service(runner=lambda *_a: pytest.fail("tool started"), log=lambda _t: None)
    reply, _audit = service.answer(raw)
    assert reply == {"v": 1, "ok": False, "error": "E_SCHEMA"}


def test_random_requests_never_leave_the_fixed_command_lines():
    chance, started = random.Random(92), []
    service = ms.Service(runner=lambda args, *_a: (started.append(args), (0, b"", b""))[1], log=lambda _t: None)
    values = ["x", "-s", "0", "a b", "$(id)", "ro.serialno", UDID, "", "../..", "x\0", None, 1, ["x"], {"a": 1}]
    names = ["serial", "udid", "user", "package", "property", "v"]
    for _ in range(4000):
        raw = bytearray(line(chance.choice([*ms.COMMANDS, "", "adb"]),
                             {chance.choice(names): chance.choice(values) for _ in range(chance.randrange(4))}))
        if chance.random() < 0.3:
            raw[chance.randrange(len(raw))] = chance.randrange(256)
        reply, _audit = service.answer(bytes(raw))
        assert reply["ok"] or reply["error"] == "E_SCHEMA"
    assert started and all(ms.recognise(args) for args in started)


# ------------------------------------------------------------------ service over a real socket

@pytest.fixture
def phone(monkeypatch):
    """Running service with fake tools; yields the folder of the fake tools."""
    folder = Path(tempfile.mkdtemp(prefix="tbxm", dir="/tmp"))  # short path: limit of Unix sockets
    path = str(folder / "s")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(16)
    environment = {**ms.tool_environment(), "PATH": f"{folder}:/usr/bin:/bin", "HOME": str(folder)}
    monkeypatch.setattr(ms, "tool_environment", lambda: environment)
    folder_state = {"uid": 0, "log": []}
    service = ms.Service(users=lambda: {0}, peer=lambda _c: folder_state["uid"], log=folder_state["log"].append)
    threading.Thread(target=service.run, args=(listener,), daemon=True).start()
    monkeypatch.setenv(ms.SOCKET_VARIABLE, path)

    def tool(name, body):
        (folder / name).write_text("#!/bin/sh\n" + body)
        (folder / name).chmod(0o755)
    folder_state.update(tool=tool, folder=folder, path=path)
    yield folder_state
    shutil.rmtree(folder, ignore_errors=True)


def test_collectors_work_through_the_service(phone, monkeypatch):
    phone["tool"]("adb", 'case "$*" in "devices -l") printf "List of devices attached\\nR58M123 device usb:1-1 model:A_5\\n";;'
                         ' *getprop*) echo "wert-$6";; *"list users") echo "  UserInfo{0:Inhaber Müller:c13} running";; '
                         '*"cmd package"*) echo package:org.example.wallet;; *) exit 3;; esac\n')
    monkeypatch.setattr(privileged, "run_command", lambda *_a, **_k: pytest.fail("tool started in the web service"))
    monkeypatch.setattr(shutil, "which", lambda name, path=None: str(phone["folder"] / name))
    assert android._adb_rows() == [{"serial": "R58M123", "adb_state": "device", "usb": "1-1", "model": "A_5"}]
    assert android._profiles("R58M123")[0]["name"] == "Inhaber Müller"
    assert android._packages_for_user("R58M123", "0") == (["org.example.wallet"], "complete")
    assert android._adb("R58M123", "get-state", timeout=6).returncode == 3
    assert any("android_packages: 0" in entry for entry in phone["log"])
    assert not any("R58M123" in entry for entry in phone["log"])  # no identifiers of phones in the journal


def test_tool_environment_is_fixed(phone, monkeypatch):
    monkeypatch.setenv("ADB_TRACE", "all")
    phone["tool"]("idevice_id", 'env | sort\n')
    result = privileged.mobile_tool(["idevice_id", "-l"], timeout=3)
    assert "ADB_TRACE" not in result.stdout and "ADB_SERVER_SOCKET=localfilesystem:/run/triagebox-mobile/adb.sock" in result.stdout


def test_missing_tool_deadline_and_flood_are_errors(phone, monkeypatch):
    monkeypatch.setitem(ms.COMMANDS, "iphone_devices", (0.5, ("idevice_id", "-l")))
    monkeypatch.setattr(ms.shutil, "which", lambda name, path=None: None if not (phone["folder"] / name).exists() else str(phone["folder"] / name))
    with pytest.raises(ms.MobileServiceError, match="nicht installiert"):
        privileged.mobile_tool(["idevice_id", "-l"], timeout=3)
    phone["tool"]("idevice_id", "sleep 30 & sleep 30\n")
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        privileged.mobile_tool(["idevice_id", "-l"], timeout=3)
    assert time.monotonic() - start < 5
    monkeypatch.setitem(ms.COMMANDS, "iphone_devices", (10, ("idevice_id", "-l")))
    monkeypatch.setattr(ms, "MAX_OUTPUT", 100_000)
    phone["tool"]("idevice_id", "exec cat /dev/zero\n")
    with pytest.raises(ms.MobileServiceError, match="zu groß"):
        privileged.mobile_tool(["idevice_id", "-l"], timeout=3)


def test_tool_that_leaves_a_server_behind_does_not_block(phone):
    phone["tool"]("idevice_id", "sleep 8 &\necho fertig\n")
    start = time.monotonic()
    assert privileged.mobile_tool(["idevice_id", "-l"], timeout=3).stdout == "fertig\n"
    assert time.monotonic() - start < 2


def test_large_answer_arrives_complete(phone):
    phone["tool"]("idevice_id", "head -c 3000000 /dev/zero | tr '\\0' 'x'\n")
    assert privileged.mobile_tool(["idevice_id", "-l"], timeout=3).stdout == "x" * 3_000_000


def test_foreign_user_is_refused_before_the_request_is_read(phone):
    phone["tool"]("idevice_id", "echo x\n")
    phone["uid"] = 1000
    with pytest.raises(ms.MobileServiceError):
        privileged.mobile_tool(["idevice_id", "-l"], timeout=3)
    assert any("E_PEER" in entry for entry in phone["log"])


def test_silent_and_vanishing_clients_do_not_stop_the_service(phone, monkeypatch):
    monkeypatch.setattr(ms, "RECEIVE_SECONDS", 0.2)
    phone["tool"]("idevice_id", "echo x\n")
    idle = []
    for index in range(ms.MAX_PARALLEL + 3):
        client = socket.socket(socket.AF_UNIX)
        client.connect(phone["path"])
        if index % 2:
            client.sendall(line("iphone_devices"))
            client.close()
        else:
            idle.append(client)
    assert privileged.mobile_tool(["idevice_id", "-l"], timeout=3).stdout == "x\n"
    for client in idle:
        client.close()


# ------------------------------------------------------------------ never a fallback to root

def test_without_the_service_nothing_runs_in_the_web_process(monkeypatch):
    monkeypatch.setenv(ms.SOCKET_VARIABLE, "/tmp/tbx-gibt-es-nicht.sock")
    monkeypatch.setattr(privileged, "run_command", lambda *_a, **_k: pytest.fail("tool started in the web service"))
    with pytest.raises(OSError, match="Telefon-Dienst nicht erreichbar"):
        privileged.mobile_tool(["adb", "devices", "-l"], timeout=4)
    refused = privileged.mobile_tool(["ifuse", "--udid", UDID, "--list-apps"], timeout=4)
    assert refused.returncode == 2 and "nicht angeboten" in refused.stderr


def test_discovery_reports_a_missing_service_instead_of_no_phones(monkeypatch):
    from forensic_triage import web
    monkeypatch.setenv(ms.SOCKET_VARIABLE, "/tmp/tbx-gibt-es-nicht.sock")
    monkeypatch.setattr(android.shutil, "which", lambda _name: "/usr/bin/adb")
    monkeypatch.setattr(android, "_usb_candidates", lambda: [])
    monkeypatch.setattr(web, "LAST_ANDROID_DISCOVERY", [])
    monkeypatch.setattr(web, "LAST_ANDROID_DISCOVERY_ERROR", "")
    assert "Telefon-Dienst nicht erreichbar" in web.cached_android_discovery()[1]


def test_no_test_of_this_suite_can_start_a_real_phone_tool():
    with pytest.raises(FileNotFoundError, match="gesperrt"):
        privileged.mobile_tool(["adb", "devices", "-l"], timeout=4)


def test_service_never_runs_as_root_and_only_from_its_socket(monkeypatch):
    monkeypatch.setattr(ms.os, "geteuid", lambda: 0)
    with pytest.raises(SystemExit, match="nie als root"):
        ms.main(["serve"])
    monkeypatch.setattr(ms.os, "geteuid", lambda: 995)
    monkeypatch.delenv("LISTEN_FDS", raising=False)
    with pytest.raises(SystemExit, match="triagebox-mobile.socket"):
        ms.main(["serve"])
    with pytest.raises(SystemExit, match="nur als root"):
        ms.main(["prepare"])
    done = subprocess.run([sys.executable, "-I", ms.__file__, "x"], capture_output=True, text=True, timeout=20)
    assert done.returncode == 1 and "Verwendung" in done.stderr


# ------------------------------------------------------------------ root part and key

def _prepare(tmp_path, key, calls=None):
    def run(command, **_kwargs):
        (calls if calls is not None else []).append(command)
        return subprocess.CompletedProcess(command, 0, "", "")
    ms.prepare(setup=str(tmp_path / "setup"), rule=str(tmp_path / "rules.d/70.rules"), key=str(key), gid=os.getgid(),
               owner=os.getuid(), run=run, stop=lambda: [])


def test_prepare_places_code_key_and_rule_and_can_be_repeated(tmp_path):
    key, calls = tmp_path / "adbkey", []
    key.write_bytes(b"SYNTHETIC KEY")
    for _ in range(2):
        _prepare(tmp_path, key, calls)
    setup = tmp_path / "setup"
    assert (setup / "mobile_service.py").read_bytes() == Path(ms.__file__).read_bytes()
    assert (setup / "adbkey").read_bytes() == b"SYNTHETIC KEY" and key.exists()
    assert [stat.S_IMODE(os.stat(p).st_mode) for p in (setup, setup / "adbkey", tmp_path / "rules.d/70.rules")] == [0o750, 0o640, 0o644]
    assert sorted(os.listdir(setup)) == ["adbkey", "mobile_service.py"]
    assert {command[0] for command in calls} == {"udevadm"} and not any("--settle" in command for command in calls)
    rule = (tmp_path / "rules.d/70.rules").read_text()
    assert ":ff4201:" in rule and 'MODE="0660"' in rule and "0666" not in rule and "RUN" not in rule


def test_only_adb_servers_of_root_are_ended(tmp_path, monkeypatch):
    def process(number, program, *arguments):
        folder = tmp_path / str(number)
        folder.mkdir()
        (folder / "exe").symlink_to(program)
        (folder / "cmdline").write_bytes(b"\0".join(a.encode() for a in arguments) + b"\0")
    adb = "/usr/lib/android-sdk/platform-tools/adb"
    process(10, adb, "adb", "-L", "tcp:5037", "fork-server", "server", "--reply-fd", "4")
    process(11, adb, "adb", "devices")
    process(12, "/usr/bin/python3", "python3", "fork-server")
    process(13, adb, "adb", "-L", "x", "fork-server", "server")
    (tmp_path / "self").mkdir()
    (tmp_path / "14").mkdir()
    real, own = os.stat, str(tmp_path / "13")
    monkeypatch.setattr(ms.os, "stat", lambda path, *a, **k: os.stat_result(
        (0, 0, 0, 0, 995 if str(path) == own else 0, 0, 0, 0, 0, 0)) if str(path).startswith(str(tmp_path)) else real(path, *a, **k))
    killed = []
    assert ms.stop_root_servers(str(tmp_path), lambda pid, number: killed.append(pid)) == [10] == killed


def test_only_a_regular_key_of_root_is_taken_over(tmp_path):
    real = tmp_path / "real"
    real.write_bytes(b"k")
    (tmp_path / "link").symlink_to(real)
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "big").write_bytes(b"x" * (ms.MAX_KEY + 1))
    for name in ("link", "pipe", "big", "missing"):
        assert ms.read_root_key(str(tmp_path / name), os.getuid()) == b""
    assert ms.read_root_key(str(real), os.getuid() + 1) == b""
    assert ms.read_root_key(str(real), os.getuid()) == b"k"


def test_key_is_imported_once_and_never_replaces_an_own_key(tmp_path):
    setup, home = tmp_path / "setup", tmp_path / "home"
    setup.mkdir()
    home.mkdir()
    assert not ms.import_key(str(setup), str(home))
    (setup / "adbkey").write_bytes(b"alt")
    assert ms.import_key(str(setup), str(home))
    own = home / ".android/adbkey"
    assert own.read_bytes() == b"alt" and stat.S_IMODE(own.stat().st_mode) == 0o600
    (setup / "adbkey").write_bytes(b"neu")
    assert not ms.import_key(str(setup), str(home)) and own.read_bytes() == b"alt"


# ------------------------------------------------------------------ units and release

def test_units_give_the_service_usb_and_nothing_else():
    unit = (UNITS / "triagebox-mobile.service").read_text(encoding="utf-8").splitlines()
    for wanted in ("User=triagebox-mobile", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict",
                   "PrivateNetwork=yes", "DevicePolicy=closed", "PartOf=forensic-triage-web.service",
                   "ReadWritePaths=/var/lib/triagebox-mobile",
                   "ConditionPathExists=@RUNTIME_ROOT@/src/forensic_triage/mobile_service.py"):
        assert wanted in unit, wanted
    assert [entry for entry in unit if entry.startswith("DeviceAllow=")] == ["DeviceAllow=char-usb_device rw"]
    assert not any(entry.startswith("SupplementaryGroups") for entry in unit)
    # As root run: the preparation and the removal of what it created, nothing else.
    assert [entry.split("=+")[0] for entry in unit if "=+" in entry] == ["ExecStartPre", "ExecStopPost"]
    socket_unit = (UNITS / "triagebox-mobile.socket").read_text(encoding="utf-8").splitlines()
    assert {"SocketMode=0660", "SocketUser=root", "SocketGroup=triagebox-web"} <= set(socket_unit)


def test_web_service_always_uses_the_phone_service():
    unit = (ROOT / "deploy/forensic-triage-web.service.in").read_text(encoding="utf-8")
    path = re.search(r"^ListenStream=(.+)$", (UNITS / "triagebox-mobile.socket").read_text(), re.M).group(1)
    assert f"\nEnvironment={ms.SOCKET_VARIABLE}={path}\n" in unit


def test_migration_is_covered_by_the_journal_of_alpha_91():
    from forensic_triage.update_transaction import COVERED_OPERATIONS
    policy = json.loads((ROOT / "deploy/release-policy.json").read_text())
    migration = json.loads((ROOT / "deploy/migrations/0002-mobile-service.json").read_text())
    assert policy["migrations"] == ["0001-root-helper", "0002-mobile-service", "0003-scan-service"]
    assert policy["health_units"] == ["triagebox-mobile.socket", "triagebox-helper.socket"]
    assert {step["op"] for step in migration["steps"]} <= COVERED_OPERATIONS and migration["backward_compatible"]
