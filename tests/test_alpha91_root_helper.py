"""The root helper refuses everything except its fixed commands (Alpha 91 AP5, sightings since Alpha 92).

The updater runs these tests as root on real devices: they use a private system tree only and never
touch a real disk, lock, unit or socket path.
"""
from __future__ import annotations

import array
import json
import os
import random
import re
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from forensic_triage import actions, job_channel, privileged
from forensic_triage import root_helper as rh

ROOT = Path(__file__).resolve().parents[1]
UNITS = ROOT / "deploy/migrations/files"
STICK = {"device": "sdb", "diskseq": 7, "size": 1024 * 512}
SEQPACKET = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="SOCK_SEQPACKET und SO_PEERCRED nur unter Linux")


class FakeHost(rh.Host):
    def __init__(self, root: Path) -> None:
        super().__init__(str(root))
        self.commands: list[tuple[str, ...]] = []
        self.nodes: dict[str, str] = {}
        self.uid: int | None = os.getuid()
        self.on_run = lambda command: None
        self.started: list[list[str]] = []
        self.active: set[str] = set()
        self.unit_states = "inactive\n\ninactive\n\nfailed\n"  # check, install, offline
        self.stop_broker = threading.Event()

    def device_number(self, path):
        return self.nodes.get(path, "")

    def allowed_uids(self):
        return set() if self.uid is None else {self.uid}

    def start(self, command, channel, control):
        """A broker that takes the locks over and runs until it is told to end."""
        self.started.append(command)
        control = socket.socket(fileno=os.dup(control))
        control.settimeout(20)
        message, locks = job_channel.receive(control, limit=4096, max_fds=8)
        control.close()
        assert message == {"locks": 2} and len(locks) == 2
        host = self

        class Process:
            returncode = None

            def poll(self):
                if host.stop_broker.is_set():
                    job_channel.close_all(locks)
                    self.returncode = 0
                return self.returncode
        return Process()

    def units_active(self, units):
        return bool(self.active & set(units))

    def run(self, *command, timeout):
        assert timeout > 0
        self.commands.append(command)
        self.on_run(command)
        return self.unit_states if command[1:2] == ("show",) else ""

    # -- building the tree
    def put(self, absolute: str, text: str) -> None:
        path = Path(self.path(absolute))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n")

    def add(self, name: str, number: str, bus: str, *, sequence: int, sectors: int = 1024, serial: str = "",
            partitions: dict[str, str] | None = None, slaves: tuple[str, ...] = ()) -> None:
        node = f"/sys/devices/{bus}/block/{name}"
        for leaf, value in (("dev", number), ("diskseq", str(sequence)), ("size", str(sectors))):
            self.put(f"{node}/{leaf}", value)
        if "/usb" in bus:
            device = "/sys/devices/" + bus.split(":")[0].rpartition("/")[0]  # .../1-1 above .../1-1:1.0
            self.put(f"{device}/idVendor", "1234")
            if serial:
                self.put(f"{device}/serial", serial)
        os.makedirs(self.path(f"{node}/slaves"), exist_ok=True)
        for below in slaves:
            os.makedirs(self.path(f"{node}/slaves/{below}"), exist_ok=True)
        self.nodes[f"/dev/{name}"] = number
        self._links(node, name, number, whole=True)
        for part, part_number in (partitions or {}).items():
            self.put(f"{node}/{part}/partition", "1")
            self.put(f"{node}/{part}/dev", part_number)
            self.nodes[f"/dev/{part}"] = part_number
            self._links(f"{node}/{part}", part, part_number, whole=False)

    def _links(self, node: str, name: str, number: str, *, whole: bool) -> None:
        for link in [f"/sys/dev/block/{number}", f"/sys/class/block/{name}"] + ([f"/sys/block/{name}"] if whole else []):
            path = Path(self.path(link))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.unlink(missing_ok=True)
            path.symlink_to(self.path(node))

    def mounts(self, *lines: str) -> None:
        base = ["25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw", "26 25 0:5 / /proc rw - proc proc rw"]
        self.put("/proc/1/mountinfo", "\n".join([*base, *lines]))


@pytest.fixture
def host(tmp_path):
    host = FakeHost(tmp_path / "system")
    host.add("sda", "8:0", "pci0/ata1/host0/target0", sequence=1, partitions={"sda1": "8:1"})
    host.add("sdb", "8:16", "pci0/usb1/1-1/1-1:1.0/host2/target2", sequence=7, serial="S1", partitions={"sdb1": "8:17"})
    host.add("sr0", "11:0", "pci0/ata2/host1/target1", sequence=3, sectors=0)
    host.mounts()
    host.put("/proc/swaps", "Filename Type Size Used Priority")
    os.makedirs(host.path("/run/forensic-triage-locks"), mode=0o700)
    return host


@pytest.fixture
def clock():
    return [1000.0]


@pytest.fixture
def helper(host, clock):
    return rh.Helper(host, environment={}, clock=lambda: clock[0], log=lambda _line: None)


def message(command: str, **fields) -> dict:
    return {"v": 1, "cmd": command, **fields}


def ask(helper: rh.Helper, request) -> str:
    """Error code, or "ok"."""
    raw = request if isinstance(request, bytes) else json.dumps(request).encode()
    channel = 0 if b'"start_scan"' in raw else None  # only a number here; the fake broker does not use it
    reply = json.loads(helper.answer(raw, channel=channel)[0])
    assert reply["v"] == 1 and (reply["ok"] is True or (reply["ok"] is False and reply["error"] in rh.ERRORS))
    return "ok" if reply["ok"] else reply["error"]


VALID = [message("start_scan", **STICK, scan_id="SICHT-001"),
         message("job_status", job_id="0" * 32), message("cancel_scan", job_id="a" * 32),
         message("eject", **STICK), message("reactivate", **STICK),
         message("power", action="reboot"), message("update", action="check"), message("discard_job", job_id="b" * 32),
         message("update_state")]


# ------------------------------------------------------------------ protocol

def test_command_list_is_the_documented_one():
    assert set(rh.COMMANDS) == {"start_scan", "job_status", "cancel_scan", "discard_job", "eject", "reactivate",
                                "power", "update", "update_state"}
    assert {request["cmd"] for request in VALID} == set(rh.COMMANDS)
    for request in VALID:
        assert rh.parse_request(json.dumps(request).encode()) == request
    for action in privileged.POWER_ACTIONS:
        rh.parse_request(json.dumps(message("power", action=action)).encode())
    for action in privileged.UPDATE_ACTIONS:
        rh.parse_request(json.dumps(message("update", action=action)).encode())


@pytest.mark.parametrize("raw", [
    b"", b" ", b"{}", b"[]", b"null", b"1", b'"eject"', b"{", b"\xff\xfe", b"\x00", "{}".encode("utf-16"),
    b'{"v":1,"cmd":"run"}', b'{"v":1,"cmd":"mount"}', b'{"v":1,"cmd":["eject"]}', b'{"v":1,"cmd":{}}', b'{"v":1}',
    b'{"cmd":"job_status","job_id":"' + b"0" * 32 + b'"}',                                  # no version
    b'{"v":true,"cmd":"power","action":"reboot"}', b'{"v":2,"cmd":"power","action":"reboot"}',
    b'{"v":1.0,"cmd":"power","action":"reboot"}',
    b'{"v":1,"cmd":"update","cmd":"power","action":"reboot"}',                               # duplicate field
    b'{"v":1,"cmd":"power","action":"reboot"} {"v":1}', b'{"v":1,"cmd":"power","action":"reboot"}\x00',
    b'{"v":1,"cmd":"power","action":"halt"}', b'{"v":1,"cmd":"power","action":"reboot\\n"}',
    b'{"v":1,"cmd":"power","action":"reboot","options":"--force"}', b'{"v":1,"cmd":"power"}',
    b'{"v":1,"cmd":"update","action":"offline; id"}', b'{"v":1,"cmd":"update","action":null}',
    b"[" * 16000, b'{"a":' * 3000, b"9" * 16000, b'{"v":NaN}', b'{"v":Infinity}', b'{"v":1e0}',
    b'{"v":1,"cmd":"job_status","job_id":"' + b"A" * 32 + b'"}', b'{"v":1,"cmd":"job_status","job_id":"../x"}',
    json.dumps({**VALID[5], "pad": "a" * rh.MAX_REQUEST}).encode(),
    json.dumps(VALID[5]).encode() + b" " * rh.MAX_REQUEST,                                   # valid, but too long
])
def test_malformed_requests_are_refused_without_any_effect(helper, host, raw):
    assert ask(helper, raw) == "E_SCHEMA"
    assert host.commands == []


@pytest.mark.parametrize("change", [
    {"device": "/dev/sdb"}, {"device": "../sdb"}, {"device": "sdb1"}, {"device": "nvme0n1"}, {"device": "sdb\n"},
    {"device": "sdb\u0000"}, {"device": "ｓｄｂ"}, {"device": "sr٣"}, {"device": "--help"}, {"device": ""}, {"device": None},
    {"device": ["sdb"]}, {"device": "sdaaa"}, {"diskseq": "7"}, {"diskseq": 7.0}, {"diskseq": True}, {"diskseq": 0},
    {"diskseq": -7}, {"diskseq": 2**63}, {"size": None}, {"size": -1}, {"size": 10**400}, {"options": "rw"},
    {"mountpoint": "/mnt"}, {"path": "/etc/shadow"}, {"env": {"PATH": "/tmp"}},
])
def test_medium_fields_have_one_shape(helper, host, change):
    assert ask(helper, message("eject", **{**STICK, **change})) == "E_SCHEMA"
    assert host.commands == []


@pytest.mark.parametrize("scan_id", ["../x", "a/b", ".x", "-x", "a" * 101, "a b", "a\n", ""])
def test_scan_id_is_never_a_path(helper, scan_id):
    assert ask(helper, message("start_scan", **STICK, scan_id=scan_id)) == "E_SCHEMA"
    assert ask(helper, message("start_scan", **STICK, scan_id="ok", resume=False)) == "E_SCHEMA"


# ------------------------------------------------------------------ media

def test_eject_runs_exactly_two_fixed_programs(helper, host):
    assert ask(helper, message("eject", **STICK)) == "ok"
    assert host.commands == [("/usr/bin/sync",), ("/usr/bin/eject", "--no-unmount", "/dev/sdb")]


def refused_medium(helper, host, code, **change):
    for request in (message("eject", **{**STICK, **change}), message("reactivate", **{**STICK, **change}),
                    message("start_scan", **{**STICK, **change}, scan_id="x")):
        assert ask(helper, request) == code, request
    assert host.commands == [] and host.started == []


def test_system_disk_is_refused_even_with_the_right_identity(helper, host):
    refused_medium(helper, host, "E_SYSTEM_DISK", device="sda", diskseq=1)


def test_usb_system_disk_is_refused(helper, host):
    host.put("/proc/1/mountinfo", "25 1 8:17 / / rw - ext4 /dev/sdb1 rw")  # Raspberry Pi booted from USB
    refused_medium(helper, host, "E_SYSTEM_DISK")


@pytest.mark.parametrize("line", [
    "30 25 8:17 / /var/lib/data rw - ext4 /dev/sdb1 rw",
    "30 25 0:44 /@ /srv rw - btrfs /dev/sdb1 rw",        # anonymous device number, only the source tells
])
def test_any_system_mount_protects_the_disk(helper, host, line):
    host.mounts(line)
    refused_medium(helper, host, "E_SYSTEM_DISK")


def test_disk_below_lvm_or_crypt_of_the_system_is_refused(helper, host):
    host.add("dm-0", "253:0", "virtual", sequence=9, slaves=("sdb1",))
    host.add("dm-1", "253:1", "virtual", sequence=10, slaves=("dm-0",))
    host.mounts("30 25 253:1 / /home rw - ext4 /dev/mapper/vg-home rw")
    refused_medium(helper, host, "E_SYSTEM_DISK")


def test_swap_protects_the_disk(helper, host):
    host.put("/proc/swaps", "Filename Type Size Used Priority\n/dev/sdb1 partition 1 0 -2")
    refused_medium(helper, host, "E_SYSTEM_DISK")


@pytest.mark.parametrize("line", ["30 25 8:17 / /media/user/STICK rw - vfat /dev/sdb1 rw",
                                  "30 25 0:50 / /run/media/user/N rw - fuseblk /dev/sdb1 rw"])
def test_mounted_medium_is_busy(helper, host, line):
    host.mounts(line)
    refused_medium(helper, host, "E_BUSY")


def test_medium_with_holders_is_busy(helper, host):
    os.makedirs(host.path("/sys/devices/pci0/usb1/1-1/1-1:1.0/host2/target2/block/sdb/sdb1/holders/dm-3"))
    refused_medium(helper, host, "E_BUSY")


def test_internal_disk_is_not_removable(helper, host):
    host.add("sdc", "8:32", "pci0/ata3/host3/target3", sequence=4)
    refused_medium(helper, host, "E_NOT_REMOVABLE", device="sdc", diskseq=4)


@pytest.mark.parametrize("change", [{"diskseq": 6}, {"diskseq": 8}, {"size": 0}, {"size": 1024 * 512 + 512}, {"device": "sdz"}])
def test_other_medium_at_the_same_name_is_refused(helper, host, change):
    refused_medium(helper, host, "E_IDENTITY_CHANGED", **change)


def test_wrong_device_node_is_refused(helper, host):
    host.nodes["/dev/sdb"] = "8:0"
    refused_medium(helper, host, "E_IDENTITY_CHANGED")


@pytest.mark.parametrize("path", ["/proc/1/mountinfo", "/proc/swaps"])
def test_unreadable_system_state_refuses(helper, host, path):
    os.unlink(host.path(path))
    refused_medium(helper, host, "E_INTERNAL")


def test_unknown_system_disk_refuses(helper, host):
    host.put("/proc/1/mountinfo", "25 1 0:30 / / rw - overlay overlay rw")
    refused_medium(helper, host, "E_INTERNAL")


def test_swap_of_the_medium_during_sync_stops_before_ejecting(helper, host):
    def swap(command):
        if command[0].endswith("sync"):
            host.put("/sys/devices/pci0/usb1/1-1/1-1:1.0/host2/target2/block/sdb/diskseq", "8")
    host.on_run = swap
    assert ask(helper, message("eject", **STICK)) == "E_IDENTITY_CHANGED"
    assert host.commands == [("/usr/bin/sync",)]


def test_other_connection_after_the_action_is_reported(helper, host):
    def swap(command):
        if command[0].endswith("eject"):
            host.put("/sys/devices/pci0/usb1/1-1/serial", "OTHER")
    host.on_run = swap
    assert ask(helper, message("eject", **STICK)) == "E_IDENTITY_CHANGED"


def test_reactivate_only_touches_an_ejected_stick(helper, host):
    assert ask(helper, message("reactivate", **STICK)) == "E_BUSY" and host.commands == []
    host.put("/sys/devices/pci0/usb1/1-1/1-1:1.0/host2/target2/block/sdb/size", "0")
    assert ask(helper, message("reactivate", **{**STICK, "size": 0})) == "ok"
    assert host.commands[0] == ("/usr/bin/eject", "-t", "/dev/sdb")


def test_internal_optical_drive_may_be_ejected(helper, host):
    assert ask(helper, message("eject", device="sr0", diskseq=3, size=0)) == "ok"


# ------------------------------------------------------------------ locks, power, update

def test_lock_names_and_directory_are_those_of_the_web_service(helper):
    assert rh.device_lock_name("/dev/sdb") == actions.device_lock_name("/dev/sdb")
    assert rh.ACTIVITY_LOCK == actions.ACTIVITY_LOCK
    assert f'"{rh.UPDATER_LOCK}"' in (ROOT / "src/forensic_triage/web.py").read_text()
    assert helper.lock_directory == str(actions.lock_directory(Path(rh.DEFAULT_GUARD)))
    unit = (UNITS / "triagebox-helper.service").read_text()
    assert f"RuntimeDirectory={os.path.basename(helper.lock_directory)}\n" in unit
    other = rh.Helper(rh.Host(), environment={"FORENSIC_TRIAGE_UPDATE_GUARD_FILE": "/run/x/guard"})
    assert (other.guard, other.lock_directory) == ("/run/x/guard", "/run/x/forensic-triage-locks")


def test_running_sighting_locks_out_every_conflicting_action(helper, host):
    with actions.HeldLocks(Path(host.path("/run/forensic-triage-locks"))) as sighting:
        assert sighting.acquire(actions.ACTIVITY_LOCK, shared=True)
        assert sighting.acquire(actions.device_lock_name("/dev/sdb"), shared=False)
        for request in (VALID[0], VALID[3], VALID[4], message("power", action="reboot"),
                        message("power", action="poweroff"), message("update", action="install"),
                        message("update", action="offline")):
            assert ask(helper, request) == "E_LOCKED", request
        assert host.commands == []
    assert ask(helper, message("eject", **STICK)) == "ok"


@pytest.mark.parametrize("path", ["/run/forensic-triage-locks/power-requested", rh.DEFAULT_GUARD])
def test_pending_system_action_locks_power_update_and_sighting(helper, host, path):
    host.put(path, "x")
    for request in (VALID[0], VALID[5], VALID[6]):
        assert ask(helper, request) == "E_LOCKED"
    assert host.commands == []


def test_running_updater_locks_power_and_update(helper, host):
    fcntl = pytest.importorskip("fcntl")
    host.put(rh.UPDATER_LOCK, "")
    with open(host.path(rh.UPDATER_LOCK)) as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        assert ask(helper, VALID[5]) == ask(helper, VALID[6]) == "E_LOCKED"
    assert ask(helper, VALID[6]) == "ok"


def test_granted_reboot_blocks_everything_until_it_happens_or_expires(helper, host, clock):
    assert ask(helper, message("power", action="poweroff")) == "ok"
    assert host.commands == [("/usr/bin/systemd-run", "--quiet", "--collect", "--unit=triagebox-power-action",
                              "--on-active=3s", "/usr/bin/systemctl", "--no-wall", "poweroff")]
    for request in (VALID[0], VALID[3], VALID[4], VALID[5], VALID[6]):
        assert ask(helper, request) == "E_LOCKED"
    with actions.HeldLocks(Path(host.path("/run/forensic-triage-locks"))) as sighting:
        assert not sighting.acquire(actions.ACTIVITY_LOCK, shared=True)
    clock[0] += rh.POWER_HOLD_SECONDS
    helper.tick()
    assert ask(helper, message("eject", **STICK)) == "ok"


def test_failed_power_action_releases_the_lock(helper, host):
    def fail(_command):
        raise rh.Refused("E_INTERNAL", "x")
    host.on_run = fail
    assert ask(helper, VALID[5]) == "E_INTERNAL"
    host.on_run = lambda _command: None
    assert ask(helper, message("eject", **STICK)) == "ok"


def test_update_starts_only_the_existing_unit_and_not_twice(helper, host, clock):
    assert ask(helper, message("update", action="offline")) == "ok"
    assert host.commands == [("/usr/bin/systemctl", "start", "--no-block", "forensic-triage-update@offline.service")]
    guard = Path(host.path(rh.DEFAULT_GUARD))
    assert guard.exists() and stat.S_IMODE(guard.stat().st_mode) == 0o600
    assert ask(helper, message("update", action="offline")) == "E_LOCKED"  # the guard of the first request
    guard.unlink()                                                        # as the updater does at its end
    assert ask(helper, message("update", action="offline")) == "E_BUSY"
    assert not guard.exists()
    clock[0] += rh.REPEAT_SECONDS
    assert ask(helper, message("update", action="offline")) == "ok"


def test_check_sets_no_guard_and_a_failed_start_removes_it(helper, host):
    guard = Path(host.path(rh.DEFAULT_GUARD))
    assert ask(helper, message("update", action="check")) == "ok" and not guard.exists()

    def broken(command):
        assert guard.exists()  # nothing new may start between request and updater
        raise rh.Refused("E_INTERNAL", "systemctl")
    host.on_run = broken
    assert ask(helper, message("update", action="install")) == "E_INTERNAL" and not guard.exists()


@pytest.mark.parametrize("states, age, pending", [
    ("inactive\ninactive\ninactive", 5, True), ("inactive\ninactive\ninactive", 60, False),
    ("inactive\nactivating\ninactive", 60, True), ("inactive\ninactive\nactivating", 60, True),
    ("activating\ninactive\ninactive", 60, False)])
def test_abandoned_guard_expires_only_without_an_updater(helper, host, states, age, pending):
    guard = Path(host.path(rh.DEFAULT_GUARD))
    guard.write_text("")
    os.utime(guard, (time.time() - age,) * 2)
    host.unit_states = states
    assert state(helper)["pending"] is pending and guard.exists() is pending
    assert ask(helper, message("power", action="reboot")) == ("E_LOCKED" if pending else "ok")


def state(helper):
    return json.loads(helper.answer(json.dumps(message("update_state")).encode(), channel=None)[0])


def test_update_state_reads_a_small_regular_file_of_root_only(helper, host, tmp_path):
    path = Path(host.path(rh.DEFAULT_STATUS))
    assert state(helper)["status"] == ""
    path.parent.mkdir(parents=True)
    path.write_text("STATE=current\n" + "x" * 9000)
    answer = state(helper)
    assert answer["status"].startswith("STATE=current\n") and len(answer["status"]) == rh.MAX_STATUS
    assert answer["jobs"] == {"check": False, "install": False, "offline": False}
    path.unlink()
    (tmp_path / "secret").write_text("geheim")
    path.symlink_to(tmp_path / "secret")
    assert state(helper)["status"] == ""
    path.unlink()
    os.mkfifo(path)
    assert state(helper)["status"] == ""
    host.unit_states = "inactive"
    assert ask(helper, message("update_state")) == "E_INTERNAL"  # never "nothing is running" by mistake


def test_foreign_or_open_lock_directory_is_not_used(helper, host, tmp_path):
    folder = Path(host.path("/run/forensic-triage-locks"))
    folder.chmod(0o777)
    assert ask(helper, message("eject", **STICK)) == "E_INTERNAL"
    folder.rmdir()
    assert ask(helper, message("eject", **STICK)) == "E_INTERNAL"
    (tmp_path / "elsewhere").mkdir(mode=0o700)
    folder.symlink_to(tmp_path / "elsewhere")
    assert ask(helper, message("eject", **STICK)) == "E_INTERNAL"
    assert host.commands == [] and list((tmp_path / "elsewhere").iterdir()) == []


def test_link_in_place_of_a_lock_is_not_followed(helper, host, tmp_path):
    target = tmp_path / "victim"
    Path(host.path("/run/forensic-triage-locks/activity.lock")).symlink_to(target)
    assert ask(helper, message("eject", **STICK)) == "E_INTERNAL"
    assert not target.exists() and host.commands == []


# ------------------------------------------------------------------ jobs, audit, errors

def answer(helper, request, channel=None):
    return json.loads(helper.answer(json.dumps(request).encode(), channel=channel)[0])


def test_sighting_starts_one_fixed_broker_that_holds_the_locks(helper, host):
    assert answer(helper, VALID[0])["error"] == "E_SCHEMA"  # without a channel
    assert answer(helper, VALID[3], channel=0)["error"] == "E_SCHEMA"  # a channel for another command
    assert host.started == []
    reply, record = helper.answer(json.dumps(VALID[0]).encode(), channel=0)
    job = json.loads(reply)["job_id"]
    assert record["job_id"] == job and record["scan_id"] == "SICHT-001"
    command = host.started[0]
    assert re.fullmatch(r"[0-9a-f]{32}", job) and command[0] == "/usr/bin/systemd-run"
    assert command[command.index("--") + 2:] == [
        "-I", str(Path(rh.__file__).resolve().parent / "scan_broker.py"), job, "sdb", "7", str(1024 * 512)]
    assert "SICHT-001" not in " ".join(command)
    assert answer(helper, message("job_status", job_id=job))["state"] == "running"
    # The medium and the system stay locked by the broker, not by this process.
    assert ask(helper, message("eject", **STICK)) == ask(helper, VALID[0]) == "E_LOCKED"
    assert ask(helper, message("power", action="reboot")) == "E_LOCKED"
    assert ask(helper, message("discard_job", job_id=job)) == "E_LOCKED"
    assert ask(helper, message("cancel_scan", job_id=job)) == "ok"
    assert host.commands == [("/usr/bin/systemctl", "stop", "--no-block", f"triagebox-scan-{job}.service")]
    os.makedirs(host.path(f"{rh.JOBS}/{job}/inner"))
    host.stop_broker.set()
    assert answer(helper, message("job_status", job_id=job))["state"] == "ended"
    assert ask(helper, message("eject", **STICK)) == "ok"
    assert answer(helper, message("discard_job", job_id=job))["removed"] is True
    assert answer(helper, message("discard_job", job_id=job))["removed"] is False
    assert answer(helper, message("job_status", job_id=job))["state"] == "unknown"
    assert ask(helper, message("cancel_scan", job_id=job)) == "E_UNKNOWN_JOB"


def test_job_that_the_helper_does_not_remember_is_still_running(helper, host):
    """After a restart of the helper only the units tell the state."""
    job = "c" * 32
    for kind in rh.JOB_UNITS:
        host.active = {rh.job_unit(kind, job)}
        assert answer(helper, message("job_status", job_id=job))["state"] == "running"
        assert ask(helper, message("discard_job", job_id=job)) == "E_LOCKED"


def test_unclear_unit_state_counts_as_running(tmp_path, monkeypatch):
    real = rh.Host(str(tmp_path))
    for output, active in (("inactive\n\nfailed", False), ("inactive\n\nactivating", True), ("inactive", True), ("", True)):
        monkeypatch.setattr(real, "run", lambda *_c, output=output, **_k: output)
        assert real.units_active(["a", "b"]) is active


def test_discarding_follows_no_link(helper, host, tmp_path):
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep").write_text("x")
    folder = Path(host.path(f"{rh.JOBS}/{'d' * 32}"))
    folder.mkdir(parents=True)
    (folder / "link").symlink_to(victim)
    assert ask(helper, message("discard_job", job_id="d" * 32)) == "ok"
    folder.symlink_to(victim)
    assert ask(helper, message("discard_job", job_id="d" * 32)) == "E_INTERNAL"
    assert (victim / "keep").read_text() == "x"


def test_number_of_sightings_is_limited(helper, host):
    for index in range(rh.MAX_JOBS):
        name = f"sd{chr(ord('d') + index)}"
        host.add(name, f"8:{48 + 16 * index}", f"pci0/usb1/1-{index + 2}/1-{index + 2}:1.0/host{index + 3}/t", sequence=20 + index)
        assert ask(helper, message("start_scan", device=name, diskseq=20 + index, size=1024 * 512, scan_id="x")) == "ok"
    assert ask(helper, VALID[0]) == "E_BUSY" and len(host.started) == rh.MAX_JOBS


def test_broker_unit_is_restrictive():
    text = "\n".join(rh.BROKER_PROPERTIES)
    for line in ("PrivateMounts=yes", "PrivateNetwork=yes", "ProtectSystem=strict", "DevicePolicy=closed",
                 "DeviceAllow=block-sd r", "NoNewPrivileges=yes"):
        assert line in rh.BROKER_PROPERTIES
    assert "CAP_SYS_MODULE" not in text and "CAP_SYS_RAWIO" not in text and "CAP_DAC_OVERRIDE" not in text
    assert "rw" not in text.replace("DeviceAllow=/dev/fuse rw", "")


def test_audit_names_checked_values_and_never_raw_input(helper):
    _reply, record = helper.answer(json.dumps(message("eject", **STICK)).encode())
    assert record == {"cmd": "eject", **STICK, "result": "ok"}
    for raw in (b'{"v":1,"cmd":"FAKE\\naudit {}"}', b"FAKE", json.dumps(message("power", action="FAKE")).encode()):
        assert "FAKE" not in json.dumps(helper.answer(raw)[1])


def test_unexpected_errors_are_not_explained_to_the_caller(helper, host):
    def crash(_command):
        raise RuntimeError("secret path /etc/x")
    host.on_run = crash
    reply, record = helper.answer(json.dumps(message("eject", **STICK)).encode())
    assert json.loads(reply) == {"v": 1, "ok": False, "error": "E_INTERNAL"} and "secret" in record["detail"]
    host.on_run = lambda _command: None
    assert ask(helper, message("eject", **STICK)) == "ok"  # locks were released


def test_program_failures_and_timeouts_are_refusals():
    real = rh.Host()
    assert real.run(sys.executable, "-c", "print(1)", timeout=20) == "1"
    for command, seconds in (((sys.executable, "-c", "raise SystemExit(3)"), 20), (("/nonexistent/tool",), 5),
                             ((sys.executable, "-c", "import time; time.sleep(60)"), 0.3)):
        with pytest.raises(rh.Refused) as caught:
            real.run(*command, timeout=seconds)
        assert caught.value.code == "E_INTERNAL"


# ------------------------------------------------------------------ fuzzing

ALLOWED_COMMANDS = re.compile(
    r"/usr/bin/sync|/usr/bin/eject (--no-unmount|-t) /dev/(sdb|sr0)|/usr/bin/udevadm settle --timeout=2|"
    r"/usr/bin/systemd-run --quiet --collect --unit=triagebox-power-action --on-active=3s "
    r"/usr/bin/systemctl --no-wall (reboot|poweroff)|"
    r"/usr/bin/systemctl stop --no-block triagebox-scan-[0-9a-f]{32}\.service|"
    r"/usr/bin/systemctl start --no-block forensic-triage-update@(check|install|offline)\.service|"
    r"/usr/bin/systemctl show --property=ActiveState --value forensic-triage-update@check\.service "
    r"forensic-triage-update@install\.service forensic-triage-update@offline\.service")
VALUES = [None, True, False, 0, 1, -1, 3, 7, 1024 * 512, 2**63, 1.5, "", "sdb", "sda", "sr0", "sdb1", "../sda", "/dev/sda",
          "reboot", "check", "install", "eject", "a" * 32, "0" * 32, "\x00", "\ud800", "$(id)", "-x", [], {}, ["sdb"],
          {"device": "sdb"}, "x" * 20000]


def fuzz_case(rng: random.Random) -> bytes:
    request = dict(rng.choice(VALID))
    kind = rng.randrange(5)
    if kind == 0:                                     # random bytes
        return rng.randbytes(rng.choice([1, 8, 200, rh.MAX_REQUEST, rh.MAX_REQUEST + 1]))
    if kind in (1, 2):                                # wrong values, missing, additional or swapped fields
        for _ in range(rng.randint(1, 3)):
            name = rng.choice([*request, "device", "options", "action", "cmd", "v", ""])
            if rng.random() < 0.3:
                request.pop(name, None)
            else:
                request[name] = rng.choice(VALUES)
        return json.dumps(request).encode()
    if kind == 3:                                     # damaged bytes of a valid request
        raw = bytearray(json.dumps(request).encode())
        for _ in range(rng.randint(1, 4)):
            position = rng.randrange(len(raw))
            action = rng.randrange(3)
            if action == 0:
                raw[position] = rng.randrange(256)
            elif action == 1 and len(raw) > 1:
                del raw[position]
            else:
                raw[position:position] = rng.choice([b'"', b"{", b"}", b",", b"\\", b"\x00", b"\\u0000", b"1e9", b"\xf0"])
        return bytes(raw)
    return json.dumps(request).encode()               # valid: state and locks change between the cases


def test_fuzzing_never_crashes_and_never_leaves_the_fixed_command_lines(helper, host, clock):
    rng = random.Random(int(os.environ.get("TBX_FUZZ_SEED", "91")))
    results: dict[str, int] = {}
    for _ in range(int(os.environ.get("TBX_FUZZ_CASES", "6000"))):
        raw = fuzz_case(rng)
        before = len(host.commands)
        result = ask(helper, raw)
        results[result] = results.get(result, 0) + 1
        ran = [" ".join(command) for command in host.commands[before:]]
        assert all(ALLOWED_COMMANDS.fullmatch(line) for line in ran), (raw[:200], ran)
        if ran:  # nothing runs without a request that the strict parser accepts as a whole
            assert rh.parse_request(raw)["cmd"] in {"eject", "reactivate", "power", "update", "cancel_scan", "update_state"} and result == "ok"
        clock[0] += rng.choice([0, 1, 30])
        (host.stop_broker.set if rng.random() < 0.3 else host.stop_broker.clear)()
        helper.tick()
        assert len(helper.last) <= 3
    assert {"ok", "E_SCHEMA", "E_IDENTITY_CHANGED", "E_LOCKED", "E_UNKNOWN_JOB"} <= set(results), results


# ------------------------------------------------------------------ socket (Linux)

def exchange(helper: rh.Helper, raw: bytes | None, descriptors: tuple[int, ...] = ()) -> bytes:
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with ours, theirs:
        ours.settimeout(20)
        if raw is not None:
            ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", descriptors))] if descriptors else []
            ours.sendmsg([raw], ancillary)
        else:
            ours.shutdown(socket.SHUT_WR)
        helper.serve(theirs)
        theirs.close()
        return ours.recv(4096)


@SEQPACKET
def test_socket_answers_the_web_service_only(helper, host):
    lines = []
    helper.log = lines.append
    raw = json.dumps(message("eject", **STICK)).encode()
    assert json.loads(exchange(helper, raw))["ok"] is True
    assert json.loads(lines[0].removeprefix("audit "))["peer_uid"] == os.getuid()
    host.commands.clear()
    for uid in (None, os.getuid() + 1):  # somebody else asks
        host.uid = uid
        assert json.loads(exchange(helper, raw)) == {"v": 1, "ok": False, "error": "E_PEER"}
    assert host.commands == [] and "eject" not in lines[-1]


@SEQPACKET
def test_socket_refuses_oversize_descriptors_and_silence(helper, host, monkeypatch):
    raw = json.dumps(message("eject", **STICK)).encode()
    assert json.loads(exchange(helper, raw + b" " * rh.MAX_REQUEST))["error"] == "E_SCHEMA"
    before = len(os.listdir("/proc/self/fd"))
    assert json.loads(exchange(helper, raw, (0, 1)))["error"] == "E_SCHEMA"
    assert json.loads(exchange(helper, raw, (0,)))["error"] == "E_SCHEMA"
    scan = json.dumps(VALID[0]).encode()
    assert json.loads(exchange(helper, scan))["error"] == "E_SCHEMA"
    with open(os.devnull) as other, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as datagram:
        for wrong in (other.fileno(), datagram.fileno()):  # not a stream socket
            assert json.loads(exchange(helper, scan, (wrong,)))["error"] == "E_SCHEMA"
    assert host.started == [] and len(os.listdir("/proc/self/fd")) == before  # nothing stays open
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with ours, theirs:
        assert json.loads(exchange(helper, scan, (theirs.fileno(),)))["ok"] is True
    assert len(host.started) == 1
    host.stop_broker.set()
    helper.tick()
    assert len(os.listdir("/proc/self/fd")) == before
    assert json.loads(exchange(helper, None))["error"] == "E_SCHEMA"
    monkeypatch.setattr(rh, "RECEIVE_SECONDS", 0.2)
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with ours, theirs:
        helper.serve(theirs)  # caller connects and stays silent
        theirs.close()
        assert ours.recv(10) == b""
    assert host.commands == []


@SEQPACKET
def test_service_survives_clients_that_disappear(helper, host, tmp_path):
    path = str(tmp_path / "s")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(path)
    listener.listen(8)
    threading.Thread(target=helper.run, args=(listener,), daemon=True).start()
    raw = json.dumps(message("job_status", job_id="0" * 32)).encode()
    for _ in range(20):
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
            client.connect(path)
            client.send(raw)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.connect(path)  # waits while the queue is full; with a timeout it would fail at once
        client.settimeout(20)
        client.send(raw)
        assert json.loads(client.recv(4096))["state"] == "unknown"


# ------------------------------------------------------------------ start and installation

def test_web_user_is_resolved_and_never_root(monkeypatch):
    entries = {}

    class Entry:
        def __init__(self, uid):
            self.pw_uid = uid
    monkeypatch.setattr(rh.pwd, "getpwnam", lambda name: entries[name])
    assert rh.Host().web_uid() is None and rh.Host().allowed_uids() == {0}
    entries[rh.PEER_USER] = Entry(0)
    assert rh.Host().web_uid() is None
    entries[rh.PEER_USER] = Entry(990)
    assert rh.Host().web_uid() == 990 and rh.Host().allowed_uids() == {0, 990}


def test_code_that_others_can_change_is_not_started(tmp_path):
    code = tmp_path / "release" / "root_helper.py"
    code.parent.mkdir()
    code.write_text("")
    code.chmod(0o644)
    code.parent.chmod(0o755)
    assert rh.unprotected_component(str(code), None) not in {str(code.resolve()), str(code.parent.resolve())}
    code.parent.chmod(0o777)
    assert rh.unprotected_component(str(code), None) == str(code.parent.resolve())
    code.parent.chmod(0o755)
    assert rh.unprotected_component(str(code), os.getuid()) == str(code.resolve())


def test_helper_starts_only_as_root_from_its_socket():
    script = ROOT / "src/forensic_triage/root_helper.py"
    source = script.read_text()
    assert "from ." not in source and "forensic_triage import" not in source and "shell=True" not in source
    environment = {key: value for key, value in os.environ.items() if not key.startswith("LISTEN_")}
    done = subprocess.run([sys.executable, "-I", str(script)], capture_output=True, text=True, env=environment, timeout=30)
    assert done.returncode == 1 and done.stdout == ""
    assert ("nur als root" in done.stderr) if os.geteuid() else ("nur über" in done.stderr or "geschützt" in done.stderr)


def test_helper_code_is_never_part_of_the_service():
    for path in (ROOT / "src/forensic_triage").glob("*.py"):
        if path.name != "root_helper.py":
            assert "import root_helper" not in path.read_text(encoding="utf-8"), path.name
    unit = (ROOT / "deploy/forensic-triage-web.service.in").read_text()
    assert "\nEnvironment=FORENSIC_TRIAGE_HELPER_SOCKET=/run/triagebox-helper.sock\n" in unit


def test_units_are_restrictive_and_enabled_by_the_migration():
    service, sock = ((UNITS / f"triagebox-helper.{kind}").read_text() for kind in ("service", "socket"))
    for line in ("NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
                 "DevicePolicy=closed", "RestrictNamespaces=yes", "SystemCallFilter=@system-service",
                 "CapabilityBoundingSet=CAP_SYS_RAWIO CAP_DAC_OVERRIDE", "DeviceAllow=block-sd r", "DeviceAllow=block-sr r"):
        assert f"\n{line}\n" in service
    assert "ExecStart=/usr/bin/python3 -I @RUNTIME_ROOT@/src/forensic_triage/root_helper.py\n" in service
    assert "[Install]" not in service and "SocketGroup=triagebox-web\nSocketMode=0660\n" in sock and "ListenSequentialPacket=/run/" in sock
    migration = json.loads((ROOT / "deploy/migrations/0001-root-helper.json").read_text())
    assert {step["op"] for step in migration["steps"]} == {"install_unit", "daemon_reload"}
    migration = json.loads((ROOT / "deploy/migrations/0003-scan-service.json").read_text())
    assert [step["name"] for step in migration["steps"] if step["op"] == "enable_unit"] == ["triagebox-helper.socket"]
    assert migration["backward_compatible"] is True and migration["target_system_generation"] == 1
    assert "triagebox-helper.socket" in json.loads((ROOT / "deploy/release-policy.json").read_text())["health_units"]
    for script in ("install_debian.sh", "update_triagebox.sh"):
        assert "enable --now triagebox-helper" not in (ROOT / "scripts" / script).read_text()


def test_all_source_files_of_the_helper_are_regular():
    for path in UNITS.iterdir():
        assert stat.S_ISREG(path.lstat().st_mode)
