"""Alpha 92 AP8: sighting without full rights - channel, broker, scan process, take-over.

The broker runs here with fake units: the scan process is a plain child and the "medium" a directory.
No device, mount, unit or system path is touched; the updater runs these tests as root.
"""
from __future__ import annotations

import errno
import json
import os
import socket
import subprocess
import sys
import threading
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from forensic_triage import helper_client as hc
from forensic_triage import job_channel as jc
from forensic_triage import parser_sandbox, scan_broker as sb, scan_job, scan_process, tsk_sandbox as ts, web
from forensic_triage import recovery, root_helper
from forensic_triage.device import (
    DeviceRemovedError, ForeignMountError, IdentityInsufficientError, IdentityMismatchError, SafetyError,
)
from forensic_triage.layout import UnsupportedLayoutError
from forensic_triage.work_inventory import JOB_MARKER, WORK_NAME, is_work_file

ROOT = Path(__file__).resolve().parents[1]
JOB = "ab" * 16


@pytest.fixture
def pair():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with left, right:
        left.settimeout(20)
        right.settimeout(20)
        yield left, right


def open_descriptors() -> int:
    return len(os.listdir("/dev/fd"))


# ------------------------------------------------------------------ channel

def test_channel_carries_messages_and_descriptors(pair, tmp_path):
    left, right = pair
    (tmp_path / "x").write_text("inhalt")
    with open(tmp_path / "x") as stream:
        jc.send(left, {"a": "ä" * 1000}, [stream.fileno()])
    message, fds = jc.receive(right, limit=10**6, max_fds=1)
    assert message == {"a": "ä" * 1000} and os.read(fds[0], 10) == b"inhalt" and not os.get_inheritable(fds[0])
    jc.close_all(fds)


def test_channel_refuses_descriptors_size_and_shape_without_leaking(pair):
    left, right = pair
    with open(os.devnull) as stream:
        before = open_descriptors()
        for fds, allowed in (([stream.fileno()], 0), ([stream.fileno()] * 2, 1),
                             *([([stream.fileno()] * 5, 1)] if sys.platform == "linux" else [])):
            jc.send(left, {}, fds)
            with pytest.raises(jc.ChannelError):
                jc.receive(right, limit=100, max_fds=allowed)
            assert open_descriptors() == before
            right.recv(100)  # rest of the refused message
    left.sendall((5000).to_bytes(4, "big"))
    with pytest.raises(jc.ChannelError):
        jc.receive(right, limit=4999)
    for raw in (b"[]", b"1", b"{", b"\xff\xff", b"[" * 5000):
        left.sendall(len(raw).to_bytes(4, "big") + raw)
        with pytest.raises(jc.ChannelError):
            jc.receive(right, limit=5000)
    left.sendall(b"\x00\x00\x00\x09{")
    left.close()
    with pytest.raises(jc.ChannelClosed):
        jc.receive(right, limit=5000)


# ------------------------------------------------------------------ errors keep their type

@pytest.mark.parametrize("error", [
    IdentityMismatchError("mount", [{"field": "maj_min", "expected": "8:1", "observed": "8:2"}], {"a": 1}, {"a": 2}),
    DeviceRemovedError("x", [{"field": "maj_min", "expected": "8:1", "observed": None}], {}),
    IdentityInsufficientError("zu schwach"), ForeignMountError("fremd"), SafetyError("nein"),
    UnsupportedLayoutError("lvm", "LVM"), subprocess.TimeoutExpired(["mount"], 15.0),
    subprocess.CalledProcessError(32, ["mount"], stderr="wrong fs type"),
])
def test_errors_of_the_broker_arrive_with_their_type(error):
    with pytest.raises(type(error)) as caught:
        scan_job.raise_error(json.loads(json.dumps(sb.error_record(error))))
    assert type(caught.value) is type(error) and str(caught.value) == str(error)
    for name in ("stage", "mismatches", "layout", "returncode", "stderr", "timeout"):
        assert getattr(caught.value, name, None) == getattr(error, name, None)


def test_unknown_errors_become_a_refusal():
    assert sb.error_record(KeyError("x"))["type"] == "SafetyError"
    with pytest.raises(SafetyError):
        scan_job.raise_error({"type": "SystemExit", "message": "x"})


# ------------------------------------------------------------------ broker

IDENTITY = {"path": "/dev/sdb", "diskseq": "7", "size": 512, "maj_min": "8:16",
            "partitions": [{"path": "/dev/sdb1", "maj_min": "8:17", "start": 2048, "size": 100}]}


class FakeBinding:
    def __init__(self, partitions=True):
        self.anchor_maj_min, self.stages, self.fail = "8:16", [], None
        self.confirmed = {**IDENTITY, "partitions": IDENTITY["partitions"] if partitions else []}

    def verify(self, stage, *, full=False):
        self.stages.append(stage)
        if self.fail:
            raise self.fail

    def verify_partition(self, path, start):
        return "8:17"

    def record(self):
        return {"checkpoints": self.stages}

    def close(self):
        pass


@pytest.fixture
def medium(tmp_path):
    folder = tmp_path / "medium"
    (folder / "bilder").mkdir(parents=True)
    (folder / "bilder" / "rechnung.jpg").write_bytes(b"x" * 10)
    (folder / "notiz.txt").write_text("a")
    with zipfile.ZipFile(folder / "archiv.zip", "w") as archive:
        archive.writestr("innen/bitcoin.txt", "x")
    return folder


@pytest.fixture
def broker(monkeypatch, medium):
    broker = sb.Broker(JOB, "/dev/sdb", 7, 512, {"expected_identity": dict(IDENTITY), "settings": {}}, log=lambda _text: None)
    binding = FakeBinding()
    monkeypatch.setattr(sb, "confirm_identity", lambda *_a: (binding.confirmed, binding, {"level": "strong", "note": "", }))
    monkeypatch.setattr(sb, "inspect_device", lambda _d: {"path": "/dev/sdb", "type": "disk", "ro": True})
    monkeypatch.setattr(sb, "host_mounts_for", lambda _n: [])
    monkeypatch.setattr(sb, "partition_path_for_start", lambda _d, start: Path("/dev/sdb1"))
    monkeypatch.setattr(sb, "enforce_read_only", lambda _d: None)
    monkeypatch.setattr(sb.tempfile, "mkdtemp", lambda **_k: str(medium))
    monkeypatch.setattr(sb.privileged, "mount_readonly", lambda *_a: None)
    monkeypatch.setattr(sb, "verified_mount", lambda _m, number: {"source": "/dev/sdb1", "fstype": "vfat", "options": "ro"})
    monkeypatch.setattr(sb.Broker, "_detach", staticmethod(lambda *_a, **_k: None))
    monkeypatch.setattr(sb.Broker, "release", lambda self, *_a: setattr(self, "mounted", None) or "")
    monkeypatch.setitem(sb.Broker.OPERATIONS, "release", sb.Broker.release)
    broker.fake = binding
    return broker


def refused(broker, message, fds=()):
    reply, handed = broker.handle(message, list(fds))
    assert handed == []
    return reply["error"]["type"] if "error" in reply else None


def test_nothing_works_before_the_identity_is_confirmed(broker):
    for message in ({"op": "verify", "stage": "x", "full": False}, {"op": "partition", "start": 2048},
                    {"op": "mount", "start": 2048, "extra": ""}, {"op": "mount", "start": None, "extra": ""},
                    {"op": "sleuthkit", "tool": "mmls", "offset": None}, {"op": "direct_filesystem"}, {"op": "record"},
                    {"op": "host_mounts"}, {"op": "parse", "kind": "python", "seconds": 1, "request": {}}):
        assert refused(broker, message) == "SafetyError", message
    assert refused(broker, {"op": "confirm"}) is None
    assert refused(broker, {"op": "confirm"}) == "SafetyError"  # once only


@pytest.mark.parametrize("change", [{"diskseq": "8"}, {"size": 1024}, {"path": "/dev/sda"}, {"diskseq": None}])
def test_order_for_another_medium_than_the_selected_one_is_refused(broker, change):
    broker.expected = {**IDENTITY, **change}
    assert refused(broker, {"op": "confirm"}) == "IdentityMismatchError"
    broker.expected = {}
    assert refused(broker, {"op": "confirm"}) == "IdentityInsufficientError"


@pytest.mark.parametrize("message", [
    {}, {"op": None}, {"op": ["mount"]}, {"op": "close"}, {"op": "handle"}, {"op": "__init__"}, {"op": "finished2"},
    {"op": "mount", "start": 2048, "extra": "rw"}, {"op": "mount", "start": 2048, "extra": "noload,suid"},
    {"op": "mount", "start": 2048, "extra": ["noload"]}, {"op": "mount", "start": "2048", "extra": ""},
    {"op": "mount", "start": 63, "extra": ""}, {"op": "mount", "start": None, "extra": ""},  # partitioned medium
    {"op": "mount", "start": True, "extra": ""}, {"op": "partition", "start": -1}, {"op": "partition", "start": "1"},
    {"op": "sleuthkit", "tool": "icat", "offset": 0}, {"op": "sleuthkit", "tool": "fls", "offset": "-o 1"},
    {"op": "sleuthkit", "tool": "fls", "offset": -1}, {"op": "verify", "stage": "a\nb", "full": False},
    {"op": "verify", "stage": "x" * 200, "full": False}, {"op": "verify", "stage": "x", "full": 1},
])
def test_only_fixed_operations_and_values(broker, monkeypatch, message):
    monkeypatch.setattr(sb, "start_unit", lambda *_a: pytest.fail("kein Start erlaubt"))
    monkeypatch.setattr(sb.privileged, "mount_readonly", lambda *_a: pytest.fail("kein Einbinden erlaubt"))
    assert refused(broker, {"op": "confirm"}) is None
    assert refused(broker, message) == "SafetyError"


def test_mount_hands_over_one_root_directory_at_a_time(broker, medium):
    broker.handle({"op": "confirm"}, [])
    assert broker.handle({"op": "partition", "start": 2048}, [])[0] == {"value": "/dev/sdb1"}
    reply, fds = broker.handle({"op": "mount", "start": 2048, "extra": "noload"}, [])
    assert reply["value"]["mount_options_requested"] == "ro,nosuid,nodev,noexec,noload"
    assert sorted(os.listdir(fds[0])) == sorted(os.listdir(medium))
    assert refused(broker, {"op": "mount", "start": 2048, "extra": ""}) == "SafetyError"
    jc.close_all(fds)


def test_medium_lost_while_mounting_hands_nothing_over(broker, monkeypatch):
    broker.handle({"op": "confirm"}, [])
    broker.handle({"op": "partition", "start": 2048}, [])
    before = open_descriptors()
    monkeypatch.setattr(sb.Broker, "_detach", staticmethod(
        lambda *_a, **_k: setattr(broker.fake, "fail", DeviceRemovedError("x", [{"observed": None}], {}))))
    assert refused(broker, {"op": "mount", "start": 2048, "extra": ""}) == "DeviceRemovedError"
    assert broker.mounted is None and open_descriptors() == before


def test_archive_parser_gets_only_readable_files_of_the_medium(broker, medium, tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(sb.parser_sandbox, "run", lambda *a, **k: calls.append((a, k)) or ([{"ok": 1}], False, ""))
    broker.handle({"op": "confirm"}, [])
    broker.handle({"op": "partition", "start": 2048}, [])
    _reply, root = broker.handle({"op": "mount", "start": 2048, "extra": ""}, [])
    order = {"op": "parse", "kind": "python", "seconds": 5, "request": {}}
    good = os.open(medium / "archiv.zip", os.O_RDONLY)
    writable = os.open(medium / "notiz.txt", os.O_RDWR)
    folder = os.open(medium, os.O_RDONLY)
    device = os.open(os.devnull, os.O_RDONLY)
    left, right = socket.socketpair()
    try:
        for wrong in (writable, folder, device, left.fileno()):
            assert refused(broker, order, [good, wrong]) == "SafetyError"
        real, broker.mounted = broker.mounted, (Path("/dev/sdb1"), broker.mounted[1] + 1)
        assert refused(broker, order, [good]) == "SafetyError"  # same file, but not on the mounted volume
        broker.mounted = real
        for change in ({"kind": "sh"}, {"seconds": 0}, {"seconds": 10**6}, {"seconds": True}, {"request": []}):
            assert refused(broker, {**order, **change}, [good]) == "SafetyError"
        assert refused(broker, {"op": "verify", "stage": "x", "full": False}, [good]) == "SafetyError"
        assert calls == []
        assert broker.handle(order, [good])[0]["value"] == {"messages": [{"ok": 1}], "timed_out": False, "error": ""}
        assert calls[0][1]["extra_properties"] == (f"BindsTo=triagebox-scan-{JOB}.service",)
    finally:
        left.close()
        right.close()
        jc.close_all([good, writable, folder, device, *root])


def test_release_reports_a_volume_that_is_still_used(monkeypatch):
    broker = sb.Broker(JOB, "/dev/sdb", 7, 512, {}, log=lambda _text: None)
    monkeypatch.setattr(sb, "RELEASE_SECONDS", 0.05)
    real = os.open
    for number, text in ((errno.EBUSY, "nicht freigegeben"), (errno.EIO, "nicht freigegeben"), (errno.ENXIO, "")):
        def fail(path, *args, number=number, **kwargs):
            if str(path) == "/dev/sdb1":
                raise OSError(number, os.strerror(number))
            return real(path, *args, **kwargs)
        monkeypatch.setattr(sb.os, "open", fail)
        broker.mounted = Path("/dev/sdb1"), 1
        assert text in broker.release({}, []) and (broker.mounted is None) == (not text)


def test_settings_from_the_order_are_limited_to_known_names():
    broker = sb.Broker(JOB, "/dev/sdb", 7, 512, {"settings": {
        "LD_PRELOAD": "x", "PYTHONPATH": "/x", "FORENSIC_TRIAGE_PARSER_SANDBOX": "unsandboxed-test-only",
        "FORENSIC_TRIAGE_PARSER_MEMORY_MB": "9999999", "FORENSIC_TRIAGE_COMMAND_TIMEOUT_SECONDS": "x"}})
    assert set(broker.settings) == {"FORENSIC_TRIAGE_PARSER_MEMORY_MB", "FORENSIC_TRIAGE_COMMAND_TIMEOUT_SECONDS"}
    assert (broker.parser_memory, broker.command_seconds) == (1024, 15.0)
    assert set(scan_process.SCAN_SETTINGS) | {"FORENSIC_TRIAGE_COMMAND_TIMEOUT_SECONDS"} == sb.SETTINGS


# ------------------------------------------------------------------ units

def test_unit_properties_give_no_unit_more_than_it_needs(tmp_path):
    locations = {"code": Path("/opt/x/src"), "packages": [Path("/opt/x/.venv/lib/site-packages"), Path("/usr/lib/python3")]}
    scan, path = sb.scan_properties(JOB, tmp_path, 60, locations)
    assert path == "/code:/packages0:/usr/lib/python3"
    tsk, _path = sb.tsk_properties(JOB, "/dev/sdb", 60, locations)
    for unit in (scan, tsk):
        for line in ("NoNewPrivileges=yes", "PrivateNetwork=yes", "PrivateDevices=yes", f"RootDirectory={sb.SANDBOX_ROOT}",
                     f"BindsTo=triagebox-scan-{JOB}.service", "ProtectProc=invisible"):
            assert line in unit
        assert any("~open_by_handle_at name_to_handle_at @mount @privileged" in item for item in unit)
        assert not any(item.startswith("BindPaths=") for item in unit if "/job" not in item)
    assert "User=triagebox-scan" in scan and "DynamicUser=yes" not in scan and "LimitFSIZE=0" not in scan
    assert "AmbientCapabilities=CAP_DAC_READ_SEARCH" in scan and not any("DeviceAllow" in item for item in scan)
    assert "DynamicUser=yes" in tsk and "CapabilityBoundingSet=" in tsk and "AmbientCapabilities=" in tsk
    assert [item for item in tsk if item.startswith("DeviceAllow")] == ["DeviceAllow=/dev/sdb r"]
    assert "SupplementaryGroups=disk" in tsk and "SupplementaryGroups=cdrom" in sb.tsk_properties(JOB, "/dev/sr0", 1, locations)[0]


def test_broker_imports_only_the_standard_library():
    """Root code must not load packages that read media (pycdlib, yaml, ...)."""
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import forensic_triage.scan_broker; "
            "print([m for m in sys.modules if m.split('.')[0] in ('pycdlib','yaml','reportlab','PIL')]); "
            "print(sorted(m for m in sys.modules if m.startswith('forensic_triage.')))")
    done = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT / "src")], capture_output=True, text=True, timeout=60)
    assert done.stdout.splitlines()[0] == "[]", done.stderr
    assert not {"scanner", "fast_inventory", "container_inventory", "keywords", "scan_worker"} & {
        name.split(".")[1] for name in json.loads(done.stdout.splitlines()[1].replace("'", '"'))}


# ------------------------------------------------------------------ Sleuth Kit sandbox

def test_device_filter_has_to_be_proven(tmp_path, monkeypatch):
    assert "trotz" in ts.filter_problem((os.devnull,))
    assert "nicht prüfbar" in ts.filter_problem((str(tmp_path / "fehlt"),))

    def denied(path, *_a, **_k):
        raise PermissionError(errno.EPERM if path == "gefiltert" else errno.EACCES, "x")
    monkeypatch.setattr(ts.os, "open", denied)
    assert ts.filter_problem(("rechte", "gefiltert")) == "" and ts.filter_problem(("rechte",)) != ""


def test_sleuthkit_sandbox_answers_fixed_requests(pair, monkeypatch):
    left, right = pair
    monkeypatch.setattr(ts, "filter_problem", lambda _p: "")
    monkeypatch.setattr(ts.os, "geteuid", lambda: 61000)
    commands = []

    def run(command):
        commands.append(command)
        if command[0] == "fsstat":
            raise subprocess.CalledProcessError(1, command, stderr="Cannot determine")
        return "ausgabe"
    monkeypatch.setattr(ts.privileged, "sleuthkit_command", run)
    thread = threading.Thread(target=ts.serve, args=(right, "/dev/sdb"))
    thread.start()
    assert jc.receive(left, limit=4096)[0]["ready"] is True
    replies = []
    for request in ({"op": "tool", "tool": "mmls", "offset": None}, {"op": "tool", "tool": "fls", "offset": 2048},
                    {"op": "tool", "tool": "fsstat", "offset": 1}, {"op": "tool", "tool": "icat", "offset": 1},
                    {"op": "tool", "tool": "fls", "offset": "1 /etc"}, {}):
        jc.send(left, request)
        replies.append(jc.receive(left, limit=4096)[0])
    left.close()
    thread.join(10)
    assert [reply.get("error") for reply in replies] == [None, None, "exit", "failed", "failed", "failed"]
    assert commands[:2] == [["mmls", "/dev/sdb"], ["fls", "-r", "-p", "-u", "-m", "/", "-o", "2048", "/dev/sdb"]]
    assert len(commands) == 3


@pytest.mark.parametrize("problem, uid", [("offen", 61000), ("", 0)])
def test_sleuthkit_sandbox_without_protection_analyses_nothing(pair, monkeypatch, problem, uid):
    monkeypatch.setattr(ts, "filter_problem", lambda _p: problem)
    monkeypatch.setattr(ts.os, "geteuid", lambda: uid)
    monkeypatch.setattr(ts.privileged, "sleuthkit_command", lambda _c: pytest.fail("keine Analyse erlaubt"))
    ts.serve(pair[1], "/dev/sdb")
    assert jc.receive(pair[0], limit=4096)[0]["ready"] is False


def test_broker_refuses_an_unprotected_sleuthkit_sandbox(broker, monkeypatch):
    def start(_unit, _description, _properties, _environment, _command, channel):
        jc.send(channel, {"ready": False, "problem": "offen"})
        return SimpleNamespace(wait=lambda timeout: 0)
    monkeypatch.setattr(sb, "start_unit", start)
    monkeypatch.setattr(sb, "stop_units", lambda *_u: None)
    broker.handle({"op": "confirm"}, [])
    assert refused(broker, {"op": "sleuthkit", "tool": "mmls", "offset": None}) == "SafetyError"
    assert broker.tsk is None


# ------------------------------------------------------------------ whole sighting

CHILD = """
import os, socket, sys
from pathlib import Path
from forensic_triage import job_channel, scan_job
connection = socket.socket(fileno=os.dup(0))
job_channel.send(connection, {"op": "finished", "result": scan_job.run_job(connection, Path(sys.argv[1]))})
"""


@pytest.fixture
def sighting(broker, monkeypatch, tmp_path):
    """Run a whole order: (result, job directory)."""
    jobs = tmp_path / "jobs"
    jobs.mkdir()
    children = []

    def start(unit, _description, _properties, environment, _command, channel):
        assert unit.startswith("triagebox-scan-job-")
        env = {**os.environ, **environment, "PYTHONPATH": str(ROOT / "src"), "HOME": str(tmp_path)}
        env.pop("SQLITE_TMPDIR")
        script = getattr(broker, "child", CHILD)
        children.append(subprocess.Popen([sys.executable, "-c", script, str(jobs / JOB)], stdin=channel, env=env))
        return children[-1]
    monkeypatch.setattr(sb, "start_unit", start)
    monkeypatch.setattr(sb, "stop_units", lambda *_u: [child.kill() for child in children])
    monkeypatch.setattr(sb.parser_sandbox, "prepare_root", lambda _p: None)
    # As root the archive runs in its real unit; there is no broker unit here that it could be bound to.
    parse = parser_sandbox.run
    monkeypatch.setattr(sb.parser_sandbox, "run", lambda *a, extra_properties, **k: parse(*a, **k))
    monkeypatch.setattr(sb.pwd, "getpwnam", lambda _n: SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid()))
    outputs = {"mmls": "Units are in 512-byte sectors\n\n      Slot      Start        End          Length       Description\n"
                       "002:  000:000   0000002048   0000004095   0000002048   Win95 FAT32 (0x0c)\n",
               "fsstat": "File System Type: FAT32\n", "fls": ""}
    monkeypatch.setattr(broker, "_tsk", lambda request, _w: {"ok": True, "output": outputs[request["tool"]]}
                        if request["op"] == "tool" else {"ok": True, "type": "vfat"})
    request = {"device": "/dev/sdb", "scan_kind": "block", "evidence": "SICHT-001", "mode": "fast",
               "keywords": ["rechnung", "bitcoin"], "expected_identity": dict(IDENTITY), "settings": {},
               "profile_sources": [{"id": "p", "name": "P", "version": "1", "sha256": "0" * 64}],
               "registration": {"case_number": "F", "sighting_number": "SICHT-001"}}
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    broker.web = ours
    with ours, theirs:
        yield lambda **change: (sb.run(broker, theirs, {**request, **change}, jobs), jobs / JOB)
    for child in children:
        child.kill()
        child.wait(20)


def test_complete_sighting_through_broker_and_scan_process(sighting, broker, tmp_path):
    result, directory = sighting()
    assert result["ok"] is True, result
    assert directory.stat().st_mode & 0o777 == 0o750
    folder = directory / result["result"]
    summary = json.loads((folder / "summary.json").read_text())
    assert summary["scan_status"] == "complete" and summary["file_count"] == 3
    names = (folder / "files.csv").read_text()
    assert "bilder/rechnung.jpg" in names and str(tmp_path) not in names
    containers = json.loads((folder / "container-index.json").read_text())["containers"]
    assert [(item["path"], item["status"]) for item in containers] == [("archiv.zip", "ok")]
    taken = hc.take_over(JOB, tmp_path / "case" / "scans", directory.parent)
    assert taken is not None and taken.name == result["result"]
    assert {p.name for p in taken.iterdir()} == {p.name for p in folder.iterdir()} - {"scan.lock"}
    assert hc.take_over(JOB, tmp_path / "case" / "scans", directory.parent) == taken  # repeated: no second copy


def test_changed_medium_ends_the_sighting_with_its_identity_error(sighting, broker):
    broker.fake.fail = IdentityMismatchError("x", [{"field": "diskseq", "expected": "7", "observed": "8"}], {})
    result, _directory = sighting()
    assert result["ok"] is False and result["identity_refused"] is True and result["kind"] == "identity_mismatch"
    assert "/" not in str(result.get("evidence_dir") or "")


def test_end_of_the_web_service_stops_the_sighting(sighting, broker):
    broker.child = "import time; time.sleep(60)"
    broker.web.shutdown(socket.SHUT_RDWR)
    with pytest.raises(sb.Stopped):
        sighting()


def test_time_limit_stops_the_sighting(sighting, broker):
    broker.child, broker.seconds = "import time; time.sleep(60)", 0.3
    with pytest.raises(sb.Stopped):
        sighting()


@pytest.mark.parametrize("script", [
    "raise SystemExit(1)", "import os; os.write(0, b'\\xff\\xff\\xff\\xff')", "import os; os.write(0, b'\\0\\0\\0\\2[]')"])
def test_crashed_or_lying_scan_process_is_a_failure(sighting, broker, script):
    broker.child = script
    result, _directory = sighting()
    assert result == {"ok": False, "error": "Scanprozess unerwartet beendet."}


# ------------------------------------------------------------------ take-over

@pytest.fixture
def job(tmp_path):
    folder = tmp_path / "jobs" / JOB / "2026-12-30T120000Z_SICHT-001"
    folder.mkdir(parents=True)
    (folder / "summary.json").write_text("{}")
    return folder


def test_take_over_refuses_links_and_special_files(job, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("geheim")
    root = tmp_path / "case"
    for prepare in (lambda p: p.symlink_to(secret), lambda p: os.link(secret, p), os.mkfifo,
                    lambda p: p.symlink_to(tmp_path)):
        prepare(job / "files.csv")
        with pytest.raises(hc.RefusedResult):
            hc.take_over(JOB, root, tmp_path / "jobs")
        (job / "files.csv").unlink()
        assert list(root.iterdir()) == []
    (job / "a b\n").write_text("x")
    with pytest.raises(ValueError):
        hc.take_over(JOB, root, tmp_path / "jobs")


def test_take_over_ignores_other_objects_and_a_linked_result(job, tmp_path):
    (job.parent / "unused").mkdir()
    (job.parent / "2026-12-30T120001Z_X").symlink_to(tmp_path)
    assert hc.take_over(JOB, tmp_path / "case", tmp_path / "jobs") is None  # not unique
    job.rename(tmp_path / "away")
    with pytest.raises(hc.RefusedResult):
        hc.take_over(JOB, tmp_path / "case", tmp_path / "jobs")
    with pytest.raises(ValueError):
        hc.take_over("../x", tmp_path / "case", tmp_path / "jobs")


def test_interrupted_take_over_never_looks_like_a_result(job, tmp_path):
    root = tmp_path / "F" / "media" / "S" / "scans"
    (root / f".{JOB}.partial").mkdir(parents=True)
    (root / f".{JOB}.partial" / "summary.json").write_text("halb")
    assert is_work_file(root / f".{JOB}.partial" / "summary.json") and is_work_file(root / JOB_MARKER)
    (root / f".{JOB}.partial" / WORK_NAME).write_text("halb")
    assert list(recovery.pending(tmp_path)) == []
    taken = hc.take_over(JOB, root, tmp_path / "jobs")
    assert taken is not None and (taken / "summary.json").read_text() == "{}" and len(list(root.iterdir())) == 1


# ------------------------------------------------------------------ web service side

class FakeHelper:
    def __init__(self, monkeypatch, jobs):
        self.calls, self.state, self.error, self.reply = [], ["ended"], "", {"ok": True}
        self.jobs = jobs
        monkeypatch.setattr(hc, "JOBS", jobs)
        monkeypatch.setattr(hc, "ask", self.ask)
        monkeypatch.setenv(hc.SOCKET_VARIABLE, "/nonexistent/helper.sock")
        monkeypatch.setattr(scan_process.subprocess, "Popen", lambda *_a, **_k: pytest.fail("kein Scan im Webdienst"))

    def ask(self, _path, command, *, descriptor=None, **fields):
        self.calls.append((command, fields))
        if self.error:
            raise hc.HelperError(self.error)
        if command == "start_scan":
            self.channel = socket.socket(fileno=os.dup(descriptor))
            threading.Thread(target=self.broker, daemon=True).start()
            return {"job_id": JOB}
        if command == "job_status":
            return {"state": self.state.pop(0) if len(self.state) > 1 else self.state[0]}
        return {}

    def broker(self):
        self.order = jc.receive(self.channel, limit=10**7)[0]
        if self.reply is not None:
            jc.send(self.channel, self.reply)
        if self.reply is not None:
            self.channel.close()


@pytest.fixture
def fake_helper(monkeypatch, tmp_path):
    return FakeHelper(monkeypatch, tmp_path / "jobs")


def start(tmp_path, **options):
    request = {"device": "/dev/sdb", "scan_kind": "block", "evidence": "SICHT-001", "expected_identity": dict(IDENTITY),
               "profile_path": "/x/y.yaml", "results_root": str(tmp_path / "case" / "scans")}
    return scan_process.run_isolated_scan(request, timeout_seconds=options.pop("timeout_seconds", 20),
                                          command_timeout_seconds=15, **options)


def test_service_takes_the_result_over_and_discards_the_job(fake_helper, job, tmp_path):
    fake_helper.reply, fake_helper.state = {"ok": True, "result": job.name}, ["running", "running", "ended"]
    assert start(tmp_path) == tmp_path / "case" / "scans" / job.name
    assert fake_helper.calls[0] == ("start_scan", {"device": "sdb", "diskseq": 7, "size": 512, "scan_id": "SICHT-001"})
    assert fake_helper.calls[-1][0] == "discard_job"
    assert "results_root" not in fake_helper.order and "profile_path" not in fake_helper.order
    assert [p.name for p in (tmp_path / "case" / "scans").iterdir()] == [job.name]


@pytest.mark.parametrize("code, error", [("E_UNAVAILABLE", scan_process.ScanProcessError), ("E_LOCKED", scan_process.ScanProcessError),
                                         ("E_IDENTITY_CHANGED", scan_process.ScanIdentityError)])
def test_without_the_helper_nothing_is_examined(fake_helper, tmp_path, code, error):
    fake_helper.error = code
    with pytest.raises(error):
        start(tmp_path)
    assert not (tmp_path / "case").exists()


def test_failure_keeps_the_partial_inventory(fake_helper, job, tmp_path):
    (job / WORK_NAME).write_bytes(b"sqlite")
    fake_helper.reply = {"ok": False, "error": "Lesefehler"}
    with pytest.raises(scan_process.ScanProcessError, match="Lesefehler"):
        start(tmp_path)
    assert (tmp_path / "case" / "scans" / job.name / WORK_NAME).read_bytes() == b"sqlite"


def test_other_side_may_answer_and_close_at_once():
    """The complete message is out; a send of nothing afterwards must not hide the answer."""

    class Quick:
        def sendmsg(self, buffers, _ancillary):
            return sum(len(item) for item in buffers)

        def sendall(self, _data):
            raise BrokenPipeError

    jc.send(Quick(), {"a": 1})


def test_timeout_and_cancel_are_reported_as_before(fake_helper, job, tmp_path, monkeypatch):
    fake_helper.reply = {"ok": False, "stopped": True}
    with pytest.raises(scan_process.ScanTimeoutError, match="abgebrochen"):
        start(tmp_path)
    fake_helper.reply = None
    real = hc.ScanJob.wait
    monkeypatch.setattr(hc.ScanJob, "wait", lambda self, _s: real(self, 0.2))
    with pytest.raises(scan_process.ScanTimeoutError, match="Zeitlimit"):
        start(tmp_path)
    assert "cancel_scan" in [name for name, _fields in fake_helper.calls]


def test_job_that_does_not_end_keeps_its_marker(fake_helper, job, tmp_path, monkeypatch):
    monkeypatch.setattr(scan_process, "STOP_SECONDS", 0.1)
    fake_helper.reply, fake_helper.state = {"ok": True, "result": job.name}, ["running"]
    with pytest.raises(scan_process.ScanProcessError):
        start(tmp_path)
    assert hc.read_marker(tmp_path / "case" / "scans" / JOB_MARKER) == JOB
    assert "discard_job" not in [name for name, _fields in fake_helper.calls]


def test_foreign_result_name_is_not_accepted(fake_helper, job, tmp_path):
    for name in ("../../x", "2026-12-30T120000Z_ANDERE", None):
        fake_helper.reply = {"ok": True, "result": name}
        with pytest.raises(scan_process.ScanProcessError):
            start(tmp_path)


def test_medium_without_connection_instance_is_refused(fake_helper, tmp_path):
    with pytest.raises(scan_process.ScanIdentityError):
        scan_process.run_isolated_scan({"device": "/dev/sdb", "scan_kind": "block", "evidence": "S", "results_root": str(tmp_path),
                                        "expected_identity": {**IDENTITY, "diskseq": None}},
                                       timeout_seconds=1, command_timeout_seconds=1)
    assert fake_helper.calls == []


def test_interrupted_service_takes_the_job_over_later(fake_helper, job, tmp_path, monkeypatch):
    scans = tmp_path / "cases" / "FALL" / "media" / "SICHT-001" / "scans"
    hc.write_marker(scans, JOB)
    server = SimpleNamespace(case_store=SimpleNamespace(root=tmp_path / "cases"))
    released = []
    monkeypatch.setattr(web, "reserve_case_work", lambda _s, _c: (SimpleNamespace(release=lambda: released.append(1)), ""))
    failures = []
    monkeypatch.setattr(web, "record_failure", lambda *a, **k: failures.append(a[1:3]))
    fake_helper.state = ["running"]
    assert web.take_over_pending_jobs(server) == 1 and (scans / JOB_MARKER).exists()
    fake_helper.state = ["ended"]
    assert web.take_over_pending_jobs(server) == 0
    assert [p.name for p in scans.iterdir()] == [job.name] and failures == []
    hc.write_marker(scans, "cd" * 16)  # nothing was stored before the interruption
    assert web.take_over_pending_jobs(server) == 0
    assert failures == [("FALL", "SICHT-001")] and not (scans / JOB_MARKER).exists() and len(released) == 3
    fake_helper.calls.clear()
    (tmp_path / "jobs" / JOB / job.name).rename(tmp_path / "jobs" / JOB / "2026-12-30T130000Z_SICHT-001")
    (tmp_path / "jobs" / JOB / "2026-12-30T130000Z_SICHT-001" / "x").symlink_to("/etc/passwd")
    hc.write_marker(scans, JOB)  # an impossible result is refused once, not tried for ever
    assert web.take_over_pending_jobs(server) == 0 and len(failures) == 2 and not (scans / JOB_MARKER).exists()
    assert fake_helper.calls[-1][0] == "discard_job"
    (scans / JOB_MARKER).write_text("kaputt")
    assert web.take_over_pending_jobs(server) == 0 and not (scans / JOB_MARKER).exists()


# ------------------------------------------------------------------ contracts between the modules

def test_names_agree_between_helper_broker_and_client():
    assert root_helper.JOBS == str(sb.JOBS) == str(hc.JOBS)
    assert {root_helper.job_unit(kind, JOB) for kind in root_helper.JOB_UNITS} == {
        sb.unit_name(kind, JOB) for kind in ("scan", "scan-job", "tsk")}
    assert set(hc.MESSAGES) <= set(root_helper.ERRORS)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with left, open(os.devnull) as one:
        root_helper.send_locks(left, [one.fileno(), one.fileno()])
        locks = sb.receive_locks(right)
        assert len(locks) == 2
        jc.close_all(locks)


def test_parser_goes_through_the_broker_only_in_the_scan_process(monkeypatch):
    client = SimpleNamespace(parse=lambda *a: ([], False, "vermittelt"))
    monkeypatch.setattr(parser_sandbox.medium_access, "ACTIVE", client)
    assert parser_sandbox.mode() == "broker"
    assert parser_sandbox.run("python", {}, [], 1, 64) == ([], False, "vermittelt")
