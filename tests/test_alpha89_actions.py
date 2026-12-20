"""Action coordination: deterministic races over real HTTP; dangerous actions are simulated."""
import fcntl
from forensic_triage import privileged
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import forensic_triage.web as web
from forensic_triage import actions
from forensic_triage.finalize import snapshot_is_sealed
from synthetic_media import IDENTITY, build_tree, use_synthetic_worker
from test_web_security import Client, server  # noqa: F401  (pytest fixture)

UPDATE_JOB_STATES = web.update_job_states  # before any fixture replaces it
LISTED = {"path": "/dev/sdx", "vendor": "V", "model": "M", "serial": "S", "size": 8, "media_type": "usb",
          "scan_supported": True, "media_identity": "kernel:1"}
SCAN = {"case_number": "SYNTH", "operator": "T", "device_path": "/dev/sdx", "expected_media_identity": "kernel:1"}
OFFLINE = {"body": b"PK\x03\x04synthetic", "raw_type": "application/octet-stream",
           "headers": {"X-Triage-Confirm": "offline-update"}}


@pytest.fixture(autouse=True)
def isolated(server, monkeypatch):
    for name in ("QUARANTINED_DEVICES", "EJECTING_DEVICES", "CANCELLED_SCANS", "SAVING_DEVICES", "OWNED_GUARDS", "ACTIVE_SIGHTINGS"):
        monkeypatch.setattr(web, name, set())
    monkeypatch.setattr(web, "CASE_WORK", web.Counter())
    monkeypatch.setattr(web, "SCAN_PROCESSES", {})
    monkeypatch.setattr(web, "discover_media_devices", lambda: [dict(LISTED)])
    monkeypatch.setattr(web, "identity_snapshot", lambda _path: dict(IDENTITY))


class Gate:
    """Hold one thread at a chosen point until the test releases it."""

    def __init__(self):
        self.inside, self.open = threading.Event(), threading.Event()

    def __call__(self, result=None):
        self.inside.set()
        assert self.open.wait(10)
        return result


class Running:
    def __init__(self, function, *args, **kwargs):
        self.result = None
        self.thread = threading.Thread(target=lambda: setattr(self, "result", function(*args, **kwargs)))
        self.thread.start()

    def finish(self):
        self.thread.join(10)
        assert not self.thread.is_alive()
        return self.result


def blocked_scan(monkeypatch):
    gate = Gate()

    def worker(_request, **_kwargs):
        gate()
        raise web.ScanProcessError("synthetisches Ende")

    monkeypatch.setattr(web, "run_isolated_scan", worker)
    return gate


def clients(server, count=2):
    return [Client(server.server_port).unlock() for _ in range(count)]


CONFLICTS = {
    "reboot": ("POST", "/api/system/power", {"payload": {"action": "reboot", "confirmation": "reboot"}}),
    "poweroff": ("POST", "/api/system/power", {"payload": {"action": "poweroff", "confirmation": "poweroff"}}),
    "online_update": ("POST", "/api/updates/install", {"payload": {"confirmation": "install"}}),
    "offline_update": ("POST", "/api/updates/offline", OFFLINE),
    "case_deletion": ("DELETE", "/api/cases/SYNTH", {"payload": {"confirmation": "SYNTH"}}),
    "eject": ("POST", "/api/devices/eject", {"payload": {"device_path": "/dev/sdx"}}),
    "second_scan": ("POST", "/api/scans", {"payload": SCAN}),
}


def call(client, name):
    method, path, options = CONFLICTS[name]
    return client.call(method, path, **options)[0]


@pytest.mark.parametrize("name", list(CONFLICTS))
def test_running_sighting_blocks_every_conflicting_action(server, monkeypatch, name):
    first, second = clients(server)
    gate = blocked_scan(monkeypatch)
    scan = Running(first.call, "POST", "/api/scans", SCAN)
    assert gate.inside.wait(5)
    server.executed.clear()
    try:
        assert call(second, name) == 409
        assert server.executed == [] and server.case_store.case_detail("SYNTH") is not None
        assert second.call("GET", "/api/cases")[0] == 200  # reading stays possible
    finally:
        gate.open.set()
        scan.finish()
    wait_for(lambda: not web.active_device_paths() and not web.CASE_WORK)


@pytest.mark.parametrize("name", ["reboot", "poweroff", "online_update"])
def test_action_accepted_inside_the_scan_start_window_wins(server, monkeypatch, name):
    """N10: the scan passed its entry checks but has not reserved the device yet."""
    first, second = clients(server)
    gate = Gate()
    monkeypatch.setattr(web, "identity_snapshot", lambda _path: gate(dict(IDENTITY)))
    monkeypatch.setattr(web, "run_isolated_scan", lambda *a, **k: pytest.fail("worker started"))
    scan = Running(first.call, "POST", "/api/scans", SCAN)
    assert gate.inside.wait(5)
    assert call(second, name) == 202
    gate.open.set()
    status, body, _ = scan.finish()
    assert status == 409 and ("SYSTEMAKTION" in body["error"] or "UPDATE" in body["error"])
    assert server.case_store.case_detail("SYNTH")["scan_attempts"] == []


def test_case_removal_inside_the_scan_start_window_wins(server, monkeypatch):
    first, second = clients(server)
    gate, removing = Gate(), Gate()
    monkeypatch.setattr(web, "identity_snapshot", lambda _path: gate(dict(IDENTITY)))
    monkeypatch.setattr(web, "run_isolated_scan", lambda *a, **k: pytest.fail("worker started"))
    original = server.case_store.archive_case
    monkeypatch.setattr(server.case_store, "archive_case", lambda number: removing() or original(number))
    scan = Running(first.call, "POST", "/api/scans", SCAN)
    assert gate.inside.wait(5)
    delete = Running(second.call, "DELETE", "/api/cases/SYNTH", {"confirmation": "SYNTH"})
    assert removing.inside.wait(5)
    gate.open.set()
    assert scan.finish()[0] == 409
    removing.open.set()
    assert delete.finish()[0] == 200


@pytest.mark.parametrize("name", ["reboot", "online_update", "offline_update"])
def test_sighting_is_refused_while_an_action_is_reserved(server, monkeypatch, name):
    first, second = clients(server)
    gate = Gate()
    monkeypatch.setattr(web.subprocess, "run", lambda command, **_kwargs: gate(server.executed.append(command)))
    monkeypatch.setattr(web, "run_isolated_scan", lambda *a, **k: pytest.fail("worker started"))
    method, path, options = CONFLICTS[name]
    action = Running(first.call, method, path, **options)
    assert gate.inside.wait(5)
    try:
        assert call(second, "second_scan") == 409
        for other in ("reboot", "online_update", "offline_update", "case_deletion"):
            assert call(second, other) == 409, other
        assert second.call("POST", "/api/cases/start", {"case_number": "NEU", "operator": "T"})[0] == 409
        assert len(server.executed) == 1
    finally:
        gate.open.set()
    assert action.finish()[0] == 202


def test_ejection_blocks_the_sighting_of_the_same_device(server, monkeypatch):
    first, second = clients(server)
    gate = Gate()
    monkeypatch.setattr(privileged, "run_command", lambda args, **_kwargs: gate() if "eject" in args[0] else None)
    monkeypatch.setattr(web, "run_isolated_scan", lambda *a, **k: pytest.fail("worker started"))
    eject = Running(first.call, "POST", "/api/devices/eject", {"device_path": "/dev/sdx"})
    assert gate.inside.wait(5)
    try:
        assert call(second, "second_scan") == 409
        assert call(second, "reboot") == 409 and call(second, "online_update") == 409
    finally:
        gate.open.set()
    assert eject.finish()[0] == 200 and not web.EJECTING_DEVICES


@pytest.mark.parametrize("name", ["online_update", "offline_update", "reboot"])
def test_parallel_confirmations_execute_exactly_once(server, name):
    pool_clients = clients(server, 6)
    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(lambda client: call(client, name), pool_clients))
    assert sorted(statuses) == [202] + [409] * 5
    assert len([command for command in server.executed if "start" in command or "--on-active=3s" in command]) == 1


@pytest.mark.parametrize("name", ["reboot", "online_update", "offline_update"])
def test_failed_action_releases_its_reservation(server, monkeypatch, name):
    client = clients(server, 1)[0]

    def broken(command, **_kwargs):
        raise OSError("systemd fehlt")

    monkeypatch.setattr(web.subprocess, "run", broken)
    assert call(client, name) == 503
    assert not server.update_guard_file.exists() and not web.power_requested(server) and not web.OWNED_GUARDS
    reservation, refusal = web.reserve_scan(server, "/dev/sdx", "SYNTH")
    assert reservation is not None, refusal
    reservation.release()


@pytest.mark.parametrize("error", [web.ScanProcessError("abgestürzt"), web.ScanTimeoutError("Zeitlimit"),
                                   RuntimeError("unerwartet")])
def test_every_scan_failure_releases_all_locks(server, monkeypatch, error):
    client = clients(server, 1)[0]

    def worker(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(web, "run_isolated_scan", worker)
    assert client.call("POST", "/api/scans", SCAN)[0] in (500, 504)
    wait_for(lambda: not web.active_device_paths() and not web.ACTIVE_SIGHTINGS)  # released after the answer
    with actions.HeldLocks(actions.lock_directory(server.update_guard_file)) as locks:
        assert locks.acquire(actions.ACTIVITY_LOCK, shared=False)
        assert locks.acquire(actions.device_lock_name("/dev/sdx"), shared=False)


def test_surviving_worker_keeps_the_system_reserved_after_a_service_restart(server):
    """The worker inherits the locks, so they outlive the web service's own reservation."""
    reservation, _ = web.reserve_scan(server, "/dev/sdx", "SYNTH")
    worker = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE,
                              pass_fds=reservation.descriptors)
    try:
        reservation.release()  # what a restarted service sees: nothing in memory
        client = clients(server, 1)[0]
        assert call(client, "reboot") == 409 and call(client, "online_update") == 409
        again, _refusal = web.reserve_scan(server, "/dev/sdx", "SYNTH")
        assert again is None
    finally:
        worker.communicate(timeout=10)
    assert call(clients(server, 1)[0], "reboot") == 202


def test_lock_held_by_another_process_blocks_update(server):
    directory = actions.lock_directory(server.update_guard_file)
    directory.mkdir(parents=True, exist_ok=True)
    code = ("import fcntl,os,sys; f=os.open(sys.argv[1], os.O_RDWR|os.O_CREAT); fcntl.flock(f, fcntl.LOCK_SH);"
            " print('held', flush=True); sys.stdin.read()")
    holder = subprocess.Popen([sys.executable, "-c", code, str(directory / actions.ACTIVITY_LOCK)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"
        assert call(clients(server, 1)[0], "online_update") == 409
        assert not server.update_guard_file.exists()
    finally:
        holder.communicate(timeout=10)


def test_abandoned_update_guard_expires_but_a_running_updater_keeps_it(server, monkeypatch):
    server.update_guard_file.parent.mkdir(parents=True, exist_ok=True)
    server.update_guard_file.touch()
    assert web.update_guard_active(server)  # fresh guards are respected
    os.utime(server.update_guard_file, (time.time() - 120, time.time() - 120))
    monkeypatch.setattr(web, "update_job_states", lambda: {"install": True})
    assert web.update_guard_active(server) and server.update_guard_file.exists()
    monkeypatch.setattr(web, "update_job_states", lambda: {"install": False, "offline": False})
    web.OWNED_GUARDS.add(str(server.update_guard_file))  # an upload is still being received
    assert web.update_guard_active(server)
    web.OWNED_GUARDS.clear()
    server.update_guard_file.touch()
    os.utime(server.update_guard_file, (time.time() - 120, time.time() - 120))
    with web.UPDATER_LOCK_FILE.open("w") as updater:  # the updater script holds its own lock
        fcntl.flock(updater, fcntl.LOCK_EX)
        assert web.update_guard_active(server) and server.update_guard_file.exists()
    assert not web.update_guard_active(server) and not server.update_guard_file.exists()


def test_updater_lock_path_matches_the_script_and_ignores_the_environment(monkeypatch):
    import importlib.util
    spec = importlib.util.find_spec("forensic_triage.web")
    source = Path(spec.origin).read_text(encoding="utf-8")
    script = (Path(__file__).resolve().parents[1] / "scripts/update_triagebox.sh").read_text(encoding="utf-8")
    assert 'LOCK_FILE="/run/forensic-triage-update.lock"' in script
    assert 'UPDATER_LOCK_FILE = Path("/run/forensic-triage-update.lock")' in source
    assert "FORENSIC_TRIAGE_UPDATE_LOCK_FILE" not in source


def test_activating_oneshot_update_unit_counts_as_running(monkeypatch):
    monkeypatch.setattr(web.subprocess, "run", lambda command, **_k: subprocess.CompletedProcess(
        command, 3, stdout="activating\n" if "install" in command[-1] else "inactive\n"))
    assert UPDATE_JOB_STATES() == {"check": False, "install": True, "offline": False}


# ---------------------------------------------------------------------------
# Real worker processes behind the real route
# ---------------------------------------------------------------------------

def wait_for(condition, seconds=15.0):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.02)


@pytest.fixture
def medium(tmp_path):
    root = tmp_path / "medium"
    build_tree(root, 90, 30)
    return root


def test_cancel_stores_the_partial_inventory(server, monkeypatch, medium, tmp_path):
    marker = tmp_path / "reached"
    use_synthetic_worker(monkeypatch, medium, "hang@records:45", batch=10)
    monkeypatch.setenv("TBX_TEST_MARKER", str(marker))
    monkeypatch.setattr(web, "run_isolated_scan", __import__("forensic_triage.scan_process").scan_process.run_isolated_scan)
    monkeypatch.setattr(web.subprocess, "run", subprocess.run)
    first, second = clients(server)
    scan = Running(first.call, "POST", "/api/scans", SCAN)
    wait_for(marker.exists)
    assert second.call("POST", "/api/scans/cancel", {"device_path": "/dev/andere"})[0] == 409
    assert second.call("POST", "/api/scans/cancel", {"device_path": "/dev/sdx"})[0] == 202
    status, body, _ = scan.finish()
    assert status == 201 and body["interrupted"] == "cancelled"
    assert body["summary"]["scan_status"] == "partial" and body["summary"]["file_count"] > 0
    assert body["summary"]["scan_interruption"]["reason_label"] == "Sichtung abgebrochen"
    wait_for(lambda: not web.active_device_paths())
    assert web.quarantined_device_paths() == []
    # "Nicht sichern" still needs the explicit acknowledgement.
    decision = {"decision": "not_selected", "reason_code": "technical", "reason_note": "x", "operator": "T",
                "evidence_number": None, "specialist_name": None, "quality_status": "partial"}
    path = f"/api/media/{body['media']['id']}/decision"
    assert second.call("POST", path, {**decision, "quality_acknowledged": False})[0] == 400
    assert second.call("POST", path, {**decision, "quality_acknowledged": True})[0] == 200


@pytest.mark.parametrize("stop,reason,quarantined", [
    ("kill@records:45", "worker_failed", False), ("hang@records:45", "timeout", True)])
def test_crash_and_timeout_answer_with_the_partial_result(server, monkeypatch, medium, stop, reason, quarantined):
    use_synthetic_worker(monkeypatch, medium, stop, batch=10)
    monkeypatch.setattr(web, "run_isolated_scan", __import__("forensic_triage.scan_process").scan_process.run_isolated_scan)
    monkeypatch.setattr(web.subprocess, "run", subprocess.run)
    server.scan_timeout_seconds = 4
    status, body, _ = clients(server, 1)[0].call("POST", "/api/scans", SCAN)
    assert status == 201 and body["interrupted"] == reason and body["summary"]["scan_status"] == "partial"
    assert (web.quarantined_device_paths() == ["/dev/sdx"]) is quarantined
    detail = server.case_store.case_detail("SYNTH")
    assert len(detail["media"]) == 1 and detail["scan_attempts"] == []


def test_service_restart_recovers_orphaned_sightings_once(server, monkeypatch, medium):
    from forensic_triage import scan_process
    from synthetic_media import request
    use_synthetic_worker(monkeypatch, medium, "kill@records:45", batch=10)
    monkeypatch.setattr(web.subprocess, "run", subprocess.run)
    monkeypatch.setattr(web, "run_isolated_scan", scan_process.run_isolated_scan)
    job = request(server.case_store)
    empty = request(server.case_store)
    for current, stop in ((job, "kill@records:45"), (empty, "kill@records:3")):
        monkeypatch.setenv("TBX_TEST_STOP", stop)
        with pytest.raises(scan_process.ScanProcessError):
            scan_process.run_isolated_scan(current, timeout_seconds=30, command_timeout_seconds=5)
    monkeypatch.setenv("TBX_TEST_STOP", "")
    # A sighting that a running request still handles is left alone.
    web.ACTIVE_SIGHTINGS.add(("synth", job["evidence"]))
    web.recover_pending_sightings(server)
    assert server.case_store.case_detail("SYNTH")["media"] == []
    web.ACTIVE_SIGHTINGS.clear()
    assert web.recover_pending_sightings(server) == 0
    assert web.recover_pending_sightings(server) == 0
    detail = server.case_store.case_detail("SYNTH")
    assert [item["sighting_number"] for item in detail["media"]] == [job["evidence"]]
    assert detail["media"][0]["scan_status"] == "partial"
    attempts = {item["sighting_number"]: item for item in detail["scan_attempts"]}
    assert attempts[empty["evidence"]]["scan_status"] == "failed"
    audit = (server.case_store.case_path("SYNTH") / "audit.log").read_text()
    assert audit.count('"scan_interrupted"') == 1 and "service_restart" in audit
    assert not list(server.case_store.root.glob("*/media/*/scans/*/inventory.work*"))


def test_saving_a_partial_result_is_reported_and_keeps_actions_locked(server, monkeypatch, medium):
    use_synthetic_worker(monkeypatch, medium, "kill@records:45", batch=10)
    monkeypatch.setattr(web, "run_isolated_scan", __import__("forensic_triage.scan_process").scan_process.run_isolated_scan)
    monkeypatch.setattr(web.subprocess, "run", subprocess.run)
    entered, release = threading.Event(), threading.Event()
    recover = web.recover_sighting

    def slow(*args, **kwargs):
        entered.set()
        assert release.wait(20)
        return recover(*args, **kwargs)

    monkeypatch.setattr(web, "recover_sighting", slow)
    first, second = clients(server)
    scan = Running(first.call, "POST", "/api/scans", SCAN)
    assert entered.wait(20)
    state = second.call("GET", "/api/status")[1]
    assert state["saving_devices"] == ["/dev/sdx"] == state["active_devices"]
    assert second.call("POST", "/api/scans/cancel", {"device_path": "/dev/sdx"})[0] == 409
    assert second.call("POST", "/api/system/power", {"action": "reboot", "confirmation": "reboot"})[0] == 409
    assert second.call("POST", "/api/scans", SCAN)[0] == 409
    release.set()
    status, body, _ = scan.finish()
    assert status == 201 and body["interrupted"] == "worker_failed"
    wait_for(lambda: not web.active_device_paths())
    assert second.call("GET", "/api/status")[1]["saving_devices"] == []


@pytest.mark.parametrize("step", ["record_scan_failure", "refresh_exports"])
def test_full_local_disk_still_answers_and_keeps_registered_results(server, monkeypatch, medium, step):
    """Found with a real full filesystem: auditing or exporting can fail as well."""
    from forensic_triage import scan_process
    stop = "kill@records:3" if step == "record_scan_failure" else ""
    use_synthetic_worker(monkeypatch, medium, stop, batch=10)
    monkeypatch.setattr(web, "run_isolated_scan", scan_process.run_isolated_scan)
    monkeypatch.setattr(web.subprocess, "run", subprocess.run)
    client = clients(server, 1)[0]

    def full(*_args, **_kwargs):
        raise sqlite3.OperationalError("database or disk is full")

    if step == "record_scan_failure":
        monkeypatch.setattr(server.case_store, step, full)
        status, body, _ = client.call("POST", "/api/scans", SCAN)
        assert status == 500 and "nicht vollständig" in body["error"]
    else:
        original = server.case_store.record_scan

        def registered_then_full(*args, **kwargs):
            with monkeypatch.context() as patch:
                patch.setattr(server.case_store, "refresh_exports", full)
                return original(*args, **kwargs)

        monkeypatch.setattr(server.case_store, "record_scan", registered_then_full)
        status, body, _ = client.call("POST", "/api/scans", SCAN)
        assert status == 201 and body["summary"]["scan_status"] == "complete"
        result = next(server.case_store.root.glob("*/media/*/scans/*"))
        assert snapshot_is_sealed(result) and not list(result.glob("inventory.work*"))
        assert "scan_interruption" not in json.loads((result / "summary.json").read_text())
    wait_for(lambda: not web.active_device_paths())


# ---------------------------------------------------------------------------
# Alpha 88 minor findings
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("foreign", ["bad cookie", "k[0]=1", 'prefs={"a":1}', "x=y; =; ;"])
def test_foreign_cookies_do_not_break_the_session(server, foreign):
    client = clients(server, 1)[0]
    client.cookie = f"{foreign}; {client.cookie}"
    assert client.call("GET", "/api/cases")[0] == 200


def test_parallel_login_attempts_of_one_client_are_serialised(server, monkeypatch):
    gate = Gate()
    checked = []
    monkeypatch.setattr(server.credential, "verify", lambda text: checked.append(text) or gate(False))
    anonymous = Client(server.server_port)
    first = Running(anonymous.call, "POST", "/api/auth/login", {"passphrase": "falsch-falsch"})
    assert gate.inside.wait(5)
    statuses = [Client(server.server_port).call("POST", "/api/auth/login", {"passphrase": "falsch-falsch"})[0]
                for _ in range(4)]
    gate.open.set()
    assert first.finish()[0] == 401 and statuses == [429] * 4 and len(checked) == 1


def test_new_passphrase_ends_existing_sessions(server):
    from forensic_triage.web_auth import hash_passphrase, write_auth_file
    client = clients(server, 1)[0]
    assert client.call("GET", "/api/cases")[0] == 200
    time.sleep(0.02)
    write_auth_file(server.credential.path, hash_passphrase("eine ganz neue passphrase"))
    os.utime(server.credential.path, (time.time() + 5, time.time() + 5))
    status, body, _ = client.call("GET", "/api/cases")
    assert status == 401 and body["auth_state"] == "expired"


def test_reconnect_between_listing_and_snapshot_is_refused(server, monkeypatch):
    """N11: an identical stick without serial number was reconnected after the listing."""
    monkeypatch.setattr(web, "discover_media_devices", lambda: [{**LISTED, "kernel_instance": "b:1"}])
    monkeypatch.setattr(web, "identity_snapshot", lambda _path: {**IDENTITY, "diskseq": "2"})
    monkeypatch.setattr(web, "run_isolated_scan", lambda *a, **k: pytest.fail("worker started"))
    status, body, _ = clients(server, 1)[0].call("POST", "/api/scans", SCAN)
    assert status == 409 and body["fields"] == ["diskseq"]


def test_cancel_route_requires_session_and_csrf(server):
    anonymous = Client(server.server_port)
    assert anonymous.call("POST", "/api/scans/cancel", {"device_path": "/dev/sdx"})[0] == 401
    client = clients(server, 1)[0]
    assert client.call("POST", "/api/scans/cancel", {"device_path": "/dev/sdx"}, csrf=False)[0] == 403


def test_updater_respects_the_activity_lock():
    script = (Path(__file__).resolve().parents[1] / "scripts/update_triagebox.sh").read_text()
    assert 'exec 8>>"$LOCK_DIR/activity.lock"' in script and "flock -w 10 -x 8" in script
    assert script.index("flock -w 10 -x 8") < script.index("CURRENT_ROOT=")
