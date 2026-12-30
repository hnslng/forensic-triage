"""The web service without rights (Alpha 92 AP9): root part of its start, locks, requests to the helper.

The updater runs these tests as root on real devices: they work in private directories only.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import subprocess
import threading
from http import HTTPStatus
from pathlib import Path
from types import SimpleNamespace

import pytest

from forensic_triage import actions, helper_client, privileged, web, web_auth
from forensic_triage import web_prepare as wp

ROOT = Path(__file__).resolve().parents[1]
AS_ROOT = pytest.mark.skipif(os.geteuid() != 0, reason="Eigentümerwechsel nur als root")
FOREIGN = 54321


def tree(root: Path) -> dict[str, tuple[int, int]]:
    return {path.relative_to(root).as_posix(): (path.lstat().st_uid, path.lstat().st_gid) for path in root.rglob("*")}


# ------------------------------------------------------------------ handing data over

@pytest.fixture
def given(monkeypatch):
    """Record what would change hands; works without root."""
    names: list[int] = []
    monkeypatch.setattr(wp.os, "fchown", lambda descriptor, uid, gid: names.append(os.fstat(descriptor).st_ino))
    return names


def test_everything_below_is_handed_over_and_links_are_left_alone(tmp_path, given):
    data, outside = tmp_path / "data", tmp_path / "outside"
    (data / "fall/media").mkdir(parents=True)
    (data / "fall/media/a").write_text("a")
    outside.mkdir()
    (outside / "geheim").write_text("x")
    (data / "link").symlink_to(outside)
    (data / "file-link").symlink_to(outside / "geheim")
    os.link(outside / "geheim", data / "zweiter-name")
    os.mkfifo(data / "fifo")
    assert wp.hand_over(str(data), FOREIGN, FOREIGN, lambda: False) == 4
    expected = [data / "fall/media/a", data / "fall/media", data / "fall", data]
    assert given == [path.stat().st_ino for path in expected]  # contents first, the directory itself last


def test_nothing_is_changed_twice_and_a_rollback_keeps_the_top_directory(tmp_path, given):
    data = tmp_path / "data"
    data.mkdir()
    (data / "a").write_text("a")
    assert wp.hand_over(str(data), os.getuid(), data.stat().st_gid, lambda: False) == 0 and given == []
    with pytest.raises(wp.PrepareError, match="zurückgenommen"):
        wp.hand_over(str(data), FOREIGN, FOREIGN, lambda: True)
    assert data.stat().st_ino not in given


def test_file_system_without_owners_is_no_error(tmp_path, monkeypatch, capsys):
    (tmp_path / "a").write_text("a")

    def refuse(*_args):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(wp.os, "fchown", refuse)
    assert wp.hand_over(str(tmp_path), FOREIGN, FOREIGN, lambda: False) == 0
    assert "Eigentümer nicht änderbar" in capsys.readouterr().out


@pytest.mark.parametrize("path", ["/", "/etc", "/etc/forensic-triage", "/usr/share/x", "/var", "/var/lib", "/run/x", "relativ",
                                  "/var/lib/forensic-triage", "/var/lib/triagebox-jobs/x", "/opt", "/opt/triagebox/release"])
def test_no_part_of_the_system_is_handed_over(path):
    with pytest.raises(wp.PrepareError):
        wp.refuse_system_path(path, "/opt/triagebox/release")


def test_usual_locations_are_accepted(tmp_path):
    for path in ("/opt/triagebox/casefiles", "/var/lib/triagebox-spool", "/mnt/ssd/faelle", str(tmp_path / "x")):
        wp.refuse_system_path(path, "/opt/triagebox-releases/v1")
    (tmp_path / "link").symlink_to("/usr/share")
    with pytest.raises(wp.PrepareError):
        wp.refuse_system_path(str(tmp_path / "link"), "/opt/triagebox-releases/v1")


def test_directories_match_the_defaults_of_the_service():
    assert wp.data_directories({}, "/r") == ["/r/casefiles", "/r/results", "/r/settings", "/var/lib/triagebox-spool"]
    chosen = {"FORENSIC_TRIAGE_CASEFILES_ROOT": "/d/faelle/", "FORENSIC_TRIAGE_RESULTS_ROOT": "/d/faelle",
              "FORENSIC_TRIAGE_OFFLINE_UPDATE_FILE": "/var/lib/forensic-triage/offline-update.tbu"}
    assert wp.data_directories(chosen, "/r") == ["/d/faelle", "/d/faelle/settings", "/var/lib/triagebox-spool"] or \
        wp.data_directories(chosen, "/r") == ["/d/faelle", "/d/settings", "/var/lib/triagebox-spool"]


def test_missing_directories_are_created_with_passage(tmp_path):
    old = os.umask(0o077)
    try:
        wp.make_missing(str(tmp_path / "a/b/c"))
        wp.make_missing(str(tmp_path / "a/b/c"))
    finally:
        os.umask(old)
    assert [stat.S_IMODE((tmp_path / name).stat().st_mode) for name in ("a", "a/b", "a/b/c")] == [0o755, 0o755, 0o750]


# ------------------------------------------------------------------ update in progress, lock, access check

def test_account_mark_is_filled_before_it_is_handed_over(tmp_path, monkeypatch):
    mark, seen = tmp_path / "triagebox-web", []
    monkeypatch.setattr(wp.os, "fchown", lambda _fd, uid, gid: seen.append((uid, gid, os.listdir(mark))))
    for _ in range(2):  # every start repeats it
        wp.keep_account(FOREIGN, FOREIGN + 1, str(mark))
    assert seen == [(FOREIGN, FOREIGN + 1, ["LIESMICH"])] * 2
    assert (mark / "LIESMICH").read_text() == wp.MARK_TEXT and stat.S_IMODE(mark.stat().st_mode) == 0o700


def test_account_is_secured_before_any_data_changes_hands(tmp_path, monkeypatch):
    order = []
    monkeypatch.setattr(wp.pwd, "getpwnam", lambda _name: SimpleNamespace(pw_uid=FOREIGN, pw_gid=FOREIGN))
    monkeypatch.setattr(wp, "rolling_back", lambda _release: False)
    monkeypatch.setattr(wp, "refuse_system_path", lambda *_a: None)
    monkeypatch.setattr(wp, "make_missing", lambda _path: None)
    monkeypatch.setattr(wp, "open_way", lambda *_a: None)
    monkeypatch.setattr(wp, "keep_account", lambda uid, gid: order.append(("mark", uid, gid)))

    def give(*_args):
        order.append("data")
        raise wp.PrepareError("genug")

    monkeypatch.setattr(wp, "hand_over", give)
    with pytest.raises(wp.PrepareError, match="genug"):
        wp.prepare({"FORENSIC_TRIAGE_CASEFILES_ROOT": str(tmp_path / "x/casefiles")}, "/opt/x")
    assert order == [("mark", FOREIGN, FOREIGN), "data"]


def test_rollback_is_recognised(tmp_path):
    journal = tmp_path / "journal.json"
    assert wp.rolling_back("/r/new", str(journal)) is False
    going_back = json.dumps({"state": "rolling_back", "paths": {"runtime_link": "/r/current"},
                             "entries": {"/r/current": {"target": "/r/old"}}})
    for text, expected in (('{"state": "switching"}', False), (going_back, True), ('{"state": "rolling_back"}', True),
                           ("{", True), ("[]", True)):
        journal.write_text(text)
        assert wp.rolling_back("/r/new", str(journal)) is expected, text
    journal.write_text(going_back)
    assert wp.rolling_back("/r/old", str(journal)) is False  # the release that is being restored must start


def test_state_names_match_the_updater():
    source = (ROOT / "src/forensic_triage/update_transaction.py").read_text()
    assert set(re.findall(r'_save\(journal, "(roll[a-z_]*)"\)', source)) == {"rolling_back", "rollback_failed"}
    assert 'journal["entries"].get(paths["runtime_link"], {}).get("target"' in source


def test_activity_lock_is_open_for_reading_only(tmp_path):
    directory = tmp_path / "locks"
    for _ in range(2):
        wp.prepare_lock(str(directory), os.getgid())
    assert stat.S_IMODE(directory.stat().st_mode) == 0o711
    assert stat.S_IMODE((directory / "activity.lock").stat().st_mode) == 0o640
    (directory / "activity.lock").unlink()
    (directory / "activity.lock").symlink_to(tmp_path / "victim")
    with pytest.raises(OSError):
        wp.prepare_lock(str(directory), os.getgid())
    assert not (tmp_path / "victim").exists()


def test_access_problem_names_the_place(tmp_path):
    assert wp.access_problem([str(tmp_path)], [__file__]) == "" and list(tmp_path.iterdir()) == []
    assert str(tmp_path / "fehlt") in wp.access_problem([str(tmp_path / "fehlt")], [])
    assert "nicht lesen" in wp.access_problem([], [str(tmp_path / "fehlt")])


def test_automount_rule_covers_usb_disks_and_failure_is_no_obstacle(tmp_path):
    commands = []
    rule = tmp_path / "rules.d/70.rules"
    wp.keep_automounters_away(str(rule), run=lambda command, **_kw: commands.append(command))
    assert 'SUBSYSTEMS=="usb"' in rule.read_text() and 'UDISKS_IGNORE}="1"' in rule.read_text()
    assert [command[:2] for command in commands] == [["udevadm", "control"], ["udevadm", "trigger"]]
    (tmp_path / "file").write_text("")
    wp.keep_automounters_away(str(tmp_path / "file/x.rules"), run=lambda *_a, **_k: None)


@AS_ROOT
def test_as_root_owner_verifier_and_real_access(tmp_path):
    tmp_path.chmod(0o755)
    for parent in tmp_path.parents:
        if parent != Path("/tmp") and parent != Path("/") and parent.stat().st_uid == 0 and "pytest" in str(parent):
            parent.chmod(0o755)
    data = tmp_path / "zu/data"
    (data / "fall").mkdir(parents=True)
    (data / "fall/a").write_text("a")
    (tmp_path / "zu").chmod(0o700)
    data.chmod(0o750)
    assert wp.check_as(FOREIGN, FOREIGN, [FOREIGN], [str(data)], []) != ""
    wp.hand_over(str(data), FOREIGN, FOREIGN, lambda: False)
    assert set(tree(data).values()) == {(FOREIGN, FOREIGN)} and data.stat().st_uid == FOREIGN
    problem = wp.check_as(FOREIGN, FOREIGN, [FOREIGN], [str(data)], [])
    assert str(tmp_path / "zu") in problem  # the closed directory above is named
    auth = tmp_path / "etc/web-auth.json"
    auth.parent.mkdir(mode=0o750)
    wp.allow_verifier(str(auth), FOREIGN)  # not set up yet
    auth.write_text("{}")
    auth.chmod(0o600)
    (auth.parent / "triage.env").write_text("x")
    (auth.parent / "triage.env").chmod(0o600)
    wp.allow_verifier(str(auth), FOREIGN)
    assert (auth.stat().st_uid, auth.stat().st_gid, stat.S_IMODE(auth.stat().st_mode)) == (0, FOREIGN, 0o640)
    assert wp.check_as(FOREIGN, FOREIGN, [FOREIGN], [], [str(auth)]) == ""
    assert wp.check_as(FOREIGN, FOREIGN, [FOREIGN], [], [str(auth.parent / "triage.env")]) != ""
    assert wp.check_as(FOREIGN, FOREIGN, [FOREIGN], [str(auth.parent)], []) != ""
    assert os.geteuid() == 0


# ------------------------------------------------------------------ service side

@pytest.fixture
def helper(monkeypatch):
    """Installed service: requests go to a recorder instead of the socket."""
    calls: list[tuple[str, dict]] = []
    answers: dict[str, object] = {"update_state": {"status": "STATE=current\n", "pending": False,
                                                   "jobs": {"check": False, "install": False, "offline": False}}}

    def ask(_path, command, *, descriptor=None, seconds=0, **fields):
        calls.append((command, fields))
        answer = answers.get(command, {})
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(helper_client, "ask", ask)
    monkeypatch.setattr(helper_client, "_STATE", {})
    monkeypatch.setenv("FORENSIC_TRIAGE_HELPER_SOCKET", "/run/triagebox-helper.sock")
    monkeypatch.setattr(helper_client, "medium", lambda device: {"device": Path(device).name, "diskseq": 7, "size": 0})

    def never(*args, **_kw):
        raise AssertionError(f"eigener Prozess: {args}")
    monkeypatch.setattr(privileged, "run_command", never)
    monkeypatch.setattr(privileged.subprocess, "run", never)
    return SimpleNamespace(calls=calls, answers=answers)


def test_actions_are_requested_and_never_done_here(helper):
    privileged.flush_buffers()
    privileged.eject("/dev/sdb")
    privileged.settle_devices()
    privileged.schedule_power_action("reboot")
    privileged.start_update_unit("install")
    assert helper.calls == [("eject", {"device": "sdb", "diskseq": 7, "size": 0}), ("power", {"action": "reboot"}),
                            ("update", {"action": "install"})]
    for command, call in (("eject", lambda: privileged.eject("/dev/sdb")),
                          ("power", lambda: privileged.schedule_power_action("poweroff")),
                          ("update", lambda: privileged.start_update_unit("check"))):
        helper.answers[command] = helper_client.HelperError("E_UNAVAILABLE")
        with pytest.raises(OSError):
            call()


def test_refusals_of_the_helper_are_conflicts():
    for code, expected in (("E_LOCKED", HTTPStatus.CONFLICT), ("E_BUSY", HTTPStatus.CONFLICT),
                           ("E_UNAVAILABLE", HTTPStatus.SERVICE_UNAVAILABLE)):
        assert web.refusal_status(helper_client.HelperError(code)) == expected


def test_guard_is_reserved_in_memory_and_written_by_the_helper_only(helper, tmp_path, monkeypatch):
    monkeypatch.setattr(web, "OWNED_GUARDS", set())
    monkeypatch.setenv("FORENSIC_TRIAGE_OWN_LOCK_DIR", str(tmp_path / "own"))
    server = SimpleNamespace(update_guard_file=tmp_path / "run/guard")
    wp.prepare_lock(str(tmp_path / "run/forensic-triage-locks"), os.getgid())
    monkeypatch.setattr(web, "active_case_session", lambda: None)
    assert web.claim_update_guard(server) == ""
    assert not server.update_guard_file.exists() and web.update_guard_active(server)
    assert "BEREITS" in web.claim_update_guard(server)
    web.give_up_update_guard(server)
    web.OWNED_GUARDS.clear()
    assert not web.update_guard_active(server)
    # A guard file of the helper: its age decides first, then the helper.
    server.update_guard_file.write_text("")
    assert web.update_guard_active(server)
    os.utime(server.update_guard_file, (1, 1))
    assert not web.update_guard_active(server) and server.update_guard_file.exists()
    helper.answers["update_state"] = helper_client.HelperError("E_UNAVAILABLE")
    assert web.update_guard_active(server)


def test_without_an_answer_every_update_counts_as_running(helper):
    assert web.update_job_states() == {"check": False, "install": False, "offline": False}
    helper.answers["update_state"] = helper_client.HelperError("E_UNAVAILABLE")
    assert all(web.update_job_states().values()) and set(web.update_job_states()) > {"check", "install", "offline"}
    assert helper_client.last_update_state("/run/triagebox-helper.sock")["status"] == "STATE=current\n"  # display only


def test_own_locks_and_the_shared_activity_lock(tmp_path, monkeypatch):
    shared, own = tmp_path / "shared", tmp_path / "own/locks"
    monkeypatch.setenv("FORENSIC_TRIAGE_OWN_LOCK_DIR", str(own))
    with actions.HeldLocks(shared) as locks:
        assert not locks.acquire(actions.ACTIVITY_LOCK, shared=True)  # never created here
    assert not shared.exists()
    wp.prepare_lock(str(shared), os.getgid())
    with actions.HeldLocks(shared) as locks:
        assert locks.acquire(actions.ACTIVITY_LOCK, shared=True)
        assert locks.acquire(actions.device_lock_name("/dev/sdb"), shared=False)
        assert fcntl.fcntl(locks.descriptors[0], fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
        with open(shared / "activity.lock", "a") as updater, pytest.raises(OSError):
            fcntl.flock(updater, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with actions.HeldLocks(shared) as other:
            assert not other.acquire(actions.device_lock_name("/dev/sdb"), shared=True)
    assert [path.name for path in shared.iterdir()] == ["activity.lock"] and len(list(own.iterdir())) == 1


def test_client_reads_state_with_short_patience_and_rejects_nonsense(monkeypatch):
    seen = []

    def ask(_path, command, *, seconds, **_fields):
        seen.append((command, seconds))
        return {"status": 5, "jobs": "x"}
    monkeypatch.setattr(helper_client, "ask", ask)
    monkeypatch.setattr(helper_client, "_STATE", {})
    assert helper_client.update_state("/s") == {"status": "5", "pending": True, "jobs": {}}
    assert seen == [("update_state", helper_client.STATE_SECONDS)] and helper_client.STATE_SECONDS <= 3
    helper_client.update_state("/s", max_age=60)
    assert len(seen) == 1


def test_worker_needs_no_namespace_without_root(monkeypatch):
    monkeypatch.setattr(privileged.os, "geteuid", lambda: 1000)
    assert not any("unshare" in part for part in privileged.scan_worker_command(["python"]))


def test_throttling_is_read_from_the_kernel_first(tmp_path, monkeypatch):
    path = tmp_path / "get_throttled"
    path.write_text("50005\n")
    monkeypatch.setattr(privileged, "THROTTLED", path)
    assert "throttled=0x50005" in str(privileged.power_supply_status())


def test_verifier_stays_closed_without_the_service_group(tmp_path, monkeypatch):
    monkeypatch.setattr(web_auth, "SERVICE_GROUP", "triagebox-gibt-es-nicht")
    web_auth.write_auth_file(tmp_path / "auth.json", {"x": 1})
    assert stat.S_IMODE((tmp_path / "auth.json").stat().st_mode) == 0o600


# ------------------------------------------------------------------ installation

def test_service_never_runs_as_root_with_the_helper(helper, monkeypatch):
    source = (ROOT / "src/forensic_triage/web.py").read_text()
    assert "Der Webdienst läuft nie als root" in source
    unit = (ROOT / "deploy/forensic-triage-web.service.in").read_text()
    assert "\nExecStartPre=+/usr/bin/python3 -I @RUNTIME_ROOT@/src/forensic_triage/web_prepare.py\n" in unit
    assert f"\nExecStopPost=-+/usr/bin/rm -f {wp.UDEV_RULE}\n" in unit


def test_users_exist_before_the_units_that_name_them():
    for name in ("0002-mobile-service", "0003-scan-service"):
        steps = json.loads((ROOT / f"deploy/migrations/{name}.json").read_text())["steps"]
        user = next(i for i, step in enumerate(steps) if step["op"] == "ensure_user" and step["name"] == wp.USER)
        assert user < next(i for i, step in enumerate(steps) if step["op"] == "install_unit")


def test_manual_return_switches_the_service_files_too():
    script = ROOT / "scripts/return_to_previous.sh"
    assert subprocess.run(["bash", "-n", str(script)]).returncode == 0 and os.access(script, os.X_OK)
    text = script.read_text()
    assert "forensic-triage-web.service" in text and "flock -n -x 8" in text and "daemon-reload" in text


def test_preparation_uses_the_standard_library_only():
    source = (ROOT / "src/forensic_triage/web_prepare.py").read_text()
    assert set(re.findall(r"^\s*(?:import|from) (\w+)", source, re.M)) <= {
        "__future__", "os", "pwd", "stat", "subprocess", "sys", "typing", "safe_paths", "json"}
