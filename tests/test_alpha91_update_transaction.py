"""Alpha 91 AP4: an interrupted update ends completely in the old or completely in the new state."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from forensic_triage import release_trust, web
from forensic_triage import update_transaction as ut

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = "/var/lib/forensic-triage"
STATE = f"{PRIVATE}/system-migrations.json"
STATUS = f"{PRIVATE}/update-status.env"
LINK = "/opt/triagebox-current"
OLD, NEW = "/opt/triagebox-releases/old", "/opt/triagebox-releases/new"


class PowerLoss(BaseException):
    """Not an Exception: no handler of the code under test may swallow it."""


class FakeSystem(ut.System):
    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.calls: list[tuple[str, ...]] = []
        self.answer = True

    def run(self, *command, timeout=90):
        self.calls.append(command)
        if command[0] in {"userdel", "groupdel"}:
            path = self.path("/etc/passwd" if command[0] == "userdel" else "/etc/group")
            lines = [line for line in path.read_text().splitlines() if not line.startswith(command[1] + ":")]
            path.write_text("\n".join(lines) + "\n")
        output = "4711\n" if "MainPID" in command else ""
        return subprocess.CompletedProcess(command, 0, output, "")

    def sync(self):
        pass

    def answers(self, port):
        return self.answer


def put(root: Path, absolute: str, text: str, mode: int = 0o644) -> None:
    path = root / absolute.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


@pytest.fixture
def device(tmp_path):
    return make_device(tmp_path / "device")


def make_device(root: Path) -> FakeSystem:
    for name in ("web.service", "update@.service", "update-check.timer"):
        put(root, f"{ut.UNITS}/forensic-triage-{name}", f"old {name}")
    put(root, f"{ut.UNITS}/other.service", "foreign")
    put(root, "/etc/nginx/sites-available/forensic-triage", "old nginx")
    put(root, "/etc/systemd/journald.conf.d/forensic-triage.conf", "old journald")
    put(root, "/etc/forensic-triage/triage.env", "A=1", 0o600)
    put(root, "/etc/forensic-triage/offline-update-allowed-signers", "old key")
    put(root, "/etc/forensic-triage/web-auth.json", "hash", 0o600)
    put(root, STATE, json.dumps({"format": "triagebox-system-migrations-v1", "system_generation": 1,
                                 "migrations": {}, "events": []}), 0o640)
    put(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n")
    put(root, "/etc/group", "root:x:0:\n")
    put(root, f"{NEW}/deploy/release-policy.json", json.dumps({"migrations": ["0001-demo"]}))
    put(root, f"{NEW}/deploy/migrations/0001-demo.json", json.dumps({"steps": [{"op": "ensure_group"}]}))
    (root / OLD.lstrip("/")).mkdir(parents=True)
    (root / "opt/settings").mkdir()
    (root / "var/lib/triagebox-spool").mkdir(mode=0o700)
    (root / LINK.lstrip("/")).symlink_to(OLD)
    (root / "etc/nginx/sites-enabled").mkdir()
    (root / "etc/nginx/sites-enabled/forensic-triage").symlink_to("/etc/nginx/sites-available/forensic-triage")
    (root / "proc/4711").mkdir(parents=True)
    return FakeSystem(root)


PATHS = {
    "candidate": NEW, "runtime_link": LINK, "config": "/etc/forensic-triage", "migration_state": STATE,
    "status": STATUS, "target_version": "0.2.0a900", "credentials": ["/etc/forensic-triage/web-auth.json"],
    "directories": ["/opt/settings", "/var/lib/triagebox-spool"], "web_port": 8787, "health_seconds": 0,
    "files": ["/etc/nginx/sites-available/forensic-triage", "/etc/nginx/sites-enabled/forensic-triage",
              "/etc/systemd/journald.conf.d/forensic-triage.conf", "/etc/forensic-triage/offline-update-allowed-signers",
              STATE, LINK, f"{LINK}.previous", f"{LINK}.next"],
}


def transaction(system: FakeSystem) -> ut.Transaction:
    return ut.Transaction(PRIVATE, system, log=lambda _m: None, sleep=lambda _s: None)


def begin(system: FakeSystem) -> None:
    transaction(system).begin(PATHS, "v0.2.0-alpha.900", "0.2.0a90", b"# recovery script\n")


def change_system(system: FakeSystem) -> None:
    """What migrations and deployment templates do, including objects of its own."""
    system.path("/etc/group").write_text(system.path("/etc/group").read_text() + "triagebox-demo:x:990:\n")
    system.path("/etc/passwd").write_text(system.path("/etc/passwd").read_text() + "triagebox-demo:x:990:990::/:/x\n")
    os.makedirs(system.path("/var/lib/triagebox-demo"), exist_ok=True)
    system.write("/etc/forensic-triage/demo.conf", b"DEMO=1", 0o644)
    system.write(f"{ut.UNITS}/triagebox-helper.service", b"helper", 0o644)
    system.make_directory(f"{ut.UNITS}/triagebox-helper.service.d", 0o755)
    system.write(f"{ut.UNITS}/triagebox-helper.service.d/x.conf", b"x", 0o644)
    system.link(f"{ut.UNITS}/multi-user.target.wants/triagebox-helper.service", f"{ut.UNITS}/triagebox-helper.service")
    system.make_directory(f"{PRIVATE}/migration-backups", 0o700)
    system.make_directory(f"{PRIVATE}/migration-backups/0001-demo", 0o700)
    system.write(f"{PRIVATE}/migration-backups/0001-demo/abc", b"backup", 0o600)
    state = json.loads(system.path(STATE).read_text())
    state["migrations"]["0001-demo"] = {"state": "succeeded"}
    system.write(STATE, json.dumps(state).encode(), 0o640)
    for name in ("web.service", "update@.service", "update-check.timer"):
        system.write(f"{ut.UNITS}/forensic-triage-{name}", f"new {name}".encode(), 0o600)
    system.write("/etc/nginx/sites-available/forensic-triage", b"new nginx", 0o644)
    system.write("/etc/systemd/journald.conf.d/forensic-triage.conf", b"new journald", 0o644)
    system.write("/etc/forensic-triage/offline-update-allowed-signers", b"new key", 0o644)
    os.chmod(system.path("/var/lib/triagebox-spool"), 0o755)


def update(system: FakeSystem) -> None:
    begin(system)
    change_system(system)
    transaction(system).mark("switching")
    system.link(LINK, NEW)
    transaction(system).commit()


def picture(system: FakeSystem, status: bool = False) -> dict[str, tuple]:
    """Every file, link and directory of the device; without recovery unit, log times and status."""
    found = {}
    for directory, directories, files in os.walk(system.root):
        for name in [*directories, *files]:
            path = Path(directory) / name
            relative = "/" + str(path.relative_to(system.root))
            if "triagebox-update-recovery" in relative or relative in {STATUS, f"{PRIVATE}/recovery", ut.LOCK_FILE, "/run"} \
                    or relative in {f"{ut.UNITS}/multi-user.target.wants", f"{ut.UNITS}/{ut.WEB_UNIT}.requires",
                                    f"{PRIVATE}/migration-backups"}:
                continue
            if relative.startswith("/proc"):
                continue
            info = os.lstat(path)
            content: object = None
            if path.is_symlink():
                content = os.readlink(path)
            elif path.is_file():
                content = path.read_text(errors="replace")
                if relative == STATE:
                    content = json.dumps({**json.loads(content), "events": []}, sort_keys=True)
            found[relative] = (info.st_mode if not path.is_symlink() else "link", repr(content))
    return found


def status(system: FakeSystem) -> dict[str, str]:
    import shlex
    return dict(shlex.split(line)[0].split("=", 1) for line in system.path(STATUS).read_text().splitlines())


@pytest.fixture
def references(tmp_path):
    old = make_device(tmp_path / "ref-old")
    new = make_device(tmp_path / "ref-new")
    update(new)
    return picture(old), picture(new)


# ------------------------------------------------------------------ plain runs

def test_successful_update_ends_in_the_new_state(device, references):
    update(device)
    assert picture(device) == references[1]
    assert os.readlink(device.path(LINK)) == NEW and os.readlink(device.path(f"{LINK}.previous")) == OLD
    assert status(device)["STATE"] == "installed" and status(device)["CURRENT_VERSION"] == "0.2.0a900"
    assert device.lstat(f"{PRIVATE}/update-transaction") is None


@pytest.mark.parametrize("live", [True, False])
def test_rollback_restores_files_links_modes_accounts_and_history(device, references, live):
    begin(device)
    change_system(device)
    transaction(device).mark("switching")
    device.link(LINK, NEW)
    (device.root / "proc/4711/cwd").symlink_to(OLD)
    assert transaction(device).recover(live=live, status=STATUS, reason="NEUE VERSION KONNTE NICHT STARTEN") == 0
    assert picture(device) == references[0]
    assert "NEUE VERSION KONNTE NICHT STARTEN — VORVERSION WIEDERHERGESTELLT" in status(device)["MESSAGE"]
    assert "0.2.0-alpha.900" in json.loads(device.path(STATE).read_text())["events"][-1]["message"]
    assert ("systemctl", "stop", "triagebox-helper.service") in device.calls
    started = [call for call in device.calls if ut.WEB_UNIT in call and call[1] in {"start", "restart"}]
    assert started and all(("--no-block" in call) == (not live) for call in started)


def test_prepared_but_unused_runtime_link_is_removed(device, references):
    begin(device)  # found by the interruption sweep in DEV: power loss between "ln -s" and "mv"
    device.link(f"{LINK}.next", NEW)
    settle(device)
    assert device.lstat(f"{LINK}.next") is None and picture(device) == references[0]


def test_cut_off_writes_of_the_migration_runner_are_removed(device, references, monkeypatch):
    from forensic_triage import system_migrations as sm

    begin(device)  # found in DEV: power loss while the migration history was being written
    for write in (lambda: sm.save_state(device.path(STATE), {"events": []}),
                  lambda: sm.SystemOps(device.root).write_file(f"{ut.UNITS}/triagebox-x.service", b"x", 0o644)):
        with monkeypatch.context() as patch:
            patch.setattr(os, "replace", lambda *_a: (_ for _ in ()).throw(PowerLoss()))
            patch.setattr(os, "unlink", lambda *_a, **_k: None)
            with pytest.raises(PowerLoss):
                write()
    left = [p for p in device.root.rglob(".*") if ".system-migrations." in p.name or ".triagebox-migration." in p.name]
    assert len(left) == 2
    settle(device)
    assert picture(device) == references[0]


def test_updater_saves_every_link_it_creates(device, monkeypatch):
    seen = {}
    monkeypatch.setattr(ut.Transaction, "begin", lambda _self, paths, *_rest: seen.update(paths))
    arguments = ["--private", PRIVATE, "begin", "--target", "t", "--target-version", "1", "--previous-version", "0",
                 "--web-port", "1"]
    for name, value in (("candidate", NEW), ("runtime-link", LINK), ("config", "/etc/forensic-triage"),
                        ("signers", "/etc/x"), ("migration-state", STATE), ("status", STATUS)):
        arguments += [f"--{name}", value]
    assert ut.main(arguments, device) == 0
    assert {LINK, f"{LINK}.previous", f"{LINK}.next"} <= set(seen["files"])


def test_new_directory_with_data_and_its_account_stay(device):
    begin(device)
    change_system(device)
    data = device.path("/var/lib/triagebox-demo")
    (data / "daten").write_text("x")
    number = os.stat(data).st_uid
    device.path("/etc/passwd").write_text(f"triagebox-demo:x:{number}:990::/:/x\n")
    run = transaction(device)
    assert run.recover(live=False, status=STATUS) == 0
    assert (data / "daten").read_text() == "x" and "triagebox-demo" in device.path("/etc/passwd").read_text()
    assert any("enthält Daten" in note for note in run.notes)


def test_account_of_the_web_service_survives_a_rollback_but_unused_ones_do_not(device, monkeypatch):
    """Case files may already belong to it; its number must not become free (Alpha 92 AP9)."""
    from forensic_triage import web_prepare as wp

    begin(device)
    monkeypatch.setattr(wp.os, "fchown", lambda *_a: None)
    mark = device.path(wp.ACCOUNT_MARK)
    wp.keep_account(1, 1, str(mark))
    uid, gid = mark.stat().st_uid, mark.stat().st_gid
    device.path("/etc/passwd").write_text(f"root:x:0:0::/:/x\ntriagebox-web:x:{uid}:{gid}::/:/x\ntriagebox-scan:x:54322:54322::/:/x\n")
    device.path("/etc/group").write_text(f"root:x:0:\ntriagebox-web:x:{gid}:\ntriagebox-scan:x:54322:\n")
    assert transaction(device).recover(live=False, status=STATUS) == 0
    for name in ("passwd", "group"):
        text = device.path(f"/etc/{name}").read_text()
        assert "triagebox-web:" in text and "triagebox-scan" not in text


def test_new_passphrase_survives_a_rollback(device):
    begin(device)
    device.write("/etc/forensic-triage/web-auth.json", b"new hash", 0o600)
    assert transaction(device).recover(live=False, status=STATUS) == 0
    assert device.path("/etc/forensic-triage/web-auth.json").read_text() == "new hash"
    assert b"hash" not in b"".join(p.read_bytes() for p in device.path(PRIVATE).rglob("*") if p.is_file()
                                   and "recovery" not in str(p))


def test_foreign_units_are_never_touched(device):
    begin(device)
    device.write(f"{ut.UNITS}/other.service", b"operator edit", 0o644)
    assert transaction(device).recover(live=False, status=STATUS) == 0
    assert device.path(f"{ut.UNITS}/other.service").read_text() == "operator edit"


# ------------------------------------------------------------------ interruption at every operation

OPERATIONS = ("replace", "rename", "unlink", "mkdir", "rmdir", "symlink", "chmod", "fchmod", "chown", "fsync")


def interrupt_after(monkeypatch, count: int):
    """Cut the power before the (count+1)-th change of the file system."""
    done = {"n": 0, "names": []}
    originals = {name: getattr(os, name) for name in OPERATIONS}

    def wrap(name):
        def call(*args, **kwargs):
            if done["n"] >= count:
                raise PowerLoss(name)
            done["n"] += 1
            return originals[name](*args, **kwargs)
        return call
    for name in OPERATIONS:
        monkeypatch.setattr(os, name, wrap(name))
    # The dead process cannot clean up either: Path.unlink and shutil use these functions, too.
    return done


def count_operations(monkeypatch, action) -> int:
    with monkeypatch.context() as patch:
        done = interrupt_after(patch, 10 ** 9)
        action()
        return done["n"]


def settle(system: FakeSystem) -> None:
    """Boot: the recovery unit runs before the web service."""
    assert transaction(system).recover(live=False, status=STATUS) == 0


def test_every_interruption_of_the_update_is_resolved_at_boot(tmp_path, monkeypatch, references):
    counted = make_device(tmp_path / "count")
    total = count_operations(monkeypatch, lambda: update(counted))
    print("Unterbrechungspunkte:", total)
    assert total > 60
    outcomes = []
    for point in range(total):
        system = make_device(tmp_path / f"run{point}")
        with monkeypatch.context() as patch:
            interrupt_after(patch, point)
            with pytest.raises(PowerLoss):
                update(system)
        settle(system)
        after = picture(system)
        assert after in references, f"gemischter Zustand nach Abbruch vor Operation {point}"
        outcomes.append(after == references[1])
        assert system.lstat(f"{PRIVATE}/update-transaction") is None
        update_possible = transaction(system).load() is None
        assert update_possible
        shutil.rmtree(system.root)
    # Exactly one point in time decides: first always old, afterwards always new.
    assert outcomes == sorted(outcomes) and True in outcomes and False in outcomes


@pytest.mark.parametrize("part", range(4))
def test_interrupted_recovery_can_be_repeated(tmp_path, monkeypatch, references, part):
    def prepared(name: str) -> FakeSystem:
        system = make_device(tmp_path / name)
        begin(system)
        change_system(system)
        transaction(system).mark("switching")
        system.link(LINK, NEW)
        return system

    first = prepared("count")
    total = count_operations(monkeypatch, lambda: settle(first))
    assert total > 40
    for point in range(part, total, 4):
        system = prepared(f"run{point}")
        for _attempt in range(2):  # the power fails twice at the same place
            with monkeypatch.context() as patch:
                interrupt_after(patch, point)
                try:
                    settle(system)
                except PowerLoss:
                    pass
        settle(system)
        assert picture(system) == references[0], f"Abbruch der Wiederherstellung vor Operation {point}"
        shutil.rmtree(system.root)


@pytest.mark.parametrize("raw", ["", "MESSAGE='X'\n"])
def test_status_lost_in_a_power_cut_is_reported_as_interrupted(device, raw):
    put(device.root, STATUS, raw)
    settle(device)
    assert status(device)["STATE"] == "error" and "UNVERÄNDERT" in status(device)["MESSAGE"]


def test_updater_forces_its_status_to_disk():
    script = (Path(__file__).resolve().parents[1] / "scripts/update_triagebox.sh").read_text(encoding="utf-8")
    body = script.split("write_status() {", 1)[1].split("\n}\n", 1)[0]
    assert body.index('sync "${STATE_FILE}.new"') < body.index("mv -f") < body.index('sync "$(dirname "$STATE_FILE")"')


def test_interrupted_preparation_does_not_stay_installing(device):
    put(device.root, STATUS, "STATE=installing\nMESSAGE='WIRD VORBEREITET'\nAVAILABLE_VERSION=v1\nCURRENT_VERSION=0.2.0a90\n")
    put(device.root, f"{PRIVATE}/update-work.123/offline-update.tbu", "rest")
    settle(device)
    assert status(device)["STATE"] == "error" and "UNVERÄNDERT" in status(device)["MESSAGE"]
    assert device.lstat(f"{PRIVATE}/update-work.123") is None
    put(device.root, STATUS, "STATE=available\nMESSAGE=x\n")
    settle(device)
    assert status(device)["STATE"] == "available"


# ------------------------------------------------------------------ refusals

def test_damaged_saved_file_is_reported_and_not_installed(device):
    begin(device)
    change_system(device)
    saved = next(device.path(f"{PRIVATE}/update-transaction/saved").iterdir())
    for path in device.path(f"{PRIVATE}/update-transaction/saved").iterdir():
        path.write_text("beschädigt")
    assert saved.exists()
    assert transaction(device).recover(live=True, status=STATUS) == 1
    assert "EINGRIFF AM GERÄT" in status(device)["MESSAGE"]
    assert ("systemctl", "stop", ut.WEB_UNIT) in device.calls
    assert transaction(device).load()["state"] == "rollback_failed"
    assert not any("beschädigt" in p.read_text() for p in device.path(ut.UNITS).glob("*.service"))
    with pytest.raises(ut.TransactionError):
        begin(device)


@pytest.mark.parametrize("raw", ["", "{", "[]", '{"format": "other"}'])
def test_unreadable_journal_blocks_instead_of_guessing(device, raw):
    put(device.root, f"{PRIVATE}/update-transaction/journal.json", raw)
    with pytest.raises(ut.TransactionError):
        transaction(device).recover(live=False, status=STATUS)


def test_migration_beyond_the_saved_state_is_not_rolled_back(device):
    put(device.root, f"{NEW}/deploy/migrations/0001-demo.json", json.dumps({"steps": [{"op": "change_owner"}]}))
    begin(device)
    assert transaction(device).load()["uncovered"] == ["0001-demo"]
    # not started yet: rollback is still possible
    assert transaction(device).recover(live=False, status=STATUS) == 0
    begin(device)
    state = json.loads(device.path(STATE).read_text())
    state["migrations"]["0001-demo"] = {"state": "running"}
    device.write(STATE, json.dumps(state).encode(), 0o640)
    assert transaction(device).recover(live=False, status=STATUS) == 1


def test_states_can_only_follow_each_other(device):
    with pytest.raises(ut.TransactionError):
        transaction(device).mark("switching")
    begin(device)
    with pytest.raises(ut.TransactionError):
        transaction(device).commit()
    with pytest.raises(ut.TransactionError):
        begin(device)


def test_recovery_leaves_a_running_updater_alone(device, capsys):
    begin(device)
    (device.root / "run").mkdir()
    held = ut._lock(device)
    assert held is not None
    try:
        assert ut.main(["--private", PRIVATE, "recover", "--boot"], device) == 0
        assert transaction(device).load()["state"] == "prepared"
    finally:
        os.close(held)
    assert ut.main(["--private", PRIVATE, "recover", "--boot"], device) == 0
    assert transaction(device).load() is None


# ------------------------------------------------------------------ health

def test_health_requires_the_expected_release_an_answer_and_all_units(device):
    run = transaction(device)
    (device.root / "proc/4711/cwd").symlink_to(NEW)
    assert run.healthy(1, 5, NEW) is True
    assert run.healthy(1, 0.05, OLD) is False        # another release answers
    device.answer = False
    assert run.healthy(1, 0.05, NEW) is False
    device.answer = True
    original = device.run
    device.run = lambda *c, **k: (subprocess.CompletedProcess(c, 3, "", "") if "triagebox-helper.socket" in c
                                  else original(*c, **k))
    assert run.healthy(1, 0.05, NEW, ["triagebox-helper.socket"]) is False


@pytest.mark.parametrize("units", ["x", ["ssh.service"], ["triagebox-helper.timer"], [1], ["triagebox-a.service"] * 21])
def test_policy_accepts_only_own_units_for_the_health_check(units):
    policy = json.loads((ROOT / "deploy/release-policy.json").read_text())
    release_trust.load_policy(json.dumps({**policy, "health_units": ["triagebox-helper.socket"]}).encode())
    with pytest.raises(release_trust.ReleaseTrustError):
        release_trust.load_policy(json.dumps({**policy, "health_units": units}).encode())


@pytest.mark.parametrize("live", [True, False])
def test_rollback_stops_units_that_the_update_switched_on(device, live):
    """The prepared helper of Alpha 91 is off; a failed update to Alpha 92 must leave it off."""
    for name in ("triagebox-helper.service", "triagebox-helper.socket", "triagebox-other.service"):
        put(device.root, f"{ut.UNITS}/{name}", "old")
    original, active = device.run, {"triagebox-other.service", ut.WEB_UNIT, "nginx.service"}
    device.run = lambda *c, **k: (subprocess.CompletedProcess(c, 3, "", "") if "is-active" in c and c[-1] not in active
                                  else original(*c, **k))
    begin(device)
    assert transaction(device).load()["active_units"] == ["triagebox-other.service"]
    device.link(f"{ut.UNITS}/multi-user.target.wants/triagebox-helper.socket", f"{ut.UNITS}/triagebox-helper.socket")
    transaction(device).mark("switching")
    device.calls.clear()
    (device.root / "proc/4711/cwd").symlink_to(OLD)
    assert transaction(device).recover(live=live, status=STATUS, reason="x") == 0
    stops = [call for call in device.calls if call[1] == "stop"]
    assert [call[-1] for call in stops] == ["triagebox-helper.socket", "triagebox-helper.service"]
    assert all(("--no-block" in call) == (not live) for call in stops)
    assert device.lstat(f"{ut.UNITS}/multi-user.target.wants/triagebox-helper.socket") is None


def test_every_migration_step_can_be_undone_by_the_updater():
    from forensic_triage.system_migrations import OPERATIONS
    assert set(OPERATIONS) == ut.COVERED_OPERATIONS


# ------------------------------------------------------------------ integration of the scripts

def test_module_is_self_contained_and_runs_isolated():
    source = (ROOT / "src/forensic_triage/update_transaction.py").read_text()
    assert "from ." not in source and "forensic_triage import" not in source
    done = subprocess.run([sys.executable, "-I", str(ROOT / "src/forensic_triage/update_transaction.py"), "--help"],
                          capture_output=True, text=True, check=True)
    assert "mark-switching" in done.stdout


def test_every_change_of_the_updater_lies_inside_the_transaction():
    script = (ROOT / "scripts/update_triagebox.sh").read_text()
    start = script.index('"${TRANSACTION[@]}" begin')
    switching, end = script.index("mark-switching"), script.index('"${TRANSACTION[@]}" commit')
    for change in ("system_migrations --state \"$MIGRATION_STATE\" apply", "install -o root", "systemctl daemon-reload"):
        assert start < script.index(change) and script.rindex(change) < switching
    assert script.index("recover --live --lock-held; then") < script.index('" install-recovery') < script.index("prepare_offline_update.py")
    assert switching < script.index('mv -Tf "${RUNTIME_LINK}.next"') < script.index("restart forensic-triage-web")
    assert script.index(" health --candidate") < end
    assert '"${TRUST[@]}" verify' in script[:start] and script[start:].count("|| true") == 0


def test_units_connect_recovery_and_web_service():
    unit = ut.recovery_unit(PRIVATE)
    assert f"Before={ut.WEB_UNIT}" in unit and f"RequiredBy={ut.WEB_UNIT}" in unit and "RemainAfterExit=yes" in unit
    assert "StartLimitIntervalSec=0" in unit.split("[Service]")[0]
    updater = (ROOT / "deploy/forensic-triage-update@.service.in").read_text()
    assert f"ExecStopPost=-/usr/bin/python3 -I {ut.PRIVATE}/recovery/triagebox-update-recovery.py recover --live" in updater
    assert "update_transaction.py\" install-recovery" in (ROOT / "scripts/install_debian.sh").read_text()
    assert release_trust.UPDATER_GENERATION == 3 and web.UPDATER_LOCK_FILE.name.endswith(".lock")


def test_status_is_readable_by_the_dashboard(device, monkeypatch):
    transaction(device).write_status(PATHS, "error", "A 'B' $(C) — Ü", "v1", "0.2.0a90")
    monkeypatch.setenv("FORENSIC_TRIAGE_UPDATE_STATE_FILE", str(device.path(STATUS)))
    shown = web.read_update_status()
    assert shown["state"] == "error" and shown["message"] == "A 'B' $(C) — Ü" and shown["current_version"] == "0.2.0a90"


def test_crashing_release_cannot_block_the_start_of_the_previous_one():
    unit = (Path(__file__).resolve().parents[1] / "deploy/forensic-triage-web.service.in").read_text()
    assert "\nStartLimitIntervalSec=0\n" in unit.partition("[Service]")[0]


def test_first_start_of_the_new_release_forces_system_files_to_disk():
    service = (Path(__file__).resolve().parents[1] / "deploy/forensic-triage-web.service.in").read_text().partition("[Service]")[2]
    assert "\nExecStartPre=-+/usr/bin/sync -f /etc/systemd/system\n" in service.partition("\nExecStart=")[0]
