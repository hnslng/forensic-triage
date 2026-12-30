"""Alpha 90: declarative system migrations – validation, idempotence, interruption, recovery.

File and directory operations run for real below a temporary root; users and groups are
simulated (the real useradd/groupadd path is covered by the Linux root integration suite).
"""

from __future__ import annotations

import grp
import hashlib
import json
import os
import pwd
import threading
from pathlib import Path

import pytest

from forensic_triage import system_migrations as sm


UID, GID = os.getuid(), os.getgid()


class FakeOps(sm.SystemOps):
    def __init__(self, root: Path, commands=("useradd", "groupadd", "systemctl"), free=10_000):
        super().__init__(root)
        self.users: dict[str, int] = {}
        self.groups: dict[str, int] = {}
        self.commands = set(commands)
        self.free = free
        self.calls: list[list[str]] = []
        self.fail_on: str | None = None
        self.crash_on: str | None = None

    def command_available(self, name):
        return name in self.commands

    def free_mb(self, path):
        return self.free

    def group(self, name):
        return grp.struct_group((name, "x", GID, [])) if name in self.groups else None

    def user(self, name):
        if name not in self.users:
            return None
        return pwd.struct_passwd((name, "x", self.users[name], GID, "", "/nonexistent", "/usr/sbin/nologin"))

    def supplementary_groups(self, name):
        return []

    def run(self, command):
        self.calls.append(command)
        if self.crash_on and self.crash_on in command:
            raise KeyboardInterrupt("simulierter Stromausfall")
        if self.fail_on and self.fail_on in command:
            raise sm.MigrationError(f"{command[0]} schlug fehl", changed=True)
        if command[0] == "groupadd":
            self.groups[command[-1]] = GID
        elif command[0] == "useradd":
            self.users[command[-1]] = UID if UID >= 100 else 1000


MIGRATION = {
    "format": sm.MIGRATION_FORMAT, "id": "0001-test-isolated", "introduced_in": "0.2.0a91",
    "description": "Kontrollierte Testmigration: eigene Gruppe, Benutzer, Verzeichnis und Konfigurationsdatei.",
    "minimum_installed_version": "0.2.0a85", "target_system_generation": 1, "backward_compatible": True,
    "requires": {"commands": ["useradd", "groupadd"], "free_mb": 10},
    "steps": [
        {"op": "ensure_group", "name": "triagebox-mtest"},
        {"op": "ensure_user", "name": "triagebox-mtest", "group": "triagebox-mtest"},
        {"op": "ensure_directory", "path": "/var/lib/triagebox-mtest", "owner": "triagebox-mtest",
         "group": "triagebox-mtest", "mode": 0o750},
        {"op": "install_file", "source": "deploy/migrations/files/mtest.conf",
         "target": "/etc/forensic-triage/migration-test.conf", "mode": 0o644},
    ],
    "verify": [
        {"op": "group_exists", "name": "triagebox-mtest"},
        {"op": "user_exists", "name": "triagebox-mtest", "group": "triagebox-mtest"},
        {"op": "directory", "path": "/var/lib/triagebox-mtest", "owner": "triagebox-mtest",
         "group": "triagebox-mtest", "mode": 0o750},
        {"op": "file_matches", "source": "deploy/migrations/files/mtest.conf",
         "target": "/etc/forensic-triage/migration-test.conf", "mode": 0o644},
    ],
    "recovery": "Gruppe und Benutzer triagebox-mtest sowie /var/lib/triagebox-mtest können gefahrlos bleiben; "
                "die Konfigurationsdatei wird aus der Sicherung zurückgespielt.",
}


def make_release(tmp_path: Path, migration: dict | None = None, ids: list[str] | None = None,
                 version: str = "0.2.0a91") -> tuple[Path, dict[str, str]]:
    release = tmp_path / "release"
    (release / "deploy" / "migrations" / "files").mkdir(parents=True, exist_ok=True)
    migration = migration or MIGRATION
    (release / "deploy" / "migrations" / f"{migration['id']}.json").write_text(json.dumps(migration))
    (release / "deploy" / "migrations" / "files" / "mtest.conf").write_text("TEST=1\n")
    policy = {"format": "triagebox-release-policy-v1", "updater_generation": 2, "minimum_updater_generation": 2,
              "minimum_installed_version": "0.2.0a90", "system_generation": 1,
              "compatible_system_generations": [1, 1], "migrations": ids if ids is not None else [migration["id"]]}
    (release / "deploy" / "release-policy.json").write_text(json.dumps(policy))
    trusted = {str(path.relative_to(release)): hashlib.sha256(path.read_bytes()).hexdigest()
               for path in release.rglob("*") if path.is_file()}
    return release, trusted


def runner(tmp_path, release, trusted, ops, installed="0.2.0a90", version="v0.2.0-alpha.91"):
    return sm.Runner(release, tmp_path / "state" / "system-migrations.json", version, installed, trusted,
                     ops=ops, log=lambda _m: None, backup_root=tmp_path / "state" / "backups")


def state(tmp_path):
    return sm.load_state(tmp_path / "state" / "system-migrations.json")


@pytest.fixture
def system(tmp_path):
    root = tmp_path / "system"
    (root / "etc" / "forensic-triage").mkdir(parents=True)
    (root / "var" / "lib").mkdir(parents=True)
    return FakeOps(root)


def test_valid_migration_changes_system_and_records_success(tmp_path, system):
    release, trusted = make_release(tmp_path)
    result = runner(tmp_path, release, trusted, system).apply()
    assert result["applied"] == ["0001-test-isolated"]
    entry = state(tmp_path)["migrations"]["0001-test-isolated"]
    assert entry["state"] == "succeeded" and entry["release"] == "v0.2.0-alpha.91"
    assert (system.root / "etc/forensic-triage/migration-test.conf").read_text() == "TEST=1\n"
    assert oct((system.root / "var/lib/triagebox-mtest").stat().st_mode & 0o777) == "0o750"
    assert set(entry["created"]) == {"group:triagebox-mtest", "user:triagebox-mtest",
                                     "directory:/var/lib/triagebox-mtest"}
    assert sm.readiness(release, tmp_path / "state" / "system-migrations.json") == (True, "")


def test_second_run_does_not_execute_again(tmp_path, system):
    release, trusted = make_release(tmp_path)
    runner(tmp_path, release, trusted, system).apply()
    calls = len(system.calls)
    assert runner(tmp_path, release, trusted, system).apply()["applied"] == []
    assert len(system.calls) == calls


def test_existing_objects_are_not_created_twice(tmp_path, system):
    system.groups["triagebox-mtest"] = GID
    system.users["triagebox-mtest"] = UID if UID >= 100 else 1000
    release, trusted = make_release(tmp_path)
    runner(tmp_path, release, trusted, system).apply()
    assert not any(c[0] in {"useradd", "groupadd"} for c in system.calls)


def test_manipulated_migration_is_refused_before_any_change(tmp_path, system):
    release, trusted = make_release(tmp_path)
    tampered = {**MIGRATION, "steps": MIGRATION["steps"][:1]}
    (release / "deploy/migrations/0001-test-isolated.json").write_text(json.dumps(tampered))
    with pytest.raises(sm.MigrationError, match="nicht durch die Release-Signatur"):
        runner(tmp_path, release, trusted, system).apply()
    assert system.calls == [] and state(tmp_path)["migrations"] == {}


def test_manipulated_source_file_is_refused(tmp_path, system):
    release, trusted = make_release(tmp_path)
    (release / "deploy/migrations/files/mtest.conf").write_text("EVIL=1\n")
    with pytest.raises(sm.MigrationError):
        runner(tmp_path, release, trusted, system).apply()
    assert system.calls == [] and not (system.root / "etc/forensic-triage/migration-test.conf").exists()


def test_unknown_migration_id_is_refused(tmp_path, system):
    release, trusted = make_release(tmp_path, ids=["0002-does-not-exist"])
    with pytest.raises(sm.MigrationError, match="Unbekannte Migrations-ID"):
        runner(tmp_path, release, trusted, system).apply()
    assert system.calls == []


@pytest.mark.parametrize("change,message", [
    ({"steps": [{"op": "run_shell", "command": "id"}]}, "unbekannte Operation"),
    ({"steps": [{"op": "ensure_user", "name": "root", "group": "root"}]}, "Unzulässiger"),
    ({"steps": [{"op": "ensure_group", "name": "triagebox-x; rm -rf /"}]}, "Unzulässiger"),
    ({"steps": [{"op": "ensure_directory", "path": "/etc/../root", "owner": "triagebox-a", "group": "triagebox-a",
                 "mode": 0o755}]}, "Zielverzeichnis"),
    ({"steps": [{"op": "install_file", "source": "deploy/migrations/files/mtest.conf", "target": "/etc/sudoers",
                 "mode": 0o644}]}, "Dateiziel"),
    ({"steps": [{"op": "install_file", "source": "../../etc/shadow", "target": "/etc/forensic-triage/a.conf",
                 "mode": 0o644}]}, "Quelldatei"),
    ({"steps": [{"op": "ensure_directory", "path": "/var/lib/triagebox-a", "owner": "triagebox-a",
                 "group": "triagebox-a", "mode": 0o777}]}, "Dateirechte"),
    ({"steps": [{"op": "ensure_group", "name": "triagebox-a", "extra": 1}]}, "unerwartete Felder"),
    ({"requires": {"commands": ["curl"]}}, "unbekanntes Systemprogramm"),
    ({"unexpected": True}, "unerwartete Felder"),
])
def test_invalid_migration_documents_are_refused(tmp_path, system, change, message):
    release, trusted = make_release(tmp_path, {**MIGRATION, **change})
    with pytest.raises(sm.MigrationError, match=message):
        runner(tmp_path, release, trusted, system).apply()
    assert system.calls == []


def test_wrong_source_version_is_refused(tmp_path, system):
    release, trusted = make_release(tmp_path, {**MIGRATION, "minimum_installed_version": "0.2.0a90"})
    with pytest.raises(sm.MigrationError, match="setzt mindestens"):
        runner(tmp_path, release, trusted, system, installed="0.2.0a88").apply()
    assert system.calls == []


def test_missing_system_package_aborts_before_change(tmp_path, system):
    system.commands.discard("useradd")
    release, trusted = make_release(tmp_path)
    with pytest.raises(sm.MigrationError, match="Systemprogramm fehlt: useradd"):
        runner(tmp_path, release, trusted, system).apply()
    assert system.calls == [] and state(tmp_path)["migrations"] == {}


def test_insufficient_space_aborts_before_change(tmp_path, system):
    system.free = 5
    release, trusted = make_release(tmp_path)
    with pytest.raises(sm.MigrationError, match="Zu wenig freier Speicher"):
        runner(tmp_path, release, trusted, system).apply()
    assert system.calls == []


def test_interrupted_migration_is_detected_and_resumed(tmp_path, system):
    release, trusted = make_release(tmp_path)
    system.crash_on = "useradd"
    with pytest.raises(KeyboardInterrupt):  # power loss between two steps
        runner(tmp_path, release, trusted, system).apply()
    entry = state(tmp_path)["migrations"]["0001-test-isolated"]
    assert entry["state"] == "running" and entry["step"] == 2
    assert sm.readiness(release, tmp_path / "state" / "system-migrations.json")[0] is False
    system.crash_on = None
    runner(tmp_path, release, trusted, system).apply()
    entry = state(tmp_path)["migrations"]["0001-test-isolated"]
    assert entry["state"] == "succeeded" and entry["interruptions"] == 1
    assert [c[0] for c in system.calls].count("groupadd") == 1  # idempotent: group not created twice
    assert any("Unterbrochene Ausführung" in e["message"] for e in state(tmp_path)["events"])


def test_failed_step_after_change_requires_recovery_and_blocks_updates(tmp_path, system):
    release, trusted = make_release(tmp_path)
    system.fail_on = "useradd"
    with pytest.raises(sm.MigrationError) as error:
        runner(tmp_path, release, trusted, system).apply()
    assert error.value.changed is True
    current = state(tmp_path)
    assert current["migrations"]["0001-test-isolated"]["state"] == "recovery_required"
    assert sm.blocking_migrations(current) == ["0001-test-isolated"]
    system.fail_on = None
    with pytest.raises(sm.MigrationError, match="Wiederherstellung"):
        runner(tmp_path, release, trusted, system).apply()


def test_failed_verification_restores_replaced_file(tmp_path, system):
    target = system.root / "etc/forensic-triage/migration-test.conf"
    target.write_text("ORIGINAL=1\n")
    broken = {**MIGRATION, "steps": [MIGRATION["steps"][3]],
              "verify": [{"op": "group_exists", "name": "triagebox-never"}]}
    release, trusted = make_release(tmp_path, broken)
    with pytest.raises(sm.MigrationError, match="Prüfschritt"):
        runner(tmp_path, release, trusted, system).apply()
    assert target.read_text() == "ORIGINAL=1\n"  # backup restored, verified by hash
    assert state(tmp_path)["migrations"]["0001-test-isolated"]["state"] == "failed"


def test_symlinked_target_is_refused(tmp_path, system):
    outside = tmp_path / "outside.conf"
    outside.write_text("HOST\n")
    (system.root / "etc/forensic-triage/migration-test.conf").symlink_to(outside)
    release, trusted = make_release(tmp_path)
    with pytest.raises(sm.MigrationError):
        runner(tmp_path, release, trusted, system).apply()
    assert outside.read_text() == "HOST\n" and system.calls == []


def test_symlinked_parent_directory_is_refused(tmp_path, system):
    (system.root / "var/lib").rmdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (system.root / "var/lib").symlink_to(elsewhere)
    release, trusted = make_release(tmp_path)
    with pytest.raises(sm.MigrationError, match="Symbolischer Link"):
        runner(tmp_path, release, trusted, system).apply()
    assert list(elsewhere.iterdir()) == [] and system.calls == []


def test_parallel_migrations_are_serialised(tmp_path, system):
    release, trusted = make_release(tmp_path)
    state_path = tmp_path / "state" / "system-migrations.json"
    state_path.parent.mkdir(parents=True)
    import fcntl
    with open(state_path.with_name(state_path.name + ".lock"), "a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(sm.MigrationError, match="bereits"):
            runner(tmp_path, release, trusted, system).apply()
    assert system.calls == []


def test_readiness_refuses_release_with_missing_migration(tmp_path):
    release, _trusted = make_release(tmp_path)
    ready, reason = sm.readiness(release, tmp_path / "missing.json")
    assert ready is False and "0001-test-isolated" in reason


def test_rollback_rules(tmp_path, system):
    release, trusted = make_release(tmp_path)
    runner(tmp_path, release, trusted, system).apply()
    path = tmp_path / "state" / "system-migrations.json"
    previous = tmp_path / "alpha89"
    previous.mkdir()
    assert sm.rollback_allowed(previous, ["0001-test-isolated"], path) == (True, "")
    data = sm.load_state(path)
    data["migrations"]["0001-test-isolated"]["backward_compatible"] = False
    sm.save_state(path, data)
    assert sm.rollback_allowed(previous, ["0001-test-isolated"], path)[0] is False
    data["migrations"]["0001-test-isolated"]["backward_compatible"] = True
    data["system_generation"] = 2
    sm.save_state(path, data)
    assert sm.rollback_allowed(previous, ["0001-test-isolated"], path)[0] is False


def test_cli_block_and_acknowledge(tmp_path, monkeypatch):
    path = tmp_path / "s.json"
    assert sm.main(["--state", str(path), "blockers"]) == 0
    assert sm.main(["--state", str(path), "block", "Neue Version startet nicht"]) == 0
    assert sm.main(["--state", str(path), "blockers"]) == 8
    monkeypatch.setattr(sm.os, "geteuid", lambda: 0)
    assert sm.main(["--state", str(path), "acknowledge-recovery", "updater"]) == 0
    assert sm.main(["--state", str(path), "blockers"]) == 0


def test_state_file_is_replaced_atomically(tmp_path):
    path = tmp_path / "s.json"
    sm.save_state(path, sm.empty_state())
    stop = threading.Event()
    errors: list[Exception] = []

    def reader():
        while not stop.is_set():
            try:
                sm.load_state(path)
            except Exception as exc:  # a torn write would show up here
                errors.append(exc)

    thread = threading.Thread(target=reader)
    thread.start()
    for index in range(200):
        data = sm.empty_state()
        data["events"] = [{"at": "x", "migration": "m", "message": "y" * index}]
        sm.save_state(path, data)
    stop.set()
    thread.join()
    assert errors == [] and not list(tmp_path.glob(".system-migrations.*"))


def test_this_release_starts_only_after_its_own_migrations(tmp_path):
    from forensic_triage.release_trust import load_policy

    root = Path(__file__).resolve().parents[1]
    required = load_policy((root / "deploy/release-policy.json").read_bytes())["migrations"]
    ready, reason = sm.readiness(root, tmp_path / "none.json")
    assert ready is (not required), reason


# ------------------------------------------------------------------ units (Alpha 91 AP5)

HELPER_UNIT = {
    **MIGRATION, "id": "0002-test-unit",
    "steps": [{"op": "install_unit", "source": "deploy/migrations/files/triagebox-demo.socket",
               "target": "/etc/systemd/system/triagebox-demo.socket"},
              {"op": "daemon_reload"}, {"op": "enable_unit", "name": "triagebox-demo.socket"}],
    "verify": [{"op": "unit_matches", "source": "deploy/migrations/files/triagebox-demo.socket",
                "target": "/etc/systemd/system/triagebox-demo.socket"},
               {"op": "unit_active", "name": "triagebox-demo.socket"}],
}


def unit_runner(tmp_path, system, runtime="/opt/triagebox-test-current"):
    release, trusted = make_release(tmp_path, HELPER_UNIT)
    source = release / "deploy/migrations/files/triagebox-demo.socket"
    source.write_text("[Service]\nExecStart=@RUNTIME_ROOT@/x\n")
    trusted["deploy/migrations/files/triagebox-demo.socket"] = hashlib.sha256(source.read_bytes()).hexdigest()
    state_path = tmp_path / "state" / "system-migrations.json"
    return sm.Runner(release, state_path, "v0.2.0-alpha.91", "0.2.0a90", trusted, ops=system, log=lambda _m: None,
                     backup_root=tmp_path / "state" / "backups", runtime_root=runtime)


@pytest.fixture
def units(system):
    (system.root / "opt").mkdir()
    (system.root / "opt/triagebox-test-current").symlink_to("/opt/x")
    (system.root / "etc/systemd/system").mkdir(parents=True)
    system.unit_state = lambda name: (["systemctl", "enable", "--now", name] in system.calls,) * 2
    return system


def test_unit_is_installed_with_the_runtime_link_and_enabled(tmp_path, units):
    unit_runner(tmp_path, units).apply()
    target = units.root / "etc/systemd/system/triagebox-demo.socket"
    assert target.read_text() == "[Service]\nExecStart=/opt/triagebox-test-current/x\n"
    assert target.stat().st_mode & 0o777 == 0o644
    assert units.calls == [["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", "triagebox-demo.socket"]]
    assert state(tmp_path)["migrations"]["0002-test-unit"]["created"] == ["unit:triagebox-demo.socket"]


@pytest.mark.parametrize("runtime", ["/opt/missing", "/opt", "relative", "/opt/../etc", "/opt/x\nUser=y", "/opt/a b"])
def test_unit_needs_an_existing_runtime_link(tmp_path, units, runtime):
    with pytest.raises(sm.MigrationError, match="Laufzeitlink"):
        unit_runner(tmp_path, units, runtime).apply()
    assert units.calls == [] and list((units.root / "etc/systemd/system").iterdir()) == []


def test_unit_that_does_not_run_needs_recovery(tmp_path, units):
    units.unit_state = lambda _name: (True, False)
    with pytest.raises(sm.MigrationError, match="nicht aktiv"):
        unit_runner(tmp_path, units).apply()
    assert state(tmp_path)["migrations"]["0002-test-unit"]["state"] == "recovery_required"


@pytest.mark.parametrize("step", [
    {"op": "enable_unit", "name": "ssh.service"}, {"op": "enable_unit", "name": "triagebox-x@.service"},
    {"op": "enable_unit", "name": "../triagebox-x.service"}, {"op": "enable_unit", "name": "forensic-triage-web.service"},
    {"op": "install_unit", "source": "deploy/migrations/files/x", "target": "/etc/systemd/system/ssh.service"},
    {"op": "install_unit", "source": "deploy/migrations/files/x", "target": "/etc/forensic-triage/x.conf"},
    {"op": "install_unit", "source": "deploy/migrations/files/x", "target": "/etc/systemd/system/triagebox-x.service",
     "mode": 0o777},
])
def test_unit_steps_accept_only_own_units(step):
    with pytest.raises(sm.MigrationError):
        sm.validate_migration({**HELPER_UNIT, "steps": [step]}, "0002-test-unit", "0.2.0a91")
