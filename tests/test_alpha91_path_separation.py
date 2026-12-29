"""Alpha 91 AP3: root follows no path component that the web service controls."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from forensic_triage import safe_paths as sp
from forensic_triage import settings

ROOT = Path(__file__).resolve().parents[1]
PROFILE = b"name: TEST\nversion: '1'\nkeywords: [alpha]\n"
NOBODY = 65534
as_root = pytest.mark.skipif(os.geteuid() != 0, reason="braucht root (DEV-VM, Updater)")


@pytest.fixture
def area(tmp_path):
    """A private directory tree; resolved, because /tmp or /var may be links of the system."""
    root = Path(os.path.realpath(tmp_path)) / "area"
    before = os.umask(0o022)  # with 0002 (Debian users) every directory would be group-writable
    root.mkdir(mode=0o755)
    yield root
    os.umask(before)


def foreign(path: Path) -> Path:
    """Make a directory look like one that the web service may write."""
    path.mkdir(exist_ok=True)
    if os.geteuid() == 0:
        os.chown(path, NOBODY, NOBODY)
    else:
        path.chmod(0o777)
    return path


# ------------------------------------------------------------------ path resolution

def test_operator_links_in_private_directories_still_work(area):
    (area / "real").mkdir()
    (area / "real" / "file").write_bytes(b"x")
    (area / "link").symlink_to("real")
    (area / "absolute").symlink_to(area / "link")
    assert sp.read_regular(area / "absolute" / "file", 10) == b"x"
    sp.require_private(area / "link")


def test_link_below_a_foreign_directory_is_refused(area):
    secret = area / "secret"
    secret.mkdir()
    (secret / "file").write_bytes(b"geheim")
    spool = foreign(area / "spool")
    (spool / "sub").symlink_to(secret)
    with pytest.raises(sp.UnsafePathError):
        sp.open_directory(spool / "sub")
    with pytest.raises(sp.UnsafePathError):
        sp.read_regular(spool / "sub" / "file", 100)
    # Also when the foreign directory is only passed on the way.
    (spool / "own").mkdir()
    (spool / "own" / "link").symlink_to(secret)
    with pytest.raises(sp.UnsafePathError):
        sp.open_directory(spool / "own" / "link")


def test_discard_never_leaves_the_directory(area):
    target = area / "target"
    target.mkdir()
    (target / "offline-update.tbu").write_bytes(b"keep")
    spool = foreign(area / "spool")
    (spool / "offline-update.tbu").symlink_to(target / "offline-update.tbu")
    sp.discard(spool / "offline-update.tbu")
    assert not (spool / "offline-update.tbu").is_symlink()
    assert (target / "offline-update.tbu").read_bytes() == b"keep"
    (spool / "nested").symlink_to(target)
    with pytest.raises(sp.UnsafePathError):
        sp.discard(spool / "nested" / "offline-update.tbu")
    assert (target / "offline-update.tbu").exists()
    sp.discard(area / "missing" / "file")


@pytest.mark.parametrize("path", ["relative", "/a/../b", "/a\nb", "/a\0b", ""])
def test_malformed_paths_are_refused(path):
    with pytest.raises(sp.UnsafePathError):
        sp.open_directory(path)


def test_link_loops_end(area):
    (area / "a").symlink_to("b")
    (area / "b").symlink_to("a")
    with pytest.raises(sp.UnsafePathError):
        sp.open_directory(area / "a")


def test_private_area_must_not_be_writable_for_others(area):
    sp.require_private(area / "not" / "yet" / "there")
    with pytest.raises(sp.UnsafePathError):
        sp.require_private(foreign(area / "spool") / "state")
    group = area / "group"
    group.mkdir()
    group.chmod(0o770)
    with pytest.raises(sp.UnsafePathError):
        sp.require_private(group)


# ------------------------------------------------------------------ upload spool

def test_ingest_copies_into_the_private_area(area):
    spool = foreign(area / "spool")
    (spool / "p.tbu").write_bytes(b"PK" * 1000)
    assert sp.ingest(spool / "p.tbu", area / "state" / "work" / "p.tbu", 5000) == 2000
    copy = area / "state" / "work" / "p.tbu"
    assert copy.read_bytes() == b"PK" * 1000 and stat.S_IMODE(copy.stat().st_mode) == 0o600
    (spool / "p.tbu").write_bytes(b"changed afterwards")
    assert copy.read_bytes() == b"PK" * 1000


@pytest.mark.parametrize("attack", ["symlink", "dangling", "fifo", "directory", "hardlink", "too-large"])
def test_ingest_refuses_everything_but_a_plain_file(area, attack):
    secret = area / "secret"
    secret.write_bytes(b"geheim")
    spool = foreign(area / "spool")
    package = spool / "p.tbu"
    if attack == "symlink":
        package.symlink_to(secret)
    elif attack == "dangling":
        package.symlink_to(area / "nothing")
    elif attack == "fifo":
        os.mkfifo(package)
    elif attack == "directory":
        package.mkdir()
    elif attack == "hardlink":
        os.link(secret, package)
    else:
        package.write_bytes(b"x" * 5001)
    with pytest.raises(OSError):
        sp.ingest(package, area / "state" / "p.tbu", 5000)
    assert not (area / "state" / "p.tbu").exists()
    assert not [p for p in (area / "state").glob(".*")] if (area / "state").exists() else True


def test_ingest_never_writes_into_a_foreign_area(area):
    spool = foreign(area / "spool")
    (spool / "p.tbu").write_bytes(b"PK")
    with pytest.raises(sp.UnsafePathError):
        sp.ingest(spool / "p.tbu", spool / "work" / "p.tbu", 100)


def test_shared_upload_path_of_older_configurations_is_replaced():
    assert str(sp.offline_package_path(None)) == "/var/lib/triagebox-spool/offline-update.tbu"
    assert str(sp.offline_package_path(sp.LEGACY_PACKAGE)) == "/var/lib/triagebox-spool/offline-update.tbu"
    assert str(sp.offline_package_path("/srv/upload/x.tbu")) == "/srv/upload/x.tbu"


def test_command_line_runs_isolated_with_the_system_interpreter(area):
    tool = [sys.executable, "-I", str(ROOT / "src/forensic_triage/safe_paths.py")]
    done = subprocess.run([*tool, "package-path", sp.LEGACY_PACKAGE], capture_output=True, text=True, check=True)
    assert done.stdout.strip() == sp.DEFAULT_PACKAGE
    spool = foreign(area / "spool")
    (spool / "p.tbu").symlink_to("/etc/passwd")
    done = subprocess.run([*tool, "ingest", str(spool / "p.tbu"), str(area / "s" / "p"), "1000000"],
                          capture_output=True, text=True)
    assert done.returncode == 3 and "PFADPRÜFUNG FEHLGESCHLAGEN" in done.stderr and not (area / "s" / "p").exists()


# ------------------------------------------------------------------ settings

@pytest.fixture
def shipped(area):
    directory = area / "release" / "profiles"
    directory.mkdir(parents=True)
    (directory / "default.yaml").write_bytes(PROFILE)
    (directory / "extra.yaml").write_bytes(PROFILE)
    (directory / "Not A Profile.yaml").write_bytes(b": broken")
    return directory / "default.yaml"


def migrate(root: Path, source: Path) -> subprocess.CompletedProcess[str]:
    environment = {**os.environ, "FORENSIC_TRIAGE_UPDATER_GENERATION": "9", "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run([sys.executable, str(ROOT / "scripts/migrate_settings.py"), str(source), str(root)],
                          capture_output=True, text=True, env=environment)


def test_settings_are_seeded_once_and_operator_files_stay(area, shipped):
    root = area / "data" / "settings"
    assert migrate(root, shipped).returncode == 0
    assert (root / "profiles/default.yaml").read_bytes() == PROFILE
    assert stat.S_IMODE((root / "profiles").stat().st_mode) == 0o700
    assert not (root / "profiles/Not A Profile.yaml").exists()
    (root / "profiles/default.yaml").write_text("keywords: [eigenes]\n")
    (shipped.parent / "default.yaml").write_bytes(b"keywords: {broken: yes}")  # exists already: not looked at
    assert migrate(root, shipped).returncode == 0
    assert "eigenes" in (root / "profiles/default.yaml").read_text()


def test_broken_new_profile_is_not_installed(area, shipped):
    (shipped.parent / "extra.yaml").write_bytes(b"keywords: {broken: yes}")
    done = migrate(area / "settings", shipped)
    assert done.returncode == 4 and "UPDATE ABGELEHNT" in done.stderr
    assert not (area / "settings/profiles/extra.yaml").exists()


@pytest.mark.parametrize("attack", ["profiles", "file", "root"])
def test_links_in_the_settings_area_redirect_nothing(area, shipped, attack):
    victim = area / "victim"
    victim.mkdir()
    (victim / "note").write_text("unverändert")
    data = foreign(area / "data")
    root = data / "settings"
    if attack == "root":
        root.symlink_to(victim)
    else:
        foreign(root)
        if attack == "profiles":
            (root / "profiles").symlink_to(victim)
        else:
            foreign(root / "profiles")
            (root / "profiles/default.yaml").symlink_to(victim / "created")
    done = migrate(root, shipped)
    assert done.returncode == 4 and "Permission denied" not in done.stderr, done.stderr
    assert sorted(p.name for p in victim.iterdir()) == ["note"]
    assert (victim / "note").read_text() == "unverändert"


def test_linked_source_profile_is_not_copied(area, shipped):
    secret = area / "secret"
    secret.write_text("keywords: [geheim]\n")
    (shipped.parent / "extra.yaml").unlink()
    (shipped.parent / "extra.yaml").symlink_to(secret)
    assert migrate(area / "settings", shipped).returncode == 4
    assert not (area / "settings").exists()


@as_root
def test_root_writes_settings_as_their_owner(area, shipped):
    # The owner cannot pass the directories above (pytest keeps them at 0700): like a private data area.
    area.chmod(0o700)
    root = foreign(area / "settings")
    assert migrate(root, shipped).returncode == 0
    for path in (root / "profiles", root / "profiles/default.yaml"):
        assert (path.stat().st_uid, path.stat().st_gid) == (NOBODY, NOBODY)


@as_root
def test_root_process_gives_up_its_rights_for_good(area, shipped):
    area.chmod(0o700)
    root = foreign(area / "settings")
    code = ("import os,sys,json\nfrom pathlib import Path\nfrom forensic_triage.settings import prepare_profiles_as_owner\n"
            "prepare_profiles_as_owner(Path(sys.argv[1]), Path(sys.argv[2]))\n"
            "try:\n os.setuid(0); back=True\nexcept OSError:\n back=False\n"
            "print(json.dumps([os.getresuid(), os.getgroups(), back]))")
    done = subprocess.run([sys.executable, "-c", code, str(root), str(shipped)], capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, check=True)
    uids, groups, back = json.loads(done.stdout)
    assert uids == [NOBODY] * 3 and groups == [] and back is False


# ------------------------------------------------------------------ updater, service, installer

def test_updater_uses_the_private_copy_and_checks_its_areas_first():
    script = (ROOT / "scripts/update_triagebox.sh").read_text()
    check = script.index("require-private \"$(dirname \"$STATE_FILE\")\"")
    assert check < script.index("write_status()") and check < script.index('exec 9>"$LOCK_FILE"')
    assert script.index(" ingest \"$SPOOL_PACKAGE\"") < script.index("prepare_offline_update.py")
    # After the copy nothing touches the spool again except removing the entry.
    uses = [line.strip() for line in script.splitlines() if "$SPOOL_PACKAGE" in line
            and 'dirname "$SPOOL_PACKAGE"' not in line]
    assert uses == ['"${SAFE_PATHS[@]}" discard "$SPOOL_PACKAGE" || true',
                    '"${SAFE_PATHS[@]}" ingest "$SPOOL_PACKAGE" "$OFFLINE_PACKAGE" "$OFFLINE_MAX_BYTES"']


def test_defaults_keep_upload_and_private_state_apart():
    environment = (ROOT / "deploy/triage.env.example").read_text()
    installer = (ROOT / "scripts/install_debian.sh").read_text()
    assert f"FORENSIC_TRIAGE_OFFLINE_UPDATE_FILE={sp.DEFAULT_PACKAGE}\n" in environment
    assert sp.LEGACY_PACKAGE not in installer and sp.DEFAULT_SPOOL in installer
    assert Path(sp.DEFAULT_PACKAGE).parent != Path("/var/lib/forensic-triage")


def test_unprivileged_helper_functions_do_not_change_the_caller(area, shipped):
    if os.geteuid() == 0:
        pytest.skip("läuft als root im eigenen Prozess")
    settings.prepare_profiles_as_owner(area / "own", shipped)
    assert (area / "own/profiles/extra.yaml").is_file()
