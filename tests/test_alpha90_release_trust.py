"""Alpha 90: signed release manifests, policy binding and bridge selection (synthetic keys only)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from forensic_triage import release_trust as rt

pytestmark = pytest.mark.skipif(shutil.which("ssh-keygen") is None or shutil.which("git") is None,
                                reason="ssh-keygen und git erforderlich")


def keypair(folder: Path, name: str = "key") -> tuple[Path, Path]:
    key = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test-only", "-f", str(key)], check=True)
    signers = folder / f"{name}.signers"
    signers.write_text(f"triagebox-updates {' '.join(key.with_suffix('.pub').read_text().split()[:2])}\n")
    return key, signers


def policy(**overrides) -> dict:
    base = {"format": rt.POLICY_FORMAT, "updater_generation": 2, "minimum_updater_generation": 1,
            "minimum_installed_version": "0.2.0a85", "system_generation": 1,
            "compatible_system_generations": [1, 1], "migrations": []}
    return {**base, **overrides}


def release(root: Path, version: str = "0.2.0a91", **policy_overrides) -> list[str]:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "deploy").mkdir(exist_ok=True)
    (root / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{version}"\n')
    (root / "src" / "code.py").write_text("print('ok')\n")
    (root / "deploy" / "release-policy.json").write_text(json.dumps(policy(**policy_overrides)))
    return ["pyproject.toml", "src/code.py", "deploy/release-policy.json"]


def signed(tmp_path: Path, **policy_overrides) -> tuple[Path, Path, Path]:
    keys = tmp_path / "keys"
    keys.mkdir()
    key, signers = keypair(keys)
    root = tmp_path / "rel"
    files = release(root, **policy_overrides)
    rt.build_release_manifest(root, files, "v0.2.0-alpha.91", key)
    return root, key, signers


def test_signed_release_verifies_and_returns_policy(tmp_path):
    root, _key, signers = signed(tmp_path)
    result = rt.verify_release_tree(root, signers, "v0.2.0-alpha.91")
    assert result["version"] == "v0.2.0-alpha.91" and result["kind"] == "release"
    assert result["policy"]["updater_generation"] == 2
    assert set(result["files"]) == {"pyproject.toml", "src/code.py", "deploy/release-policy.json"}


def test_local_artefacts_of_the_updater_are_not_signed_content(tmp_path):
    root, _key, signers = signed(tmp_path)
    (root / ".venv" / "bin").mkdir(parents=True)
    (root / "src" / "__pycache__").mkdir()
    (root / "src" / "__pycache__" / "code.pyc").write_bytes(b"x")
    (root / "src" / "x.egg-info").mkdir()
    (root / ".triagebox-release").write_text("v0.2.0-alpha.91\n")
    rt.verify_release_tree(root, signers, "v0.2.0-alpha.91")


@pytest.mark.parametrize("attack", ["modified", "extra_file", "extra_migration", "symlink", "missing",
                                    "exec_bit", "policy_swap"])
def test_manipulated_release_is_refused(tmp_path, attack):
    root, _key, signers = signed(tmp_path)
    if attack == "modified":
        (root / "src" / "code.py").write_text("import os; os.system('id')\n")
    elif attack == "extra_file":
        (root / "src" / "evil.py").write_text("x")
    elif attack == "extra_migration":
        (root / "deploy" / "migrations").mkdir()
        (root / "deploy" / "migrations" / "0001-evil.json").write_text("{}")
    elif attack == "symlink":
        (root / "src" / "code.py").unlink()
        (root / "src" / "code.py").symlink_to("/etc/passwd")
    elif attack == "missing":
        (root / "src" / "code.py").unlink()
    elif attack == "exec_bit":
        (root / "src" / "code.py").chmod(0o755)
    elif attack == "policy_swap":
        (root / "deploy" / "release-policy.json").write_text(json.dumps(policy(minimum_updater_generation=1,
                                                                               migrations=["0001-evil"])))
    with pytest.raises(rt.ReleaseTrustError):
        rt.verify_release_tree(root, signers, "v0.2.0-alpha.91")


def test_foreign_key_and_wrong_version_are_refused(tmp_path):
    root, _key, _signers = signed(tmp_path)
    _other, foreign = keypair(tmp_path / "keys", "other")
    with pytest.raises(rt.ReleaseTrustError, match="SIGNATUR"):
        rt.verify_release_tree(root, foreign, "v0.2.0-alpha.91")
    _key, signers = tmp_path / "keys" / "key", tmp_path / "keys" / "key.signers"
    with pytest.raises(rt.ReleaseTrustError, match="entspricht nicht"):
        rt.verify_release_tree(root, signers, "v0.2.0-alpha.92")


def test_unsigned_release_is_refused(tmp_path):
    root = tmp_path / "rel"
    release(root)
    _key, signers = keypair(tmp_path)
    with pytest.raises(rt.ReleaseTrustError, match="nicht signiert"):
        rt.verify_release_tree(root, signers)


def test_invalid_policies_are_refused():
    for bad in (policy(format="x"), policy(minimum_updater_generation=0), policy(migrations=["../x"]),
                policy(migrations=["0001-a", "0001-a"]), policy(compatible_system_generations=[2, 1]),
                policy(minimum_installed_version="latest")):
        with pytest.raises((rt.ReleaseTrustError, ValueError)):
            rt.load_policy(json.dumps(bad).encode())


def test_installable_requires_generation_and_minimum_version():
    assert rt.installable(policy(), "0.2.0a89") == (True, "")
    assert rt.installable(policy(minimum_updater_generation=rt.UPDATER_GENERATION + 1), "0.2.0a90")[0] is False
    assert rt.installable(policy(minimum_installed_version="0.2.0a90"), "0.2.0a86")[0] is False


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                   check=True, capture_output=True)


def _tag(repo: Path, key: Path, tag: str, version: str, sign: bool = True, **policy_overrides) -> None:
    files = release(repo, version, **policy_overrides)
    if sign:
        rt.build_release_manifest(repo, files, tag, key)
        files += [rt.MANIFEST_PATH, rt.SIGNATURE_PATH]
    else:
        for path in (rt.MANIFEST_PATH, rt.SIGNATURE_PATH):
            (repo / path).unlink(missing_ok=True)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", tag)
    _git(repo, "tag", tag)


def test_bridge_selection_skips_releases_this_device_cannot_install(tmp_path):
    key, signers = keypair(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _tag(repo, key, "v0.2.0-alpha.91", "0.2.0a91")
    _tag(repo, key, "v0.2.0-alpha.92", "0.2.0a92", minimum_updater_generation=rt.UPDATER_GENERATION + 1)
    tags = ["v0.2.0-alpha.92", "v0.2.0-alpha.91"]
    chosen = rt.select_online_target(repo, tags, "0.2.0a90", signers)
    assert chosen["target"] == "v0.2.0-alpha.91" and chosen["newest"] == "v0.2.0-alpha.92" and chosen["bridge"]
    assert any("Updater-Generation" in line for line in chosen["refused"])
    # Nothing newer than what is installed: no target.
    assert rt.select_online_target(repo, tags, "0.2.0a92", signers)["target"] == ""


def test_unsigned_or_foreign_tags_are_never_selected(tmp_path):
    key, _signers = keypair(tmp_path)
    _other, foreign = keypair(tmp_path, "other")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _tag(repo, key, "v0.2.0-alpha.91", "0.2.0a91", sign=False)
    chosen = rt.select_online_target(repo, ["v0.2.0-alpha.91"], "0.2.0a90", foreign)
    assert chosen["target"] == "" and "nicht signiert" in chosen["refused"][0]
    _tag(repo, key, "v0.2.0-alpha.93", "0.2.0a93")
    chosen = rt.select_online_target(repo, ["v0.2.0-alpha.93"], "0.2.0a90", foreign)
    assert chosen["target"] == "" and "ungültig" in chosen["refused"][0]


def test_shipped_policy_of_this_release_is_valid():
    from forensic_triage import __version__
    from forensic_triage.system_migrations import Runner

    root = Path(__file__).resolve().parents[1]
    shipped = rt.load_policy((root / rt.POLICY_PATH).read_bytes())
    assert shipped["updater_generation"] == rt.UPDATER_GENERATION == 3
    runner = Runner(root, root / "unused.json", __version__, __version__, None)
    for migration_id in shipped["migrations"]:  # every listed migration exists and is valid
        runner.load(migration_id)
    # Accounts and services are only changed by an updater with journal and boot recovery (Alpha 91).
    assert shipped["migrations"] and shipped["minimum_updater_generation"] == 3
    assert shipped["minimum_installed_version"] == "0.2.0a91" and shipped["bridge_release"] == "v0.2.0-alpha.91"
