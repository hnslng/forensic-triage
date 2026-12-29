"""Alpha 91 AP2: Python packages come only from the hash list in the signed release."""
from __future__ import annotations

import hashlib
import re
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "deploy" / "requirements.lock"
SCRIPTS = [ROOT / "scripts" / "update_triagebox.sh", ROOT / "scripts" / "install_debian.sh"]


def _entries() -> dict[str, tuple[str, list[str]]]:
    text = "\n".join(line for line in LOCK.read_text(encoding="utf-8").splitlines() if not line.startswith("#"))
    entries = {}
    for line in text.replace("\\\n", " ").splitlines():
        if line.strip():
            name, version = line.split()[0].split("==")
            entries[re.sub(r"[-_.]+", "-", name).lower()] = (version, re.findall(r"--hash=sha256:([0-9a-f]{64})\b", line))
    return entries


def test_every_direct_dependency_is_pinned_within_its_range():
    requirements = pytest.importorskip("packaging.requirements")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    entries = _entries()
    for text in [*project["dependencies"], *project["optional-dependencies"]["test"]]:
        requirement = requirements.Requirement(text)
        version, _hashes = entries[re.sub(r"[-_.]+", "-", requirement.name).lower()]
        assert requirement.specifier.contains(version), text


def test_lock_lists_only_wheels_with_hashes_and_no_other_source():
    text = LOCK.read_text(encoding="utf-8")
    files = [line[2:] for line in text.splitlines() if line.endswith(".whl")]
    assert all(hashes for _version, hashes in _entries().values())
    assert len(files) == text.count("--hash=sha256:")
    assert not re.search(r"://|--index|--find-links|--trusted|\.tar\.gz|^-", text, re.M)
    for name in ("pillow", "pyyaml", "coverage"):
        for python in ("cp311", "cp313"):
            for machine in ("x86_64", "aarch64"):
                assert any(f.startswith(name) and python in f and machine in f for f in files), (name, python, machine)


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda path: path.name)
def test_scripts_never_install_unverified_packages(script):
    text = script.read_text(encoding="utf-8").replace("\\\n", " ")
    installs = [line for line in text.splitlines() if re.search(r"\bpip install\b", line) and not line.lstrip().startswith("#")]
    assert installs
    for line in installs:
        locked = "--require-hashes" in line and "--only-binary=:all:" in line and "deploy/requirements.lock" in line
        local = all(flag in line for flag in ("--no-index", "--no-deps", "--no-build-isolation"))
        assert locked or local, line
        assert "--upgrade" not in line
        if locked and script.name == "install_debian.sh":  # may reuse an existing .venv
            assert "--force-reinstall" in line


def _pip(*args: str, target: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
                           "--no-index", "--require-hashes", "--only-binary=:all:", "--target", str(target), *args],
                          capture_output=True, text=True, timeout=120)


def test_pip_refuses_a_changed_wheel_and_an_unlisted_dependency(tmp_path):
    """Real pip, local wheels only: same name and version, but one byte differs."""
    def wheel(folder: Path, name: str, body: str, requires: str = "") -> Path:
        folder.mkdir(exist_ok=True)
        path = folder / f"{name}-1.0-py3-none-any.whl"
        info = f"{name}-1.0.dist-info"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(f"{name}.py", body)
            archive.writestr(f"{info}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n{requires}")
            archive.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
            archive.writestr(f"{info}/RECORD", "")
        return path

    good = wheel(tmp_path / "good", "tbxdemo", "x = 1\n")
    lock = tmp_path / "lock.txt"
    lock.write_text(f"tbxdemo==1.0 --hash=sha256:{hashlib.sha256(good.read_bytes()).hexdigest()}\n")
    accepted = _pip("--find-links", str(good.parent), "-r", str(lock), target=tmp_path / "t1")
    assert accepted.returncode == 0, accepted.stderr

    evil = wheel(tmp_path / "evil", "tbxdemo", "x = 2\n")
    refused = _pip("--find-links", str(evil.parent), "-r", str(lock), target=tmp_path / "t2")
    assert refused.returncode != 0 and "HASH" in refused.stderr.upper()
    assert not (tmp_path / "t2" / "tbxdemo.py").exists()

    more = wheel(tmp_path / "more", "tbxparent", "", "Requires-Dist: tbxdemo\n")
    wheel(tmp_path / "more", "tbxdemo", "x = 3\n")
    lock.write_text(f"tbxparent==1.0 --hash=sha256:{hashlib.sha256(more.read_bytes()).hexdigest()}\n")
    refused = _pip("--find-links", str(more.parent), "-r", str(lock), target=tmp_path / "t3")
    assert refused.returncode != 0 and not (tmp_path / "t3").exists()
