"""Cryptographic binding between a release, its manifest and its system migrations.

Alpha 90 introduces updater generation 2. Until Alpha 89 the online updater took the
highest Git tag of the configured remote without any signature of its own; only offline
bundles were signed. From generation 2 on, every release that the updater installs must
carry a signed file manifest:

* ``release/manifest.json`` lists every tracked file of the tagged tree (path, size,
  SHA-256, mode), the release version and the release policy hash.
* ``release/manifest.sig`` is an ``ssh-keygen -Y sign`` signature (namespace
  ``triagebox-update``, identity ``triagebox-updates``) over the canonical manifest.

Offline bundles keep their own signed manifest (format ``triagebox-offline-update-v1``);
the updater stores that signature next to the staged release so it can be checked
again right before a migration runs.

The verification always uses the allowed-signers file that is **already installed on the
device** (``/etc/forensic-triage/offline-update-allowed-signers``), never a key shipped
in the candidate itself.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

from .offline_update import (
    FORMAT as OFFLINE_FORMAT,
    _canonical_manifest,
    _safe_path,
    _sign,
    _verify_signature,
    _version_order,
    tag_to_pep440,
)


RELEASE_FORMAT = "triagebox-release-manifest-v1"
POLICY_FORMAT = "triagebox-release-policy-v1"
MANIFEST_PATH = "release/manifest.json"
SIGNATURE_PATH = "release/manifest.sig"
POLICY_PATH = "deploy/release-policy.json"
OFFLINE_MARKER = ".triagebox-offline-manifest.json"
OFFLINE_SIGNATURE = ".triagebox-offline-manifest.sig"
# Generation of the updater that ships with this code base.
UPDATER_GENERATION = 3
MAX_FILES = 5000
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_POLICY_BYTES = 64 * 1024
# Created by the updater itself after verification; never part of a signed tree.
LOCAL_ARTEFACTS = {".git", ".venv", ".pytest_cache", ".triagebox-release", OFFLINE_MARKER, OFFLINE_SIGNATURE}
LOCAL_ARTEFACT_SUFFIXES = (".egg-info",)


class ReleaseTrustError(ValueError):
    """A release could not be authenticated; nothing from it may run privileged."""


def _sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest()


def _is_local_artefact(relative: PurePosixPath) -> bool:
    first = relative.parts[0]
    return (first in LOCAL_ARTEFACTS or "__pycache__" in relative.parts
            or any(part.endswith(LOCAL_ARTEFACT_SUFFIXES) for part in relative.parts)
            or first.startswith(".venv.unvollstaendig"))


def _regular_file(root: Path, relative: str) -> Path:
    """Resolve *relative* below *root* without following a single symbolic link."""
    current = root
    for part in PurePosixPath(relative).parts:
        current = current / part
        info = os.lstat(current)
        if stat.S_ISLNK(info.st_mode):
            raise ReleaseTrustError(f"Symbolischer Link im Release: {relative[:120]}")
    if not stat.S_ISREG(os.lstat(current).st_mode):
        raise ReleaseTrustError(f"Kein regulärer Releaseeintrag: {relative[:120]}")
    return current


def _validated_records(manifest: dict[str, Any], exclude: set[str]) -> dict[str, dict[str, Any]]:
    records = manifest.get("files")
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_FILES:
        raise ReleaseTrustError("Ungültige Dateiliste im Release-Manifest.")
    expected: dict[str, dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict):
            raise ReleaseTrustError("Ungültiger Dateieintrag im Release-Manifest.")
        try:
            path = str(_safe_path(str(record.get("path", ""))))
        except ValueError as exc:
            raise ReleaseTrustError(str(exc)) from exc
        size, mode, digest = record.get("size"), record.get("mode"), record.get("sha256")
        if path in expected or path in exclude or type(size) is not int or size < 0 \
                or type(mode) is not int or mode & ~0o777:
            raise ReleaseTrustError("Ungültige Dateimetadaten im Release-Manifest.")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ReleaseTrustError("Ungültige Prüfsumme im Release-Manifest.")
        expected[path] = record
    return expected


def _tree_files(root: Path) -> set[str]:
    found: set[str] = set()
    for directory, directories, files in os.walk(root, followlinks=False):
        base = Path(directory)
        for name in list(directories):
            relative = PurePosixPath((base / name).relative_to(root).as_posix())
            if _is_local_artefact(relative):
                directories.remove(name)
            elif (base / name).is_symlink():
                raise ReleaseTrustError(f"Symbolischer Link im Release: {relative}")
        for name in files:
            relative = PurePosixPath((base / name).relative_to(root).as_posix())
            if not _is_local_artefact(relative):
                found.add(str(relative))
        if len(found) > MAX_FILES + 2:
            raise ReleaseTrustError("Release enthält zu viele Dateien.")
    return found


def _read_bounded(path: Path, limit: int) -> bytes:
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ReleaseTrustError(f"Prüfdatei fehlt, ist kein reguläres Objekt oder zu groß: {path.name}")
    return path.read_bytes()


def load_policy(raw: bytes) -> dict[str, Any]:
    try:
        policy = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleaseTrustError("Release-Richtlinie ist kein gültiges JSON.") from exc
    if not isinstance(policy, dict) or policy.get("format") != POLICY_FORMAT:
        raise ReleaseTrustError("Release-Richtlinie hat ein unbekanntes Format.")
    for key in ("updater_generation", "minimum_updater_generation", "system_generation"):
        if type(policy.get(key)) is not int or policy[key] < 1:
            raise ReleaseTrustError(f"Release-Richtlinie: ungültiger Wert {key}.")
    minimum = policy.get("minimum_installed_version")
    if not isinstance(minimum, str):
        raise ReleaseTrustError("Release-Richtlinie: Mindestversion fehlt.")
    _version_order(minimum)
    migrations = policy.get("migrations")
    if not isinstance(migrations, list) or len(migrations) > 100 or \
            not all(isinstance(item, str) and re.fullmatch(r"\d{4}-[a-z0-9][a-z0-9-]{0,48}", item)
                    for item in migrations) or len(set(migrations)) != len(migrations):
        raise ReleaseTrustError("Release-Richtlinie: ungültige Migrationsliste.")
    compatible = policy.get("compatible_system_generations")
    if not (isinstance(compatible, list) and len(compatible) == 2 and all(type(v) is int for v in compatible)
            and 1 <= compatible[0] <= compatible[1] and compatible[0] <= policy["system_generation"] <= compatible[1]):
        raise ReleaseTrustError("Release-Richtlinie: ungültige kompatible Systemgenerationen.")
    units = policy.get("health_units", [])
    if not isinstance(units, list) or len(units) > 20 or not all(
            isinstance(item, str) and re.fullmatch(r"triagebox-[a-z][a-z0-9-]{0,40}\.(service|socket)", item)
            for item in units):
        raise ReleaseTrustError("Release-Richtlinie: ungültige health_units.")
    return policy


def legacy_policy() -> dict[str, Any]:
    """Policy implied by a release before Alpha 90 (no policy file)."""
    return {"format": POLICY_FORMAT, "updater_generation": 1, "minimum_updater_generation": 1,
            "minimum_installed_version": "0.0.0", "system_generation": 1,
            "compatible_system_generations": [1, 1], "migrations": []}


def build_release_manifest(root: Path, files: list[str], version_tag: str, private_key: Path) -> dict[str, Any]:
    """Write ``release/manifest.json`` and its signature for the given tracked files."""
    entries = []
    for relative in sorted(set(files) - {MANIFEST_PATH, SIGNATURE_PATH}):
        str(_safe_path(relative))
        path = _regular_file(root, relative)
        entries.append({"path": relative, "size": path.stat().st_size, "sha256": _sha256(path),
                        "mode": path.stat().st_mode & 0o777})
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', pyproject, re.M)
    if not match or match.group(1) != tag_to_pep440(version_tag):
        raise ReleaseTrustError("Tag und Paketversion stimmen nicht überein.")
    policy_raw = (root / POLICY_PATH).read_bytes()
    load_policy(policy_raw)
    manifest = {"format": RELEASE_FORMAT, "version": version_tag, "python_version": match.group(1),
                "policy_sha256": hashlib.sha256(policy_raw).hexdigest(), "files": entries}
    raw = _canonical_manifest(manifest)
    signature = _sign(raw, private_key)
    (root / "release").mkdir(exist_ok=True)
    (root / MANIFEST_PATH).write_bytes(raw)
    (root / SIGNATURE_PATH).write_bytes(signature)
    return manifest


def verify_release_tree(root: Path, allowed_signers: Path, expected_version: str | None = None) -> dict[str, Any]:
    """Authenticate every file of a staged release; return manifest kind, version and policy.

    Accepts the signed release manifest (online and offline) or, for an offline release
    staged by a generation-2 updater, the stored offline bundle manifest. Rejects symbolic
    links, non-regular files, changed files and any file that the signature does not cover.
    """
    if not allowed_signers.is_file():
        raise ReleaseTrustError("Öffentlicher Prüfschlüssel des Geräts fehlt.")
    root = Path(root)
    if (root / MANIFEST_PATH).exists():
        raw = _read_bounded(root / MANIFEST_PATH, MAX_MANIFEST_BYTES)
        signature = _read_bounded(root / SIGNATURE_PATH, 64 * 1024)
        kind, expected_format, exclude = "release", RELEASE_FORMAT, {MANIFEST_PATH, SIGNATURE_PATH}
    elif (root / OFFLINE_MARKER).exists():
        raw = _read_bounded(root / OFFLINE_MARKER, MAX_MANIFEST_BYTES)
        signature = _read_bounded(root / OFFLINE_SIGNATURE, 64 * 1024)
        kind, expected_format, exclude = "offline", OFFLINE_FORMAT, set()
    else:
        raise ReleaseTrustError("Release ist nicht signiert (kein Release-Manifest).")
    try:
        _verify_signature(raw, signature, allowed_signers)
    except ValueError as exc:
        raise ReleaseTrustError("SIGNATUR DES RELEASES IST UNGÜLTIG") from exc
    manifest = json.loads(raw)
    if not isinstance(manifest, dict) or manifest.get("format") != expected_format:
        raise ReleaseTrustError("Release-Manifest hat ein unbekanntes Format.")
    version = str(manifest.get("version", ""))
    try:
        if tag_to_pep440(version) != str(manifest.get("python_version", "")):
            raise ReleaseTrustError("Versionsangaben im Release-Manifest stimmen nicht überein.")
    except ValueError as exc:
        raise ReleaseTrustError(str(exc)) from exc
    if expected_version is not None and version != expected_version:
        raise ReleaseTrustError(f"Signiertes Release {version} entspricht nicht dem erwarteten {expected_version}.")
    expected = _validated_records(manifest, exclude)
    present = _tree_files(root) - exclude
    unexpected = sorted(present - expected.keys())
    if unexpected:
        raise ReleaseTrustError(f"Nicht signierte Datei im Release: {unexpected[0][:120]}")
    for relative, record in expected.items():
        try:
            path = _regular_file(root, relative)
        except FileNotFoundError as exc:
            raise ReleaseTrustError(f"Signierte Datei fehlt: {relative[:120]}") from exc
        info = path.stat()
        if info.st_size != record["size"] or _sha256(path) != record["sha256"]:
            raise ReleaseTrustError(f"Datei weicht vom signierten Release ab: {relative[:120]}")
        if (info.st_mode & 0o111) != (record["mode"] & 0o111):
            raise ReleaseTrustError(f"Ausführungsrecht weicht vom signierten Release ab: {relative[:120]}")
    if POLICY_PATH in expected:
        policy_raw = _read_bounded(root / POLICY_PATH, MAX_POLICY_BYTES)
        if kind == "release" and manifest.get("policy_sha256") != hashlib.sha256(policy_raw).hexdigest():
            raise ReleaseTrustError("Release-Richtlinie ist nicht an das Manifest gebunden.")
        policy = load_policy(policy_raw)
    else:
        policy = legacy_policy()
    return {"kind": kind, "version": version, "policy": policy,
            "files": {path: record["sha256"] for path, record in expected.items()},
            "manifest_sha256": hashlib.sha256(raw).hexdigest()}


def _git_show(repository: Path, ref: str, path: str, limit: int) -> bytes | None:
    completed = subprocess.run(["git", "-C", str(repository), "cat-file", "-s", f"{ref}:{path}"],
                               capture_output=True, text=True, timeout=15, check=False)
    if completed.returncode != 0:
        return None
    if int(completed.stdout.strip() or 0) > limit:
        raise ReleaseTrustError(f"{path} in {ref} ist zu groß.")
    return subprocess.run(["git", "-C", str(repository), "show", f"{ref}:{path}"],
                          capture_output=True, timeout=15, check=True).stdout


def inspect_tag(repository: Path, tag: str, allowed_signers: Path) -> dict[str, Any]:
    """Check signature and policy of a fetched tag before any of its files is checked out."""
    raw = _git_show(repository, tag, MANIFEST_PATH, MAX_MANIFEST_BYTES)
    signature = _git_show(repository, tag, SIGNATURE_PATH, 64 * 1024)
    if raw is None or signature is None:
        raise ReleaseTrustError(f"{tag} ist nicht signiert.")
    try:
        _verify_signature(raw, signature, allowed_signers)
    except ValueError as exc:
        raise ReleaseTrustError(f"Signatur von {tag} ist ungültig.") from exc
    manifest = json.loads(raw)
    if manifest.get("format") != RELEASE_FORMAT or manifest.get("version") != tag:
        raise ReleaseTrustError(f"Manifest von {tag} gehört nicht zu diesem Tag.")
    policy_raw = _git_show(repository, tag, POLICY_PATH, MAX_POLICY_BYTES)
    if policy_raw is None or hashlib.sha256(policy_raw).hexdigest() != manifest.get("policy_sha256"):
        raise ReleaseTrustError(f"Release-Richtlinie von {tag} fehlt oder ist nicht signiert.")
    return {"version": tag, "policy": load_policy(policy_raw)}


def installable(policy: dict[str, Any], installed_version: str,
                updater_generation: int = UPDATER_GENERATION) -> tuple[bool, str]:
    """Whether a release may be installed directly from *installed_version* by this updater."""
    if policy["minimum_updater_generation"] > updater_generation:
        return False, "neuere Updater-Generation erforderlich"
    if _version_order(installed_version) < _version_order(policy["minimum_installed_version"]):
        return False, f"Zwischenupdate erforderlich (mindestens {policy['minimum_installed_version']} installiert)"
    return True, ""


def select_online_target(repository: Path, tags: list[str], installed_version: str,
                         allowed_signers: Path, limit: int = 12) -> dict[str, Any]:
    """Pick the newest signed tag this device may install directly, or report why none."""
    from .offline_update import compare_release_to_installed

    newest: dict[str, Any] | None = None
    refused: list[str] = []
    for tag in tags[:limit]:
        try:
            if compare_release_to_installed(tag, installed_version) <= 0:
                break
        except ValueError:
            continue
        try:
            inspected = inspect_tag(repository, tag, allowed_signers)
        except (ReleaseTrustError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            refused.append(f"{tag}: {exc}")
            continue
        newest = newest or inspected
        allowed, reason = installable(inspected["policy"], installed_version)
        if allowed:
            return {"target": tag, "newest": newest["version"], "bridge": tag != newest["version"],
                    "refused": refused}
        refused.append(f"{tag}: {reason}")
    return {"target": "", "newest": newest["version"] if newest else "", "bridge": False, "refused": refused}


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    parser = argparse.ArgumentParser(prog="python -m forensic_triage.release_trust")
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify", help="gestagtes Release vollständig prüfen")
    verify.add_argument("root", type=Path)
    verify.add_argument("allowed_signers", type=Path)
    verify.add_argument("--version")
    verify.add_argument("--installed")
    select = commands.add_parser("select", help="neuesten direkt installierbaren signierten Tag wählen")
    select.add_argument("repository", type=Path)
    select.add_argument("allowed_signers", type=Path)
    select.add_argument("installed")
    select.add_argument("tags", nargs="*")
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            result = verify_release_tree(args.root, args.allowed_signers, args.version)
            if args.installed:
                allowed, reason = installable(result["policy"], args.installed)
                if not allowed:
                    print(f"NICHT DIREKT INSTALLIERBAR: {reason}", file=sys.stderr)
                    return 4
            print(result["version"])
            return 0
        result = select_online_target(args.repository, args.tags, args.installed, args.allowed_signers)
        for line in result["refused"]:
            print(f"abgelehnt: {line}", file=sys.stderr)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (ReleaseTrustError, ValueError, OSError) as exc:
        print(f"RELEASE NICHT VERTRAUENSWÜRDIG: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
