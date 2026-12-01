#!/usr/bin/env python3
"""Sign the tracked tree of a release before tagging it (updater generation 2, Alpha 90+).

Usage (clean working tree, version in pyproject.toml already set):
    python scripts/sign_release.py v0.2.0-alpha.91
    git add release/manifest.json release/manifest.sig && git commit -m "release: sign v0.2.0-alpha.91"
    git tag v0.2.0-alpha.91

The manifest covers every file of `git ls-files` except the manifest itself. The key is the
offline-update signing key (TRIAGEBOX_UPDATE_SIGNING_KEY or ~/.config/triagebox/offline-update-signing).
"""

import argparse
import os
import subprocess
from pathlib import Path

from forensic_triage.release_trust import MANIFEST_PATH, SIGNATURE_PATH, build_release_manifest, verify_release_tree


def main() -> None:
    parser = argparse.ArgumentParser(description="Release-Baum signieren (Updater-Generation 2)")
    parser.add_argument("tag")
    parser.add_argument("--repository", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--key", type=Path, default=Path(os.environ.get(
        "TRIAGEBOX_UPDATE_SIGNING_KEY", "~/.config/triagebox/offline-update-signing")).expanduser())
    args = parser.parse_args()
    repo = args.repository
    dirty = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=normal"],
                           capture_output=True, text=True, check=True).stdout.splitlines()
    dirty = [line for line in dirty if line[3:] not in {MANIFEST_PATH, SIGNATURE_PATH}]
    if dirty:
        raise SystemExit("Arbeitsbaum ist nicht sauber; nur committete Dateien werden signiert:\n" + "\n".join(dirty[:10]))
    files = subprocess.run(["git", "-C", str(repo), "ls-files"], capture_output=True, text=True, check=True).stdout.split("\n")
    manifest = build_release_manifest(repo, [f for f in files if f], args.tag, args.key)
    print(f"Signiert: {args.tag}, {len(manifest['files'])} Dateien, Richtlinie {manifest['policy_sha256'][:12]}")
    export = Path(subprocess.run(["mktemp", "-d"], capture_output=True, text=True, check=True).stdout.strip())
    try:  # self-check on an export of exactly the tracked files (the checkout may hold ignored build output)
        archive = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", "HEAD"], capture_output=True,
                                 check=True).stdout
        subprocess.run(["tar", "-xf", "-", "-C", str(export)], input=archive, check=True)
        for name in (MANIFEST_PATH, SIGNATURE_PATH):
            (export / name).parent.mkdir(parents=True, exist_ok=True)
            (export / name).write_bytes((repo / name).read_bytes())
        verify_release_tree(export, repo / "deploy" / "offline-update-allowed-signers", args.tag)
        print("Selbstprüfung gegen deploy/offline-update-allowed-signers: ok")
    finally:
        subprocess.run(["rm", "-rf", str(export)], check=False)


if __name__ == "__main__":
    main()
