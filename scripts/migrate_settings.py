"""Called by the updater before switching away from the previous release.

Every updater since Alpha 70 runs this script from the *candidate* release, after the
candidate's tests and before any system file or the live release changes. That makes it
the one place where a release can refuse an updater that is too old to install it
safely: an updater before generation 2 (Alpha 90) can neither verify a signed online
release nor run system migrations. If the candidate's release policy requires a newer
updater, this script exits non-zero and the old updater stops without changing anything.
"""
import json
import os
import sys
from pathlib import Path

from forensic_triage.settings import prepare_profiles_as_owner

release_root = Path(__file__).resolve().parents[1]
policy_file = release_root / "deploy" / "release-policy.json"
if policy_file.is_file():
    policy = json.loads(policy_file.read_text(encoding="utf-8"))
    required = int(policy.get("minimum_updater_generation", 1))
    try:
        present = int(os.environ.get("FORENSIC_TRIAGE_UPDATER_GENERATION", "1"))
    except ValueError:
        present = 1
    if present < required:
        print(f"UPDATE ABGELEHNT: Diese Version benötigt Updater-Generation {required}, das Gerät hat {present}. "
              f"Zuerst das Zwischenupdate (mindestens {policy.get('bridge_release', 'v0.2.0-alpha.90')}) "
              "installieren, offline oder online.", file=sys.stderr)
        sys.exit(3)

source = Path(sys.argv[1])
root = Path(sys.argv[2])
try:
    # Writes as the owner of the settings area, never as root through paths it does not control.
    prepare_profiles_as_owner(root, source)
except (OSError, ValueError) as exc:
    print(f"UPDATE ABGELEHNT: Einstellungen konnten nicht sicher übernommen werden: {exc}", file=sys.stderr)
    sys.exit(4)
