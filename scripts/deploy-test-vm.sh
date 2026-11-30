#!/usr/bin/env bash
# Mac: controlled deployment of one exact commit to a TRIAGE//BOX test VM.
#   scripts/deploy-test-vm.sh REF                deploy to triagebox-live
#   scripts/deploy-test-vm.sh --rollback         return to the previously active release
#   scripts/deploy-test-vm.sh --status
# Gate: the newest published release goes through the project's own online updater. Any other
# commit needs local PASS reports (levels full and linux) and is installed by the test-only
# path in scripts/ci/deploy_in_vm.sh, which refuses to run on unmarked machines. It never
# touches signature checks, cases, configuration or credentials. See docs/local-ci.md.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"; ENVDIR="${TBX_TESTENV:-$REPO/../triagebox-testenv}"
SSH=(ssh -F "$ENVDIR/ssh_config" -o ConnectTimeout=8 triagebox-live)
[[ -x "$ENVDIR/live/vmroot.sh" ]] || { echo "Testumgebung fehlt: $ENVDIR" >&2; exit 2; }
REF="${1:?REF, --rollback oder --status}"
TMP="$(mktemp -d)"; trap 'git -C "$REPO" update-ref -d refs/tbx-deploy/candidate 2>/dev/null; rm -rf "$TMP"' EXIT
run_in_vm() { # run_in_vm MODE [COMMIT]
  { printf 'set -- %q %q\n' "$1" "${2:-}"; cat "$REPO/scripts/ci/deploy_in_vm.sh"; } >"$TMP/vm.sh"
  "$ENVDIR/live/vmroot.sh" "$TMP/vm.sh" 1800
}
case "$REF" in
  --status) run_in_vm status; exit ;;
  --rollback) run_in_vm rollback; exit ;;
  -*) echo "unbekannte Option $REF" >&2; exit 2 ;;
  WORKTREE) echo "Nur Commits werden verteilt, keine ungeprüften Arbeitsstände." >&2; exit 2 ;;
esac
COMMIT="$(git -C "$REPO" rev-parse --verify "$REF^{commit}")"
newest="$(git -C "$REPO" ls-remote --tags origin 'refs/tags/v*^{}' | sed 's/\^{}$//' |
  awk '{sub("refs/tags/","",$2); print $2" "$1}' | sort -V | tail -1)"
if [[ "${newest#* }" == "$COMMIT" ]]; then
  echo "$REF ist das neueste veröffentlichte Release (${newest% *}): offizieller Online-Updater."
  run_in_vm official "$COMMIT"; exit
fi
python3 - "$ENVDIR/reports/ci" "$COMMIT" <<'PY'
import json, pathlib, sys
root, commit = pathlib.Path(sys.argv[1]), sys.argv[2]
passed = set()
for path in sorted(root.glob("*/report.json")):
    data = json.loads(path.read_text())
    if data["commit"] == commit:  # the newest report of a level decides
        passed.discard(data["level"])
        if data["result"] == "PASS_UNSTABLE":
            print(f"Hinweis: Stufe {data['level']} mit instabilen WebKit-Tests, siehe {path.parent / 'report.md'}")
        if data["result"] in ("PASS", "PASS_WITH_KNOWN_FAILURES", "PASS_UNSTABLE"):
            passed.add(data["level"])
missing = {"full", "linux"} - passed
if missing:
    sys.exit(f"Abbruch: für {commit[:7]} fehlt ein bestandener lokaler Prüflauf der Stufe(n) {', '.join(sorted(missing))}.\n"
             f"Zuerst: scripts/ci/remote.sh <stufe> {commit[:7]}")
PY
git -C "$REPO" update-ref refs/tbx-deploy/candidate "$COMMIT"
git -C "$REPO" bundle create -q "$TMP/deploy.bundle" refs/tbx-deploy/candidate
"${SSH[@]}" 'mkdir -p ~/inbox && cat > ~/inbox/deploy.bundle' <"$TMP/deploy.bundle"
run_in_vm deploy "$COMMIT"
