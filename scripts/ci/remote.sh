#!/usr/bin/env bash
# Mac: run a local CI level for a commit inside the DEV VM and fetch the report.
#   scripts/ci/remote.sh quick|full|linux [REF|WORKTREE]      (default: HEAD)
# The test environment (SSH config, VM scripts, harness) lives outside the repository:
#   TBX_TESTENV (default: ../triagebox-testenv). Nothing is pushed anywhere.
set -euo pipefail
LEVEL="${1:?quick|full|linux}"; REF="${2:-HEAD}"
[[ $LEVEL =~ ^(quick|full|linux)$ ]] || { echo "unbekannte Stufe: $LEVEL" >&2; exit 2; }
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
ENVDIR="${TBX_TESTENV:-$REPO/../triagebox-testenv}"
[[ -f "$ENVDIR/ssh_config" ]] || { echo "Testumgebung fehlt: $ENVDIR" >&2; exit 2; }
SSH=(ssh -F "$ENVDIR/ssh_config" -o ConnectTimeout=8 triagebox-dev)
"${SSH[@]}" true 2>/dev/null || { "$ENVDIR/host/vm.sh" start >/dev/null
  for _ in $(seq 60); do "${SSH[@]}" true 2>/dev/null && break; perl -e 'sleep 4'; done; }
BRANCH="$(git -C "$REPO" branch --show-current)"
if [[ $REF == WORKTREE ]]; then
  COMMIT="$("$ENVDIR/host/snapshot-commit.sh" "$REPO")"; BRANCH="$BRANCH+nicht-committet"
else
  COMMIT="$(git -C "$REPO" rev-parse "$REF^{commit}")"
fi
RUNNER="$(git -C "$REPO" rev-parse HEAD)"
git -C "$REPO" diff --quiet HEAD -- scripts/ci && [[ -z "$(git -C "$REPO" status --porcelain -- scripts/ci)" ]] || RUNNER="$RUNNER+geändert"
echo "prüfe $(git -C "$REPO" log -1 --format='%h %s' "$COMMIT") in triagebox-dev, Stufe $LEVEL"
TMP="$(mktemp -d)"; trap 'git -C "$REPO" update-ref -d refs/tbx-ci/candidate; rm -rf "$TMP"' EXIT
git -C "$REPO" update-ref refs/tbx-ci/candidate "$COMMIT"
git -C "$REPO" bundle create -q "$TMP/candidate.bundle" refs/tbx-ci/candidate
COPYFILE_DISABLE=1 tar --no-xattrs -C "$REPO/scripts/ci" --exclude=__pycache__ -cf "$TMP/runner.tar" .
"${SSH[@]}" 'mkdir -p ~/ci ~/ci-reports'
for f in candidate.bundle runner.tar; do "${SSH[@]}" "cat > ~/ci/$f" < "$TMP/$f"; done
rc=0
if [[ $LEVEL == linux ]]; then
  "${SSH[@]}" "sudo -n tbx-itest run ci-linux $COMMIT '$BRANCH' '$RUNNER'" || rc=$?
  REMOTE=/var/lib/triagebox-ci/reports
else
  "${SSH[@]}" "set -e; rm -rf ~/ci/runner ~/ci/repo; mkdir -p ~/ci/runner; tar -xf ~/ci/runner.tar -C ~/ci/runner
    git init -q --bare -b candidate ~/ci/repo
    git -C ~/ci/repo fetch -q ~/ci/candidate.bundle refs/tbx-ci/candidate:refs/heads/candidate
    export PATH=\$HOME/toolchains/node22/bin:\$PATH TBX_CI_PYTHON=\$HOME/toolchains/python311/bin/python3
    \$TBX_CI_PYTHON ~/ci/runner/run.py $LEVEL --repo ~/ci/repo --ref $COMMIT --branch '$BRANCH' --runner-commit '$RUNNER' --report-dir ~/ci-reports" || rc=$?
  REMOTE='~/ci-reports'
fi
latest="$("${SSH[@]}" "ls -1 $REMOTE | grep -- '-$LEVEL-${COMMIT:0:7}\$' | tail -1")"
if [[ -n $latest ]]; then
  mkdir -p "$ENVDIR/reports/ci"
  "${SSH[@]}" "tar -czf - -C $REMOTE $latest" | tar -xzf - -C "$ENVDIR/reports/ci"
  echo "Bericht lokal: $ENVDIR/reports/ci/$latest/report.md"
fi
exit $rc
