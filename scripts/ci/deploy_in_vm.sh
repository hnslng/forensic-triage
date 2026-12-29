# Runs as root INSIDE a test VM (fed by scripts/deploy-test-vm.sh).  $1 = mode, $2 = commit.
set -euo pipefail
MODE="$1"; COMMIT="${2:-}"
[[ -f /etc/triagebox-test-vm ]] || { echo "Abbruch: keine markierte Test-VM." >&2; exit 2; }
CONFIG=/etc/forensic-triage/triage.env
# shellcheck disable=SC1090
source "$CONFIG"
LINK="${FORENSIC_TRIAGE_RUNTIME_LINK:?}"; RELEASES="${FORENSIC_TRIAGE_RELEASES_ROOT:?}"
GIT_ROOT="${FORENSIC_TRIAGE_UPDATE_GIT_ROOT:?}"; GUARD="${FORENSIC_TRIAGE_UPDATE_GUARD_FILE:-/run/forensic-triage-update-requested}"
PORT="${FORENSIC_TRIAGE_WEB_PORT:-8787}"; UNIT=forensic-triage-web.service
current() { readlink -f "$LINK"; }
version() { "$1/.venv/bin/forensic-triage-web" --version | awk '{print $NF}'; }
describe() { echo "aktiv: $(current) | Version $(version "$(current)") | Commit $(git -C "$(current)" rev-parse --short HEAD) | Dienst $(systemctl is-active $UNIT || true)"
  echo "vorher: $([[ -L $LINK.previous ]] && readlink -f "$LINK.previous" || echo -)"; }
if [[ $MODE == status ]]; then describe; exit 0; fi

busy() { # a scan runs in child processes of the service; evidence stays mounted meanwhile
  local group procs
  group="$(systemctl show -p ControlGroup --value $UNIT)"
  for _ in 1 2 3 4 5; do
    procs="$(wc -l </sys/fs/cgroup"$group"/cgroup.procs 2>/dev/null || echo 0)"
    grep -q ' /mnt/forensic-triage-' /proc/mounts && return 0
    (( procs <= 1 )) && return 1
    sleep 2
  done
  return 0
}
claim() { # same lock and guard file as the updater: no parallel update, no new scan or case
  exec 9>/run/forensic-triage-update.lock
  flock -n 9 || { echo "Abbruch: eine Update-Aktion läuft." >&2; exit 3; }
  (umask 077; set -C; echo $$ >"$GUARD") 2>/dev/null || { echo "Abbruch: Update-Sperre ist bereits gesetzt ($GUARD)." >&2; exit 3; }
  trap 'rm -f "$GUARD"' EXIT
  if busy; then echo "Abbruch: Sichtung oder Medienzugriff läuft. Nichts geändert." >&2; exit 3; fi
}
if [[ $MODE == official ]]; then
  if busy; then echo "Abbruch: Sichtung läuft." >&2; exit 3; fi
  systemctl start forensic-triage-update@install.service || true
  cat "${FORENSIC_TRIAGE_UPDATE_STATE_FILE:-/var/lib/forensic-triage/update-status.env}"; describe
  [[ "$(git -C "$(current)" rev-parse HEAD)" == "$COMMIT" ]] || { echo "Abbruch: aktiver Commit entspricht nicht $COMMIT" >&2; exit 1; }
  exit 0
fi

healthy() { # healthy ROOT
  sleep 3
  systemctl is-active --quiet $UNIT && systemctl is-active --quiet nginx.service || return 1
  [[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/api/auth/status)" == 200 ]] || return 1
  [[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/api/cases)" == 401 ]] || return 1
  [[ "$(current)" == "$1" ]]
}
apply() { # apply ROOT: deployment templates of that release, then atomic link switch (as the updater does)
  local root="$1" tmp; tmp="$(mktemp -d)"
  sed "s|@RUNTIME_ROOT@|$LINK|g" "$root/deploy/forensic-triage-web.service.in" >"$tmp/web"
  sed "s|@RUNTIME_ROOT@|$LINK|g" "$root/deploy/forensic-triage-update@.service.in" >"$tmp/update"
  sed "s|@WEB_PORT@|$PORT|g" "$root/deploy/forensic-triage-nginx.conf.in" >"$tmp/nginx"
  cp /etc/nginx/sites-available/forensic-triage "$tmp/nginx.old"
  install -m 0644 "$tmp/nginx" /etc/nginx/sites-available/forensic-triage
  if ! nginx -t -q; then install -m 0644 "$tmp/nginx.old" /etc/nginx/sites-available/forensic-triage; rm -rf "$tmp"; return 1; fi
  install -m 0644 "$tmp/web" /etc/systemd/system/$UNIT
  install -m 0644 "$tmp/update" /etc/systemd/system/forensic-triage-update@.service
  install -m 0644 "$root/deploy/forensic-triage-update-check.timer" /etc/systemd/system/forensic-triage-update-check.timer
  rm -rf "$tmp"; systemctl daemon-reload
  ln -sfn "$root" "$LINK.next"; mv -Tf "$LINK.next" "$LINK"
  systemctl restart $UNIT; systemctl reload nginx.service
}
switch_to() { # switch_to ROOT: activate, health check, restore the old release on failure
  local target="$1" before; before="$(current)"
  if apply "$target" && healthy "$target"; then
    ln -sfn "$before" "$LINK.previous"; echo "Healthcheck bestanden."; describe; return 0
  fi
  echo "FEHLER: neue Version nicht gesund, stelle $before wieder her." >&2
  journalctl -u $UNIT -n 20 --no-pager -o cat >&2 || true
  apply "$before" && healthy "$before" && echo "Vorversion läuft wieder." >&2 ||
    echo "ACHTUNG: Vorversion konnte nicht wiederhergestellt werden; Snapshot-Rollback prüfen." >&2
  return 1
}

case "$MODE" in
  rollback)
    previous="$(readlink -f "$LINK.previous" 2>/dev/null || true)"
    [[ -n $previous && -x $previous/.venv/bin/forensic-triage-web && $previous != "$(current)" ]] || { echo "Keine Vorversion vorhanden."; exit 1; }
    claim; switch_to "$previous" ;;
  deploy)
    [[ $COMMIT =~ ^[0-9a-f]{40}$ ]]
    [[ "$(git -C "$(current)" rev-parse HEAD)" != "$COMMIT" ]] || { echo "Commit ist bereits aktiv."; describe; exit 0; }
    candidate="$RELEASES/test-${COMMIT:0:12}"
    git -C "$GIT_ROOT" fetch -q --no-tags /home/tbxlive/inbox/deploy.bundle "refs/tbx-deploy/candidate:refs/tbx-deploy/${COMMIT:0:12}" 2>/dev/null ||
      git -C "$GIT_ROOT" cat-file -e "$COMMIT^{commit}"
    [[ "$(git -C "$GIT_ROOT" rev-parse "refs/tbx-deploy/${COMMIT:0:12}")" == "$COMMIT" ]]
    install -d -m 0755 "$RELEASES"
    [[ -e $candidate ]] || git -C "$GIT_ROOT" worktree add -q --detach "$candidate" "$COMMIT"
    [[ "$(git -C "$candidate" rev-parse HEAD)" == "$COMMIT" && -z "$(git -C "$candidate" status --porcelain --untracked-files=no)" ]]
    echo "bereite $candidate vor (laufende Version bleibt unverändert) …"
    [[ -x $candidate/.venv/bin/python ]] || python3 -m venv "$candidate/.venv"
    if [[ -f $candidate/deploy/requirements.lock ]]; then
      "$candidate/.venv/bin/python" -m pip install -q --disable-pip-version-check --force-reinstall \
        --require-hashes --only-binary=:all: -r "$candidate/deploy/requirements.lock"
      "$candidate/.venv/bin/python" -m pip install -q --no-index --no-deps --no-build-isolation -e "$candidate"
    else  # commits before Alpha 91 have no hash list
      "$candidate/.venv/bin/python" -m pip install -q -e "$candidate[test]"
    fi
    (cd "$candidate" && .venv/bin/python -m pytest -p no:cacheprovider -q 2>&1 | tail -4; exit "${PIPESTATUS[0]}")
    claim
    if [[ -f $candidate/scripts/migrate_settings.py ]]; then
      "$candidate/.venv/bin/python" "$candidate/scripts/migrate_settings.py" "$FORENSIC_TRIAGE_PROFILE" "$FORENSIC_TRIAGE_SETTINGS_ROOT"
    fi
    switch_to "$candidate" ;;
  *) echo "unbekannter Modus $MODE" >&2; exit 2 ;;
esac
