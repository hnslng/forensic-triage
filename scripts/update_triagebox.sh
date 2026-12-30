#!/usr/bin/env bash

# Deliberate online or signed-offline updater. Every candidate is prepared and
# tested separately; the live release changes only through an atomic symlink.
#
# Updater generation 2 (Alpha 90): every candidate installed by this script must be
# signed (online: release/manifest.json + .sig in the tag; offline: the bundle
# manifest) with a key from the allowed-signers file already installed on the device.
# Only then may the candidate's declarative system migrations run (see
# docs/system-migrations.md). Candidates read FORENSIC_TRIAGE_UPDATER_GENERATION to
# refuse an updater that is too old.
#
# Updater generation 3 (Alpha 91): every change to the system happens inside a journalled
# transaction (src/forensic_triage/update_transaction.py, docs/update-recovery.md). After any
# interruption the device returns completely to the old release or finishes the new one.
set -euo pipefail
export FORENSIC_TRIAGE_UPDATER_GENERATION=3

ACTION="${1:-}"
CONFIG_FILE="/etc/forensic-triage/triage.env"
LOCK_FILE="/run/forensic-triage-update.lock"
SCRIPT_ROOT="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# Alpha 91: root follows no path component that the web service could replace (safe_paths.py).
SAFE_PATHS=(python3 -I "$SCRIPT_ROOT/src/forensic_triage/safe_paths.py")

if [[ "$ACTION" != "check" && "$ACTION" != "install" && "$ACTION" != "offline" ]]; then
  echo "Verwendung: $0 check|install|offline" >&2
  exit 2
fi
if [[ -r "$CONFIG_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$CONFIG_FILE"
fi
RUNTIME_LINK="${FORENSIC_TRIAGE_RUNTIME_LINK:-/opt/triagebox-current}"
RELEASES_ROOT="${FORENSIC_TRIAGE_RELEASES_ROOT:-/opt/triagebox-releases}"
STATE_FILE="${FORENSIC_TRIAGE_UPDATE_STATE_FILE:-/var/lib/forensic-triage/update-status.env}"
UPDATE_ENABLED="${FORENSIC_TRIAGE_UPDATE_ENABLED:-true}"
UPDATE_REMOTE="${FORENSIC_TRIAGE_UPDATE_REMOTE:-origin}"
UPDATE_GIT_ROOT="${FORENSIC_TRIAGE_UPDATE_GIT_ROOT:-/opt/triagebox}"
ALLOWED_SIGNERS="${FORENSIC_TRIAGE_OFFLINE_UPDATE_ALLOWED_SIGNERS:-/etc/forensic-triage/offline-update-allowed-signers}"
GUARD_FILE="${FORENSIC_TRIAGE_UPDATE_GUARD_FILE:-/run/forensic-triage-update-requested}"
LOCK_DIR="${FORENSIC_TRIAGE_LOCK_DIR:-$(dirname "$GUARD_FILE")/forensic-triage-locks}"
MIGRATION_STATE="${FORENSIC_TRIAGE_MIGRATION_STATE:-/var/lib/forensic-triage/system-migrations.json}"
export FORENSIC_TRIAGE_MIGRATION_STATE="$MIGRATION_STATE"
HEALTH_SECONDS="${FORENSIC_TRIAGE_UPDATE_HEALTH_SECONDS:-30}"
# Private working copy of an uploaded package; the spool itself is never used after the copy.
UPDATE_WORK_BASE="$(dirname "$MIGRATION_STATE")/update-work"
UPDATE_WORK="$UPDATE_WORK_BASE.$$"
SPOOL_PACKAGE="$("${SAFE_PATHS[@]}" package-path "${FORENSIC_TRIAGE_OFFLINE_UPDATE_FILE:-}")"
OFFLINE_PACKAGE="$UPDATE_WORK/offline-update.tbu"
OFFLINE_MAX_BYTES="${FORENSIC_TRIAGE_OFFLINE_UPDATE_MAX_BYTES:-268435456}"
# Status, history and locks are written by root: refuse before the first write if anyone else could
# redirect them. No status can be written safely in that case; the message goes to the journal.
"${SAFE_PATHS[@]}" require-private "$(dirname "$STATE_FILE")" "$(dirname "$MIGRATION_STATE")" \
  "$(dirname "$LOCK_FILE")" "$(dirname "$GUARD_FILE")" "$LOCK_DIR"
TRANSACTION=(python3 -I "$SCRIPT_ROOT/src/forensic_triage/update_transaction.py" --private "$(dirname "$MIGRATION_STATE")")
TRANSACTION_DIR="$(dirname "$MIGRATION_STATE")/update-transaction"
target=""
current_version="unbekannt"
failure_message="UPDATE KONNTE NICHT SICHER ABGESCHLOSSEN WERDEN"
finished=false
guard_owned=false
lock_owned=false

write_status() {
  local state="$1" message="$2" available="${3:-}" current="${4:-}"
  install -d -m 0750 "$(dirname "$STATE_FILE")"
  # Subshell: the restrictive umask must not leak into the release preparation.
  (
    umask 077
    {
      printf 'STATE=%q\n' "$state"
      printf 'MESSAGE=%q\n' "$message"
      printf 'AVAILABLE_VERSION=%q\n' "$available"
      printf 'CURRENT_VERSION=%q\n' "$current"
      printf 'UPDATED_AT=%q\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } >"${STATE_FILE}.new"
    # Durable: a power loss must not leave an empty status behind.
    sync "${STATE_FILE}.new"
    mv -f "${STATE_FILE}.new" "$STATE_FILE"
    sync "$(dirname "$STATE_FILE")"
  )
}

on_exit() {
  local result=$?
  trap - EXIT
  if (( result != 0 )) && [[ "$lock_owned" == "true" && -d "$TRANSACTION_DIR" ]]; then
    # Restores files, accounts, links and services, checks the old release and writes the status.
    "${TRANSACTION[@]}" recover --live --lock-held --reason "$failure_message" && finished=true
    [[ -d "$TRANSACTION_DIR" ]] && finished=true   # failed: the status names the required action
  fi
  if [[ "$ACTION" == "offline" ]]; then
    "${SAFE_PATHS[@]}" discard "$SPOOL_PACKAGE" || true
    rm -rf -- "$UPDATE_WORK"
  fi
  if [[ "$guard_owned" == "true" ]]; then
    rm -f -- "$GUARD_FILE"
  fi
  if (( result != 0 )) && [[ "$finished" != "true" ]]; then
    write_status "error" "$failure_message" "$target" "$current_version" || true
  fi
  exit "$result"
}
trap on_exit EXIT

if [[ "$UPDATE_ENABLED" != "true" ]]; then
  # The web service may already have reserved an installation; give that back.
  if [[ "$ACTION" != "check" ]]; then rm -f -- "$GUARD_FILE"; fi
  write_status "disabled" "UPDATES SIND IN DER KONFIGURATION DEAKTIVIERT"
  finished=true
  exit 0
fi

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  write_status "busy" "EINE UPDATE-AKTION LÄUFT BEREITS"
  finished=true
  exit 0
fi
if [[ -d "$TRANSACTION_DIR" && "$ACTION" == "check" ]]; then
  finished=true   # an unfinished update keeps its status; a check must not cover it up
  exit 1
fi
if [[ "$ACTION" == "install" || "$ACTION" == "offline" ]]; then
  (umask 077; printf '%s\n' "$$" >"$GUARD_FILE")
  guard_owned=true
  # New sightings are blocked by the guard now. A running one holds this lock.
  # 0711: the web service passes the directory to reach the activity lock, nothing more.
  install -d -m 0711 "$LOCK_DIR"
  exec 8>>"$LOCK_DIR/activity.lock"
  if ! flock -w 10 -x 8; then
    failure_message="UPDATE WÄHREND EINER LAUFENDEN SICHTUNG NICHT ZULÄSSIG"
    exit 1
  fi
  lock_owned=true
  # Left behind by an updater that was killed: finish or undo it before anything else.
  if ! "${TRANSACTION[@]}" recover --live --lock-held; then
    finished=true
    exit 1
  fi
  # From Alpha 90 there is no recovery unit yet; it must also cover the long preparation below.
  failure_message="WIEDERHERSTELLUNGSDIENST KONNTE NICHT EINGERICHTET WERDEN"
  "${TRANSACTION[@]}" install-recovery
  failure_message="UPDATE KONNTE NICHT SICHER ABGESCHLOSSEN WERDEN"
fi

CURRENT_ROOT="$(readlink -f "$RUNTIME_LINK" 2>/dev/null || true)"
if [[ -z "$CURRENT_ROOT" || ! -x "$CURRENT_ROOT/.venv/bin/forensic-triage-web" ]]; then
  failure_message="AKTUELLE INSTALLATION IST NICHT VOLLSTÄNDIG"
  exit 1
fi
current_version="$("$CURRENT_ROOT/.venv/bin/forensic-triage-web" --version 2>/dev/null | awk '{print $NF}' || printf 'unbekannt')"
if [[ ! "$current_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?$ ]]; then
  # A release that does not start (e.g. after a blocked, acknowledged migration failure) must stay
  # updatable: read the version from the package instead of the application entry point.
  current_version="$("$CURRENT_ROOT/.venv/bin/python" -c 'import forensic_triage; print(forensic_triage.__version__)' \
    2>/dev/null || printf 'unbekannt')"
fi
TRUST=("$CURRENT_ROOT/.venv/bin/python" -m forensic_triage.release_trust)
if [[ "$ACTION" != "check" ]] && ! "$CURRENT_ROOT/.venv/bin/python" -m forensic_triage.system_migrations \
    --state "$MIGRATION_STATE" blockers >/dev/null; then
  failure_message="SYSTEMMIGRATION ERFORDERT WIEDERHERSTELLUNG – UPDATES GESPERRT"
  exit 1
fi
# The signature key decides what runs as root: only root may be able to change it.
failure_message="PRÜFSCHLÜSSEL ODER KONFIGURATION LIEGT IN EINEM UNGESCHÜTZTEN VERZEICHNIS"
"${SAFE_PATHS[@]}" require-private "$(dirname "$ALLOWED_SIGNERS")" "$(dirname "$CONFIG_FILE")"
failure_message="UPDATE KONNTE NICHT SICHER ABGESCHLOSSEN WERDEN"
candidate=""
if [[ "$ACTION" == "offline" ]]; then
  write_status "installing" "OFFLINE-PAKET WIRD SIGNATURGEPRÜFT" "" "$current_version"
  if [[ ! -r "$ALLOWED_SIGNERS" && -r "$CURRENT_ROOT/deploy/offline-update-allowed-signers" ]]; then
    ALLOWED_SIGNERS="$CURRENT_ROOT/deploy/offline-update-allowed-signers"
  fi
  failure_message="OFFLINE-PAKET ODER ÖFFENTLICHER PRÜFSCHLÜSSEL FEHLT ODER IST UNZULÄSSIG"
  [[ -r "$ALLOWED_SIGNERS" ]] || exit 1
  "${SAFE_PATHS[@]}" ingest "$SPOOL_PACKAGE" "$OFFLINE_PACKAGE" "$OFFLINE_MAX_BYTES"
  failure_message="OFFLINE-PAKET IST UNGÜLTIG, NICHT FREIGEGEBEN ODER NICHT KOMPATIBEL"
  if ! target="$("$CURRENT_ROOT/.venv/bin/python" "$CURRENT_ROOT/scripts/prepare_offline_update.py" \
      "$OFFLINE_PACKAGE" "$RELEASES_ROOT" "$ALLOWED_SIGNERS" "$current_version" "$CURRENT_ROOT")"; then
    exit 1
  fi
  if [[ ! "$target" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]]; then
    failure_message="OFFLINE-PAKET HAT EINE UNGÜLTIGE VERSION"
    exit 1
  fi
  candidate="$RELEASES_ROOT/$target"
  verify_result=0
  "${TRUST[@]}" verify "$candidate" "$ALLOWED_SIGNERS" --version "$target" --installed "$current_version" >/dev/null \
    || verify_result=$?
  if (( verify_result == 4 )); then
    failure_message="OFFLINE-RELEASE IST NICHT DIREKT INSTALLIERBAR (ZWISCHENUPDATE ODER NEUERER UPDATER ERFORDERLICH)"
    exit 1
  elif (( verify_result != 0 )); then
    failure_message="SIGNATUR ODER INHALT DES OFFLINE-RELEASES IST UNGÜLTIG"
    exit 1
  fi
  write_status "installing" "OFFLINE-RELEASE WIRD GETRENNT VORBEREITET" "$target" "$current_version"
  # Always a fresh copy: after a power loss an earlier one may exist with empty files.
  rm -rf -- "$candidate/.venv" "$candidate/.venv.new" "$candidate"/.venv.unvollstaendig.*
  cp -a "$CURRENT_ROOT/.venv" "$candidate/.venv.new"
  mv "$candidate/.venv.new" "$candidate/.venv"
  failure_message="OFFLINE-RELEASE KONNTE NICHT INSTALLIERT ODER GETESTET WERDEN"
  "$candidate/.venv/bin/python" -m pip install --no-index --no-deps --no-build-isolation -e "$candidate"
else
  if git -C "$CURRENT_ROOT" rev-parse --is-inside-work-tree 2>/dev/null | grep -qx true; then
    UPDATE_GIT_ROOT="$CURRENT_ROOT"
  elif ! git -C "$UPDATE_GIT_ROOT" rev-parse --is-inside-work-tree 2>/dev/null | grep -qx true; then
    failure_message="GIT-QUELLE FÜR ONLINE-UPDATES IST NICHT VERFÜGBAR"
    exit 1
  fi
  if [[ -n "$(git -C "$UPDATE_GIT_ROOT" status --porcelain --untracked-files=no)" ]]; then
    failure_message="LOKALE CODEÄNDERUNGEN VERHINDERN EIN SICHERES ONLINE-UPDATE"
    exit 1
  fi
  write_status "checking" "FREIGEGEBENE VERSION WIRD GEPRÜFT" "" "$current_version"
  failure_message="GIT-REPOSITORY NICHT ERREICHBAR ODER NICHT BERECHTIGT"
  git -c core.fsync=all -C "$UPDATE_GIT_ROOT" fetch --prune --tags "$UPDATE_REMOTE"
  mapfile -t tags < <(git -C "$UPDATE_GIT_ROOT" tag --list 'v[0-9]*' --sort=-version:refname | head -n 12)
  if (( ${#tags[@]} == 0 )); then
    failure_message="KEINE FREIGEGEBENE VERSION GEFUNDEN"
    exit 1
  fi
  failure_message="SIGNATUR DER FREIGEGEBENEN VERSION KONNTE NICHT GEPRÜFT WERDEN"
  selection="$("${TRUST[@]}" select "$UPDATE_GIT_ROOT" "$ALLOWED_SIGNERS" "$current_version" "${tags[@]}")"
  target="$(printf '%s' "$selection" | "$CURRENT_ROOT/.venv/bin/python" -c 'import json,sys; print(json.load(sys.stdin)["target"])')"
  newest="$(printf '%s' "$selection" | "$CURRENT_ROOT/.venv/bin/python" -c 'import json,sys; print(json.load(sys.stdin)["newest"])')"
  if [[ -z "$target" ]]; then
    newer_unsigned="$("$CURRENT_ROOT/.venv/bin/python" -c \
      'import sys; from forensic_triage.offline_update import compare_release_to_installed as c; print(int(c(sys.argv[1], sys.argv[2]) > 0))' \
      "${tags[0]}" "$current_version" 2>/dev/null || echo 0)"
    if [[ -n "$newest" ]]; then
      write_status "error" "NEUERE VERSION $newest IST VON DIESEM GERÄT NICHT DIREKT INSTALLIERBAR" "$newest" "$current_version"
      finished=true
      exit 1
    elif [[ "$newer_unsigned" == "1" ]]; then
      write_status "error" "NEUERE VERSION IST NICHT SIGNIERT – INSTALLATION VERWEIGERT" "${tags[0]}" "$current_version"
      finished=true
      exit 1
    fi
    target="${tags[0]}"
  fi
  failure_message="INSTALLIERTE UND FREIGEGEBENE VERSION SIND NICHT VERGLEICHBAR"
  if ! target_relation="$("$CURRENT_ROOT/.venv/bin/python" -c \
      'import sys; from forensic_triage.offline_update import compare_release_to_installed; print(compare_release_to_installed(sys.argv[1], sys.argv[2]))' \
      "$target" "$current_version")"; then
    exit 1
  fi
  if [[ ! "$target_relation" =~ ^-?[01]$ ]]; then
    exit 1
  fi
  if [[ "$ACTION" == "check" ]]; then
    if (( target_relation == 0 )); then
      write_status "current" "AKTUELLE VERSION IST BEREITS INSTALLIERT" "$target" "$current_version"
    elif (( target_relation < 0 )); then
      write_status "current" "KEINE NEUERE FREIGEGEBENE VERSION VERFÜGBAR" "$target" "$current_version"
    elif [[ -n "$newest" && "$newest" != "$target" ]]; then
      write_status "available" "ZWISCHENUPDATE AUF $target ERFORDERLICH, DANACH $newest" "$target" "$current_version"
    else
      write_status "available" "UPDATE IST BEREIT ZUR INSTALLATION" "$target" "$current_version"
    fi
    finished=true
    exit 0
  fi
  if (( target_relation <= 0 )); then
    if (( target_relation == 0 )); then
      write_status "current" "AKTUELLE VERSION IST BEREITS INSTALLIERT" "$target" "$current_version"
    else
      write_status "current" "KEINE NEUERE FREIGEGEBENE VERSION VERFÜGBAR" "$target" "$current_version"
    fi
    finished=true
    exit 0
  fi
  safe_target="${target//[^A-Za-z0-9._-]/_}"
  candidate="$RELEASES_ROOT/$safe_target"
  install -d -m 0755 "$RELEASES_ROOT"
  # A checkout left by an earlier, failed attempt is never reused (it may be incomplete or
  # manipulated); it is not the active release, so it is replaced by a fresh checkout.
  if [[ -e "$candidate" && "$(readlink -f "$candidate")" != "$CURRENT_ROOT" ]]; then
    git -C "$UPDATE_GIT_ROOT" worktree remove --force "$candidate" 2>/dev/null || rm -rf -- "$candidate"
    git -C "$UPDATE_GIT_ROOT" worktree prune
  fi
  if [[ ! -e "$candidate" ]]; then
    write_status "installing" "NEUE VERSION WIRD GETRENNT VORBEREITET" "$target" "$current_version"
    failure_message="GIT-RELEASE KONNTE NICHT VORBEREITET WERDEN"
    git -c core.fsync=all -C "$UPDATE_GIT_ROOT" worktree add --detach "$candidate" "$target"
  fi
  # Nothing from the candidate runs before every file matches the signed manifest.
  failure_message="SIGNATUR ODER INHALT DER NEUEN VERSION IST UNGÜLTIG"
  "${TRUST[@]}" verify "$candidate" "$ALLOWED_SIGNERS" --version "$target" --installed "$current_version" >/dev/null
  if [[ ! -x "$candidate/.venv/bin/python" ]]; then
    python3 -m venv "$candidate/.venv"
  fi
  # Only wheels whose SHA-256 is listed in the signed release are accepted; nothing is built
  # from source and pip itself stays the one from the Debian package.
  failure_message="ABHÄNGIGKEITEN FEHLEN ODER ENTSPRECHEN NICHT DER SIGNIERTEN SPERRLISTE"
  "$candidate/.venv/bin/python" -m pip install --disable-pip-version-check --no-input \
    --require-hashes --only-binary=:all: -r "$candidate/deploy/requirements.lock"
  failure_message="ONLINE-RELEASE KONNTE NICHT INSTALLIERT ODER GETESTET WERDEN"
  "$candidate/.venv/bin/python" -m pip install --no-index --no-deps --no-build-isolation -e "$candidate"
fi

"$candidate/.venv/bin/python" -m pytest "$candidate/tests" -q
printf '%s\n' "$target" >"$candidate/.triagebox-release.new"
mv -f "$candidate/.triagebox-release.new" "$candidate/.triagebox-release"

# Preserve operator settings before the release path changes.
settings_root="${FORENSIC_TRIAGE_SETTINGS_ROOT:-$(dirname "${FORENSIC_TRIAGE_CASEFILES_ROOT:-$CURRENT_ROOT/casefiles}")/settings}"
profile_source="${FORENSIC_TRIAGE_PROFILE:-$CURRENT_ROOT/profiles/default.yaml}"
if [[ -f "$candidate/scripts/migrate_settings.py" ]]; then
  "$candidate/.venv/bin/python" "$candidate/scripts/migrate_settings.py" "$profile_source" "$settings_root"
fi

# Declarative system migrations of the verified candidate (docs/system-migrations.md).
# The tree is verified again with the CURRENT code right before; tests ran in between.
failure_message="SIGNATUR ODER INHALT DER NEUEN VERSION IST UNGÜLTIG"
"${TRUST[@]}" verify "$candidate" "$ALLOWED_SIGNERS" --version "$target" --installed "$current_version" >/dev/null
web_port="${FORENSIC_TRIAGE_WEB_PORT:-8787}"
trusted_key_target="${FORENSIC_TRIAGE_OFFLINE_UPDATE_ALLOWED_SIGNERS:-/etc/forensic-triage/offline-update-allowed-signers}"
target_version="$("$candidate/.venv/bin/python" -c 'import forensic_triage; print(forensic_triage.__version__)')"
write_status "installing" "BISHERIGER ZUSTAND WIRD GESICHERT" "$target" "$current_version"
failure_message="BISHERIGER ZUSTAND KONNTE NICHT GESICHERT WERDEN – KEINE ÄNDERUNG VORGENOMMEN"
directories=(--directory "$settings_root" --directory "$(dirname "$SPOOL_PACKAGE")")
for directory in "${FORENSIC_TRIAGE_CASEFILES_ROOT:-}" "${FORENSIC_TRIAGE_RESULTS_ROOT:-}"; do
  if [[ -n "$directory" ]]; then directories+=(--directory "$directory"); fi
done
"${TRANSACTION[@]}" begin --candidate "$candidate" --runtime-link "$RUNTIME_LINK" \
  --config "$(dirname "$CONFIG_FILE")" --signers "$trusted_key_target" --migration-state "$MIGRATION_STATE" \
  --status "$STATE_FILE" --credentials "${FORENSIC_TRIAGE_WEB_AUTH_FILE:-/etc/forensic-triage/web-auth.json}" \
  "${directories[@]}" --target "$target" --target-version "$target_version" \
  --previous-version "$current_version" --web-port "$web_port" --health-seconds "$HEALTH_SECONDS"
# From here on every failure is undone by on_exit, a kill by the unit, a power loss at boot.

write_status "installing" "SYSTEMMIGRATIONEN WERDEN GEPRÜFT" "$target" "$current_version"
failure_message="SYSTEMMIGRATION FEHLGESCHLAGEN"
set +e
FORENSIC_TRIAGE_RUNTIME_LINK="$RUNTIME_LINK" \
  "$candidate/.venv/bin/python" -m forensic_triage.system_migrations --state "$MIGRATION_STATE" apply \
  --release-root "$candidate" --release-version "$target" --installed-version "$current_version" \
  --allowed-signers "$ALLOWED_SIGNERS"
migration_result=$?
set -e
if (( migration_result != 0 )); then
  if (( migration_result != 7 )); then failure_message="SYSTEMMIGRATION ABGELEHNT"; fi
  exit 1
fi

# Apply deployment templates from the tested candidate before switching code.
failure_message="SYSTEMKONFIGURATION DER NEUEN VERSION KONNTE NICHT INSTALLIERT WERDEN"
nginx_site="/etc/nginx/sites-available/forensic-triage"
temp_web_service="$(mktemp)"
temp_update_service="$(mktemp)"
temp_nginx="$(mktemp)"
sed "s|@RUNTIME_ROOT@|$RUNTIME_LINK|g" "$candidate/deploy/forensic-triage-web.service.in" >"$temp_web_service"
sed "s|@RUNTIME_ROOT@|$RUNTIME_LINK|g" "$candidate/deploy/forensic-triage-update@.service.in" >"$temp_update_service"
sed "s|@WEB_PORT@|$web_port|g" "$candidate/deploy/forensic-triage-nginx.conf.in" >"$temp_nginx"
install -o root -g root -m 0644 "$temp_web_service" /etc/systemd/system/forensic-triage-web.service
install -o root -g root -m 0644 "$temp_update_service" /etc/systemd/system/forensic-triage-update@.service
install -o root -g root -m 0644 "$candidate/deploy/forensic-triage-update-check.timer" /etc/systemd/system/forensic-triage-update-check.timer
install -o root -g root -m 0644 "$temp_nginx" "$nginx_site"
install -d -o root -g root -m 0755 /etc/systemd/journald.conf.d
install -o root -g root -m 0644 "$candidate/deploy/forensic-triage-journald.conf" /etc/systemd/journald.conf.d/forensic-triage.conf
install -d -o root -g root -m 0750 "$(dirname "$trusted_key_target")"
install -o root -g root -m 0644 "$candidate/deploy/offline-update-allowed-signers" "$trusted_key_target"
install -d -o root -g systemd-journal -m 2755 /var/log/journal
rm -f "$temp_web_service" "$temp_update_service" "$temp_nginx"
if ! nginx -t; then
  failure_message="SYSTEMKONFIGURATION DER NEUEN VERSION IST UNGÜLTIG"
  exit 1
fi
systemctl daemon-reload
systemctl restart systemd-journald.service
journalctl --flush

failure_message="NEUE VERSION KONNTE NICHT AKTIVIERT WERDEN"
"${TRANSACTION[@]}" mark-switching
rm -f -- "${RUNTIME_LINK}.next"
ln -s "$candidate" "${RUNTIME_LINK}.next"
mv -Tf "${RUNTIME_LINK}.next" "$RUNTIME_LINK"
systemctl restart forensic-triage-web.service
# A running root helper must not keep the code of the previous release (no effect while it is stopped).
systemctl try-restart triagebox-helper.service
systemctl reload nginx.service
# Healthy: the service runs from the new release and answers, and every unit named in the signed
# release policy (health_units, e.g. the root helper from Alpha 92 on) is active.
failure_message="NEUE VERSION KONNTE NICHT STARTEN"
"${TRANSACTION[@]}" health --candidate "$candidate" --web-port "$web_port" --health-seconds "$HEALTH_SECONDS"
failure_message="UPDATE KONNTE NICHT ABGESCHLOSSEN WERDEN"
"${TRANSACTION[@]}" commit   # the one durable write that decides; also writes the status
finished=true
