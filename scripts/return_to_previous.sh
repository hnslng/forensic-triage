#!/usr/bin/env bash
# Manual return to the previously installed release (docs/update-recovery.md). Run as root.
# The service files belong to a release: Alpha 91 expects a web service with root rights, Alpha 92 one
# without. Therefore they are switched together with the link.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Bitte mit sudo ausführen: sudo $0" >&2; exit 1; fi
CONFIG_FILE="/etc/forensic-triage/triage.env"
setting() { sed -n "s/^$1=//p" "$CONFIG_FILE" | tail -n 1 | tr -d '"'; }
LINK="$(setting FORENSIC_TRIAGE_RUNTIME_LINK)"; LINK="${LINK:-/opt/triagebox-current}"
GUARD="$(setting FORENSIC_TRIAGE_UPDATE_GUARD_FILE)"; GUARD="${GUARD:-/run/forensic-triage-update-requested}"
LOCKS="$(setting FORENSIC_TRIAGE_LOCK_DIR)"; LOCKS="${LOCKS:-$(dirname "$GUARD")/forensic-triage-locks}"
CURRENT="$(readlink -f "$LINK")"
PREVIOUS="$(readlink -f "$LINK.previous" || true)"
UNITS=/etc/systemd/system

if [[ -z "$PREVIOUS" || "$PREVIOUS" == "$CURRENT" || ! -x "$PREVIOUS/.venv/bin/forensic-triage-web" ||
      ! -f "$PREVIOUS/deploy/forensic-triage-web.service.in" ]]; then
  echo "Es gibt keine vollständige Vorversion." >&2; exit 1
fi
if [[ -d /var/lib/forensic-triage/update-transaction || -e "$GUARD" ]]; then
  echo "Ein Update ist angefordert oder nicht abgeschlossen. Nichts geändert." >&2; exit 1
fi
exec 9>>/run/forensic-triage-update.lock
flock -n 9 || { echo "Eine Update-Aktion läuft. Nichts geändert." >&2; exit 1; }
install -d -m 0711 "$LOCKS"
exec 8>>"$LOCKS/activity.lock"
flock -n -x 8 || { echo "Eine Sichtung oder Auswertung läuft. Nichts geändert." >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
activate() { # activate RELEASE: service files of that release, then its code
  local unit
  for unit in forensic-triage-web.service forensic-triage-update@.service; do
    sed -e "s|@RUNTIME_ROOT@|$LINK|g" -e "s|@PROJECT_ROOT@|$1|g" "$1/deploy/$unit.in" >"$WORK/$unit"
    install -o root -g root -m 0644 "$WORK/$unit" "$UNITS/$unit.new"
    sync "$UNITS/$unit.new"
    mv -f "$UNITS/$unit.new" "$UNITS/$unit"
  done
  ln -sfn "$1" "$LINK.next"
  mv -Tf "$LINK.next" "$LINK"
  sync -f "$UNITS"; sync -f "$(dirname "$LINK")"
  systemctl daemon-reload
  systemctl restart forensic-triage-web.service || return 1
  systemctl try-restart triagebox-helper.service 2>/dev/null || true
  sleep 3
  systemctl is-active --quiet forensic-triage-web.service
}

if activate "$PREVIOUS"; then
  # Its web service runs as root: the stored data gets its previous owners back (docs/web-service.md).
  if ! grep -q '^User=triagebox-web$' "$UNITS/forensic-triage-web.service" && [[ -d /var/lib/triagebox-ownership ]]; then
    python3 -I "$CURRENT/src/forensic_triage/web_prepare.py" give-back ||
      echo "Die Vorversion arbeitet trotzdem; Wiederholung: sudo python3 -I $CURRENT/src/forensic_triage/web_prepare.py give-back" >&2
  fi
  echo "Aktiv: $("$LINK/.venv/bin/forensic-triage-web" --version) ($PREVIOUS)"
  exit 0
fi
echo "Die Vorversion startet nicht; die bisherige Version wird wieder eingeschaltet." >&2
activate "$CURRENT" || echo "ACHTUNG: Auch die bisherige Version startet nicht. journalctl -u forensic-triage-web" >&2
exit 1
