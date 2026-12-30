# Rückfallfähige Updates (Updater-Generation 3, ab Alpha 91)

Ein Update ändert systemd-Units, nginx- und journald-Konfiguration, den Prüfschlüssel, Benutzer und Gruppen, Rechte, die Migrationshistorie und den Laufzeitlink. Diese Schritte sind einzeln, aber nicht gemeinsam atomar. Ab Generation 3 laufen sie in einer **Transaktion mit Journal** (`src/forensic_triage/update_transaction.py`): Nach einer Unterbrechung ist das Gerät entweder vollständig auf dem alten oder vollständig auf dem neuen Stand.

## Ablauf

| Schritt | Zustand im Journal | Unterbrechung an dieser Stelle führt zu |
|---|---|---|
| Kandidat laden, Signatur prüfen, Pakete, Tests | kein Journal | alter Stand, am System wurde nichts geändert |
| Wiederherstellungsdienst einrichten, bisherigen Zustand sichern | kein Journal | alter Stand |
| Migrationen, Units, nginx, journald, Schlüssel | `prepared` | Rückfall auf den alten Stand |
| Laufzeitlink umschalten, Neustart, Healthcheck | `switching` | Rückfall auf den alten Stand |
| **ein** dauerhafter Schreibvorgang entscheidet | `committed` | neuer Stand, Abschluss wird nachgeholt |

Schlägt ein Schritt fehl, führt der Updater den Rückfall sofort aus. Wird er selbst beendet (`SIGKILL`, Zeitlimit), übernimmt `ExecStopPost` der Update-Unit. Nach einem Stromausfall übernimmt `triagebox-update-recovery.service` beim Booten. Der Webdienst setzt diese Unit voraus (`Requires`) und startet deshalb nie in einem gemischten Zustand. Auch der Rückfall darf unterbrochen werden; er wird beim nächsten Start wiederholt.

## Was gesichert wird

- alle Einträge `forensic-triage-*` und `triagebox-*` in `/etc/systemd/system` einschließlich Drop-ins und Aktivierungslinks
- `/etc/forensic-triage`, nginx-Site und Link, journald-Vorlage, Prüfschlüssel, Laufzeitlink und `.previous`
- welche eigenen Units (`triagebox-*`) gerade laufen: Hat das Update eine weitere eingeschaltet, etwa den Root-Helfer, wird sie beim Rückfall gestoppt
- Migrationshistorie; Liste der `triagebox-*`-Benutzer und -Gruppen
- Eigentümer und Rechte der Einstellungs-, Spool-, Fall- und Ergebnisverzeichnisse (nur des Verzeichnisses selbst)

Von der Zugangsdatei des Dashboards werden nur Eigentümer und Rechte gesichert, nie der Inhalt. Die Sicherung liegt unter `/var/lib/forensic-triage/update-transaction` (0700). Jede Datei trägt eine Prüfsumme; eine beschädigte Sicherung wird gemeldet und nicht eingespielt. Nach dem Rückfall wird der gesamte Zustand mit der Aufzeichnung verglichen.

Neu angelegte Dateien, Units, Konten und leere Verzeichnisse werden beim Rückfall entfernt. Verzeichnisse mit Daten und die zugehörigen Konten bleiben bestehen und werden im Journal des Dienstes genannt. Fremde Units und Dateien werden nicht angefasst.

## Healthcheck

Das neue Release gilt als gesund, wenn der Hauptprozess des Webdienstes aus dem neuen Verzeichnis läuft, `/api/auth/status` antwortet, nginx aktiv ist und dies zwei Sekunden später mit demselben Prozess noch gilt. Zusätzliche Dienste kann die signierte Release-Richtlinie unter `health_units` nennen (für den Root-Helfer ab Alpha 92).

## Grenzen

- **Das Update von Alpha 90 auf 91 führt noch der Updater von Alpha 90 aus**, also ohne dieses Journal. Der Schutz gilt ab dem ersten Update, das von Alpha 91 ausgeht.
- Migrationsschritte außerhalb von `ensure_group`, `ensure_user`, `ensure_directory`, `install_file`, `install_unit`, `enable_unit` und `daemon_reload` deckt die Sicherung nicht ab. Hat ein solcher Schritt begonnen, gibt es keinen automatischen Rückfall; der Webdienst bleibt gestoppt.
- Eigentümer ganzer Fall- und Ergebnisbäume werden nicht gesichert (relevant erst für Alpha 92).
- Nach einem Abbruch kann ein bereits hochgeladenes, signiertes Paket im Spool liegen bleiben. Es wird nur auf Anforderung und nach erneuter Signaturprüfung verwendet und vom nächsten Upload ersetzt.
- Wurde der Updater mit `SIGKILL` beendet, sperrt seine Anforderungsdatei neue Sichtungen und Updates bis zu 30 Sekunden.
- Aktualisiert Debian währenddessen `systemd` selbst (`unattended-upgrades`), verlieren wartende `systemctl`-Befehle ihre Verbindung. Das Update läuft weiter; schlägt dadurch ein Schritt fehl, stellt der Updater den alten Stand wieder her.
- Defekte Datenträger und Speicher, der `fsync` nur vortäuscht (billige SD-Karten), kann Software nicht ausgleichen.

## Stromausfall während des Updates von Alpha 90 auf 91

Dieses eine Update hat noch kein Journal. In fast allen Fällen läuft danach Alpha 90 oder 91, und das wiederholte Update stellt den vollständigen Stand her. Fällt der Strom aber in dem kurzen Augenblick aus, in dem der Updater von Alpha 90 die Dienstdateien schreibt, können diese leer sein. Dann startet die Weboberfläche nicht. Falldaten sind nicht betroffen.

Reparatur am Gerät (Tastatur oder SSH, root, ohne Internet; Port anpassen, falls geändert):

```bash
L=/opt/triagebox-current; R=$(readlink -f $L); D=/etc/systemd/system; rm -f $L.next
for u in forensic-triage-web.service forensic-triage-update@.service; do sed "s|@RUNTIME_ROOT@|$L|g" "$R/deploy/$u.in" >"$D/$u"; done
cp "$R/deploy/forensic-triage-update-check.timer" $D/
sed "s|@WEB_PORT@|8787|g" "$R/deploy/forensic-triage-nginx.conf.in" >/etc/nginx/sites-available/forensic-triage
cp "$R/deploy/forensic-triage-journald.conf" /etc/systemd/journald.conf.d/forensic-triage.conf
cp "$R/deploy/offline-update-allowed-signers" /etc/forensic-triage/offline-update-allowed-signers
sync; systemctl daemon-reload; systemctl restart nginx forensic-triage-web
```

Danach das Update wiederholen. **Während dieses Updates das Gerät nicht vom Strom trennen.**

## Von Hand auf die Vorversion zurückkehren

Nur bei abgeschlossenem Update und ohne laufende Sichtung (root):

```bash
ln -sfn "$(readlink -f /opt/triagebox-current.previous)" /opt/triagebox-current
systemctl restart forensic-triage-web.service
```

Geprüft für 91 → 90: Fälle, Einstellungen und Passphrase bleiben erhalten, die Dienstdateien von Alpha 91 funktionieren auch mit Alpha 90, und das Update auf 91 lässt sich erneut installieren.

## Wenn das Gerät „EINGRIFF AM GERÄT ERFORDERLICH“ meldet

1. `journalctl -u triagebox-update-recovery -u 'forensic-triage-update@*' -b` lesen.
2. `python3 -I /var/lib/forensic-triage/recovery/triagebox-update-recovery.py status` zeigt Zustand und Fehler.
3. Ursache beheben (zum Beispiel vollen Datenträger), dann `systemctl restart triagebox-update-recovery`. Der Rückfall wird wiederholt.
4. Das Verzeichnis `update-transaction` nicht löschen: Es enthält die einzige Sicherung des alten Stands.
