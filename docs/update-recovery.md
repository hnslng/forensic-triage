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
- Eigentümer ganzer Fall- und Ergebnisbäume sichert nicht der Updater, sondern das [Übergabeprotokoll](web-service.md#übergabe-mit-protokoll) von Alpha 92. Nach einem **automatischen** Rückfall auf 91 können Dateien weiter dem Benutzer `triagebox-web` gehören; Alpha 91 läuft als root und stört sich nicht daran. Das nächste Update setzt das Protokoll fort.
- Alpha 91 erzwingt die Statusdatei nicht auf den Datenträger. Ein Stromausfall in den ersten Sekunden des Updates 91 → 92 kann eine leere Updatemeldung hinterlassen; das Gerät arbeitet unverändert mit Alpha 91. Ab Alpha 92 behoben.
- Nach einem Abbruch kann ein bereits hochgeladenes, signiertes Paket im Spool liegen bleiben. Es wird nur auf Anforderung und nach erneuter Signaturprüfung verwendet und vom nächsten Upload ersetzt.
- Wurde der Updater mit `SIGKILL` beendet, sperrt seine Anforderungsdatei neue Sichtungen und Updates bis zu 30 Sekunden.
- Aktualisiert Debian währenddessen `systemd` selbst (`unattended-upgrades`), verlieren wartende `systemctl`-Befehle ihre Verbindung. Das Update läuft weiter; schlägt dadurch ein Schritt fehl, stellt der Updater den alten Stand wieder her.
- Defekte Datenträger und Speicher, der `fsync` nur vortäuscht (billige SD-Karten), kann Software nicht ausgleichen.

## Geräte mit Alpha 90 oder älter

Entschieden am 30. Dezember 2026: Unterstützt werden die **Neuinstallation** von Alpha 91 und Updates **ab** Alpha 91. Das Update von Alpha 90 auf 91 ist technisch möglich, gehört aber nicht zur Abnahme. Es läuft noch mit dem alten Updater ohne Journal; ein Stromausfall währenddessen kann leere Dienstdateien hinterlassen, so dass die Weboberfläche nicht mehr startet (in der DEV-VM nachgestellt). Ältere Versionen lehnt Alpha 91 beim direkten Update ab. Vor einer Neuinstallation Fallakten und Einstellungen sichern.

## Von Hand auf die Vorversion zurückkehren

Ab Alpha 92 wechselt ein Skript Programm und Dienstdateien zusammen. Es lehnt ab, solange eine Sichtung oder ein Update läuft, und schaltet zurück, wenn die Vorversion nicht startet:

```bash
sudo /opt/triagebox-current/scripts/return_to_previous.sh
```

Läuft der Webdienst der Vorversion als root (Alpha 91), erhalten die Falldaten danach ihre früheren Eigentümer zurück. Misslingt nur das, arbeitet die Vorversion trotzdem; das Skript nennt den Befehl zum Wiederholen.

In Alpha 91 selbst (Rückkehr auf eine noch ältere Version, root) genügt es, den Link umzusetzen und den Dienst neu zu starten:

```bash
ln -sfn "$(readlink -f /opt/triagebox-current.previous)" /opt/triagebox-current && systemctl restart forensic-triage-web.service
```

Fälle, Einstellungen und Passphrase bleiben erhalten; das Update lässt sich danach erneut installieren.

## Wenn das Gerät „EINGRIFF AM GERÄT ERFORDERLICH“ meldet

1. `journalctl -u triagebox-update-recovery -u 'forensic-triage-update@*' -b` lesen.
2. `python3 -I /var/lib/forensic-triage/recovery/triagebox-update-recovery.py status` zeigt Zustand und Fehler.
3. Ursache beheben (zum Beispiel vollen Datenträger), dann `systemctl restart triagebox-update-recovery`. Der Rückfall wird wiederholt.
4. Das Verzeichnis `update-transaction` nicht löschen: Es enthält die einzige Sicherung des alten Stands.
