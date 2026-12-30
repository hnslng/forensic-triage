# Systemmigrationen und Updater-Generation 2 (ab Alpha 90)

> **Ab Alpha 91 (Generation 3)** laufen Migrationen und Releasewechsel in einer Transaktion mit Journal. Schritt 6 und 7 des Ablaufs sowie der Abschnitt zur Rollback-Garantie gelten in dieser Form nur für den Updater von Alpha 90; siehe [update-recovery.md](update-recovery.md).

Alpha 90 ist ein **Brückenrelease**. Es wird von jedem bisherigen Updater (Alpha 85–89) wie ein gewöhnliches Release installiert und benötigt selbst **keine** Systemänderung. Ab Alpha 90 kann der Updater künftige, signierte Releases einschließlich deklarativer Systemmigrationen installieren. Eine Neuinstallation ist nicht nötig.

## Vertrauenskette

| Weg | Bis Alpha 89 | Ab Alpha 90 (Generation 2) |
|---|---|---|
| Online | höchster Git-Tag des Remotes, **keine eigene Signaturprüfung** (Vertrauen in GitHub-Konto und TLS) | Tag muss `release/manifest.json` und `release/manifest.sig` enthalten; Signaturprüfung **vor** jedem `pip`/`pytest`, danach Prüfung jeder Datei des Arbeitsbaums |
| Offline | Bundle-Manifest per `ssh-keygen -Y verify`, Prüfsumme je Datei | unverändert; zusätzlich wird die Signatur beim Release abgelegt und vor der Migration erneut geprüft |

- Prüfschlüssel ist **immer** die bereits auf dem Gerät installierte Datei `/etc/forensic-triage/offline-update-allowed-signers` (Identität `triagebox-updates`, Namensraum `triagebox-update`), nie ein Schlüssel aus dem Kandidaten.
- Das Release-Manifest listet jede versionierte Datei mit Größe, SHA-256 und Ausführungsrecht sowie die SHA-256 der Release-Richtlinie `deploy/release-policy.json`. Damit sind Release, Manifest, Richtlinie und jede Migrationsdatei kryptografisch verbunden.
- Abgelehnt werden: geänderte, fehlende oder **nicht signierte zusätzliche** Dateien (etwa ein eingeschobenes Migrationsskript), symbolische Links, Nicht-Regulärdateien, abweichende Ausführungsrechte, fremde Schlüssel, falsche Version.
- Ausgenommen sind nur Artefakte, die der Updater selbst nach der Prüfung erzeugt (`.venv`, `__pycache__`, `*.egg-info`, `.triagebox-release`, `.git`).
- Unmittelbar vor der Migration prüft der Updater den Baum mit dem Code der **installierten** Version erneut, weil zwischen erster Prüfung und Migration `pip` und die Tests des Kandidaten liefen.
- Keine Herabstufung: der Updater installiert nur Versionen, die neuer als die installierte sind (unverändert), und die signierte Versionsangabe muss zum Tag passen.

Releases ab Alpha 91 werden beim Veröffentlichen mit `scripts/sign_release.py` signiert (Manifest committen, dann taggen). Ein unsignierter neuerer Tag wird vom Updater der Generation 2 mit „NEUERE VERSION IST NICHT SIGNIERT – INSTALLATION VERWEIGERT“ abgelehnt.

## Release-Richtlinie

`deploy/release-policy.json`:

| Feld | Bedeutung |
|---|---|
| `updater_generation` | Generation des Updaters dieses Releases (Alpha 90: 2) |
| `minimum_updater_generation` | Mindestgeneration des installierenden Updaters. Alpha 90: 1, also installierbar durch alle alten Updater |
| `minimum_installed_version` | ältestes Release, von dem aus direkt aktualisiert werden darf |
| `system_generation`, `compatible_system_generations` | erhöht sich nur bei **nicht** rückwärtskompatiblen Systemänderungen; ein Release startet nur auf einer unterstützten Generation |
| `migrations` | Migrations-IDs in Ausführungsreihenfolge; jede muss als `deploy/migrations/<id>.json` signiert vorliegen |
| `bridge_release` | optional: empfohlenes Zwischenupdate für Geräte mit zu altem Updater |

## Aufbau einer Migration

`deploy/migrations/<id>.json` (ID: `NNNN-name`). Pflichtfelder: `id`, `description`, `introduced_in`, `minimum_installed_version` (Ausgangsversion), `target_system_generation`, `backward_compatible`, `requires` (`commands`, `free_mb`), `steps`, `verify`, `recovery` (dokumentiertes Vorgehen). Unbekannte Felder werden abgewiesen.

Es gibt **keine** Shell-Befehle. Erlaubte Schritte:

| Schritt | Wirkung | Grenzen |
|---|---|---|
| `ensure_group` | `groupadd --system`, nur wenn nicht vorhanden | Name `triagebox-[a-z][a-z0-9-]*` |
| `ensure_user` | `useradd --system`, ohne Home, Shell `nologin`, ohne Zusatzgruppen | Name wie oben; vorhandener Benutzer mit UID 0, < 100 oder ≥ 60000 wird abgewiesen |
| `ensure_directory` | Verzeichnis anlegen, Eigentümer und Rechte setzen (`O_NOFOLLOW`, `fchown`) | nur unter `/var/lib/triagebox-*`, `/var/lib/forensic-triage/`, `/etc/forensic-triage/`; keine weltbeschreibbaren Rechte |
| `install_file` | Datei aus `deploy/migrations/files/` atomar installieren, Original sichern | Ziele nur `/etc/forensic-triage/*.conf|json|env`, `/etc/systemd/system/triagebox-*.service|socket|timer`, Drop-ins von `forensic-triage-*` |
| `install_unit` (ab Alpha 91) | Unit wie `install_file`, Rechte `0644`; `@RUNTIME_ROOT@` wird durch den Laufzeitlink des Geräts ersetzt | nur `/etc/systemd/system/triagebox-*`; der Laufzeitlink muss vorhanden sein |
| `daemon_reload` | `systemctl daemon-reload` | – |
| `enable_unit` (ab Alpha 91) | `systemctl enable --now` | nur `triagebox-*`, keine Vorlagen (`@`) |

Prüfschritte (`verify`): `group_exists`, `user_exists` (auch: keine Login-Shell, keine Zusatzgruppen), `directory` (Eigentümer, Rechte), `file_matches` und `unit_matches` (Inhalt und Rechte), `unit_active` (aktiviert und laufend). Kein symbolischer Link in Zielpfaden. Systemprogramme werden mit festem `PATH=/usr/sbin:/usr/bin:/sbin:/bin` aufgerufen.

## Ablauf im Updater

1. Sperren (Update-Lock, Aktivitätssperre, keine laufende Sichtung) – unverändert seit Alpha 89.
2. Ist eine Migration im Zustand `recovery_required` oder hat der Updater gesperrt: Abbruch „UPDATES GESPERRT“.
3. Kandidat beschaffen (online: neuester signierter, direkt installierbarer Tag; offline: signiertes Bundle) und vollständig prüfen.
4. `pip`, Tests des Kandidaten, Einstellungen übernehmen.
5. Erneute Baumprüfung, dann `python -m forensic_triage.system_migrations apply` aus dem Kandidaten. **Alle** Voraussetzungen aller ausstehenden Migrationen werden vor der ersten Änderung geprüft (Ausgangsversion, Systemprogramme, Speicherplatz, Konflikte mit vorhandenen Objekten).
6. Deploy-Vorlagen, Releasewechsel, Neustart, **HTTP-Healthcheck** (`/api/auth/status` lokal, bis 30 s).
7. Healthcheck fehlgeschlagen: Rückfall auf die Vorversion **nur**, wenn alle Migrationen dieses Updates `backward_compatible` sind und die Vorversion die Systemgeneration unterstützt. Sonst bleibt der Dienst gestoppt, Updates werden gesperrt.

## Zustände und Wiederholbarkeit

Historie: `/var/lib/forensic-triage/system-migrations.json` (atomar ersetzt, `fsync`, Ereignisprotokoll). Zustände je Migration: `pending` (implizit), `preparing`, `running` (mit Schrittnummer), `succeeded`, `failed`, `recovery_required`.

- **Erfolgreich** erst, wenn alle Prüfschritte bestanden sind. Eine erfolgreiche Migration wird nie erneut ausgeführt; ändert sich ihr Inhalt nachträglich, wird abgelehnt.
- **Unterbrochen** (Stromausfall, SIGKILL): Beim nächsten Lauf steht `preparing`/`running` in der Historie. Der Runner protokolliert die Unterbrechung, zählt sie und wiederholt die Schritte; jeder Schritt prüft zuerst den Ist-Zustand (bereits angelegte Gruppe wird nicht erneut angelegt).
- **failed**: Abbruch vor jeder Änderung oder alle ersetzten Dateien nachweislich wiederhergestellt (Prüfsumme der Sicherung). Ein neuer Versuch ist erlaubt.
- **recovery_required**: Abbruch nach einer nicht rückgängig gemachten Änderung (z. B. Benutzer angelegt, Prüfschritt fehlgeschlagen). Sperrt alle weiteren Updates.
- Der Webdienst startet nicht (Exit 78), solange eine von seinem Release verlangte Migration nicht erfolgreich ist oder die Systemgeneration nicht passt.

Es gibt **keine vollständige Rollback-Garantie**: Angelegte Benutzer, Gruppen und Verzeichnisse bleiben bestehen (sie stören ältere Releases nicht und sind in der Historie unter `created` aufgeführt). Nur ersetzte Dateien werden aus Sicherungen unter `/var/lib/forensic-triage/migration-backups/<id>/` zurückgespielt. Fallakten, Ergebnisse und historische Nachweise werden von keiner Migrationsoperation berührt (keine Operation darf dorthin schreiben).

## Wiederherstellung (Betreiber, root)

1. `python -m forensic_triage.system_migrations status` – Zustand, Fehlermeldung, `created`, `backups`, Ereignisse.
2. Den in `recovery` der Migration beschriebenen Zustand herstellen (Sicherungen liegen unter `migration-backups/`).
3. `python -m forensic_triage.system_migrations acknowledge-recovery <id>` (bzw. `updater` für eine Updater-Sperre). Die Migration gilt danach als `failed` und darf erneut versucht werden.
4. Update erneut starten. Die Vorversion **nicht** manuell starten, wenn die Historie eine nicht rückwärtskompatible Migration zeigt.

## Übersprungene Releases und Zwischenupdate

| Ausgangslage | Verhalten |
|---|---|
| Alpha 85, 86, 88, 89 → Alpha 90 (online/offline) | alter Updater installiert Alpha 90 normal; keine Migration nötig; Abhängigkeits-Fingerabdruck unverändert, daher auch offline möglich |
| Alpha 90 → künftige migrationspflichtige Version | Updater der Generation 2 prüft Signatur, Richtlinie, führt Migrationen aus |
| alter Updater (≤ 89) → künftige Version mit `minimum_updater_generation: 2` | **online**: der alte Updater nimmt immer den höchsten Tag. Er führt aber `scripts/migrate_settings.py` des Kandidaten aus, bevor irgendetwas am System oder am aktiven Release geändert wird; dieses bricht mit Hinweis auf das Zwischenupdate ab. Zweite Sicherung: der Dienst des neuen Releases verweigert ohne seine Migrationen den Start, worauf der alte Updater die Vorversion zurückstellt. **Offline**: identisch (dieselben Schritte). |
| Gerät mit altem Updater, das eine künftige Version will | zuerst das **Alpha-90-Offline-Paket** (signiert) hochladen – funktioniert online wie offline mit jedem alten Updater –, danach die gewünschte Version |
| Generation 2 → Version, die eine noch neuere Updater-Generation verlangt | online wird automatisch der neueste direkt installierbare signierte Tag gewählt („ZWISCHENUPDATE AUF … ERFORDERLICH“); offline wird das Paket mit Hinweis abgelehnt |

Die Sperre gegen alte Updater beruht **nicht** auf einer Manifestangabe, die alte Updater gar nicht lesen: Sie beruht auf Code, den die alten Updater nachweislich ausführen (`migrate_settings.py` des Kandidaten in Alpha 85–89, Zeilen geprüft) und auf der Startverweigerung des Dienstes.

## Offline und Systempakete

Migrationen laden nichts aus dem Netz und installieren keine Pakete. Fehlt ein in `requires.commands` genanntes Programm, bricht die Migration **vor jeder Änderung** mit „Erforderliches Systemprogramm fehlt … ein Offline-Update installiert keine Systempakete“ ab. Paketinstallationen bleiben Aufgabe des Installers bzw. eines künftigen, gesondert signierten Paketmechanismus.

## Neuinstallation

`scripts/install_debian.sh` führt die Migrationen des lokalen Checkouts aus (`--installer`, ohne Updatesignatur, weil der Betreiber den Code ohnehin als root ausführt).
