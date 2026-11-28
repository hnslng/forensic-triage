# Prüfnachweis Alpha 87 · 28.11.2026

Ausgangsversion `v0.2.0-alpha.86` (`d5dcb9eccff6c089104d26d9a786d0f458510c59`). Alle Prüfungen liefen lokal unter macOS (Apple Silicon, Python 3.12.14, Node 26, Playwright 1.63) mit ausschließlich synthetischen Daten. **Keine Installation, kein Scan und keine Messung auf dem Raspberry Pi.** Es wurden keine echten Falldaten oder Originalmedien verwendet.

## Automatisierte Prüfungen

| Prüfung | Ergebnis |
|---|---|
| Python (`pytest`, `PYTHONPATH=src`, isolierte venv) | **495 bestanden** (Alpha 86: 370; +125, davon 70 Web-Sicherheit, 28 Medienidentität, 25 Dateizugriff/Symlinks, 2 Deployment) |
| Chromium (`tests/test_web_ui.cjs`) | **121/121 bestanden** (Alpha 86: 117; +4 Entsperrung, Sitzungsablauf, CSRF/Identität im Request, Responsive 1512/1280/1000/800 px) |
| WebKit (vollständige Suite statt der früheren 9 Einzelprüfungen) | **120/121**. Der eine Fehler (`signed offline package uploads …`) tritt mit dem unveränderten Alpha-86-Stand identisch auf (Playwright-WebKit bei Binär-XHR-Upload). Er ist vorbestehend und keine Regression; native Safari ungeprüft. |
| `node --check web/app.js` | ok |
| `git diff --check` | ok |
| pyflakes auf geänderten Modulen | ohne Befund |
| Realer 7-Zip-Lauf (`7zz` 25.x) über Deskriptorpfad `/dev/fd/N` | 7z- und ZIP-Archiv korrekt gelistet |
| nginx `-t` und `systemd-analyze verify` | lokal nicht verfügbar; als neuer CI-Schritt auf Ubuntu ergänzt |

Geänderte Testerwartungen mit Begründung:
- Der statx-Test akzeptiert das zusätzliche Feld `mode`, das für die Symlink-Erkennung nötig ist.
- Power- und Offline-Tests senden die neuen Bestätigungen.
- Route-Unit-Tests überspringen die zentrale Prüfung ausdrücklich; diese ist in `test_web_security.py` abgedeckt.
- Live-HTTP-Tests melden sich mit einer synthetischen Passphrase an.
- Ein falscher Content-Type liefert 415 statt 403. Beides ist eine Ablehnung vor jeder Mutation.
- Der UI-Power-Test erwartet `confirmation` und den CSRF-Header.

Kein bestehender Test wurde entfernt.

## Nachweis Symlink-Schutz

`tests/test_evidence_access.py` prüft:
- Symlink auf Datei innerhalb und außerhalb des Mediums, mehrstufige Ketten, relative Ziele und symbolische Verzeichnisse
- unzulässige Pfadbestandteile
- FIFO, Socket und Verzeichnis als Ziel
- Austausch eines Pfadbestandteils während des Zugriffs (Race)
- fremdes Dateisystem unterhalb der Wurzel und die Größenobergrenze

Für ZIP, ISO, 7z und RAR gilt jeweils: Symlink-Container ergeben `access_denied`, der Markierungseintrag von außerhalb erscheint weder im Katalog noch in virtuellen Dateien, und 7-Zip wird gar nicht gestartet. Der Alpha-86-Reproduktionsfall aus dem Review („Host-ZIP erscheint als Beweisinhalt“) ist damit ausgeschlossen.

## Nachweis Medienidentität

`tests/test_media_identity.py` und `tests/test_web_security.py` prüfen:
- unverändertes Medium
- anderes Medium am gleichen Pfad
- gleiches Modell mit anderer Seriennummer
- fehlende Seriennummer (dokumentierte Einschränkung bzw. Abbruch ohne Bindungsmerkmal)
- abweichende Kapazität und Partition
- Wechsel zwischen Prüfung und Schreibschutz
- Wiederanstecken während des Scans (diskseq)
- veraltete Auswahl im Browser
- widersprüchlicher Worker-Snapshot
- Partition eines anderen Datenträgers
- Automount im Host-Namespace

In keinem Fehlerfall entsteht eine Medienakte. Das Audit enthält den Fehlversuch, und die Fallakte nutzt die vom Scanner bestätigte Identität.

## Performancevergleich (lokal, nicht Pi)

Identischer synthetischer Bestand: 20.021 Dateien, 1.600 Verzeichnisse, 20 ZIP-Archive mit je 100 Einträgen, 5 Stichwörter. Je drei Läufe pro Version, `inventory_tree` + `index_containers` + `build_hits`, jeweils in einem eigenen Prozess.

| Messung | Alpha 86 | Alpha 87 |
|---|---|---|
| Dateien / Containereinträge / Treffer | 20.021 / 2.000 / 10.973 | 20.021 / 2.000 / 10.973 (identisch) |
| Inventar | 1,64–1,65 s | 0,71–0,72 s |
| Container-Index | 0,011 s | 0,061–0,063 s (Start des Parserprozesses) |
| Stichworttreffer | 0,092 s | 0,093 s |
| Summe | 1,75 s | 0,87 s |
| Spitzen-RSS | 48,4 MB | 49,3 MB |

Mit 50 zusätzlichen Symlinks auf ein Archiv zählte Alpha 86 diese als 50 Dateien und indexierte 50 weitere Container (+5.000 Einträge, +2.500 Treffer über verfolgte Links). Alpha 87 weist sie als 50 Symlink-Objekte aus und öffnet sie nicht.

Bewertung:
- Der Inventargewinn stammt aus der einmaligen statx-Auflösung. Auf macOS gibt es kein statx (Ausweichpfad `os.stat`); unter Linux ist der Effekt kleiner und auf dem Pi nicht gemessen.
- Der Parserprozess kostet lokal rund 50 ms. Auf dem Pi 3 B+ ist ein deutlich höherer Startaufwand zu erwarten (Python + pycdlib), der zusätzlich zum Containerbudget von 3 s anfällt (bis zu 2 s Puffer).
- Die Identitätsprüfpunkte verursachen keine Arbeit pro Datei: zwei bis drei lsblk-Aufrufe pro Sichtung sowie sysfs-Lesezugriffe pro Prüfpunkt.

## Nicht geprüft

- Raspberry-Pi-Kernel: `setro`, `noload`/`norecovery`, FUSE-NTFS-Mountquelle, diskseq, `/proc/1/mountinfo`, `unshare --net` und der Wechsel auf `nobody`.
- systemd-Härtung und nginx-Konfiguration auf dem Gerät.
- Native Safari-Eingabe und HTTPS (nicht umgesetzt).
- Verhalten bei echtem Automounter.
- Speicherbedarf bei sehr großen Medien.
