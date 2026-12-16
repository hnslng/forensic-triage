# Prüfnachweis Alpha 90

Stand 2. Dezember 2026, Kandidat `e3b79e2`; Ergänzung zur Veröffentlichung vom 16. Dezember 2026 am Ende. Alle Prüfungen lokal (Mac, Proxmox-DEV-VM Debian 13 amd64, Kernel 6.12, systemd 257), synthetische Daten, **kein** GitHub-Actions-Lauf, keine Raspberry-Pi- oder Hardwareprüfung. VM-Werte sind keine Pi-Messwerte.

## Tests

| Prüfung | Ergebnis |
|---|---|
| Python (Mac) | 680 bestanden, 6 übersprungen (nur als root auf systemd-Host) |
| Python als root aus root-only-Kopie (DEV, Stufe `linux`) | 686 / 686 |
| Chromium (Mac / Linux) | 128 / 128 · 128 / 128 |
| WebKit macOS | 127 / 128 (Offline-Upload, bekannt seit Alpha 86) |
| WebKit Linux | 121 / 128, `PASS_UNSTABLE`; Alpha 89 am selben Tag in derselben VM: 122 / 128, `PASS_UNSTABLE`. Alle nicht gelisteten Fehler bestehen im Einzellauf; „quality is visible …“ trat ebenso bei Alpha 89 auf |
| Stufe `linux` (Root-Tests, USB-Fixtures mit Hashvergleich, Parser-Sandbox im Dienstkontext, Gerätezugriff) | PASS |
| Neuer CI-Schritt „Archive parser sandbox starts from inside the real web service sandbox“ | ok |
| `test_every_scan_failure_releases_all_locks` (vorher 1 von 40 Läufen rot, Ursache behoben) | 40 / 40 als root |

Alpha 89 hatte 624 Python- und 128 Browsertests; kein Test wurde entfernt oder abgeschwächt. Zwei bestehende Tests wurden angepasst: Isolationsversion 2 → 3 (strenger) und eine erklärte Ausnahme für in der Sandbox gebundene Codepfade.

## Installation und Update (Release-Abnahme, `scripts/ci/release.py`)

| Weg | Ergebnis |
|---|---|
| Neuinstallation (inkl. Medien ohne Partitionstabelle) | ok |
| Alpha 85 → 90 online / offline | ok / ok |
| Alpha 86 → 90 online / offline | ok / ok |
| Alpha 88 → 90 online / offline | ok / ok (offline im ersten Lauf wegen des instabilen Tests abgebrochen, nach Ursachenbehebung bestanden) |
| Alpha 89 → 90 online / offline | ok / ok |

Jeweils: Fall- und Originaldateien unverändert, Exporte, Konfiguration, Zugangsdaten, Sperrenfreigabe, Zugriffsschutz, Dienstscans über nginx mit Sandbox-Nachweis beider Parser.

## Systemmigrationen

Unveröffentlichtes Demo-Folgerelease `v0.2.0-alpha.900` (nur in der VM, Testschlüssel aus der VM) mit einer echten Migration. Bestanden: online und offline von 90, keine Doppelausführung, Manipulation online/offline, fremder Schlüssel online/offline, fehlendes Systemprogramm, Speicherplatz, Ausgangsversion, unbekannte ID, unterbrochene Migration, Healthcheck mit und ohne rückwärtskompatible Migration, parallele Anfragen, laufende Sichtung, alter Updater (Alpha 89) online und offline. Einzelheiten: [Systemmigrationen](system-migrations.md).

## Parser-Performance (VM, Mittelwert der Mediane aus 2 × 5 Läufen)

| Datenträgerinhalt | Alpha 89 | Alpha 90 |
|---|---|---|
| ohne Archive | 0,00 s | 0,00 s |
| 3 ZIP | 0,13 s | 0,20 s |
| 50 ZIP (1.000 Einträge) | 0,15 s | 0,24 s |
| 10 ZIP + 5 7z beschädigt | 0,15 s | 0,44 s |
| 5 ZIP + 5 7z | 0,15 s | 0,45 s |

Mehrkosten: rund 0,1 s Start je Sandbox-Unit und Archivart (höchstens zwei je Partition), kein Unterschied ohne Archive; Speicher des Scan-Workers unverändert (≈ 20 MB). Das Zeitbudget der Archivsuche (3 s) bleibt unverändert. Inventararchitektur und Checkpoint-Größe (1.000) unverändert.

## Veröffentlichung (16. Dezember 2026)

Veröffentlicht: `v0.2.0-alpha.90` = `afd9e826343553d63081e18e65e192d7e5b5ec30` (annotierter Tag, `main` per Fast-Forward). Gegenüber `e3b79e2` nur Dokumentation und `release/manifest.json` + `.sig`.

| Prüfung | Ergebnis |
|---|---|
| Python (Mac) | 680 bestanden, 6 übersprungen |
| Release-Abnahme auf `afd9e82` (Neuinstallation; Alpha 85, 86, 88, 89 online und offline; Testlauf je Update als root) | alle Schritte bestanden |
| Signatur und Manifest unabhängig geprüft (`ssh-keygen`, `hashlib`); fremder Schlüssel, geänderte Datei, Zusatzdatei, geändertes Manifest | gültig bzw. abgelehnt |
| Offline-Paket: Inhalt = Tag; Annahme durch den Code von Alpha 85, 86, 88, 89; Manipulationen abgelehnt | bestanden |
| Echtes Online-Update von GitHub (Alpha 89) | bestanden; danach „aktuell“, Baumprüfung mit Geräteschlüssel gültig |
| Veröffentlichtes Offline-Paket mit echtem Schlüssel (Alpha 85) | bestanden |

Offline-Paket `triagebox-v0.2.0-alpha.90.tbu`: 761502 Bytes, SHA-256 `0edb22241ff68a8f202b058faa6504a34723f711a176bb25d60899dfb273a1f1`, Anhang am [GitHub-Release](https://github.com/hnslng/forensic-triage/releases/tag/v0.2.0-alpha.90).

WebKit und Stufe `linux` wurden nicht erneut ausgeführt (Programmcode unverändert). Keine Pi-, Hardware- oder Einsatzfreigabe.
