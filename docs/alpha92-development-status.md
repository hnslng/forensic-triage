# Alpha 92 – Entwicklungsstand (nicht veröffentlicht)

Stand: **30. Dezember 2026**, Branch `feature/alpha92-privilege-separation` (baut auf Alpha 91 auf). Kein Release, kein Merge in `main`, Prüfung nur in der DEV-VM mit synthetischen Medien. Alpha 92 setzt Alpha 91 voraus.

Plan: [alpha91-92-plan.md](alpha91-92-plan.md) · Vorgänger: [alpha91-development-status.md](alpha91-development-status.md)

| AP | Inhalt | Status |
|---|---|---|
| 7 | Telefon-Dienst ohne root ([Einzelheiten](mobile-service.md)) | **abgeschlossen** in der DEV-VM, ohne echte Telefone |
| 8 | Scan-Benutzer, abgehängte Mounts, TSK-Sandbox | offen |
| 9 | Webdienst unprivilegiert, Helfer aktiv | offen |
| 10 | Eigentümermigration | offen |
| 11 | Gesamtprüfung und Pi-Abnahme | offen |

Webdienst, Scan-Worker, Mount und Sleuth Kit laufen bis AP8/AP9 weiter als root.

## Testergebnisse AP7 (Commit `00df483`)

Updates liefen vom Stand `62b771c` (Alpha 91) auf ein signiertes Testrelease dieses Commits mit erhöhter Versionsnummer.

| Prüfung | Ergebnis |
|---|---|
| pytest macOS | 967 bestanden, 11 übersprungen |
| CI-Stufe `full` (DEV) | pytest 970/8, Chromium 128/128, WebKit 124/128 (vier bekannte Fehler) |
| CI-Stufe `linux` (DEV, root) | PASS |
| Neuinstallation, Rechte und Erreichbarkeit des Dienstes, vollständige Telefonsichtung über die Oberfläche | 20 von 20 Prüfpunkten |
| Übernahme des ADB-Schlüssels; unbestätigtes Telefon bleibt gesperrt | bestanden |
| Update online (mit voller Testsuite) und offline, Rückkehr von Hand, erneutes Update | bestanden, Falldaten und Einstellungen unverändert, Telefon jeweils ohne neue Bestätigung nutzbar |
| Neue Version startet nicht | Alpha 91 läuft wieder, Telefon nutzbar |
| Abbrüche beim Update 91 → 92 (`SIGKILL` und harter Neustart) | 148 von 148 eindeutig alt oder neu |
| Abbrüche beim Update ab Alpha 92 | 48 von 48 eindeutig alt oder neu |

Durch die Tests gefunden und behoben:

- Ein mitgelieferter Test startete bei Installation und Update einen echten ADB-Server als root, der bis zum Neustart weiterlief und Telefone belegte. Das betrifft auch Alpha 91. Der Test ist gesperrt; der Dienst beendet solche Reste bei seinem Start.
- Nach der Rückkehr von Hand auf Alpha 91 versuchte der Dienst endlos zu starten.
- Ein Stromausfall kurz nach Beginn eines Updates konnte die Statusmeldung leer hinterlassen (einmal in 148 Abbrüchen des ersten Laufs). Der Status wird jetzt auf den Datenträger erzwungen. Beim Update 91 → 92 schreibt noch der Updater von Alpha 91.
- `udevadm trigger --settle` verzögerte jeden Start um zehn Sekunden.

## Offen aus AP7

- Echte Android-Telefone, iPhones (Kopplung, App-Liste) und Raspberry Pi.
- Der Socket von `usbmuxd` ist weiter für alle lokalen Benutzer erreichbar (AP9).
