# Alpha 92 – Entwicklungsstand (nicht veröffentlicht)

Stand: **30. Dezember 2026**, Branch `feature/alpha92-privilege-separation` (baut auf Alpha 91 auf). Kein Release, kein Merge in `main`, Prüfung nur in der DEV-VM mit synthetischen Medien. Alpha 92 setzt Alpha 91 voraus.

Plan: [alpha91-92-plan.md](alpha91-92-plan.md) · Vorgänger: [alpha91-development-status.md](alpha91-development-status.md)

| AP | Inhalt | Status |
|---|---|---|
| 7 | Telefon-Dienst ohne root ([Einzelheiten](mobile-service.md)) | **abgeschlossen** in der DEV-VM, ohne echte Telefone |
| 8 | Sichtung ohne volle Rechte: Scan-Benutzer, abgehängte Mounts, TSK-Sandbox ([Einzelheiten](scan-service.md)) | **abgeschlossen** in der DEV-VM, ohne echte Medien |
| 9 | Webdienst unprivilegiert, Helfer aktiv | offen |
| 10 | Eigentümermigration | offen |
| 11 | Gesamtprüfung und Pi-Abnahme | offen |

Der Webdienst läuft bis AP9 weiter als root. Einhängen und Schreibschutz bleiben dauerhaft bei einem kleinen root-Vermittler.

## Testergebnisse AP8 (Commit `c715b78`)

Updates liefen vom Stand `62b771c` (Alpha 91) auf ein signiertes Testrelease dieses Commits mit erhöhter Versionsnummer. Die mit ¹ markierten Prüfungen liefen auf einem Zwischenstand kurz vor diesem Commit.

| Prüfung | Ergebnis |
|---|---|
| pytest macOS | 1044 bestanden, 11 übersprungen |
| CI-Stufe `full` (DEV) | pytest 1047/8, Chromium 128/128, WebKit 124/128 (vier bekannte Fehler) |
| CI-Stufe `linux` (DEV, root) | PASS |
| Vergleich aller 16 Testmedien mit der bisherigen root-Sichtung | inhaltlich gleich, Medien unverändert; nur der Vermittler läuft als root |
| Ausbruchsversuche aus Scan-Prozess und TSK-Sandbox | keiner erfolgreich |
| Helfer-Socket als fremder lokaler Benutzer | abgewiesen |
| Vermittler oder Helfer hart beendet, Helfer nicht vorhanden | Vermittler beendet: Teilbestand erhalten; Helfer beendet: Sichtung wird vollständig; ohne Helfer keine Sichtung; Auswerfen währenddessen abgewiesen |
| Unterbrechungen: Abbruch, Zeitlimit, Entfernen, Speicher voll, `SIGKILL`, Neustart ¹ | 14 von 14 Szenarien |
| Dauer mit 100.000 Dateien ¹ | 33,4 s statt 32,3 s; kleine Medien je 0,7 bis 1,5 s länger |
| 400.000 Dateien ¹ | vollständig, 109 s |
| Update online (mit voller Testsuite) und offline, Rückkehr von Hand, erneutes Update | bestanden, Falldaten und Einstellungen unverändert |
| Neue Version startet nicht | Alpha 91 läuft wieder |
| Abbrüche beim Update 91 → 92 (`SIGKILL` und harter Neustart) | 148 von 148 eindeutig alt oder neu |
| Abbrüche beim Update ab Alpha 92 | 48 von 48 eindeutig alt oder neu |

Durch die Tests gefunden und behoben:

- Der Helfer ließ einen Deskriptor offen, wenn ihm statt eines Sockets etwas anderes übergeben wurde.
- Eine halb kopierte Übernahme konnte von der Wiederherstellung als Ergebnis gewertet werden.
- Ein nicht verwertbares Ergebnis wurde endlos erneut übernommen; es wird jetzt einmal abgelehnt.
- Die feste Speichergrenze von 1 GB für den Vermittler war für sehr große Medien zu knapp bemessen (jetzt 75 % des Arbeitsspeichers).

## Offen aus AP8

- Echte USB-Medien, CD/DVD und Raspberry Pi (ARM64, systemd 252, `cgroup_disable=memory`).
- Der Kernel-Dateisystemtreiber und `ntfs-3g` verarbeiten das Medium weiter mit vollen Rechten.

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
