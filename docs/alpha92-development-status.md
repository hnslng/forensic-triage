# Alpha 92 – Entwicklungsstand (nicht veröffentlicht)

Stand: **31. Dezember 2026**, Branch `feature/alpha92-privilege-separation` (baut auf Alpha 91 auf). Kein Release, kein Merge in `main`, Prüfung nur in der DEV-VM mit synthetischen Medien. Alpha 92 setzt Alpha 91 voraus.

Plan: [alpha91-92-plan.md](alpha91-92-plan.md) · Vorgänger: [alpha91-development-status.md](alpha91-development-status.md)

| AP | Inhalt | Status |
|---|---|---|
| 7 | Telefon-Dienst ohne root ([Einzelheiten](mobile-service.md)) | **abgeschlossen** in der DEV-VM, ohne echte Telefone |
| 8 | Sichtung ohne volle Rechte: Scan-Benutzer, abgehängte Mounts, TSK-Sandbox ([Einzelheiten](scan-service.md)) | **abgeschlossen** in der DEV-VM, ohne echte Medien |
| 9 | Webdienst ohne root, Aktionen nur über den Helfer ([Einzelheiten](web-service.md)) | **abgeschlossen** in der DEV-VM, ohne echte Hardware |
| 10 | Übergabe der Falldaten mit Protokoll, fortsetzbar und umkehrbar ([Einzelheiten](web-service.md#übergabe-mit-protokoll)) | **abgeschlossen** in der DEV-VM, ohne echte Hardware |
| 11 | Gesamtprüfung ([Prüfnachweis](validation-2026-12-31-alpha92.md)) und Pi-Abnahme | Gesamtprüfung in der DEV-VM **abgeschlossen**, Pi-Abnahme offen ([Plan und Checkliste](pi-acceptance.md)) |

Webdienst, Sichtung, Archivparser und Telefonwerkzeuge laufen ohne root. Root behalten nur der Helfer mit fester Befehlsliste, der Vermittler (Einhängen, Schreibschutz), die Startvorbereitung des Webdienstes und der Updater.

## Testergebnisse AP10 (Commit `9853f26`)

Updates liefen vom Stand `62b771c` (Alpha 91) auf ein signiertes Testrelease dieses Commits mit erhöhter Versionsnummer.

| Prüfung | Ergebnis |
|---|---|
| pytest macOS | 1112 bestanden, 13 übersprungen; darin ein simulierter Abbruch an jedem Schreibschritt, auch beim Fortsetzen und bei der Rückgabe |
| CI-Stufe `full` (DEV) | **PASS**: pytest 1115/10, Chromium 129/129, WebKit 129/129 |
| CI-Stufe `linux` (DEV, root) | PASS |
| 16 × `SIGKILL` während der Übergabe von 20.000 Dateien | danach jeweils vollständig, Inhalte unverändert, Rückgabe richtig |
| 6 harte Neustarts der VM während der Übergabe | wie oben |
| Gebremster Speicher (100, 5 und 2 Zugriffe je Sekunde) | 68, 136 und 410 s, vollständig; das frühere Zeitlimit von 300 s hätte den letzten Lauf abgebrochen |
| Rechte, Abläufe, Ausbruchsversuche, Startvorbereitung | bestanden |
| Update 91 → 92 mit Fehlschlag, online und offline, Rückkehr von Hand mit Rückgabe, erneutes Update | bestanden, Falldaten und Einstellungen unverändert |
| Abbrüche beim Update 91 → 92 (`SIGKILL` und harter Neustart) | 148 von 148 eindeutig alt oder neu; einmal war danach die Updatemeldung leer (bekannter Fehler im Updater von Alpha 91, in Alpha 92 behoben) |
| Abbrüche beim Update ab Alpha 92 | 48 von 48 eindeutig alt oder neu, Meldung immer richtig |

Der erste Lauf der Abbruchprüfung meldete Abweichungen an `case-index.sqlite3-shm`. Das ist eine Arbeitsdatei der Datenbank, die der laufende Webdienst selbst neu schreibt; nachgewiesen ist, dass die Übergabe allein sie nicht verändert. Die Prüfung vergleicht dort nur noch Eigentümer und Rechte.

**Abweichung vom Plan:** Es gibt keine eigene Migration `0004`. Der Updater von Alpha 91 lehnt ihm unbekannte Migrationsschritte ab. Die Übergabe läuft deshalb in der Startvorbereitung des Webdienstes. Die Web- und Scan-Units kamen schon mit AP8 und AP9, `0005` entfällt ebenfalls.

Offen aus AP10: echte SD-Karten und Festplatten, Raspberry Pi; der Abbruch nach fünf Minuten Stillstand ist nur als Einzeltest geprüft, nicht mit einem wirklich hängenden Datenträger.

## Testergebnisse AP9 (Commit `5436dee`)

Updates liefen vom Stand `62b771c` (Alpha 91) auf ein signiertes Testrelease dieses Commits mit erhöhter Versionsnummer. Die mit ¹ markierten Prüfungen liefen auf `6d724a5`; danach änderte sich nur eine Zeile beim Senden an den Scan-Vermittler. Die mit ² markierten liefen kurz vor `ec3f580`; danach kamen die Startvorbereitung (Benutzer bleibt erhalten) und eine Zeile der Dienstdatei hinzu.

| Prüfung | Ergebnis |
|---|---|
| pytest macOS | 1091 bestanden, 12 übersprungen |
| CI-Stufe `full` (DEV) | pytest 1094/9, Chromium 128/128, WebKit 123/128 (vier bekannte Fehler und ein wechselnd fehlschlagender Test); Gesamturteil der Stufe deshalb FAIL, Ursache behoben, siehe Nachtrag |
| CI-Stufe `linux` (DEV, root) | PASS |
| Neuinstallation, Rechte, Abläufe über die Oberfläche, Ausbruchsversuche aus der echten Dienst-Unit, Startvorbereitung | 91 von 91 Prüfpunkten, kein Ausbruch erfolgreich |
| Start mit 50.000 gespeicherten Dateien | Übergabe 1,0 s, danach 0,5 s je Start |
| Auswerfen, Neustart über die Oberfläche, Updateprüfung, Betrieb ohne Helfer (Neustart ²) | bestanden; ohne Helfer werden Aktionen abgelehnt |
| Update online (mit voller Testsuite) und offline, Rückkehr von Hand, erneutes Update ¹ | bestanden, Falldaten und Einstellungen unverändert |
| Neue Version startet nicht, Daten schon übergeben ¹ | Alpha 91 läuft wieder, keine Datei ohne gültigen Benutzer |
| Updates ab Alpha 92 über die Oberfläche, online, offline und mit Fehlschlag ² | bestanden |
| Abbrüche beim Update 91 → 92 (`SIGKILL` und harter Neustart) | 148 von 148 eindeutig alt oder neu, davon 16 zurückgenommen nach der Datenübergabe ¹ |
| Abbrüche beim Update ab Alpha 92 | 48 von 48 eindeutig alt oder neu ¹ |
| Sichtung: Vergleich mit den Testmedien, Ausbruchsversuche, 14 Unterbrechungen, beendeter Helfer | bestanden |
| Telefon-Dienst | bestanden |

Durch die Tests gefunden und behoben:

- Nach einem zurückgenommenen Update 91 → 92 löschte der Updater den Benutzer `triagebox-web`, obwohl ihm schon Falldateien gehörten. Seine Nummer hätte später ein fremder Benutzer bekommen können.
- Die Startvorbereitung hätte bei einem späteren Rückfall auf Alpha 92 auch die wiederhergestellte Version blockiert.
- Ohne Helfer meldete die Oberfläche fälschlich ein laufendes Update.
- Antwortete der Scan-Vermittler sofort und legte auf, konnte seine Antwort verloren gehen („connection closed“). Aufgefallen durch einen selten fehlschlagenden Test.
- Zwei CI-Schritte prüften die Parser-Sandbox noch in der Umgebung des Webdienstes statt in der des Vermittlers.

### Nachtrag: Ursache der WebKit-Fehler (Commit `8f1948b`)

Die vier „bekannten“ und die wechselnden WebKit-Fehler waren Fehler der Tests, nicht der Oberfläche; am Produktcode wurde nichts geändert.

- **Hauptursache:** Die Oberfläche fragt alle 2,5 s den Gerätestatus ab. Die Tests setzten Fall, Gerät oder Medium nur in der Seite, der nachgebildete Server antwortete weiter „kein Fall aktiv“. Die Oberfläche beendete den Fall deshalb mitten im Test. Langsame Läufe (WebKit unter Linux) trafen diesen Moment regelmäßig. Beleg: Mit einer Abfrage alle 150 ms fallen dieselben Tests auch in Chromium aus; kennt der Server den Fall, bestehen 126 von 128. Die Abfrage wird in den Tests jetzt angehalten und gezielt ausgelöst; ein neuer Test prüft ihre Wirkung auf Fallansicht und Dialog.
- **Automatischer Scanstart** für ein im Test angezeigtes Gerät: in Tests aus, außer ein Test verlangt ihn.
- **Offline-Upload in WebKit:** Playwright gibt dort den Dateiinhalt nicht heraus. Verglichen werden jetzt die Bytes, die der Browser zum Senden erhält.
- Zwei Tests warteten nicht auf das Scroll-Ereignis beziehungsweise den abgeschlossenen Fallstart.

| Prüfung auf `8f1948b` | Ergebnis |
|---|---|
| CI-Stufe `full` (DEV) | **PASS**: pytest 1094/9, Chromium 129/129, WebKit 129/129 |
| WebKit unter Last (vier Läufe gleichzeitig), fünf Durchgänge (DEV) | jeweils 129/129; alter Teststand unter gleicher Last: 23 Fehler |
| macOS | pytest 1091/12, Chromium 129/129, WebKit 129/129 |

Die Stufe `linux` lief dafür nicht erneut (nur Tests und `scripts/ci` geändert). Die Liste bekannter Browserfehler ist leer.

## Offen aus AP9

- Echte Hardware: Wiederaktivieren eines ausgeworfenen Sticks, Unterspannungsanzeige auf dem Raspberry Pi.
- Ein übernommener Webdienst kann weiterhin Fallakten lesen und ändern. Die Verbindung zum Browser ist unverschlüsselt.
- `scripts/ci/deploy_in_vm.sh` führt keine Systemmigrationen aus und ist für Alpha 92 nicht geeignet.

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
- Der Socket von `usbmuxd` ist weiter für lokale Benutzer erreichbar, seit AP9 aber nicht mehr für den Webdienst.
