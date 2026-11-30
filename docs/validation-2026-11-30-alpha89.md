# Prüfnachweis Alpha 89 (Release-Kandidat) · 30.11.2026

Ausgangsstand `v0.2.0-alpha.88` (`ea27c966b038403b45abd57880d563d0ca559fa6`), Entwicklung ab `main` `8a9c836` im Branch `feature/alpha89-robust-inventory`. Geprüfter Programmstand: `19e6b4c9f62b3900e4e30b18322558055f98f8c0`; danach folgt nur Dokumentation. **Nicht veröffentlicht, kein Release-Tag, nicht in `main`, kein GitHub-Actions-Lauf.**

Nur synthetische Daten. Linux-Prüfungen in einer virtuellen Maschine (Debian 13, amd64, Kernel 6.12, systemd 257, 4 vCPU) mit virtuellen USB-Sticks (`dummy_hcd`, Mass-Storage-Gadget). **Keine Raspberry-Pi- und keine Hardwareprüfung. VM-Werte sind keine Pi-Messwerte.**

## Automatisierte Prüfungen am geprüften Stand

| Prüfung | Ergebnis |
|---|---|
| Python, macOS (3.12) | 622 bestanden |
| Python, Linux als Benutzer (3.11) | 622 bestanden |
| Python, Linux als root aus 0700-Kopie mit `umask 077` (3.13) | bestanden (Stufe `linux`) |
| Chromium, macOS | 127 / 127 |
| Chromium, Linux | 127 / 127 |
| WebKit, macOS | 126 / 127: Upload-Test (bekannt seit Alpha 86) |
| WebKit, Linux | 122 / 127, siehe unten |

Alpha 88 hatte 517 Python- und 125 Browsertests. Es wurde kein Test entfernt oder abgeschwächt.

WebKit-Fehler unter Linux; alle fünf schlugen auch im Einzellauf fehl und treten ebenso in Prüfläufen des Alpha-88-Stands `ea27c96` auf:

- signed offline package uploads through the update dialog and observes completion
- compact archive counts filter the correct status, keep pagination and reset cleanly
- result layout keeps files compact, aggregates crypto hints, and opens exact timestamp paths in explorer
- metadata create validates dates and explicit timezone, sends CSRF and unusual-year confirmation
- metadata layout and creation dialog fit 1512, 1280, 1000 and 800 pixels

Die Ursache ist nicht untersucht.

## Release-Abnahme in der VM

`scripts/ci/test-release.sh` auf `19e6b4c`: **bestanden**.

| Weg | Ergebnis |
|---|---|
| Neuinstallation mit dem Projekt-Installer, Dienstscans FAT32 und NTFS, je mit und ohne Partitionstabelle | vollständig |
| Online-Update von Alpha 86 (alter Updater, lokaler Ersatz-Ursprung) | installiert, Dienstscans vollständig |
| Offline-Update von Alpha 86 über den Web-Upload | installiert, Dienstscans vollständig |
| Online-Update von Alpha 88 | installiert; 2 Sichtungen mit 35 Originaldateien unverändert, Ansichten und Export lesbar |
| Offline-Update von Alpha 88 | ebenso |

Offline-Pakete wurden mit einem nur in der VM erzeugten Test-Schlüssel signiert; die Selbstprüfung des Bau-Werkzeugs gegen den Projektschlüssel wurde dabei übersprungen. Die Signaturprüfung der Anwendung wurde nicht verändert.

Ein erster Abnahmelauf (`003d13b`) war **fehlgeschlagen**: Neue Tests sahen während eines Updates die echte Update-Sperre, sodass jedes Update auf den Kandidaten abgebrochen wäre; außerdem antwortete eine Update-Route vor dem Freigeben ihrer Reservierung. Beides ist in `19e6b4c` behoben.

## Dateisysteme und Schreibschutz

Virtuelle Sticks, SHA-256 des Images vor und nach der Sichtung gleich, kein zurückgelassener Mount:

| Fixture | Ergebnis |
|---|---|
| FAT32, exFAT, NTFS, ext4 mit Partitionstabelle; ext4 mit offenem Journal; erweiterte MBR-Partition; präpariertes ZIP; Nicht-UTF-8-Linkziel | Soll erfüllt |
| FAT32, exFAT, NTFS, ext4 direkt auf dem Gerät | Soll erfüllt |
| beschädigte GPT, beschädigtes MBR, leeres Medium, unbekannter Inhalt | ohne Einbinden abgewiesen |

Auf einem System ohne `ntfs-3g` installierte der Projekt-Installer das Paket; NTFS mit und ohne Partitionstabelle wurde danach vollständig gesichtet.

## Abbruchtests am installierten Dienst

`19e6b4c` frisch installiert (VM mit 2 GB RAM), Sichtung über nginx und systemd, Referenzbestand mit 100.005 Dateien (Zeitlimit-Fall: 400.005). **14 von 14 Szenarien bestanden.** „Bestätigt“ ist der Stand der Arbeitsdatenbank beim Auslösen.

| Szenario | Bestätigt beim Auslösen | Gespeichertes Ergebnis | Identität |
|---|---|---|---|
| ohne Unterbrechung | – | vollständig, Sollwerte erfüllt (27 s) | bestätigt |
| Abbruch über die Oberflächen-API | 20.863 | 20.863, `cancelled` | bis Checkpoint |
| Worker SIGKILL | 20.863 | 20.863, `worker_failed` | bis Checkpoint |
| Worker SIGTERM | 20.863 | 20.863, `worker_failed` | bis Checkpoint |
| Abbruch während der Archivanalyse | 100.005 | 100.005, Archive nicht abgeschlossen | bis Checkpoint |
| Abbruch während des Abschlusses | 99.650 (halb geschriebene `files.csv`) | 100.005, unvollständig | bestätigt |
| Stick entfernt | 20.863 | 20.863, `device_removed` | bis Checkpoint |
| Neustart des Webdienstes (Anfrage endet mit 502) | 20.863 | 20.863, `service_restart` | bis Checkpoint |
| Zeitlimit auf 15 s gesetzt (Antwort nach 30 s) | 1.912 beim ersten Messpunkt | 106.586, `timeout` | bis Checkpoint |
| Speicherreserve erreicht | 1 beim ersten Messpunkt | 30.851, `storage_full` | bis Checkpoint |
| Datenträger der Box wirklich voll | – | Antwort 500 mit Grund; Teilbestand bleibt liegen | – |
| … nach Freigeben von Platz und Dienststart | 61.735 | 61.735, `service_restart` | bis Checkpoint |
| Neustart der VM | 20.863 | 36.845, `service_restart` | bis Checkpoint |

Kein Szenario ergab „vollständig“ nach einer Unterbrechung. In keinem Fall ging ein beim Auslösen bestätigter Datensatz verloren. Während einer laufenden Sichtung wurden Neustart, Update (auch direkt über das Skript), Auswurf, zweite Sichtung und Falllöschung abgewiesen; die Sichtung lief vollständig zu Ende.

Je nach Szenario wurden zusätzlich geprüft: Dateizahl gleich CSV-Zeilen ohne Dubletten, stimmiges Manifest, keine Arbeitsdateien nach der Registrierung, Explorer lesbar, „Nicht sichern“ nur mit Bestätigung, kein zurückgelassener Mount, Image per SHA-256 unverändert.

## Ressourcenvergleich Alpha 88 / Alpha 89

VM mit 989.704 KiB Arbeitsspeicher, Swap aus. Jede Phase lief in einer eigenen cgroup; vor jeder Sichtung wurden Caches verworfen und der Stick neu verbunden. Median aus drei Läufen. Gemessen wurde die Sichtung im Workerprozess, nicht über nginx. Der Alpha-89-Stand der Messung war `01151de`; die späteren Programmänderungen betreffen Fehlerbehandlung im Webdienst, Update-Antworten und eine entfernte doppelte Checkpoint-Zeile.

Referenzbestände (ext4): N Dateien plus fünf ZIP-Archive, 20 Symlinks, zwei FIFOs. Die Sollwerte (Anzahl, Bytes, Kategorien, Stichworttreffer, Zeitraum, Ordner, Archive) entstehen allein aus der Erzeugungsvorschrift ohne Anwendungscode. **Alle vollständigen Läufe erfüllten sie ohne Abweichung; alle Images blieben unverändert.**

„Prozessspeicher“ ist die Spitze des anonymen Speichers aller Prozesse, „cgroup“ enthält zusätzlich den Dateicache.

### CPU auf 50 % eines Kerns begrenzt, Scanzeitlimit 180 s

| Dateien | Laufzeit s (88 / 89) | Prozessspeicher MB | cgroup MB | geschrieben MB | Ergebnis |
|---|---|---|---|---|---|
| 1.000 | 2,2 / 1,9 | 48 / 44 | 110 / 112 | 2,4 / 4,4 | beide vollständig |
| 10.000 | 10,2 / 5,9 | 55 / 43 | 107 / 103 | 3,7 / 8,3 | beide vollständig |
| 100.000 | 96,6 / 50,9 | 181 / 52 | 323 / 267 | 19 / 46 | beide vollständig |
| 400.000 | Abbruch / Abbruch + 114 s Abschluss | 361 / 56 | 661 / 619 | 6 / 221 | 88: kein Ergebnis; 89: unvollständig mit 400.005 Zeilen |

### 400.000 Dateien mit Zeitlimit 1.800 s (nur für den Vergleich)

| | Laufzeit s | Prozessspeicher MB | cgroup MB | geschrieben MB |
|---|---|---|---|---|
| Alpha 88 | 392,6 | 675 | 706 | 67 |
| Alpha 89 | 201,8 | 51 | 619 | 171 |

Das Zeitlimit des Produkts bleibt 180 s; die Erhöhung diente nur dem Vergleich.

### Ohne CPU-Begrenzung

| Dateien | Laufzeit s (88 / 89) | Prozessspeicher MB | geschrieben MB |
|---|---|---|---|
| 1.000 | 1,5 / 1,4 | 42 / 44 | 2,3 / 4,4 |
| 10.000 | 5,7 / 3,8 | 54 / 44 | 3,7 / 8,4 |
| 100.000 | 49,5 / 26,8 | 179 / 55 | 18 / 45 |

### Speicherplatz

| Dateien | Ergebnisordner MB | davon `files.csv` MB | Arbeitsdatenbank, Spitze MB | Ergebnisordner, gemessene Spitze MB (88 / 89) |
|---|---|---|---|---|
| 1.000 | 0,35 | 0,15 | 0,5 | 0,3 / 0,8 |
| 10.000 | 1,7 | 1,4 | 1,7 | 1,7 / 3,4 |
| 100.000 | 15,3 | 14,6 | 15,0 | 15,3 / 30,2 |
| 400.000 | 61,0 | 58,6 | 50–57 | 61 / 118 (Lauf mit 1.800 s) |

Die Spitzen wurden alle 0,2 s abgetastet.

### Explorer, Auswertung, Export

| Vorgang | 100.000: Alpha 88 s | 100.000: Alpha 89 s | 400.000: Alpha 89 s |
|---|---|---|---|
| Verzeichnisansicht erstmals | 1,1 | 8,7 (Indexaufbau) | 38,6 |
| Verzeichnisansicht erneut | 0,98 | 0,001 | 0,003 |
| Dateiseite | 1,0 | 0,008 | 0,05 |
| nach Größe sortiert | 2,1 | 0,007 | 0,02 |
| Stichwortfilter | 1,0 | 0,08 | 0,22 |
| Zeitraumauswertung erstmals | 17,8 | 18,1 | 76 (Grenze 120) |
| Fallexport ZIP | 0,41 | 0,44 | 1,5 |

Prozessspeicher beim Explorer: 100.000 Dateien 65 / 43 MB; 400.000 Dateien (89) höchstens 47 MB. Für 400.000 Dateien liegt kein Alpha-88-Ergebnis aus der Messreihe mit Zeitlimit 180 s vor.

### Stapelgröße (100.000 Dateien, 50 % CPU)

| Datensätze je Stapel | Laufzeit s | geschrieben MB |
|---|---|---|
| 100 | 54,3 | 67 |
| 1.000 (Vorgabe) | 51,4 | 46 |
| 5.000 | 51,0 | 44 |

## Grenzen und nicht geprüft

- Pi-Hardware, arm64, echte Datenträger und Controller, SD-Karte, Stromausfall, native Safari, Installer im Pi-Modus, physischer USB-Passthrough, Telefone, CD/DVD, RAR.
- Alpha 89 schreibt etwa das Zwei- bis Dreifache auf den lokalen Datenträger.
- Ist der Verzeichnisdurchlauf fertig, der Abschluss aber nicht innerhalb des Zeitlimits, gilt die Sichtung als unvollständig.
- Zeitraumauswertungen behalten die Grenzen 120 s, 32 MB `hits.json` und 512 MB Quellbestand; auf dem Pi sind sie bei sehr großen Beständen voraussichtlich nicht einhaltbar (nicht gemessen).
- Updates installieren keine Systempakete (`ntfs-3g`). Das Update **von** Alpha 88 läuft mit dem alten Skript.
- Weitere Grenzen: [Inventararchitektur](inventory-architecture.md), [Sicherheitsarchitektur](security-architecture.md), [offene Befunde](AUDIT_ALPHA84_TODOS.md).
