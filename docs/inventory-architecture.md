# Inventararchitektur

## Bestandsaufnahme Alpha 88 (Ausgangsstand `8a9c836`)

Datenfluss: Geräteerkennung (`web.discover_media_devices`) → `POST /api/scans` → ein Workerprozess je Sichtung (`scan_process` → `scan_worker`) → `scanner.scan` → Mount und `os.walk` (`fast_inventory`) bzw. `fls` → Containerindex → Klassifizierung, Krypto-, Backup- und Stichwortauswertung → Artefakte → Registrierung (`casefiles.record_scan`) → Explorer und Exporte.

| Stelle | Befund |
|---|---|
| `inventory_tree` | alle Dateien, Ordner und Sonderobjekte als Python-Listen im RAM, bis zum Ende nichts gespeichert |
| `scanner.scan` | weitere Kopien: `[*Dateien, *virtuell]` für Krypto, Backup, Stichwörter (`sanitize` kopiert jeden Datensatz), `period_files`, Sortierungen über alle Dateien |
| `statistics.summarize` | sortiert alle Dateien, um die fünf größten zu bestimmen |
| `keywords.match_keywords` | normalisiert **jedes Stichwort für jede Datei** erneut |
| `crypto_rules.classify_file` | normalisiert Regelwerte und Pfad je Regel und Begriff erneut |
| `backup_detection` | alle Pfade als Mengen; je Regel und Muster ein Durchlauf mit neu gebautem Ausdruck |
| Abschluss | Artefakte erst nach vollständiger Auswertung; **Gesamtzeitlimit verwirft alles** (R3) |
| `media_detail` | liest `hits.json` vollständig, auch bei jeder Statusabfrage der Oberfläche |
| Explorer | jede Seite liest `files.csv` vollständig; mit Sortierung stehen alle Treffer im RAM; Verzeichnisansicht aggregiert jedes Mal neu |
| Nachträgliche Auswertung | bereits streamend in SQLite, aber Zwischenindex unter `/tmp` (auf Debian 13 im RAM) |
| ZIP-Export | vollständig im RAM aufgebaut |
| Sperren | getrennte Prüfungen ohne gemeinsame Reservierung (N10) |

Eine Neuentwicklung ist nicht nötig: CSV, JSON-Artefakte, Fallregister und Auswertungsindex bleiben. Umgestellt werden die Erfassung (Arbeitsdatenbank), der Abschluss (ein Durchlauf) und die Leseseite.

## Ab Alpha 89

### Datenfluss

1. **Reservierung** (Webdienst): Datenträger und Fall werden atomar reserviert, die Sichtungsnummer wird im Fallregister vergeben.
2. **Worker:** Identitätsprüfung und Schreibschutz wie bisher. Danach entsteht im Ergebnisordner die Arbeitsdatenbank `inventory.work.sqlite3` mit den eingefrorenen Auftragsdaten (Stichwörter, Profile, Dateityp-Katalog, Regeln, Zeitraum, Fallzuordnung, Identität).
3. **Erfassung:** Der Verzeichnisdurchlauf übergibt jeden Datensatz sofort der Arbeitsdatenbank. Während des Medienzugriffs werden nur Metadaten gespeichert, keine Auswertung.
4. **Checkpoint:** Vor jedem Bestätigen eines Stapels wird die Medienbindung geprüft (Gerätenummer, `diskseq`, Topologie, fremde Mounts). Schlägt die Prüfung fehl, wird der Stapel verworfen.
5. **Abschluss** (`finalize`): ein Durchlauf über die Datenbank erzeugt `files.csv`, Stichworttreffer, Krypto- und Backup-Hinweise, Zeitraumwerte und Zusammenfassung. Jedes Artefakt wird unter `*.partial` geschrieben, synchronisiert und umbenannt; `summary.json` folgt nach allen anderen, `scan-manifest.sha256` zuletzt.
6. **Registrierung:** nur mit stimmigem Manifest. Danach wird die Arbeitsdatenbank gelöscht.

`files.csv` und die JSON-Artefakte bleiben die **einzige maßgebliche Quelle**. Die Arbeitsdatenbank existiert nur zwischen Start und Registrierung und gehört weder zu Exporten noch zu Prüfsummen. Der Explorer-Index (unten) ist davon abgeleitet und jederzeit löschbar.

### Arbeitsdatenbank (Schema 1)

| Tabelle | Inhalt |
|---|---|
| `meta` | Schlüssel/JSON: `schema_version`, `context`, `progress`, `partitions`, `walked_partitions`, `containers`, `errors:<Volume>`, `refused` |
| `records` | `id`, Art (`f` Datei, `d` Ordner, `o` Symlink/Sonderobjekt), Volume, Datensatz als JSON (reguläre Einträge als kurzes Feld-Array) |

WAL-Modus, `synchronous=FULL`. Die Datei hat Rechte 0600. Es gibt keine Migration: Eine unbekannte Schemaversion wird nicht gelesen. Das Fallregister (`case-index.sqlite3`) ist unverändert.

### Checkpoints und möglicher Verlust

Ein Stapel wird bestätigt nach **1.000 Datensätzen** oder wenn seit dem letzten Checkpoint **2 Sekunden** vergangen sind (geprüft beim Anfügen eines Datensatzes und nach jedem Verzeichnis), außerdem am Ende jedes Volumes.

- Bei einem harten Prozessabbruch gehen **höchstens 999 erfasste Datensätze** verloren (Dateien, Ordner und Sonderobjekte zusammen), nämlich der noch nicht bestätigte Stapel.
- Hängt ein einzelner Zugriff im Kernel, bleibt der offene Stapel unbestätigt, bis der Zugriff zurückkehrt.
- Bei Stromausfall hängt der Erhalt davon ab, dass Dateisystem und Datenträger (SD-Karte) synchronisierte Schreibvorgänge tatsächlich dauerhaft ablegen. Das ist nicht geprüft und wird nicht zugesichert.
- Verzeichnisfehler und Containerergebnisse sind erst ab dem zugehörigen Checkpoint gespeichert.

Einstellbar mit `FORENSIC_TRIAGE_CHECKPOINT_RECORDS` und `FORENSIC_TRIAGE_CHECKPOINT_SECONDS`.

### Unterbrechung und Wiederherstellung

| Auslöser | Ergebnis |
|---|---|
| Zeitlimit, Abbruch in der Oberfläche, Absturz, SIGTERM, SIGKILL | ein getrennter Prozess schließt aus dem letzten Checkpoint ab; Antwort mit dem Teilergebnis |
| Neustart von Dienst oder System | beim Dienststart werden liegengebliebene Arbeitsdatenbanken abgeschlossen und der reservierten Sichtung zugeordnet |
| Datenträger entfernt | Abschluss mit den bestätigten Stapeln, Identität `confirmed_checkpoint` |
| Lokaler Speicher knapp (Reserve 128 MiB bzw. dreifache Datenbankgröße) oder Schreibfehler | Erfassung endet; Abschluss, soweit Platz vorhanden ist, sonst bleibt die Datenbank für den nächsten Dienststart |
| Identitätsabweichung oder fremder Mount | **alles wird verworfen**, kein Teilinventar |
| Kein bestätigter Datensatz | nur Fehlversuch im Register |
| Datenbank beschädigt oder unbekannte Version | Datei bleibt liegen, Register „nicht bewertbar“ |
| Worker steckt noch im Kernel | Sperre bleibt, erneuter Versuch im Abstand von 60 Sekunden |

Eine wiederhergestellte Sichtung ist immer **unvollständig**, auch wenn der Verzeichnisdurchlauf bereits fertig war. Sie wird nie fortgesetzt; eine neue Untersuchung ist eine neue Sichtung. Zuordnung nur, wenn Ablageort, Fall, Sichtungsnummer und Reservierung zusammenpassen. Das Audit erhält `scan_interrupted` mit Grund und Zählern.

Das Zeitlimit der Sichtung (180 s) ist unverändert. Der Abschluss einer unterbrochenen Sichtung läuft danach ohne Medienzugriff mit eigenem Limit (`FORENSIC_TRIAGE_RECOVERY_TIMEOUT_SECONDS`, 900 s).

### Große Inventare lesen

- Explorer: bis 2 MiB `files.csv` direkt gelesen, mit auf die angefragte Seite begrenztem Speicher. Darüber einmalig ein SQLite-Index unter `casefiles/.index-cache/` (höchstens 6, außerhalb aller Fälle und Exporte). Beide Wege liefern identische Antworten (`test_alpha89_equivalence.py`). Der erste Aufruf nach dem Scan dauert entsprechend länger.
- Statusabfrage: Stichwortzahlen kommen aus der Zusammenfassung; die Oberfläche erhält höchstens 2.000 Krypto-Dateihinweise, Datei und Export bleiben vollständig.
- Nachträgliche Auswertung: Zwischenindex auf dem lokalen Datenträger statt unter `/tmp`.
- ZIP-Export: als Datei unter `casefiles/.export-tmp/` aufgebaut, gestreamt und danach gelöscht.

### Datenträger ohne Partitionstabelle

Nur wenn der Kernel weder Partitionen noch einen Tabellentyp meldet: `blkid -p` muss genau ein Dateisystem aus FAT, exFAT, NTFS, ext2/3/4 ohne Tabellensignatur nennen, es darf an keiner GPT-Position ein Kopf liegen (auch kein Sicherungskopf), und TSK muss dieselbe Familie erkennen. Das Volume heißt `VOL`, `location: whole_device`, ohne Partitionsnummer, Startsektor oder Offset. Schreibschutz, Mountoptionen, Journal-Schutz und Identitätsprüfung gelten unverändert für das Gerät selbst. Alles andere (beschädigte Tabelle, widersprüchliche oder unbekannte Signaturen, anderes Dateisystem, leer) wird ohne Einbinden abgewiesen.

### Bekannte Grenzen

- Namen eines einzelnen Verzeichnisses liegen während seines Durchlaufs im Speicher (`os.walk`); ein Verzeichnis mit Hunderttausenden Einträgen belegt entsprechend mehr.
- Die Verzeichnisübersicht des Explorer-Index sammelt beim Aufbau alle Ordnerpfade im Speicher.
- Nachträgliche Auswertungen begrenzen weiterhin `hits.json` auf 32 MiB und den Quellbestand auf 512 MiB.
- Linux-Symlinks und Sonderobjekte erscheinen wie bisher nicht im Explorer.
- Telefon-Schnellsichtungen nutzen die Arbeitsdatenbank nicht.
- Die Anzeige „Teilergebnis wird gespeichert“ gilt für die laufende Sichtung, nicht für die Wiederherstellung beim Dienststart; dort sind die betroffenen Aktionen gesperrt, ohne eigene Anzeige.
