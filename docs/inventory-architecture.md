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
