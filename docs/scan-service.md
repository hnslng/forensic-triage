# Sichtung ohne volle Rechte (Alpha 92)

Bis Alpha 91 lief die ganze Sichtung eines Datenträgers als root: Einhängen, Sleuth Kit, Lesen aller Namen und Schreiben des Ergebnisses. Ab Alpha 92 läuft als root nur noch, was root wirklich braucht. Alles, was Daten des Mediums auswertet, läuft ohne root in einer eigenen, leeren Umgebung.

## Aufbau

| Teil | Benutzer | Rechte | Aufgabe |
|---|---|---|---|
| [Webdienst](web-service.md) | `triagebox-web` | keine | Auftrag erteilen, Ergebnis in die Fallakte übernehmen |
| Root-Helfer (`triagebox-helper`) | root | siehe [Root-Helfer](root-helper.md) | Medium prüfen, sperren, Vermittler starten |
| Scan-Vermittler (`triagebox-scan-<Auftrag>`) | root | eingeschränkte Capabilities, kein Netz, Datenträger nur lesend | Identität, Schreibschutz, Einhängen, Starten der übrigen Teile |
| Scan-Prozess (`triagebox-scan-job-<Auftrag>`) | `triagebox-scan` | nur `CAP_DAC_READ_SEARCH`, kein Gerät, kein Netz | Namen und Metadaten lesen, auswerten, Ergebnis schreiben |
| Sleuth-Kit-Sandbox (`triagebox-tsk-<Auftrag>`) | wechselnd | keine Capability, nur das eine Medium lesend | `mmls`, `fsstat`, `fls`, `blkid -p` |
| Archivparser | wechselnd | wie seit Alpha 90 | ZIP, ISO, 7z, RAR |

Code: `scan_broker.py`, `scan_job.py`, `tsk_sandbox.py`, `job_channel.py`, `helper_client.py`. `medium_access.py` ist die eine Stelle, an der der bestehende Scan-Code zwischen eigenem Zugriff und Vermittler unterscheidet.

## Ablauf

1. Der Webdienst fordert `start_scan` mit Gerätename, `diskseq` und Größe an und gibt ein Ende eines Kanals mit. Die Auftragsnummer vergibt der Helfer.
2. Der Helfer prüft das Medium, nimmt die Sperren und übergibt sie dem Vermittler. Sie gelten, bis der Vermittler endet, auch wenn Webdienst oder Helfer neu starten.
3. Der Vermittler vergleicht die vollständige Identität, setzt den Schreibschutz und hält das Medium offen.
4. Zum Lesen hängt er das Dateisystem schreibgeschützt in seinem eigenen Namensraum ein, öffnet das Wurzelverzeichnis, hängt die Einbindung sofort ab und gibt nur diesen Deskriptor weiter. Der Scan-Prozess erhält keinen Pfad des Geräts, und `..` endet an der Wurzel des Mediums.
5. Das Ergebnis entsteht in `/var/lib/triagebox-jobs/<Auftrag>`. Der Webdienst kopiert es in die Fallakte: nur gewöhnliche Dateien, keine Links, endgültiger Name zuletzt. Danach löscht der Helfer das Auftragsverzeichnis.

## Annahmen und Grenzen

- Der Scan-Prozess gilt als vom Medium übernommen. Der Vermittler nimmt von ihm nur feste Operationen an: keine Pfade, keine Geräte, keine freien Mountoptionen. Deskriptoren für den Archivparser müssen gewöhnliche, nur lesbare Dateien des eingehängten Mediums sein.
- Der Dateisystemtreiber des Kernels liest das Medium weiterhin mit vollen Rechten. Ein Fehler dort ist durch diese Trennung nicht abgedeckt. Dasselbe gilt für `ntfs-3g`, das im Vermittler läuft.
- Die Sleuth-Kit-Sandbox prüft beim Start selbst, dass ein nicht erlaubtes Gerät gesperrt ist. Gelingt der Nachweis nicht, wird nicht analysiert.
- Der Inhalt eines Ergebnisses stammt vom Scan-Prozess. Ein übernommener Scan-Prozess kann ein falsches Ergebnis für sein eigenes Medium liefern, aber keine anderen Fälle lesen oder ändern.
- **Kein Rückfall auf root:** Ist der Helfer nicht erreichbar, wird nicht gesichtet. Medien ohne Verbindungsnummer des Kernels (`diskseq`) werden abgelehnt.
- Während der Übernahme liegt das Ergebnis kurz doppelt auf der Platte. Die Speicherreserve prüft der Scan-Prozess selbst; ein übernommener Scan-Prozess könnte den Datenträger des Geräts vollschreiben.
- Telefone laufen weiter über den [Telefon-Dienst](mobile-service.md), die Wiederherstellung aus dem Teilbestand weiter im bisherigen Arbeitsprozess.

## Unterbrechungen

Abbruch, Zeitlimit, Entfernen des Mediums, Absturz und Stromausfall lassen wie bisher einen Teilbestand zurück. Vor dem Auftrag schreibt der Webdienst `scan-job.json` in den Scan-Ordner der Sichtung. Daran erkennt er nach einem Neustart Ergebnisse, die noch nicht übernommen sind, und holt das nach. Wird ein Gerät zwischen Unterbrechung und Übernahme auf Alpha 91 zurückgesetzt, bleibt das Auftragsverzeichnis liegen; Alpha 91 kennt es nicht.

## Nachsehen

```bash
journalctl -u 'triagebox-scan*' -u 'triagebox-tsk*' -o short-iso
```

Eingerichtet wird alles durch die Migration `0003-scan-service`. In der Entwicklung, in den Tests und auf der Kommandozeile fehlt `FORENSIC_TRIAGE_HELPER_SOCKET`; dort läuft die Sichtung wie bisher im aufrufenden Prozess.
