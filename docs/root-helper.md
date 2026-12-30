# Root-Helfer

Der [Webdienst](web-service.md) läuft ohne besondere Rechte und fordert die wenigen Aktionen, die root brauchen, beim Root-Helfer an: [Sichtung von Datenträgern](scan-service.md), Auswerfen, Neustart und Update. Alpha 91 installiert den Helfer ausgeschaltet, Alpha 92 schaltet ihn ein.

Code: `src/forensic_triage/root_helper.py` (nur Standardbibliothek, keine Importe aus dem Paket). Units: `deploy/migrations/files/triagebox-helper.{socket,service}`, installiert durch die Migration `0001-root-helper`, eingeschaltet durch `0003-scan-service`.

## Annahme

Der Webdienst gilt als vollständig übernommen. Der Helfer nimmt von ihm nie Pfade, Programme, Optionen, Mountoptionen oder Umgebungsvariablen an.

## Protokoll

Socket `/run/triagebox-helper.sock`, `SOCK_SEQPACKET`. Eine Verbindung trägt eine Anfrage: ein JSON-Objekt, höchstens 16 KiB, `{"v": 1, "cmd": …}` und genau die Felder des Befehls. Antwort: `{"v": 1, "ok": true, …}` oder `{"v": 1, "ok": false, "error": "E_…"}`.

| Befehl | Felder | Wirkung |
|---|---|---|
| `start_scan` | `device`, `diskseq`, `size`, `scan_id` und genau ein Deskriptor | prüft und sperrt das Medium, startet den Scan-Vermittler, liefert `job_id`; höchstens 4 zugleich |
| `job_status` | `job_id` | `running`, `ended` oder `unknown` |
| `cancel_scan` | `job_id` | beendet den Vermittler und mit ihm alle Teile |
| `discard_job` | `job_id` | löscht das Verzeichnis eines beendeten Auftrags |
| `eject`, `reactivate` | `device`, `diskseq`, `size` | `eject --no-unmount` bzw. `eject -t` |
| `power` | `action`: `reboot`, `poweroff` | nach 3 s, wie bisher über eine transiente Unit |
| `update` | `action`: `check`, `install`, `offline` | legt bei einer Installation die Update-Sperre an und startet nur die vorhandene Update-Unit |
| `update_state` | – | liefert Statusdatei, laufende Update-Units und ob eine Installation ansteht; ändert nichts, außer eine verwaiste Update-Sperre zu entfernen |

Abgewiesen werden unbekannte, fehlende, zusätzliche und doppelte Felder, Fließkommazahlen, Wahrheitswerte statt Zahlen, ungültiges UTF-8, Übergröße und Deskriptoren. Nur `start_scan` verlangt genau einen, das Ende eines Stream-Sockets; der Helfer liest ihn nicht, sondern reicht ihn weiter. Wer verbindet und schweigt, wird nach 5 s getrennt.

| Fehlercode | Bedeutung |
|---|---|
| `E_SCHEMA` | Anfrage hat nicht die feste Form |
| `E_PEER` | Aufrufer ist nicht der Webdienst (`triagebox-web`) und nicht root |
| `E_SYSTEM_DISK` | Datenträger gehört zum laufenden System |
| `E_NOT_REMOVABLE` | weder USB noch optisch |
| `E_IDENTITY_CHANGED` | nicht mehr das ausgewählte Medium |
| `E_LOCKED` | Sichtung, Update oder Systemaktion läuft |
| `E_BUSY` | Medium in Benutzung oder Aktion zu schnell wiederholt |
| `E_UNKNOWN_JOB`, `E_INTERNAL` | kein solcher Auftrag · fehlgeschlagen, Grund nur im Journal |

## Prüfungen am Medium

Unter der Gerätesperre: Kernelname nach festem Muster, `diskseq` und Größe wie angefordert, Gerätedatei passt zu sysfs. Als Systemdatenträger gilt jeder Datenträger, der ein Dateisystem außerhalb von `/media`, `/run/media` und `/mnt` oder Auslagerungsspeicher trägt, auch unter LVM, dm-crypt oder md. Lässt sich das nicht feststellen, wird abgelehnt. Vor dem Auswerfen wird die Prüfung wiederholt. Ein kleines Zeitfenster bis zum Aufruf von `eject` bleibt, weil das Programm den Gerätepfad neu öffnet.

## Sperren und Audit

Der Helfer nutzt dieselbe Aktivitätssperre wie Webdienst und Updater (`/run/forensic-triage-locks`) und eigene Gerätesperren. Der Webdienst hält seine Geräte- und Fallsperren in `/run/triagebox-web/locks`. Das Verzeichnis muss root gehören und darf für andere nicht beschreibbar sein. Nach einer angenommenen Systemaktion bleibt alles andere 60 s gesperrt.

Jede Anfrage außer der laufend wiederholten, erfolgreichen `update_state` erzeugt eine JSON-Zeile im Journal mit Benutzer, Prozess, Befehl, geprüften Werten und Ergebnis. Ungeprüfte Eingaben werden nicht protokolliert.

```bash
journalctl -u triagebox-helper -o cat
```

## Rechte

Eigene Unit ohne Netz, schreibgeschütztes Dateisystem außer `/run` (Update-Sperre) und den Auftragsverzeichnissen, `NoNewPrivileges`, Systemaufruffilter, Datenträger nur lesend. `CAP_DAC_OVERRIDE` braucht er, um Auftragsverzeichnisse des Scan-Benutzers zu löschen, `CAP_SYS_RAWIO` zum Auswerfen: In der DEV-VM gemessen, ist sie bei einem schreibgeschützt gesetzten Medium nötig. Sie erlaubt allerdings beliebige SCSI-Befehle; die Begrenzung auf das Auswerfen liegt hier im Code des Helfers. Eingehängt wird nicht hier, sondern im Vermittler der einzelnen Sichtung.

## Einschalten und Rückfall

Die Migration `0003-scan-service` ersetzt die Units und schaltet den Socket ein. Der Updater von Alpha 91 merkt sich vor dem Update, welche eigenen Units laufen, und schaltet nach einem Fehlschlag alles wieder ab, was das Update eingeschaltet hat.

## Was der Helfer nicht verhindert

Ein übernommener Webdienst kann weiterhin neu starten, ausschalten, freie Medien auswerfen und die Installation eines echten, signierten Releases auslösen.
