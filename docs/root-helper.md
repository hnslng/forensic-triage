# Root-Helfer (Alpha 91, vorbereitet)

Ab Alpha 92 läuft der Webdienst ohne besondere Rechte. Die wenigen Aktionen, die root brauchen, fordert er dann beim Root-Helfer an. **Alpha 91 installiert den Helfer nur.** Der Socket ist nicht aktiviert, kein Programmteil benutzt ihn, und den einzigen zulässigen Benutzer (`triagebox-web`) gibt es noch nicht. Selbst ein von Hand gestarteter Helfer lehnt deshalb jede Anfrage ab.

Code: `src/forensic_triage/root_helper.py` (nur Standardbibliothek, keine Importe aus dem Paket). Units: `deploy/migrations/files/triagebox-helper.{socket,service}`, installiert durch die Migration `0001-root-helper`.

## Annahme

Der Webdienst gilt als vollständig übernommen. Der Helfer nimmt von ihm nie Pfade, Programme, Optionen, Mountoptionen oder Umgebungsvariablen an.

## Protokoll

Socket `/run/triagebox-helper.sock`, `SOCK_SEQPACKET`. Eine Verbindung trägt eine Anfrage: ein JSON-Objekt, höchstens 16 KiB, `{"v": 1, "cmd": …}` und genau die Felder des Befehls. Antwort: `{"v": 1, "ok": true, …}` oder `{"v": 1, "ok": false, "error": "E_…"}`.

| Befehl | Felder | Wirkung |
|---|---|---|
| `start_scan` | `device`, `diskseq`, `size`, `scan_id`, `resume` | wird vollständig geprüft, endet in Alpha 91 mit `E_NOT_ACTIVE` |
| `job_status`, `cancel_scan` | `job_id` | in Alpha 91 immer `E_UNKNOWN_JOB` |
| `eject`, `reactivate` | `device`, `diskseq`, `size` | `eject --no-unmount` bzw. `eject -t` |
| `power` | `action`: `reboot`, `poweroff` | nach 3 s, wie bisher über eine transiente Unit |
| `update` | `action`: `check`, `install`, `offline` | startet nur die vorhandene Update-Unit |

Abgewiesen werden unbekannte, fehlende, zusätzliche und doppelte Felder, Fließkommazahlen, Wahrheitswerte statt Zahlen, ungültiges UTF-8, Übergröße und mitgeschickte Deskriptoren. Wer verbindet und schweigt, wird nach 5 s getrennt.

| Fehlercode | Bedeutung |
|---|---|
| `E_SCHEMA` | Anfrage hat nicht die feste Form |
| `E_PEER` | Aufrufer ist nicht der Webdienst (auch root wird abgewiesen) |
| `E_SYSTEM_DISK` | Datenträger gehört zum laufenden System |
| `E_NOT_REMOVABLE` | weder USB noch optisch |
| `E_IDENTITY_CHANGED` | nicht mehr das ausgewählte Medium |
| `E_LOCKED` | Sichtung, Update oder Systemaktion läuft |
| `E_BUSY` | Medium in Benutzung oder Aktion zu schnell wiederholt |
| `E_UNKNOWN_JOB`, `E_NOT_ACTIVE`, `E_INTERNAL` | kein solcher Auftrag · vorbereitet, nicht verfügbar · fehlgeschlagen, Grund nur im Journal |

## Prüfungen am Medium

Unter der Gerätesperre: Kernelname nach festem Muster, `diskseq` und Größe wie angefordert, Gerätedatei passt zu sysfs. Als Systemdatenträger gilt jeder Datenträger, der ein Dateisystem außerhalb von `/media`, `/run/media` und `/mnt` oder Auslagerungsspeicher trägt, auch unter LVM, dm-crypt oder md. Lässt sich das nicht feststellen, wird abgelehnt. Vor dem Auswerfen wird die Prüfung wiederholt. Ein kleines Zeitfenster bis zum Aufruf von `eject` bleibt, weil das Programm den Gerätepfad neu öffnet.

## Sperren und Audit

Der Helfer nutzt dieselben Sperrdateien wie Webdienst und Updater (`/run/forensic-triage-locks`). Das Verzeichnis muss root gehören und darf für andere nicht beschreibbar sein. Nach einer angenommenen Systemaktion bleibt alles andere 60 s gesperrt.

Jede Anfrage erzeugt eine JSON-Zeile im Journal mit Benutzer, Prozess, Befehl, geprüften Werten und Ergebnis. Ungeprüfte Eingaben werden nicht protokolliert.

```bash
journalctl -u triagebox-helper -o cat
```

## Rechte

Eigene Unit ohne Netz, schreibgeschütztes Dateisystem, `NoNewPrivileges`, Systemaufruffilter, Datenträger nur lesend. Einzige Capability ist `CAP_SYS_RAWIO`: In der DEV-VM gemessen, ist sie zum Auswerfen eines schreibgeschützt gesetzten Mediums nötig. Sie erlaubt allerdings beliebige SCSI-Befehle; die Begrenzung auf das Auswerfen liegt hier im Code des Helfers. Alpha 92 ergänzt, was das Einhängen braucht.

## Einschalten in Alpha 92

Dafür gibt es die Migrationsschritte `install_unit` und `enable_unit`. Der Updater von Alpha 91 merkt sich vor dem Update, welche eigenen Units laufen, und schaltet nach einem Fehlschlag alles wieder ab, was das Update eingeschaltet hat.

## Was der Helfer nicht verhindert

Ein übernommener Webdienst kann weiterhin neu starten, ausschalten, freie Medien auswerfen und die Installation eines echten, signierten Releases auslösen.
