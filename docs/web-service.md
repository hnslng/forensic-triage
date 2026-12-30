# Webdienst ohne root (Alpha 92)

Bis Alpha 91 lief die Weboberfläche als root. Wer eine Lücke darin gefunden hätte, hätte das ganze Gerät besessen. Ab Alpha 92 läuft sie als Systembenutzer `triagebox-web` ohne Login und ohne jede Sonderberechtigung.

## Was der Dienst darf

| Bereich | Zugriff |
|---|---|
| Fallakten, Ergebnisse, Einstellungen, Upload-Bereich | lesen und schreiben (gehören ihm) |
| Fertige Ergebnisse unter `/var/lib/triagebox-jobs/<Auftrag>` | lesen (Gruppe `triagebox-scan`), Auftragsliste nicht einsehbar |
| Prüfwert der Passphrase (`web-auth.json`) | nur lesen; ändern kann ihn nur root |
| Aktivitätssperre (`/run/forensic-triage-locks/activity.lock`) | sperren, nicht ersetzen |
| Datenträger, Laufwerke, USB-Geräte, `usbmuxd`, Systembus | kein Zugriff |
| `triage.env`, Updatestatus, Migrationshistorie, Programmdateien | kein Schreiben, vertrauliche Dateien auch kein Lesen |

Was root braucht, fordert er an: Sichtung, Auswerfen, Neustart und Update beim [Root-Helfer](root-helper.md), Telefone beim [Telefon-Dienst](mobile-service.md). **Es gibt keinen Rückfall:** Antwortet der Helfer nicht, meldet die Oberfläche das und führt die Aktion nicht aus. Eine Dienstdatei, die den Webdienst wieder als root startet, wird vom Programm abgelehnt.

## Vorbereitung bei jedem Start

`web_prepare.py` läuft als root unmittelbar vor dem Dienst (`ExecStartPre=+`), nur mit der Standardbibliothek:

1. übergibt die Datenverzeichnisse samt Inhalt dem Benutzer `triagebox-web`. Das erfasst auch Dateien, die Alpha 91 nach einer Rückkehr von Hand als root angelegt hat. Inhalte werden nicht verändert, Links nicht verfolgt, Dateien mit mehreren Namen übersprungen;
2. lehnt Datenverzeichnisse ab, die Teil des Systems oder des Programms sind;
3. gibt den Prüfwert der Passphrase und die Aktivitätssperre zum Lesen frei;
4. sagt Automountern des Desktops per udev-Regel (bis zum Ende des Dienstes), dass sie USB-Datenträger in Ruhe lassen;
5. prüft mit den Rechten des Dienstes, ob alles wirklich erreichbar ist. Wenn nicht, startet der Dienst nicht und das Journal nennt die Stelle.

```bash
journalctl -u forensic-triage-web -b
```

Vor der ersten Übergabe legt der Schritt `/var/lib/triagebox-web` an. An diesem Verzeichnis erkennt der Updater, dass dem Benutzer Daten gehören, und lässt ihn bei einem Rückfall auf Alpha 91 bestehen. Ohne diese Vorkehrung würde er gelöscht, und seine Nummer könnte später ein fremder Benutzer bekommen, der dann die Fallakten lesen darf. **Verzeichnis und Benutzer deshalb nicht von Hand löschen.**

Während der Updater eine fehlgeschlagene neue Version zurücknimmt, startet diese Version nicht mehr.

## Installationsort

Das Programm muss für andere Benutzer lesbar sein, zum Beispiel unter `/opt/triagebox`. In einem privaten Home-Verzeichnis bricht der Installer ab.

## Updatestatus und Update-Sperre

Die Statusdatei bleibt root vorbehalten. Der Helfer liefert sie auf Anfrage (`update_state`). Die Sperre für ein angefordertes Update legt der Helfer an; bleibt sie ohne Updater zurück, entfernt er sie nach 30 Sekunden.

## Rückkehr zu Alpha 91

Alpha 91 braucht einen Webdienst mit root-Rechten, deshalb gehört die Dienstdatei zur Version. `scripts/return_to_previous.sh` wechselt beides zusammen ([Anleitung](update-recovery.md)). Nur den Link umzusetzen genügt nicht mehr: Der Dienst startet dann nicht.

## Grenzen

- Ein übernommener Webdienst kann weiterhin **alle Fallakten lesen und ändern**, freie Medien auswerfen, das Gerät neu starten und die Installation eines echten, signierten Releases auslösen. Mit der Aktivitätssperre kann er Updates und Neustarts blockieren.
- Die Verbindung zum Browser ist weiter unverschlüsselt (HTTP).
- Bei jedem Start wird der ganze Fallbestand durchgesehen; 50.000 Dateien dauerten in der DEV-VM 1,0 s, ohne Änderungen 0,5 s. Sehr große Bestände auf langsamen Speichern sind nicht gemessen. Die kontrollierte Übergabe mit Protokoll folgt mit AP10.
- Auf Dateisystemen ohne Eigentümer (exFAT, manche Netzlaufwerke) muss die Einbindung dem Dienst Schreibrechte geben.
- Die Anzeige von Unterspannung liest `get_throttled` aus sysfs. Auf `/dev/vcio` hat der Dienst bewusst keinen Zugriff. **Auf dem Raspberry Pi nicht geprüft.**
- Nur in der DEV-VM (Debian 13) geprüft.
