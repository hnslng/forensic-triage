# Telefon-Dienst (ab Alpha 92)

`adb` und die iPhone-Werkzeuge sprechen mit angeschlossenen, möglicherweise manipulierten Telefonen. Bis Alpha 91 liefen sie als root im Webdienst. Ab Alpha 92 laufen sie in `triagebox-mobile.service` unter dem eigenen Benutzer `triagebox-mobile`. An Bedienung und Ergebnissen ändert sich nichts.

Code: `src/forensic_triage/mobile_service.py` (nur Standardbibliothek). Units: `deploy/migrations/files/triagebox-mobile.{socket,service}`, eingerichtet durch die Migration `0002-mobile-service`.

## Was der Dienst darf

- Keine Capabilities, kein Netz, `NoNewPrivileges`, schreibgeschütztes Dateisystem, Systemaufruffilter.
- Schreiben nur in `/var/lib/triagebox-mobile` (ADB-Schlüssel) und sein Verzeichnis unter `/run`.
- An Geräten nur USB (`char-usb_device`), keine Datenträger. Eine udev-Regel gibt ihm genau die Geräte mit ADB-Schnittstelle (`ff/42/01`). Sie liegt unter `/run`, entsteht bei jedem Start und verschwindet beim Stopp.
- iPhones erreicht er über den Socket von `usbmuxd`, das unter Debian ohnehin ohne root läuft.

Der ADB-Server hört auf einem Socket, den nur dieser Benutzer erreicht, nicht mehr auf TCP-Port 5037, den jeder lokale Benutzer ansprechen konnte.

## Anfragen

Socket `/run/triagebox-mobile.sock`, eine JSON-Zeile je Verbindung: `{"v": 1, "cmd": …, "values": {…}}`. Programme, Optionen und Befehle für das Telefon stehen fest im Dienst. Der Webdienst nennt nur den Befehl und Werte fester Form.

| Befehl | Werte |
|---|---|
| `android_devices`, `iphone_devices` | – |
| `android_state`, `android_profiles` | `serial` |
| `android_property` | `serial`, `property` (fünf feste Namen) |
| `android_packages`, `android_packages_legacy` | `serial`, `user` |
| `android_package_details` | `serial`, `package` |
| `iphone_validate`, `iphone_pair`, `iphone_information`, `iphone_apps`, `iphone_apps_legacy` | `udid` |

Jeder Befehl hat eine feste Höchstdauer, jede Ausgabe höchstens 16 MiB. Zugelassen sind root (der Webdienst bis zu seinem Rechteentzug) und der künftige Benutzer `triagebox-web`. Antwortet der Dienst nicht, meldet die Oberfläche das; **der Webdienst startet die Werkzeuge nie ersatzweise selbst**. `ifuse` wird vom Produkt nicht mehr benutzt und nicht angeboten.

Im Journal stehen Kopplung, App-Abfragen und Fehler, ohne Kennungen der Telefone:

```bash
journalctl -u triagebox-mobile -o cat
```

## ADB-Schlüssel

Telefone merken sich den Schlüssel der Box. Beim ersten Start übernimmt der Dienst den bisherigen Schlüssel aus `/root/.android/adbkey`, damit bestätigte Telefone nicht erneut fragen. Das Original bleibt für die Rückkehr zu Alpha 91 liegen.

## Rückkehr zu Alpha 91

Nach einem fehlgeschlagenen Update schaltet der Updater den Dienst ab. Wurde er schon benutzt, bleiben sein Benutzer und `/var/lib/triagebox-mobile` bestehen; das stört Alpha 91 nicht. Beim Zurückkehren von Hand (`docs/update-recovery.md`) endet er mit dem Neustart des Webdienstes.

## Grenzen

- **Kein `adb` von Hand als root starten.** Dessen Server belegt das Telefon. Der Dienst beendet solche Server nur bei seinem eigenen Start (auch den Rest, den Alpha 91 nach der Installation hinterlässt). Abhilfe: `sudo adb kill-server`.
- Der Socket von `usbmuxd` bleibt für andere lokale Benutzer erreichbar.
- Geprüft mit einem nachgebildeten Android-Telefon, das das ADB-Protokoll über USB spricht. **Nicht geprüft:** echte Android-Telefone, iPhones (Kopplung, App-Liste), Raspberry Pi.
