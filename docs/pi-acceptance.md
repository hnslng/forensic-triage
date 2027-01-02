# Abnahme von Alpha 92 auf dem Raspberry Pi

Stand 2. Januar 2027. **Das ist ein Plan, kein Nachweis.** Am Pi wurde noch nichts geprüft oder verändert. Geprüfter Programmstand soll `36a1830` sein, derselbe wie in der [Gesamtprüfung in der DEV-VM](validation-2026-12-31-alpha92.md). Die Ergebnisse kommen später in einen eigenen datierten Prüfnachweis.

**Grundsatz: eine eigene SD-Karte.** Die Abnahme läuft auf einer zweiten, leeren Karte. Die bisherige Karte des Pi wird herausgenommen und nicht verändert. Zurück geht es jederzeit durch Kartentausch.

Nur synthetische Daten und entbehrliche Testmedien verwenden. Keine echten Fälle, keine privaten Telefone ohne Zustimmung der Besitzer.

## Was vorher zu klären ist

Diese zwei Punkte können die Abnahme früh stoppen. Sie ergeben sich aus dem Code; auf einem Pi beobachtet wurde noch keiner davon.

1. **Speichergrenzen können abgeschaltet sein.** Raspberry Pi OS startet je nach Version ohne Speicher-cgroup. Dann wirken die `MemoryMax`-Grenzen von Archivparser, Sichtung, Telefon-Dienst und Helfer nicht. Bei Installation mit `bootstrap_pi.sh` laufen die Tests als root, darunter einer, der 900 MB anfordert und die Grenze voraussetzt. Ohne Grenze schlägt er voraussichtlich fehl, oder der Speicher des Pi (1 GB) wird knapp. Der Installer bricht bei einem fehlgeschlagenen Test ab. Deshalb wird die Grenze **vor** der Installation geprüft (B3).
2. **Das Update darf höchstens 15 Minuten dauern** (`TimeoutStartSec=15min`), einschließlich der vollständigen Testsuite. In der DEV-VM brauchen die Tests als root rund 150 Sekunden. Ist der Pi mehr als fünf- bis sechsmal langsamer, kann dort kein Update mehr gelingen. Die Dauer wird bei der Installation gemessen (C3).

Dazu kommt das bekannte Zeitlimit der Sichtung von 180 Sekunden; der Pi entscheidet, ob es reicht (F).

## Material

| | Nötig | Zweck |
|---|---|---|
| ☐ | Pi 3B+ mit dem später verwendeten Netzteil | Unterspannung zeigt sich nur mit dem echten Netzteil |
| ☐ | Zweite microSD-Karte, mindestens 32 GB, leer | Abnahmesystem |
| ☐ | Netzwerkkabel zum Router | Installation; über WLAN verweigert der Installer die Umschaltung |
| ☐ | Drei leere USB-Sticks (A, B, C), beschriftet; 8 bis 16 GB | exFAT, FAT32, NTFS, Stickwechsel, Abziehen |
| ☐ | Mac mit SSH-Zugang zum Pi | Steuerung und Protokoll |

| | Wenn vorhanden | Ohne das bleibt offen |
|---|---|---|
| ☐ | USB-Festplatte mit eigener Stromversorgung | große Datenträger |
| ☐ | Android-Telefon zum Testen | Telefon-Dienst mit echtem Gerät |
| ☐ | iPhone zum Testen | Kopplung und App-Liste |
| ☐ | CD/DVD-Laufwerk mit eigener Stromversorgung, Test-CD | optische Medien |

## Wer macht was

- **Von Hand am Gerät:** Karte und Medien stecken und ziehen, Strom trennen, Passphrase und WLAN-Kennwort festlegen, Telefone entsperren.
- **Claude über SSH:** installieren, messen, auswerten, protokollieren. Das erst nach ausdrücklicher Freigabe für die Abnahmekarte.

Kennwörter und Passphrasen gehören weder in den Chat noch in das Protokoll.

## Ablauf

Die Abschnitte A bis H der Reihe nach. **Abbruch**, wenn: ein Prüfmedium verändert wurde, ein Systemdatenträger zur Sichtung angeboten wird, ein Dienst mit mehr Rechten läuft als vorgesehen, oder Falldaten nach einem Stromausfall beschädigt sind. Dann nichts weiter testen, Protokolle sichern und die Ursache klären. Andere Abweichungen notieren und weitermachen.

### A. Vorbereiten

- ☐ **A1** Pi sauber herunterfahren, bisherige Karte herausnehmen, beschriften, sicher verwahren.
- ☐ **A2** Mit dem Raspberry Pi Imager **Raspberry Pi OS Lite (64-Bit)** auf die neue Karte schreiben. Ausgabe auf Basis von Debian 13, weil die DEV-VM Debian 13 verwendet. 32-Bit geht nicht: Die Paketliste enthält dafür keine Dateien. Im Imager Benutzer und SSH-Schlüssel eintragen, **kein** WLAN.
- ☐ **A3** Testbestand aus [test-media.md](test-media.md) auf Stick A (exFAT) kopieren. Stick B als FAT32 mit dem kleinen Bestand aus `scripts/create_test_media.py` (960 Dateien, 553 MB). Stick C bekommt denselben Bestand auf NTFS. macOS kann NTFS nicht beschreiben; C entsteht deshalb an einem Windows-Rechner oder nach Abschnitt C am Pi, mit vorheriger Kontrolle des Zielgeräts.
- ☐ **A4** Pi mit Netzwerkkabel und neuer Karte starten, per SSH verbinden. Noch keine Sticks anstecken.

### B. Voraussetzungen (nur lesen)

| | Prüfung | Bestanden, wenn |
|---|---|---|
| ☐ **B1** | Modell, 64-Bit, Betriebssystem | Pi 3B+, `aarch64`, Debian 13 |
| ☐ **B2** | Freier Platz, Uhrzeit | mindestens 15 GB frei, Zeit synchron |
| ☐ **B3** | Speicher-cgroup | `memory` steht in der Liste |
| ☐ **B4** | Unterspannung | `0` beziehungsweise `throttled=0x0` |

```bash
tr -d '\0' </proc/device-tree/model; echo; uname -m; grep PRETTY_NAME /etc/os-release; python3 --version; systemctl --version | head -1
```

```bash
free -m; df -h /; timedatectl | grep synchronized; cat /proc/cmdline; cat /sys/fs/cgroup/cgroup.controllers; cat /sys/devices/platform/soc/soc:firmware/get_throttled
```

Fehlt `memory` bei B3: an die **eine** Zeile in `/boot/firmware/cmdline.txt` ` cgroup_enable=memory` anhängen, neu starten, erneut prüfen. Bleibt es dabei, vor der Installation anhalten. War der Eintrag nötig, ist das ein Befund: Installer oder Anleitung müssen das künftig abdecken.

### C. Installation

- ☐ **C1** Genau den geprüften Stand laden. Das Skript vor dem Start ansehen.

```bash
curl -fsSLo /tmp/triagebox-install.sh https://raw.githubusercontent.com/hnslng/forensic-triage/36a1830e54282c3c1fd215580b963a8949c5fccd/scripts/bootstrap_pi.sh
```

- ☐ **C2** Installieren. Die Passphrase am Ende gibt der Benutzer selbst ein.

```bash
time sudo TRIAGEBOX_INSTALL_REF=36a1830e54282c3c1fd215580b963a8949c5fccd bash /tmp/triagebox-install.sh
```

- ☐ **C3** Dauer der Testsuite aus der Ausgabe notieren. Bis 10 Minuten: gut. Über 10 Minuten: Befund, denn mit Herunterladen und Umschalten wird das Limit von 15 Minuten knapp; Abschnitt H2 dann zuerst klären.
- ☐ **C4** WLAN-Kennwort ändern: Das voreingestellte ist öffentlich bekannt. Wert in `/etc/forensic-triage/pi-network.env` setzen, danach `sudo /opt/triagebox/scripts/configure_pi_network.sh` ausführen.
- ☐ **C5** Neu starten. Die Oberfläche öffnet sich über Kabel **und** über den Hotspot unter `http://triagebox.local/`, zeigt `0.2.0a92` und verlangt die Passphrase.
- ☐ **C6** Ein Gerät im Hotspot erreicht über den Pi weder Internet noch Heimnetz.

### D. Rechte und Abschottung

| | Prüfung | Bestanden, wenn |
|---|---|---|
| ☐ **D1** | Benutzer des Webdienstes | `triagebox-web`, nicht root |
| ☐ **D2** | Helfer und Telefon-Dienst | beide Sockets aktiv, kein fehlgeschlagener Dienst |
| ☐ **D3** | Archivparser abgeschottet | Selbsttest endet mit `ok` |
| ☐ **D4** | Fremder Benutzer liest Falldaten, Einstellungen, Konfiguration | überall abgewiesen |
| ☐ **D5** | Sichtung und TSK während eines Laufs | nur der Vermittler läuft als root; Zugriff auf nicht freigegebene Datenträger abgewiesen |
| ☐ **D6** | Speichergrenzen wirken | `MemoryMax` gesetzt **und** `memory` aktiv (B3) |

```bash
systemctl show -p User -p MainPID forensic-triage-web; ps -eo user:20,args | grep -E 'forensic[-_]triage|nginx|adb|usbmuxd' | grep -v grep | cut -c1-150; systemctl is-active triagebox-helper.socket triagebox-mobile.socket forensic-triage-web nginx; systemctl --failed
```

```bash
sudo /opt/triagebox-current/.venv/bin/python -m forensic_triage.parser_sandbox selftest
```

### E. Sichtung echter Medien

Vor und nach jeder Sichtung bildet der Pi eine Prüfsumme des ganzen Sticks. Nicht dazwischen am Mac anstecken: macOS schreibt auf den Stick.

| | Prüfung | Bestanden, wenn |
|---|---|---|
| ☐ **E1** | Stick anstecken, noch ohne aktiven Fall | wird angezeigt, nicht gesichtet, nicht eingehängt; die SD-Karte wird nie angeboten |
| ☐ **E2** | A (exFAT), B (FAT32), C (NTFS) einzeln sichten | vollständig; Dateizahlen stimmen mit dem Sollbestand überein |
| ☐ **E3** | Prüfsumme vorher und nachher | gleich |
| ☐ **E4** | Archive auf A | offene, verschlüsselte und beschädigte Archive richtig gekennzeichnet |
| ☐ **E5** | A abziehen, sofort B am selben Anschluss | eigene Sichtung, keine Daten von A |
| ☐ **E6** | Alle drei gleichzeitig | keine Verwechslung, Oberfläche bleibt bedienbar |
| ☐ **E7** | Auswerfen, danach wieder aktivieren oder neu anstecken | Stick erscheint wieder |
| ☐ **E8** | Entscheidung, PDF-Bericht, Fall-ZIP | vollständig und lesbar, Manifest stimmt |
| ☐ **E9** | USB-Festplatte, CD/DVD (wenn vorhanden) | wie E2 und E3; instabiles Laufwerk als Befund notieren |

### F. Leistung und Grenzen

Mit Alpha 92 einmal messen und notieren: Dauer, höchster Speicherbedarf, Temperatur, Unterspannung.

- ☐ **F1** 960, rund 3.800 und 100.000 Dateien. Bestanden, wenn 100.000 Dateien deutlich unter 180 Sekunden bleiben (Ziel: höchstens 120).
- ☐ **F2** 400.000 Dateien. Erwartet wird ein Ergebnis knapp am oder über dem Zeitlimit. Bestanden, wenn die Box bedienbar bleibt und ein Abbruch richtig als „unvollständig, Zeitlimit“ erscheint. Der Messwert entscheidet, ob das Limit geändert wird.
- ☐ **F3** Nach der Last: kein Prozess wegen Speichermangel beendet, keine Unterspannung, Temperatur unter 80 °C.

```bash
sudo journalctl -k -b --no-pager | grep -iE "out of memory|under-?voltage|I/O error|reset .*usb"; cat /sys/class/thermal/thermal_zone0/temp /sys/devices/platform/soc/soc:firmware/get_throttled
```

### G. Störungen

Strom trennen kann eine SD-Karte beschädigen. Das ist hier gewollt und betrifft nur die Abnahmekarte. **Die Prüfsticks dabei nicht mitbenutzen, wenn ihr Inhalt noch gebraucht wird.**

| | Prüfung | Bestanden, wenn |
|---|---|---|
| ☐ **G1** | Stick während der Sichtung abziehen, 3-mal | „unvollständig, Datenträger entfernt“, erfasste Dateien erhalten |
| ☐ **G2** | Sichtung über die Oberfläche abbrechen | Teilbestand erhalten, Auswerfen danach möglich |
| ☐ **G3** | **Strom trennen während der Sichtung, 3-mal** | Pi startet von selbst; Sichtung als unvollständig übernommen; ältere Sichtungen und Einstellungen unverändert |
| ☐ **G4** | Strom trennen im Ruhezustand nach einer Entscheidung, 1-mal | Entscheidung ist gespeichert |
| ☐ **G5** | Neustart und Herunterfahren über die Oberfläche | funktioniert; während einer Sichtung abgewiesen |
| ☐ **G6** | Nach allen Ausfällen | Dateisystem ohne Fehler, alle Dienste aktiv, D1 bis D3 erneut bestanden |

### H. Telefone und Update

- ☐ **H1** Android: ohne Freigabe keine Sichtung, nach Bestätigung App-Liste vollständig, nach Neustart keine neue Bestätigung nötig. iPhone: Kopplung, App-Liste. Die `adb`- und iPhone-Werkzeuge laufen als `triagebox-mobile`.
- ☐ **H2** Offline-Update über den Hotspot auf eine Testversion, danach Rückkehr mit `return_to_previous.sh`. Bestanden, wenn es unter 10 Minuten dauert und Falldaten, Einstellungen und Passphrase unverändert sind.
- ☐ **H3** **Strom trennen während des Updates**, 5-mal: beim Vorbereiten, während der Tests und 3-mal beim Umschalten. Bestanden, wenn der Pi jedes Mal von selbst vollständig mit der alten oder der neuen Version startet.

Für H2 und H3 braucht es ein Testupdate mit einem Testschlüssel. Das gibt es bisher nur für die DEV-VM und muss vorher für den Pi vorbereitet werden. Der Testschlüssel kommt ausschließlich auf die Abnahmekarte; der echte Schlüssel wird nicht verwendet. **Eine Karte mit Testschlüssel darf nie in den Einsatz.**

## Abschluss

- ☐ Protokolle sichern (Journal, Testausgaben, Messwerte), ohne Kennwörter.
- ☐ Abnahmekarte löschen oder als „Test, nicht verwenden“ beschriften.
- ☐ Bisherige Karte einsetzen und starten, oder Neuinstallation nach gesonderter Freigabe.
- ☐ Prüfnachweis schreiben, Befunde beheben, betroffene Prüfungen wiederholen.

**Bestanden** ist die Abnahme, wenn A bis G und H2/H3 bestanden sind. Nicht vorhandene Geräte (Festplatte, CD, Telefone) werden ausdrücklich als „nicht geprüft“ aufgeführt. Die Abnahme ist keine forensische Einsatzfreigabe: Unverschlüsselte Verbindung und unverschlüsselter Fallspeicher bleiben offen.

## Vor dem ersten Termin noch zu erledigen

1. In der DEV-VM nachstellen, was ohne Speicher-cgroup passiert (Punkt 1 oben), und Installer oder Anleitung bei Bedarf anpassen.
2. Testupdate für den Pi und Testbestände mit 100.000 und 400.000 Dateien vorbereiten.
3. Messskript für F und G schreiben, damit die Läufe vergleichbar sind.

Wird dafür Programmcode geändert, gilt für die Abnahme der neue Stand statt `36a1830`.

## Protokoll je Prüfpunkt

```text
Punkt / Datum / Prüfer:
Commit, Betriebssystem, Kernel, Netzteil, SD-Karte:
Medium (Modell, Größe, Dateisystem, Prüfsumme vorher / nachher):
Erwartet / beobachtet / Dauer:
Bestanden, Abweichung oder nicht geprüft:
```
