# Prüfnachweis Alpha 88 · 29.11.2026

Ausgangsstand `v0.2.0-alpha.87` (`a62e319492de18ea498ea15d40c7560503803f4b`). Nur synthetische Daten. Linux-Prüfungen in einer virtuellen Maschine (Debian 13.8, amd64, Kernel 6.12, systemd 257, 2 GB RAM) mit virtuellen USB-Sticks (`dummy_hcd`, Mass-Storage-Gadget). **Keine Raspberry-Pi-Prüfung.**

## Automatisierte Prüfungen

| Prüfung | Ergebnis |
|---|---|
| Python, macOS (3.12) | 517 bestanden |
| Python, Linux als Benutzer (3.13) | 517 bestanden |
| Python, Linux als root, lesbarer Pfad | 517 bestanden |
| Python, Linux als root, 0700-Kopie mit `umask 077` | 517 bestanden |
| Chromium, macOS | 125 / 125 |
| Chromium, Linux | 124 / 125 im Gesamtlauf; der Fehler (Test „result layout keeps files compact“) trat in je drei Einzelläufen mit Alpha 87 und 88 nicht auf (zeitabhängig) |
| WebKit, macOS | 124 / 125 (bekannter Upload-Test, auch mit Alpha 86) |
| WebKit, Linux | 120 / 125; Tests 27, 67, 113, 114 schlagen auch mit Alpha 86/87 fehl, Test 58 verhält sich in Einzelläufen mit Alpha 87 und 88 gleich |

Geänderte Testerwartungen: Der 7-Zip-Test akzeptiert das `unshare`-Präfix als root. Backslash gilt nicht mehr als unzulässiger Pfad. Die Parser-Protokollversion ist 2. Der Test zum Sitzungsablauf in der Oberfläche berücksichtigt das Neuladen. Kein Test wurde entfernt.

## Abnahme in der VM

| Weg | Ergebnis |
|---|---|
| Online-Update von Alpha 86 mit dem Alpha-86-Updater (lokaler Ersatz-Ursprung in der VM) | installiert |
| Offline-Update von Alpha 86 über den Web-Upload (Test-Schlüssel) | installiert |
| Frische Installation als root nach `/opt` mit dem Projekt-Installer | erfolgreich |
| Dienstscan nach Update bzw. Installation | Archivsuche vollständig (5 von 5 lesbaren Einträgen), Status vollständig |
| Fixtures FAT32, exFAT, NTFS, ext4, ext4 mit offenem Journal, erweiterte MBR-Partition, präpariertes ZIP, Nicht-UTF-8-Linkziel | Soll erfüllt, Images unverändert |
| Fixture ohne Partitionstabelle | weiterhin nicht unterstützt (bekannt) |
| Parser unter den Härtungsoptionen der Web-Unit | Wechsel zu `nobody` |
| Live-Proben: Löschen während Sichtung, Leerlauf mit/ohne Bedienung, Anmeldeversuche von zehn Adressen, Port im Host-Header | wie beabsichtigt |

Die Abnahme-Releases waren lokale Test-Tags innerhalb der VM; ihr Inhalt entspricht dem Programmstand dieses Releases (danach nur Dokumentation geändert sowie ein unbenutzter Import in `scanner.py` und in einer Testdatei entfernt; Python-Tests erneut bestanden). Das Offline-Paket wurde mit einem Test-Schlüssel signiert; die Selbstprüfung des Bau-Werkzeugs gegen den Projektschlüssel wurde dabei übersprungen.

## Nicht geprüft
Pi-Hardware und arm64, echte Datenträger, Medienwechsel während der Sichtung, Automount, CD/DVD, RAR, Telefone, native Safari, Installer im Pi-Modus.
