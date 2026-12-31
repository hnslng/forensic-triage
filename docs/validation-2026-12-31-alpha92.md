# Prüfnachweis Alpha 92 (nicht veröffentlicht)

Stand 31. Dezember 2026, geprüfter Stand `36a1830`; danach folgt nur Dokumentation. Alle Prüfungen lokal (Mac, Proxmox-DEV-VM Debian 13 amd64, Kernel 6.12), synthetische Daten und virtuelle USB-Sticks, **kein** GitHub-Actions-Lauf, **keine** Raspberry-Pi- oder Hardwareprüfung. Signiert wurde nur mit einem Testschlüssel in der VM.

**Umfang:** Neuinstallation und Updates ab Alpha 91 (Stand `62b771c`). Folgeversion ist ein unveröffentlichtes Demo-Release (nur in der VM).

## Tests

| Prüfung | Ergebnis |
|---|---|
| Python (Mac) | 1113 bestanden, 13 übersprungen |
| Python (DEV, Stufe `full`) | 1116 bestanden, 10 übersprungen |
| Chromium / WebKit (DEV) | 129 / 129 und 129 / 129 |
| Stufe `linux` (Tests als root, USB-Fixtures mit Hashvergleich, Parser-Sandbox, Gerätezugriff) | PASS |

## Rechte und Angriffe

| Prüfung | Ergebnis |
|---|---|
| Durchsicht des gesamten Codes von Alpha 92 | keine Lücke bei Rechten oder Falldaten gefunden; ein Hinweis ergänzt (unten) |
| Ausbruchsversuche aus Webdienst, Sichtung und TSK-Sandbox | keiner erfolgreich |
| Falldaten, Einstellungen, Protokolle und Konfiguration für fremde Benutzer, Telefon- und Scan-Benutzer | weder lesbar noch schreibbar |
| Helfer: 19.047 fehlerhafte und zufällige Nachrichten | nur feste Antworten, kein Neustart, keine Systemaktion |
| Untergeschobene Links im Upload-Bereich | abgewiesen, Ziele unverändert |
| Gefälschte und fehlerhafte Updates, online und offline | 17 von 17: abgelehnt beziehungsweise zurückgenommen, gültiges Update danach installiert |

## Sichtung

| Prüfung | Ergebnis |
|---|---|
| Vergleich aller Testmedien mit der Sichtung als root | inhaltlich gleich, Medien unverändert |
| Unterbrechungen: Abbruch, Zeitlimit, Entfernen, Speicher voll, `SIGKILL`, `SIGTERM`, Neustart von Dienst und Gerät | alle Szenarien bestanden, erfasste Daten erhalten, als unvollständig gekennzeichnet; „Entfernen“ siehe [Prüfstand](#fehler-im-prüfstand) |
| Vermittler oder Helfer hart beendet, Helfer nicht vorhanden | bestanden |
| 100.000 Dateien, 900 MB RAM ohne Swap, 60 % eines Kerns | vollständig, 44 und 57 s |
| 400.000 Dateien, gleiche Grenzen | 4 von 5 Läufen vollständig in 172 bis 176 s, einer am Zeitlimit; siehe [Zeitlimit](#zeitlimit-bei-großen-medien) |
| Telefon-Dienst (nachgebildetes Telefon) | bestanden |

## Update und Übergabe der Falldaten

| Prüfung | Ergebnis |
|---|---|
| Übergabe von 20.000 Dateien mit Prozessabbrüchen, harten Neustarts und gebremstem Speicher | danach jeweils vollständig, Inhalte unverändert, Rückgabe richtig |
| 91 → 92 mit Fehlschlag, online, offline, Rückkehr von Hand, erneut | bestanden; Falldaten, Einstellungen und Zugangsdaten unverändert |
| Ab Alpha 92 über die Oberfläche: online, offline, nicht startende Version, Rückkehr | bestanden |
| 148 Abbrüche beim Update 91 → 92 (`SIGKILL` und harter Neustart) | alle eindeutig alt oder neu |
| 48 Abbrüche beim Update ab Alpha 92 | alle eindeutig alt oder neu |

## Gefunden und behoben

- **Falsche Meldung:** Wurde ein Update innerhalb von zehn Sekunden zweimal angefordert, nannte die Oberfläche einen eingehängten Datenträger als Grund. Sie bittet jetzt, zehn Sekunden zu warten.
- **Beschädigtes Übergabeprotokoll:** Bei der Rückkehr zu Alpha 91 wird es jetzt genannt. Die dort verzeichneten Dateien erhalten den Eigentümer ihres Verzeichnisses.
- **Anleitung:** Die Installationsanleitung nannte einen Ordner im Home-Verzeichnis, den der Installer von Alpha 92 ablehnt. Sie verwendet jetzt `/opt/triagebox`.

## Zeitlimit bei großen Medien

Eine Sichtung endet nach 180 Sekunden (`FORENSIC_TRIAGE_SCAN_TIMEOUT_SECONDS`). Mit 60 % eines Kerns lagen 400.000 Dateien knapp darunter. Ein Lauf wurde als unvollständig gewertet; sein Grund wurde nicht aufgezeichnet. Ein gezielter Lauf mit 50 % eines Kerns zeigte dasselbe Bild mit dem Grund „Zeitlimit erreicht“: Alle 400.005 Dateien waren erfasst, die Sichtung wurde trotzdem richtig als unvollständig gekennzeichnet. Diese Grenze ist seit Alpha 89 bekannt und unverändert. Ob sie auf dem Raspberry Pi reicht, ist nicht geprüft.

## Fehler im Prüfstand

- **Offline-Paket mit falscher Signatur:** Der Test galt zunächst als bestanden, obwohl die Anforderung wegen der Zehn-Sekunden-Sperre gar nicht angenommen worden war. Er verlangt jetzt die Annahme und wurde wiederholt.
- **Entfernen des Sticks:** In zwei von sieben Läufen begann die Sichtung nicht. In dem aufgezeichneten Fall konnte sie ihre neue Arbeitsdatenbank nicht beschreiben. Das Prüfskript las diese Datei als root mit, während sie entstand. Nachgestellt: 3 Fehler in 2.534 Anlagen mit root als Mitleser, keiner in 2.458 mit einem Mitleser desselben Benutzers und keiner in 642 ohne Mitleser. Die nachgestellten Fehler tragen eine andere SQLite-Meldung (nicht zu öffnen statt schreibgeschützt); die Zuordnung ist daher gut begründet, aber nicht in jedem Detail bewiesen. Im Produkt liest während der Sichtung kein root-Prozess mit. Nach Korrektur des Skripts: 8 von 8 Läufen bestanden.

## Nicht abgenommen

- Raspberry Pi / ARM64, SD-Karten, Festplatten, CD/DVD, echte USB-Datenträger und Telefone, echter Stromausfall.
- Ein wirklich hängender Datenträger während der Übergabe (nur als Einzeltest geprüft).
- Die Verbindung zum Browser ist unverschlüsselt. Ein übernommener Webdienst kann weiterhin Fallakten lesen und ändern sowie Updates verhindern.
- Der Kernel-Dateisystemtreiber und `ntfs-3g` verarbeiten das Medium weiter mit vollen Rechten.
- Das Update 91 → 92 führt noch der Updater von Alpha 91 aus: höchstens 15 Minuten; bei Stromausfall kurz nach Beginn kann die Updatemeldung leer sein (einmal in früheren Läufen, in diesem nicht).
