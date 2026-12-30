# Prüfnachweis Alpha 91 (nicht veröffentlicht)

Stand 30. Dezember 2026, geprüfter Stand `5b0f1b7`; danach folgt nur Dokumentation. Alle Prüfungen lokal (Mac, Proxmox-DEV-VM Debian 13 amd64, Kernel 6.12), synthetische Daten, **kein** GitHub-Actions-Lauf, **keine** Raspberry-Pi- oder Hardwareprüfung. Signiert wurde nur mit einem Testschlüssel in der VM.

**Umfang (Entscheidung vom 30.12.2026):** Neuinstallation und Updates **ab** Alpha 91. Updates von Alpha 90 und älter gehören nicht zur Abnahme, siehe [unten](#nicht-abgenommen).

## Tests

| Prüfung | Ergebnis |
|---|---|
| Python (Mac) | 913 bestanden, 11 übersprungen |
| Python (DEV, Stufe `full`) | 916 bestanden, 8 übersprungen |
| Chromium (DEV) | 128 / 128 |
| WebKit (DEV) | 124 / 128, `PASS_WITH_KNOWN_FAILURES`; die vier Fehler sind als bekannt gelistet (Alpha 86/87), auch im Einzellauf vorhanden, Ursache nicht untersucht |
| Stufe `linux` (Root-Tests, USB-Fixtures mit Hashvergleich, Parser-Sandbox, Gerätezugriff) | PASS |

## Installation und Update

Folgeversion ist das unveröffentlichte Demo-Release `v0.2.0-alpha.900` (nur in der VM).

| Weg | Ergebnis |
|---|---|
| Neuinstallation mit Dienstscans | bestanden |
| 91 → Folgeversion online, von Hand zurück auf 91, erneut online | bestanden |
| 91 → Folgeversion offline, von Hand zurück auf 91, erneut offline | bestanden |

Nach jedem Schritt: 37 Originaldateien unverändert, Exporte lesbar, Einstellungen und Zugangsdaten unverändert, Zugriff ohne Anmeldung 401, ohne CSRF-Token 403, Update-Sperre frei.

## Ablehnungen und Fehlschläge

17 von 17 bestanden. In allen Ablehnungsfällen lief danach der vollständige alte Stand.

- Online: veränderter Inhalt, ungültige Signatur, fehlendes Systempaket, zu wenig Speicher, falsche Ausgangsversion, unbekannte Migration, falscher Pakethash, fehlende Abhängigkeit, nicht startende Version, nicht rückwärtskompatible Migration mit Startfehler.
- Offline zusätzlich: veränderter Inhalt, ungültige Signatur, falsche Ausgangsversion, nicht startende Version.
- Update während einer laufenden Sichtung: abgelehnt. Zwei gleichzeitige Anforderungen: genau ein Update installiert. Gültiges Update danach: installiert.

## Abbrüche während des Updates

| Art | Punkte | alter Stand | neuer Stand |
|---|---|---|---|
| Updater beendet (`SIGKILL`) | 50 | 45 | 5 |
| Harter Neustart | 50 | 45 | 5 |
| Verzögert innerhalb einzelner Schritte, beide Arten | 42 | 32 | 10 |
| Zweiter harter Neustart während der Wiederherstellung | 12 | 12 | 0 |

154 von 154 Punkten endeten im vollständigen alten oder neuen Stand, keiner dazwischen; die Weboberfläche lief danach. Bei vier verzögerten Punkten war das Update bereits fertig, bevor der Neustart ausgelöst wurde.

## Fehler im Prüfstand

Im ersten Lauf hielt der Test „laufende Sichtung“ seine Sperre bis zu 90 Sekunden zu lang. Zwei folgende Prüfungen schlugen dadurch fehl, und fünf `SIGKILL`-Punkte wurden als bestanden gezählt, obwohl das Update gar nicht begonnen hatte. Das Testskript ist korrigiert, nicht ausgelöste Punkte zählen jetzt als Fehler. Die Ablehnungsprüfungen und alle 50 `SIGKILL`-Punkte wurden vollständig wiederholt; die Tabellen zeigen die Wiederholung. Das Produkt wurde dafür nicht geändert.

## Nicht abgenommen

- **Update von Alpha 90:** technisch möglich, läuft aber mit dem alten Updater ohne Journal. In abgebrochenen Testläufen endeten 28 von 29 harten Neustarts (11 davon erst nach Reparatur von Hand) und 9 von 12 `SIGKILL`-Punkten nach erneutem Update korrekt; die vier übrigen Fälle sind nicht geklärt. Empfohlen ist die Neuinstallation nach Sicherung von Fallakten und Einstellungen.
- Raspberry Pi / ARM64, SD-Karte, echter Stromausfall (ein harter VM-Neustart verliert nicht den Schreibcache des Datenträgers), echte USB-Datenträger, Telefone.
- Der Root-Helfer ist installiert, aber ausgeschaltet; der Webdienst läuft weiter als root (Alpha 92).
