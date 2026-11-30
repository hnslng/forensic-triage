# Sicherheitsrichtlinie / Security policy

## Status

TRIAGE//BOX ist ein Alpha-Prototyp. Keine Version ist für den ungeprüften Einsatz mit echten Beweismitteln freigegeben. Hardware-Schreibblocker, verschlüsselte Fallablage, HTTPS, Wiederherstellung und die Raspberry-Pi-Hardware sind nicht formal validiert.

## Stand Alpha 89 (Release-Kandidat)

Alpha 89 speichert Inventare stapelweise, koordiniert gefährliche Aktionen atomar und prozessübergreifend und schließt die in Alpha 88 dokumentierten Lücken bei Geräteauswahl, Cookies und Anmeldung. Der Passphrasenbefehl liegt unter `/opt/triagebox-current/.venv/bin/forensic-triage-web-passphrase`. Einzelheiten: [Sicherheitsarchitektur](docs/security-architecture.md), [Inventararchitektur](docs/inventory-architecture.md).

## Stand Alpha 88

Alpha 88 korrigiert Fehler von Alpha 87 (siehe [Changelog](CHANGELOG.md) und [Prüfnachweis](docs/validation-2026-11-29-alpha88.md)). **Alpha 87 nicht installieren.** Die folgenden Schutzmaßnahmen stammen aus Alpha 87 und gelten mit den Korrekturen.

Alpha 87 setzt die Sicherheitsbefunde des unabhängigen Reviews zu Alpha 86 softwareseitig um. Einzelheiten, API-Inventar und Grenzen: [Sicherheitsarchitektur](docs/security-architecture.md). Befundliste: [Audit-Arbeitsliste](docs/AUDIT_ALPHA84_TODOS.md).

- **Web-Entsperrung:** Jede API-Route verlangt eine Sitzung. Die Passphrase wird am Gerät mit `sudo forensic-triage-web-passphrase` gesetzt, gespeichert wird nur ein scrypt-Hash. Es gibt kein Standardpasswort. Ohne Passphrase bleibt die API gesperrt. Fehlversuche werden gebremst.
- **Zentrale Browsergrenze:** Host, Origin und Fetch-Metadata werden für alle Routen geprüft. Zustandsändernde Anfragen brauchen einen sitzungsgebundenen CSRF-Header und den Content-Type der Route; der Offline-Upload bleibt `application/octet-stream`. Unzulässige Felder werden abgewiesen.
- **Gefährliche Aktionen** werden serverseitig bestätigt und gesperrt:
  - Power und Update brauchen ein ausdrückliches Bestätigungsfeld und werden nicht doppelt ausgeführt.
  - Der aktive Fall und Fälle mit laufender Sichtung können nicht gelöscht werden.
  - Power-, Update- und Scanaktionen schließen sich gegenseitig aus.
- **Dateizugriff:** Inhalte des Beweismediums werden nur deskriptorbasiert, ohne Verfolgung von Symlinks und nur als reguläre Dateien auf dem verifizierten Dateisystem geöffnet. Symlinks werden als eigene Objekte dokumentiert.
- **Medienidentität:** Sie wird von der Auswahl bis zum letzten Scanschritt geprüft. Bei einer Abweichung wird keine Sichtung registriert, der Fehlversuch wird auditiert und das Gerät in Quarantäne gesetzt.
- **Parser:** ZIP und ISO laufen in einem eigenen, eingeschränkten Prozess. Das ist keine vollständige Sandbox, und 7-Zip läuft weiter mit root-Rechten.

## Verbleibende Sicherheitsrisiken

- Die Aktionssperren wirken gegen Gleichzeitigkeit und Fehlbedienung, nicht gegen jemanden mit root-Rechten; direkt am System gestartete Befehle wie `systemctl reboot` umgehen sie.
- Kein HTTPS. Passphrase und Sitzungscookie werden über HTTP übertragen. Das ist ein **Freigabeblocker** für jede Dateivorschau und für vertrauliche Inhalte.
- Der Webdienst läuft als root. Die systemd-Härtung ist konservativ und auf dem Pi ungeprüft. Die Trennung in einen unprivilegierten Webdienst und einen privilegierten Helfer ist ein verbindlicher Folgeauftrag.
- nginx lässt weiterhin alle privaten IPv4-Netze zu. Die Entsperrung ist die eigentliche Zugriffsgrenze.
- Automounter werden erkannt, aber nicht verhindert. Softwareseitiger Schreibschutz ersetzt keinen Hardware-Schreibblocker.
- Audit und Prüfsummenmanifest sind ohne Signatur nicht manipulationsfest gegen jemanden mit Schreibzugriff auf die Ablage.
- Alle Nachweise stammen aus synthetischen lokalen Tests. Die Hardwareabnahme steht aus.

## Sicherheitsprobleme melden

- Keine Schwachstellendetails, echten Falldaten, Zugangsdaten oder Gerätekennungen in öffentliche Issues schreiben.
- Wenn GitHub für dieses Repository die private Schwachstellenmeldung anbietet, bitte diese verwenden.
- Nicht sicherheitskritische Fehler können als normales GitHub-Issue ohne sensible Daten beschrieben werden.

## Geheimnisse und Falldaten

Folgendes darf nie in das Repository gelangen:

- echte Fallakten, Scanergebnisse oder Exporte
- Passwörter, Tokens oder private Schlüssel
- lokale `.env`- beziehungsweise `triage.env`-Dateien
- persönliche SSH-Starter mit realen Hosts und Schlüsselpfaden

- die Datei `/etc/forensic-triage/web-auth.json` (Passphrase-Hash) oder Kopien davon

Die Fallentfernung verlangt eine entsperrte Sitzung und eine fallbezogene Bestätigung. Sie ist für den aktiven Fall und während einer Sichtung dieses Falls serverseitig gesperrt. Es gibt keine Rollenverwaltung. Entfernte Fallordner bleiben im Papierkorb, ein Rückimport in den Fallindex fehlt noch. Die Oberfläche darf weiterhin nur im kontrollierten Testnetz betrieben werden; siehe [Projektstand](docs/project-status.md).

## English

TRIAGE//BOX is an alpha prototype with no version approved for unvalidated operational evidence handling. Do not publish vulnerability details, case data, credentials, or device identifiers in public issues. Use GitHub private vulnerability reporting when available. Since Alpha 87 every API route requires a local web unlock (scrypt-hashed device passphrase, session cookie, session-bound CSRF). There is still no HTTPS and the service still runs as root, so it must remain on a controlled test network. See docs/security-architecture.md.
