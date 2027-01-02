# Dokumentation / Documentation

Die Projektdokumentation ist primär auf Deutsch verfasst. Die README enthält zusätzlich eine englische Zusammenfassung; zentrale Fachbegriffe und Grenzen sind in den einzelnen Dokumenten ebenfalls kurz auf Englisch zusammengefasst.

## Einstieg

Aktueller Ergänzungsstand: 1. November 2026, Anwendung Alpha 86. [Nachträgliche Zeitraum-/Stichwortauswertung](metadata-evaluations.md). Historischer Grundindex: Alpha 61. Zuerst [Projektstand und Nachweise](project-status.md) lesen; danach [Roadmap](roadmap.md) und [vollständigen Probeeinsatz](test-plan.md#vollständiger-probeeinsatz). Implementierte Funktionen, praktische Beobachtungen und offene Abnahmen werden getrennt ausgewiesen.

1. [Installation und Aktualisierung](installation.md)
   - [Signierte Offline-Updates](offline-updates.md)
   - [Python-Abhängigkeiten und Hashliste](dependencies.md)
2. [So funktioniert TRIAGE//BOX](how-it-works.md)
3. [Konfiguration](configuration.md)
4. [Bedienung und Fallworkflow](operation.md)
   - [Einstellungen: Stichwortprofile, Dateitypen, Erkennungsregeln und Updates](settings.md)
   - [Erkennungsregeln](detection-rules.md)
   - [Gerätebackup-Erkennung](device-backups.md)
5. [Forensische Sicherheitsgrenzen](forensic-safety.md)
6. [Geplantes Zugriffsschutzkonzept](security-concept.md)
7. [Roadmap und offene Aufgaben](roadmap.md)
8. [iPhone-/iPad-Krypto-Schnellscan über USB](iphone-triage.md)
9. [Android-/Mobilgerät-Triage](android-triage.md)

## Technische Unterlagen

- [Architektur](architecture.md)
- [Root-Helfer](root-helper.md)
- [Webdienst ohne root (Alpha 92)](web-service.md)
- [Sichtung ohne volle Rechte (Alpha 92)](scan-service.md)
- [Telefon-Dienst (Alpha 92)](mobile-service.md)
- [Alpha 92 – Entwicklungsstand](alpha92-development-status.md)
- [Lokale Fallakte und Protokollierung](case-archive.md)
- [Testplan](test-plan.md)
- [Inventararchitektur, Checkpoints und Wiederherstellung](inventory-architecture.md)
- [Lokale CI und Test-Deployment](local-ci.md)
- [Realistische USB-/CD-Testmedien](test-media.md)
- [Vorbereitung einer möglichen öffentlichen Bereitstellung](publication-review-2026-08-27.md)
- [Sicherheitsrichtlinie](../SECURITY.md)
- [Nutzungsbedingungen](../LICENSE.md)
- [Änderungshistorie](../CHANGELOG.md)

## Interne Entwicklungsnachweise

Diese Unterlagen gehören nicht zum Bedien- oder Installationsablauf auf dem Raspberry Pi, bleiben aber für Reproduzierbarkeit und Werkzeugvalidierung erhalten:

- [Generische Entwicklungsumgebung](development-setup.md)
- [Plan und Checkliste der Pi-Abnahme von Alpha 92](pi-acceptance.md)
- [Prüfnachweis Alpha 92 (nicht veröffentlicht)](validation-2026-12-31-alpha92.md)
- [Prüfnachweis Alpha 91 (nicht veröffentlicht)](validation-2026-12-30-alpha91.md)
- [Prüfnachweis Alpha 89](validation-2026-11-30-alpha89.md)
- [Validierung vom 26. August 2026](validation-2026-08-26.md)

## Maßgeblicher Stand

Die Paketversion steht in `pyproject.toml` und `src/forensic_triage/__init__.py`. Die aktuelle Programmversion ist 0.2.0-alpha.89. Dafür lautet die Python-Version gemäß PEP 440 `0.2.0a89`; der Git-Tag lautet `v0.2.0-alpha.89`.

Anleitungen im Repository sind Entwicklungs- und Betriebsunterlagen für den privaten Prototyp. Sie ersetzen keine behördlichen Vorgaben, Verfahrensanweisungen, Freigaben oder formale Werkzeugvalidierung.

## English

The documentation is maintained primarily in German. Start with the bilingual project [README](../README.md). Package and Git release identifiers are documented above. These documents describe a private alpha prototype and do not replace organizational procedures or formal forensic validation.
