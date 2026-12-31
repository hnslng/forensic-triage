# Änderungshistorie / Changelog

Das Format orientiert sich an „Keep a Changelog". Das Projekt verwendet semantische Versionsnummern; Alpha-Versionen sind nicht für ungeprüften Einsatz bestimmt.

## [Unveröffentlicht] – Alpha 92 (abgenommen in der DEV-VM)

- **Webdienst ohne root:** Die Weboberfläche läuft als eigener Benutzer ohne Sonderberechtigung und ohne Zugriff auf Datenträger, USB und Systemdienste. Auswerfen, Neustart und Update fordert sie beim Root-Helfer an; es gibt keinen Rückfall. Desktop-Automounter werden von USB-Datenträgern ferngehalten. Das Programm muss außerhalb privater Home-Verzeichnisse liegen. Einzelheiten: `docs/web-service.md`.
- **Übergabe der Falldaten mit Protokoll:** Bevor der Webdienst Eigentümer der Falldaten wird, hält ein Protokoll die bisherigen Eigentümer fest. Eine unterbrochene Übergabe wird beim nächsten Start fortgesetzt.
- **Rückkehr zur Vorversion per Skript:** `scripts/return_to_previous.sh` wechselt Programm und Dienstdateien gemeinsam und gibt die Falldaten bei der Rückkehr zu Alpha 91 an die früheren Eigentümer zurück. Beschädigte Protokolle werden genannt.
- **Verständliche Meldung bei doppelter Update-Anforderung:** Wird ein Update zweimal kurz hintereinander angefordert, bittet die Oberfläche um zehn Sekunden Geduld. Bisher nannte sie fälschlich einen eingehängten Datenträger.
- **Sichtung ohne volle Rechte:** Datenträger werden von einem eigenen Benutzer ohne Gerätezugriff und ohne Netz ausgewertet, Sleuth Kit läuft ohne jede Sonderberechtigung und sieht nur das gewählte Medium. Als root läuft nur noch ein kleiner Vermittler, der prüft, schützt und einhängt. Ohne den Root-Helfer wird nicht gesichtet; es gibt keinen Rückfall auf root. Einzelheiten: `docs/scan-service.md`.
- **Telefon-Dienst getrennt:** `adb` und die iPhone-Werkzeuge laufen nicht mehr als root im Webdienst, sondern in `triagebox-mobile.service` mit eigenem Benutzer, fester Befehlsliste und ohne Netz. Der ADB-Server ist für andere lokale Benutzer nicht mehr erreichbar. Bestätigte Telefone bleiben bestätigt. Einzelheiten: `docs/mobile-service.md`.
- **Kein ADB-Server aus Tests:** Die bei Installation und Update laufenden Tests starten keine echten Telefonwerkzeuge mehr. Bisher konnte danach ein ADB-Server als root weiterlaufen.
- Setzt Alpha 91 voraus (Updater mit Journal und Wiederherstellung).

## [Unveröffentlicht] – Alpha 91 (abgenommen in der DEV-VM)

- **Python-Pakete nur mit Prüfsumme:** Neuinstallation und Online-Update installieren ausschließlich Wheels, deren SHA-256 in `deploy/requirements.lock` steht. Die Liste ist Teil des signierten Release-Baums. pip wird nicht mehr aus PyPI aktualisiert, nichts wird aus Quellpaketen gebaut. Einzelheiten und Grenzen: `docs/dependencies.md`.
- **Getrennter Upload-Bereich:** Offline-Pakete liegen in `/var/lib/triagebox-spool`. Der Updater arbeitet nur mit einer eigenen geprüften Kopie, folgt dort keinen Links und lehnt ungeschützte Verzeichnisse ab. Ausgelieferte Profile werden mit den Rechten des Eigentümers der Einstellungen angelegt.
- **Rückfallfähiger Updater (Generation 3):** Alle Systemänderungen laufen in einer Transaktion mit Journal. Nach Fehler, `SIGKILL` oder Stromausfall steht das Gerät vollständig auf dem alten oder dem neuen Stand; beim Booten stellt `triagebox-update-recovery.service` ihn vor dem Webdienst her. Das Update 90 → 91 läuft noch ohne diesen Schutz. Einzelheiten: `docs/update-recovery.md`.
- **Root-Helfer vorbereitet:** `triagebox-helper` mit fester Befehlsliste, Prüfung des Aufrufers und des Mediums, gemeinsamen Sperren und Audit. Er wird installiert, ist aber ausgeschaltet und wird erst mit Alpha 92 benutzt. Einzelheiten: `docs/root-helper.md`.
- **Rückfall korrigiert:** Stürzte eine neue Version beim Start mehrfach schnell ab, konnte das Startlimit von systemd auch den Start der wiederhergestellten Vorversion verhindern. Die Dienstdatei hebt dieses Limit auf; das gilt schon beim Update von Alpha 90.
- **Neuinstallation empfohlen:** Unterstützt sind die Neuinstallation und Updates ab Alpha 91. Das Update von Alpha 90 ist möglich, aber nicht abgenommen; ältere Versionen werden abgelehnt.
- **Eine Schnittstelle für privilegierte Aufrufe:** `privileged.py` mit festen Operationen; der Webdienst startet keine Prozesse mehr direkt.
- **Kein ungeschütztes Parsen:** Ohne Parser-Sandbox werden Archive auch dann nicht analysiert, wenn der Aufrufer kein root ist.

## [0.2.0-alpha.90] – 2026-12-16

Brückenrelease: Systemmigrationen über die normalen Online- und Offline-Updates und Archivparser ohne root-Rechte. Eine Neuinstallation ist nicht nötig. Einzelheiten: `docs/system-migrations.md`, `docs/security-architecture.md`.

- **Archivparser ohne root:** ZIP, ISO, 7z und RAR werden in einer transienten systemd-Sandbox je Lauf verarbeitet: neue dynamische UID, leere Dateisystemsicht (nur `/usr` und Release-Code schreibgeschützt), kein Netz, seccomp (auch ohne Zugriff über Dateihandles), Speicher-, Prozess-, Zeit- und Ausgabegrenzen. 7-Zip erhält nur `CAP_DAC_READ_SEARCH`, weil es den übergebenen Deskriptor neu öffnet. Die Archive öffnet weiterhin `EvidenceRoot`; der Parser erhält Deskriptoren, keine Pfade.
- **Kein Rückfall auf root:** Steht die Sandbox nicht zur Verfügung, werden Archive nicht geparst; die Sichtung ist dann ausdrücklich unvollständig.
- **Behoben:** Ein Archiv, das nur sein eigenes Eintragslimit erreichte, ließ alle folgenden Archive ungeprüft. Jetzt beendet nur das gemeinsame Budget den Lauf.
- **Updater-Generation 2:** Online-Updates installieren nur noch signierte Release-Bäume (`release/manifest.json` + Signatur, geprüft mit dem auf dem Gerät installierten Schlüssel, bevor etwas aus dem Kandidaten läuft). Nicht signierte Zusatzdateien, Symlinks und Abweichungen werden abgewiesen. Offline unverändert signiert; die Signatur wird vor Migrationen erneut geprüft.
- **Systemmigrationen:** deklarativ, ohne Shell, mit fester Operationsliste (Systemgruppe, Systembenutzer ohne Login, Verzeichnis, Konfigurationsdatei, systemd-Unit), Vorprüfung aller Voraussetzungen vor der ersten Änderung, persistente Historie mit Unterbrechungserkennung, Zustände bis `recovery_required` (sperrt weitere Updates).
- **Healthcheck:** Nach dem Wechsel muss die Anwendung lokal antworten; ein Rückfall auf die Vorversion erfolgt nur, wenn deren Systemstand kompatibel ist.
- **Übersprungene Releases:** Alpha 85–89 aktualisieren direkt auf Alpha 90. Künftige Versionen, die Generation 2 voraussetzen, verweigern sich alten Updatern bereits im Kandidatenlauf (`migrate_settings.py`) und starten ohne ihre Migrationen nicht; der Updater ab Alpha 90 wählt online automatisch ein nötiges Zwischenupdate.
- **Neue Werkzeuge:** `scripts/sign_release.py`; `python -m forensic_triage.system_migrations status|acknowledge-recovery`; `python -m forensic_triage.parser_sandbox selftest`.
- **Lokale CI:** neue Prüfung „Archive parser sandbox starts from inside the real web service sandbox“; Harness prüft die Sandbox im Dienstkontext; Release-Abnahme mit zusätzlichen Ausgangsständen.
- **Weiterhin offen:** Privilegientrennung des Webdienstes (Alpha 91), HTTPS, FAT-Zeitzonen, Stichwortsemantik, Audit-Manipulationsschutz, Pi- und Hardwareabnahme.

## [0.2.0-alpha.89] – 2026-12-01

Robuste Inventarisierung und Betriebssicherheit. Einzelheiten: `docs/inventory-architecture.md`, Prüfnachweis `docs/validation-2026-11-30-alpha89.md`.

- **Teilinventar:** Datensätze werden während der Sichtung stapelweise in einer Arbeitsdatenbank auf der Box gespeichert. Nach Zeitlimit, Abbruch, Absturz, Neustart, entferntem Medium oder vollem Speicher entsteht ein ausdrücklich unvollständiges Ergebnis. Bei Identitätsabweichung wird weiterhin alles verworfen.
- **Abbrechen:** Laufende Sichtungen lassen sich in der Oberfläche (zwei Klicks) abbrechen.
- **Speichern sichtbar:** Wird nach einer Unterbrechung das Teilergebnis gespeichert, zeigt die Medienkarte dies ausdrücklich als nicht abgeschlossen, ohne Abbruchknopf und ohne Prozentwert.
- **Speicher und Tempo:** Abschluss in einem Durchlauf, vorbereitete Stichwort-, Krypto- und Backup-Regeln, paginierter Explorer-Index für große Inventare, ZIP-Export und Zwischenindizes auf dem Datenträger.
- **Aktionssperren:** Sichtung, Update, Neustart, Auswurf, Falllöschung und Wiederherstellung schließen sich atomar und prozessübergreifend aus. Behoben: laufende Updatedienste („activating“) wurden nicht erkannt; die Wächterdatei konnte nach deaktivierten Updates liegen bleiben.
- **Datenträger ohne Partitionstabelle:** FAT, exFAT, NTFS und ext2/3/4 direkt auf dem Gerät werden gesichtet; alles Uneindeutige wird abgewiesen.
- **Kleinere Befunde:** Geräteauswahl (`diskseq`), fremde Cookies, parallele Anmeldeversuche, Sitzungen nach Passphrasenwechsel, Pfad des Passphrasenbefehls; ein Umount-Fehler verdeckt keine Identitätsabweichung mehr.
- **Installer:** installiert `ntfs-3g`. **Updates installieren keine Systempakete**; vorhandene Installationen mit `dpkg -l ntfs-3g` prüfen.
- **nginx:** längere Antwortzeit nur für Sichtung, Export und Explorer; das Scan-Zeitlimit ist unverändert.
- **Weiterhin offen:** HTTPS, Privilegientrennung, Parser-Sandbox und -Zeitbudget, FAT-Zeitzonen, Stichwortsemantik, Audit-Manipulationsschutz, Pi- und Hardwareabnahme.

## [0.2.0-alpha.88] – 2026-11-29

Korrekturrelease zu Alpha 87. Alpha 87 ließ sich unter Linux weder online noch offline von Alpha 86 aktualisieren und durchsuchte im Dienstbetrieb keine ZIP- und ISO-Archive. **Alpha 87 nicht installieren.** Prüfnachweis: `docs/validation-2026-11-29-alpha88.md`.

- **Installation und Update:** Der ZIP/ISO-Parser lädt alle Module vor dem Rechtewechsel und funktioniert damit aus root-only-Releaseverzeichnissen. Ein Test, der als root fehlschlug, ist korrigiert. Das Update-Skript begrenzt `umask 077` auf seine eigenen Statusdateien.
- **Parser im Dienst:** `User=root` wurde aus der Web-Unit entfernt. Zusammen mit der Härtung entzog es dem Dienst die Fähigkeit zum Benutzerwechsel. Der Dienst läuft weiterhin als root.
- **Archivfehler:** Jedes Archiv hat eine eigene Fehlergrenze; stirbt der Parserprozess, geht nur das betroffene Archiv verloren. Nicht durchsuchte Archive werden in Dashboard, Fallprotokoll und PDF genannt. Kann die Software ein Archiv nicht durchsuchen, ist die Sichtung „unvollständig“. Dateinamen mit Backslash werden verarbeitet. Der Isolationsnachweis bleibt im Containerindex erhalten.
- **Namen:** Dateinamen und Linkziele ohne gültiges UTF-8 brechen die Sichtung nicht mehr ab; sie erscheinen als `\xNN`, die Originalbytes stehen in `undecodable-names.json`. Symlink- und Sonderobjektnamen werden nach Stichwörtern durchsucht, getrennt von den Dateitreffern ausgewiesen und in Oberfläche und Berichten angezeigt.
- **Fälle:** Alle Schreibweisen einer Fallnummer gelten als derselbe Fall. Ein Fall kann während seiner Sichtung nicht entfernt und während des Entfernens nicht gestartet werden.
- **Sitzung und Sperre:** Die automatische Statusabfrage verlängert die Sitzung nicht mehr. Beim Sperren oder Ablauf wird die Seite leer neu geladen; offene Dialoge verschwinden, der Hintergrund ist nicht bedienbar, Aktionen werden nicht nachgeholt.
- **Anmeldebremse:** keine globale Sperre mehr; Fehlversuche anderer Adressen sperren eine unbeteiligte Adresse und die lokale Konsole nicht aus.
- **nginx:** Der Host-Header behält den Port; die Anmeldung funktioniert auch über andere Ports.
- **CI:** zusätzlicher Testlauf als root aus einer root-only-Kopie und Prüfung des Rechtewechsels unter den Härtungsoptionen der Web-Unit.
- **Weiterhin offen:** Teilinventar bei Zeitüberschreitung (400.000 Dateien: kein Ergebnis), Medien ohne Partitionstabelle, Gleichzeitigkeit von Power/Update und Scanstart, Lücke zwischen Geräteauswahl und Identitätsaufnahme, fremde Cookies, parallele Anmeldeversuche, HTTPS, Privilegientrennung, FAT-Zeitzonen, Pi-Abnahme.

## [0.2.0-alpha.87] – 2026-11-28

Sicherheits- und Integritätsrelease auf Grundlage des unabhängigen Reviews zu Alpha 86. Einzelheiten: `docs/security-architecture.md`, Befundliste: `docs/AUDIT_ALPHA84_TODOS.md`.

- **Sicherer Dateizugriff:** Das neue `evidence_access.EvidenceRoot` öffnet Inhalte nur deskriptorbasiert Komponente für Komponente (`O_NOFOLLOW`, gleiches Dateisystem, nur reguläre Dateien, stabile Fehlercodes). Der Container-Index für ZIP, ISO, 7z und RAR nutzt diese Schicht. Symlinks auf dem Medium können keine Dateien des Pi mehr als Beweisinhalt erscheinen lassen; in Alpha 86 war das reproduzierbar.
- **Symlinks und Sonderobjekte** (FIFO, Socket, Gerätedatei) werden nicht mehr als reguläre Dateien oder Verzeichnisse gezählt. Sie stehen mit Linkziel, das nie verfolgt wird, in `filesystem-objects.json`. `file_count`, Dateivolumen, Kategorien und Stichworttreffer umfassen nur noch reguläre Dateien. Die Spalten von `files.csv` bleiben unverändert. Neue Zusammenfassungen tragen `scanner_security_version: 2`. Historische Sichtungen werden nicht umgeschrieben.
- **Parserisolation:** ZIP und ISO laufen in einem eigenen Prozess mit Ressourcenlimits und ohne Schreibmöglichkeit; als root unter Linux zusätzlich ohne Netz und als `nobody`. 7-Zip liest nur den geerbten Deskriptor, ohne Netz und mit Limits. Das ist keine vollständige Sandbox, und 7-Zip läuft weiterhin privilegiert.
- **Medienidentität:** Sie wird durchgehend gebunden: Auswahl im Browser, Server-Snapshot, Worker-Prüfung vor und nach dem Schreibschutz, gehaltene Geräteinstanz, Prüfung von Partition und Mountquelle, Abschluss-Snapshot und Erkennung von Fremd-Mounts im Host-Namespace. Bei einer Abweichung wird keine Sichtung registriert, der Fehlversuch wird auditiert und das Gerät in Quarantäne gesetzt. Die Fallakte verwendet die vom Scanner bestätigte Identität. Fehlende Seriennummern werden gekennzeichnet, nicht erfunden. Medien ganz ohne Bindungsmerkmal werden abgelehnt.
- **Journal-Replay** wird bei ext3/ext4 (`noload`) und XFS (`norecovery`) unterbunden. Zusätzliche Mountoptionen können nur verschärfen.
- **Web-Entsperrung:** lokale Einzelbediener-Passphrase (`forensic-triage-web-passphrase`, scrypt-Hash, kein Standardpasswort), Sitzungen mit `HttpOnly`/`SameSite=Strict`, Leerlauf- und Höchstdauer, Abmeldung, Brute-Force-Bremse pro Client und global sowie nginx-Ratenlimit. Ohne eingerichtete Passphrase bleibt die API gesperrt.
- **Zentrale Zugriffsprüfung** für jede Route: Host, Origin und Fetch-Metadata, Sitzung, sitzungsgebundenes CSRF, Content-Type pro Route (Offline-Update bleibt `application/octet-stream`), strikte Content-Length- und JSON-Prüfung und zulässige Felder pro Route. Dazu Sicherheitsheader (`frame-ancestors`, `X-Frame-Options`, `Referrer-Policy`).
- **Gefährliche Aktionen:** Power und Update-Installation verlangen ein ausdrückliches Bestätigungsfeld, der Offline-Upload einen Bestätigungsheader. Der aktive Fall und Fälle mit laufender Sichtung können nicht gelöscht werden. Power, Update und Scan schließen sich gegenseitig aus, und parallele Anfragen führen keine Aktion doppelt aus. Die Alpha-85-Bestätigung bei „Nicht sichern“ bleibt unverändert.
- **Konservative systemd-Härtung** des weiterhin als root laufenden Webdienstes. Die `statx`-Auflösung erfolgt einmal pro Prozess, dadurch ist das Inventar schneller.
- **Entsperrbildschirm im CRT-Stil**, Sperr-Schaltfläche, Behandlung abgelaufener Sitzungen und verständliche Meldungen bei Identitätswechsel und verweigertem Dateizugriff.
- **Tests:** zusätzliche Python-Tests (Identität, Dateizugriff, Web-Sicherheit, Deployment) und Browsertests. Die CI prüft zusätzlich die nginx- und systemd-Vorlagen.
- **Umstellung bestehender Installationen:** Nach dem Update bleibt die Oberfläche gesperrt, bis am Gerät `sudo forensic-triage-web-passphrase` ausgeführt wurde.
- **Nicht enthalten:** Dateivorschau, inkrementelles Teilinventar, RAM-Umbau, Stichwortsemantik, B/M/C/A- und FAT-Zeitkorrekturen, Mobilgerätefunktionen und die Pi-Hardwareabnahme. Fehlendes HTTPS bleibt ein Freigabeblocker für Inhaltsvorschauen.

## [0.2.0-alpha.86] – 2026-11-01

- Versionierte nachträgliche Zeitraumauswertungen ausschließlich aus gespeicherten Metadaten, mit ausdrücklicher IANA-Zeitzone, Bearbeiter, Quellprüfsummen und Audit. Atomare Veröffentlichung ohne Ersetzen früherer Versionen; Originalscanartefakte und historische Scanrecords bleiben erhalten.
- B/M/C/A-Transparenz mit überlappenden und exklusiven Beiträgen, unbekannter Zuordnung, fehlenden/ungültigen Werten, Null-Epochen und Werten nach dem Scan. Lokale inklusive Kalendertage und vorhandene ODER-Regel bleiben maßgeblich.
- Historische Stichwortzuordnungen getrennt von eindeutig zugeordneten Originaldateien, virtuellen Archivnamen und mehrdeutigen Partitionspfaden. Aktive damalige Begriffe einschließlich Nulltreffern; keine Anwendung heutiger Profile auf alte Sichtungen.
- Explorer mit kombinierbaren Auswertungs-, Zeitraum-, Kategorie-, Stichwort-, Quellen- und Bestandsfiltern, stabiler Pagination und Sortierung; veraltete Antworten bei Medien-/Auswertungswechseln werden verworfen. Robuste Datumsprüfung mit bewusster Bestätigung ungewöhnlicher Jahre.
- Getrennte Nachweise in Text/PDF, Audit, Prüfsummenmanifest und Export; begrenzte SQLite-Auswertung ohne neue Laufzeitabhängigkeit. Host-/Origin-/CSRF-Schutz für die neuen Metadatenrouten; verbleibende Legacy-Lücken ausdrücklich dokumentiert.
- Synthetische Referenz-, Sicherheits-, Browser- und Responsiveprüfungen; Browserregressionen zusätzlich in GitHub-CI. Keine Geräteaktionen, Inhaltsvorschau oder Änderungen am FAST-/TSK-Scanner und an Telefonabläufen. Pi-Installation und Alpha-86-Hardwareabnahme stehen aus.

## [0.2.0-alpha.85] – 2026-10-31

- Einheitliche Scanqualität `complete`/`partial`/`failed`/`unknown` in Kacheln, Register, Ergebnissen, Nachweisen, CSV, Text und PDF. Null erfasste Dateien nach Fehlern sind kein Leerbefund; historische Unterlagen werden nur lesend bewertet.
- Vollständige Fehlerzähler nach Datei-/Verzeichnis-/sonstigen Zugriffen bei höchstens 50 Detailbeispielen je Partition. Fehlgeschlagene Root-Begehung und ausschließlich fehlgeschlagene Dateizugriffe gelten als `failed`.
- Erfasste Metadaten bleiben bei fehlgeschlagenem Unmount erhalten. Der Lauf liest anschließend keine weitere Partition; bestehende Quarantäne und Zeitlimits bleiben erhalten. Kein neues Wiederaufnahme- oder Reparatursystem.
- Fehlversuche ohne Inventar werden aus dem vorhandenen Audit rekonstruiert und mit unbekannten Dateizahlen sichtbar; keine neue Datenbanktabelle oder künstliche Null-Inventare. Neue Abschlussereignisse enthalten den fachlichen Qualitätsstatus; doppelte/widersprüchliche Abschlussmeldungen werden verhindert.
- „Nicht sichern“ bei unvollständiger, fehlgeschlagener oder nicht bewertbarer USB-Sichtung verlangt eine frische Bestätigung und sachliche Begründung, serverseitig geprüft und mit dem Qualitätsstatus auditiert. Telefon-Fachpersonenentscheidungen bleiben getrennt.
- Synthetische Python-/Browserregressionen einschließlich Fehlerflut, sicherem Abschluss, historischen Datenbankkopien, direkter API-Anfragen sowie Responsive-Prüfungen. Keine neuen Abhängigkeiten oder Inhaltsanalysen. Pi-Hardwareabnahme und Installation stehen ausdrücklich aus.

## [0.2.0-alpha.84] – 2026-10-22

- Einzelne Metadaten-Lesefehler verwerfen nicht länger das komplette Partitionsinventar. Lesbare Einträge bleiben erhalten; fehlerhafte Pfade und Fehlernummern werden separat dokumentiert. Nicht lesbare Verzeichnisse werden nicht mehr stillschweigend übergangen.
- Unvollständige oder vollständig fehlgeschlagene Inventare werden im Ergebnisdashboard und in Text-/PDF-Berichten ausdrücklich gekennzeichnet. Auch ältere Sichtungen werden anhand ihrer gespeicherten Partitionsfehler eingeordnet, ohne ursprüngliche Scanunterlagen zu verändern.
- Keine Änderung am Nur-Lesen-Schutz oder den Zeitlimits. Bereits verworfene Dateilisten können nur durch eine erneute Sichtung erfasst werden.

## [0.2.0-alpha.83] – 2026-10-22

- Stickwechsel am wiederverwendeten Linux-Gerätepfad werden getrennt erkannt: Kernel-Verbindungskennung und Boot-ID ersetzen den Gerätepfad als Zuordnungsnachweis.
- Verbindung und Medium-Metadaten werden mit der Sichtung gespeichert; neue Sticks erhalten einen frischen Bereitschaftsstatus, auch bei fehlenden oder identischen Seriennummern. Verspätete Scanantworten markieren keinen nachfolgend eingesteckten Stick als fertig.
- Zusätzliche Python- und Browserprüfungen für schnelle Wechsel, wiederverwendete Seriennummern, Rückfallverhalten und die persistente Zuordnung. Alte Sichtungen bleiben lesbar, werden aber ohne passenden Verbindungsnachweis nicht automatisch einem neuen Stick zugeordnet.
- Signiertes Offline-Update mit unveränderten Python-Abhängigkeiten. Keine Änderung an Scanner oder Nur-Lesen-Schutz.

## [0.2.0-alpha.82] – 2026-10-06

- Ergebnisdashboard: Analyse-Karten auf gleiche Höhe gebracht, Dateityp-Spalten klar getrennt und Archivstatus als kompakte Fußzeile in „07 Hinweise“ integriert.
- Krypto- und Timestamp-Übersichten sowie Detaildialoge typografisch vereinheitlicht; Zeitstempelvorschau zeigt Datum, Kategorie und Dateiname, die Detailansicht weiterhin vollständige Zeit- und Pfadangaben.
- Explorer und Entscheidungsbereich auf Desktop im Verhältnis 2:1 angeordnet; Ergebnisaktionen und Update-Status konsistent dimensioniert.
- Keine Änderungen an Scanner, Erkennung oder Forensiklogik.
- Version auf `0.2.0-alpha.82` (`0.2.0a82`) angehoben.

## [0.2.0-alpha.81] – 2026-10-06

- Dateitypzeilen in getrennte Spalten für Gesamtzahl, Zeitraumzahl, Kategoriename und Balken aufgeteilt; lange Kategorien erhalten mehr lesbaren Raum und vollständige Tooltips.
- Zeitraum kompakt in die Legendenzeile verschoben; der redundante Zeitraumblock wurde aus dem Datenträger-Dashboard entfernt und bleibt mit Zeitzone im Timestamp-Modal erhalten.
- Archivstatus samt Explorer-Filtern nach „07 Hinweise“ verschoben; Krypto- und Timestamp-Typografie sowie Detailaktionen vereinheitlicht.
- Keine Änderungen an Scanner, Erkennung oder Forensiklogik.
- Version auf `0.2.0-alpha.81` (`0.2.0a81`) angehoben.

## [0.2.0-alpha.80] – 2026-10-06

- Ergebnisdashboard wieder auf drei natürliche Spalten geordnet: `05 DATEITYPEN`, `06 STICHWORTTREFFER` und `07 HINWEISE`.
- Zeitraumwerte erscheinen nur noch kompakt in Klammern hinter der Gesamtzahl; Krypto- und Zeitstempelhinweise zeigen rechts jeweils maximal fünf Übersichtszeilen.
- Vollständige Krypto- und Zeitstempeldetails bleiben in den bestehenden Modals mit Dateiname, Pfad und exakter Explorer-Navigation.
- Keine Änderungen an Scanner, Erkennung oder Forensiklogik.
- Version auf `0.2.0-alpha.80` (`0.2.0a80`) angehoben.

## [0.2.0-alpha.79] – 2026-10-06

- Ergebnisdashboard beruhigt: Dateitypen stehen vor der kompakten Zeitraumzusammenfassung; Zeitraumwerte werden pro Kategorie als „davon … im Zeitraum“ gezeigt.
- Jüngste Dateisystem-Zeitstempel und Krypto-Details erscheinen in scrollbaren Modals; Dateiname bleibt sichtbar, die bestehende exakte Explorer-Navigation bleibt erhalten.
- Dashboard-Panels verwenden ihre natürliche Höhe; Explorer und Entscheidungsbereich nutzen die verfügbare Breite.
- Keine Änderungen an Scanner, Erkennung oder Forensiklogik.
- Version auf `0.2.0-alpha.79` (`0.2.0a79`) angehoben.

## [0.2.0-alpha.78] – 2026-10-06

- Ergebnisdashboard in die Bereiche „Dateien & Zeitraum“ und „Hinweise“ verdichtet; Zeitraumbereich zeigt maximal fünf Zeitstempel mit Dateinamen und exakter Explorer-Navigation.
- Dateityp-Zeitraumwerte kompakt an den Kategorien ergänzt, Krypto-Dateihinweise nach bestehenden Regelkategorien gruppiert und Detailpfade eingeklappt.
- Separate Liste der größten Dateien entfernt; größte Datei bleibt als kompakter Namens-/Größenhinweis im Datenvolumen. Explorer erhält reproduzierbare Pfad-, Größen- und Zeitstempelsortierung.
- Keine Änderungen an Scanner, Erkennung oder Forensiklogik.
- Version auf `0.2.0-alpha.78` (`0.2.0a78`) angehoben.

## [0.2.0-alpha.77] – 2026-10-06

- CI-/Regressionstest-Fix: Der Boolean-Exporttest öffnet jetzt den Media-Record gezielt über Sichtungsnummer und Scan-ID statt eine beliebige JSON-Datei per Traversal-Reihenfolge auszuwählen.
- Produktionslogik und Alpha-76-Boolean-Semantik unverändert.
- Version auf `0.2.0-alpha.77` (`0.2.0a77`) angehoben.

## [0.2.0-alpha.76] – 2026-10-06

- Gezielter Persistenzfix für `period_timezone_reproducible`: neue Fallspalten sind `INTEGER`; Writes binden `1`, `0` oder `NULL`.
- Alpha-75-TEXT-Altwerte werden zentral als echte Python-Booleans normalisiert (`"0"` → `False`, `"1"` → `True`); API, Scan-/Medienrecords und `case.json` geben Boolean/`null` statt String/Zahl aus.
- Keine Schema-Neuerstellung für bestehende Alpha-75-Datenbanken; bestehende Audit-Dateien werden nicht rückwirkend verändert.
- Alpha-75-Zeitraumsauswertung, FAST/statx und App-only-Telefonscans unverändert regressionsgeprüft.
- Version auf `0.2.0-alpha.76` (`0.2.0a76`) angehoben.

## [0.2.0-alpha.75] – 2026-10-06

- Optionalen Fallzeitraum mit strikt validierten lokalen Datumsgrenzen, erkannter IANA-Zeitzone und transparentem OS-Lokalzeit-Fallback ergänzt.
- B/M/C/A-Zeitstempel zentral ausgewertet; FAST verwendet Linux-`statx` ohne TSK-/`fls`-Durchlauf und ohne Prozess pro Datei; `crtime` bleibt bei fehlender Systemunterstützung leer.
- Scan-Snapshots bleiben historisch unverändert; Fallakte, Medienregister, TXT/PDF und `files.csv` dokumentieren Zeitraum und Auswertung. Mobilgeräte bleiben App-only und `not_applicable`.
- Additive DB-Migration, Änderungs-Audit, Zeitraumfilter, UI-Zusammenfassung und Dokumentation ergänzt.
- Version auf `0.2.0-alpha.75` (`0.2.0a75`) angehoben.

## [0.2.0-alpha.74] – 2026-10-05

- Optionaler Fallzeitraum mit additiver SQLite-Migration, Audit-Ereignissen und unveränderlichen Scan-Snapshots.
- B/M/C/A-Zeitstempel werden getrennt ausgewertet; FAST bleibt beim bestehenden read-only Dateiwalk ohne TSK-Fallback oder Prozess pro Datei.
- `files.csv` und `summary.json` enthalten Zeitraumstatus, Coverage, Kategorien und die zehn neuesten passenden Dateien.
- Telefone bleiben App-only; Zeitraumdaten werden nur als historischer Scan-Kontext gespeichert.
- Alpha-73-Korrekturen: `support_missing` erhält einen passenden Hinweis; TCL scrollt zur Build-Nummer.
- Version auf `0.2.0-alpha.74` (`0.2.0a74`) angehoben.

## [0.2.0-alpha.73] – 2026-10-05

- **Android-Guidance ausgelagert:** Gerätekarten bleiben bei nicht scanbereiten Android-Geräten kompakt und zeigen nur Status, den Hinweis „USB-Debugging noch nicht aktiviert“ sowie **ANLEITUNG ÖFFNEN**. Die langen Schritte erscheinen ausschließlich in einem kleinen Modal.
- **Guidance-Modal:** Nummerierte Herstellerschritte, kurzer Hinweis zu abweichenden Menübezeichnungen sowie **KOPIEREN** und **SCHLIESSEN**. Die Karte enthält keine inline eingebettete Schritteliste mehr.
- **Hersteller-Guides:** Samsung, Google/Pixel, Xiaomi/Redmi, Motorola, OnePlus, TCL/Alcatel, OPPO, Huawei/Honor, Nokia/HMD, realme, ZTE und Nothing wählen automatisch eigene Guides; unbekannte Hersteller erhalten den allgemeinen Android-Fallback. Der TCL/A1-Alpha-21-Guide enthält exakt zehn Schritte.
- **Tests:** 247 Python- und 98 Browserprüfungen. Neu: Inline-Guidance entfernt, Modal öffnen/schließen, Kopieraktion, Herstellerwahl, TCL-Schrittfolge, Fallback und kompakte Kachel.
- Version auf `0.2.0-alpha.73` (`0.2.0a73`) angehoben.

## [0.2.0-alpha.72] – 2026-10-05

- **TCL/A1 Alpha 21:** Der reale Pi-Fund `idVendor=1bbb`, `idProduct=0168`, `manufacturer=TCL`, `product=A1 Alpha 21`, `06/01/01:MTP` wird jetzt vor ADB als Android-Kandidat erkannt. Ergebnis: `confidence=medium`, `known_phone_brand_with_mtp_ptp`, `debugging_required`, `scan_supported=false` und vorhandene Guidance.
- **Hersteller-Evidenz erweitert:** TCL, Alcatel, Nokia, HMD, realme, ZTE, ASUS, ROG, Fairphone, Lenovo, Meizu, Tecno, Infinix, itel, Blackview, Ulefone, Doogee, Cubot, Oukitel und UMIDIGI werden als Telefon-/Produktmerkmale berücksichtigt. Es wurden keine neuen Vendor-IDs erfunden.
- **False-Positive-Schutz bleibt aktiv:** Herstellername allein reicht nicht; es braucht weiterhin passende MTP/PTP- oder Composite-/Telefon-USB-Evidenz. MTP/PTP allein, Canon-Kameras, Hubs und normale Massenspeicher bleiben ausgeschlossen.
- **Regressionen:** Der exakte TCL-Hardwaredatensatz sowie Alcatel/Nokia/HMD/realme/ZTE, negative TCL-/Hub-, Kamera-, Massenspeicher- und unbekannte-MTP-Fälle sind automatisiert abgedeckt.
- Version auf `0.2.0-alpha.72` (`0.2.0a72`) angehoben.

## [0.2.0-alpha.71] – 2026-10-05

- **Android vor ADB sichtbar:** Linux-sysfs-Erkennung wertet neben der gepflegten Hersteller-Vendor-Liste nun Geräteklasse, alle USB-Interfaces (Klasse/Subklasse/Protokoll und Interfacebezeichnung) sowie Hersteller-/Produkttexte aus. Bekannte Android-Vendoren und ADB-Interfaces sind starke Evidenz; MTP/PTP wird nur zusammen mit plausibler Telefon-/Android-Identität akzeptiert. Kamerabezeichnungen und MTP/PTP ohne Telefonindiz werden ausdrücklich verworfen. Samsung, Google/Pixel, Xiaomi, Motorola, OnePlus, OPPO, Sony, Huawei, Nothing, LG, HTC und vivo bleiben abgedeckt.
- **Drei klare Zustände:** Physisch erkannte Telefone erscheinen bereits als `debugging_required` mit `scan_supported=false` und Herstelleranleitung; ADB `unauthorized` wird als `authorization_required` dargestellt; erst ADB `device` wird `authorized` und scanbereit. Nicht scanbereite Telefone bleiben auch ohne aktiven Fall sichtbar. Samsung-Anleitung umfasst Telefoninfo, Softwareinformationen, siebenmal Buildnummer, Gerätecode, Entwickleroptionen, USB-Debugging und Bestätigung.
- **Stabile Identität:** USB- und ADB-Sicht werden zuerst über USB-Seriennummer, alternativ über die von ADB gemeldete USB-Topologie korreliert. Dadurch behält ein Telefon ohne USB-Seriennummer bei `debugging_required → authorization_required → authorized` den Pfad `android:usb-…`, statt als getrenntes/neues Gerät zu flackern. Ohne eindeutiges Signal wird keine Zuordnung nur anhand des Herstellers behauptet.
- **Diagnose gehärtet:** `once()` verschiebt den Cooldown nicht mehr durch unterdrückte Wiederholungen. Der Root-Logger wird nicht mehr auf INFO erweitert; der Diagnosehandler akzeptiert nur den kontrollierten Namespace, explizite Diagnosekategorien oder bekannte Module aus dem Anwendungspaket. Ein WARNING-StreamHandler wird nur ergänzt, wenn noch kein normaler Handler existiert. Scan-Exceptions bleiben im Journal, erzeugen in der Diagnose aber nur das eine gezielte Fehlerereignis.
- **NORMAL/DEBUG konsistent:** Nach Browser-Reload übernimmt die Konsole den serverseitigen Modus einschließlich Buttons und Filter. NORMAL enthält keine Telefonseriennummern im Klartext; DEBUG darf notwendige technische Kennungen (einschließlich ADB-ID) zeigen. Android-DEBUG nennt Kandidaten-/Ablehnungsgrund, Confidence, USB-Klassen/Interfaces, Serien-Vorhanden-Flag, ADB-Status, resultierenden Verbindungsstatus und Identitätsquelle — jeweils nur bei Änderung.
- **Tests:** 232 Python-Prüfungen und 98 isolierte Browserprüfungen. Neu abgedeckt: Samsung/Pixel vor ADB, Massenspeicher- und Kamera-Ausschluss, konservative MTP-Evidenz, alle drei ADB-Zustände, seriennummernlose USB→ADB-Korrelation, Cooldown unter Dauerfehler, Fremdlogger-Filter, einzelnes Scanfehlerereignis, Pre-ADB-Kachel/Guidance ohne aktiven Fall und bestehender DEBUG-Serverzustand nach Reload. Kein echter Pi-/Telefon-Hardwaretest wurde in dieser Entwicklungsumgebung durchgeführt.
- Version auf `0.2.0-alpha.71` (`0.2.0a71`) angehoben.

## [0.2.0-alpha.70] – 2026-10-05

- **Diagnosekonsole:** In den Einstellungen gibt es den neuen Tab **DIAGNOSE** — eine lokale Logkonsole für den Testbetrieb. Sie zeigt, was TRIAGE//BOX intern erkennt und tut (USB-Geräte, Android/iPhone-Kandidaten, ADB-Zustände, Scans, Updates), ohne ein zweites Logging-System zu erfinden: ein thread-sicherer In-Memory-Ringbuffer (standardmäßig die letzten 500 Einträge, konfigurierbar per `FORENSIC_TRIAGE_DIAG_BUFFER_MAX` bis zur Obergrenze 2000) wird über einen eigenen `logging.Handler` aus den bestehenden Python-LogRecords gespeist. Bestehende `logging.info/…`-Aufrufe funktionieren unverändert weiter. Neue Anwendungsereignisse (Gerät verbunden/getrennt, Statusübergänge, Scanstart/-ende mit Dauer, Update-Statuswechsel) werden über die strukturierte `event()`-API instrumentiert.
- **Strukturierte Einträge:** Jeder Eintrag enthält fortlaufende `seq` (monoton steigend), ISO-Zeitstempel mit Millisekunden, `LEVEL`, `CATEGORY` (SYSTEM · USB · ANDROID · IPHONE · SCAN · UPDATE · WEB · CASE · ERROR), Meldung und optional kleine Details (begrenzt auf 12 Keys, 200 Zeichen je Wert). Kategorien werden aus dem emitierenden Modul abgeleitet bzw. explizit gesetzt; wiederholter HTTP-Zugriffs-Log (`web GET …`) und Roh-`journalctl` fließen bewusst nicht in die Konsole.
- **NORMAL/DEBUG:** Konsolen-Modus umschaltbar. NORMAL zeigt nur anwendungswichtige Zustandsänderungen (INFO+). DEBUG aktiviert zusätzlich serverseitig die Diagnose-Aufzeichnung (DEBUG-Einträge aus dem kontrollierten `forensic-triage`-Namespace: sysfs-Kandidaten mit `idVendor`/`idProduct`/Hersteller/Modell/Serien-Vorhanden-Flag, ADB-Binary-Zustand, ADB-Zustände pro Geräte, Gerätestatus-Übergänge), ohne den Root-Logger global auf DEBUG zu heben. Wechsel läuft über `POST /api/logs/mode` und wird validiert (`normal`/`debug` sonst 400).
- **API:** `GET /api/logs/recent` — read-only; Parameter `since` (Cursor, exclusive), `limit` (1–500, Default 200), `level`, `category`; ungültige Werte → 400. Antwort enthält `entries`, `mode`, `count` und `latest`. `POST /api/logs/mode` ist der einzige schreibende Endpoint (Moduswechsel). Kein Pfadparameter, kein Shell-Zugriff, keine Datei-Importe.
- **UI:** Der Diagnose-Tab nutzt exakt das Alpha-69-Designsystem (`.s-btn`, `—line`, Monospace-Stack, 32/28px-Controls). Toolbar: NORMAL/DEBUG · Kategorie-Filter (ALLE/USB/ANDROID/IPHONE/SCAN/UPDATE/SYSTEM) · PAUSE (→ FORTSETZEN, lädt danach alle noch im Buffer vorhandenen Einträge nach bzw. springt bei Lücke auf den neuesten Stand) · LEEREN (leert nur die lokale Ansicht und setzt den Cursor; der Server-Ring läuft weiter) · KOPIEREN (Klartextzeilen `JJJJ-MM-TT HH:MM:SS.mms LEVEL KAT MELDUNG key=wert …` in die Zwischenablage; bei Fehlschlag verständlicher Status). Auto-Scroll nur am unteren Rand, sonst Hinweisknopf `↓ ZUM ENDE`; maximal 500 DOM-Zeilen; leerer Zustand „NOCH KEINE DIAGNOSEEREIGNISSE". Pollt nur, wenn die Konsole sichtbar ist (Settings offen + Tab aktiv + Fenster sichtbar), sonst pausiert (kein Request).
- **Geräte-/Zustands-Logging ohne Logflut:** Verbunden/getrennt, Verbindungszustandsübergänge (z. B. `debugging_required → unauthorized → authorized`), Einhängen, Schreibschutz, Stromstatus, Update-Zustände und Discovery-Fehler werden über Zustandsvergleich bzw. Dedup/Cooldown (60 s) nur bei Änderung geloggt. Identische Poll-Ergebnisse erzeugen keine Events.
- **Diagnose-Infrastruktur statt Reparatur:** Die Android-Erkennungslogik ist unverändert. Der Tab soll beim Praxistest sichtbar machen, welche sysfs-/ADB-Stufe bei einem Samsung ohne USB-Debugging tatsächlich greift. Keine Secrets, keine Dateiinhalte, keine Seriennummern als Klartext (nur Vorhanden-Flag; technische IDs nur im DEBUG-Modus). RAM-only: kein neuer Debug-Logfile-Typ, keine Persistenz; nach Service-Neustart ist die Konsole leer. `scan.log` und journalctl bleiben unangetastet. Scanner, Matcher, Read-only, Fallarchiv und Update-Mechanik funktionale unverändert.
- **Tests:** 35 neue Python-Tests (Ringbuffer-Größe/Reihenfolge/Sequenz/Thread-Sicherheit, Level- und Kategorie-Filter, `since`/`limit`, ungültige API-Parameter, Delta-Behandlung, Neustart-Semantik, Handler-Robustheit, Dedup/Change-Tracking, Android-Kandidaten-/ADB-Übergänge/-Dedup ohne echte Hardware, Info-Events ohne Logflut) und 14 neue Browsertests (Tab vorhanden, Einträge laden, Polling nur bei sichtbarer Konsole, Filter, NORMAL/DEBUG mit Moduswechsel, PAUSE/FORTSETZEN, lokales LEEREN, KOPIEREN inkl. Fehlerstatus, Auto-Scroll-Verhalten, Maximum 500 DOM-Zeilen, Warn-/Fehldarstellung, 800px). 215 Python- und 95 Browsertests grün.
- Version auf `0.2.0-alpha.70` (`0.2.0a70`) angehoben. Details: [Diagnostik](diagnostics.md).

## [0.2.0-alpha.69] – 2026-10-05

- COMPACT-UI-Pass für die gesamte Einstellungs-Oberfläche: weniger UI-Chrome, weniger Leerraum, mehr Fläche für die eigentlichen Daten. Die vier Tabs verwenden konsequent dieselbe Designsprache (`.master-detail`-Hülle, gemeinsame Master-/Detail-Köpfe, gemeinsame Footer, ein Buttonsystem).
- Inline-Namensbearbeitung: Der Profilname bzw. Kategoriename ist im Normalzustand Text im Detailkopf (`BEARBEITEN`/`DUPLIZIEREN` bzw. `BEARBEITEN`/`LÖSCHEN`); das große dauerhafte Namensfeld entfällt. `BEARBEITEN` öffnet eine kompakte Eingabezeile mit `OK`/`ABBRECHEN` (Enter/Escape), neue Profile und Kategorien starten direkt im Editiermodus. Ungespeicherte Änderungen werden weiterhin nie still verworfen.
- Kompakte Stichwortprofil-Verwaltung: Hinzufügen-Zeile ohne Label (`[ Stichwort oder Dateiname hinzufügen … ] [+]`, Enter funktioniert), gemeinsame Toolbar aus Suche, `ALLE`, `KEINE` und Zähler `n / m AKTIV` in einer Zeile, Keywordliste als flexibler Hauptbereich (nur sie scrollt; Detailkopf, Hinzufügen, Toolbar, Tabellenkopf und Footer bleiben fest).
- Gemeinsame Master-Listen: Profilliste (PROFIL · STICHWÖRTER · VERSION), Kategorienliste (KATEGORIE · ENDUNGEN) und Regelliste (NAME · KATEGORIE · IOS · ANDROID · STATUS) bilden mit gleichen Kopf-/Zeilenhöhen, Linien, Schriftwerten, Hover- und aktiven Zuständen eine Familie. Aktive Zeile: dezenter Acid-Hintergrund plus 3px-Acid-Kante links, keine Kartenoptik.
- Einheitliche Linien: 1px solid var(--line) für Struktur und Listenzeilen; gestrichelte Linien aus normalen Listen entfernt.
- Einheitliche Controls: Inputs/Selects/Buttons ca. 32px, kleine Sekundär-/Icon-Buttons ca. 28–30px; die Lesbarkeitsvorgaben aus Alpha 66 (keine Schrift unter 11px) bleiben vollständig erhalten.
- Kompakte Haupt-Tabs (Acid-Unterstrich statt gefüllter Flächen) und schmale Regel-Subtabs; Regel-Toolbar ohne gestapelte Labelzeilen (Suche/Filter/Sortierung mit Platzhaltern und aria-labels, Zähler rechts, eine Zeile am Desktop).
- Updates extrem reduziert: keine Introzeile, ein kompakter Statusblock (VERSION · STATUS · LETZTE PRÜFUNG · JETZT PRÜFEN), Offline-Update darunter mit Auswahl und INSTALLIEREN; Zustände unverändert zustandsorientiert (`✓ AKTUELL`, `UPDATE VERFÜGBAR · <Version>`, Prüfung/Installation, `UPDATE FEHLGESCHLAGEN`), keine historische Erfolgsmeldung.
- Introzeilen der Panes entfernt; der Erkennungsregeln-Bereich behält als einzigen Text einen kurzen Satz zum Regelumfang. Katalog-Fußnote auf den Kern reduziert.
- Regel-Inspector: kompakter Kopf mit Regelname als Text plus `DUPLIZIEREN`/`LÖSCHEN`, Felder wie zuvor gruppiert (Feld-Paare, Plattform-Blöcke), Sticky-Header-Fix aus Alpha 67/68 unangetastet und regressionstestet.
- Alte, nicht mehr referenzierte CSS-Blöcke (Vorgänger-Katalog, Keyword-Modal) entfernt; keine fachliche Logikänderung — Scanner, Matching, Katalog-/Profil-APIs und Update-Backend unverändert.
- Browsertests: 7 neue Alpha-69-Regressionsprüfungen (Inline-Namensbearbeitung, kompakte Toolbars, einheitliche Master-/Button-/Linien-Systeme, keine Introtexte, kompakter Update-Status); bestehende Prüfungen wurden nur dort angepasst, wo das Markup bewusst umgebaut wurde. 81/81 Tests grün.
- Version auf `0.2.0-alpha.69` (`0.2.0a69`) angehoben.

## [0.2.0-alpha.68] – 2026-10-04

- Stichwortprofile als konsistente Master-Detail-Tabelle: Die Profilliste nutzt exakt die Spaltenlogik der Dateitypen-Masterliste (PROFIL · STICHWÖRTER · VERSION rechtsbündig, gleiche Master-Breite, Zeilenhöhe, aktive Markierung und Trennlinien). Der rechte Editor erhielt die gemeinsame Editor-Hülle mit festem Footer.
- Stichwortliste zur einzeiligen Tabellenansicht umgebaut: Spalten **AKTIV**, **STICHWORT / DATEINAME**, **ENTFERNEN**; Checkbox links ausgerichtet, Entfernen rechts, feine Trennlinien, gleiche Zeilenhöhe, kein Kachel-Look. Semantik unverändert: „PROFIL SPEICHERN", „AUSWAHL FÜR NÄCHSTE SCANS", leere Auswahl bleibt leer, Duplizieren und Versionierung arbeiten wie zuvor.
- Neue Stichwortsuche (**BEGRIFF SUCHEN …**) über der Liste: filtert rein die Anzeige der sichtbaren Begriffe des geöffneten Profils, verändert keine gespeicherten Daten und keine Scan-Auswahl; Leerfeld zeigt wieder alle Begriffe.
- Neuer Aktivzähler `8 / 10 AKTIV` neben **ALLE**/**KEINE**, sofortige Aktualisierung bei jeder Checkbox-Änderung.
- Eigener vertikaler Scrollbereich für die Stichwortliste: Editor-Kopf, Profilname, Hinzufügen, Suche, ALLE/KEINE und Footer bleiben sichtbar; Profile mit 100–250 Begriffen bleiben bedienbar.
- Standardprofile ohne Matcher-/Schema-Änderung erweitert (Seed-Logik füllt nur fehlende Dateien, lokale Operator-Profile werden nicht überschrieben): **Allgemein / Wirtschaft** von 10 auf 38 Begriffe (Unternehmens-/Buchhaltungskontext wie Eingangs-/Ausgangsrechnung, Gutschrift, Mahnung, Kassenbuch/Journal, Konto- und Bankauszug, Zahlungs- und Buchungsbelege, BWA, Summen- und Saldenliste, Debitoren/Kreditoren, offene Posten, Bilanz, GuV, Jahresabschluss, EÜR, UStVA, Lohnverrechnung u. a.), **Krypto / Wallets** von 18 auf 32 Begriffe (technisch charakteristische Artefakte und Produktnamen wie wallet.json, default_wallet, wallet-backup, bip39, xpub, xprv, privatekey, Sparrow/Wasabi/Coinomi/Atomic/Phantom/Rabby Wallet und die MetaMask-Erweiterungs-ID). Zu generische oder redundanten Teilstring-Begriffe wurden verworfen (beispielsweise „susa" wegen Treffern in Namen wie „Susanne", „bitcoin core" wegen redundanter Teilübereinstimmung).
- Dateitypen-Masterliste mit Spaltenkopf **KATEGORIE**/**ENDUNGEN**; Endungsanzahl als rechtsbündige Zahl. Semantik des Katalogs unverändert.
- Erkennungsregeln bleiben Master-Detail; Inspector weitgehend unverändert (keine Regression des Sticky-Header-Fixes).
- Updates ohne dauerhafte Erfolgsmeldung: Der gemeinsame Statusblock (VERSION · STATUS · LETZTE PRÜFUNG · JETZT PRÜFEN) ist rein zustandsorientiert — Normalzustand ist nur `✓ AKTUELL`, verfügbar zeigt `UPDATE VERFÜGBAR · <Zielversion>` mit Primärknopf, Prüfung/Installation den laufenden Zustand, Fehler `UPDATE FEHLGESCHLAGEN` mit konkreter Ursache. Offline-Update bleibt eigenständig und unverändert im Backend.
- Meta-Texte reduziert: Startoverlay ohne Erklärungssatz, Medien-Dashboard zeigt „KEIN MEDIUM VERBUNDEN" statt mehrzeiliger Hilfe, kürzere Introzeilen in allen vier Settings-Tabs.
- Startoverlay-Blur von 5 px auf ca. 7,5 px erhöht; Hintergrund bleibt als Oberfläche erkennbar.
- Responsive Korrektur: Im Master-Detail-Umbruch unterhalb 860 px zeigten Dateitypen- und Profilliste ihre Zeilen im bisherigen Zeilenmodell zum Teil gar nicht, und der Editor konnte die Liste überlagern — die Definition von Grid-Zeilen und Master-Scrollbereich ist jetzt explizit; beide Bereiche werden sinnvoll untereinander angeordnet.
- Browsertests erweitert (Stichwort-Tabelle/Suche/Zähler/Scroll, zustandsorientierte Updates, ruhiges Overlay, Dateitypen-Spalten) und Tests an die entfernte Erfolgsmeldung angepasst; Python-Tests um Standardprofil-Prüfungen erweitert. Bestehende Tests wurden nicht entfernt oder abgeschwächt.
- Version auf `0.2.0-alpha.68` (`0.2.0a68`) angehoben.

## [0.2.0-alpha.67] – 2026-10-04

- Gemeinsame Settings-Designsprache für Stichwortprofile, Dateitypen, Erkennungsregeln und Updates: vereinheitlichte Input-/Select-/Button-Höhen (ca. 36 px), gemeinsame Padding- und Border-Logik, gleiche Intro-Abstände und ruhige Hintergrundflächen. Die Alpha-66-Typografieänderungen bleiben vollständig erhalten.
- Dateitypen auf Master-Detail umbgebaut: links die Kategorienliste mit Name und Endungsanzahl, rechts der Editor für Kategoriename und Endungen. Neue Kategorien werden im Kopf der Liste angelegt; Löschen erfolgt als Danger-Aktion im Editor. Suche, Katalogversion, Standard laden und Speichern bleiben erhalten.
- Stichwortprofile optisch nachgezogen: Master-Detail-Struktur beibehalten, Control-Höhen vereinheitlicht, Footer-Buttons kompakter, vertikale Keyword-Liste weiterhin ohne Kacheln.
- Erkennungsregeln: Sticky-Header-Layerfehler behoben durch `z-index: 2` auf den Header-Zellen und `isolation: isolate` auf dem scrollenden Tabellenbereich; Tabellenkopf bleibt beim Scrollen deckend über allen Zeilen und Statussymbolen.
- Erkennungsregeln: rechter Editor nutzt die gesamte Workspace-Höhe (`grid-template-rows: minmax(0, 1fr)`); der Footer mit **Übernehmen** und **Abbrechen** sitzt fest am unteren Rand und ist kompakter (ca. 36 px Höhe).
- Updates: Tab von **SYSTEM & UPDATES** auf **UPDATES** reduziert; aria-labels, Tabtext und Dokumentation angepasst. Statusblock mit Version, Status und letzter Prüfung kompakter gestaltet; „Jetzt prüfen" direkt damit verbunden; Erfolgsmeldung kompakt; Offline-Update als separater Abschnitt darunter.
- Browsertests erweitert um Dateitypen-Master-Detail, Sticky-Header-Fix, Editor-Full-Höhe, Updates-Umbenennung und kompakte Erfolgsmeldung.
- Version auf `0.2.0-alpha.67` (`0.2.0a67`) angehoben.

## [0.2.0-alpha.66] – 2026-10-04

- Lesbarkeit der Weboberfläche verbessert, ohne den technischen TRIAGE//BOX-Stil zu wechseln: Grundschrift bleibt Monospace, Farben, Panels, Großbuchstaben-Systemelemente und bestehende UI-Struktur bleiben erhalten.
- Nativer, offlinefähiger Monospace-Font-Stack eingeführt: `ui-monospace`, `"SFMono-Regular"`, `Menlo`, `Monaco`, `"Cascadia Mono"`, `"Segoe UI Mono"`, `Consolas`, `monospace`. `Courier New` und der bisherige `Roboto Mono`-Fallback wurden entfernt; externe Font-Quellen, CDN-Abhängigkeiten und mitgelieferte Fontdateien werden nicht verwendet.
- Sehr kleine UI-Texte in Fallfenster, Medienkarten, Stichwortprofilen, Dateitypen, Erkennungsregeln, System-/Updateflächen, Statuszeilen und technischen Hinweisen gezielt auf besser lesbare 11–12px angehoben. Ein kompakter 10px-Pfeilmarker bleibt als reine Explorer-Icon-Ausnahme bestehen.
- Kleine Großbuchstaben-Labels ruhiger gemacht: mehrere `.08em`/`.10em`/`.12em`-Abstände in kleinteiligen Labels auf etwa `.02em`–`.06em` reduziert; große Branding-/Titel-Elemente behalten ihren Charakter.
- Globale Scanlines deutlich abgeschwächt: Opacity von `.07` auf `.025`, damit der Effekt subtil bleibt und kleine Schrift nicht mehr optisch zerschneidet.
- Font-Weights und Zeilenhöhen für kleine Labels, Buttons, Metadaten, Hilfe-/Erklärungstexte und technische Hinweise geglättet; wichtige Aktionen, Statusanzeigen und Branding bleiben kräftig.
- Browsertests um Typografie-/Lesbarkeitsregressionen erweitert: nativer Font-Stack, keine externen Fonts, kein `Courier New`, reduzierte Scanlines und Sichtbarkeit/Layoutstabilität wichtiger UI-Flächen.
- Version auf `0.2.0-alpha.66` (`0.2.0a66`) angehoben.

## [0.2.0-alpha.65] – 2026-10-03

- Startoverlay ohne aktiven Fall visuell geschärft: Hintergrund bleibt sichtbar, aber abgedunkelt und leicht geblurrt; Bedienelemente darunter sind nicht erreichbar. Branding zeigt `TRIAGE//BOX` mit separaten Acid-Grün-Spans für beide Slash-Zeichen und `BEREIT` darunter. Oben rechts im Overlay kompakte Utility-Controls für Einstellungen und Power, die dieselben lokalen Inline-SVGs wie die Systemleiste verwenden. Einstellungen- und Power-Dialog öffnen sich oberhalb des Overlays; nach dem Schließen kehrt der Startzustand zuverlässig zurück. Der bestehende `updateStartOverlay()`-Mechanismus gegen Aufblitzen beim Reload mit aktivem Fall bleibt erhalten.
- Stichwortprofile komplett als Master-Detail-Ansicht neu geordnet: Linke Seite zeigt eine ruhige Listen-/Tabellenansicht mit Profilname, Anzahl Stichwörter und Version; keine permanenten Bearbeiten-/Duplizieren-Buttons pro Zeile. Klick auf eine Zeile öffnet den Editor rechts. "+ NEUES PROFIL" bleibt im Kopf der Liste. Ausgewähltes Profil wird klar markiert, Profilnamen nicht gequetscht. Rechte Seite bietet Leerzustand, Profilnamen-Eingabe, Duplizieren im Editor, vertikale Stichwort-Liste mit Checkbox, Begriff (uppercase) und Entfernen-Button pro Zeile, "ALLE"/"KEINE", Zähler und getrennte Footer-Buttons "AUSWAHL FÜR NÄCHSTE SCANS" sowie "PROFIL SPEICHERN".
- Leere Stichwort-Auswahl bleibt beim Speichern leer: `saveProfileEditor()` setzt `selectedByProfile` direkt auf die gefilterte Auswahl, ohne bei leerer Menge wieder alle Keywords zu aktivieren.
- Erkennungsregeln-Toolbar neu ausgerichtet: Suche, Filter, Sortierung und Regelanzahl stehen auf Desktop in einer gemeinsamen Zeile mit gleicher Label-Baseline und einheitlicher Eingabehöhe. Responsive Umbruch bei kleineren Viewports bleibt kontrolliert.
- Browsertests erweitert und an die neue Oberfläche angepasst: Startoverlay-Branding, Utility-Controls, Profil-Liste ohne Einzelbuttons, vertikale Keyword-Liste, leere Auswahl nach Speichern, Toolbar-Layout und Responsive-Verhalten bei 1280/1000/620 px werden geprüft.
- Version auf `0.2.0-alpha.65` (`0.2.0a65`) angehoben.

## [0.2.0-alpha.64] – 2026-10-03

- Neuer Startzustand ohne aktiven Fall: Über dem Arbeitsbereich erscheint ein dezentres Overlay mit Hinweis und „Fall anlegen / öffnen“; Systemleiste (Einstellungen, Power, Status) bleibt erreichbar. Das Overlay verschwindet, sobald ein Fall aktiv ist, und erscheint automatisch wieder nach „Fall beenden“ oder Reload ohne Fall. Beim Reload mit serverseitig aktivem Fall blitzt es nicht auf.
- Wichtige Bedienicons (Einstellungen, Power, Aktualisieren, Fall starten/beenden, Auswerfen, Stromwarnung) werden als lokale Inline-SVGs gerendert, um browser-/fontabhängige Unicode-Probleme zu vermeiden.
- Stichwortprofile sind jetzt vollständig in die Einstellungs-Arbeitsfläche integriert: Master-Detail-Ansicht mit Profilliste links und Editor rechts. Profile lassen sich auswählen, bearbeiten, duplizieren, neu anlegen und speichern; die Auswahl für kommende Scans bleibt weiterhin eine separate Aktion.
- Einstellungen visuell vereinheitlicht: Stichwortprofile, Dateitypen, Erkennungsregeln und System & Updates teilen sich jetzt eine konsistentere Typografie, Abstände, Toolbar-/Footer-Struktur und Buttonlogik.
- iOS-/Android-Plattformstatus in den Erkennungsregeln wieder vereinfacht: nur noch `✓` / `?` / `—` als Text, ohne sichtbaren Kreis oder Badge; Farben und Tooltips mit Erklärung, technischer ID, Quelle und Prüfdatum bleiben erhalten.
- Scrollbars browserübergreifend beruhigt: Firefox bekommt `scrollbar-width: thin` mit dunklen Farben, Chromium/Brave bekommt eine schmale, dunkle Custom-Scrollbar; Safari behält sein Overlay-Verhalten.
- Ungespeicherte Profiländerungen im Settings-Editor werden beim Wechsel/Schließen nicht still verworfen.
- Browsertests erweitert um Start-Overlay, SVG-Icons, integrierte Profilverwaltung, Plattformstatus-Darstellung und Scrollbar-Layout.
- Version auf `0.2.0-alpha.64` (`0.2.0a64`) angehoben.

## [0.2.0-alpha.63] – 2026-10-03

- Kritischen Dialogfehler behoben: Der native Einstellungsdialog ist ohne `open`-Attribut nun mit `.settings-modal:not([open]) { display: none; }` vollständig unsichtbar und belegt keine Layoutfläche; nur `.settings-modal[open]` verwendet das große Flex-Layout.
- Filter und Sortierung in den Erkennungsregeln klar mit **FILTER** und **SORTIEREN NACH** beschriftet; verständliche ARIA-Labels ergänzt.
- Rückwärtskompatible Plattform-ID-Status für App-Regeln ergänzt: `verified`, `unverified` und ausschließlich bei explizitem Nachweis `not_applicable`, jeweils getrennt für iOS und Android und optional mit plattformspezifischer Notiz.
- Alpha-62-Regeln werden deterministisch migriert: vorhandene ID plus bisheriger Prüfstatus wird plattformspezifisch `verified`; fehlende oder bisher nicht verifizierte IDs werden `unverified`. Fehlende IDs bedeuten ausdrücklich nicht, dass keine App für die Plattform existiert.
- Regeltabelle erklärt die Plattformzustände einheitlich: grünes `✓` = ID verifiziert, amberfarbenes `?` = noch keine verifizierte ID hinterlegt, graues `—` = nachweislich nicht anwendbar. Tastatur-, Touch- und Hover-Tooltips laufen über die globale Tooltip-Schicht.
- Irreführendes allgemeines Häkchen hinter dem App-Namen entfernt; die konkrete Verifikation steht in den iOS-/Android-Spalten.
- App-Regel-Editor zeigt pro Plattform ID-Feld, Status, Erklärung und optionale Notiz; gemeinsame Quelle und Prüfdatum bleiben kompatibel erhalten.
- Schreibfehler **PFAde** im Backup-Regel-Editor zu **PFADE** korrigiert; die Backup-Erkennungslogik blieb unverändert.
- Python-Tests für Alpha-62-Migration, konservative Defaults, explizites `not_applicable`, eigene Regeln und Tombstones ergänzt; Browsertests decken Dialogzustände, Labels, alle Plattformstatus, Tooltips, Android-only-/ID-lose Regeln und die korrigierten Beschriftungen ab.
- Version auf `0.2.0-alpha.63` (`0.2.0a63`) angehoben.

## [0.2.0-alpha.62] – 2026-10-03

- Automatische Regel-Migration bei Programmupdates: mitgelieferte neue Standardregeln (App-, Datei- und Backup-Regeln) werden in bestehende lokale `crypto-rules.json` ergänzt, ohne lokale Änderungen zu überschreiben und ohne eigene Benutzerregeln zu verlieren.
- Tombstones (`deleted_default_rule_ids`) für bewusst gelöschte Standardregeln: ab Alpha 62 gelöschte Standardregeln bleiben bei späteren Updates dauerhaft entfernt; vor Alpha 62 gelöschte Regeln können einmalig wiederhergestellt werden.
- Lokales Regelschema auf Version 3 angehoben; Alpha-61-Regelbestände werden beim ersten Start automatisch und deterministisch migriert.
- Einstellungen-Dialog auf Desktop deutlich vergrößert und als echte Arbeitsfläche umgebaut: Kopfzeile, Haupttabs, Untertabs, Master-Detail-Bereich und Footer bleiben sichtbar, nur die Inhaltsbereiche scrollen.
- Master-Detail-Bereich verbessert: Liste ca. 55 %, Editor ca. 45 %, eigene Scrollbereiche, leerer Editor zeigt Hilfstext statt leerer Fläche.
- „Begriffe erklären“ ist kein Inline-`<details>` mehr, sondern öffnet einen eigenen Hilfe-Dialog; Layout wird nicht verschoben, Auswahl bleibt erhalten.
- Globale Tooltip-Schicht außerhalb scrollbarer Bereiche; Tooltips werden per `getBoundingClientRect()` positioniert, bleiben im Viewport und werden nicht durch `overflow:hidden` abgeschnitten.
- Speicherlogik visuell geklärt: Editor hat „Übernehmen“/„Abbrechen“, Footer zeigt „Regelstand Vx“ und „Ungesicherte Änderungen“ mit „Alle Änderungen speichern“.
- Erkennungsregeln-Tab von „KRYPTO-REGELN“ in „ERKENNUNGSREGELN“ umbenannt; Unterbereiche, ARIA-Labels, Tests und Dokumentation angepasst.
- Regelzähler und einfache Statistik (Gesamt/Standard/Eigen) im Footer der Erkennungsregeln sichtbar.
- Responsiver Breakpoint für Master-Detail auf ca. 1000 px angehoben.
- Browsertests erweitert: großer Desktop-Viewport, sichtbarer Footer, Hilfe-Dialog, globale Tooltips, Backup-Regeln, Speicherfluss, Tab-Name.
- Python-Tests für die neue Merge-/Migrationslogik und Tombstone-Verwaltung ergänzt.
- Versionen in Code, README und Dokumentation auf `0.2.0-alpha.62` (`0.2.0a62`) angehoben.

## [0.2.0-alpha.61] – 2026-10-03

- Skalierbare Erkennungsregeln: Obergrenze auf mindestens 2.000 App-Regeln, 500 Dateiregeln und 200 Backup-Regeln erhöht; Regeln bleiben als lokale JSON-Datei dauerhaft bearbeitbar.
- Regelmodell um Metadaten erweitert: `status` (active/legacy), `verified`, `source`, `last_verified`, `regions`, `aliases`, `former_names`, `ios_bundle_ids`, `android_package_ids`.
- Neuer Master-Detail-Editor unter **Einstellungen → Erkennungsregeln** mit Unterbereichen Krypto-Apps, Banking & Finanzen, Geräte-Backups und Dateihinweise. Suche, Filter, Sortierung, Duplizieren, Löschen, JSON-Import/Export und Tooltips integriert.
- Großer erweiterter Krypto-Masterkatalog für Europa und verbreitete internationale Apps: Wallets, Hardware-Wallet-Begleiter, Börsen/Broker, Portfolio/Steuer, Zahlungsdienste sowie chain-spezifische Wallets.
- Neuer breiter europäischer Banking-/Finanz-App-Katalog. Banking-/Finanz-Apps erzeugen bewusst neutrale Hinweise und lösen allein keinen Krypto-Hinweis aus.
- Geräte-Backup-Erkennung auf Datenträgern ohne Öffnung der Backup-Inhalte: Apple Finder/iTunes, Samsung Smart Switch, Android ADB Backup, Xiaomi, Huawei, OnePlus/Oppo/realme, Windows-Image, iCloud Drive. Ergebnisse mit Erkennungssicherheit HOCH/MITTEL/NIEDRIG.
- Backup-Hinweise in Scan-Ergebnis, `backup-hints.json`, `summary.json`, Fallbericht, PDF und Fall-ZIP integriert.
- Konservative Erkennung unbekannter Krypto-Kandidaten als niedriger Hinweis; bekannte Markenbegriffe sind davon ausgenommen, weil diese über verifizierte Regeln abgedeckt werden.
- Vollständige Rückwärtskompatibilität: bestehende lokale `crypto-rules.json` werden migriert, alte Scans und Snapshots bleiben lesbar, der Fallindex wird nicht unnötig verändert.
- Dokumentation überarbeitet: README, settings, architecture, how-it-works, test-plan, case-archive, forensic-safety, iphone-triage, android-triage, project-status, roadmap sowie neue Dokumente detection-rules.md und device-backups.md.
- Versionen in Code, README und Dokumentation auf `0.2.0-alpha.61` (`0.2.0a61`) angehoben.

## [0.2.0-alpha.60] – 2026-10-02

- Telefon-Schnellscan auf Geräteinformationen, Benutzer-App-Liste und Krypto-Klassifikation begrenzt. iPhones werden im normalen Lauf nicht mehr per AFC/`ifuse` eingebunden; Fotos, Dateien, Ordner, Dateistichworte und Größenstatistiken bleiben unberührt.
- Android-Collector ergänzt: verbreitete Hersteller werden bereits als USB-Gerät erkannt, ADB-Status und Autorisierung werden automatisch nachgeführt, sichtbare Android-Benutzer-/Arbeitsprofile werden getrennt abgefragt und geschützte, nicht sichtbare Bereiche ausdrücklich als ungeprüft ausgewiesen.
- Gemeinsame Krypto-Regeln unterstützen nun getrennte verifizierte `ios_bundle_ids` und `android_package_ids`. Erste Android-IDs für MetaMask, Trust Wallet, Exodus, Ledger Live, Bitpanda, Coinbase, Kraken und Binance stammen aus den offiziellen Store-Einträgen; es werden keine Paketkennungen geraten.
- Einheitliche Telefonansicht zeigt Krypto-Kategorien, Relevanz und Erfassungsstatus. „Kein Treffer" gilt nur für eine erfolgreich erfasste App-Liste; unvollständige oder nicht zugängliche Bereiche erzeugen keinen Negativbefund.
- Phasenlaufzeiten werden für Geräteinformationen, App-Inventar und Klassifikation gespeichert. Ein belastbarer Geschwindigkeitsvergleich folgt erst mit demselben realen iPhone; der letzte alte Lauf mit Dateizusatz dauerte rund 16,35 Sekunden.
- Debian-/Pi-Installer ergänzt `adb` und die lokale Dokumentation beschreibt Installation, Autorisierung, Herstelleranleitungen, Profile, Secure Folder/Knox, Grenzen und den noch offenen Android-Praxistest.

## [0.2.0-alpha.59] – 2026-10-02

- iPhone-Ansicht auf Krypto-Triage und direkt sichtbare relevante App-Gruppen reduziert. „Sonstige Apps“ bleibt als einzige Gruppe eingeklappt und ist durchsuchbar; Geräte- und Dateidetails bleiben sekundär.
- Die Krypto-Einschätzung zeigt eine verständliche, nicht numerische Stufe und empfiehlt bei Treffern eine Fachperson. Keine Stufe behauptet einen Vermögenswert oder schließt bei ausbleibendem Treffer Krypto aus.
- Die USB-typische Dateistatistik mit den fünf größten Dateien entfällt bei Telefonen. Die technische Dateiliste bleibt aufklappbar; ein unsichtbares iOS-Steuerzeichen im App-Namen verhindert die WhatsApp-Erkennung nicht mehr.

## [0.2.0-alpha.58] – 2026-10-01

- iPhone-Grobsichtung priorisiert die bereits erfasste App-Liste. Dateinamen sind nur ein nachgeordneter, auf 2.000 Einträge und 15 Sekunden begrenzter Zusatz; freigegebene App-Dokumentbereiche kommen vor dem großen AFC-Medienbereich dran.
- App-Listen-Vollständigkeit und Dateibereich-Vollständigkeit werden getrennt im Scan-Nachweis gespeichert und in der Telefonansicht angezeigt. Bereits gespeicherte Sichtungen bleiben unverändert und werden bei der Anzeige konservativ eingeordnet.

## [0.2.0-alpha.57] – 2026-10-01

- Telefonansicht neu gewichtet: Gerät, zugängliche Dateien, App-Kategorien und Krypto-Hinweise zuerst; Seriennummer, UDID, Zugriffsgrenzen und vollständige App-Tabelle in einem aufklappbaren Technikbereich.
- Der Krypto-Detailbereich erscheint beim Telefon nur bei Treffern. Kennzahlen beschreiben ausdrücklich nur zugängliche Bereiche; Telefonbezeichnungen ersetzen generische Datenträger-Titel.
- „Jetzt prüfen“ im Systemupdate ohne angebotenes Update kompakt zentriert.

## [0.2.0-alpha.56] – 2026-10-01

- Die Weboberfläche wird vom systemd-Dienst ausdrücklich aus dem aktiven Release-Verzeichnis geladen; ein alter `WEB_ROOT` in der lokalen Konfiguration kann nach einem Update nicht mehr die vorige Telefonansicht anzeigen.
- Der Installer trägt den Laufzeitlink auch bei einer Neuinstallation als Web-Root ein; die Erkennung möglicher iPhone-Backups auf Dateimedien ist als gesonderter Metadaten-Test vorgemerkt.

## [0.2.0-alpha.55] – 2026-10-01

- Eigene iPhone-Ergebnisansicht mit getrennt ausgewiesener Seriennummer und UDID, App-Kategorien, Erfassungsstatus und sekundär aufklappbarer Dateistatistik. Fehlende Listen/Bereiche bleiben ausdrücklich unvollständig.
- Gemeinsame, versionierte Krypto-Regeln für App-Metadaten und Dateinamen auf iPhone, USB und anderen indexierten Medien. Neue Einstellungsregisterkarte zum Bearbeiten, Importieren und Exportieren; jeder Scan speichert Regel-Snapshot und konkrete Treffergründe.
- Messenger, Cloud und Banking sind neutrale Kategorien; sie erscheinen nicht als Krypto-Hinweis. Die gebündelte Startliste verwendet exakte App-Namen, keine unbestätigten Bundle-IDs. Dateitreffer bleiben Metadatenhinweise, ohne Inhalte zu lesen.
- Android und andere Telefone sind noch nicht implementiert; die geplanten Grenzen stehen in der Roadmap. Automatische Python- und Browserprüfungen erweitert, iPhone-Praxistest weiterhin offen.

## [0.2.0-alpha.54] – 2026-09-30

- Erste integrierte iPhone-Grobsichtung über reguläre Apple-USB-Dienste: Geräte-/iOS-/Kopplungsmetadaten, Benutzer-App-Metadaten und nur lesend zugängliche AFC-/File-Sharing-Bereiche.
- Lokale, dauerhaft anpassbare iPhone-Regeln kategorisieren Wallet-/Krypto-, Börsen-, Messenger-, Cloud- und Banking-Apps sowie metadatenbasierte Dateihinweise. Hinweise werden ausdrücklich nicht als Nachweis von Inhalten oder Vermögenswerten bewertet.
- Gesperrte Geräte, fehlendes Vertrauen, unvollständige App-Listen, unzugängliche Bereiche und erreichte Grenzen bleiben als konkrete Teilfehler sichtbar; sie werden nicht in „keine Treffer“ umgedeutet.
- iPhone-Ergebnisse verwenden dieselbe Sichtungsnummer, Fallakte, Explorer-, Treffer-, Entscheidungs- und Exportlogik wie vorhandene Medien. Technische App-/Bundle-ID-/Bereichsdetails sind in der Ergebnisansicht nachvollziehbar.
- Pi-Installer ergänzt `usbmuxd`, `libimobiledevice-utils`, `ideviceinstaller` und `ifuse`. Simulierte Tests prüfen Kopplungszustände, Plist-/Regelauswertung und eine Inhaltszugriffe ausschließende, begrenzte Metadateninventarisierung.

## [0.2.0-alpha.53] – 2026-09-12

- Die Online-Updateprüfung vergleicht eine freigegebene Version nun mit der tatsächlich installierten Paketversion und nicht nur mit dem exakten Git-Tag des Checkouts.
- Eine Neuinstallation vom aktuellen `main`-Stand bietet deshalb nicht mehr dieselbe Alpha-Version erneut zur Installation an, wenn nach dem Release lediglich weitere Commits hinzugekommen sind.
- Eine ältere freigegebene Version wird ebenfalls nicht mehr als Update angeboten oder installiert. Nicht vergleichbare Versionsangaben führen sicher zu einem Fehler statt zu einer unklaren Installation.
- 137 Python-Tests und 31 isolierte Browserprüfungen erfolgreich.

## [0.2.0-alpha.52] – 2026-09-10

- Werden vollständig gesichtete Medien ohne Entscheidung abgezogen, fasst eine einzige Entscheidungszentrale alle offenen Sichtungen zusammen. Modell, vollständige Seriennummer, Kapazität, Datei- und Trefferzahl bleiben direkt vergleichbar; mehrere Dialoge werden nicht gestapelt.
- Eine Sichtung lässt sich aus der Entscheidungszentrale öffnen. Nach Rückkehr über TRIAGE//BOX oder nach gespeicherter Entscheidung erscheint die verbleibende Warteschlange erneut. `SPÄTER` schließt sie bewusst; ein dauerhafter Hinweis im Dashboard erhält die offenen Entscheidungen sichtbar.
- Nur eine bestätigte erfolgreiche Geräteerkennung löst die Abzugserkennung aus. Ein Geräteabruf- oder Verbindungsfehler wird nicht fälschlich als Entfernen aller Medien gewertet.
- Die Updateansicht wird nach dem notwendigen Neuladen bereits vor dem ersten Statusabruf geöffnet und flackert deshalb nicht kurz zum Dashboard zurück. Ein erfolgreicher Abschluss erscheint zusätzlich als klarer, zurückhaltender Erfolgsstatus im geöffneten Fenster.
- 133 Python-Tests und 31 isolierte Browserprüfungen erfolgreich.

## [0.2.0-alpha.51] – 2026-09-10

- `SYSTEM & UPDATES` ist vollständig in die dritte Registerkarte der Einstellungen integriert; der unnötige zweite Öffnungsschritt entfällt.
- Das Einstellungsfenster behält beim Wechsel zwischen Stichwortprofilen, Dateitypen und Updates dieselbe Größe und scrollt seinen jeweiligen Inhalt kontrolliert.
- Die Updateansicht bleibt während Prüfung oder Installation gesperrt sichtbar und wird nach einem Dienstneustart direkt in der richtigen Registerkarte wiederhergestellt.
- Das nur im Warnfall sichtbare Stromsymbol verwendet einen Hinweis-Cursor und kann nicht mehr versehentlich wie Text markiert werden.
- 133 Python-Tests und 30 isolierte Browserprüfungen erfolgreich.

## [0.2.0-alpha.50] – 2026-09-10

- Versionsanzeige aus der Statusleiste direkt neben die TRIAGE//BOX-Marke verschoben; der Update-Einstieg liegt als dritter verständlicher Bereich neben Stichwortprofilen und Dateitypen in den Einstellungen.
- Das unklare Kürzel `CFG` im Einstellungsfenster wurde durch ein Zahnrad ersetzt. In der Statusleiste stehen Stromwarnung, Einstellungen und Power geordnet nebeneinander; der Blitz bleibt ganz links und erscheint nur im Warnfall.
- Geräteerkennungsfehler werden in der leeren Dashboardfläche kurz und handlungsorientiert angezeigt.
- Updatefenster bleibt während einer Aktion gesperrt offen, zeigt eine sichtbare Phasen-/Fortschrittsanzeige und öffnet sich nach dem notwendigen Dienstneustart automatisch wieder.
- 133 Python-Tests und 30 isolierte Browserprüfungen erfolgreich.

## [0.2.0-alpha.49] – 2026-09-10

- Erfolgreiche Offline-Installation löscht eine zuvor angezeigte Fehlermeldung zuverlässig, statt den alten Text unter dem Dateifeld stehen zu lassen.
- Update, Einstellungen und Power sind als drei gleich große, kompakte Symbolschaltflächen in einer gemeinsamen Gruppe angeordnet; die Version bleibt daneben sichtbar.
- Die Stromanzeige ist kein zweiter Systemknopf mehr: Der Blitz erscheint ausschließlich bei aktueller oder seit dem Boot gespeicherter Unterspannung/Drosselung, rot beziehungsweise amber und mit erklärendem Tooltip.
- Das Power-Fenster enthält nur noch Neustart und Herunterfahren samt Arbeitssperre und zweiter Bestätigung.
- 133 Python-Tests und 29 isolierte Browserprüfungen erfolgreich.

## [0.2.0-alpha.48] – 2026-09-10

- Der neue Offline-Build-Selbsttest verwendet den tatsächlichen Releasepfad statt des aktuellen Prozessordners. Der Alpha-47-Test scheiterte unter systemd fälschlich, weil dessen Arbeitsverzeichnis `/` ist.
- Der vollständige Alpha-45→Alpha-48-Paketweg wird zusätzlich mit Arbeitsverzeichnis `/` ausgeführt, bevor das Paket freigegeben wird.

## [0.2.0-alpha.47] – 2026-09-10

- Erster praktischer Alpha-45→Alpha-46-Offlineversuch ausgewertet: Signaturprüfung und Staging funktionierten, die getrennte Installation scheiterte jedoch reproduzierbar, weil die kopierte virtuelle Umgebung kein `setuptools` enthielt.
- Ein eng begrenztes, standardbibliotheksbasiertes PEP-517/660-Build-Backend liegt nun signiert im Release. Damit kann Alpha 45 die nächste Version ohne Internet und ohne nachzuladendes Build-Paket installieren.
- Das lokale Backend ist jetzt Pflichtbestandteil jedes `.tbu`; der Abhängigkeits-Fingerprint bleibt gegenüber Alpha 45 unverändert.
- 133 Python-Tests und 28 isolierte Browserprüfungen erfolgreich; zusätzlich wurde der vollständige Offline-Pip-/Selbsttestpfad ohne installiertes `setuptools` reproduziert.

## [0.2.0-alpha.46] – 2026-09-10

- Kompakte Blitzanzeige in der Systemleiste unterscheidet `STROM OK`, aktuell aktive Unterspannung/Drosselung, seit dem Boot aufgetretene Ereignisse und einen unbekannten Status. Zustandsänderungen werden im Systemjournal protokolliert.
- Eigenes Systemfenster zeigt aktuellen und seit dem Systemstart gespeicherten Raspberry-Pi-Stromstatus. Ein Klick auf Blitz oder Power-Symbol öffnet dieselbe übersichtliche Ansicht.
- Neustart und Herunterfahren benötigen Auswahl und ausdrückliche zweite Bestätigung. Die Ausführung wird um drei Sekunden verzögert, damit die Browserantwort sichtbar ankommt.
- Fall, Scan, Update und bereits angeforderte Systemaktion sperren Neustart und Herunterfahren zusätzlich serverseitig. Die API akzeptiert ausschließlich `reboot` oder `poweroff` und startet dafür eine kurzlebige systemd-Aktion.
- 132 Python-Tests und 28 isolierte Browserprüfungen erfolgreich; Statusbits, fehlendes Pi-Werkzeug, serverseitige Sperren, Befehlsbegrenzung, Bestätigung und schmale Darstellung sind abgedeckt.

## [0.2.0-alpha.45] – 2026-09-10

- Signierte `.tbu`-Pakete lassen sich ohne Internetzugang über den TRIAGEBOX-Hotspot hochladen und bewusst installieren; Uploadfortschritt und anschließender Prüfstatus erscheinen im bestehenden Systemfenster.
- Der Pi prüft SSH-Signatur, Versionssprung, vollständiges Dateimanifest, Größen und SHA-256 jedes Eintrags. Unsichere Pfade, Symlinks, Zusatzdateien, manipulierte Pakete und Downgrades werden vor der Aktivierung abgelehnt.
- Offline-Releases übernehmen die vorhandene Python-Umgebung und werden bei geänderten Laufzeit-/Build-/Testabhängigkeiten bewusst abgelehnt. Kandidat und vollständige Python-Tests bleiben vom aktiven Release getrennt.
- Gemeinsame Installationssperre verhindert neue Fall- und Scanstarts während Upload und Installation, auch aus anderen Browserfenstern. Online-Updates können nach einem Offline-Release weiterhin den ursprünglichen Git-Checkout verwenden.
- Öffentlicher Freigabeschlüssel wird mit Installer und Release gepflegt; der private Signaturschlüssel bleibt ausschließlich auf dem Freigaberechner. Nginx und Backend begrenzen Uploads auf standardmäßig 256 MB.
- 123 Python-Tests und 27 isolierte Browserprüfungen erfolgreich; manipulierte Pakete, Versions-/Abhängigkeitsgrenzen, Uploadfehler und die sichtbare Offline-Installation sind abgedeckt.

## [0.2.0-alpha.44] – 2026-09-10

- Eigener Einstellungen-Bereich außerhalb des Fallfensters mit „Stichwortprofile“ und „Dateitypen“. Profile bearbeiten, erstellen und duplizieren; im Fallfenster bleibt die Einsatz-Auswahl.
- Erweiterter Standardkatalog für Kamera-, Office-, Audio-/Video-, Archiv-, Image- und Systemformate. `.raw` und `.key` neutral als mehrdeutig, `.bak` als Sicherungskopie eingeordnet. Kategorien bleiben Hinweise aus Endungen.
- Dateitypen durchsuchbar und bearbeitbar: Kategorien ergänzen/entfernen, Endungen verschieben, Standard als Entwurf laden. Doppelte Endungen, ungültige Kataloge und veraltete parallele Speicheranfragen werden abgelehnt.
- Jeder neue Scan übernimmt einen Katalog-Snapshot für äußere Dateien und Archiv-Inneneinträge; vollständiger Katalog, Version und SHA-256 werden mitgespeichert. Laufende Scans und historische Ergebnisse behalten ihren Stand.
- Eigene Einstellungen und Profile liegen dauerhaft außerhalb der Release-Checkouts. Profilübernahme ohne Überschreiben lokaler Kopien, atomare Speicherung und Migrationsschritt im neuen Updater. Der erste Start übernimmt zusätzlich Profile aus dem neuesten bisherigen Release, auch wenn noch der alte Updater den Wechsel ausgeführt hat.
- Vorhandene Profilnamen mit Schrägstrich sind speicherbar. Backend- und Browserprüfungen decken Katalogfehler, paralleles Speichern, Migration, unveränderte Historie, Dialogwechsel und schmale Ansichten ab.

## Dokumentationsabgleich – 2026-09-06

Anwendung unverändert: `v0.2.0-alpha.43`. Keine neue Programmversion und keine Änderung an Scans, Fallakten oder Pi-Konfiguration.

- Projektstand mit getrennten Angaben zu Implementierung, automatisierten Prüfungen, Pi-Beobachtungen und ausstehender Abnahme ergänzt.
- Roadmap auf vollständigen Probeeinsatz, Störungstests, Wiederherstellung und einfachen Zugriffsschutz ausgerichtet; ausführlichen Ablauf mit Abnahmekriterien im Testplan ergänzt.
- Installation, Netzwerk, Konfiguration, Bedienung und Ablage mit dem aktuellen Code abgeglichen. Browser-Neuladen übernimmt die serverseitige Fallsitzung; eigener Audit-Eintrag für Fallende fehlt noch.
- Grenzen des Updates, Profil-Erhalt und fehlenden Papierkorb-Rückimport ausdrücklich dokumentiert. Atomarer Codewechsel bedeutet keinen vollständigen Rollback; ZIP-Export ersetzt keine konsistente Sicherung des Fallindexes.
- Fehlende serverseitige Löschsperre für aktive Fälle/Scans und flüchtige Gerätequarantäne als offene Aufgaben aufgenommen, ohne in diesem Dokumentationsschritt Programmverhalten zu ändern.
- Pi 3B+ und Router-LAN/Hotspot als vorhandenen Testbetrieb beschrieben; direkte Ethernet-Verbindung ohne Router, Zugriffsschutz, verschlüsselte Ablage und Hardwareabnahme bleiben offen.

## [0.2.0-alpha.43] – 2026-09-06

- Aktiver Fall lässt sich direkt im Systemupdate-Fenster beenden. Das Fenster bleibt geöffnet; die Installation wird nach bestätigtem Fallende separat freigegeben. Während eines Scans oder des Fallwechsels bleiben die Aktionen gesperrt.
- Fehlgeschlagenes Fallende gibt die Installation nicht vorzeitig frei; der Gerätestatus wird erneut abgefragt. 23 Browserprüfungen erfolgreich, einschließlich Erfolg, Fehler, laufender Scans und verzögerter Antworten.
- PDF-/Office-Verschlüsselungserkennung bleibt eine zurückgestellte Idee; Laufzeitmessung vor einer möglichen Umsetzung vorgesehen.

## [0.2.0-alpha.42] – 2026-09-06

- Sichtbares Label „ARCHIVE“ über den Verschlüsselungszählern ergänzt. Die Zähler beziehen sich ausschließlich auf Archive; eine allgemeine Verschlüsselungserkennung für PDFs, Office-Dokumente oder andere Dateitypen ist bisher nicht implementiert.

## [0.2.0-alpha.41] – 2026-09-03

### Geändert

- Archivstatus als kompakte, anklickbare Zeile unter den Dateitypen: „4 verschlüsselt“ und „2 ungeprüft“ filtern direkt die entsprechenden Archivdateien. Aktive Auswahl ist erkennbar; erneuter Klick oder „Filter aufheben“ führt zurück zum Explorer. Zähler mit null Treffern sind deaktiviert.
- Explorer und Suchergebnisse kennzeichnen verschlüsselte Archive dezent in Amber und ungeprüfte Archive neutral/gepunktet, jeweils mit Klartext. Lesbare, unverschlüsselte Archive erhalten kein Entwarnungssignal.
- Zähler, Filter und Kennzeichnung verwenden dieselbe konservative Einstufung aus dem gespeicherten Archivindex. Verschachtelte Archivnamen zählen nicht zu diesen Statusfiltern; unbekannte oder unvollständige Prüfungen gelten nicht als unverschlüsselt. Keine zusätzliche Medienprüfung, Extraktion oder Änderung von Fallprotokollen.

### Validierung

- 98 Python-Tests und 21 isolierte Browser-Tests erfolgreich: Trefferzahlen, unbekannte Alt-/nicht unterstützte Archive, Partitionszuordnung, Pagination, aufklappbare Filtertreffer, Filterreset, verspätete Antworten und unveränderte Fallunterlagen.
- Kompakte Darstellung bei 1440 und 800 Pixeln sowie Explorer-/Listenkennzeichnungen visuell mit synthetischen Beispielen geprüft.

## [0.2.0-alpha.40] – 2026-09-03

### Geändert

- Archivstatus mit größeren Zahlen in einem eigenen, dezenten Bereich unter der Dateitypenliste; Dateianzahlen und Balken bleiben durchgehend ausgerichtet.
- Größte Dateien mit fester Größenspalte links, Dateiname und Ordner daneben. Lange Namen werden abgekürzt, ohne die Größe aus dem sichtbaren Bereich zu verschieben.
- Dateinamen sind per Maus und Tastatur auswählbar: Der Klick zeigt exakt den gespeicherten Metadateneintrag im unteren Verzeichnis, ohne Nutzdateien zu öffnen oder erneut auf das Medium zuzugreifen. „Filter aufheben“ stellt den Explorer wieder her.

### Validierung

- 91 Python-Tests und 18 isolierte Browser-Tests erfolgreich. Zusätzlich Darstellung mit vorhandenen Scanergebnissen auf 1440 und 800 Pixeln geprüft; automatische Layoutprüfungen auch bei 470 Pixeln.
- Exakte Pfadauswahl mit Umlauten, Sonderzeichen und ähnlich benannten Dateien getestet; Navigation verändert keine Fallprotokolle.

## [0.2.0-alpha.39] – 2026-09-02

### Behoben

- Explorer und Suchergebnisse bleiben an die ausgewählte Sichtung gebunden. Verspätete Antworten nach Medien-, Filter- oder Dashboardwechsel werden verworfen; alte Dateiverzeichnisse und Entscheidungsantworten erscheinen nicht in einer anderen Medienansicht.
- Der Verzeichnisbaum wird nach einem Medienwechsel auch nach vorheriger Filterung wieder sichtbar. Archiv-Unterordner und weitere Archivseiten sind sowohl im Explorer als auch in gefilterten Listen bedienbar; fehlgeschlagene Abrufe lassen sich erneut öffnen.
- Dashboard und tabellarisches Fallprotokoll sortieren Sichtungsnummern numerisch aufsteigend, innerhalb der bestehenden Online-/Offline-Gruppen. Gespeicherte Nummern und Entscheidungen bleiben unverändert.
- „Status aktualisieren“ wechselt nicht mehr ungewollt zur zuletzt gespeicherten Sichtung. Suchfeld und Filteraktionen umbrechen bei schmalen Explorer-Panels, statt das Suchfeld zusammenzudrücken.
- Gefilterte Listen zählen ausdrücklich `FUNDSTELLEN` und unterscheiden `AUF DEM MEDIUM` von `IM ZIP`/`IM ISO` usw. Verschachtelte Archive werden als nicht weiter geöffnet gekennzeichnet; die äußeren Dateizahlen bleiben unverändert.
- Dashboard-Geräteerkennung mit eigenem Zwei-Sekunden-Zeitlimit, nicht wartenden parallelen Abfragen und zehn Sekunden Pause nach einem Fehler; manuelles Aktualisieren berücksichtigt dieselbe Pause.
- Ein Gerätefehler lässt Fallstatus und Updateinformationen weiter ausliefern, sofern der Systemdatenträger erreichbar bleibt. Veraltete Geräteinformationen werden als unbekannter Verbindungsstatus angezeigt; Medienaktionen pausieren bis zur erfolgreichen Erkennung.
- Gerätequarantänen bleiben bei fehlgeschlagener Erkennung erhalten. Auto-Scan für geeignete USB- und CD/DVD-Medien bleibt vorgesehen.
- Neue Erkennungsgrenzen in Installationsvorlage und deutscher Konfigurationsdokumentation beschrieben; bestehende lokale Konfigurationen bleiben erhalten.

### Validierung

- 15 netzwerkisolierte Browser-Regressionsprüfungen erfolgreich: Medienwechsel, A–B–A-Rennen, späte Detail-/Such-/Entscheidungsantworten, Statusaktualisierung, Filterreset, Archiv-Unterordner, Pagination, Fehlerwiederholung, Fundortkennzeichnung, schmale Panels und natürliche Sortierung. Keine Scans oder echten Falländerungen durch die Tests. Zusätzlich mit vorhandenen Scanergebnissen rein lesend im Browser geprüft.
- 88 automatisierte Python-Tests erfolgreich; zusätzlich JavaScript-Syntax und Scanfreigabe bei Gerätefehler/Wiederanlauf geprüft. Der reale CD-Test bleibt bis zur verfügbaren separaten Laufwerksstromversorgung offen.

## [0.2.0-alpha.38] – 2026-09-02

### Geändert

- Bootstrap-Release, damit eine bereits aktive Alpha 37 die neue persistente Journal-Konfiguration über den bewussten Updater tatsächlich auf das Pi-System ausrollt.

### Tests

- 78 automatisierte Tests erfolgreich.

## [0.2.0-alpha.37] – 2026-09-02

### Hinzugefügt

- persistentes, komprimiertes Systemjournal für Kernel-, USB- und Dienstdiagnosen über Neustarts hinweg; auf 64 MB und 14 Tage begrenzt.

### Sicherheit

- Installer und bewusster Web-Updater richten die Diagnosekonfiguration automatisch ein und schreiben flüchtige Meldungen auf persistenten Speicher aus.
- die dokumentierten Hardwaregrenzen des Pi 3B+ umfassen nun ausdrücklich die fehlende Trennung zwischen USB-System-SSD und zu prüfenden USB-Medien.

### Tests

- 78 automatisierte Tests erfolgreich, einschließlich Installations- und Updaterprüfung der begrenzten persistenten Journal-Konfiguration.

## [0.2.0-alpha.36] – 2026-09-02

### Hinzugefügt

- realistischer USB-Volltestsatz mit 3.835 Dateien und rund 12 GiB logischer Größe; enthalten sind ausgeprägte Kategorieverteilungen, reguläre versteckte Dateien, 173 Referenz-Stichworttreffer und Dateien bis 4,5 GiB.
- USB-Zielgröße des Testmedien-Generators ist mit `--usb-size-gib` ab 12 GiB einstellbar.

### Geändert

- große synthetische Dateien werden lokal platzsparend angelegt und beim Kopieren auf exFAT vollständig geschrieben; Prüfsummen werden speicherschonend blockweise berechnet.

### Tests

- 77 automatisierte Tests erfolgreich; der neue USB-Bestand wurde zusätzlich mit der echten Inventar-, Stichwort- und Containerlogik geprüft: 3.835 Dateien, 11 erkannte Container und 45 indexierte Container-Einträge in rund 0,3 Sekunden auf dem Entwicklungs-Mac.

## [0.2.0-alpha.35] – 2026-09-02

### Hinzugefügt

- reproduzierbarer CD-R-Volltestsatz mit 610 Dateien, 22 Ordnern, deutlichen Kategorieverteilungen und mehreren 8 bis 120 MiB großen Dateien; das fertige ISO ist mit 621,4 MiB für einen normalen 700-MB-Rohling ausgelegt.
- sichtbarer Befehl `CD/DVD AUSWERFEN` direkt an externen optischen Laufwerken, auch ohne aktiven Fall und bei leerer Schublade.

### Sicherheit

- der Software-Auswurf bleibt während eines Scans, bei Fehlerquarantäne oder bei einem noch gemounteten Medium gesperrt; die bisherigen Schutzprüfungen für USB-Datenträger bleiben unverändert.
- die Testmedien enthalten echte offene, verschlüsselte, verschachtelte, beschädigte und unvollständige ZIP-/7Z-/RAR-/ISO-Fälle, aber ausschließlich harmlose synthetische Daten.

### Tests

- 77 automatisierte Tests erfolgreich; das 621,4-MiB-CD-Abbild, alle SHA-256-Prüflisten und die erwartete Archivstatistik wurden zusätzlich mit der echten Containerlogik validiert.

## [0.2.0-alpha.34] – 2026-09-02

### Geändert

- redundante Kennzeichnung `NUR GESICHTET` aus Medienkacheln ohne Beweismittelnummer entfernt; der konkrete Entscheidungsstatus bleibt allein sichtbar.
- Modusangabe von `FAST/RO · NUR LESEN` auf das eindeutige `FAST · NUR LESEN` verkürzt.
- reproduzierbarer macOS-Generator für kleine realistische USB- und CD-R-Testmedien mit echten offenen, verschlüsselten, verschachtelten, beschädigten und unvollständigen Archiven ergänzt.

### Behoben

- hybride macOS-ISO-Images verwenden bevorzugt ihre lesbaren Joliet-Namen, wenn zugleich unvollständige Rock-Ridge-Metadaten vorhanden sind.
- ein fehlerhafter ISO-Verzeichniseintrag kann nicht mehr den gesamten Containerindex eines Mediums abbrechen.

### Tests

- 76 automatisierte Tests erfolgreich; erzeugte USB- und CD-Testdaten wurden zusätzlich mit der echten Containerlogik und SHA-256-Prüflisten validiert.

## [0.2.0-alpha.33] – 2026-09-02

### Geändert

- lange Entscheidungskennzeichnungen in den Medienkacheln werden vollständig und ohne Abschneiden in einer eigenen Zeile dargestellt.
- Archiv-Verschlüsselungsstatus steht als lesbare, ausgerichtete Zusatzzeile unter der Archivkategorie statt als gequetschter Kleinsttext im Kategorienamen.
- der Nachweisdialog zeigt gespeicherte Datenträger-Metadaten wie Modell, Seriennummer, Kapazität, Medientyp, Gerätepfad und den beim Scan verifizierten Schreibschutz.

### Dokumentation

- Erfassung normaler versteckter aktiver Dateien sowie die bewusste Abgrenzung zu gelöschten, internen oder unlesbaren Dateisystemeinträgen ausdrücklich dokumentiert.

### Tests

- 75 automatisierte Tests erfolgreich, einschließlich versteckter Dateien und gespeicherter Gerätemetadaten.

## [0.2.0-alpha.32] – 2026-09-02

### Behoben

- aktiver Fall wird nach einem Browser-Neuladen aus dem maßgeblichen Gerätestatus vollständig in Fallnummer, Bearbeiter, Fallakte und Bedienfreigaben übernommen.
- ein in einem anderen Browserfenster beendeter Fall sperrt auch die lokale Ansicht automatisch.
- Updatebutton zeigt bei einer fachlichen Sperre keinen irreführenden Wartecursor mehr; der Wartecursor erscheint nur während einer tatsächlich laufenden Prüfung oder Installation.

### Sicherheit

- Fallanzeige und serverseitige Update-Sperre können nicht mehr unbemerkt unterschiedliche Sitzungszustände darstellen.

## [0.2.0-alpha.31] – 2026-09-02

### Geändert

- Entscheidungsworkflow auf die eindeutigen Zustände `SICHERN` und `NICHT SICHERN` reduziert; Nicht-Sicherung verlangt weiterhin eine strukturierte Begründung.
- historischer Status „Weitere Prüfung“ bleibt in bestehenden Akten lesbar, kann aber nicht mehr neu gespeichert werden.
- doppelte Fallnummer und Bearbeiterangabe aus der Fallsteuerungsleiste entfernt; die große Kopfanzeige ist nun die einzige primäre Fallanzeige.
- zentrale Bedien-, Geräte-, Status- und Modalbeschriftungen für Laptop- und Kleinbildschirme vergrößert.
- Systemschaltfläche zeigt die installierte Version direkt und blendet nur relevante Updatezustände zusätzlich ein.
- sichtbare Uhr von UTC auf die lokale Browserzeit umgestellt; Audit- und Nachweiszeitstempel bleiben unverändert in UTC.

### Tests

- 73 automatisierte Tests erfolgreich, einschließlich serverseitiger Ablehnung des historischen Entscheidungsstatus und Prüfung auf genau zwei Entscheidungsbuttons.

## [0.2.0-alpha.30] – 2026-09-02

### Behoben

- die installierte Version bleibt im Systemdialog sichtbar, auch wenn eine fehlgeschlagene Update-Aktion keinen Versionswert in ihre Statusdatei geschrieben hat.
- ein Fehler der Update-Prüfung wird im Kopf ausdrücklich als `UPDATE-FEHLER` bezeichnet und nicht mehr als allgemeiner Systemfehler.

### Tests

- 71 automatisierte Tests erfolgreich, einschließlich Versions-Fallback bei unvollständigen Fehlerstatusdaten.

## [0.2.0-alpha.29] – 2026-09-02

### Behoben

- der sichere Updater akzeptiert nun sowohl normale Git-Checkouts als auch die von ihm selbst erzeugten verknüpften Git-Worktrees.
- ein installierter Release wird nicht mehr fälschlich mit `AKTUELLE INSTALLATION IST KEIN GIT-CHECKOUT` abgewiesen.

### Tests

- 70 automatisierte Tests erfolgreich, einschließlich Prüfung auf Unterstützung verknüpfter Git-Worktrees.

## [0.2.0-alpha.28] – 2026-09-02

### Behoben

- erneutes manuelles Ausführen des Installers schaltet den Laufzeit-Symlink nun auf den tatsächlich geprüften Checkout; ein alter atomarer Release bleibt nicht irrtümlich aktiv.
- `triagebox.local` fällt im privaten LAN nicht mehr auf einen von nginx abgewiesenen globalen IPv6-Zugang, sondern verwendet den vorgesehenen IPv4-Zugang.

### Tests

- 69 automatisierte Tests erfolgreich, einschließlich Laufzeit-Symlink und IPv4-only-Reverse-Proxy.

## [0.2.0-alpha.27] – 2026-09-02

### Behoben

- Update-Prüfung zeigt während des asynchronen Systemdienststarts nicht mehr kurz den veralteten vorherigen Status.
- Update-Installation bleibt sichtbar in Bearbeitung, wartet einen vorübergehenden Neustart des Webdienstes ab und lädt die Oberfläche nach Erfolg neu.
- Blockierende Fälle oder Scans werden direkt und konkret im Systemdialog angezeigt, statt nur im allgemeinen Bestätigungstext erwähnt zu werden.

### Geändert

- Oberfläche fragt den tatsächlichen systemd-Arbeitsstatus bis zum Ergebnis ab; die Prüfung hat 30 Sekunden, die getestete Installation höchstens 15 Minuten Zeit.
- Installationsbestätigung beschreibt nur noch den tatsächlichen Dienstneustart; Voraussetzungen werden vor dem Dialog geprüft.

### Tests

- 68 automatisierte Tests erfolgreich, einschließlich Statusermittlung der getrennten Update-Dienste.

## [0.2.0-alpha.26] – 2026-09-02

### Behoben

- zweite veraltete `/dev/sda`-Sperre im eigentlichen Scanner entfernt; ein ungemounteter Sichtungsstick auf `/dev/sda` kann nun gescannt werden.
- eingehängte Systemdatenträger bleiben unabhängig vom Linux-Gerätenamen weiterhin zwingend gesperrt.
- konkreter Scanfehler bleibt direkt in der Medienkachel sichtbar, statt nur als allgemeiner Kopfstatus zu erscheinen.

### Geändert

- System- und Update-Funktionen aus der engen weißen Statusleiste in einen eigenen kompakten Dialog verschoben.
- aktueller Stand wird eindeutig als `KEIN UPDATE VERFÜGBAR` dargestellt.
- portfreie Oberfläche ist zusätzlich über private Ethernet-/WLAN-Netze erreichbar; der Python-Dienst bleibt ausschließlich an `127.0.0.1` gebunden.
- der Release-Updater übernimmt künftig geprüfte nginx- und systemd-Vorlagen einer neuen Version.

## [0.2.0-alpha.25] – 2026-09-02

### Behoben

- Systemdatenträger wird anhand des tatsächlich eingehängten Root-Dateisystems ausgeschlossen, nicht mehr anhand des instabilen Gerätenamens `/dev/sda`.
- USB-Datenträger bleiben dadurch auch nach einer beim Neustart geänderten Linux-Gerätereihenfolge sichtbar.
- Update-Skript wird ausführbar ausgeliefert, damit Prüfung und Statusanzeige tatsächlich starten.

### Tests

- vertauschte Gerätenamen von System-SSD und Sichtungsstick reproduziert und abgesichert.
- ausführbares Update-Skript als Installationsvoraussetzung abgesichert.

## [0.2.0-alpha.24] – 2026-09-01

### Hinzugefügt

- portfreie Pi-Adresse `http://triagebox.local/` über einen lokalen nginx-Reverse-Proxy; der Python-Dienst bleibt auf `127.0.0.1:8787`.
- tägliche reine Prüfung auf freigegebene Git-Release-Tags, zusätzlich fünf Minuten nach dem Start.
- Dashboard-Aktionen „Update prüfen“ und „Update installieren“.
- getrennte Update-Vorbereitung mit Testlauf, atomarem Versionswechsel und automatischer Rückkehr zur Vorversion, falls der neue Webdienst nicht startet.

### Sicherheit

- der Reverse-Proxy akzeptiert ausschließlich lokale Zugriffe sowie Geräte aus dem privaten `10.42.0.0/24`-Hotspot.
- die Update-Installation wird serverseitig abgewiesen, solange ein Fall aktiv ist oder ein Scan läuft.
- die zeitgesteuerte Prüfung installiert niemals selbstständig eine neue Version.

## [0.2.0-alpha.23] – 2026-08-30

### Geändert

- sichtbaren Begriff „Auftrag“ durch den fachlich eindeutigen Begriff „Fall“ ersetzt.
- Einstieg als „Fall anlegen / öffnen“ links vor Fallstatus und Suchprofilen angeordnet.
- Button wechselt bei aktiver Sitzung zu „Fall verwalten“ und wird optisch zurückgenommen.
- Falldialog als „Fall anlegen oder öffnen“ eindeutig beschriftet.

## [0.2.0-alpha.22] – 2026-08-30

### Geändert

- Archive lassen sich nun auch direkt in der nach Dateityp gefilterten Tabelle aufklappen.
- redundante ZIP-/7Z-/RAR-Formatplakette neben dem bereits eindeutigen Dateinamen entfernt.

### Tests

- API-Metadaten für aufklappbare Container in gefilterten Ergebnissen abgesichert.

## [0.2.0-alpha.21] – 2026-08-30

### Hinzugefügt

- begrenzte Verzeichnisauflistung für 7Z- und RAR-Archive über Debians `7zip`
- eigene sichtbare Zustände für verschlüsselte Archivköpfe, fehlende Teilvolumes und fehlendes Werkzeug
- konservative Verschlüsselungsstatistik über ZIP, 7Z und RAR
- automatische Installation des benötigten `7zip`-Systempakets

### Sicherheit

- ausschließlich Listenmodus ohne Extraktion, Dekompression oder rekursive Öffnung
- geschlossene Standardeingabe und damit keine interaktiven Passwortversuche
- bestehendes gemeinsames Zeit- und Mengenbudget gilt unverändert auch für 7Z und RAR

## [0.2.0-alpha.20] – 2026-08-30

### Hinzugefügt

- kompakte Verschlüsselungsangabe direkt unter der Kategorie `ARCHIVE`
- konservative Aufteilung in `VERSCHLÜSSELT`, nachweislich nicht verschlüsselt und `UNGEPRÜFT`
- sichtbare Verschlüsselungskennzeichnung am aufklappbaren ZIP-Container

### Sicherheit

- nicht unterstützte, beschädigte oder wegen eines Limits nur teilweise gelesene Archive werden niemals als unverschlüsselt angenommen
- keine Passwortversuche, Entschlüsselung oder zusätzliche Rekursion

## [0.2.0-alpha.19] – 2026-08-30

### Hinzugefügt

- begrenzter, nicht extrahierender Verzeichnisindex für ZIP-Dateien und ISO-Images
- aufklappbare ZIP-/ISO-Container im vorhandenen Datei-Explorer
- freie Pfad- und Stichwortsuche über katalogisierte interne Dateinamen
- sichtbare Zustände für beschädigte beziehungsweise wegen Limits unvollständige Container

### Sicherheit

- gemeinsames Standard-Zeitbudget von drei Sekunden und Mengenlimits je Medium
- keine Dekompression, keine Extraktion und keine rekursive Öffnung verschachtelter Archive
- äußere Datei-/Ordnerzahlen und Datenvolumen bleiben von virtuellen Containerpfaden unberührt

## [0.2.0-alpha.18] – 2026-08-28

### Hinzugefügt

- Raspberry-Pi-Bootstrap für den Ein-Befehl-Ablauf bei kurzzeitig öffentlichem Repository
- wiederholbare Installation beziehungsweise Aktualisierung unter `/opt/triagebox`
- Schutz vor Überschreiben lokaler Codeänderungen im Bootstrap

### Geändert

- Pi-Installation im Einstieg priorisiert und internen Mac-/VM-Aufbau aus den Bedienunterlagen herausgelöst
- Entwicklungsaufbau und frühere VM-Validierung als interne, weiterhin reproduzierbare Nachweise eingeordnet
- Installationsbesitz am tatsächlichen Eigentümer des Projektordners ausgerichtet

## [0.2.0-alpha.17] – 2026-08-28

### Hinzugefügt

- opt-in Raspberry-Pi-Installation über `install_debian.sh --pi`
- getrennte, root-geschützte Hotspot-Konfiguration unter `/etc/forensic-triage/pi-network.env`
- vorbereiteter WPA2-Hotspot `TRIAGEBOX`, Hostname `triagebox`, Avahi/mDNS und feste Adresse `10.42.0.1`
- eigener nftables-Weiterleitungsschutz gegen Internet-/Ethernet-Routing aus dem Hotspot
- Schutz vor dem Abbruch einer laufenden SSH-Sitzung über `wlan0`

### Dokumentiert

- Entwicklungskennwort `triagebox123` klar als öffentlich bekannten Alpha-Wert ausgewiesen
- Pi-Installation, Kennwortwechsel, Adresse und noch ausstehende Hardwarevalidierung beschrieben

## [0.2.0-alpha.16] – 2026-08-28

### Hinzugefügt

- eigener Scanner-Prozess je Datenträger mit privatem Linux-Mount-Namensraum
- konfigurierbares Gesamtzeitlimit von 180 Sekunden und Befehlszeitlimit von 15 Sekunden
- Gerätequarantäne nach Zeitüberschreitung bis zum erkannten physischen Trennen
- direkter, nur-lesender Inventarpfad für eingelegte Medien in externen USB-CD/DVD-Laufwerken
- roter Dashboard-Zustand `MEDIUM ANTWORTET NICHT` ohne automatische Endloswiederholung

### Geändert

- Geräte-, Mount-, TSK-, Auswerf- und Aktualisierungsbefehle zeitlich begrenzt
- systemd-Dienst verwendet private Mounts und beendet Worker als gemeinsame Kontrollgruppe
- Fehler-, Timeout-, Quarantäne- und optische Scanpfade durch zusätzliche Tests abgesichert

## [0.2.0-alpha.15] – 2026-08-28

### Dokumentiert

- einfaches Zugriffsschutzkonzept für den geplanten Raspberry-Pi-Feldbetrieb festgehalten
- passwortgeschützten WPA3-/WPA2-Hotspot, gemeinsames Gerätepasswort, kurze Sitzung und lokales HTTPS als Zielbild definiert
- verschlüsselten Fallspeicher, Firewall-, Wiederherstellungs- und Sicherheitstests als Pflicht vor echtem Einsatz ergänzt
- zentrale Benutzerverwaltung für den ersten Feldprototyp bewusst ausgeschlossen; Bearbeiterkürzel bleibt Audit-Angabe statt Anmeldung

## [0.2.0-alpha.14] – 2026-08-28

### Geändert

- linken Innenabstand der Dateitypliste reduziert
- Zahlenspalte schmaler gesetzt und dadurch gesamten Tabellenblock nach links verschoben
- mobile Ausrichtung entsprechend angeglichen

## [0.2.0-alpha.13] – 2026-08-28

### Geändert

- Dateitypliste bündig an den Innenrändern des Panels ausgerichtet
- Balkenspalte bis zum rechten Innenrand flexibel verbreitert
- übermäßige Fettschrift der Kategorien an die übrigen Ergebnislisten angeglichen
- Zahlenspalte kompakter gestaltet, ohne ihre tabellarische Ausrichtung aufzugeben

## [0.2.0-alpha.12] – 2026-08-28

### Geändert

- Dateitypen als ruhige unsichtbare Tabelle mit Zahl, Bezeichnung und Balken angeordnet
- Zahlen rechtsbündig mit tabellarischen Ziffern vor die Bezeichnung gesetzt
- alle Vergleichsbalken auf identische Start- und Endpositionen ausgerichtet
- aktive Filterzeile verändert die Spaltenpositionen nicht mehr

## [0.2.0-alpha.11] – 2026-08-28

### Bereinigt

- Mac-/VM-spezifische Startervorlage aus dem Repository entfernt
- persönliche lokale Startdatei bleibt weiterhin durch `.gitignore` ausgeschlossen
- Entwicklungs- und Veröffentlichungsdokumentation entsprechend berichtigt

## [0.2.0-alpha.10] – 2026-08-28

### Geändert

- Dateitypen wieder als platzsparende Ein-Zeilen-Liste dargestellt
- kurze Vergleichsbalken rechts neben der zusammengehörigen Bezeichnung und Trefferzahl platziert
- Fokusrahmen der Löschbestätigung von allgemeinem Grün auf Warnrot angepasst

## [0.2.0-alpha.9] – 2026-08-28

### Geändert

- Dateityp und Trefferzahl als kompakte Kopfzeile direkt zusammengeführt
- Balken jeweils unmittelbar darunter angeordnet
- dreigeteilte Ergebnisstruktur unverändert beibehalten

## [0.2.0-alpha.8] – 2026-08-28

### Geändert

- Dateityp-Balken wieder deutlicher sichtbar und kompakter angeordnet
- Trefferzahl direkt hinter dem verkürzten Balken platziert
- „Filter aufheben“ bei aktiver Filterung unmittelbar neben „Suchen“ eingeblendet

## [0.2.0-alpha.7] – 2026-08-28

### Geändert

- Fallarchiv-Einträge und Aktionsschaltflächen behutsam vergrößert
- Löschbestätigung als klar links ausgerichtete Checkbox-Zeile repariert
- Zweck von lokaler Mac-Startdatei und versionierter Beispielvorlage ausdrücklich dokumentiert

## [0.2.0-alpha.6] – 2026-08-28

### Geändert

- Dateitypen und Stichworttreffer öffnen die dazugehörige Metadaten-Dateiliste
- aktiver Ergebnisfilter wird kompakt und ohne zusätzliche Kastenoptik markiert
- doppeldeutige Rücksprungschaltflächen durch einen kontextbezogenen Befehl „Filter aufheben“ ersetzt
- freie Dateinamen-/Pfadsuche und Ergebnisfilter in Bedienung und Dokumentation klar getrennt
- Trefferquelle wird als Dateiname, Ordnerpfad oder Pfad ausgewiesen

## [0.2.0-alpha.5] – 2026-08-27

### Geändert

- Löschpasswort vollständig entfernt
- Löschdialog und Server verlangen eine ausdrückliche Bestätigung für den konkret genannten Fall
- endgültige Schaltfläche bleibt bis zur Bestätigung deaktiviert
- Entfernen bleibt eine wiederherstellbare Verschiebung in den internen Papierkorb

## [0.2.0-alpha.4] – 2026-08-27

### Sicherheit

- festes Entwicklungs-Löschpasswort aus Programmcode und Konfigurationsvorlage entfernt
- Installer erzeugt einen zufälligen lokalen Wert und migriert die alte Entwicklungsvorgabe automatisch
- Fallentfernung bleibt bei fehlender Passwortkonfiguration serverseitig gesperrt
- Sicherheitsrichtlinie und Prüfung des vollständigen Git-Verlaufs dokumentiert

### Veröffentlichung

- Repository-Dokumentation für öffentliche Lesbarkeit vorbereitet
- persönliche Starterkonfiguration durch eine neutrale, kopierbare Vorlage ersetzt
- konservative Nutzungsbedingungen ergänzt; eine spätere Open-Source-Lizenz bleibt eine gesonderte Entscheidung
- automatischer GitHub-Testlauf für Pushes und Pull Requests ergänzt

## [0.2.0-alpha.3] – 2026-08-27

### Hinzugefügt

- kompakter PDF-Grobsichtungsbericht im A4-Querformat mit einer Zeile je Datenträger
- separater PDF-Download im Dashboard; der vollständige ZIP-Export enthält den Bericht ebenfalls
- technische Grobinhaltsangabe aus Dateikategorien sowie Entscheidung und dokumentierte Begründung

### Validiert

- PDF-Erzeugung und Aufnahme in das SHA-256-Manifest werden automatisiert geprüft

## [0.2.0-alpha.2] – 2026-08-27

### Hinzugefügt

- wiederholbar ausführbares Debian-/Pi-Installationsskript mit Prüfmodus
- lokale, von Git getrennte Konfiguration unter `/etc/forensic-triage/triage.env`
- konfigurierbare Webadresse, Port-, Ergebnis-, Fallakten- und Profilpfade
- verständliche Funktions- und Speicherortübersicht ohne erforderliche Programmierkenntnisse
- eigener Konfigurationsleitfaden

### Geändert

- Mac-/VM-Angaben aus der eigentlichen Produktinstallation entfernt und als temporäre Entwicklungsumgebung ausgelagert
- systemd-Dienst wird installationspfadabhängig aus einer Vorlage erzeugt
- Installation führt Paketinstallation, Python-Setup, Tests, Konfiguration und Dienstaktivierung in einem Ablauf aus
- vorhandene lokale Konfiguration und Fallakten bleiben bei erneuter Installation unangetastet

### Validiert

- 30 automatisierte Tests erfolgreich
- Konfigurationswerte aus der lokalen Umgebung werden korrekt als Dienstvorgaben übernommen

## [0.2.0-alpha] – 2026-08-27

### Hinzugefügt

- lokales Dashboard mit Fall-, Medien- und Ergebnisansicht
- expliziter Fallstart mit Fallnummer, Bearbeiter und Suchprofilen
- paralleler Auto-Scan mehrerer geeigneter USB-Datenträger
- neutrale Sichtungsnummern und spätere Beweismittelnummer bei „Sichern“
- dauerhafte lokale Fallakte mit SQLite-Index, Audit-Log, Medienregister, Bericht und SHA-256-Manifest
- ZIP-Export von Falldaten
- durchsuchbarer Datei-/Verzeichnisbaum
- kombinierbare, bearbeitbare und neu anlegbare Stichwortprofile
- Krypto-/Wallet-Profil für leichte Namens- und Pfadindikatoren
- Software-Auswurf und erneute Geräteerkennung
- Mac-Starter für den privaten SSH-Tunnel
- direkte Versionsabfrage über `forensic-triage --version` und `forensic-triage-web --version`
- deutsche Hauptdokumentation, Installationsanleitung, Bedienungsanleitung und Roadmap

### Geändert

- Dashboard für kleine Bildschirme gestrafft und visuell vereinheitlicht
- Auftragserfassung in ein eigenes Modal verschoben
- aktive Fallzuordnung deutlich hervorgehoben und nach Neustart grundsätzlich gesperrt
- Entscheidungsbuttons nach Risiko und Bedeutung unterschieden
- Voraussetzungen für „Fall starten“ werden gemeinsam angezeigt
- verschachtelte Modale verwenden nur noch den obersten abgedunkelten Hintergrund
- Fälle können direkt im Archiv geöffnet oder passwortgeschützt entfernt werden
- aktiver Fall ist gegen Entfernen geschützt
- Stichwortsuche normalisiert Groß-/Kleinschreibung, häufige Trenner und deutsche Umlautschreibweisen

### Validiert

- 29 automatisierte Tests erfolgreich
- physischer SanDisk-USB-Datenträger mit exFAT und 960 synthetischen Dateien
- schneller Scan in 0,732 Sekunden bei unverändertem Read-only-Status

### Bekannte Grenzen

- Alpha-/Prototypstatus, keine Freigabe für ungeprüften Feldeinsatz
- keine Inhaltsanalyse, Dateisignaturprüfung, Images, Wiederherstellung oder Carving
- CD/DVD-Erkennung vorhanden, Scan noch deaktiviert
- Raspberry Pi und mehrere reale Parallelmedien noch nicht validiert
- Software-Schreibschutz ersetzt keinen Hardware-Schreibblocker

## [0.1.0] – 2026-08-26

### Hinzugefügt

- Python-Paket und CLI-Orchestrierung
- strikte USB-Zielprüfung sowie Setzen und Verifizieren des Blockgeräte-Schreibschutzes
- schneller Read-only-Mount-Modus und mountfreier TSK-Modus
- Parser für Partitionen und Dateisystemausgaben
- Klassifizierung nach Dateiendungen, Stichwortsuche und Statistiken
- synthetischer 960-Dateien-Testdatenträger und Sollmanifest
- erste physische Validierung auf einer Debian-VM

## English summary

Version 0.2.0-alpha adds the operator dashboard, explicit case sessions, parallel USB scanning, durable case records, editable combined keyword profiles, safe eject/refresh, direct archive actions, and comprehensive German documentation. It remains an unvalidated alpha prototype with no content analysis, file-signature detection, imaging, recovery, carving, or optical-media scanning.
