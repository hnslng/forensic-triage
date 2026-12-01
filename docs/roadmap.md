# Roadmap und nächste Schritte

Dokumentationsstand: 1. Dezember 2026 · veröffentlicht: `v0.2.0-alpha.89` · Release-Kandidat: `v0.2.0-alpha.90`.

## Nach Alpha 90 (Release-Kandidat)

1. **Alpha 91: Privilegientrennung** – unprivilegierter Webdienst, socket-aktivierter privilegierter Gerätehelfer mit fester Befehlsliste, Daten- und Konfigurationsverzeichnisse dem Web-Benutzer übertragen; ausgeliefert als erste Systemmigration über den Updater der Generation 2. Entwurf: Abschlussbericht Alpha 90.
2. Pi-Abnahme der Parser-Sandbox (ARM64, systemd 252, Speicherbedarf zusätzlicher Prozesse).
3. TSK (`mmls`, `fls`, `fsstat`) in dieselbe Sandbox; Automount-Verhinderung per udev-Regel als Migration.

## Nach Alpha 89

1. **Alpha 90: Privilege Separation & Parser Isolation** – entschieden als Brückenrelease: Systemmigrationen und Parser-Sandbox in Alpha 90, Privilegientrennung in Alpha 91.
2. Pi-Abnahme von Alpha 89 (Speicher, Laufzeit, Schreibvolumen auf der SD-Karte, Stromausfall, echte Sticks, `ntfs-3g`).
3. Eigene Frist für den Abschluss nach beendeter Erfassung; Schreibvolumen verringern.
4. HTTPS; Audit-Hashkette und signierte Manifeste.
5. Zeitstempel (FAT/exFAT) und Stichwortsemantik, danach die Vorschau.

## Nach Alpha 88

1. **Pi-Abnahme von Alpha 88** (Update von Alpha 86, Passphrase, Dienstscan mit Archiven, Gerätezugriff unter der Härtung, Stickwechsel).
2. Gleichzeitigkeit (Power/Update/Scan/Auswurf) in einem Zustandsmodul; Identität aus einem Snapshot; Cookie- und Anmeldehärtung.
3. Privilegientrennung und Parser-Sandbox einschließlich 7-Zip.
4. SQLite-Inventar mit Teilspeicherung (400.000 Dateien liefern heute kein Ergebnis) und HTTPS.
5. Zeitstempel und Stichwortqualität, danach die Vorschau.

## Nach Alpha 87 (Sicherheit und Integrität)

Alpha 87 hat die Befunde R1, R2, R4, R6, R9, R11 und R14 des unabhängigen Reviews ganz oder teilweise umgesetzt ([Befundliste](AUDIT_ALPHA84_TODOS.md), [Sicherheitsarchitektur](security-architecture.md)). Empfohlene Reihenfolge für Alpha 88 und folgende Releases:

1. **Hardwareabnahme Alpha 87 am Pi:** Passphrase einrichten, nginx und systemd laden (`nginx -t`, Dienst startet mit Härtung), FAT32-, exFAT-, NTFS- und ext4-Stick sichten, Stickwechsel während der Sichtung (Identitätsabbruch), Symlink-Testmedium, Automount-Erkennung. Vor dem Test Unterspannung beheben.
2. **HTTPS** mit gerätespezifischem Zertifikat und Cookie-Attribut `Secure`. Das ist ein Freigabeblocker für die Dateivorschau.
3. **Privilegientrennung:** unprivilegierter Webdienst und eng begrenzter Gerätehelfer mit fester Befehlsliste; 7-Zip ohne root.
4. **Teilinventar bei Timeout (R3):** streamend schreiben, Abbruch kooperativ.
5. **FAT/exFAT-Zeitzonen (R5)** mit reproduzierbaren Golden Images, danach Stichwortsemantik (R10) und Audit-Hashkette (R8).
6. **nginx-Netzfreigabe** pro Installation konfigurierbar auf das Hotspot-Netz begrenzen, mit dokumentierter Migration.
7. Erst danach die **Dateivorschau** auf Basis von `EvidenceRoot` mit isoliertem Renderer.

## Priorisierte Gegenprüfung Alpha 84

Die vollständige Gegenprüfung des übergebenen Alpha-82-Berichts steht in [AUDIT_ALPHA84_TODOS.md](AUDIT_ALPHA84_TODOS.md): alle K1–K5/W1–W9 mit Codebezug, Teilerledigungen, offenen Aufgaben und Abnahmekriterien. Diese Liste ergänzt die weiterhin offenen Betriebs-/Hardwareaufgaben unten; historische Alpha-Nummern sind keine aktuellen Freigaben.

1. **Fehlerergebnisse vervollständigen:** begrenzte Fehlerdetails mit genauen Zählern, Teilinventar auch bei Abbruch, Qualitätsstatus in Medienregister/Audit und Bestätigung vor „Nicht sichern“. Verständliche Fehler und sicheres „Neu einlesen“ ergänzen.
2. **Schutz absichern:** Automount vor der Schutzfolge prüfen; Host/Origin/CSRF und routenspezifische Content-Types absichern, serverseitige Bestätigungen/Löschsperren und Root-Dienst-Härtung testen.
3. **Datum und Zeitraum:** Jahres-/Eingabeprüfung, zusätzliche unveränderlich versionierte Neuauswertung und FAT-/exFAT-Zeitzonentests.
4. **Prozess:** Browsertests in CI, reproduzierbare Abhängigkeiten und verbleibende Doku-Widersprüche.
5. **Wartbarkeit:** anschließend kleine Module ohne Funktionsänderung ausgliedern.

- [x] Alpha 83: Stickwechsel am wiederverwendeten Gerätepfad lokal regressionsgeprüft.
- [x] Alpha 84: einzelne Metadatenfehler erhalten übrige Einträge; Warnungen in Ergebnis, Diagnose und Berichten. K1/K2 insgesamt **nur teilweise** erledigt.
- [x] Aktueller lokaler Nachweis: 319 Python- und 107 Browserprüfungen erfolgreich; kein Hardwareabnahmeersatz.
- [ ] Alpha 84 auf dem Pi installieren, NTFS-Testbestand erneut sichten und schnellen Stickwechsel praktisch prüfen.

## Telefon-Schnellscan – nächste Abnahme

- [x] Den normalen Mobilgerät-Lauf auf Geräte- und App-Metadaten begrenzen. Alpha 61 verwendet kein AFC/`ifuse`, zählt keine Telefondateien und erzeugt keine Foto-, Größen- oder Stichwortstatistik.
- [x] Gemeinsame Erkennungsregeln mit getrennten iOS-Bundle- und Android-Package-IDs, Kategorien und Relevanzstufen implementieren. Unbestätigte Paketkennungen werden nicht ergänzt.
- [x] Skalierbare Regelverwaltung mit mindestens 2.000 App-Regeln, Backup-Regeln und erweiterten Metadaten (`status`, `verified`, `source`, `last_verified`, `regions`, `aliases`, `former_names`).
- [x] Banking-/Finanz-App-Katalog als neutrale Kategorie; allein kein Krypto-Hinweis.
- [x] Geräte-Backup-Erkennung auf Datenträgern ohne Öffnung der Inhalte.
- [x] Master-Detail-Einstellungs-UI für Erkennungsregeln mit Suche, Filter, Sortierung, Tooltips, JSON-Import/Export.
- [ ] Alpha 61 mit demselben echten iPhone/iPad wie den alten Lauf messen. Phasenzeiten aus `summary.json` dokumentieren und erst dann eine prozentuale Verbesserung nennen.
- [ ] Trust-, Sperr- und unvollständige App-Listen auf mehreren iPhones/iPads/iOS-Versionen testen. „Kein Treffer" darf nur bei vollständig erfasster Benutzer-App-Liste erscheinen.
- [ ] Erst anhand reproduzierbarer Kompatibilitätsfehler entscheiden, ob `pymobiledevice3` nötig ist. Keine zweite Architektur oder Developer-Tunnel auf Verdacht ergänzen.
- [ ] Regeln um im Realtest bestätigte Bundle-/Package-IDs erweitern und fachlich reviewen. Bedienung, Import/Export und Migration alter lokaler Regeln auf dem Pi prüfen.
- [ ] Auf USB-/anderen Dateimedien eine mögliche lokale iPhone-Sicherung (Finder/iTunes) nur über eine Kombination typischer Backup-Dateien und gemeinsamer Verzeichnisstruktur als Metadatenhinweis erkennen. Treffer im Explorer und Nachweis mit Pfad und Erkennungsgrund kennzeichnen; kein automatisches Öffnen, Entschlüsseln oder Einlesen von Backup-Inhalten und keine Behauptung einer vollständigen Sicherung. Mit echten, synthetischen und irreführenden Verzeichnissen testen.

## Android-Praxistest

- [x] Eigenen Android-Collector implementieren; keine iPhone-/MTP-Dateisicht wiederverwenden.
- [x] Bekannte Android-USB-Hersteller bereits ohne ADB erkennen, ADB-Zustände `device`/`unauthorized`/`offline` unterscheiden und passende Samsung-, Pixel-, Xiaomi-, Motorola-, OnePlus- beziehungsweise allgemeine Schritte anzeigen.
- [x] Nach Autorisierung alle über ADB sichtbaren Benutzer-/Arbeitsprofile abfragen; nicht sichtbare Secure-Folder-/Knox-Bereiche als unbekannt statt negativ ausweisen.
- [ ] Alpha 60 auf einem echten Samsung testen: Erkennung vor USB-Debugging, Anleitung, RSA-Autorisierung, automatischer Start, Haupt-/Arbeitsprofil und erneutes Verbinden.
- [ ] Pixel und mindestens einen weiteren Hersteller prüfen; geänderte Menüpfade dokumentieren, ohne herstellerspezifische Scanlogik zu duplizieren.
- [ ] Verhalten bei fehlendem `adb`, abgelehnter/entzogener Autorisierung, gesperrtem Gerät, mehreren Geräten und Kabelabbruch praktisch testen.
- [ ] Andere Telefon-OS und Spezialprotokolle bis zu einem reproduzierbaren Test ausdrücklich als nicht unterstützt kennzeichnen. Details: [Android-Triage](android-triage.md) und [Andere Telefone](andere-telefone.md).

Der gemeinsame Einstellungen-Bereich außerhalb des Fallfensters, der erweiterte und bearbeitbare Dateityp-Katalog, Scan-Snapshots sowie die dauerhafte lokale Profilablage sind implementiert und isoliert geprüft. Der Pi-Praxistest nach Aktualisierung steht aus; siehe [Einstellungen](settings.md).

Das Ziel bleibt eine schnelle Grobsichtung vor Ort: Fall starten, Medien anschließen, Metadaten und Hinweise prüfen, Entscheidung begründen und Bericht exportieren. Die nächste Etappe ist ein nachvollziehbarer vollständiger Probeeinsatz. Zusätzliche Analysefunktionen werden vorerst zurückgestellt.

## Bereits vorhanden

Der [Projektstand](project-status.md) trennt implementierte Funktionen, bisherige Beobachtungen und noch ausstehende Abnahmen.

- Pi-Installation, WPA2-Hotspot, mDNS und portfreier HTTP-Zugang über Hotspot und privates Router-LAN.
- Fallstart und Fallende, parallele USB-Scans, neutrale Sichtungsnummern, Online-/Offline-Dashboard und gemeinsame Warteschlange für abgezogene Medien mit offener Entscheidung.
- Metadatenverzeichnis, Suchprofile, Kategorien, größte Dateien und begrenzte ZIP-/ISO-/7Z-/RAR-Verzeichnisse.
- Archivstatusfilter, zwei Entscheidungen, Geräteangaben, Audit, PDF-Bericht und ZIP-Export.
- Doppelbestätigung beim Entfernen, Dateierhalt im Papierkorb, Prozesszeitlimits und begrenzte Systemprotokolle. Die Diagnosekonsole ist RAM-only; sie ersetzt keinen dauerhaft gesicherten Fehlernachweis.
- Reine Updateprüfung und bewusste Installation; Fallende direkt im Updatefenster seit Alpha 43.
- Signierte Offline-Updates über den eigenen Hotspot, ohne Internetzugang des Pi; Abhängigkeitsänderungen bleiben bewusst online.

Diese Punkte sind implementiert; damit sind noch nicht alle Störfälle auf dem Pi abgenommen.

## 1. Vollständigen Probeeinsatz durchführen

- [ ] Vorab die Löschsperre für aktive Fälle und laufende Scans serverseitig ergänzen und isoliert testen. Der DELETE-Endpunkt prüft bislang nur die Fallbestätigung; die Dashboard-Sperre allein reicht nicht.
- [ ] Drei bekannte Teststicks in einem neuen Testfall parallel sichten; einzeln anschließen, gemeinsam angeschlossen starten und erneut anschließen.
- [ ] Gerät, Seriennummer, Partition, Sichtungsnummer und Verzeichnis gegen den Sollbestand vergleichen; gleiche oder fehlende Seriennummern gesondert prüfen.
- [ ] Kategorien, Stichworttreffer, Archivzustände und Dateizahlen gegen das zum Testmedium gehörende Manifest prüfen.
- [ ] Zwischen Sichtungen, Archivstatus und Explorer wechseln; keine fremden oder veralteten Ergebnisse zulassen.
- [ ] Beide Entscheidungen mit passenden Pflichtangaben speichern und PDF, ZIP, Medienregister und Audit vergleichen.
- [ ] Drei noch unentschiedene Medien gemeinsam abziehen und Zuordnung, einmalige Entscheidungszentrale, „Später“-Hinweis sowie Rückkehr nach jeder Entscheidung praktisch auf dem Pi prüfen.
- [ ] Fall beenden, erneut öffnen und nach einem Dienst-/Pi-Neustart prüfen.
- [ ] Ergebnis nach [Testplan](test-plan.md#vollständiger-probeeinsatz) dokumentieren, Abweichungen mit reproduzierbaren Schritten festhalten.

Erledigt ist diese Etappe erst, wenn jede Sichtung in Oberfläche, Bericht und Ablage eindeutig demselben Medium zugeordnet bleibt.

## 2. Fehlverhalten und Wiederanlauf absichern

- [ ] Netzwerkverlust, Browser-Neuladen und mehrere Browserfenster testen. Der aktive Fall liegt derzeit im Webdienst; Browser-Neuladen beendet ihn nicht.
- [ ] Gewünschte Wiederfreigabe nach Verbindungs-/Browserverlust festlegen und gegebenenfalls implementieren; vor Standortwechsel bleibt ausdrückliches Fallende Pflicht.
- [ ] Langsamen/blockierten Worker, Zeitüberschreitung und Abziehen ausschließlich mit Testmedien prüfen; andere Scans und gespeicherte Akten müssen bedienbar bleiben.
- [ ] Umgang mit gesperrten Geräten nach Neustart absichern; die bisherige Quarantäne liegt nur im Arbeitsspeicher und ist danach leer.
- [x] Neue Fall- und Scanstarts während einer Updateinstallation zusätzlich serverseitig über eine gemeinsame Laufzeitsperre verhindern (Alpha 45).
- [ ] Große Verzeichnisbäume, viele kleine Dateien, weitere Dateisysteme und volle Ergebnisablage testen.
- [ ] Archivbudgets mit vielen, großen, defekten, verschlüsselten und mehrteiligen Archiven messen; Grenzen und unvollständige Ergebnisse prüfen.
- [ ] Pi-Systemmedium von Prüfmedien trennen; MicroSD statt USB-System-SSD für den Zielaufbau praktisch testen.
- [x] Pi-Unterspannung/Drosselung aktuell und seit Boot erfassen; nur bei einem Ereignis als kompakte farbige Warnung anzeigen und Zustandsänderungen im Systemjournal protokollieren (Alpha 50).
- [x] Neustart und Herunterfahren in einem getrennten Power-Menü zweistufig bestätigen und während Fall, Scan oder Update serverseitig sperren (Alpha 50).
- [ ] Kontrolliertes Herunterfahren und Neustart praktisch prüfen; Stromverlust, Temperatur und zuverlässige Offline-Zeit bleiben getrennte Tests.

## 3. Daten, Profile und Updates wiederherstellbar machen

- [ ] Konsistente Sicherung von Fallindex, Fallordnern, Papierkorb, Profilen und lokaler Konfiguration erstellen und auf einem getrennten Teststand zurückspielen.
- [ ] Wiederherstellung eines entfernten Falls in den SQLite-Index implementieren und testen. Der Papierkorb bewahrt Dateien auf; ein Restore-Knopf oder fertiger Import fehlt.
- [x] Bearbeitete Profile und Dateityp-Katalog dauerhaft außerhalb des Release-Verzeichnisses ablegen; Übernahme ohne Überschreiben lokal prüfen (Alpha 44).
- [ ] Erhalt der Einstellungen bei realem Pi-Update und Rückwechsel prüfen, einschließlich der automatischen Erstübernahme aus Alpha 43; Einzelheiten in `settings.md` beachten.
- [ ] Protokollumfang abschließen: Fallende ist derzeit kein eigenes Audit-Ereignis; Navigation und Filter erzeugen ebenfalls keines.
- [ ] PDF-Formulierungen und Grobinhalt fachlich prüfen; Aufbewahrung, Export und endgültige Entfernung festlegen.
- [ ] Privaten Git-Lesezugriff des Update-Dienstes reproduzierbar einrichten und nach Neustart testen.
- [ ] Updatefehler und Stromunterbrechung testen. Das vorhandene Umschalten des Code-Symlinks ist noch kein vollständiger Rollback von Dienstkonfiguration, Paketen und Daten.
- [ ] Offline-Update von Alpha 45 auf die folgende Version praktisch über den Pi-Hotspot testen; Signaturfehler und Verbindungsabbruch am Pi nachvollziehen.
- [ ] Startprüfung, Rollback und Wiederaufnahme eines fehlgeschlagenen Updates vervollständigen; unabhängige Sicherung beibehalten.

## 4. Einfachen Schutz vor echtem Einsatz fertigstellen

- [ ] Gerätespezifisches WLAN-Passwort und Verhalten ohne Internet abnehmen; der Alpha-Platzhalter ist kein Einsatzkennwort.
- [ ] Gemeinsames Gerätepasswort, Abmeldung und Inaktivitätssperre gemäß [Schutzkonzept](security-concept.md) umsetzen.
- [ ] Lokales HTTPS mit einem für die verwendeten Laptops geeigneten Zertifikatsverfahren umsetzen.
- [ ] Verschlüsselte Fallablage mit praktisch geprüftem Entsperr- und Wiederherstellungsablauf einrichten.
- [ ] Firewall und erlaubte Zugriffe über Hotspot/LAN prüfen; direkte Ethernet-Rückfallebene ohne Router konfigurieren.
- [ ] Optionalen **temporären WLAN-Wartungsmodus** erst nach der Geräteentsperrung umsetzen: SSID/Kennwort bewusst eingeben, Hotspot ohne Neustart in den Clientbetrieb umschalten und die Oberfläche anschließend im selben WLAN wieder unter `http://triagebox.local/` erreichen.
- [ ] Beim WLAN-Wartungsmodus Aussperren verhindern: nur ohne aktiven Fall, Scan oder Update starten; Zugangsdaten nicht protokollieren und nicht dauerhaft speichern; bei fehlgeschlagener Verbindung automatisch zum Hotspot zurückkehren; nach Zeitlimit sowie nach jedem Neustart wieder den Hotspot aktivieren.
- [ ] WLAN-Wartungsmodus mit erfolgreicher Verbindung, falschem Kennwort, nicht erreichbarer SSID, Stromausfall und fehlender mDNS-Auflösung testen. Captive-Portale beziehungsweise WLANs mit Browser-Anmeldung bleiben zunächst ausdrücklich nicht unterstützt.
- [ ] Hardware-Schreibblocker und tatsächlichen Schreibschutz mit den vorgesehenen Medien validieren.
- [ ] Sicherheitsreview, Betriebsablauf und dokumentierte Freigabe durchführen; Bearbeiterkürzel allein ist keine Anmeldung.

## CD/DVD und weiterer Hardwareausbau

- [ ] Laufwerk mit eigener Stromversorgung identifizieren und testen: zunächst leer mit Auto-Scan aus, dann intaktes Testmedium manuell, zuletzt Auto-Scan und Fehlerfälle.
- [ ] Bei ausreichender eigener Versorgung des Laufwerks ist für dieses allein kein zusätzlich versorgter Hub erforderlich. Hub-Bedarf für weitere Geräte nach Anzahl, Strombedarf und Lasttest entscheiden.
- [ ] Gehäuse, Kabel, Kühlung und System-/Fallspeicher des Pi 3B+ festlegen. Laptop-Browser bleibt der aktuelle Bedienweg; ein kleiner Bildschirm ist optional und mit tatsächlicher Auflösung zu testen.
- [ ] LEDs erst nach bestandenem Probeeinsatz bewerten.

## Zurückgestellte Erweiterungen

- PDF-/Office-Verschlüsselung: vor einer Entscheidung den zusätzlichen Aufwand mit etwa 1.000 Dokumenten messen; Öffnungsschutz und Bearbeitungsschutz unterscheiden. Noch keine Umsetzung oder verlässliche Laufzeitangabe.
- Dateisignaturen zur Erkennung umbenannter Dateien, verschlüsselte Volumes und TAR-Unterstützung erst nach Stabilitätsmessungen bewerten.
- Gleichzeitiger Hotspot- und WLAN-Clientbetrieb über einen zweiten WLAN-Adapter nur bei belegtem Bedarf; der geplante Wartungsmodus verwendet bewusst das einzelne Funkmodul des Pi 3B+ abwechselnd.
- Englische Vollübersetzung, weitere Rollen und digitale Signaturen nur bei belegtem Bedarf.
- Abhängigkeiten und unterstützte OS-Versionen nach reproduzierbarer Neuinstallation festlegen; Release- und Integrationsprüfungen erweitern.

Imaging, Carving, Recovery, Vollinhaltsanalyse, Passwortbrechen und automatische Sicherstellungsentscheidungen bleiben außerhalb des Umfangs.

## English summary

The Pi prototype is operational; installation, networking, USB triage and deliberate updates have been exercised. The next milestone is a documented end-to-end trial, followed by failure/recovery tests, durable profiles and backups, and the planned access/storage protection. Existing process deadlines and release switching are not a guarantee against hardware or power failures. Optical-drive testing can use a separately powered drive. Additional analysis features remain deferred.
