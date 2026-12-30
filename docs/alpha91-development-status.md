# Alpha 91 – Entwicklungsstand (nicht veröffentlicht)

Stand: **30. Dezember 2026**, Branch `feature/alpha91-privilege-separation`. Kein Release, kein Merge in `main`, keine Installation auf einem Produktiv- oder Testgerät außerhalb der DEV-VM. Veröffentlicht ist weiterhin **v0.2.0-alpha.90**.

Plan: [alpha91-92-plan.md](alpha91-92-plan.md) · Machbarkeitsprüfung: [alpha91-ap0-feasibility.md](alpha91-ap0-feasibility.md)

## Arbeitspakete

| AP | Inhalt | Status |
|---|---|---|
| 0 | Machbarkeitsproben der Privilegientrennung | **abgeschlossen** (Telefone nur teilweise, ohne echte Geräte) |
| 1 | Zentrale Schnittstelle `privileged.py`, kein ungeschütztes Parsen | **abgeschlossen** |
| 2 | Abhängigkeiten nur mit Hashliste aus dem signierten Release ([Einzelheiten](dependencies.md)) | **abgeschlossen**, Grenzen siehe Risiken |
| 3 | Getrennte Upload-, Konfigurations- und Migrationsbereiche | **abgeschlossen** |
| 4 | Rückfallfähiger Updater mit Journal und Boot-Wiederherstellung ([Einzelheiten](update-recovery.md)) | **abgeschlossen**, Grenzen siehe unten |
| 5 | Root-Helfer vorbereitet, Negativtests und Fuzzing ([Einzelheiten](root-helper.md)) | **abgeschlossen**, Helfer ausgeschaltet |
| 6 | Abnahme Alpha 91: Neuinstallation und Updates ab 91 ([Prüfnachweis](validation-2026-12-30-alpha91.md)) | **abgeschlossen** in der DEV-VM; Veröffentlichung nicht freigegeben |
| 7–11 | Alpha 92: Aktivierung der Privilegientrennung | offen |

## Was AP1 ändert

- `privileged.py` ist das einzige Modul, das Geräte-, Mount-, Sleuth-Kit-, Telefon-, Neustart- und Update-Prozesse startet. Jede Operation hat einen festen Namen und eine feste Parameterform: keine freien Befehle, Programme, Mountoptionen oder relativen Pfade. Mountoptionen nur aus einer festen Liste, Geräte nur unter `/dev`. Werte von angeschlossenen Telefonen werden nie zu Programmoptionen.
- Ein Architekturtest (`tests/test_alpha91_privileged_boundary.py`) erzwingt die Grenze. Der Webdienst startet keinen Prozess mehr direkt.
- Der Archivparser behandelt einen Aufrufer ohne root nicht mehr als abgesichert. Ohne systemd-Sandbox wird nichts geparst. Unit-Tests nutzen einen ausdrücklichen Testschalter; mit diesem Schalter verweigert der Webdienst den Start. Das alte Parserprotokoll verweigert die Arbeit ohne Rechteabgabe.
- Korrektur am Alpha-90-Selbsttest der Parser-Sandbox: Leere Mountpunkt-Bäume, die systemd von früheren Läufen im Sandbox-Wurzelverzeichnis hinterlässt, galten als Isolationsfehler, so dass das Ergebnis von früheren Läufen abhing. Akzeptiert werden nur Bäume aus root-eigenen Verzeichnissen ohne Dateien, Links oder Geräte.
- Betriebsmodell unverändert: Der Dienst läuft weiter als root. Für gültige Eingaben verhalten sich alle Aufrufe wie in Alpha 90.

## Testergebnisse AP5 (Commit `9cdf2e8`)

| Prüfung | Umgebung | Ergebnis |
|---|---|---|
| pytest | macOS | 912 bestanden, 11 übersprungen |
| CI-Stufe `quick` / `linux` | DEV-VM | **PASS** (915/8) / **PASS** (921/2, als root) |
| Zufällig veränderte Anfragen an die Prüflogik | macOS, vor dem Commit | 3 × 100.000 ohne Absturz oder Systemaktion |
| Dasselbe über den echten Socket | DEV-VM | 18.767 Nachrichten, nur feste Fehlercodes, kein Neustart des Helfers, keine Systemaktion |
| Fremder Benutzer, root, Systemdatenträger, alte Verbindungsnummer, falsche Größe, Pfad, Partition, Zusatzfeld, Übergröße, Deskriptor, eingehängtes Medium, laufende Sichtung | DEV-VM | alle abgewiesen |
| Auswerfen von FAT32, exFAT, NTFS, ext4 und USB-CD (synthetisch) | DEV-VM | bestanden, Images unverändert |
| Echter Neustart über den Helfer | DEV-VM, vor dem Commit | ausgeführt |
| Update von Alpha 90: dreimal nicht startende Version (online), einmal erfolgreich (offline) | DEV-VM | alter Stand läuft wieder; Helfer installiert und ausgeschaltet |
| Update, das den Helfer einschaltet: Fehlschlag und Erfolg | DEV-VM | Helfer danach aus bzw. an |
| 37 Abbrüche während dieses Updates, 15 mit hartem Neustart | DEV-VM, `822163d` | 37 von 37 eindeutig alt oder neu |
| Sechs Updates, während sich systemd alle zwei Sekunden neu lädt | DEV-VM, `822163d` | alle abgebrochen, alter Stand vollständig wiederhergestellt |

Nach `822163d` änderte sich am Produkt nur die Dienstdatei des Webdienstes (`StartLimitIntervalSec=0`).

Durch die Tests gefunden und behoben:

- Der Updater von Alpha 90 schaltet nach einem Fehlschlag richtig zurück, sein letzter Startbefehl konnte aber am Startlimit von systemd scheitern; die Weboberfläche blieb dann aus. Behoben über die Dienstdatei von Alpha 91.
- Die Ablehnung eines fremden Aufrufers ging verloren, wenn dessen Nachricht ungelesen blieb.
- Auswerfen eines schreibgeschützt gesetzten Mediums braucht `CAP_SYS_RAWIO`.

**Offen aus AP5:**

- `reactivate` ist nicht als wirksam nachgewiesen: Der simulierte Stick kommt danach nicht zurück, auch nicht mit `eject -t` und vollen Rechten. Echte Sticks sind zu prüfen.
- Raspberry Pi (ARM64, systemd 252) ist nicht geprüft.
- `start_scan`, `job_status` und `cancel_scan` sind nur Protokoll; Aufträge folgen mit AP8.

## Testergebnisse AP4 (Commit `f95b017`)

Prüfling war ein signiertes Testrelease mit einer Migration (Gruppe, Benutzer, Verzeichnis, Konfigurationsdatei). Nach jedem Abbruch wurden rund 100 Systemobjekte mit dem aufgezeichneten alten und neuen Stand verglichen, dazu laufende Version, HTTP-Antwort und Statusanzeige.

| Prüfung | Umgebung | Ergebnis |
|---|---|---|
| pytest, darunter simulierter Abbruch vor jeder Dateioperation von Update und Wiederherstellung | macOS | 774 bestanden, 8 übersprungen |
| CI-Stufe `quick` / `linux` | DEV-VM | **PASS** (774/8) / **PASS** (780/2) |
| `SIGKILL` vor jedem Schritt des Updaters | DEV-VM, `152d9eb` | 50 von 50 eindeutig alt oder neu |
| Harter Neustart (sysrq) vor jedem Schritt | DEV-VM, `152d9eb` | 50 von 50 |
| Abbruch mitten in Sicherung, Migration und Abschluss | DEV-VM, `152d9eb` | 41 von 42; einmal blieb eine temporäre Datei liegen, behoben in `f95b017` |
| Zweiter harter Neustart während der Wiederherstellung | DEV-VM, `152d9eb` | 12 von 12 |
| Dichte Wiederholung um die Fundstelle | DEV-VM, `f95b017` | 40 von 40 |
| Neue Version startet nicht, auch mit nicht rückwärtskompatibler Migration | DEV-VM, `f95b017` | alter Stand vollständig wiederhergestellt |

Vor dem entscheidenden Schreibvorgang ergab sich immer der alte, danach immer der neue Stand.

Durch die Abbruchtests gefunden und behoben: liegengebliebener Link `…-current.next`, systemd-Startlimit für den Wiederherstellungsdienst, temporäre Datei der Migrationshistorie.

**Offen aus AP4:**

- Im ersten Lauf (`2da6611`) lehnte der Updater einmal ein Update mit „WIEDERHERSTELLUNGSDIENST KONNTE NICHT EINGERICHTET WERDEN“ ab. Der alte Stand blieb unverändert. Ursache nicht nachgewiesen (Protokoll war rotiert); das inzwischen aufgehobene Startlimit ist nur eine Vermutung. In über 200 weiteren Updates nicht wieder aufgetreten. Neue, ebenfalls unbewiesene Vermutung aus AP5: eine gleichzeitige Aktualisierung von systemd durch Debian.
- Der harte Neustart per sysrq verliert ungeschriebene Daten der VM, aber nicht den Schreibcache des Hosts oder eines Datenträgers. Echter Stromausfall auf Raspberry Pi und SD-Karte ist nicht geprüft.

## Was AP3 ändert

- Drei getrennte Bereiche: **Spool** `/var/lib/triagebox-spool` (Uploads), **Einstellungen** (Profile), **privat** `/var/lib/forensic-triage` und `/etc/forensic-triage` (Status, Historie, Schlüssel; nur root).
- Root folgt Links nur, solange alle bisherigen Verzeichnisse root gehören. Danach ist jeder Link ein Fehler. Alle Zugriffe laufen über geöffnete Verzeichnisse (`safe_paths.py`).
- Der Updater kopiert ein Paket einmal in einen privaten Arbeitsbereich und prüft und installiert nur diese Kopie. Vor dem ersten Schreibzugriff prüft er, dass sein Bereich nur von root beschreibbar ist.
- Ausgelieferte Profile schreibt der Updater mit den Rechten des Eigentümers der Einstellungen.
- Bestehende Konfigurationen bleiben unverändert, damit ein Rückfall auf Alpha 90 funktioniert; der alte Uploadpfad wird intern umgesetzt.

## Testergebnisse AP3 (Commit `399c880`)

| Prüfung | Umgebung | Ergebnis |
|---|---|---|
| pytest | macOS, Python 3.12 | 741 bestanden, 8 übersprungen |
| CI-Stufe `quick` | DEV-VM, Python 3.11 | **PASS**, 741 bestanden, 8 übersprungen |
| CI-Stufe `linux` als root | DEV-VM, Debian 13 | **PASS**, 747 bestanden, 2 übersprungen |
| Link-Angriffe auf den echten Updater (Spool, FIFO, Einstellungen, offener Privatbereich) | DEV-VM, Dienstbenutzer durch `nobody` simuliert | alle abgewiesen, Systemdateien unverändert |
| Reguläres signiertes Offline-Update mit fremdem Eigentümer der Einstellungen | DEV-VM | installiert |

Der erste Lauf auf `58c0058` schlug fehl: Reguläre Updates brachen ab, wenn der Eigentümer der Einstellungen die Verzeichnisse darüber nicht betreten darf. Behoben in `399c880`; der Angriffstest prüft seither auch den Ablehnungsgrund.

## Testergebnisse AP2 (Commit `6c981bd`)

| Prüfung | Umgebung | Ergebnis |
|---|---|---|
| pytest | macOS, Python 3.12 | 712 bestanden, 6 übersprungen |
| CI-Stufe `quick` mit Hashliste | DEV-VM, Python 3.11 | **PASS**, 712 bestanden, 6 übersprungen |
| CI-Stufe `linux` als root mit Hashliste | DEV-VM, Debian 13, Python 3.13 | **PASS**, 717 bestanden, 1 übersprungen |
| Auflösung und Download mit Hashprüfung | Python 3.11/3.12/3.13, je x86_64 und aarch64 | alle 6 Kombinationen vollständig (nur Download, nicht auf ARM64 ausgeführt) |
| Neuinstallation mit dem Installer | DEV-VM | erfolgreich, installierte Versionen entsprechen der Liste |
| Signiertes Online-Update, falscher Hash für ein Paket | DEV-VM, Testschlüssel und Testrelease nur in der VM | abgebrochen, bisherige Version bleibt aktiv |
| Signiertes Online-Update, indirektes Paket fehlt in der Liste | DEV-VM | abgebrochen, bisherige Version bleibt aktiv |
| Signiertes Online-Update, korrekte Liste, piwheels als Zusatzindex | DEV-VM | installiert |
| Verändertes Paket in vorhandener `.venv` | macOS | ohne `--force-reinstall` unbemerkt, mit `--force-reinstall` ersetzt (Installer angepasst) |

## Testergebnisse AP1

| Prüfung | Umgebung | Ergebnis |
|---|---|---|
| Unit- und Integrationstests (pytest) | macOS, Python 3.12, ohne root | **707 bestanden, 6 übersprungen** auf dem Endstand (die übersprungenen brauchen root und systemd; sie laufen in der Linux-Stufe) |
| Linux-Stufe der lokalen CI, Lauf 1 | DEV-VM, Debian 13, root | Fehlschlag durch einen veralteten Prüfstand aus dem VM-Snapshot (kannte den Alpha-90-Sandbox-Nachweis nicht). Prüfstand aktualisiert. |
| Linux-Stufe, Läufe 2 und 3 | DEV-VM | Fehlschlag: Sandbox-Selbsttest und zwei Root-Tests wegen der zurückgelassenen Mountpunkte (siehe oben). Alle übrigen Schritte grün: 16 USB-Testmedien ohne Abweichung, Images unverändert, Parser-Sandbox unter dem echten Dienst-Sandboxing `SANDBOX OK`. |
| Linux-Stufe, Lauf 4 (Commit `bcce66a`) | DEV-VM | **PASS**: alle sechs Schritte grün. Root-Tests 712 bestanden / 1 übersprungen (auch aus einer 0700-Kopie wie beim Updater), Sandbox-Selbsttest unter dem echten Dienst-Sandboxing ok, 16 USB-Testmedien ohne Abweichung und unverändert, Gerätezugriff unter systemd-Härtung ok. Lauf auf `bcce66a`; der anschließende Doku-Commit ändert keinen Code. |
| Raspberry Pi / ARM64-Hardware | – | **nicht geprüft** (vor einer Einsatzfreigabe erforderlich) |
| Update 90 → 91 | DEV-VM | technisch möglich, nicht abgenommen (Entscheidung 30.12.2026) |
| Telefone (adb, libimobiledevice, ifuse) mit echten Geräten | – | **ausstehend** |

## Offene Risiken (Auszug)

- Webdienst, Scan, Mount, Sleuth Kit und Telefonwerkzeuge laufen weiterhin als root (wird mit Alpha 92 aufgehoben).
- Das Online-Update von Alpha 90 auf 91 führt noch der Alpha-90-Updater ohne Hashliste aus. Offline-Updates übernehmen die vorhandene Python-Umgebung ungeprüft.
- Der `usbmuxd`-Socket ist für jeden lokalen Benutzer nutzbar.
