# Sicherheitsarchitektur ab Alpha 87

## Ergänzung Alpha 90: Parser-Sandbox und Updater-Vertrauenskette

### Archivparser

Ein als root laufender Scan-Worker startet Archivparser nur noch als **transiente systemd-Unit** (`parser_sandbox.py`, Isolationsversion 3). Die Archive öffnet weiterhin der Scan-Worker über `EvidenceRoot` (Zugriffsschicht unverändert: keine Symlinks, nur reguläre Dateien auf dem verifizierten Mount). Die Deskriptoren gehen per `SCM_RIGHTS` über einen Unix-Socket an den Parser; der Parser erhält keinen Pfad.

| Eigenschaft | ZIP/ISO (Python) | 7z/RAR (7-Zip) | Nachweis (DEV-VM, Debian 13, Kernel 6.12, systemd 257) |
|---|---|---|---|
| Benutzer | neue dynamische UID je Lauf (`DynamicUser`), keine Zusatzgruppen | ebenso | `uid` 61000–65000 in `/proc/self/status`, Gruppen = eigene GID |
| Capabilities | keine; nur wenn der Code root-only liegt (Offline-Release 0700, CI-Kopie): `CAP_DAC_READ_SEARCH` | **nur** `CAP_DAC_READ_SEARCH` (Bounding- und Ambient-Set) | `CapEff`/`CapBnd` = `0` bzw. `0x4` |
| Rechteausweitung | `NoNewPrivileges`, `RestrictSUIDSGID`, `setuid(0)` → EPERM, `sudo` scheitert | ebenso | Ausbruchtest |
| Dateisystem | leere `RootDirectory=/run/forensic-triage-parser-root`; nur `/usr`, `/bin`, `/lib`, `/lib64` und der Release-Code schreibgeschützt; private `/tmp`, `/dev`, `/proc` (nur eigener Prozess) | ebenso | `/etc/shadow`, `/etc/forensic-triage`, Fallverzeichnisse, SSH-Schlüssel, andere Mounts, Datenträgerabbilder: nicht vorhanden |
| Schreiben | `LimitFSIZE=0`, `/usr` schreibgeschützt; Dateien können höchstens leer in der privaten `/tmp` angelegt werden | ebenso | Ausbruchtest |
| Netz | `PrivateNetwork`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, kein `/run` (kein resolved/D-Bus) | ebenso | IPv4, IPv6, localhost:80/8787, DNS, `/run/systemd/private`, D-Bus: blockiert |
| Syscalls | `@system-service` minus `@mount @privileged @debug @module @raw-io @reboot @swap`, **`open_by_handle_at` und `name_to_handle_at` verboten** | ebenso | `name_to_handle_at` → EPERM |
| Ressourcen | `MemoryMax` (Parserlimit + 64 MB), `MemorySwapMax=0`, `TasksMax=8`, `LimitCPU`, `RuntimeMaxSec`, `LimitNOFILE`; im Prozess zusätzlich `RLIMIT_AS` | `TasksMax=32`; je Archiv eigener 7-Zip-Kindprozess mit `RLIMIT_AS`, Zeit- und Ausgabelimit (16 MB) | 900-MB-Allokation → OOM-Kill nur dieser Unit; 50 Forks → EAGAIN |

**Warum `CAP_DAC_READ_SEARCH` für 7-Zip (gemessen):** 7-Zip öffnet `/proc/self/fd/N` neu; dabei prüft der Kernel die Dateirechte. Ohne die Capability scheitern ext4-Dateien `0600` fremder Eigentümer und – wegen `UMask=0027` des Dienstes – auch FAT32/exFAT-Mounts (`0750`). `7z l -si` (Lesen von stdin) wird für Listings nicht unterstützt. In der Sandbox reicht die Capability nur bis zu den sichtbaren Pfaden (`/usr`, Release-Code) und den übergebenen Deskriptoren; der Zugriff über Dateihandles ist per seccomp gesperrt.

**Gemessen ungeeignet:** `TemporaryFileSystem=/` wird für transiente Units angenommen, aber **nicht** angewendet (der Parser sah das ganze Host-Dateisystem). `RestrictAddressFamilies=none` lässt sich über D-Bus nicht setzen. Ohne leere Root-Sicht war Namensauflösung über systemd-resolved (AF_UNIX) möglich.

**Kein Root-Rückfall:** Ist systemd nicht verfügbar oder startet die Sandbox nicht, werden die betroffenen Archive als `parser_unavailable` gekennzeichnet und die Sichtung als unvollständig; sie werden nicht als root geparst.

**Fehlergrenzen:** Jede Sandbox-Unit behandelt die Archive eines Typs einer Partition; stirbt sie, wird sie für die übrigen Archive neu gestartet (Alpha 88). 7-Zip läuft je Archiv in einem eigenen Kindprozess. Neu in Alpha 90: Ein Archiv, das nur **sein eigenes** Eintragslimit (2.000) erreicht, stoppt die folgenden Archive nicht mehr; nur das gemeinsame Budget (10.000 Einträge, Zeitlimit) beendet den Lauf. Vorher konnte ein einzelnes Archiv mit vielen Einträgen alle weiteren ungeprüft lassen.

**Weiterhin keine vollständige Sandbox im Sinne einer formalen Prüfung:** Der Parser kann die sichtbaren Systembibliotheken unter `/usr` lesen; seccomp erlaubt die Gruppe `@system-service`; Kernel-Angriffsfläche (Dateisystemtreiber beim Einhängen) bleibt unberührt. Auf ARM (Pi, systemd 252) ist die Sandbox **nicht geprüft**.

### Updater

Siehe [Systemmigrationen](system-migrations.md): signierte Release-Bäume auch online, deklarative Migrationen ohne Shell, Historie mit Unterbrechungserkennung, Healthcheck, kein Rückfall auf eine Version, die die Systemgeneration nicht unterstützt.

### Weiterhin root (Alpha 92, in Entwicklung)

Root-Helfer, Scan-Vermittler (Mount/Unmount, `blockdev --setro`), Auswurf, Power, Updater. Der Scan-Prozess, `blkid -p` und TSK (`mmls`, `fls`, `fsstat`) laufen ab Alpha 92 ohne root in der [Sichtung ohne volle Rechte](scan-service.md), Telefonwerkzeuge im [Telefon-Dienst](mobile-service.md). Der [Webdienst](web-service.md) hat keine Rechte mehr; vor seinem Start läuft ein kurzer root-Schritt, der ihm seine Verzeichnisse übergibt.

## Ergänzung Alpha 89: Aktionskoordination und Grenzen

Prüfung und Reservierung konfliktbehafteter Aktionen geschehen unter **einer** Sperre im Webdienst. Jede Reservierung hält zusätzlich Dateisperren (`flock`) unter `/run/forensic-triage-locks/` (ab Alpha 92 nur noch die Aktivitätssperre; Geräte- und Fallsperren des Webdienstes liegen in `/run/triagebox-web/locks/`, Wächterdatei und Systemaktion verwaltet der Root-Helfer):

| Aktion | Sperren | Abgewiesen, solange |
|---|---|---|
| Sichtung (Start bis Registrierung) | Aktivität geteilt, Gerät exklusiv, Fall geteilt | Update, Systemaktion, Auswurf desselben Geräts, Entfernen des Falls |
| Wiederherstellung, Fallstart, Zeitraumauswertung | Aktivität geteilt, Fall geteilt | Update, Systemaktion, Entfernen des Falls |
| Auswurf | Aktivität geteilt, Gerät exklusiv | Systemaktion, Sichtung desselben Geräts |
| Update-Installation | Wächterdatei, kurz Aktivität exklusiv | Sichtung, aktiver Fall, laufende Fall-/Gerätearbeit, anderes Update |
| Neustart, Herunterfahren | Markierung `power-requested`, kurz Aktivität exklusiv | wie Update, außerdem laufende Update-Prüfung |
| Fall entfernen | Fall exklusiv | Sichtung, Auswertung, Wiederherstellung, aktiver Fall |

Der Scanprozess **erbt** seine Dateisperren: Sie bleiben bestehen, solange er lebt, auch wenn der Webdienst neu startet. Das Update-Skript nimmt dieselbe Aktivitätssperre exklusiv und bricht bei laufender Sichtung ab. Verwaiste Wächterdateien verfallen nach 30 Sekunden, wenn weder Updatedienst noch Update-Skript aktiv sind und der Webdienst sie nicht selbst hält. Lesende Anfragen werden nie blockiert.

Außerdem: Die Geräteauswahl vergleicht die Kernel-Verbindungsinstanz mit dem Identitätssnapshot; fremde Cookies desselben Hosts stören die Anmeldung nicht; je Adresse läuft höchstens ein Entsperrversuch, höchstens zwei Ableitungen gleichzeitig; eine neue Passphrase beendet bestehende Sitzungen; stumme Verbindungen werden nach 60 Sekunden getrennt.

**Unverändert offen (Stand Alpha 89; Parser-Sandbox seit Alpha 90 umgesetzt):** HTTPS, Privilegientrennung, Parser-Sandbox (7-Zip als root), Manipulationsschutz von Audit und Manifesten, Automount-Verhinderung, FAT-Zeitzonen. Die Dateisperren schützen vor Fehlbedienung und Gleichzeitigkeit, nicht gegen Angreifer mit root-Rechten. Ein manuell als root gestartetes `systemctl reboot` umgeht sie.

> **Korrekturen mit Alpha 88 (29.11.2026).** Mehrere Aussagen zu Alpha 87 trafen nicht zu: Der ZIP/ISO-Parser war nach Updates und im Dienstbetrieb funktionslos, die Leerlaufsperre griff bei offener Oberfläche nicht, und die Löschsperre war über abweichende Schreibweisen umgehbar. Der Text unten beschreibt den Stand Alpha 88. `norecovery` für XFS ist praktisch unerreichbar, weil The Sleuth Kit XFS nicht erkennt und die Partition vorher übersprungen wird.

Stand: 28.11.2026 · `v0.2.0-alpha.87`. Dieses Dokument beschreibt die softwareseitig umgesetzten Schutzgrenzen und ihre Grenzen. Alle Aussagen wurden lokal unter macOS mit synthetischen Daten automatisiert geprüft. **Eine Prüfung auf dem Raspberry Pi steht aus** (Kernel, nginx, systemd, echte Medien).

Legende: **nachgewiesen** = durch einen automatisierten Test belegt · **theoretisch** = Schutzwirkung aus dem Design abgeleitet, nicht praktisch angegriffen · **offen** = nicht umgesetzt.

## 1. Sicherer Dateizugriff auf Beweismedien

Modul `src/forensic_triage/evidence_access.py`, Klasse `EvidenceRoot`, Zugriffsschichtversion 1.

- Inhalte auf dem Medium werden ausschließlich über `EvidenceRoot.open_regular(relativer_pfad)` geöffnet. Heute nutzt das nur der Container-Index. Eine spätere Dateivorschau muss dieselbe Schicht verwenden.
- Pfadprüfung: Abgewiesen werden absolute Pfade, `..` und `.`, leere Komponenten, Backslash, NUL sowie überlange Pfade und Komponenten (Fehlercode `invalid_path`).
- Jede Komponente wird relativ zum zuvor geöffneten Verzeichnis-Deskriptor mit `O_NOFOLLOW` geöffnet (`openat`-Semantik). Ein Symlink an beliebiger Stelle führt zu `symlink_rejected`. Ein Pfad-String wird nie zweimal aufgelöst, deshalb kann ein zwischen Prüfung und Öffnen ausgetauschter Pfadbestandteil den Zugriff nicht umlenken. Das ist **nachgewiesen**: Ein Race-Test tauscht das Verzeichnis während des Zugriffs gegen einen Symlink aus.
- Jede geöffnete Komponente muss auf demselben Dateisystem (`st_dev`) wie die verifizierte Mount-Wurzel liegen (`outside_evidence_filesystem`).
- Das Ziel muss eine reguläre Datei sein. FIFOs, Sockets, Gerätedateien und Verzeichnisse werden verweigert (`not_regular_file`). Das letzte Öffnen nutzt `O_NONBLOCK`, damit eine FIFO nicht blockiert.
- Optional gilt eine Größenobergrenze (`too_large`), vorgesehen für die Vorschau.
- Linux `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` würde dasselbe in einem Aufruf leisten. Bewusst gibt es nur eine einzige, getestete Implementierung ohne schwächeren Ausweichpfad.

### Inventar-Semantik (geändert)

`fast_inventory.inventory_tree` bestimmt den Objekttyp aus dem eigenen `lstat`/`statx`-Modus des Eintrags:

| Objekt | Bisher (≤ Alpha 86) | Ab Alpha 87 |
|---|---|---|
| reguläre Datei | `files.csv`, `r/r` | unverändert |
| Symlink auf Datei | als reguläre Datei `r/r`, Größe = Länge des Linkziels | `filesystem-objects.json`, `l/l`, Linkziel nur gelesen (`readlink`), nie verfolgt |
| Symlink auf Verzeichnis | als Verzeichnis `d/d` | `filesystem-objects.json`, `l/l` |
| FIFO/Socket/Gerät | als reguläre Datei | `filesystem-objects.json` mit Typ |

**Dateizählung und Datenvolumen** (`file_count`, `total_file_bytes`, Kategorien, Stichworttreffer) umfassen ab Alpha 87 nur reguläre Dateien. Symlinks und Sonderobjekte erscheinen gezählt in `summary.json` (`symlink_count`, `special_object_count`, `filesystem_object_counts`) und einzeln in `filesystem-objects.json`. Ihre Namen werden seit Alpha 88 nach Stichwörtern durchsucht und getrennt von den Dateitreffern ausgewiesen (`object_name_matches`, `hits.json → filesystem_objects`). Der Explorer listet sie nicht. Im TSK-Modus gilt dieselbe Trennung (`scanner._split_objects`). Die CSV-Spalten von `files.csv` bleiben unverändert.

### Historische Containerergebnisse

Sichtungen bis Alpha 86 tragen kein Feld `scanner_security_version`; ab Alpha 87 steht dort `2`, in `container-index.json` zusätzlich der Block `security`. Historische Containerindizes werden weder korrigiert noch überschrieben. Bei ihnen ist **nicht ausgeschlossen**, dass ein Containereintrag über einen Symlink von außerhalb des Mediums stammt. Ob das in einem konkreten Fall geschehen ist, lässt sich aus den gespeicherten Daten nicht belegen, und es wird auch nicht behauptet. Wer dazu Gewissheit braucht, muss erneut sichten.

## 2. Containerparser-Isolation

Seit Alpha 88: Alle Module werden vor dem Rechtewechsel geladen; Ergebnisse werden je Archiv gemeldet; ein abgebrochener Prozess wird für die übrigen Archive neu gestartet. Die Web-Unit darf kein `User=` und keine `CapabilityBoundingSet=` setzen, die `CAP_SETUID` entzieht (systemd 257: `User=root` plus Sandbox-Optionen genügt dafür). Nicht oder nur teilweise durchsuchte Archive stehen in `summary.json → archive_search`; Softwarefehler setzen die Sichtung auf „unvollständig“, Eigenschaften des Beweismittels (defekt, Namen verschlüsselt, Limit) erzeugen einen Hinweis.

- ZIP und ISO laufen in einem eigenen Prozess (`container_parser.py`, Isolationsversion 1). Dieser Prozess erhält nur bereits geprüfte Deskriptoren (`pass_fds`), keine Pfade. Vor dem Parsen gelten:
  - `RLIMIT_CORE=0` und `RLIMIT_FSIZE=0`: Der Prozess kann keine Dateien schreiben.
  - Limits für `RLIMIT_CPU`, `RLIMIT_NOFILE` sowie unter Linux `RLIMIT_AS` (Standard 512 MB, `FORENSIC_TRIAGE_PARSER_MEMORY_MB`).
  - Als root unter Linux zusätzlich: eigener Netz-Namespace (`unshare --net`), `PR_SET_NO_NEW_PRIVS` und Wechsel auf `nobody` (`FORENSIC_TRIAGE_PARSER_USER`). Scheitert der Wechsel, wird nichts geparst.
- 7z/RAR: Das externe 7-Zip liest nur `/proc/self/fd/N` des geprüften Deskriptors, unter eigenem Netz-Namespace, mit Core-, Dateigrößen- und Speicherlimit. **7-Zip läuft weiterhin mit den Rechten des Scan-Workers (root).** Grund: Ein Rechtewechsel würde das Wiederöffnen des Deskriptorpfads für nicht allgemein lesbare Archive verhindern. Mehrteilige RAR-Archive können über den Deskriptor keine Folgevolumes finden und werden als `incomplete` gekennzeichnet.
- Bestehende Grenzen (3 s, 50 Container, 2.000/10.000 Einträge, keine Extraktion, keine Rekursion) bleiben erhalten.
- **Das ist keine vollständige Sandbox:** kein seccomp-Filter, keine private Dateisystemsicht. Ein ausgenutzter Parserfehler könnte weiterhin allgemein lesbare Dateien des Pi lesen.

## 3. Medienidentität

Module `device.py` (`identity_snapshot`, `compare_identity`, `identity_strength`, `confirm_identity`, `DeviceBinding`, `host_mounts_for`), `scanner.py`, `web.py::_post_scan`, `casefiles.py::record_scan`.

1. **Auswahl:** Der Browser sendet die `media_identity` der angezeigten Medienliste mit. Diese Kennung ist an Kernel-diskseq und Boot-ID gebunden. Weicht sie von der aktuellen Erkennung ab, wird mit HTTP 409 „Datenträgeridentität hat sich geändert“ abgebrochen.
2. **Server-Snapshot:** Erfasst werden Hersteller, Modell, Seriennummer, WWN, Kapazität, Pfad, `major:minor`, Partitionstabellentyp und -UUID, Partitionen (Pfad, `major:minor`, Start, Größe), sysfs-Topologie (USB-Port), `/dev/disk/by-id`, diskseq und Boot-ID. Danach folgt ein Abgleich mit der Discovery.
3. **Worker:** Er erstellt einen eigenen Snapshot und vergleicht ihn mit dem erwarteten (vor dem Schreibschutz). Dann setzt er den Schreibschutz und prüft ihn, erstellt einen zweiten Snapshot und vergleicht erneut (nach dem Schreibschutz). Anschließend hält er einen Deskriptor auf genau diese Kernel-Geräteinstanz.
4. **Prüfpunkte:** vor und nach `mmls`, Zugehörigkeit jeder Partition zum gebundenen Datenträger (`major:minor`, Start, sysfs-Elternknoten), Quelle des Mounts (`SOURCE` sowie `major:minor`/`st_dev` außer bei FUSE), nach jedem Partitionsinventar und am Abschluss ein vollständiger Snapshot. Dazu kommt eine Prüfung auf Fremd-Mounts im Host-Namespace (`/proc/1/mountinfo`).
5. **Bei jeder Abweichung** wird die Sichtung verworfen und nicht registriert. Die technischen Nachweise (`identity.json`, `scan.log`) bleiben im Ergebnisordner. Im Audit steht `scan_failed` mit `failure_kind`, Prüfpunkt, Abweichungen, ausgewählter Identität und relativem Nachweisordner. Das Gerät wird in Quarantäne gesetzt.
6. **Fallakte:** Maßgeblich ist die vom Scanner bestätigte Identität aus `identity.json`. Die ausgewählte und die bestätigte Identität stehen beide im Audit-Ereignis `scan_completed`.

Die **Identitätsstärke** wird nie erfunden:

| Stufe | Bedingung | Folge |
|---|---|---|
| `strong` | Seriennummer und diskseq vorhanden | Scan |
| `instance_only` | keine Seriennummer, diskseq vorhanden | Scan, Einschränkung dokumentiert |
| `serial_only` | Seriennummer, keine diskseq | ab Alpha 92 abgelehnt; davor Scan, Einschränkung dokumentiert (Wiederanstecken oder baugleiche Klone nicht unterscheidbar) |
| `insufficient` | weder noch | Abbruch ohne Inhaltsanalyse |

**Verbleibendes Race (theoretisch):** `mmls`, `fsstat` und `mount` öffnen den Gerätepfad erneut. Die Prüfpunkte davor und danach erkennen einen Wechsel. Ein Wechsel, der innerhalb eines einzelnen externen Aufrufs stattfindet und danach rückgängig gemacht wird, ist nicht vollständig ausgeschlossen. Eine Garantie von 100 % wird daher nicht behauptet. iPhone- und Android-Sichtungen sind von diesem Ablauf nicht betroffen (eigene UDID/ADB-Zuordnung).

## 4. Web-API: Authentifizierung, CSRF, Content-Type

Zentrale Prüfung `TriageHandler._guard()` vor jeder Route (`do_GET`, `do_POST`, `do_DELETE`, `do_PUT`/`do_PATCH`):

1. Host-Whitelist, Origin = `scheme://Host`, `Sec-Fetch-Site` nicht cross-site oder same-site (`browser_access.validate_host_and_origin`). `X-Forwarded-*` wird für diese Entscheidung nie verwendet. Für die Brute-Force-Bremse zählt `X-Real-IP` nur, wenn die Anfrage von loopback (nginx) kommt.
2. `Transfer-Encoding` wird abgewiesen, eine feste `Content-Length` ist Pflicht.
3. Ohne Sitzung sind nur die statischen UI-Dateien sowie `GET /api/auth/status` und `POST /api/auth/login` erreichbar.
4. Alle übrigen `/api/*`-Routen, auch unbekannte, beantworten Anfragen ohne Sitzung mit 401, ohne Falldaten zu nennen.
5. Für jedes `POST`/`DELETE` gilt: Content-Type ist `application/json` (nur `/api/updates/offline` verlangt `application/octet-stream`), und `X-Triage-CSRF` muss dem an die Sitzung gebundenen Token entsprechen. Andernfalls antwortet der Server mit 415 bzw. 403.
6. `_read_payload`: Die Content-Length muss numerisch sein und ein Limit pro Route einhalten. Der Body muss ein JSON-Objekt sein. Unzulässige Felder werden pro Route abgewiesen (`JSON_ROUTE_FIELDS`, `DECISION_FIELDS`).

**Authentifizierung (`web_auth.py`):**
- Eine lokale Passphrase für Einzelbedienung. Sie wird am Gerät mit `sudo forensic-triage-web-passphrase` gesetzt (nur interaktiv).
- Gespeichert wird nur ein scrypt-Hash (`hashlib.scrypt`, N=2¹⁴, r=8, p=1, 16-Byte-Salt) in `/etc/forensic-triage/web-auth.json` mit Modus 0600. Ist die Datei für Gruppe oder Welt beschreibbar, wird ihr nicht vertraut.
- Es gibt kein Standardpasswort. Ohne Passphrase bleibt die API gesperrt (fail closed).
- Sitzungen: 256-Bit-Zufallstoken im Cookie `triage_session` (`HttpOnly; SameSite=Strict; Path=/`). Serverseitig werden nur SHA-256 des Tokens, ein CSRF-Token und die Ablaufzeiten gehalten. Ablauf nach 30 Minuten ohne Bedienung (nur Anfragen mit `X-Triage-Activity: 1`, gesetzt nach Maus- oder Tastatureingaben der letzten 60 Sekunden, verlängern die Sitzung) oder spätestens nach 12 Stunden. Abmelden über das Schloss-Symbol. Ein Dienstneustart meldet alle Sitzungen ab.
- Brute-Force-Bremse: nach 3 Fehlversuchen pro Adresse eine exponentielle Sperre (5 s bis 15 min). Bei mehr als 30 Fehlversuchen in 10 Minuten warten zusätzlich alle Adressen mit eigenen Fehlversuchen; Adressen ohne Fehlversuch und die lokale Konsole werden nicht gesperrt. nginx drosselt die Login-Route mit 6/min, Burst 5. Parallele Versuche werden nicht exakt gezählt (offen).
- Die Passphrase und Sitzungstoken erscheinen in keinem Log. Fehlversuche werden mit Client-Adresse protokolliert.

### API-Inventar Alpha 87

| Methode | Route | Zweck | Zustandsänderung | Schutz |
|---|---|---|---|---|
| GET | `/`, `/index.html`, `/app.js`, `/styles.css` | UI-Dateien | nein | Host/Origin; öffentlich (keine Falldaten) |
| GET | `/api/auth/status` | Sperrstatus, CSRF der eigenen Sitzung | nein | Host/Origin |
| POST | `/api/auth/login` | Entsperren | Sitzung anlegen | Host/Origin, JSON, Bremse, nginx-Limit |
| POST | `/api/auth/logout` | Sperren | Sitzung beenden | Sitzung + CSRF + JSON |
| GET | `/api/status` | Geräte, Fälle, Update, Strom | nein | Sitzung |
| GET | `/api/cases`, `/api/cases/<nr>` | Fallregister, Fallakte | nein | Sitzung |
| GET | `/api/cases/<nr>/report.pdf`, `/export.zip` | Exporte (aktualisieren Exportdateien) | Exportdateien neu geschrieben | Sitzung |
| GET | `/api/media/<id>`, `/files`, `/tree`, `/container`, `/analysis` | Medienakte, Explorer | nein | Sitzung |
| GET/POST | `/api/cases/<nr>/media/<id>/period-evaluations` | Zeitraumauswertungen | POST: neue Version | Sitzung; POST + CSRF + JSON + Feldprüfung |
| GET | `/api/evaluation-context` | Zeitzonen, CSRF | nein | Sitzung |
| GET | `/api/profiles`, `/api/profile` | Suchprofile | nein | Sitzung |
| POST | `/api/profiles` | Profil speichern | ja | Sitzung + CSRF + JSON + Felder |
| GET/POST | `/api/settings/filetypes`, `/api/settings/crypto` | Dateitypkatalog, Erkennungsregeln | POST ja (Versionskonflikt-Prüfung) | Sitzung; POST + CSRF + JSON + Felder |
| GET | `/api/logs/recent` | Diagnose | nein | Sitzung |
| POST | `/api/logs/mode` | Diagnosemodus | ja | Sitzung + CSRF + JSON + Felder |
| POST | `/api/cases/start`, `/api/cases/stop` | Fallsitzung | ja | Sitzung + CSRF + JSON; Stop gesperrt während Scan |
| POST | `/api/scans` | Sichtung | ja | wie oben + Identitätsprüfung, Sperre bei Update/Power, Fall nicht in Löschung |
| POST | `/api/media/<id>/decision` | Entscheidung | ja | wie oben + Alpha-85-Bestätigung „Nicht sichern“ (unverändert) |
| POST | `/api/devices/eject`, `/api/devices/refresh` | Geräteaktionen | ja | Sitzung + CSRF + JSON; Auswerfen gesperrt bei Scan/Quarantäne |
| DELETE | `/api/cases/<nr>` | Fall entfernen (Papierkorb) | ja | Sitzung + CSRF + JSON + `confirmation`; **gesperrt für den aktiven Fall und während eines Scans dieses Falls**; parallele Löschung reserviert |
| POST | `/api/system/power` | Neustart/Herunterfahren | ja | Sitzung + CSRF + JSON + `confirmation == action`; Sperren Scan/Fall/Update; einmalige Ausführung |
| GET | `/api/updates` | Updatestatus | nein | Sitzung |
| POST | `/api/updates/check`, `/install` | Online-Update | ja | Sitzung + CSRF + JSON; Install: `confirmation: "install"`, Sperren Scan/Fall/Power, Guard-Datei |
| POST | `/api/updates/offline` | Signiertes Offline-Paket | ja | Sitzung + CSRF + `application/octet-stream` + `X-Triage-Confirm: offline-update`; Signaturprüfung im Updater unverändert |
| PUT/PATCH | beliebig | – | – | Sitzung, dann 405 |

## 5. Privilegien

> **Ab Alpha 92 überholt:** Der Webdienst läuft als `triagebox-web` ohne Rechte, siehe [Webdienst ohne root](web-service.md). Der folgende Text beschreibt den Stand bis Alpha 91.

Der Webdienst läuft bis Alpha 91 als **root**. Begründung:
- `blockdev --setro` und `mount`/`umount` im privaten Namespace für den Scan-Worker
- `eject`
- `systemd-run`/`systemctl` für Power- und Update-Aktionen

Umgesetzt (konservativ, auf dem Pi **nicht geprüft**):
- `NoNewPrivileges`, `PrivateTmp`, `ProtectKernelModules`/`-Logs`/`ControlGroups`/`Clock`/`Hostname`, `RestrictSUIDSGID`, `RestrictRealtime`, `LockPersonality`, `RestrictNamespaces=~user`, `RestrictAddressFamilies`, `SystemCallArchitectures=native`, `UMask=0027`
- Rechteabgabe im ZIP/ISO-Parser

**Verbindlicher Folgeauftrag (Alpha 88+):** Trennung in einen unprivilegierten Webdienst und einen eng begrenzten privilegierten Gerätehelfer mit fester Befehlsliste (kein generisches sudo).

## 6. Automount und Journal

- Reihenfolge im Worker:
  1. Mount-Prüfung (lsblk)
  2. Identität
  3. Schreibschutz Datenträger
  4. Identität erneut
  5. Gerätebindung
  6. Prüfung auf Fremd-Mounts im Host-Namespace
  7. pro Partition: Zugehörigkeit, Schreibschutz der Partition, Mount mit `ro,nosuid,nodev,noexec` und Quellprüfung
  8. Inventar
  9. erneute Prüfung auf Fremd-Mounts
- Bei ext3/ext4 wird zusätzlich `noload`, bei XFS `norecovery` gesetzt, damit kein Journal-Replay stattfindet. Zusätzliche Mountoptionen sind nur aus dieser Liste zulässig.
- Ein Fremd-Mount, etwa durch einen Desktop-Automounter, bricht die Sichtung ab (`foreign_mount`). Erkennen ist nicht gleich Verhindern: udisks2 bzw. Desktop-Automount muss auf der Box deaktiviert sein. Bis Alpha 91 wird keine Systemkonfiguration automatisch verändert; ab Alpha 92 setzt der Webdienst für seine Laufzeit eine udev-Regel, die udisks2 von USB-Datenträgern fernhält.
- Softwareseitiger Schreibschutz ersetzt keinen unabhängig geprüften Hardware-Schreibblocker. Seit Linux 5.x bricht der Kernel Schreibzugriffe auf Geräte mit `setro` nicht in allen Pfaden hart ab.

## 7. Netzwerk und HTTPS

nginx erlaubt unverändert loopback und die privaten IPv4-Netze. Eine Einschränkung auf das Hotspot-Netz würde ein Update ungefragt auf die produktive Netzwerkkonfiguration anwenden und ist deshalb nicht Teil dieses Releases. Private Adressen gelten seit Alpha 87 nicht mehr als Vertrauensnachweis, denn jede API-Route verlangt eine Entsperrung.

**HTTPS fehlt.** Die Passphrase und das Sitzungscookie gehen im Hotspot (WPA2-verschlüsselt) und im LAN im Klartext über HTTP. **Freigabeblocker** für eine Dateivorschau und für vertrauliche Dateiinhalte: Erforderlich ist eine lokale HTTPS-Lösung mit gerätespezifischem Zertifikat, sicherer Verteilung des Fingerprints an die Clients und dem Cookie-Attribut `Secure`.

## 8. Umstellung bestehender Installationen

Nach einem Update auf Alpha 87 ist die Oberfläche gesperrt, bis am Gerät (SSH oder Konsole) `sudo /<runtime>/.venv/bin/forensic-triage-web-passphrase` ausgeführt wurde. Die Oberfläche zeigt bis dahin „Web-Entsperrung ist am Gerät noch nicht eingerichtet“.
