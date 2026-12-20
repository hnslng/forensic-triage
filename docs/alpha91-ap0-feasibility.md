# Alpha 91 AP0 – Machbarkeitsprüfung der Privilegientrennung (16. Dezember 2026)

Stand 16. Dezember 2026. Ausgangspunkt `v0.2.0-alpha.90` (`afd9e82`), Branch `feature/alpha91-privilege-separation` (ab `main` `b4c3c0f`). **Kein Anwendungscode geändert, nichts veröffentlicht.** Die Prüfskripte liegen in `experiments/alpha91-ap0/`. Ausschließlich synthetische Medien. Produktivsysteme und Raspberry Pi nicht verändert.

## Ergebnis in Kürze

| Probe | Frage | Status |
|---|---|---|
| S1 | `mmls`/`fls`/`fsstat`/`blkid` ohne root | **bestanden** – ohne jede Capability |
| S2 | Mount im Helfer, Inventar unprivilegiert | **bestanden**, mit zwingender Bedingung (abgehängter Mount) |
| S3 | Mobilgeräte ohne root | **teilweise bestanden** – Rechte geklärt, Telefonprotokolle nicht prüfbar |
| S4 | eng beschränkter Root-Helfer (Prototyp) | **bestanden** (Prototyp, nicht Produktcode) |
| S6 | Eigentümerwechsel wiederaufnehmbar und umkehrbar | **bestanden** auf synthetischem Baum; Gesamt-Wiederherstellung nicht geprüft |

Die Architektur trägt. Vier Dinge müssen gegenüber dem bisherigen Plan geändert werden (Abschnitte „Befunde“ und „Migration“).

## Umgebungen

| | DEV-VM 103 (Messungen) | ARM64-Gast in der DEV-VM (Kompatibilität) |
|---|---|---|
| Debian | 13.8 | 12 (bookworm) |
| Kernel | 6.12.118, x86_64 | 6.1.176, aarch64, Cortex-A53, **emuliert** |
| systemd | 257.13 | **252.39** (Stand des Pi) |
| Sleuth Kit | 4.12.1 | 4.11.1 |
| Python / 7-Zip / ntfs-3g | 3.13.5 / 25.01 / 2022.10.3 | 3.11.2 / 26.01 (bookworm-Paket, nur `7zz`) / 2022.10.3 |

DEV startete aus `s07-ci-alpha89-fixtures`. Medien: virtuelle USB-Sticks (`dummy_hcd`). Der Gast ist mit `debootstrap` aus den offiziellen Debian-Quellen gebaut. **Er ist kein Raspberry Pi**: anderer Kernel, keine Pi-Hardware, Zeiten nicht verwertbar.

## S1 – Sleuth Kit ohne Root

**Ziel:** TSK ohne UID 0, begrenzt auf genau das gewählte Medium.

**Durchführung:** transiente Units mit `DynamicUser`, leerem `RootDirectory`, `PrivateNetwork`, `PrivateDevices`, `NoNewPrivileges`, Seccomp; drei Zugriffsvarianten; Vergleich mit root auf 14 Medien (FAT32, exFAT, NTFS, ext4, je mit und ohne Partitionstabelle, erweiterte Partition, unsauberes ext4, beschädigte GPT/MBR, unbekannt, leer).

**Ergebnisse (x86/257 und ARM64/252 gleich):**

| Variante | Ergebnis |
|---|---|
| geerbter Deskriptor, Zugriff über `/proc/self/fd/N`, ohne Rechte | **scheitert** – TSK öffnet neu, die Gerätedateirechte greifen |
| `CAP_DAC_READ_SEARCH` + `DeviceAllow` | funktioniert |
| **Gruppe `disk` + `DevicePolicy=closed` + `DeviceAllow=<Medium> r`, keine Capability** | **funktioniert – gewählter Weg** |

- `mmls`, `fsstat`, `fls`, `blkid -p`: **Ausgaben und Rückgabewerte aller 14 Medien byte-identisch** mit root.
- In Variante C verweigert (`EPERM`): Schreibzugriff auf das Medium, Systemdatenträger (auch wenn in die Sandbox gebunden), `/dev/sg*` desselben Sticks, `mknod`, `blockdev --setrw`, Start ohne `DeviceAllow`.
- Optische Laufwerke: Gruppe `cdrom` statt `disk` (nur an der virtuellen DVD der VM geprüft, ohne Inhaltsvergleich).
- `blkid -p` läuft in derselben Sandbox → **aus dem privilegierten Teil auslagern**; der Helfer braucht nur `blockdev --setro/--getro` und sysfs-Identität.
- Image-Prüfsummen vor/nach: unverändert.

**UID/Capabilities:** dynamische UID, `CapEff=0`, `NoNewPrivs=1`, Seccomp-Filter.

**Performance (VM, 100k-Dateien-Image, warm, Median):** Unit-Start ≈ 90 ms; `mmls` 33 → 121 ms, `fsstat` 55 → 154 ms, `fls` 819 → 918 ms. Empfehlung: **eine** TSK-Unit pro Sichtung für alle TSK-Aufrufe.

**Einschränkungen / Bedingungen:**
1. **Zeitzone:** Ohne `/etc/localtime` in der Sandbox rechnet TSK in UTC – FAT/exFAT-Zeitstempel und ext4-Datumsangaben verschieben sich **stillschweigend** um 1–2 h. Die aufgelöste Zonendatei muss gebunden werden; Abnahmetest auf Zeitstempelgleichheit.
2. **Fail-open:** Die Begrenzung liegt allein im cgroup-Gerätefilter. Fehlt er (Kernel ohne `CGROUP_BPF`), gäbe die Gruppe `disk` Zugriff auf alle Datenträger. Vor jeder Nutzung Selbsttest: nicht freigegebenes Gerät muss `EPERM` liefern, sonst Abbruch.
3. `DeviceAllow` bindet Major:Minor beim Start. Beim Entfernen des Mediums muss der Helfer die Unit beenden und `diskseq` davor und danach prüfen. Wiederverwendung derselben Nummer wurde nicht erzwungen getestet.

**Lösung:** TSK- und Layoutprüfung in eigener Sandbox ohne Capabilities. **Status: bestanden.**

## S2 – Mount im Helfer, Inventar im Scan-Prozess

**Durchführung:** Root hängt ein (`ro,nosuid,nodev,noexec`, ext4 `noload`), öffnet das Wurzelverzeichnis und übergibt den Deskriptor per `SCM_RIGHTS` an einen Prozess mit `DynamicUser` und nur `CAP_DAC_READ_SEARCH` in leerer Wurzel. Inventar mit dem unveränderten Alpha-90-`inventory_tree`. ext4-Testbaum mit fremdem Eigentümer (`0600`/`0700`), Symlinks nach `/etc/shadow`, FIFO, Gerätedatei.

**Ergebnisse:**

- Inventar über den Deskriptor **identisch** zum root-Lauf auf ext4, NTFS, FAT32, exFAT; 100.000 Dateien: identisch, 10,6–11,2 s gegenüber 10,7–11,4 s (VM, kalter Cache).
- **Kritisch – angehängter Mount:** `..` führt aus dem Medium in den Namensraum des Helfers. Mit `CAP_DAC_READ_SEARCH` waren `/etc/shadow` und eine Host-Testdatei lesbar; auch ein relativer Symlink des Mediums löste dorthin auf.
- **Abgehängt (`umount -l` sofort nach `open`)**: `..` bleibt an der Medienwurzel, alle Ausbruchsversuche scheitern. **Zwingend.**
- Verweigert: Schreiben (`EROFS`), Gerätedateien des Mediums (`nodev`), andere Datenträger (nicht vorhanden).
- **Ohne** `CAP_DAC_READ_SEARCH`: ext4-Inventar unvollständig. Die Capability ist für den Scan-Prozess nötig. Seccomp muss `open_by_handle_at`/`name_to_handle_at` sperren.
- **Parser:** Der Scan-Prozess öffnet das Archiv, gibt den Deskriptor an den Helfer zurück, dieser startet die **unveränderte** Alpha-90-Sandbox – funktioniert auf systemd 257 und 252, auf allen vier Dateisystemen.
- Abbruch des Scan-Prozesses (`SIGKILL`): Mount und Gerät sofort frei.
- Helfer-Absturz: Kernel-Mounts (ext4) bleiben für den Scan lesbar und werden mit dessen Ende frei. **NTFS (ntfs-3g):** der FUSE-Prozess stirbt mit der Helfer-Unit, Lesen liefert `ENOTCONN` – der Scan muss das als Fehler werten; Helfer während laufender Jobs nicht neu starten.
- Medienentfernung: alte Deskriptoren liefern `EIO`, nie Inhalte des neuen Mediums; `diskseq` ändert sich. Auf Kernel 6.1 endet der Verzeichnislauf nicht mit einer Ausnahme, sondern mit 0 Dateien und einem Fehlereintrag an der Wurzel – das darf nie als „leeres Medium“ erscheinen (Test vorsehen).
- Freigabe prüfbar: `open(O_EXCL)` auf das Blockgerät liefert `EBUSY`, solange noch eine Instanz hängt (abgehängte Mounts stehen in keiner Mounttabelle).
- Image-Prüfsummen: unverändert.

**UID/Capabilities Scan:** dynamische UID (Produkt: fester Benutzer `triagebox-scan`), `CapEff=0x4`, `NoNewPrivs=1`.

**Status: bestanden** (Bedingungen: abgehängter Mount; keine weiteren angehängten Host-Verzeichnisdeskriptoren, auch nicht für die Ausgabe).

## S3 – Mobilgeräte ohne Root

**Durchführung:** USB-Schnittstellen per FunctionFS nachgebildet (ADB `ff/42/01`; Apple `05ac:12a8`). Nur Deskriptoren, **kein Telefonprotokoll**. Keine echten Geräte.

**Belegt:**
- ADB: Debians `51-android.rules` gibt Geräte an die Gruppe `plugdev` (`0660`). Unprivilegierter Benutzer mit dieser Gruppe – oder eigener enger Regel auf `ID_USB_INTERFACES=*:ff4201:*` – sieht das Gerät („offline“). Kein `MODE=0666` nötig. Funktioniert mit `PrivateNetwork`, `DevicePolicy=closed` + `char-usb_device`, `NoNewPrivileges`.
- ADB-Server: Der Standard (`127.0.0.1:5037`) ist **für jeden lokalen Benutzer nutzbar** (als `nobody` nachgewiesen). Mit `ADB_SERVER_SOCKET=localfilesystem:…` in einem `0750`-Verzeichnis ist er es nicht.
- `usbmuxd` läuft bei Debian bereits als Benutzer `usbmux` ohne Capabilities. Sein Socket ist `0666`: **jeder lokale Benutzer** kann ihn ansprechen. `InaccessiblePaths=/run/usbmuxd` sperrt ihn für eine Unit (für den Webdienst nötig).
- `/var/lib/lockdown`: `usbmux:plugdev`, gruppenschreibbar → wer in `plugdev` ist, erreicht Pairing-Daten.
- `ifuse`: nutzt FUSE; das setuid-`fusermount3` **scheitert unter `NoNewPrivileges`**. Ein FUSE-Mount in privatem User-/Mount-Namespace gelingt (nur der Systemaufruf geprüft, nicht `ifuse`).

**Nicht prüfbar ohne Geräte:** Autorisierung/`adbkey`, iPhone-Pairing, `ideviceinfo`, `ideviceinstaller`, `ifuse`-Inventar, Abbruch während einer Übertragung.

**Lösung:** eigener Dienst `triagebox-mobile` mit eigener Gruppe, ADB auf Unix-Socket, `adbkey` kopierend aus `/root/.android` übernehmen (sonst neue Autorisierung am Telefon). Für `ifuse` bevorzugt der Namespace-Weg, Rückfallweg eine Unit ohne `NoNewPrivileges` mit eng begrenzten Capabilities – Entscheidung erst mit echtem iPhone. **Status: teilweise bestanden.**

## S4 – Root-Helfer (Prototyp)

Socket-aktivierter Dienst (`SOCK_SEQPACKET`, `0660 root:<web>`, `SO_PEERCRED`), `ProtectSystem=strict`, `PrivateNetwork`, `PrivateMounts`, `DevicePolicy=closed`.

- Ausreichend: **`CAP_SYS_ADMIN CAP_SETUID CAP_SETGID`** (die beiden letzten nur für ntfs-3g). `setro`, Mount aller vier Dateisysteme, Auswurf und Start transienter Units funktionieren.
- Abgewiesen: fremder Benutzer (`EACCES`), falsche UID (auch root), Systemdatenträger, veraltete `diskseq`/Größe, Pfad statt Gerätename, Zusatzfeld („options“), unbekannter Befehl, Übergröße, falscher Typ. Der Webbenutzer kann selbst keine Units starten.
- Gelernt: Ein **fehlgeschlagener** ntfs-3g-Mount kann halb eingehängt bleiben (Aufräumen mit `umount -l`); nach `umount -l` eines FUSE-Mounts ist Aufräumen asynchron.
- Die Systemdatenträger-Prüfung des Prototyps deckt nur direkte Partitionen ab; LVM/dm/md über `holders`/`slaves` ergänzen. (Im ARM-Gast wurde der virtio-Systemdatenträger schon vom Namensschema abgewiesen.)

## Kompatibilität (systemd 252, ARM64) und Leistung

- **Die Parser-Sandbox von Alpha 90 besteht ihren Selbsttest auf ARM64/systemd 252** (bisher ungeprüft). Sie wurde nicht verändert.
- S1 vollständig, S2 (Mount-Übergabe, Fehlerfälle) und S4 liefen dort mit gleichem Ergebnis. Die Parser-Übergabe aus S2 wurde nach einem Skriptfehler (`/usr/bin/7z` angenommen, bookworm liefert `7zz`; der Produktcode sucht beide) wiederholt und gelang. Kostenmessungen liefen im Gast nicht (kein großes Testimage).
- Alle verwendeten systemd-Eigenschaften gibt es in 252. **Nicht verwenden:** `OpenFile=` (ab 253).
- Keine zusätzlichen Prozesse pro Datei, kein Hashing und keine Kopien im FAST-Weg. Mehraufwand pro Sichtung: ein Scan-Start und ein TSK-Start (VM je ≈ 0,1 s). **Pi-Werte fehlen.**
- **Offen für die Pi-Abnahme:** Raspberry Pi OS schaltet den Speicher-cgroup je nach Firmware per `cgroup_disable=memory` ab; dann wirken `MemoryMax`-Grenzen nicht (auch die der Alpha-90-Parser). `/proc/cmdline` und `cgroup.controllers` auf dem Gerät prüfen. Ebenso `CGROUP_BPF` (Gerätefilter) und `dm`/USB-Verhalten.

## Befunde, die den Plan ändern

1. **Verzeichnisdeskriptoren nur von abgehängten Mounts** – sonst voller Lesezugriff auf den Host.
2. **`parser_sandbox.mode()` hält jeden Nicht-root-Aufrufer für bereits abgesichert** und würde Parser ohne Sandbox starten. Muss in Alpha 91 „Helfer fragen oder nicht parsen“ werden.
3. **Telefonfunktionen müssen vor dem unprivilegierten Webdienst getrennt sein** (bisher AP6, sonst verliert die Oberfläche Telefone).
4. **Updater:** (a) `migrate_settings.py` schreibt als root in das Einstellungsverzeichnis – gehört dieses dem Webbenutzer, lenkt ein Symlink den root-Schreibzugriff um; künftig als Webbenutzer ausführen. (b) Upload-Ablage und Migrationszustand liegen beide in `/var/lib/forensic-triage`; getrennte Spool-Ablage nötig, Zustandsverzeichnis bleibt root. (c) Der Alpha-90-Updater stellt beim Fehlschlag nur den Code-Symlink zurück, **nicht die Unit-Dateien** (siehe Migration).

## Root-Helfer: Sicherheitsarchitektur

**Annahme:** Der Webdienst ist vollständig übernommen.

### Befehle (abschließend)

| Befehl | Parameter | Verhalten |
|---|---|---|
| `start_scan` | `device`, `diskseq`, `size`, `scan_id`, `resume`, Auftragsblob | erzeugt Job-ID, startet Scan-Unit |
| `job_status`, `cancel_scan` | `job_id` | nur eigene, laufende Jobs |
| `eject`, `reactivate` | `device`, `diskseq`, `size` | nur USB/optisch, nie bei Sperre |
| `power` | `reboot` \| `poweroff` | nie während Sichtung/Recovery |
| `update` | `check` \| `install` \| `offline` | startet nur die vorhandene Unit |

`prepare_medium`, `mount_readonly` und `release` sind **interne** Schritte; der Webdienst erhält nie Deskriptoren. Mount- und Parser-Anforderungen kommen vom Scan-Job über einen beim Start angelegten privaten Socket.

### Regeln

- **Nachricht:** eine pro Verbindung, `SOCK_SEQPACKET`, ≤ 16 KiB (Auftragsblob separat ≤ 64 KiB, vom Helfer ungelesen durchgereicht), festes Schema, unbekannte Felder und mitgesendete Deskriptoren abgewiesen, 5 s Zeitlimit.
- **Parameter:** Gerätename nur `sd[a-z]{1,2}` / `sr[0-9]{1,2}`; Zahlen typgeprüft und begrenzt; `scan_id` nach festem Muster. Keine Pfade, Programme, Argumente, Mountoptionen oder Umgebungsvariablen.
- **Peer:** Socket `0660 root:triagebox-web` **und** `SO_PEERCRED`-UID.
- **Job-IDs:** 128 Bit Zufall vom Helfer, Zuordnung nur im Helfer und in `/run` (root).
- **Identität:** `diskseq` + Größe + Seriennummer aus sysfs, vor und nach jedem privilegierten Schritt; Entfernen beendet die Job-Units.
- **Systemdatenträger:** alles, was ein gemountetes Dateisystem, Swap oder einen dm/md-Verbund trägt, wird abgewiesen; nur USB oder optisch zugelassen.
- **Sperren:** die Alpha-89-Sperren gehören dem Helfer (`/run`, root); der Webdienst kann sie nicht anlegen oder entfernen.
- **Parallelität:** eine Sichtung gleichzeitig (Pi), eine Aktion je Gerät, `MaxConnections` begrenzt, Befehle serialisiert.
- **Ressourcen:** Helfer `MemoryMax=128M`, `TasksMax=32`; jede Job-Unit mit Laufzeit-, Speicher- und Taskgrenze.
- **Parser-Deskriptoren prüfen:** reguläre Datei, `O_RDONLY`, kein `O_PATH`, `st_dev` gleich dem Job-Medium.
- **Ausgabe:** Root löst **keinen vom Webdienst beschreibbaren Pfadbestandteil** auf. Der Scan schreibt in ein Jobverzeichnis unter einem root-eigenen Elternverzeichnis (`BindPaths`), Übernahme in die Fallablage unprivilegiert. Kein Verzeichnisdeskriptor angehängter Host-Bäume (siehe Befund 1). Nicht praktisch erprobt.
- **Code:** Helfer und Units nur aus root-eigenem, signiertem Release (`python3 -I`); keine Module, Skripte oder Konfiguration aus beschreibbaren Orten. `triage.env` bleibt `root 0600`.
- **Audit (Journal, root):** jeder Befehl mit Peer-UID, Gerät, `diskseq`, Job-ID, Ergebnis/Fehlercode; Start/Ende/Abbruch jeder Unit.
- **Fehlercodes:** `E_SCHEMA`, `E_PEER`, `E_SYSTEM_DISK`, `E_NOT_REMOVABLE`, `E_IDENTITY_CHANGED`, `E_LOCKED`, `E_BUSY`, `E_INTERNAL`.
- **Verbindungsabbruch:** Jobs laufen weiter und bleiben über `job_status` abrufbar. **Absturz:** `systemd` beendet abhängige Units (`BindsTo=`), Neustart räumt Reste in `/run` auf; Teilinventar bleibt wiederaufnehmbar.

### Zielarchitektur

```
Browser ─ nginx ─ triagebox-web   (keine Capabilities, keine Geräte, kein usbmuxd-Socket)
                    │ SOCK_SEQPACKET + SO_PEERCRED, feste Befehle
                    ▼
              triagebox-helper    (root: SYS_ADMIN, SETUID, SETGID; kein Netz; eigener Mount-Namespace)
                    │ startet Units, übergibt nur Deskriptoren
                    ├── Scan-Job  (triagebox-scan, DAC_READ_SEARCH, leere Wurzel, abgehängter Mount)
                    ├── TSK-Job   (dynamisch, keine Capability, ein Gerät read-only)
                    └── Parser    (Alpha 90, unverändert)
          triagebox-mobile        (eigener Benutzer; ADB auf Unix-Socket; idevice*/ifuse)
          usbmuxd                 (bereits Benutzer usbmux)
```

### Updates, Neustart, Aus

Der Helfer begrenzt auf feste Aktionen, verweigert sie bei laufender Arbeit und drosselt Wiederholungen. Der Updater installiert nur signierte, neuere Versionen; das Offline-Paket wird in einem Durchgang gelesen und geprüft entpackt (Codeprüfung, nicht angegriffen getestet). **Ein übernommener Webdienst kann trotzdem** neu starten, ausschalten und die Installation eines echten neueren Releases auslösen.

### Was Privilegientrennung allein nicht verhindert

- Lesen, Verändern, Löschen aller Falldaten, Berichte und webseitigen Auditprotokolle durch den Webdienst; Mitlesen der eingegebenen Passphrase.
- Falsche Anzeige gegenüber dem Bediener; Auswurf und Sichtung angeschlossener Medien im Rahmen der Befehle.
- Schwachstellen in Kernel-Dateisystemtreibern und in `ntfs-3g` (läuft als root) durch präparierte Medien.
- **Lieferkette:** Online-Updates installieren `pip` und Python-Abhängigkeiten aus PyPI als root; die Release-Signatur deckt sie nicht ab.
- `usbmuxd` bleibt für andere lokale Benutzer erreichbar; kein HTTPS; physischer Zugriff.

## Systemmigration (Entwurf, nichts ausgeführt)

| Nr. | Inhalt |
|---|---|
| 0001 | Benutzer/Gruppen `triagebox-web`, `-scan`, `-mobile`, Datengruppe; udev-Regel |
| 0002 | Helfer-Socket und -Service, Spool-Verzeichnis, Jobverzeichnis |
| 0003 | Mobil-Dienst, `adbkey` kopieren |
| 0004 | Eigentümerwechsel der Datenverzeichnisse |
| 0005 | Web- und Scan-Units, Aktivierung |

Neue Systempakete sind nicht nötig. Der Runner braucht neue Operationen (Eigentümerwechsel, Unit aktivieren, udev-Regel, Unit-Sicherung) und erweiterte erlaubte Ziele.

**Vorprüfungen:** Code und `.venv` root-eigen; Webbenutzer kann Code- und Datenpfad traversieren (Installation unter einem `0700`-Home würde scheitern); Datenverzeichnisse liegen im Codebaum (`/opt/triagebox/{casefiles,settings,…}`) – nur diese wechseln den Eigentümer, nie ihre Eltern.

**Eigentümerwechsel (S6, 20.008 Objekte):** Vorabinventar mit SHA-256 und Alt-Eigentümer in 1,7 s (VM) als dauerhaftes Journal; Abweisung von Hardlinks, Sonderobjekten, fremden und gebundenen Mounts; keine Symlink-Verfolgung; nach `SIGKILL` bei 7.000 Objekten vollständig fortgesetzt; Inhalte, Rechte, mtime identisch; fremde Dateien unberührt; Rücknahme stellt den Ausgangszustand her; nachträglich entstandene Objekte brechen ab. `ctime` ändert sich zwangsläufig – dokumentieren.

### Wiederherstellung – vor AP6 zu entscheiden

Der Alpha-90-Updater führt den Wechsel aus. Er kennt nur Systemgeneration 1, stellt nach einem Fehlschlag keine Unit-Dateien wieder her und lässt bei Generation 2 die Box gestoppt. Der Healthcheck prüft nur den Webdienst.

- **Empfohlen – zwei Stufen:** *Alpha 91* bringt nur Additives (Benutzer, Helfer, neuer Updater, der Units, Eigentümer und Symlink gemeinsam zurücksetzen und den Helfer mitprüfen kann); der Dienst bleibt root, Rückfall auf 90 möglich. *Alpha 92* schaltet um – mit genau diesem erprobten Updater. Nachteil: ein Release mehr.
- **Alternative – ein Release:** Alpha 91 bringt ein root-Werkzeug `triagebox-recover` mit (Journal, Unit-Sicherungen, Symlink, Zustand). Schlägt das Update fehl, ist die Box bis zu einem Eingriff an der Konsole außer Betrieb.

In beiden Fällen gehört der praktische Wiederherstellungstest (Abbruch an jeder Stelle) zur Abnahme. Geprüft ist bisher nur der Eigentümer-Teil.

## Nächster Schritt

**AP1:** alle privilegierten Aufrufe (`device.py`, `layout.py`, `fast_inventory.py`, `scanner.py`, `web.py`, `parser_sandbox.py`) hinter eine interne Schnittstelle legen, noch im selben Prozess und ohne Verhaltensänderung; dabei `parser_sandbox.mode()` auf „nie still ungeschützt“ umstellen. Vorab nur die Entscheidung ein- oder zweistufig (bestimmt AP6, nicht AP1).

## Reproduktion

```
triagebox-testenv/host/vm.sh rollback s07-ci-alpha89-fixtures
triagebox-testenv/host/upload.sh afd9e82
cd forensic-triage/experiments/alpha91-ap0 && ./run.sh s1   # s2, s3, s3b, s4, s5 (ARM64-Gast), s6
```
