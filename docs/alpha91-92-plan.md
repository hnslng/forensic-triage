# Alpha 91/92 – Privilegientrennung: Entwicklungsplan

Stand 20. Dezember 2026. **Zweistufige Auslieferung genehmigt (20.12.2026):** Alpha 91 bereitet vor und bringt einen rückfallfähigen Updater, Alpha 92 aktiviert die Privilegientrennung. Sicherheit, verlässliche Updates und Wiederherstellbarkeit haben Vorrang vor Tempo. AP0 ist abgeschlossen; die AP0-Erkenntnisse sind **verbindliche Architekturvorgaben**. Nachweise, Befehlsliste, Protokollregeln und Risiken: [alpha91-ap0-feasibility.md](alpha91-ap0-feasibility.md).

## 1. Ziel und Grenzen

Kein Prozess, der HTTP-Daten oder fremde Datei-/Archivinhalte verarbeitet, läuft als UID 0. Root bleibt nur ein kleiner Gerätehelfer mit fester Befehlsliste und der Updater. Auslieferung als Systemmigration über den Updater der Generation 2 – keine Neuinstallation.

Nicht Teil von Alpha 91: HTTPS, neue Zeitstempel- oder Stichwortsemantik, Vorschau, neue Erkennungsregeln.

## 2. Bestand: Was heute root braucht (Alpha 90)

| Funktion | Stelle | Künftig |
|---|---|---|
| `blockdev --setro` / `--getro` | `device.py` | Helfer |
| `blkid -p`, Identität, Lesen des Blockgeräts | `layout.py`, `device.py` | Helfer |
| `mount` / `umount` | `fast_inventory.py` | Helfer |
| `mmls`, `fls`, `fsstat` | `scanner.py` | Sandbox wie die Parser (nur Deskriptor) |
| Inventar lesen (fremde UIDs, `0600`) | `evidence_access.py` | Scan-Benutzer mit `CAP_DAC_READ_SEARCH` |
| Prüfung fremder Mounts (`/proc/1/mountinfo`) | `device.py` | voraussichtlich ohne root (zu klären: `hidepid`) |
| Auswurf, `udevadm`, Neustart/Aus, Start der Update-Unit | `web.py` | Helfer |
| `adb`, `idevice*`, `ifuse` | `android.py`, `iphone.py` | eigener Benutzer `triagebox-mobile` (AP7, umgesetzt); `ifuse` wird nicht mehr benutzt |
| `lsblk`, sysfs | `web.py`, `device.py` | ohne root |

## 3. Zielarchitektur (nach AP0)

```
Browser ── nginx ── triagebox-web (keine Capabilities, keine Geräte)
                        │ SOCK_SEQPACKET, SO_PEERCRED, feste Befehle
                        ▼
                    triagebox-helper (root: SYS_ADMIN, SETUID, SETGID; kein Netz)
                        │ startet Units, übergibt nur Deskriptoren
                        ├── Scan-Job  (DAC_READ_SEARCH, leere Wurzel, abgehängter Mount)
                        ├── TSK-Job   (keine Capability, Gruppe disk/cdrom, ein Gerät read-only)
                        └── Parser    (Alpha 90, unverändert)
                    triagebox-mobile (ADB auf Unix-Socket, idevice*)
                    usbmuxd          (läuft bereits als Benutzer usbmux)
```

**Helfer-Befehle (abschließend):** `start_scan`, `job_status`, `cancel_scan`, `eject`, `reactivate`, `power`, `update`. Einhängen und Parserstart sind interne Schritte des Jobs; der Webdienst erhält nie Deskriptoren.

**Verbindliche Regeln aus AP0:**

- Verzeichnisdeskriptoren nur von **abgehängten** Mounts (`umount -l`), auch nicht für die Ausgabe.
- Root löst keinen vom Webdienst beschreibbaren Pfadbestandteil auf.
- TSK-Sandbox mit gebundener `/etc/localtime` (sonst verschobene Zeitstempel) und Selbsttest des Gerätefilters (sonst Fail-open).
- Parser: Aufrufer ohne root darf nie „ungeschützt parsen“ bedeuten.

## 4. Probenergebnisse

| Probe | Ergebnis |
|---|---|
| S1 TSK ohne root | ja, ohne Capability (systemd 257 x86 und 252 ARM64) |
| S2 Mount im Helfer | ja, nur mit abgehängtem Mount; `DAC_READ_SEARCH` für den Scan nötig |
| S3 Mobilgeräte | Rechte geklärt; Android-Protokoll mit nachgebildetem Telefon geprüft (AP7); iPhone-Kopplung braucht echte Geräte. `ifuse` entfällt |
| S4 Helfer-Prototyp | drei Capabilities genügen |
| S6 Eigentümerwechsel | wiederaufnehmbar und umkehrbar (synthetisch) |

## 5. Arbeitspakete

### Alpha 91 – Vorbereitung und rückfallfähige Updatearchitektur (Betriebsmodell unverändert: Dienst bleibt root)

| AP | Inhalt | Fertig, wenn |
|---|---|---|
| 0 | Proben, Skripte und Bericht versioniert (`experiments/alpha91-ap0/`, `docs/alpha91-ap0-feasibility.md`) | **abgeschlossen** |
| 1 | Alle privilegierten Aufrufe hinter eine zentrale interne Schnittstelle (`privileged.py`, selber Prozess); ungeschütztes Parsen grundsätzlich verweigert | Architekturtest: kein privilegiertes Werkzeug außerhalb; alle Tests grün; Scan in DEV unverändert |
| 2 | Abhängigkeiten: gesperrte Hashliste im signierten Release (`pip --require-hashes`, kein unsigniertes `pip --upgrade`, keine Build-Isolation aus PyPI) | Online-Update installiert nur Pakete mit Hash aus dem signierten Baum; manipuliertes Paket wird abgewiesen |
| 3 | Getrennte Bereiche: Upload-Spool (web-schreibbar), Konfiguration, privilegierter Migrations-/Wiederherstellungsbereich (nur root); Updater schreibt nie als root über web-beschreibbare Pfade | Pfadtest mit Symlinks in Spool und Einstellungen; root folgt keinem |
| 4 | Rückfallfähiger Updater: Transaktionsjournal (fsync) mit Sicherung aller Dienstdateien, nginx/journald, Prüfschlüssel, Benutzer/Gruppen, Eigentümer, Konfiguration und Laufzeitlink; Wiederherstellungsdienst beim Booten vor dem Webdienst; Healthcheck auch für den Helfer | Stromausfall/`SIGKILL` an jedem Schritt (systematisch, VM hart aus) führt nach dem Neustart deterministisch zum alten oder neuen, vollständigen Zustand |
| 5 | Root-Helfer vorbereitet (Protokoll, Schema, `SO_PEERCRED`, Sperren, Audit), installiert, aber **nicht** von Scan/Web genutzt | Negativtests und Fuzzing: unbekannte Befehle, fremde Benutzer, Systemdatenträger, Identitätswechsel, Übergröße abgewiesen |
| 6 | Abnahme Alpha 91 (Umfang am 30.12.2026 gekürzt): Neuinstallation, Updates ab 91 online und offline, Abbruch-, Fälschungs- und Wiederherstellungstests. Updates von Alpha 90 und älter entfallen | Abnahmebericht; Veröffentlichung nur nach ausdrücklicher Freigabe |

Alpha 91 bleibt **Systemgeneration 1 und rückwärtskompatibel**: Der Alpha-90-Updater, der das Update auf 91 ausführt, hat noch keinen Wiederherstellungsmechanismus. Deshalb bringt 91 nur Additives mit, das Alpha 90 nicht stört.

### Alpha 92 – Aktivierung (Alpha 91 ist notwendiges Zwischenupdate: `minimum_installed_version: 0.2.0a91`)

| AP | Inhalt |
|---|---|
| 7 | Mobil-Dienst getrennt (vor dem Rechteentzug des Webdienstes); ADB auf Unix-Socket, `adbkey` übernehmen |
| 8 | Scan-Benutzer mit `CAP_DAC_READ_SEARCH`, sofort abgehängte Mounts, begrenzte Dateisystemsicht und Geräterechte; TSK-Sandbox ohne Capability, mit Zeitzone und Gerätefilter-Selbsttest; Parser über den Helfer |
| 9 | Webdienst unprivilegiert, Helfer aktiv, Automount-udev-Regel |
| 10 | Kontrollierte Eigentümermigration (Journal, Vorher-/Nachher-Prüfsummen, wiederaufnehmbar, umkehrbar) |
| 11 | Vollständige Installations-, Update-, Abbruch- und Wiederherstellungstests; Pi-Abnahme vor Einsatzfreigabe |

## 6. Migrationen und Wiederherstellung

`0001-root-helper` Helfer-Units, ausgeschaltet (Alpha 91) · in Alpha 92: `0002-mobile-service` Telefon-Dienst mit Benutzer (AP7) · `0003-scan-service` Scan-Benutzer, Helfer eingeschaltet (AP8) · `0004` und `0005` entfallen: Der Updater von Alpha 91 lehnt neue Operationen ab, der Eigentümerwechsel läuft mit Protokoll in der Startvorbereitung des Webdienstes (AP10), die Units kamen mit AP8/AP9. Keine neuen Systempakete.

Neue Operationen bringt der Migrationsrunner aus dem verifizierten Kandidaten selbst mit. Der Alpha-90-Updater stellt nach einem Fehlschlag keine Unit-Dateien wieder her und blockiert bei Systemgeneration 2 den Rückfall.

**Entschieden:** zweistufig (Abschnitt 5). Benutzer-, Eigentümer- und Rechtemigrationen kommen erst mit Alpha 92 und laufen unter dem Alpha-91-Updater mit Journal und Boot-Wiederherstellung. Eine reine Exception-Behandlung genügt nicht.

Alpha 91: `minimum_updater_generation: 2`, `minimum_installed_version: 0.2.0a90`. Alpha 92: Updater-Generation 3, `minimum_installed_version: 0.2.0a91`. Jedes Release **signiert** (`scripts/sign_release.py`).

## 7. Abnahmekriterien

- Webdienst, Scan, TSK, Parser nachweislich nicht UID 0.
- Helfer nimmt nur die dokumentierten Befehle an.
- Unverändert: Schreibschutz, Identitätsbindung, Teilinventar und Wiederaufnahme, Aktionssperren, Parser-Sandbox, historische Fälle, Zugangsdaten.
- Neuinstallation sowie Updates online und offline ab Alpha 91 (Altversionen entfallen, Entscheidung 30.12.2026).
- Pi: Vor Einsatzfreigabe Abnahme auf ARM64 (systemd 252) – nicht aus VM-Werten ableitbar.

## 8. Exakt nächster Schritt

**AP1** umgesetzt (Abnahme in der DEV-VM siehe [Entwicklungsstand](alpha91-development-status.md)); **AP2** abgeschlossen. **AP3** abgeschlossen (Commit `399c880`). **AP4** abgeschlossen (Commit `f95b017`). **AP5** abgeschlossen (Commit `9cdf2e8`). **AP6** abgeschlossen (geprüfter Stand `5b0f1b7`, nur DEV-VM). Alpha 91 ist nicht veröffentlicht; Merge, Signatur, Tag und Release brauchen eine ausdrückliche Freigabe. Nächster Schritt: **AP7** (Mobil-Dienst getrennt, erster Teil von Alpha 92).

**AP7** abgeschlossen (Commit `00df483`, nur DEV-VM, ohne echte Telefone). **AP8** abgeschlossen (Commit `c715b78`, nur DEV-VM, ohne echte Medien). **AP9** abgeschlossen (Commit `5436dee`, nur DEV-VM, ohne echte Hardware). **AP10** abgeschlossen (Commit `9853f26`, nur DEV-VM, ohne echte Hardware). **AP11** Gesamtprüfung in der DEV-VM abgeschlossen (Commit `36a1830`), Pi-Abnahme offen. Veröffentlichung von Alpha 91 und 92 nur nach Freigabe.
