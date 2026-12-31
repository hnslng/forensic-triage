# Lokale CI und Test-Deployment

Alle Prüfungen laufen ohne GitHub Actions. Ein lokaler Prüflauf ist **kein** GitHub-Actions-Lauf und wird nicht als solcher bezeichnet.

## Grundsatz

`scripts/ci/run.py` liest die Befehle aus `.github/workflows/tests.yml` des **geprüften Stands** und führt sie lokal aus. Jede Prüfung ist damit nur einmal definiert. Ein Workflow-Schritt, den der Runner nicht kennt, gilt als Fehler.

## Umgebungen

| Umgebung | Zweck |
|---|---|
| Entwicklungsrechner (Mac) | Entwicklung, `test-quick.sh` |
| DEV-VM `triagebox-dev` | vollständige Prüfungen, Linux-Integration, Installation und Update; Snapshots werden zurückgesetzt |
| LIVE-VM `triagebox-live` | dauerhafte Testinstallation, manuelle Sichtungen; wird von Prüfläufen nicht berührt |

SSH-Konfiguration, VM-Skripte, Snapshots und die Integrations-Harness liegen **außerhalb** des Repositorys im Ordner `TBX_TESTENV` (Standard: `../triagebox-testenv`). Im Repository stehen keine Adressen und keine Zugangsdaten. Nur synthetische Daten verwenden.

## Befehle

| Befehl | Wo | Inhalt |
|---|---|---|
| `scripts/ci/test-quick.sh` | Mac oder VM | Python-Tests, JavaScript- und Shell-Syntax, Python-Syntax, `git diff --check` |
| `scripts/ci/test-full.sh` | Mac oder VM | zusätzlich alle Browserregressionen in Chromium und WebKit |
| `scripts/ci/remote.sh quick\|full\|linux [REF\|WORKTREE]` | Mac → DEV | Stufe für einen Commit in der DEV-VM; Bericht wird zurückkopiert |
| `scripts/ci/test-linux-integration.sh` | nur root, markierte Test-VM | Root-Schritte des Workflows und VM-Harness (virtuelle USB-Sticks, Hashvergleich, Parser-Sandbox) |
| `scripts/ci/test-release.sh [REF]` | Mac → DEV | `full`, `linux`, Neuinstallation (auch Medien ohne Partitionstabelle), Online- und Offline-Update vom Vorgänger und vom letzten Release, jeweils mit Erhalt von Testfalldaten, Konfiguration und Zugangsdaten sowie Schutz- und Sperrenprüfung, Dienstscans |
| `scripts/deploy-test-vm.sh REF` | Mac → LIVE | kontrolliertes Deployment |

Ohne `--ref` prüfen `test-quick.sh` und `test-full.sh` eine Kopie des Arbeitsverzeichnisses. `TBX_CI_PYTHON` wählt den Interpreter (mindestens 3.11), `TBX_CI_VENV` verwendet eine vorhandene Umgebung wieder (dann ohne Installationsprüfung). Node und das Netz für `pip` und `npm` werden benötigt.

Exit-Codes: `0` bestanden (auch mit ausschließlich bekannten oder als instabil ausgewiesenen WebKit-Fehlern), `1` fehlgeschlagen (mit `--strict` auch bei bekannten oder instabilen Fehlern), `2` Umgebung ungeeignet, `3` anderer Lauf aktiv.

## Ergänzungen Alpha 90

- Workflow-Schritt **„Archive parser sandbox starts from inside the real web service sandbox“** (Stufe `linux`): startet `python -m forensic_triage.parser_sandbox selftest` in einer transienten Unit mit den Härtungsoptionen des Scan-Vermittlers (bis Alpha 91: der Web-Unit) und prüft UID, Capabilities, seccomp, Netz und Dateisystemsicht beider Parserarten.
- Root-Tests in `tests/test_alpha90_parser_isolation.py` laufen nur als root auf einem systemd-Host (DEV-VM, Testlauf des Updaters) gegen die echte Sandbox.
- Harness-Suite `mtest` (nur DEV-VM): unveröffentlichtes Demo-Folgerelease `v0.2.0-alpha.900` mit einer echten, isolierten Systemmigration, signiert mit einem in der VM erzeugten Testschlüssel; Varianten für manipulierte, falsch signierte und fehlerhafte Migrationen.
- Leere Werte für `TBX_SNAPSHOT_PREVIOUS` und `TBX_SNAPSHOT_LATEST` lassen die Updates von älteren Releases weg (Alpha 91: nur Neuinstallation und Updates ab 91).
- `TBX_EXTRA_BASELINES` ergänzt die Release-Abnahme um weitere Ausgangsstände (z. B. Alpha 85 und Alpha 89).

## Zuordnung zum Workflow

| Workflow-Schritt | Lokal |
|---|---|
| checkout | Export des Commits in ein temporäres Verzeichnis |
| setup-python 3.11, setup-node 22 | Werkzeuge der DEV-VM; Abweichungen stehen im Bericht |
| Install package and test dependencies | quick, unverändert, in frischer virtueller Umgebung |
| Run automated tests | quick, unverändert |
| Run automated tests as root from a root-only copy | linux, unverändert |
| Validate nginx and systemd deployment templates | linux, unverändert |
| Parser privilege drop works under the real service sandbox | linux, unverändert |
| JavaScript syntax | quick, unverändert |
| Install isolated browser test dependency | full, unverändert |
| Install Chromium for offline UI tests | full, **abgewandelt**: ohne `--with-deps` (Systembibliotheken gehören zur VM), zusätzlich WebKit |
| Run synthetic browser regressions | full, zusätzlich Berichtsausgabe; WebKit als weiterer Lauf |

Unterschied zu GitHub: Debian 13 statt `ubuntu-latest`.

## Bekannte Browserfehler

`scripts/ci/known-failures.json` nennt Tests, die bereits mit früheren Releases fehlschlugen. Sie werden **ausgeführt**, im Bericht einzeln mit Ergebnis eines Einzellaufs aufgeführt und ergeben `PASS_WITH_KNOWN_FAILURES`. Jeder andere Fehler ergibt `FAIL`. Einzige Ausnahme ist der zusätzliche WebKit-Lauf: Schlägt dort ein nicht gelisteter Test im Gesamtlauf fehl und besteht im Einzellauf, lautet das Ergebnis `PASS_UNSTABLE` und der Test wird namentlich genannt (in der Linux-VM trat in jedem Lauf ein anderer solcher Test auf). Chromium, das der Workflow selbst ausführt, bleibt streng. Die Liste ist keine Freigabe; Einträge entfernen, sobald die Ursache behoben ist. Seit 31.12.2026 ist sie leer.

In den Browsertests ist die regelmäßige Statusabfrage der Oberfläche angehalten (`holdStatusPoll`) und der automatische Scanstart aus, weil beide sonst je nach Rechnergeschwindigkeit in einen Test hineinlaufen. Tests, die sie prüfen, lösen sie selbst aus (`runStatusPoll`, `autoScanToggle`).

## Berichte

Je Lauf `report.md`, `report.json`, JUnit-XML und Protokolle je Schritt. Ablage: `~/triagebox-ci-reports` beziehungsweise `TBX_CI_REPORTS`; über `remote.sh` und `test-release.sh` zusätzlich unter `TBX_TESTENV/reports/`. Berichte gehören nicht in Git.

## Arbeitsablauf

1. Entwickeln, `scripts/ci/test-quick.sh`.
2. Committen. `scripts/ci/remote.sh full HEAD` und `scripts/ci/remote.sh linux HEAD`.
3. `scripts/deploy-test-vm.sh HEAD`, manuell und mit USB-Teststick prüfen.
4. Vor einer Veröffentlichung: `scripts/ci/test-release.sh HEAD`.
5. Nach Abnahme auf GitHub veröffentlichen. Raspberry Pi nur bei größeren, getesteten Meilensteinen aktualisieren.

## Deployment

`scripts/deploy-test-vm.sh REF` verteilt nur Commits, nie Arbeitsstände.

- Ist `REF` das neueste veröffentlichte Release, startet der **offizielle Online-Updater** der Installation.
- Sonst müssen bestandene lokale Berichte der Stufen `full` und `linux` für genau diesen Commit vorliegen. Der Testweg läuft nur auf Maschinen mit `/etc/triagebox-test-vm`: Release-Verzeichnis vorbereiten und testen, dann Update-Sperre setzen, auf laufende Sichtung prüfen, Vorlagen anwenden, Laufzeitlink atomar umschalten, Healthcheck. Bei Fehler wird die Vorversion aktiviert.
- `--rollback` aktiviert die Vorversion, `--status` zeigt den Stand.

Fälle, Einstellungen, Konfiguration und Passphrase bleiben unberührt. Signaturprüfungen werden nicht verändert. Die Rückkehr zu einer älteren Version ändert keine Falldaten zurück; hat ein Kandidat Daten verändert, hilft nur ein Snapshot.

## Grenzen

amd64-VM statt Raspberry Pi: Laufzeiten, Speicherverhalten, Treiber und USB-Verhalten sind nicht übertragbar. Die ARM- und Hardwareabnahme auf dem Pi bleibt nötig.
