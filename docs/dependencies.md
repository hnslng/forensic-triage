# Python-Abhängigkeiten

Ab Alpha 91 installieren der Installer und der Online-Updater nur Pakete, die in `deploy/requirements.lock` stehen.

- Die Liste nennt für jedes direkte und indirekte Paket die exakte Version und die SHA-256 der zulässigen Wheels (CPython 3.11–3.13, Linux glibc auf x86_64 und aarch64, oder reines Python).
- Sie gehört zum signierten Release-Baum und wird erst nach der Signaturprüfung verwendet.
- Installiert wird mit `pip --require-hashes --only-binary=:all:`. Eine andere Datei, eine fehlende Prüfsumme oder ein nicht gelistetes indirektes Paket bricht das Update ab, bevor umgeschaltet wird. Die laufende Version bleibt aktiv.
- pip selbst stammt aus dem Debian-Paket und wird nicht aus PyPI aktualisiert. Das Projekt wird ohne Netz mit dem mitgelieferten Build-Backend installiert.
- Der Installer ersetzt die Pakete auch in einer vorhandenen `.venv` (`--force-reinstall`), weil pip bereits installierte Versionen sonst ungeprüft übernimmt.

## Grenzen

- **Update von Alpha 90 auf 91:** Online führt es noch der Alpha-90-Updater aus, also ohne Hashliste. Geschützt sind Neuinstallationen von Alpha 91 und Online-Updates, die Alpha 91 oder neuer ausführt.
- **Offline-Updates** laden nichts aus dem Netz, übernehmen aber die vorhandene Python-Umgebung, ohne sie gegen die Liste zu prüfen. Ein Gerät, das nur offline aktualisiert wird, behält seine früher installierten Pakete.
- Andere Architekturen (32-Bit-ARM) und Python-Versionen haben keine gelisteten Binärpakete; die Installation bricht dort ab.
- Die Hashliste belegt, dass genau die geprüften Dateien installiert werden, nicht dass deren Inhalt fehlerfrei ist.

## Liste ändern

Versionen in `scripts/lock_requirements.py` (`PINS`) anpassen, das Skript auf einem Entwicklungsrechner ausführen, den Unterschied prüfen und alle Tests laufen lassen. `--check` vergleicht die Liste mit PyPI.
