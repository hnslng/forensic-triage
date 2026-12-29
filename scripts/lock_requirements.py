#!/usr/bin/env python3
"""Write deploy/requirements.lock: exact versions and SHA-256 of every permitted wheel.

Development tool, never run on a device. Asks the public PyPI JSON API for the versions
given in PINS and records only wheels for the supported targets (CPython 3.11-3.13, glibc
Linux on x86_64 and aarch64, or pure Python). Source distributions are never listed, so
nothing is built on the device. The lock is part of the signed release tree; the updater
installs with ``pip --require-hashes`` and therefore accepts only these exact files.

    python3 scripts/lock_requirements.py            # rewrite the lock
    python3 scripts/lock_requirements.py --check    # fail if PyPI and the lock differ
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

LOCK = Path(__file__).resolve().parents[1] / "deploy" / "requirements.lock"
PYTHONS = ("311", "312", "313")
MACHINES = ("x86_64", "aarch64")
# Direct dependencies from pyproject.toml and everything they need. pip refuses to install
# in hash mode if a transitive dependency is missing here.
PINS = {
    # runtime
    "PyYAML": "6.0.3", "reportlab": "5.0.1", "pycdlib": "1.20.0",
    "pillow": "12.3.0", "charset-normalizer": "3.5.1",
    # tests (the updater runs the suite on the device before switching)
    "pytest": "9.1.1", "pytest-cov": "7.1.0", "coverage": "7.15.4", "iniconfig": "2.3.0",
    "packaging": "26.3", "pluggy": "1.6.0", "Pygments": "2.21.0",
}
HEADER = """\
# Erzeugt von scripts/lock_requirements.py - nicht von Hand bearbeiten.
# Exakte Versionen und SHA-256 aller zulaessigen Wheels (CPython 3.11-3.13, Linux glibc
# x86_64/aarch64 oder reines Python). Teil des signierten Release-Baums; Installation nur
# mit: pip install --require-hashes --only-binary=:all: -r deploy/requirements.lock
"""


def supported(filename: str) -> bool:
    match = re.fullmatch(r".+?-[^-]+(?:-\d[^-]*)?-([^-]+)-([^-]+)-([^-]+)\.whl", filename)
    if not match:
        return False
    pythons, abis, platforms = (part.split(".") for part in match.groups())
    if platforms == ["any"]:
        return "none" in abis and any(tag.startswith("py3") for tag in pythons)
    if not any(p.startswith("manylinux") and p.endswith(MACHINES) for p in platforms):
        return False
    if "abi3" in abis:
        return any(re.fullmatch(r"cp3\d+", tag) and int(tag[3:]) <= 11 for tag in pythons)
    # abi must equal the interpreter tag: free-threaded builds (cp313t) are not used
    return any(f"cp{version}" in pythons and f"cp{version}" in abis for version in PYTHONS)


def wheels(name: str, version: str) -> list[tuple[str, str]]:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 - fixed https host
        data = json.load(response)
    if data["info"].get("yanked"):
        raise SystemExit(f"{name} {version} wurde zurueckgezogen (yanked)")
    found = sorted((item["filename"], item["digests"]["sha256"]) for item in data["urls"]
                   if item["packagetype"] == "bdist_wheel" and supported(item["filename"]))
    if not found:
        raise SystemExit(f"keine passenden Wheels fuer {name} {version}")
    return found


def render() -> str:
    parts = [HEADER]
    for name, version in sorted(PINS.items(), key=lambda item: item[0].casefold()):
        found = wheels(name, version)
        parts.append("\n" + "".join(f"# {filename}\n" for filename, _digest in found))
        lines = [f"{name}=={version}", *(f"    --hash=sha256:{digest}" for _filename, digest in found)]
        parts.append(" \\\n".join(lines) + "\n")
    return "".join(parts)


def main() -> int:
    options = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    options.add_argument("--check", action="store_true")
    args = options.parse_args()
    text = render()
    if args.check:
        same = LOCK.is_file() and LOCK.read_text(encoding="utf-8") == text
        print("Sperrliste aktuell" if same else "Sperrliste weicht von PyPI ab")
        return 0 if same else 1
    LOCK.write_text(text, encoding="utf-8")
    print(f"{LOCK}: {len(PINS)} Pakete, {text.count('--hash=')} Wheels")
    return 0


if __name__ == "__main__":
    sys.exit(main())
