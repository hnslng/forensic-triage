#!/usr/bin/env python3
"""Release acceptance, driven from the Mac against the DEV VM (see docs/local-ci.md).

Runs the full and linux levels, then installation and update paths from DEV snapshots.
Every scenario starts with a snapshot rollback of the DEV VM; the VM is left on the
CI snapshot. The LIVE VM is never touched.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
ENVDIR = Path(os.environ.get("TBX_TESTENV") or REPO.parent / "triagebox-testenv")
CI_SNAPSHOT = os.environ.get("TBX_SNAPSHOT_CI", "s05-ci-ready")
PREVIOUS = os.environ.get("TBX_SNAPSHOT_PREVIOUS", "s03-alpha86-baseline")      # previous release installed
LATEST = os.environ.get("TBX_SNAPSHOT_LATEST", "s06-alpha88-baseline")          # last published release installed
LATEST_VERSION = os.environ.get("TBX_LATEST_VERSION", "v0.2.0-alpha.88")
# Alpha 90: further installed releases to update from (skipped releases), e.g.
# TBX_EXTRA_BASELINES="s11-alpha85-baseline,s09-alpha89-baseline"
EXTRA_BASELINES = [s for s in os.environ.get("TBX_EXTRA_BASELINES", "").split(",") if s.strip()]

steps: list[dict] = []
log_dir: Path


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(REPO), *args], check=True, capture_output=True, text=True).stdout.strip()


def run(label: str, command: list[str], expect: tuple[str, ...] = (), timeout: int = 3600) -> bool:
    print(f"== {label}", flush=True)
    started = time.monotonic()
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, errors="replace")
        output, code = done.stdout + done.stderr, done.returncode
    except subprocess.TimeoutExpired:
        output, code = "Zeitlimit", 124
    missing = [pattern for pattern in expect if not re.search(pattern, output)]
    ok = code == 0 and not missing
    name = f"{len(steps) + 1:02d}-" + re.sub(r"[^A-Za-z0-9]+", "-", label).strip("-")[:70] + ".log"
    (log_dir / name).write_text(output, encoding="utf-8")
    steps.append({"name": label, "status": "ok" if ok else "failed", "exit_code": code,
                  "missing_evidence": missing, "seconds": round(time.monotonic() - started, 1), "log": name})
    print(f"   {'ok' if ok else 'FEHLER'}  {steps[-1]['seconds']} s" + (f"  erwartet: {missing}" if missing else ""), flush=True)
    verdict = re.search(r"^ERGEBNIS: (\S+)", output, re.M)
    if verdict:
        steps[-1]["note"] = verdict[1]
    if not ok:
        print("\n".join(output.splitlines()[-20:]))
    return ok


def skip(label: str, reason: str) -> None:
    steps.append({"name": label, "status": "skipped", "note": reason, "seconds": 0})
    print(f"== {label}\n   übersprungen: {reason}")


def dev(command: str) -> list[str]:
    return ["ssh", "-F", str(ENVDIR / "ssh_config"), "triagebox-dev", command]


def restore(snapshot: str) -> bool:
    if not run(f"DEV auf {snapshot} zurücksetzen", [str(ENVDIR / "host/vm.sh"), "rollback", snapshot], timeout=600):
        return False
    for _ in range(60):
        if subprocess.run(dev("true"), capture_output=True).returncode == 0:
            return True
        time.sleep(4)
    return False


def upload(commit: str) -> bool:
    return run("Prüfling und Harness übertragen", [str(ENVDIR / "host/upload.sh"), commit])


def installed(tag: str) -> bool:
    version = tag.removeprefix("v").replace("-alpha.", "a").replace("-beta.", "b").replace("-rc.", "rc")
    return run(f"Installierter Dienst: Version {version}", dev("sudo -n tbx-itest run status"),
               (rf"forensic-triage-web {re.escape(version)}\n", r"(?m)^active\nactive$"))


def service_scans(fixtures: tuple[str, ...] = ("fat32", "ntfs")) -> None:
    for fixture in fixtures:
        run(f"Dienstscan über nginx ({fixture}, Archivsuche)", dev(f"sudo -n tbx-itest run e2e {fixture}"),
            (r'scan: 201 .*"scan_status": "complete", "files": 12,', r'"entries_indexed": 5',
             # Alpha 90+: parsers run in the transient systemd sandbox (before: privilege drop to nobody).
             r"parser: .*('privileges': 'dropped'|'kind': 'systemd')"))


def update_path(kind: str, base: str, label: str, tag: str, published: bool, commit: str) -> None:
    """Update one baseline; case data, configuration, credentials and protections must survive."""
    if not (restore(base) and upload(commit)):
        return
    # A published tag is fetched from GitHub by the online updater; otherwise a VM-local origin serves it.
    if not (published and kind == "Online") and not run(
            "Lokalen Test-Ursprung in der VM anlegen", dev(f"sudo -n tbx-itest run local-release {tag}"),
            (r"updater would pick: " + re.escape(tag),)):
        return
    if not run(f"Testfalldaten vor dem {kind}-Update anlegen", dev("sudo -n tbx-itest run preserve before"),
               (r"PRESERVE vorher",)):
        return
    suite = "online-update" if kind == "Online" else f"offline-update {tag}"
    if run(f"{kind}-Update {label} ({base})", dev(f"sudo -n tbx-itest run {suite}"), (r"STATE=installed",)):
        installed(tag)
        run(f"Daten, Konfiguration und Schutz nach dem {kind}-Update {label}", dev("sudo -n tbx-itest run preserve after"),
            (r"PRESERVE nachher: ok", r"PRESERVE Konfiguration/Schutz: ok"))
        service_scans()


def main() -> int:
    global log_dir
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("ref", nargs="?", default="HEAD")
    parser.add_argument("--skip-suites", action="store_true", help="full/linux nicht erneut ausführen (Bericht vermerkt es)")
    args = parser.parse_args()
    commit = git("rev-parse", "--verify", args.ref + "^{commit}")
    raw = re.search(r'^version = "([^"]+)"', git("show", f"{commit}:pyproject.toml"), re.M).group(1)
    match = re.fullmatch(r"(\d+\.\d+\.\d+)(a|b|rc)(\d+)", raw)
    if not match:
        raise SystemExit(f"unerwartete Version {raw}")
    channel = {"a": "alpha", "b": "beta", "rc": "rc"}[match[2]]
    tag = f"v{match[1]}-{channel}.{match[3]}"
    published = git("ls-remote", "origin", f"refs/tags/{tag}^{{}}").split("\t")[0] == commit
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_dir = ENVDIR / "reports/release" / f"{stamp}-{commit[:7]}"
    log_dir.mkdir(parents=True)
    started = time.monotonic()
    print(f"Release-Abnahme {tag} {commit[:7]} ({'veröffentlicht' if published else 'unveröffentlichter Kandidat'})")

    try:
        if args.skip_suites:
            skip("Stufen full und linux", "auf Wunsch nicht erneut ausgeführt (--skip-suites)")
        elif restore(CI_SNAPSHOT) and upload(commit):
            run("Stufe full", [str(HERE / "remote.sh"), "full", commit], (r"ERGEBNIS: PASS",))
            run("Stufe linux", [str(HERE / "remote.sh"), "linux", commit], (r"ERGEBNIS: PASS",))

        if restore(CI_SNAPSHOT) and upload(commit):
            if run("Neuinstallation mit dem Projekt-Installer", dev(f"sudo -n tbx-itest run fresh-install {tag}"),
                   (r"installiert", r"(?m)^active\nactive$")):
                installed(tag)
                service_scans(("fat32", "ntfs", "fat32-nopart", "ntfs-nopart"))

        for kind in ("Online", "Offline") if PREVIOUS else ():   # empty snapshot name: no such baseline is supported
            update_path(kind, PREVIOUS, "vom Vorgänger", tag, published, commit)

        if not LATEST:
            skip("Updates von älteren Releases", "nicht im Abnahmeumfang (kein Ausgangssnapshot angegeben)")
        elif tag == LATEST_VERSION:
            skip("Update vom letzten veröffentlichten Release", f"Prüfling trägt selbst die Version {LATEST_VERSION}; "
                 "ein Update auf dieselbe Version gibt es nicht")
        else:
            for kind in ("Online", "Offline"):
                update_path(kind, LATEST, "vom letzten Release", tag, published, commit)
        for base in EXTRA_BASELINES:
            for kind in ("Online", "Offline"):
                update_path(kind, base.strip(), f"von {base.strip()}", tag, published, commit)
    finally:
        restore(CI_SNAPSHOT)

    failed = [s["name"] for s in steps if s["status"] == "failed"]
    skipped = [s["name"] for s in steps if s["status"] == "skipped"]
    result = "FAIL" if failed else "PASS"
    data = {"kind": "Lokale Release-Abnahme (kein GitHub-Actions-Lauf)", "result": result, "commit": commit, "tag": tag,
            "published": published, "finished_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "seconds": round(time.monotonic() - started, 1), "runner_commit": git("rev-parse", "HEAD"),
            "dirty_worktree": bool(git("status", "--porcelain")), "snapshots": [CI_SNAPSHOT, PREVIOUS, LATEST, *EXTRA_BASELINES], "steps": steps,
            "notes": ["Offline-Pakete werden mit einem nur in der VM erzeugten Test-Schlüssel signiert; die "
                      "Selbstprüfung des Bau-Werkzeugs gegen den Projektschlüssel wird dabei übersprungen.",
                      "amd64-VM; keine Raspberry-Pi-Prüfung."]}
    (log_dir / "report.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [f"# {data['kind']}", "", f"**{result}** · {tag} · `{commit}` · {data['seconds']} s", "",
             "| Schritt | Ergebnis | s |", "|---|---|---|"]
    lines += [f"| {s['name']} | {s['status']}{' – ' + s['note'] if s.get('note') else ''} | {s['seconds']} |" for s in steps]
    lines += [""] + [f"- {n}" for n in data["notes"]]
    (log_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nERGEBNIS: {result}" + (f" | fehlgeschlagen: {failed}" if failed else "") + (f" | übersprungen: {skipped}" if skipped else ""))
    print(f"Bericht: {log_dir / 'report.md'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
