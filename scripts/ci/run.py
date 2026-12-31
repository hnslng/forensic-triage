#!/usr/bin/env python3
"""Local replacement for the GitHub Actions workflow.

The commands are read from ``.github/workflows/tests.yml`` of the revision under
test and executed locally, so there is only one definition of every check. A
workflow step this runner does not know is a failure, never a silent skip.

Levels: quick (Python, static checks), full (quick + Chromium and WebKit),
linux (root-only workflow steps and the VM integration harness).

A local run is not a GitHub Actions run and must not be reported as one.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKFLOW = ".github/workflows/tests.yml"
LINUX_MARKER = Path("/etc/triagebox-ci-vm")
PLAYWRIGHT_BROWSERS = ("chromium", "webkit")

# Workflow step (name, or action for "uses" steps) -> level that executes it.
STEPS = {
    "actions/checkout": "setup",
    "actions/setup-python": "setup",
    "actions/setup-node": "setup",
    "Install package and test dependencies": "quick",
    "Run automated tests": "quick",
    "JavaScript syntax": "quick",
    "Install isolated browser test dependency": "full",
    "Install Chromium for offline UI tests": "full",
    "Run synthetic browser regressions": "full",
    "Run automated tests as root from a root-only copy (like the updater)": "linux",
    "Validate nginx and systemd deployment templates": "linux",
    "Parser privilege drop works under the real service sandbox": "linux",
    "Archive parser sandbox starts from inside the real web service sandbox": "linux",
}
INSTALL_STEP = "Install package and test dependencies"
BROWSER_INSTALL_STEP = "Install Chromium for offline UI tests"
BROWSER_STEP = "Run synthetic browser regressions"


def sh(*args: str, cwd: Path | None = None, env: dict | None = None) -> str:
    try:
        done = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


class Run:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.repo = Path(args.repo).resolve()
        self.steps: list[dict] = []
        self.tests: dict[str, dict] = {}
        self.notes: list[str] = []
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.commit = sh("git", "rev-parse", (args.ref or "HEAD") + "^{commit}", cwd=self.repo)
        if not self.commit:
            raise SystemExit(f"Revision nicht gefunden: {args.ref or 'HEAD'} in {self.repo}")
        base = Path(args.report_dir or os.environ.get("TBX_CI_REPORTS") or Path.home() / "triagebox-ci-reports")
        self.out = base / f"{stamp}-{args.level}-{self.commit[:7]}"
        self.out.mkdir(parents=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="tbx-ci-"))
        self.src = self.tmp / "src"

    # -- source and environment -------------------------------------------------
    def export_source(self) -> None:
        """Copy the revision (or the working tree) into a throw-away directory."""
        self.src.mkdir()
        if self.args.ref:
            archive = subprocess.run(["git", "archive", "--format=tar", self.commit], cwd=self.repo,
                                     check=True, capture_output=True).stdout
            subprocess.run(["tar", "-xf", "-"], input=archive, cwd=self.src, check=True)
        else:
            listing = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                                     cwd=self.repo, check=True, capture_output=True).stdout
            for raw in filter(None, listing.split(b"\0")):
                name = os.fsdecode(raw)
                source = self.repo / name
                if source.is_file():
                    target = self.src / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target)

    def prepare_python(self) -> None:
        reuse = os.environ.get("TBX_CI_VENV")
        base = os.environ.get("TBX_CI_PYTHON") or sys.executable
        self.venv = Path(reuse) if reuse else self.tmp / "venv"
        if not reuse:
            subprocess.run([base, "-m", "venv", str(self.venv)], check=True)
            subprocess.run([str(self.venv / "bin/pip"), "install", "-q", "PyYAML"], check=True)
        else:
            self.notes.append("Vorhandene virtuelle Umgebung wiederverwendet (TBX_CI_VENV); "
                              "Installationsschritt nicht geprüft.")
        self.env = {**os.environ, "PATH": f"{self.venv / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}",
                    "PYTHONDONTWRITEBYTECODE": "1", "CI": "true", "GITHUB_WORKSPACE": str(self.src)}
        for name in ("PYTHONPATH", "NODE_PATH", "PYTEST_ADDOPTS"):
            self.env.pop(name, None)
        if reuse:
            self.env["PYTHONPATH"] = str(self.src / "src")

    def workflow_steps(self) -> list[dict]:
        text = sh(str(self.venv / "bin/python"), "-c",
                  "import json,sys,yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))['jobs']))",
                  str(self.src / WORKFLOW))
        if not text:
            raise SystemExit(f"{WORKFLOW} konnte nicht gelesen werden")
        steps = []
        for job in json.loads(text).values():
            for step in job["steps"]:
                key = step.get("name") or step.get("uses", "").split("@")[0]
                steps.append({"key": key, "run": step.get("run"), "with": step.get("with") or {}})
        return steps

    # -- execution --------------------------------------------------------------
    def step(self, name: str, command: list[str], *, env: dict | None = None, origin: str = "lokal",
             note: str = "") -> bool:
        log = self.out / (f"{len(self.steps) + 1:02d}-" + re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-")[:60] + ".log")
        print(f"== {name}", flush=True)
        started = time.monotonic()
        with log.open("wb") as handle:
            try:
                code = subprocess.run(command, cwd=self.src, env=env or self.env, stdout=handle,
                                      stderr=subprocess.STDOUT, timeout=self.args.step_timeout).returncode
            except subprocess.TimeoutExpired:
                code = 124
            except OSError as exc:
                handle.write(str(exc).encode())
                code = 127
        seconds = round(time.monotonic() - started, 1)
        self.steps.append({"name": name, "origin": origin, "status": "ok" if code == 0 else "failed",
                           "exit_code": code, "seconds": seconds, "log": log.name, "note": note})
        print(f"   {'ok' if code == 0 else f'FEHLER (Exit {code})'}  {seconds} s", flush=True)
        if code:
            print("\n".join(log.read_text(errors="replace").splitlines()[-25:]), flush=True)
        return code == 0

    def skip(self, name: str, reason: str, status: str = "skipped") -> None:
        self.steps.append({"name": name, "origin": "lokal", "status": status, "exit_code": None, "seconds": 0,
                           "log": "", "note": reason})
        print(f"== {name}\n   {status}: {reason}", flush=True)

    def bash(self, script: str) -> list[str]:
        return ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script]  # GitHub's default shell

    # -- levels -----------------------------------------------------------------
    def static_checks(self) -> None:
        scripts = sorted(str(p.relative_to(self.src)) for p in self.src.glob("scripts/**/*.sh"))
        self.step("Shell-Syntax aller Skripte", self.bash("for f in " + " ".join(scripts) + "; do bash -n \"$f\"; done"))
        self.step("Python-Syntax", ["python", "-c",
                  "import ast,pathlib,sys\n"
                  "for d in ('src','scripts','tests'):\n"
                  "    for p in pathlib.Path(d).rglob('*.py'): ast.parse(p.read_bytes(), str(p))"])
        if self.args.ref:
            command = ["git", "-C", str(self.repo), "diff", "--check", f"{self.commit}~1", self.commit]
        else:
            command = ["git", "-C", str(self.repo), "diff", "--check", "HEAD"]
        self.step("git diff --check", command)

    def pytest_step(self, step: dict) -> None:
        junit = self.out / "pytest.xml"
        self.step(step["key"], self.bash(step["run"]), origin="Workflow",
                  env={**self.env, "PYTEST_ADDOPTS": f"--junitxml={junit} -p no:cacheprovider"})
        if junit.exists():
            self.tests["pytest"] = read_junit(junit)

    def browsers(self, step: dict) -> None:
        env = {**self.env, "TRIAGE_TEST_PYTHON": str(self.venv / "bin/python")}
        engines = [e for e in self.args.engines.split(",") if e]
        for engine in engines:
            junit = self.out / f"ui-{engine}.xml"
            engine_env = {**env, "TRIAGE_BROWSER_ENGINE": engine} if engine == "webkit" else env
            reporters = ["--test-reporter=spec", "--test-reporter-destination=stdout",
                         "--test-reporter=junit", f"--test-reporter-destination={junit}"]
            if step["run"].strip() != "node --test tests/test_web_ui.cjs":
                self.skip(f"Browserregressionen {engine}", "Workflow-Befehl wurde geändert; Runner anpassen", "failed")
                continue
            ok = self.step(f"Browserregressionen {engine}", ["node", "--test", *reporters, "tests/test_web_ui.cjs"],
                           env=engine_env, origin="Workflow" if engine == "chromium" else "lokal (zusätzlich)")
            if not junit.exists():
                continue
            result = read_junit(junit)
            self.tests[f"ui-{engine}"] = result
            if not ok:
                self.classify(engine, engine_env, result)

    def classify(self, engine: str, env: dict, result: dict) -> None:
        """Re-run each failed browser test once in isolation and match the known list."""
        known = json.loads((HERE / "known-failures.json").read_text(encoding="utf-8"))
        system = platform.system().lower()
        for failure in result["failures"]:
            name = failure["name"]
            try:
                done = subprocess.run(["node", "--test", "--test-reporter=tap",
                                       f"--test-name-pattern=^{re.escape(name).replace(chr(92) + ' ', ' ')}$",
                                       "tests/test_web_ui.cjs"], cwd=self.src, env=env, capture_output=True, text=True,
                                      timeout=300)
                passed = done.returncode == 0 and re.search(r"^# pass 1$", done.stdout, re.M) is not None
            except subprocess.TimeoutExpired:  # e.g. the file itself is reported as failed
                passed = False
            failure["isolated_rerun"] = "passed" if passed else "failed"
            entry = next((k for k in known if k["test"] == name and k["engine"] == engine
                          and system in k["platforms"]), None)
            failure["known"] = entry["note"] if entry else None

    def linux(self, steps: list[dict]) -> None:
        for step in steps:
            if STEPS.get(step["key"]) == "linux":
                self.step(step["key"], self.bash(step["run"]), origin="Workflow")
        harness = Path(os.environ.get("TBX_HARNESS", "/opt/tbx-harness"))
        tar = self.tmp / "candidate.tar"
        subprocess.run(["tar", "-cf", str(tar), "-C", str(self.src), "--exclude=node_modules", "."], check=True)
        suites = [("VM-Integration: Root-Tests, USB-Fixtures mit Hashvergleich, Parser-Sandbox", "candidate"),
                  ("VM-Integration: Gerätezugriff unter systemd-Härtung", "devaccess")]
        for label, suite in suites:
            script = harness / "suites" / f"{suite}.sh"
            if not script.is_file():
                self.skip(label, f"Harness fehlt: {script}", "failed")
                continue
            self.step(label, ["bash", str(script)], env={**self.env, "TBX_CANDIDATE_TAR": str(tar)},
                      origin="Harness")
        log = next((self.out / s["log"] for s in self.steps if "USB-Fixtures" in s["name"] and s["log"]), None)
        if log:
            self.notes += [line.strip() for line in log.read_text(errors="replace").splitlines()
                           if line.strip().startswith(("ok  ", "KNOWN", "DIFF", "CANDIDATE RESULT"))]

    # -- main -------------------------------------------------------------------
    def execute(self) -> int:
        level = self.args.level
        if level == "linux" and (os.geteuid() != 0 or platform.system() != "Linux" or not LINUX_MARKER.is_file()):
            print(f"Abbruch: 'linux' läuft nur als root in der dafür markierten Test-VM ({LINUX_MARKER}).")
            return 2
        started = time.monotonic()
        self.export_source()
        self.prepare_python()
        steps = self.workflow_steps()
        unknown = [s["key"] for s in steps if s["key"] not in STEPS]
        if unknown:
            self.skip("Zuordnung der Workflow-Schritte", "nicht zugeordnet: " + "; ".join(unknown), "failed")
        missing = [k for k in STEPS if k not in {s["key"] for s in steps}]
        if missing:
            self.notes.append("Im geprüften Stand nicht vorhandene Workflow-Schritte: " + "; ".join(missing))
        wanted = {s["key"]: s for s in steps}
        self.versions = self.environment(wanted)
        if level == "linux":
            self.linux(steps)
        else:
            if "TBX_CI_VENV" not in os.environ and INSTALL_STEP in wanted:
                if not self.step(INSTALL_STEP, self.bash(wanted[INSTALL_STEP]["run"]), origin="Workflow"):
                    return self.report(time.monotonic() - started)
            self.pytest_step(wanted["Run automated tests"])
            if shutil.which("node", path=self.env["PATH"]):
                self.step("JavaScript syntax", self.bash(wanted["JavaScript syntax"]["run"]), origin="Workflow")
            else:
                self.skip("JavaScript syntax", "node fehlt", "failed")
            self.static_checks()
            if level == "full":
                key = "Install isolated browser test dependency"
                if self.step(key, self.bash(wanted[key]["run"]), origin="Workflow"):
                    self.step(BROWSER_INSTALL_STEP, ["npx", "playwright", "install", *PLAYWRIGHT_BROWSERS],
                              origin="Workflow (abgewandelt)",
                              note="ohne --with-deps (Systembibliotheken gehören zur VM), zusätzlich WebKit")
                    self.versions.update(self.browser_versions())
                    self.browsers(wanted[BROWSER_STEP])
        return self.report(time.monotonic() - started)

    def environment(self, wanted: dict) -> dict:
        versions = {"python": sh(str(self.venv / "bin/python"), "-c", "import platform;print(platform.python_version())"),
                    "node": sh("node", "--version", env=self.env).lstrip("v")}
        for action, tool in (("actions/setup-python", "python"), ("actions/setup-node", "node")):
            required = str((wanted.get(action) or {}).get("with", {}).get(f"{tool}-version", ""))
            if required and not (versions[tool] + ".").startswith(required + "."):
                self.notes.append(f"Abweichung zum Workflow: {tool} {versions[tool] or 'fehlt'} statt {required}.")
        return versions

    def browser_versions(self) -> dict:
        found = {}
        for engine in PLAYWRIGHT_BROWSERS:
            found[engine] = sh("node", "-e", f"require('playwright').{engine}.launch().then(async b=>{{console.log(b.version());await b.close()}})",
                               cwd=self.src, env=self.env)
        found["playwright"] = sh("node", "-p", "require('playwright/package.json').version", cwd=self.src, env=self.env)
        return found

    def report(self, seconds: float) -> int:
        failed_steps, known_only, unstable = [], [], []
        for step in self.steps:
            if step["status"] != "failed":
                continue
            key = "ui-" + step["name"].rsplit(" ", 1)[-1]
            failures = self.tests.get(key, {}).get("failures", []) if step["name"].startswith("Browser") else []
            # Only the additional WebKit run may be "unstable": the engine the workflow itself
            # runs (Chromium) stays strict, because intermittent failures there can be real races.
            flaky = [f for f in failures if not f.get("known") and f.get("isolated_rerun") == "passed"]
            if failures and all(f.get("known") for f in failures):
                step["status"] = "known_failures"
                known_only.append(step["name"])
            elif key == "ui-webkit" and flaky and all(f.get("known") or f in flaky for f in failures):
                step["status"] = "unstable"
                unstable.append(step["name"])
                self.notes.append("Instabile WebKit-Tests (im Gesamtlauf fehlgeschlagen, im Einzellauf bestanden): "
                                  + "; ".join(f["name"] for f in flaky))
            else:
                failed_steps.append(step["name"])
        skipped = [s["name"] for s in self.steps if s["status"] == "skipped"]
        result = "FAIL" if failed_steps or not self.steps else (
            "PASS_UNSTABLE" if unstable else "PASS_WITH_KNOWN_FAILURES" if known_only else "PASS")
        release = Path("/etc/os-release")
        pretty = re.search(r'PRETTY_NAME="([^"]+)"', release.read_text()) if release.is_file() else None
        memory = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // 2**20
        dirty = bool(sh("git", "status", "--porcelain", cwd=self.repo)) if not self.args.ref else False
        data = {
            "kind": "Lokaler Prüflauf (kein GitHub-Actions-Lauf)", "result": result, "level": self.args.level,
            "finished_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "seconds": round(seconds, 1), "commit": self.commit, "ref": self.args.ref or "Arbeitsverzeichnis",
            "branch": self.args.branch or sh("git", "branch", "--show-current", cwd=self.repo) or "(detached)",
            "dirty_worktree": dirty, "runner_commit": self.args.runner_commit or sh("git", "rev-parse", "HEAD", cwd=HERE),
            "system": {"os": pretty.group(1) if pretty else platform.platform(), "kernel": platform.release(),
                       "arch": platform.machine(), "host": socket.gethostname(), "cpus": os.cpu_count(),
                       "memory_mib": memory, "virtualization": sh("systemd-detect-virt") or "unbekannt",
                       "user": os.environ.get("USER") or str(os.geteuid()), "root": os.geteuid() == 0},
            "versions": getattr(self, "versions", {}), "steps": self.steps, "tests": self.tests,
            "notes": self.notes,
        }
        (self.out / "report.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        (self.out / "report.md").write_text(markdown(data), encoding="utf-8")
        print(f"\nERGEBNIS: {result}" + (f" | fehlgeschlagen: {', '.join(failed_steps)}" if failed_steps else "")
              + (f" | übersprungen: {', '.join(skipped)}" if skipped else ""))
        for name, test in self.tests.items():
            print(f"  {name}: {test['passed']}/{test['total']} bestanden, {len(test['failures'])} fehlgeschlagen, "
                  f"{test['skipped']} übersprungen")
        print(f"Bericht: {self.out / 'report.md'}")
        if result == "FAIL" or (result != "PASS" and self.args.strict):
            return 1
        return 0


def read_junit(path: Path) -> dict:
    cases = list(ET.parse(path).getroot().iter("testcase"))
    failures, skipped = [], 0
    for case in cases:
        problem = case.find("failure")
        problem = case.find("error") if problem is None else problem
        if problem is not None:
            failures.append({"name": case.get("name"), "message": (problem.get("message") or "")[:300]})
        elif case.find("skipped") is not None:
            skipped += 1
    return {"total": len(cases), "passed": len(cases) - len(failures) - skipped, "skipped": skipped,
            "failures": failures}


def markdown(data: dict) -> str:
    system = data["system"]
    lines = [f"# TRIAGE//BOX – {data['kind']}", "",
             f"**Ergebnis: {data['result']}** · Stufe `{data['level']}` · {data['finished_utc']} · {data['seconds']} s", "",
             f"- Commit `{data['commit']}` (`{data['ref']}`), Branch `{data['branch']}`, "
             f"Arbeitsverzeichnis {'**verändert**' if data['dirty_worktree'] else 'unverändert'}",
             f"- Runner-Skripte aus Commit `{data['runner_commit'][:7] or 'unbekannt'}`",
             f"- {system['os']}, Kernel {system['kernel']}, {system['arch']}, {system['virtualization']}",
             f"- {system['host']}: {system['cpus']} CPUs, {system['memory_mib']} MiB; Benutzer `{system['user']}`"
             f"{' (root)' if system['root'] else ''}",
             "- " + ", ".join(f"{k} {v}" for k, v in data["versions"].items() if v), "",
             "| Schritt | Herkunft | Ergebnis | s | Hinweis |", "|---|---|---|---|---|"]
    lines += [f"| {s['name']} | {s['origin']} | {s['status']} | {s['seconds']} | {s['note']} |" for s in data["steps"]]
    for name, test in data["tests"].items():
        lines += ["", f"## {name}: {test['passed']}/{test['total']} bestanden, "
                      f"{len(test['failures'])} fehlgeschlagen, {test['skipped']} übersprungen", ""]
        for failure in test["failures"]:
            extra = f" · Einzellauf: {failure['isolated_rerun']}" if "isolated_rerun" in failure else ""
            lines.append(f"- {failure['name']}{extra} · "
                         + (f"bekannt: {failure['known']}" if failure.get("known") else "**nicht als bekannt geführt**"))
    if data["notes"]:
        lines += ["", "## Hinweise", ""] + [f"- {note}" for note in data["notes"]]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("level", choices=("quick", "full", "linux"))
    parser.add_argument("--repo", default=str(HERE.parents[1]), help="Git-Repository mit dem Prüfling")
    parser.add_argument("--ref", help="Commit oder Tag; ohne Angabe das Arbeitsverzeichnis")
    parser.add_argument("--report-dir")
    parser.add_argument("--branch", help="Branchname für den Bericht (bei Fernausführung)")
    parser.add_argument("--runner-commit", help="Stand der Runner-Skripte (bei Fernausführung)")
    parser.add_argument("--engines", default="chromium,webkit")
    parser.add_argument("--strict", action="store_true", help="auch bekannte Fehler ergeben Exit-Code 1")
    parser.add_argument("--step-timeout", type=int, default=3600)
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        print("Python >= 3.11 erforderlich (TBX_CI_PYTHON setzen).")
        return 2
    lock = open(Path(tempfile.gettempdir()) / f"triagebox-ci-{os.geteuid()}.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("Ein anderer lokaler Prüflauf ist aktiv.")
        return 3
    run = Run(args)
    try:
        return run.execute()
    finally:
        shutil.rmtree(run.tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
