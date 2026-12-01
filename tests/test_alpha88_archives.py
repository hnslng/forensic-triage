"""Alpha 88: hostile or failing archives stay isolated and are never silently dropped."""
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from forensic_triage import container_inventory as ci
from forensic_triage.keywords import build_hits
from forensic_triage.scan_quality import apply_scan_quality

LIMITS = ci.ContainerLimits(seconds=20, max_containers=20, max_entries_per_container=100, max_total_entries=500)
SOURCE = str(Path(ci.__file__).resolve().parent.parent)


def make_zip(path: Path, entry: str) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(entry, "x")


def unsupported_zip(path: Path) -> None:
    """'version needed to extract' 9.9 raises NotImplementedError in zipfile."""
    make_zip(path, "harmlos.txt")
    raw = bytearray(path.read_bytes())
    raw[raw.index(b"PK\x01\x02") + 6] = 99
    path.write_bytes(raw)


def index(root: Path, names: list[str]):
    return ci.index_containers(root, [{"path": n, "extension": n.rsplit(".", 1)[-1]} for n in names], "001", LIMITS)


def test_hostile_zip_does_not_hide_other_archives(tmp_path):
    make_zip(tmp_path / "a.zip", "Bitcoin-Wallet.dat")
    unsupported_zip(tmp_path / "b.zip")
    make_zip(tmp_path / "c.zip", "Rechnung.pdf")
    catalog = index(tmp_path, ["a.zip", "b.zip", "c.zip"])
    states = {item["path"]: item["status"] for item in catalog["containers"]}
    assert states == {"a.zip": "ok", "b.zip": "invalid_or_unsupported", "c.zip": "ok"}
    assert build_hits(ci.virtual_files(catalog), ["Bitcoin", "Rechnung"])["total_matches"] == 2
    summary = ci.archive_search_summary(catalog)
    assert summary["complete"] is False and summary["unsearched"] == 1 and summary["technical_failures"] == 0


def test_dying_parser_only_loses_the_archive_it_was_working_on(tmp_path, monkeypatch):
    for name in ("a.zip", "b.zip", "c.zip"):
        make_zip(tmp_path / name, f"Inhalt-{name}.txt")
    # The parser process exits hard on the second archive it sees in a run.
    code = (
        "import os,sys\n"
        "from forensic_triage import container_parser as cp, container_inventory as ci\n"
        "real=ci.index_opened_python_container\n"
        "def f(fd,*a):\n"
        "    if os.fstat(fd).st_ino==int(os.environ.get('X') or %d): os._exit(9)\n"
        "    return real(fd,*a)\n"
        "ci.index_opened_python_container=f\n"
        "cp.main()\n" % (tmp_path / "b.zip").stat().st_ino
    )
    monkeypatch.setattr(ci, "_parser_command", lambda: [sys.executable, "-c", code])
    catalog = index(tmp_path, ["a.zip", "b.zip", "c.zip"])
    states = {item["path"]: item["status"] for item in catalog["containers"]}
    assert states == {"a.zip": "ok", "b.zip": "parser_failed", "c.zip": "ok"}
    assert catalog["status"] == "incomplete"
    assert ci.archive_search_summary(catalog)["technical_failures"] == 1


def test_unstartable_parser_is_reported_not_silent(tmp_path, monkeypatch):
    make_zip(tmp_path / "a.zip", "x.txt")
    monkeypatch.setattr(ci, "_parser_command", lambda: [str(tmp_path / "missing-python")])
    catalog = index(tmp_path, ["a.zip"])
    assert catalog["containers"][0]["status"] == "parser_unavailable" and catalog["status"] == "incomplete"


def test_parser_loads_all_modules_before_dropping_privileges(tmp_path):
    """After the switch to the parser user the installation may be unreadable."""
    make_zip(tmp_path / "a.zip", "Rechnung.txt")
    fd = os.open(tmp_path / "a.zip", os.O_RDONLY)
    code = (
        "import sys\n"
        "from forensic_triage import container_parser as cp\n"
        "class Blocked:\n"
        "    def find_spec(self,name,path=None,target=None):\n"
        "        if name.split('.')[0] in ('forensic_triage','pycdlib','encodings'): raise ImportError('unreadable after drop: '+name)\n"
        "def drop(user):\n"
        "    sys.meta_path.insert(0,Blocked()); sys.path[:]=[]; return {'privileges':'dropped-test'}\n"
        "cp._drop_privileges=drop\n"
        "cp.main()\n"
    )
    request = {"items": [{"index": 0, "fd": fd, "format": "zip"}], "seconds": 10,
               "limits": {"seconds": 10, "max_containers": 5, "max_entries_per_container": 10, "max_total_entries": 20}}
    try:
        result = subprocess.run([sys.executable, "-c", code], input=json.dumps(request), capture_output=True, text=True,
                                pass_fds=(fd,), env={**os.environ, "PYTHONPATH": SOURCE}, timeout=30)
    finally:
        os.close(fd)
    lines = [json.loads(line) for line in result.stdout.splitlines()]
    entry = next(line for line in lines if line.get("index") == 0)
    assert entry["status"] == "ok" and entry["entries"][0]["path"] == "Rechnung.txt", lines
    assert lines[-1] == {"done": True}


def test_backslash_in_filename_is_searched(tmp_path):
    make_zip(tmp_path / "x\\y.zip", "Bitcoin.txt")
    catalog = index(tmp_path, ["x\\y.zip"])
    assert catalog["containers"][0]["status"] == "ok"


def test_external_listing_failure_stays_local(tmp_path, monkeypatch):
    (tmp_path / "kaputt.7z").write_bytes(b"x")
    make_zip(tmp_path / "a.zip", "x.txt")
    monkeypatch.setattr(ci, "_index_7zip_archive", lambda *_a: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(ci, "_seven_zip_in_process", lambda: True)
    catalog = index(tmp_path, ["a.zip", "kaputt.7z"])
    assert {c["path"]: c["status"] for c in catalog["containers"]} == {"a.zip": "ok", "kaputt.7z": "parser_failed"}


def test_merged_catalog_keeps_security_evidence(tmp_path):
    make_zip(tmp_path / "a.zip", "x.txt")
    merged = ci.merge_catalogs([index(tmp_path, ["a.zip"])])
    assert merged["security"]["python_parser"]["started"] is True and "access_denied" in merged


@pytest.mark.parametrize("failures,expected", [(0, "complete"), (1, "partial")])
def test_software_failure_downgrades_scan_quality_but_evidence_defects_do_not(failures, expected):
    summary = {"scan_inventory_present": True,
               "archive_search": {"complete": False, "unsearched": 2, "technical_failures": failures}}
    apply_scan_quality(summary, [{"allocated": True, "slot": "002", "scan_status": "ok"}])
    assert summary["scan_status"] == expected
    assert "Archivsuche unvollständig" in summary["scan_archive_notice"]
