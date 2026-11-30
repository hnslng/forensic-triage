"""Helpers for synthetic trees and the synthetic worker (no device access)."""
import os
import sys
from pathlib import Path

from forensic_triage import scan_process

WORKER = Path(__file__).with_name("synthetic_scan_worker.py")
SOURCE = Path(__file__).resolve().parents[1] / "src"

IDENTITY = {"identity_version": 1, "path": "/dev/sdx", "type": "disk", "transport": "usb", "maj_min": "8:16",
            "size": 8, "vendor": "V", "model": "M", "serial": "S", "wwn": "", "partition_table_type": "dos",
            "partition_table_uuid": "1", "partitions": [{"path": "/dev/sdx1", "maj_min": "8:17", "start": 2048}],
            "sysfs_topology": None, "by_id": [], "diskseq": "1", "boot_id": "b"}


def build_tree(root: Path, files: int, per_directory: int = 50) -> None:
    for index in range(files):
        folder = root / f"ordner-{index // per_directory:04d}"
        folder.mkdir(parents=True, exist_ok=True)
        name = f"Rechnung_{index}.pdf" if index % 10 == 0 else f"datei_{index}.txt"
        (folder / name).write_bytes(b"x" * (index % 7))


def use_synthetic_worker(monkeypatch, tree: Path, stop: str = "", batch: int = 10) -> None:
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([str(SOURCE), os.environ.get("PYTHONPATH", "")]))
    monkeypatch.setenv("TBX_TEST_TREE", str(tree))
    monkeypatch.setenv("TBX_TEST_STOP", stop)
    monkeypatch.setenv("FORENSIC_TRIAGE_CHECKPOINT_RECORDS", str(batch))
    monkeypatch.setenv("FORENSIC_TRIAGE_CHECKPOINT_SECONDS", "3600")
    monkeypatch.setattr(scan_process, "worker_command", lambda: [sys.executable, str(WORKER)])


def request(case_store, case_number: str = "SYNTH", **extra) -> dict:
    sighting = case_store.allocate_sighting_number(case_number, "TEST", "/dev/sdx", {"serial": "S"})
    device = {"path": "/dev/sdx", "vendor": "V", "model": "M", "serial": "S", "size": 8, "media_identity": "kernel:1"}
    return {"device": "/dev/sdx", "scan_kind": "block", "profile_path": "unused", "evidence": sighting,
            "results_root": str(case_store.scan_root(case_number, sighting)), "mode": "fast",
            "keywords": ["rechnung"], "profile_sources": [{"id": "t", "name": "T", "version": "1", "sha256": "x"}],
            "case_period": None, "expected_identity": IDENTITY,
            "registration": {"case_number": case_number, "sighting_number": sighting, "operator": "TEST",
                             "device": device, "is_block": True}, **extra}
