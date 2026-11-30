"""Interrupted sightings: real worker processes, synthetic media."""
import csv
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from forensic_triage import recovery, scan_process, scanner
from forensic_triage.casefiles import CaseStore
from forensic_triage.finalize import snapshot_is_sealed
from forensic_triage.work_inventory import WORK_NAME, ScanLock, WorkInventory
from synthetic_media import IDENTITY, build_tree, request, use_synthetic_worker

BATCH = 10
FILES = 120
PER_DIRECTORY = 40  # 3 directories; records arrive as directory entries first, then files


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "medium"
    build_tree(root, FILES, PER_DIRECTORY)
    return root


@pytest.fixture
def store(tmp_path):
    result = CaseStore(tmp_path / "casefiles")
    result.start_case("SYNTH", "TEST")
    return result


def run(job, timeout=60.0):
    return scan_process.run_isolated_scan(job, timeout_seconds=timeout, command_timeout_seconds=5)


def work_dir(job) -> Path:
    found = list(Path(job["results_root"]).glob(f"*/{WORK_NAME}"))
    assert len(found) == 1
    return found[0].parent


def recover_and_register(store, job, reason="worker_failed"):
    target = work_dir(job)
    run({"scan_kind": "recover", "result_dir": str(target), "reason": reason})
    return recovery.register(store, target), target


def stored_paths(result_dir):
    with (result_dir / "files.csv").open(encoding="utf-8", newline="") as handle:
        return [row["path"] for row in csv.DictReader(handle)]


def hashes(root):
    return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in root.rglob("*") if path.is_file()}


def test_regular_scan_is_complete_sealed_and_leaves_no_work_files(tree, store, monkeypatch):
    use_synthetic_worker(monkeypatch, tree, batch=BATCH)
    before = hashes(tree)
    job = request(store)
    result = run(job)
    record = recovery.register(store, result)
    assert record["summary"]["scan_status"] == "complete" and record["summary"]["file_count"] == FILES
    assert record["summary"]["directory_count"] == 3 and record["hits"] == {"rechnung": 12}
    assert snapshot_is_sealed(result) and not list(result.glob("inventory.work*"))
    assert not list(result.glob("*.partial")) and hashes(tree) == before
    assert "scan_interruption" not in record["summary"]


@pytest.mark.parametrize("action", ["kill", "term", "raise"])
@pytest.mark.parametrize("records", [25, 63, 117])
def test_hard_stop_keeps_exactly_the_committed_batches(tree, store, monkeypatch, action, records):
    use_synthetic_worker(monkeypatch, tree, f"{action}@records:{records}", batch=BATCH)
    job = request(store)
    with pytest.raises(scan_process.ScanProcessError):
        run(job)
    target = work_dir(job)
    work = WorkInventory.open(target)
    committed = dict(work.counts)
    work.close()
    # At most one unfinished batch is lost; nothing is stored twice.
    assert records - BATCH < sum(committed.values()) <= records
    assert sum(committed.values()) % BATCH == 0
    monkeypatch.setenv("TBX_TEST_STOP", "")
    record, _ = recover_and_register(store, job)
    summary = record["summary"]
    paths = stored_paths(target)
    assert len(paths) == len(set(paths)) == committed["f"] == summary["file_count"]
    assert summary["scan_status"] == "partial" and summary["scan_statistics_scope"] == "captured_subset"
    interruption = summary["scan_interruption"]
    assert interruption["recovered"] and interruption["captured_files"] == committed["f"]
    assert interruption["captured_directories"] == committed["d"] and interruption["partitions_walked"] == 0
    assert f"{committed['f']} Dateien wurden erfasst und gespeichert" in summary["scan_quality_message"]
    assert summary["scan_phases"]["inventory"] == "partial" and summary["scan_phases"]["keywords"] == "captured"
    assert json.loads((target / "identity.json").read_text())["status"] == "confirmed_checkpoint"
    assert snapshot_is_sealed(target) and not list(target.glob("inventory.work*"))


@pytest.mark.parametrize("point", ["records:1", f"records:{BATCH - 1}", "start"])
def test_stop_before_the_first_checkpoint_claims_no_inventory(tree, store, monkeypatch, point):
    use_synthetic_worker(monkeypatch, tree, f"kill@{point}", batch=BATCH)
    job = request(store)
    with pytest.raises(scan_process.ScanProcessError):
        run(job)
    target = work_dir(job)
    with pytest.raises(scan_process.ScanProcessError) as error:
        run({"scan_kind": "recover", "result_dir": str(target), "reason": "worker_failed"})
    assert error.value.recovery_status == "empty"
    assert not (target / "summary.json").exists() and not (target / "files.csv").exists()
    assert store.case_detail("SYNTH")["media"] == []


@pytest.mark.parametrize("point", ["containers", "finalize", "publish"])
def test_stop_after_the_walk_is_never_reported_complete(tree, store, monkeypatch, point):
    use_synthetic_worker(monkeypatch, tree, f"kill@{point}", batch=BATCH)
    job = request(store)
    with pytest.raises(scan_process.ScanProcessError):
        run(job)
    assert not snapshot_is_sealed(work_dir(job))
    monkeypatch.setenv("TBX_TEST_STOP", "")
    record, target = recover_and_register(store, job)
    summary = record["summary"]
    assert summary["file_count"] == FILES and summary["scan_status"] == "partial"
    assert summary["scan_phases"]["inventory"] == "complete"
    assert summary["scan_interruption"]["partitions_walked"] == 1
    if point == "containers":
        assert summary["scan_phases"]["containers"] == "not_completed"
        assert summary["archive_search"]["complete"] is False
    assert snapshot_is_sealed(target)


def test_timeout_keeps_the_partial_inventory(tree, store, monkeypatch):
    use_synthetic_worker(monkeypatch, tree, "hang@records:55", batch=BATCH)
    job = request(store)
    with pytest.raises(scan_process.ScanTimeoutError):
        run(job, timeout=4)
    monkeypatch.setenv("TBX_TEST_STOP", "")
    record, _ = recover_and_register(store, job, "timeout")
    assert record["summary"]["scan_interruption"]["reason_label"] == "Zeitlimit erreicht"
    assert record["summary"]["file_count"] > 0
    audit = (store.case_path("SYNTH") / "audit.log").read_text()
    assert "scan_interrupted" in audit and "scan_completed" not in audit


def test_registration_is_bound_to_the_reservation_and_happens_once(tree, store, monkeypatch):
    use_synthetic_worker(monkeypatch, tree, "kill@records:55", batch=BATCH)
    job = request(store)
    with pytest.raises(scan_process.ScanProcessError):
        run(job)
    target = work_dir(job)
    monkeypatch.setenv("TBX_TEST_STOP", "")
    run({"scan_kind": "recover", "result_dir": str(target), "reason": "service_restart"})
    copy = target.parent.parent.parent / "SICHT-999" / "scans" / target.name
    shutil.copytree(target, copy)
    with pytest.raises(ValueError, match="Ablageort"):
        recovery.register(store, copy)
    shutil.rmtree(copy.parents[1])
    first = recovery.register(store, target)
    assert first["media"]["sighting_number"] == job["evidence"] and first["media"]["scan_id"] == target.name
    assert recovery.recover(target, "service_restart") == {"status": "none"}
    assert len(store.case_detail("SYNTH")["media"]) == 1


def test_a_running_worker_is_never_recovered(tmp_path):
    work = WorkInventory.create(tmp_path, {"evidence": "X"})
    work.close()
    lock = ScanLock(tmp_path)
    assert lock.acquire()
    try:
        assert recovery.recover(tmp_path, "service_restart") == {"status": "busy"}
    finally:
        lock.release()


def test_damaged_work_database_is_kept_and_not_presented_as_result(tmp_path):
    (tmp_path / WORK_NAME).write_bytes(b"not a database" * 100)
    assert recovery.recover(tmp_path, "service_restart")["status"] == "damaged"
    assert (tmp_path / WORK_NAME).exists() and not (tmp_path / "summary.json").exists()


@pytest.mark.parametrize("status", ["mismatch", "refused", "foreign_mount"])
def test_rejected_medium_identity_is_never_recovered(tmp_path, status):
    work = WorkInventory.create(tmp_path, {"evidence": "X"})
    work.begin_partition("001")
    work.files.append({"path": "a.txt", "size": 1})
    work.checkpoint()
    work.close()
    (tmp_path / "identity.json").write_text(json.dumps({"status": status}))
    assert recovery.recover(tmp_path, "worker_failed") == {"status": "refused"}
    assert not (tmp_path / WORK_NAME).exists() and not (tmp_path / "files.csv").exists()


def test_unsealed_or_modified_snapshot_is_not_registered(tree, store, monkeypatch):
    use_synthetic_worker(monkeypatch, tree, batch=BATCH)
    job = request(store)
    result = run(job)
    (result / "files.csv").write_text("path\nandere.txt\n")
    with pytest.raises(ValueError, match="unvollständig oder verändert"):
        recovery.register(store, result)
    assert store.case_detail("SYNTH")["media"] == []


def test_exports_never_contain_work_files(tree, store, monkeypatch):
    use_synthetic_worker(monkeypatch, tree, "kill@records:55", batch=BATCH)
    job = request(store)
    with pytest.raises(scan_process.ScanProcessError):
        run(job)
    (work_dir(job) / "files.csv.partial").write_text("halb")
    names = [path.name for path in store.exportable_files(store.case_path("SYNTH"))]
    assert not any(name.startswith("inventory.work") or name.endswith(".partial") or name == "scan.lock"
                   for name in names)


def test_local_storage_reserve_stops_with_a_partial_result(tree, store, monkeypatch):
    use_synthetic_worker(monkeypatch, tree, batch=BATCH)
    monkeypatch.setenv("FORENSIC_TRIAGE_MIN_FREE_MB", "100000000")
    job = request(store)
    result = run(job)
    record = recovery.register(store, result)
    assert record["summary"]["scan_status"] == "partial"
    assert record["summary"]["scan_interruption"]["reason"] == "storage_full"
    assert record["summary"]["file_count"] + record["summary"]["directory_count"] == BATCH


def test_failed_checkpoint_write_keeps_earlier_batches(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSIC_TRIAGE_CHECKPOINT_RECORDS", "2")
    work = WorkInventory.create(tmp_path, {"evidence": "X"})
    work.begin_partition("001")
    work.files.append({"path": "a"})
    work.files.append({"path": "b"})
    pages = work.connection.execute("PRAGMA page_count").fetchone()[0]
    work.connection.execute(f"PRAGMA max_page_count = {pages}")  # the disk is "full" from now on
    with pytest.raises(Exception) as error:
        for index in range(4000):
            work.files.append({"path": f"{index}-" + "x" * 200})
    assert getattr(error.value, "reason", "") == "storage"
    assert work.counts["f"] >= 2 and [row["path"] for row in work.iterate("f")][:2] == ["a", "b"]
    work.close()


def _scan_with_binding(tmp_path, monkeypatch, tree, fail_at, error_type):
    import synthetic_scan_worker as synthetic
    from forensic_triage import device

    class Failing(synthetic.Binding):
        calls = 0

        def verify(self, stage, *, full=False):
            if stage.startswith("checkpoint:"):
                Failing.calls += 1
                if Failing.calls == fail_at:
                    observed = None if error_type is device.DeviceRemovedError else "2"
                    raise error_type(stage, [{"field": "diskseq", "expected": "1", "observed": observed}])

    monkeypatch.setattr(synthetic, "TREE", tree)
    for name in ("inspect_device", "confirm_identity", "host_mounts_for", "_command", "parse_mmls",
                 "partition_path_for_start", "readonly_mount_inventory"):
        monkeypatch.setattr(scanner, name, getattr(scanner, name))
    scanner.inspect_device = lambda _device: {}
    scanner.confirm_identity = lambda _device, expected: (expected, Failing(expected), {"level": "strong"})
    scanner.host_mounts_for = lambda _devices: []
    scanner._command = lambda _args: "File System Type: Ext4\n"
    scanner.parse_mmls = lambda _output: [{"allocated": True, "slot": "002", "start_sector": 2048}]
    scanner.partition_path_for_start = lambda *_args: Path("/dev/synthetic1")
    scanner.readonly_mount_inventory = synthetic.inventory
    monkeypatch.setenv("FORENSIC_TRIAGE_CHECKPOINT_RECORDS", str(BATCH))
    monkeypatch.setenv("FORENSIC_TRIAGE_CHECKPOINT_SECONDS", "3600")
    return scanner.scan(Path("/dev/sdx"), tmp_path / "p", "SICHT-001", tmp_path / "results", keywords=[],
                        profile_sources=[{"id": "t", "name": "T", "version": "1", "sha256": "x"}],
                        expected_identity=IDENTITY)


def test_removed_medium_keeps_only_verified_checkpoints(tmp_path, monkeypatch, tree):
    from forensic_triage import device
    result = _scan_with_binding(tmp_path, monkeypatch, tree, 4, device.DeviceRemovedError)
    summary = json.loads((result / "summary.json").read_text())
    assert summary["scan_interruption"]["reason"] == "device_removed" and summary["scan_status"] == "partial"
    assert summary["file_count"] + summary["directory_count"] == 3 * BATCH  # the fourth batch was dropped
    assert json.loads((result / "identity.json").read_text())["status"] == "confirmed_checkpoint"


def test_exchanged_medium_discards_everything(tmp_path, monkeypatch, tree):
    from forensic_triage import device
    with pytest.raises(device.IdentityMismatchError) as error:
        _scan_with_binding(tmp_path, monkeypatch, tree, 4, device.IdentityMismatchError)
    result = Path(error.value.result_dir)
    assert json.loads((result / "identity.json").read_text())["status"] == "mismatch"
    assert not list(result.glob("inventory.work*")) and not (result / "files.csv").exists()
    assert recovery.recover(result, "worker_failed") == {"status": "none"}
