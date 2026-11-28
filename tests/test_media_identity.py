"""Alpha 87: media identity is bound from selection to the last scan step (synthetic)."""
import json
import sys
from pathlib import Path

import pytest

from forensic_triage import device, scan_process, scan_worker, scanner
from forensic_triage.casefiles import CaseStore


def identity(**overrides):
    base = {
        "identity_version": 1, "path": "/dev/sdx", "type": "disk", "transport": "usb", "maj_min": "8:16",
        "size": 8_000_000_000, "vendor": "SanDisk", "model": "Cruzer", "serial": "AA11", "wwn": "",
        "partition_table_type": "dos", "partition_table_uuid": "1234",
        "partitions": [{"path": "/dev/sdx1", "maj_min": "8:17", "start": 2048, "size": 7_999_000_000}],
        "sysfs_topology": "/sys/devices/usb1/1-1/block/sdx", "by_id": ["usb-SanDisk_Cruzer_AA11-0:0"],
        "diskseq": "41", "boot_id": "boot-1",
    }
    base.update(overrides)
    return base


@pytest.mark.parametrize("field,value", [
    ("serial", "BB22"),                    # identical model, other serial number
    ("size", 16_000_000_000),              # different capacity
    ("partitions", [{"path": "/dev/sdx1", "maj_min": "8:17", "start": 4096, "size": 1}]),
    ("diskseq", "42"),                     # re-plugged / other medium at the same path
    ("maj_min", "8:32"),
    ("sysfs_topology", "/sys/devices/usb1/1-2/block/sdx"),
    ("boot_id", "boot-2"),
])
def test_any_identity_difference_is_a_mismatch(field, value):
    mismatches = device.compare_identity(identity(), identity(**{field: value}))
    assert [item["field"] for item in mismatches] == [field]


def test_unchanged_medium_matches():
    assert device.compare_identity(identity(), identity()) == []


@pytest.mark.parametrize("serial,diskseq,level", [
    ("AA11", "41", "strong"), ("", "41", "instance_only"), ("AA11", None, "serial_only"), ("", None, "insufficient"),
])
def test_identity_strength_never_invents_uniqueness(serial, diskseq, level):
    result = device.identity_strength(identity(serial=serial, diskseq=diskseq))
    assert result["level"] == level
    assert result["serial_reported"] is bool(serial)


def _confirm(monkeypatch, snapshots, *, setro=None):
    sequence = iter(snapshots)
    monkeypatch.setattr(device, "identity_snapshot", lambda _device: next(sequence))
    monkeypatch.setattr(device, "enforce_read_only", setro or (lambda _device: None))

    class Binding:
        def __init__(self, _device, confirmed):
            self.confirmed = confirmed

    monkeypatch.setattr(device, "DeviceBinding", Binding)
    return device.confirm_identity(Path("/dev/sdx"), identity())


def test_other_medium_at_same_path_is_refused_before_read_only(monkeypatch):
    calls = []
    with pytest.raises(device.IdentityMismatchError) as error:
        _confirm(monkeypatch, [identity(serial="OTHER")], setro=calls.append)
    assert error.value.stage == "vor_schreibschutz" and not calls


def test_swap_between_identity_check_and_read_only_is_detected(monkeypatch):
    with pytest.raises(device.IdentityMismatchError) as error:
        _confirm(monkeypatch, [identity(), identity(diskseq="99")])
    assert error.value.stage == "nach_schreibschutz"


def test_medium_without_any_binding_feature_is_refused(monkeypatch):
    weak = identity(serial="", diskseq=None)
    sequence = iter([weak])
    monkeypatch.setattr(device, "identity_snapshot", lambda _device: next(sequence))
    monkeypatch.setattr(device, "enforce_read_only", lambda _device: pytest.fail("read-only before identity"))
    with pytest.raises(device.IdentityInsufficientError):
        device.confirm_identity(Path("/dev/sdx"), weak)


def test_missing_serial_is_accepted_only_as_documented_limitation(monkeypatch):
    weak = identity(serial="")
    sequence = iter([weak, weak])
    monkeypatch.setattr(device, "identity_snapshot", lambda _device: next(sequence))
    monkeypatch.setattr(device, "enforce_read_only", lambda _device: None)
    monkeypatch.setattr(device, "DeviceBinding", lambda _device, confirmed: object())
    _confirmed, _binding, strength = device.confirm_identity(Path("/dev/sdx"), weak)
    assert strength["level"] == "instance_only" and "Keine Seriennummer" in strength["note"]


def test_binding_detects_reconnect_during_scan(monkeypatch, tmp_path):
    node = tmp_path / "node"
    node.write_bytes(b"")
    confirmed = identity(path=str(node), maj_min="0:0", sysfs_topology=None, diskseq="41")
    sequence = {"value": "41"}
    monkeypatch.setattr(device, "_read_text", lambda path: sequence["value"] if path.name == "diskseq" else None)
    binding = device.DeviceBinding(node, confirmed)
    try:
        binding.verify("vor_partitionsanalyse")
        sequence["value"] = "42"  # medium removed and a new one attached at the same node
        with pytest.raises(device.IdentityMismatchError) as error:
            binding.verify("nach_inventar:001")
        assert error.value.mismatches[0]["field"] == "diskseq"
        assert [item["ok"] for item in binding.record()["checkpoints"]] == [True, False]
    finally:
        binding.close()


def test_binding_refuses_partition_of_other_disk(monkeypatch, tmp_path):
    node = tmp_path / "node"
    node.write_bytes(b"")
    confirmed = identity(path=str(node), maj_min="0:0", sysfs_topology=None, diskseq=None,
                         partitions=[{"path": "/dev/sdx1", "maj_min": "8:17", "start": 2048, "size": 1}])
    binding = device.DeviceBinding(node, confirmed)
    try:
        with pytest.raises(device.IdentityMismatchError) as error:
            binding.verify_partition(node, 2048)  # node's maj:min 0:0 is not a partition of the bound disk
        assert error.value.mismatches[0]["field"] == "partition_maj_min"
    finally:
        binding.close()


def test_host_namespace_automount_is_detected(tmp_path):
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text("36 35 8:17 / /media/pi/STICK rw,nosuid shared:1 - vfat /dev/sdx1 rw\n"
                         "37 35 179:2 / / rw - ext4 /dev/mmcblk0p2 rw\n")
    assert device.host_mounts_for({"8:16", "8:17"}, mountinfo) == ["/media/pi/STICK"]
    assert device.host_mounts_for({"8:32"}, mountinfo) == []


def _fake_scan_environment(monkeypatch, tmp_path, binding_factory):
    monkeypatch.setattr(scanner, "inspect_device", lambda _device: {"type": "disk"})
    monkeypatch.setattr(scanner, "_command", lambda _args: "File System Type: FAT32\n")
    monkeypatch.setattr(scanner, "parse_mmls", lambda _output: [{"allocated": True, "slot": "002", "start_sector": 2048}])
    monkeypatch.setattr(scanner, "partition_path_for_start", lambda *args: Path("/dev/sdx1"))
    monkeypatch.setattr(scanner, "host_mounts_for", lambda _devices: [])
    monkeypatch.setattr(scanner, "load_profile", lambda _path: {"keywords": [], "version": "1", "sha256": "x"})
    monkeypatch.setattr(scanner, "confirm_identity", lambda _device, expected: (expected, binding_factory(expected),
                                                                                 device.identity_strength(expected)))

    def inventory(*args, **kwargs):
        assert kwargs["expected_source"] == "8:17"
        return ([{"path": "Rechnung.pdf", "size": 4, "category": "Dokumente", "extension": "pdf"}], [],
                {"options": "ro", "filesystem_objects": [{"path": "link", "object_type": "symlink"}]},
                {"status": "ok", "containers": []})

    monkeypatch.setattr(scanner, "readonly_mount_inventory", inventory)


class FakeBinding:
    def __init__(self, confirmed, fail_at=None):
        self.confirmed = confirmed
        self.anchor_maj_min = confirmed["maj_min"]
        self.fail_at = fail_at
        self.stages = []

    def verify(self, stage, *, full=False):
        self.stages.append(stage)
        if stage == self.fail_at:
            raise device.IdentityMismatchError(stage, [{"field": "diskseq", "expected": "41", "observed": "42"}])

    def verify_partition(self, _path, _start):
        self.stages.append("partition")
        return "8:17"

    def record(self):
        return {"checkpoints": list(self.stages)}

    def close(self):
        self.stages.append("closed")


def test_scan_writes_confirmed_identity_and_object_counts(monkeypatch, tmp_path):
    holder = {}
    _fake_scan_environment(monkeypatch, tmp_path, lambda expected: holder.setdefault("b", FakeBinding(expected)))
    result = scanner.scan(Path("/dev/sdx"), tmp_path / "p", "SICHT-001", tmp_path / "results", expected_identity=identity())
    record = json.loads((result / "identity.json").read_text())
    summary = json.loads((result / "summary.json").read_text())
    assert record["status"] == "confirmed" and record["confirmed"]["serial"] == "AA11"
    assert summary["scanner_security_version"] == 2 and summary["symlink_count"] == 1
    assert summary["file_count"] == 1 and summary["identity_strength"] == "strong"
    assert holder["b"].stages[-2:] == ["abschluss", "closed"]
    assert json.loads((result / "filesystem-objects.json").read_text())["counts"] == {"symlink": 1}


def test_identity_loss_during_inventory_discards_results(monkeypatch, tmp_path):
    _fake_scan_environment(monkeypatch, tmp_path, lambda expected: FakeBinding(expected, fail_at="nach_inventar:002"))
    with pytest.raises(device.IdentityMismatchError) as error:
        scanner.scan(Path("/dev/sdx"), tmp_path / "p", "SICHT-001", tmp_path / "results", expected_identity=identity())
    result = Path(error.value.result_dir)
    assert json.loads((result / "identity.json").read_text())["status"] == "mismatch"
    assert not (result / "summary.json").exists() and not (result / "files.csv").exists()


def test_worker_refuses_block_scan_without_expected_identity(tmp_path):
    with pytest.raises(device.IdentityInsufficientError):
        scan_worker.execute({"device": "/dev/sdx", "profile_path": str(tmp_path), "evidence": "X",
                             "results_root": str(tmp_path)})


def test_scan_process_maps_worker_identity_refusal(monkeypatch):
    response = {"ok": False, "identity_refused": True, "kind": "identity_mismatch", "stage": "nach_schreibschutz",
                "error": "Datenträgeridentität hat sich geändert.", "mismatches": [{"field": "serial"}]}
    monkeypatch.setattr(scan_process, "worker_command",
                        lambda: [sys.executable, "-c", f"import sys; sys.stdin.read(); print({json.dumps(json.dumps(response))}); sys.exit(3)"])
    with pytest.raises(scan_process.ScanIdentityError) as error:
        scan_process.run_isolated_scan({}, timeout_seconds=10, command_timeout_seconds=1)
    assert error.value.kind == "identity_mismatch" and error.value.mismatches == [{"field": "serial"}]


def _result_dir(tmp_path, status):
    store = CaseStore(tmp_path / "casefiles")
    store.start_case("SYNTH", "TEST")
    result = store.scan_root("SYNTH", "SICHT-001") / "2026-11-28T000000Z_SICHT-001"
    result.mkdir(parents=True)
    (result / "summary.json").write_text(json.dumps({"file_count": 1, "directory_count": 0, "keyword_matches": 0,
                                                    "duration_seconds": 1, "scan_status": "complete"}))
    (result / "files.csv").write_text("path,size\nRechnung.pdf,4\n")
    (result / "hits.json").write_text(json.dumps({"total_matches": 0, "by_keyword": {}}))
    if status:
        (result / "identity.json").write_text(json.dumps({"status": status, "confirmed": identity(), "strength": {"level": "strong"}}))
    return store, result


def test_case_file_uses_scanner_confirmed_identity_not_selection(tmp_path):
    store, result = _result_dir(tmp_path, "confirmed")
    selected = {"path": "/dev/sdx", "vendor": "Stale", "model": "Listing", "serial": "WRONG", "size": 1, "media_identity": "kernel:x"}
    record = store.record_scan("SYNTH", "SICHT-001", "TEST", selected, result, require_confirmed_identity=True)
    assert record["media"]["serial"] == "AA11" and record["media"]["vendor"] == "SanDisk"
    event = json.loads((store.case_path("SYNTH") / "audit.log").read_text().splitlines()[-1])["details"]
    assert event["identity"]["selected"]["serial"] == "WRONG" and event["identity"]["confirmed"]["serial"] == "AA11"


@pytest.mark.parametrize("status", ["mismatch", "refused", None])
def test_unconfirmed_identity_is_never_registered_as_scan(tmp_path, status):
    store, result = _result_dir(tmp_path, status)
    with pytest.raises(ValueError):
        store.record_scan("SYNTH", "SICHT-001", "TEST", {"path": "/dev/sdx"}, result, require_confirmed_identity=True)
    assert store.case_detail("SYNTH")["media"] == []


def test_identity_failure_is_audited_without_media_record(tmp_path):
    store, result = _result_dir(tmp_path, "mismatch")
    store.record_scan_failure("SYNTH", "SICHT-001", "TEST", "/dev/sdx", "Datenträgeridentität hat sich geändert.",
                              details={"failure_kind": "identity_mismatch", "evidence_dir": str(result),
                                       "identity_mismatches": [{"field": "serial"}]})
    event = json.loads((store.case_path("SYNTH") / "audit.log").read_text().splitlines()[-1])
    assert event["event_type"] == "scan_failed" and event["details"]["failure_kind"] == "identity_mismatch"
    assert not event["details"]["evidence_dir"].startswith("/")
    assert store.case_detail("SYNTH")["media"] == []
