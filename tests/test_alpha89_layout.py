"""Media without a partition table: accept only unambiguous filesystems (mocked probes)."""
import json
from forensic_triage import privileged
import subprocess
from pathlib import Path

import pytest

from forensic_triage import layout, scanner
from synthetic_media import IDENTITY

DIRECT = {**IDENTITY, "partitions": [], "partition_table_type": "", "partition_table_uuid": ""}


def blkid(monkeypatch, output="", code=0):
    monkeypatch.setattr(privileged, "run_command",
                        lambda args, **_k: subprocess.CompletedProcess(args, code, stdout=output, stderr=""))


@pytest.fixture
def disk(tmp_path):
    path = tmp_path / "disk.img"
    path.write_bytes(bytes(64 * 1024))
    return path


@pytest.mark.parametrize("kind", sorted(layout.DIRECT_FILESYSTEMS))
def test_supported_direct_filesystem_is_accepted(monkeypatch, disk, kind):
    blkid(monkeypatch, f"DEVNAME=x\nTYPE={kind}\nUSAGE=filesystem\n")
    assert layout.direct_filesystem(disk) == kind


@pytest.mark.parametrize("output,code,expected", [
    ("", 2, "unknown"), ("", 8, "ambiguous"), ("TYPE=vfat\nPTTYPE=dos\n", 0, "damaged_partition_table"),
    ("PTTYPE=gpt\n", 0, "damaged_partition_table"), ("TYPE=xfs\n", 0, "unsupported_filesystem"),
    ("TYPE=crypto_LUKS\n", 0, "unsupported_filesystem"), ("TYPE=vfat\n", 4, "unknown")])
def test_everything_else_is_refused(monkeypatch, disk, output, code, expected):
    blkid(monkeypatch, output, code)
    with pytest.raises(layout.UnsupportedLayoutError) as error:
        layout.direct_filesystem(disk)
    assert error.value.layout == expected


@pytest.mark.parametrize("offset", [512, 4096, -512, -4096])
def test_remaining_gpt_header_forbids_the_direct_interpretation(monkeypatch, disk, offset):
    data = bytearray(disk.read_bytes())
    start = offset if offset > 0 else len(data) + offset
    data[start:start + 8] = b"EFI PART"
    disk.write_bytes(bytes(data))
    blkid(monkeypatch, "TYPE=ext4\n")
    with pytest.raises(layout.UnsupportedLayoutError) as error:
        layout.direct_filesystem(disk)
    assert error.value.layout == "damaged_partition_table"


def test_tsk_has_to_agree():
    layout.confirm_tsk_type("vfat", "FAT32")
    layout.confirm_tsk_type("ext4", "Ext4")
    with pytest.raises(layout.UnsupportedLayoutError):
        layout.confirm_tsk_type("vfat", "NTFS")


class Binding:
    anchor_maj_min = "8:16"

    def __init__(self, confirmed):
        self.confirmed = confirmed
        self.stages = []

    def verify(self, stage, *, full=False):
        self.stages.append(stage)

    def verify_partition(self, *_args):
        raise AssertionError("a direct filesystem has no partition node")

    def record(self):
        return {"checkpoints": self.stages}

    def close(self):
        return None


def prepare(monkeypatch, tmp_path, probe):
    calls, mounted = [], {}
    monkeypatch.setattr(scanner, "inspect_device", lambda _d: {})
    monkeypatch.setattr(scanner, "confirm_identity",
                        lambda _d, expected: (expected, Binding(expected), {"level": "strong"}))
    monkeypatch.setattr(scanner, "host_mounts_for", lambda _d: [])
    monkeypatch.setattr(scanner, "direct_filesystem", probe)

    def command(args):
        calls.append(args)
        if args[0] == "mmls":
            raise subprocess.CalledProcessError(1, args)
        return "File System Type: Ext4\n"

    def inventory(device, slot, _limits, _period, **kwargs):
        mounted.update(device=device, slot=slot, **kwargs)
        return [{"path": "a.txt", "size": 1}], [], {"options": "ro"}, {"status": "ok", "containers": []}

    monkeypatch.setattr(scanner, "_command", command)
    monkeypatch.setattr(scanner, "readonly_mount_inventory", inventory)
    run = lambda: scanner.scan(Path("/dev/sdx"), tmp_path / "p", "SICHT-001", tmp_path / "results", keywords=[],
                               profile_sources=[{"id": "t", "name": "T", "version": "1", "sha256": "x"}],
                               expected_identity=DIRECT)
    return run, calls, mounted


def test_scan_of_a_direct_filesystem_records_no_invented_partition(monkeypatch, tmp_path):
    run, calls, mounted = prepare(monkeypatch, tmp_path, lambda _d: "ext4")
    result = run()
    summary = json.loads((result / "summary.json").read_text())
    partition = json.loads((result / "partitions.json").read_text())[0]
    assert summary["media_layout"] == "direct_filesystem" and summary["scan_status"] == "complete"
    assert partition["location"] == "whole_device" and partition["layout"] == "direct_filesystem"
    assert not {"start_sector", "end_sector", "length_sectors"} & set(partition)
    assert [args[0] for args in calls] == ["fsstat"] and "-o" not in calls[0]
    assert mounted["device"] == Path("/dev/sdx") and mounted["expected_source"] == "8:16"
    assert mounted["extra_options"] == "noload"


def test_damaged_table_is_reported_and_nothing_is_mounted(monkeypatch, tmp_path):
    def probe(_device):
        raise layout.UnsupportedLayoutError("damaged_partition_table", "Partitionstabelle vorhanden, aber beschädigt.")

    run, calls, mounted = prepare(monkeypatch, tmp_path, probe)
    with pytest.raises(layout.UnsupportedLayoutError, match="Partitionstabelle"):
        run()
    # Not even TSK is asked: the kernel offers nothing that could be mounted.
    assert not mounted and calls == []
