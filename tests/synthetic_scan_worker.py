"""The real scan worker with synthetic media: a local directory stands in for the mount.

Started instead of ``forensic_triage.scan_worker`` by tests, so process
isolation, signals, checkpoints and recovery are exercised for real. Only the
device and mount layer is replaced.

``TBX_TEST_TREE``  directory that is inventoried
``TBX_TEST_STOP``  ``<action>@<point>``: action ``kill``, ``term``, ``hang``,
                   ``raise``; point ``start``, ``records:<n>``, ``containers``,
                   ``finalize``, ``publish``
"""
import os
import signal
import sys
import time
from pathlib import Path

from forensic_triage import fast_inventory, finalize, scan_worker, scanner, work_inventory
from forensic_triage.container_inventory import empty_catalog
from forensic_triage.scan_quality import InventoryErrors

TREE = Path(os.environ.get("TBX_TEST_TREE", "."))
ACTION, _, POINT = os.environ.get("TBX_TEST_STOP", "").partition("@")


def stop() -> None:
    marker = os.environ.get("TBX_TEST_MARKER")
    if marker:
        Path(marker).write_text(str(os.getpid()))
    if ACTION == "kill":
        os.kill(os.getpid(), signal.SIGKILL)
    if ACTION == "term":
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(5)
    if ACTION == "hang":
        time.sleep(120)
    if ACTION == "raise":
        raise RuntimeError("synthetic parser failure")


class Binding:
    anchor_maj_min = "8:16"

    def __init__(self, confirmed):
        self.confirmed = confirmed

    def verify(self, stage, *, full=False):
        return None

    def verify_partition(self, _path, _start):
        return "8:17"

    def record(self):
        return {"checkpoints": []}

    def close(self):
        return None


def inventory(_device, slot, _limits=None, case_period=None, **_kwargs):
    sink = fast_inventory.RECORD_SINK.get()
    errors = InventoryErrors()
    sink.errors = errors
    special: list = []
    files, directories = fast_inventory.inventory_tree(TREE, slot, case_period, errors, special_entries=special,
                                                       sink=sink)
    sink.checkpoint()
    sink.walk_finished(slot)
    if POINT == "containers":
        stop()
    return files, directories, {"options": "ro", **errors.snapshot()}, empty_catalog()


def install() -> None:
    scanner.inspect_device = lambda _device: {}
    scanner.confirm_identity = lambda _device, expected: (expected, Binding(expected),
                                                          {"level": "strong", "note": "synthetic"})
    scanner.host_mounts_for = lambda _devices: []
    scanner._command = lambda _args: "File System Type: Ext4\n"
    scanner.parse_mmls = lambda _output: [{"allocated": True, "slot": "002", "start_sector": 2048}]
    scanner.partition_path_for_start = lambda *_args: Path("/dev/synthetic1")
    scanner.readonly_mount_inventory = inventory

    original_add = work_inventory.WorkInventory.add
    seen = [0]

    def add(self, kind, record):
        original_add(self, kind, record)
        seen[0] += 1
        if POINT == f"records:{seen[0]}":
            stop()

    work_inventory.WorkInventory.add = add
    if POINT == "start":
        scanner._Media.block = lambda self: stop()
    if POINT == "finalize":
        finalize.write_json_stream = lambda *_args: stop()
    if POINT == "publish":
        scanner.publish = lambda *_args: stop()


if __name__ == "__main__":
    install()
    sys.argv = sys.argv[:1]
    scan_worker.main()
