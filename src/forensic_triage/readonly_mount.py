"""Read-only mounting of one verified volume (standard library only; also used by the root scan broker)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from . import medium_access, privileged
from .device import IdentityMismatchError, SafetyError

MOUNT_BASE_OPTIONS = "ro,nosuid,nodev,noexec"
ALLOWED_EXTRA_MOUNT_OPTIONS = {"noload", "norecovery"}


def _run(*args: str) -> str:
    return privileged.inventory_query(list(args)).stdout


def find_partition_path(lsblk_data: dict[str, Any], start_sector: int) -> Path:
    """Map an mmls offset to a current child partition device."""

    def visit(nodes: list[dict[str, Any]]) -> Path | None:
        for node in nodes:
            if node.get("type") == "part" and int(node.get("start") or -1) == start_sector:
                return Path(str(node["path"]))
            found = visit(node.get("children") or [])
            if found is not None:
                return found
        return None

    result = visit(lsblk_data.get("blockdevices") or [])
    if result is None:
        raise SafetyError(f"no child partition starts at sector {start_sector}")
    return result


def partition_path_for_start(device: Path, start_sector: int) -> Path:
    if medium_access.ACTIVE is not None:
        return medium_access.ACTIVE.partition_path(start_sector)
    data = json.loads(_run("lsblk", "--json", "--output", "NAME,PATH,TYPE,START", str(device)))
    return find_partition_path(data, start_sector)


def mount_options(extra_options: str) -> str:
    """The fixed options plus journal-replay suppression; nothing else can be added."""
    extras = [item for item in extra_options.split(",") if item]
    if any(item not in ALLOWED_EXTRA_MOUNT_OPTIONS for item in extras):
        raise SafetyError(f"unzulässige Mountoption: {extra_options}")
    return ",".join([MOUNT_BASE_OPTIONS, *extras])


def verified_mount(mountpoint: Path, expected_source: str | None) -> dict[str, Any]:
    """What is mounted there; refuses a writable mount and any other source than the verified node."""
    info = json.loads(
        _run("findmnt", "--json", "--mountpoint", str(mountpoint), "--output",
             "SOURCE,FSTYPE,OPTIONS" + (",MAJ:MIN" if expected_source else ""))
    )
    filesystems = info.get("filesystems") or []
    if len(filesystems) != 1:
        raise SafetyError(f"could not verify mount at {mountpoint}")
    mount_info = filesystems[0]
    if "ro" not in set(str(mount_info.get("options", "")).split(",")):
        raise SafetyError(f"mount is not read-only: {mount_info.get('options')}")
    if expected_source is not None:
        _verify_mount_source(mount_info, mountpoint, expected_source)
    return mount_info


def _verify_mount_source(mount_info: dict[str, Any], mountpoint: Path, expected_source: str) -> None:
    """The mounted filesystem must come from exactly the verified partition node."""
    def majmin(value: int) -> str:
        return f"{os.major(value)}:{os.minor(value)}"

    problems = []
    source = str(mount_info.get("source") or "")
    try:
        observed_source = majmin(os.stat(source).st_rdev) if source.startswith("/dev/") else None
    except OSError:
        observed_source = None
    if observed_source != expected_source:
        problems.append({"field": "mount_source", "expected": expected_source, "observed": observed_source or source})
    # Kernel block filesystems report the partition as st_dev; FUSE (e.g.
    # ntfs-3g) uses an anonymous device number, so only SOURCE applies there.
    if not str(mount_info.get("fstype", "")).startswith("fuse"):
        for field, value in (("mount_majmin", str(mount_info.get("maj:min") or "")),
                             ("mount_root_dev", majmin(os.stat(mountpoint).st_dev))):
            if value != expected_source:
                problems.append({"field": field, "expected": expected_source, "observed": value})
    if problems:
        raise IdentityMismatchError("mount", problems)
