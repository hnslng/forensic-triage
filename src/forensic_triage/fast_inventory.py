"""Fast active-file inventory through a kernel-enforced read-only mount."""

from __future__ import annotations

import json
import os
import tempfile
import contextvars
import ctypes
import errno
import subprocess
import sys
from pathlib import Path
from typing import Any

from .classifier import classify, original_extension_for
from .commands import run_command
from .container_inventory import ContainerLimits, index_containers
from .device import ForeignMountError, IdentityMismatchError, SafetyError, enforce_read_only
from .period import evaluate_file_period
from .scan_quality import InventoryErrors
from .container_inventory import SUPPORTED_CONTAINER_EXTENSIONS, empty_catalog
from .evidence_access import TSK_TYPE_FOR_OBJECT, object_type_for_mode
from .work_inventory import InventoryStopped, WorkInventory

# Set by the scanner: records go straight to the durable work inventory instead of lists.
RECORD_SINK: contextvars.ContextVar[WorkInventory | None] = contextvars.ContextVar("record_sink", default=None)


class InventoryCleanupError(SafetyError):
    """Preserve captured metadata while preventing unsafe continuation."""
    def __init__(self, result, cause):
        super().__init__("Sicherer Abschluss des Read-only-Zugriffs fehlgeschlagen.")
        self.result = result
        self.cause = cause


class _StatxTimestamp(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_int64), ("tv_nsec", ctypes.c_uint32), ("reserved", ctypes.c_int32)]


class _Statx(ctypes.Structure):
    _fields_ = [
        ("mask", ctypes.c_uint32), ("blksize", ctypes.c_uint32), ("attributes", ctypes.c_uint64),
        ("nlink", ctypes.c_uint32), ("uid", ctypes.c_uint32), ("gid", ctypes.c_uint32),
        ("mode", ctypes.c_uint16), ("spare0", ctypes.c_uint16), ("ino", ctypes.c_uint64),
        ("size", ctypes.c_uint64), ("blocks", ctypes.c_uint64), ("attributes_mask", ctypes.c_uint64),
        ("atime", _StatxTimestamp), ("btime", _StatxTimestamp), ("ctime", _StatxTimestamp),
        ("mtime", _StatxTimestamp), ("rdev_major", ctypes.c_uint32), ("rdev_minor", ctypes.c_uint32),
        ("dev_major", ctypes.c_uint32), ("dev_minor", ctypes.c_uint32), ("mnt_id", ctypes.c_uint64),
        ("dio_mem_align", ctypes.c_uint32), ("dio_offset_align", ctypes.c_uint32),
        ("spare3", ctypes.c_uint64 * 12),
    ]


STATX_BASIC_STATS = 0x07FF
STATX_TYPE = 0x0001
STATX_BTIME = 0x0800
STATX_SIZE = 0x0200
STATX_UID = 0x0008
STATX_GID = 0x0010
STATX_ATIME = 0x0020
STATX_MTIME = 0x0040
STATX_CTIME = 0x0080
STATX_INVENTORY_FIELDS = STATX_SIZE | STATX_UID | STATX_GID | STATX_ATIME | STATX_MTIME | STATX_CTIME
AT_SYMLINK_NOFOLLOW = 0x0100


_STATX_CACHE: tuple[Any, Any] | None = None


def _statx_function():
    """Resolve libc ``statx`` once per process (not once per file)."""
    global _STATX_CACHE
    factory = ctypes.CDLL
    if _STATX_CACHE is not None and _STATX_CACHE[0] is factory:
        return _STATX_CACHE[1]
    function = None
    try:
        libc = factory(None, use_errno=True)
        function = getattr(libc, "statx")
        function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(_Statx)]
        function.restype = ctypes.c_int
    except (AttributeError, OSError, TypeError, ValueError):
        function = None
    _STATX_CACHE = (factory, function)
    return function


def _stat_metadata(path: Path) -> dict[str, Any]:
    """Read common metadata in one Linux statx call where libc supports it.

    Never follows symlinks: the returned ``mode`` and timestamps describe the
    directory entry itself, which is what the inventory documents.
    """
    try:
        function = _statx_function()
        if function is None:
            raise AttributeError("statx unavailable")
        value = _Statx()
        result = function(-100, os.fsencode(path), AT_SYMLINK_NOFOLLOW,
                          STATX_BASIC_STATS | STATX_BTIME, ctypes.byref(value))
        if result == 0 and (value.mask & STATX_INVENTORY_FIELDS) == STATX_INVENTORY_FIELDS:
            mode = int(value.mode)
            if not (value.mask & STATX_TYPE) or not (mode & 0o170000):
                mode = int(os.lstat(path).st_mode)  # never guess the object type
            btime = int(value.btime.tv_sec) if value.mask & STATX_BTIME else None
            return {"size": int(value.size), "uid": int(value.uid), "gid": int(value.gid),
                    "atime": int(value.atime.tv_sec), "mtime": int(value.mtime.tv_sec),
                    "ctime": int(value.ctime.tv_sec), "crtime": btime, "stat_method": "statx",
                    "mode": mode}
        error = ctypes.get_errno()
        if error not in (0, errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
            raise OSError(error, os.strerror(error), str(path))
    except (AttributeError, OSError, TypeError, ValueError):
        pass
    stat = path.stat(follow_symlinks=False)
    return {"size": stat.st_size, "uid": stat.st_uid, "gid": stat.st_gid,
            "atime": int(stat.st_atime), "mtime": int(stat.st_mtime), "ctime": int(stat.st_ctime),
            "crtime": None, "stat_method": "os.stat", "mode": int(stat.st_mode)}


MAX_SYMLINK_TARGET_CHARS = 1024


def _special_record(path: Path, relative: str, partition_slot: str, meta: dict[str, Any], object_type: str) -> dict[str, Any]:
    """Document a non-regular directory entry. Its target is never opened."""
    record: dict[str, Any] = {
        "partition_slot": partition_slot, "path": relative, "object_type": object_type,
        "tsk_type": TSK_TYPE_FOR_OBJECT[object_type], "source": "readonly_mount",
        "entry_size": meta.get("size"), "uid": meta.get("uid"), "gid": meta.get("gid"),
        "atime": meta.get("atime"), "mtime": meta.get("mtime"), "ctime": meta.get("ctime"),
        "crtime": meta.get("crtime"), "followed": False,
    }
    if object_type == "symlink":
        try:
            # readlink reads the link entry itself; nothing is resolved or opened.
            target = os.readlink(path)
            record["symlink_target"] = target[:MAX_SYMLINK_TARGET_CHARS]
            record["symlink_target_truncated"] = len(target) > MAX_SYMLINK_TARGET_CHARS
            record["symlink_target_absolute"] = target.startswith("/")
        except OSError as exc:
            record["symlink_target"] = None
            record["symlink_target_error"] = exc.strerror or "readlink fehlgeschlagen"
    return record


def _run(*args: str) -> str:
    return run_command(args, capture_output=True).stdout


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
    data = json.loads(_run("lsblk", "--json", "--output", "NAME,PATH,TYPE,START", str(device)))
    return find_partition_path(data, start_sector)


def inventory_tree(root: Path, partition_slot: str, case_period: dict[str, Any] | None = None,
                   read_errors: list[dict[str, Any]] | InventoryErrors | None = None,
                   special_entries: list[dict[str, Any]] | None = None,
                   sink: WorkInventory | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Collect active file metadata without opening file contents.

    ``files`` contains only regular files and ``directories`` only real
    directories. Symlinks (to files or directories), FIFOs, sockets and device
    nodes are never followed or opened; they go to ``special_entries`` as
    documented filesystem objects and do not count as files or file bytes.

    With ``sink`` every record is handed to the work inventory as it is found and
    the returned lists stay empty; classification and period evaluation then
    happen when the artifacts are written.
    """
    files: list[dict[str, Any]] = []
    directories: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    if sink is not None:
        files, directories, special_entries = sink.files, sink.directories, sink.objects
    def record_error(exc: OSError, path: Path, kind: str) -> None:
        if read_errors is None:
            raise exc  # Callers without an error channel must not get silent partial results.
        try:
            relative = path.relative_to(root).as_posix()
        except ValueError:
            relative = "."
        if isinstance(read_errors, InventoryErrors):
            read_errors.record(kind, relative, exc)
            return
        # Legacy list callers retain examples only; production callers pass
        # InventoryErrors so the exact total remains independent of this cap.
        if len(read_errors) < 50:
            read_errors.append({"path": relative,
                                "errno": exc.errno, "error": exc.strerror or "Inventarisierungsfehler"})

    def walk_error(exc: OSError) -> None:
        record_error(exc, Path(exc.filename) if exc.filename else root, "directory")

    for current, dirnames, filenames in os.walk(root, followlinks=False, onerror=walk_error):
        dirnames.sort()
        current_path = Path(current)
        if isinstance(read_errors, InventoryErrors):
            if current_path == root:
                read_errors.root_read = True
            else:
                read_errors.successful_entries += 1
        real_dirnames = []
        for name in sorted(dirnames):
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            # os.walk lists symlinks to directories in dirnames; never treat
            # them as directories of the medium (they are not descended into).
            try:
                if os.path.islink(path):
                    meta = _stat_metadata(path)
                    if special_entries is not None:
                        special_entries.append(_special_record(path, relative, partition_slot, meta, "symlink"))
                    continue
            except OSError as exc:
                record_error(exc, path, "directory")
                continue
            real_dirnames.append(name)
            directories.append(
                {
                    "partition_slot": partition_slot,
                    "path": relative,
                    "metadata_address": "",
                    "tsk_type": "d/d",
                    "source": "readonly_mount",
                }
            )
        dirnames[:] = real_dirnames
        for name in sorted(filenames):
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            try:
                stat = _stat_metadata(path)
            except OSError as exc:
                record_error(exc, path, "file")
                continue
            if isinstance(read_errors, InventoryErrors):
                read_errors.successful_entries += 1
            object_type = object_type_for_mode(int(stat.get("mode", 0o100000)))
            if object_type != "regular":
                if special_entries is not None:
                    special_entries.append(_special_record(path, relative, partition_slot, stat, object_type))
                continue
            extension, category = classify(relative)
            if sink is not None and extension in SUPPORTED_CONTAINER_EXTENSIONS:
                candidates.append({"path": relative, "extension": extension})
            record = {
                    "partition_slot": partition_slot,
                    "path": relative,
                    "metadata_address": "",
                    "tsk_type": "r/r",
                    "source": "readonly_mount",
                    "size": stat["size"],
                    "original_extension": original_extension_for(relative),
                    "extension": extension,
                    "category": category,
                    "uid": stat["uid"],
                    "gid": stat["gid"],
                    "atime": stat["atime"],
                    "mtime": stat["mtime"],
                    "ctime": stat["ctime"],
                    "crtime": stat["crtime"],
                }
            if case_period and sink is None:
                record.update(evaluate_file_period(record, case_period))
            files.append(record)
        if sink is not None:
            sink.tick()
    if sink is not None:
        sink.container_candidates = candidates
        return [], []
    return files, directories


MOUNT_BASE_OPTIONS = "ro,nosuid,nodev,noexec"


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
ALLOWED_EXTRA_MOUNT_OPTIONS = {"noload", "norecovery"}


def readonly_mount_inventory(
    partition_device: Path, partition_slot: str, container_limits: ContainerLimits | None = None,
    case_period: dict[str, Any] | None = None, *, expected_source: str | None = None,
    extra_options: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    """Mount an already read-only partition defensively, inventory, and unmount.

    ``expected_source`` (``major:minor``) binds the verified mount to the exact
    partition node checked by the caller; ``extra_options`` may only add
    journal-replay suppression (``noload``/``norecovery``), never weaken ``ro``.
    """
    extras = [item for item in extra_options.split(",") if item]
    if any(item not in ALLOWED_EXTRA_MOUNT_OPTIONS for item in extras):
        raise SafetyError(f"unzulässige Mountoption: {extra_options}")
    if os.geteuid() != 0:
        raise SafetyError("root privileges are required for read-only mount inventory")
    # Verify the exact block node that will be mounted, including child partitions.
    enforce_read_only(partition_device)
    sink = RECORD_SINK.get()
    mountpoint = Path(tempfile.mkdtemp(prefix="forensic-triage-", dir="/mnt"))
    mounted = False
    files, directories, mount_info, containers = [], [], {}, empty_catalog()
    try:
        requested_options = ",".join([MOUNT_BASE_OPTIONS, *extras])
        run_command(
            ["mount", "-o", requested_options, str(partition_device), str(mountpoint)],
        )
        mounted = True
        info = json.loads(
            _run("findmnt", "--json", "--mountpoint", str(mountpoint), "--output",
                 "SOURCE,FSTYPE,OPTIONS" + (",MAJ:MIN" if expected_source else ""))
        )
        filesystems = info.get("filesystems") or []
        if len(filesystems) != 1:
            raise SafetyError(f"could not verify mount at {mountpoint}")
        mount_info = filesystems[0]
        options = set(str(mount_info.get("options", "")).split(","))
        if "ro" not in options:
            raise SafetyError(f"mount is not read-only: {mount_info.get('options')}")
        if expected_source is not None:
            _verify_mount_source(mount_info, mountpoint, expected_source)
        read_errors = InventoryErrors()
        special_entries: list[dict[str, Any]] = []
        mount_info["mount_options_requested"] = requested_options
        try:
            if sink is not None:
                sink.errors = read_errors
            files, directories = inventory_tree(mountpoint, partition_slot, case_period, read_errors,
                                                special_entries=special_entries, sink=sink)
            if sink is not None:
                sink.checkpoint()
                sink.walk_finished(partition_slot)
        except InventoryStopped as exc:
            mount_info.update(read_errors.snapshot())
            mount_info.update(interrupted=True, stop_reason=exc.reason)
            return files, directories, mount_info, empty_catalog("failed")
        mount_info.update(read_errors.snapshot())
        mount_info["filesystem_objects"] = special_entries
        try:
            candidates = sink.container_candidates if sink is not None else files
            containers = index_containers(mountpoint, candidates, partition_slot, container_limits)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            read_errors.record("other", ".", OSError(None, "Container-Metadaten konnten nicht vollständig erfasst werden."))
            mount_info.update(read_errors.snapshot())
            mount_info["container_index_error"] = str(exc)
            mount_info["interrupted"] = isinstance(exc, subprocess.TimeoutExpired)
            containers = empty_catalog("failed")
        return files, directories, mount_info, containers
    finally:
        # A lost or foreign medium must stay the reported error, even if cleanup fails too.
        binding_lost = isinstance(sys.exc_info()[1], (IdentityMismatchError, ForeignMountError))
        if mounted:
            try:
                run_command(["umount", str(mountpoint)])
            except Exception as exc:
                mount_info["cleanup_failed"] = True
                mount_info["cleanup_error"] = str(exc)
                if not binding_lost:
                    raise InventoryCleanupError((files, directories, mount_info, containers), exc) from exc
                mounted = None
        if mounted is not None:
            try:
                mountpoint.rmdir()
            except OSError as exc:
                mount_info["cleanup_failed"] = True
                if not binding_lost:
                    raise InventoryCleanupError((files, directories, mount_info, containers), exc) from exc
