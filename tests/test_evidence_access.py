"""Alpha 87: descriptor-based evidence access, symlink and special-object handling.

All media are synthetic temporary directories; nothing outside tmp_path is read.
"""
import json
from forensic_triage import privileged
import os
import socket
import subprocess
import tempfile
import zipfile
from io import BytesIO
from pathlib import Path

import pycdlib
import pytest

from forensic_triage import evidence_access, fast_inventory
from forensic_triage.container_inventory import ContainerLimits, index_containers, virtual_files
from forensic_triage.evidence_access import EvidenceAccessError, EvidenceRoot
from forensic_triage.scan_quality import InventoryErrors

LIMITS = ContainerLimits(seconds=10, max_containers=20, max_entries_per_container=100, max_total_entries=500)
OUTSIDE_MARKER = "HOST_ONLY_SECRET_ENTRY.txt"


def make_zip(path: Path, entry: str) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(entry, b"x")


@pytest.fixture
def layout(tmp_path):
    medium = tmp_path / "medium"
    outside = tmp_path / "host"
    (medium / "ordner").mkdir(parents=True)
    outside.mkdir()
    make_zip(medium / "ordner" / "innen.zip", "Rechnung.pdf")
    make_zip(outside / "secret.zip", OUTSIDE_MARKER)
    return medium, outside


def test_regular_file_inside_root_is_opened(layout):
    medium, _ = layout
    with EvidenceRoot(medium) as root:
        handle = root.open_regular("ordner/innen.zip")
        try:
            assert handle.size == (medium / "ordner" / "innen.zip").stat().st_size
            assert os.fstat(handle.fd).st_ino == (medium / "ordner" / "innen.zip").stat().st_ino
        finally:
            handle.close()


@pytest.mark.parametrize("relative", [
    "/etc/passwd", "../host/secret.zip", "ordner/../../host/secret.zip", "ordner//innen.zip",
    "./ordner/innen.zip", "ordner/", "", "a\x00b", "x" * 300, "/".join(["a"] * 300),
])
def test_invalid_path_components_are_refused(layout, relative):
    medium, _ = layout
    with EvidenceRoot(medium) as root, pytest.raises(EvidenceAccessError) as error:
        root.open_regular(relative)
    assert error.value.code == evidence_access.INVALID_PATH


def test_symlink_to_file_inside_root_is_not_followed(layout):
    medium, _ = layout
    (medium / "link-innen.zip").symlink_to(medium / "ordner" / "innen.zip")
    with EvidenceRoot(medium) as root, pytest.raises(EvidenceAccessError) as error:
        root.open_regular("link-innen.zip")
    assert error.value.code == evidence_access.SYMLINK_REJECTED


def test_symlink_outside_root_and_chains_are_refused(layout):
    medium, outside = layout
    (medium / "direkt.zip").symlink_to(outside / "secret.zip")
    (medium / "stufe2").symlink_to(outside / "secret.zip")
    (medium / "stufe1.zip").symlink_to(medium / "stufe2")  # multi-level chain
    (medium / "relativ.zip").symlink_to("../host/secret.zip")
    with EvidenceRoot(medium) as root:
        for name in ("direkt.zip", "stufe1.zip", "relativ.zip"):
            with pytest.raises(EvidenceAccessError) as error:
                root.open_regular(name)
            assert error.value.code == evidence_access.SYMLINK_REJECTED


def test_symlinked_directory_component_is_refused(layout):
    medium, outside = layout
    (medium / "verweis").symlink_to(outside, target_is_directory=True)
    with EvidenceRoot(medium) as root, pytest.raises(EvidenceAccessError) as error:
        root.open_regular("verweis/secret.zip")
    assert error.value.code == evidence_access.SYMLINK_REJECTED


def test_fifo_directory_and_socket_are_not_opened(layout):
    medium, _ = layout
    os.mkfifo(medium / "pipe.zip")
    with EvidenceRoot(medium) as root:
        for name in ("pipe.zip", "ordner"):
            with pytest.raises(EvidenceAccessError) as error:
                root.open_regular(name)
            assert error.value.code == evidence_access.NOT_REGULAR
    short = Path(tempfile.mkdtemp(dir="/tmp"))
    try:
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(short / "s.zip"))
        with EvidenceRoot(short) as root, pytest.raises(EvidenceAccessError) as error:
            root.open_regular("s.zip")
        assert error.value.code == evidence_access.NOT_REGULAR
        server.close()
    finally:
        for item in short.iterdir():
            item.unlink()
        short.rmdir()


def test_component_swapped_during_access_cannot_redirect_outside(layout, monkeypatch):
    """Race: after 'ordner' was opened, it is replaced by a symlink to the host."""
    medium, outside = layout
    original_inode = (medium / "ordner" / "innen.zip").stat().st_ino
    real_open = os.open
    swapped = []

    def racing_open(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if path == "ordner" and not swapped:
            os.rename(medium / "ordner", medium / "ordner-alt")
            (medium / "ordner").symlink_to(outside, target_is_directory=True)
            make_zip(outside / "innen.zip", OUTSIDE_MARKER)
            swapped.append(True)
        return fd

    monkeypatch.setattr(evidence_access.os, "open", racing_open)
    with EvidenceRoot(medium) as root:
        handle = root.open_regular("ordner/innen.zip")
        try:
            assert swapped and os.fstat(handle.fd).st_ino == original_inode
        finally:
            handle.close()
    monkeypatch.setattr(evidence_access.os, "open", real_open)
    with EvidenceRoot(medium) as root, pytest.raises(EvidenceAccessError) as error:
        root.open_regular("ordner/innen.zip")  # after the swap, the path is a symlink → refused
    assert error.value.code == evidence_access.SYMLINK_REJECTED


def test_other_filesystem_below_root_is_refused(layout, monkeypatch):
    medium, _ = layout
    real_fstat = os.fstat
    root_dev = medium.stat().st_dev

    def fake_fstat(fd):
        result = real_fstat(fd)
        if result.st_ino == (medium / "ordner").stat().st_ino:
            return os.stat_result((result.st_mode, result.st_ino, root_dev + 1, *tuple(result)[3:]))
        return result

    monkeypatch.setattr(evidence_access.os, "fstat", fake_fstat)
    with EvidenceRoot(medium) as root, pytest.raises(EvidenceAccessError) as error:
        root.open_regular("ordner/innen.zip")
    assert error.value.code == evidence_access.OUTSIDE_FILESYSTEM


def test_size_limit_is_enforced(layout):
    medium, _ = layout
    with EvidenceRoot(medium) as root, pytest.raises(EvidenceAccessError) as error:
        root.open_regular("ordner/innen.zip", max_bytes=10)
    assert error.value.code == evidence_access.TOO_LARGE


def _iso(path: Path, name: str) -> None:
    image = pycdlib.PyCdlib()
    image.new(joliet=3)
    image.add_fp(BytesIO(b"abc"), 3, "/A.TXT;1", joliet_path=f"/{name}")
    image.write(str(path))
    image.close()


def test_container_index_never_contains_outside_content_for_any_format(layout, monkeypatch):
    medium, outside = layout
    _iso(outside / "secret.iso", OUTSIDE_MARKER)
    (outside / "secret.7z").write_bytes(b"7z-outside")
    (outside / "secret.rar").write_bytes(b"rar-outside")
    for extension in ("zip", "iso", "7z", "rar"):
        (medium / f"link.{extension}").symlink_to(outside / f"secret.{extension}")
    calls = []
    monkeypatch.setattr("forensic_triage.container_inventory._seven_zip_binary", lambda: "/usr/bin/7z")
    monkeypatch.setattr("forensic_triage.container_inventory._seven_zip_in_process", lambda: True)
    monkeypatch.setattr("forensic_triage.container_inventory.run_command",
                        lambda args, **kwargs: calls.append(args) or pytest.fail("7z ran on a symlink"))
    files = [{"path": f"link.{ext}", "extension": ext} for ext in ("zip", "iso", "7z", "rar")]
    files.append({"path": "ordner/innen.zip", "extension": "zip"})
    catalog = index_containers(medium, files, "001", LIMITS)
    by_path = {item["path"]: item for item in catalog["containers"]}
    for ext in ("zip", "iso", "7z", "rar"):
        assert by_path[f"link.{ext}"]["status"] == "access_denied"
        assert by_path[f"link.{ext}"]["access_error"] == "symlink_rejected"
        assert by_path[f"link.{ext}"]["entries"] == []
    assert by_path["ordner/innen.zip"]["entries"][0]["path"] == "Rechnung.pdf"
    assert OUTSIDE_MARKER not in json.dumps(catalog)
    assert OUTSIDE_MARKER not in json.dumps(virtual_files(catalog))
    assert catalog["access_denied"] == 4 and not calls
    assert catalog["security"]["symlinks_followed"] is False


def test_7zip_receives_only_the_verified_descriptor(layout, monkeypatch):
    medium, _ = layout
    (medium / "echt.7z").write_bytes(b"container")
    seen = {}

    def fake_run(args, **kwargs):
        seen["args"] = list(args)
        seen["pass_fds"] = kwargs.get("pass_fds")
        fd = kwargs["pass_fds"][0]
        seen["inode"] = os.fstat(fd).st_ino
        return subprocess.CompletedProcess(args, 0, "----------\nPath = a.txt\nSize = 1\n", "")

    monkeypatch.setattr("forensic_triage.container_inventory._seven_zip_binary", lambda: "/usr/bin/7z")
    monkeypatch.setattr("forensic_triage.container_inventory._seven_zip_in_process", lambda: True)
    monkeypatch.setattr("forensic_triage.container_inventory.run_command", fake_run)
    catalog = index_containers(medium, [{"path": "echt.7z", "extension": "7z"}], "001", LIMITS)
    assert catalog["containers"][0]["entries"][0]["path"] == "a.txt"
    assert str(medium) not in " ".join(seen["args"])  # no medium or host path handed to 7-Zip
    assert seen["args"][-1].endswith(f"/fd/{seen['pass_fds'][0]}")
    assert seen["inode"] == (medium / "echt.7z").stat().st_ino


def test_python_parsers_run_in_separate_limited_process(layout):
    medium, _ = layout
    catalog = index_containers(medium, [{"path": "ordner/innen.zip", "extension": "zip"}], "001", LIMITS)
    parser = catalog["security"]["python_parser"]
    assert parser["started"] is True and parser["version"] == 3
    assert "RLIMIT_FSIZE" in parser["limits"] and "RLIMIT_CORE" in parser["limits"]
    assert parser["privileges"] in {"unprivileged_caller", "dropped"}


def test_inventory_records_symlinks_and_special_objects_separately(layout):
    medium, outside = layout
    (medium / "datei.txt").write_text("abc")
    (medium / "link.txt").symlink_to(outside / "secret.zip")
    (medium / "verzeichnis-link").symlink_to(outside, target_is_directory=True)
    (medium / "kaputt").symlink_to(medium / "fehlt")
    os.mkfifo(medium / "fifo")
    special: list[dict] = []
    files, directories = fast_inventory.inventory_tree(medium, "001", None, InventoryErrors(), special_entries=special)
    assert sorted(item["path"] for item in files) == ["datei.txt", "ordner/innen.zip"]
    assert all(item["tsk_type"] == "r/r" for item in files)
    assert [item["path"] for item in directories] == ["ordner"]
    kinds = {item["path"]: item for item in special}
    assert kinds["link.txt"]["object_type"] == "symlink" and kinds["link.txt"]["tsk_type"] == "l/l"
    assert kinds["link.txt"]["symlink_target"] == str(outside / "secret.zip")
    assert kinds["link.txt"]["symlink_target_absolute"] is True and kinds["link.txt"]["followed"] is False
    assert kinds["verzeichnis-link"]["object_type"] == "symlink"
    assert kinds["kaputt"]["object_type"] == "symlink"
    assert kinds["fifo"]["object_type"] == "fifo"
    assert "secret.zip" not in [item["path"] for item in files]  # never descended into the link


def test_mount_inventory_exposes_special_objects_and_denies_symlinked_containers(layout, monkeypatch):
    medium, outside = layout
    (medium / "beweis.zip").symlink_to(outside / "secret.zip")
    monkeypatch.setattr(fast_inventory.os, "geteuid", lambda: 0)
    monkeypatch.setattr(fast_inventory.tempfile, "mkdtemp", lambda **_kwargs: str(medium))
    monkeypatch.setattr(fast_inventory, "enforce_read_only", lambda _device: None)
    monkeypatch.setattr(fast_inventory.Path, "rmdir", lambda _self: None)

    def command(args, **_kwargs):
        if args[0] == "findmnt":
            return subprocess.CompletedProcess(args, 0, json.dumps({"filesystems": [{"options": "ro,nosuid,nodev,noexec"}]}), "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(privileged, "run_command", command)
    files, _dirs, info, containers = fast_inventory.readonly_mount_inventory(Path("/dev/fake1"), "001", LIMITS)
    assert [item["path"] for item in files] == ["ordner/innen.zip"]
    assert [item["path"] for item in info["filesystem_objects"]] == ["beweis.zip"]
    assert OUTSIDE_MARKER not in json.dumps(containers)


def test_mount_options_can_only_be_tightened(monkeypatch, tmp_path):
    monkeypatch.setattr(fast_inventory.os, "geteuid", lambda: 0)
    monkeypatch.setattr(fast_inventory, "enforce_read_only", lambda _device: None)
    with pytest.raises(fast_inventory.SafetyError):
        fast_inventory.readonly_mount_inventory(tmp_path / "p", "001", extra_options="rw")
    with pytest.raises(fast_inventory.SafetyError):
        fast_inventory.readonly_mount_inventory(tmp_path / "p", "001", extra_options="noload,remount")
