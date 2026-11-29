"""Alpha 88: names that are not UTF-8 and symlink names are documented, never fatal or invisible."""
import json

from forensic_triage import reporting, scanner

RAW = b"/home/\xff\xfe/Bitcoin"
SURROGATE = RAW.decode("utf-8", "surrogateescape")


def test_printable_keeps_original_bytes_recognisable():
    assert reporting.printable(SURROGATE) == "/home/\\xff\\xfe/Bitcoin"
    assert reporting.printable("Übergabe.txt") == "Übergabe.txt"
    assert reporting.printable("a\ud800b") == "a\\ud800b"
    entry = reporting.undecodable_names([{"partition_slot": "002", "path": SURROGATE}])[0]
    assert bytes.fromhex(entry["raw_hex"]) == RAW


def test_writers_never_fail_on_undecodable_names(tmp_path):
    reporting.write_json(tmp_path / "a.json", {SURROGATE: [SURROGATE]})
    reporting.write_files_csv(tmp_path / "a.csv", [{"path": SURROGATE, "size": 1}])
    assert "\\xff" in (tmp_path / "a.csv").read_text(encoding="utf-8")
    assert json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))


def test_scan_completes_and_searches_symlink_names(tmp_path, monkeypatch):
    files = [{"path": SURROGATE + "/Rechnung.txt", "size": 1, "category": "Text/Logs", "extension": "txt",
              "partition_slot": "002"}]
    special = [{"partition_slot": "002", "path": "Links/Bitcoin-Link", "object_type": "symlink",
                "symlink_target": SURROGATE}]
    monkeypatch.setattr(scanner, "inspect_device", lambda _d: {})
    monkeypatch.setattr(scanner, "enforce_read_only", lambda _d: None)
    monkeypatch.setattr(scanner, "_command", lambda _a: "File System Type: Ext4\n")
    monkeypatch.setattr(scanner, "parse_mmls", lambda _o: [{"allocated": True, "slot": "002", "start_sector": 32}])
    monkeypatch.setattr(scanner, "partition_path_for_start", lambda *_a: tmp_path / "p")
    monkeypatch.setattr(scanner, "readonly_mount_inventory", lambda *_a: (
        files, [], {"options": "ro", "filesystem_objects": special}, {"status": "ok", "containers": []}))
    monkeypatch.setattr(scanner, "load_profile", lambda _p: {"keywords": [], "version": "1", "sha256": "x"})
    result = scanner.scan(tmp_path / "d", tmp_path / "profile", "T", tmp_path / "results",
                          keywords=["bitcoin", "rechnung"])
    summary = json.loads((result / "summary.json").read_text(encoding="utf-8"))
    hits = json.loads((result / "hits.json").read_text(encoding="utf-8"))
    assert summary["scan_status"] == "complete" and summary["file_count"] == 1
    # File hits keep their meaning; link names are counted separately.
    assert hits["by_keyword"]["rechnung"]["count"] == 1
    assert summary["object_name_matches"] == 1 and summary["object_name_hits"][0]["path"] == "Links/Bitcoin-Link"
    assert "1 Stichworttreffer in deren Namen" in summary["scan_object_notice"]
    assert summary["undecodable_name_count"] == 2
    assert (result / "undecodable-names.json").is_file()
