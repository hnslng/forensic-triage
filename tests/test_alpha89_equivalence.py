"""The bounded implementations answer exactly like the straightforward ones."""
import csv
import json
import random
import unicodedata

import pytest

from forensic_triage import explorer_index, keywords, scanner
from forensic_triage.backup_detection import find_backup_hints
from forensic_triage.casefiles import CaseStore
from forensic_triage.crypto_rules import FileRuleMatcher, bundled_rules, classify_file
from forensic_triage.period import period_snapshot
from forensic_triage.reporting import Stream, write_json, write_json_stream
from forensic_triage.statistics import Smallest

WORDS = ["Rechnung", "bitcoin", "WALLET", "Übersicht", "seed phrase", "backup", "Apple", "MobileSync", "ledger",
         "foto", "ａｂｃ", "keystore", "metamask", "x", "UTC--2020", "wallet.dat", "Manifest.db", "Info.plist"]


def random_paths(count, seed=7):
    generator = random.Random(seed)
    for _ in range(count):
        parts = [generator.choice(WORDS) + generator.choice(["", " ", "_", "-"]) + str(generator.randrange(30))
                 if generator.random() < 0.5 else generator.choice(WORDS)
                 for _ in range(generator.randrange(1, 5))]
        yield "/".join(parts) + generator.choice(["", ".txt", ".dat", ".pdf", ".zip", ".JSON", ".db", ".plist"])


def reference_match(path, words):
    def forms(value):
        folded = unicodedata.normalize("NFKC", value).casefold()
        german = folded.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue")
        return german, "".join(c for c in german if c.isalnum())
    full, compact = forms(path)
    return [w for w in words if forms(w)[0] in full or (forms(w)[1] and forms(w)[1] in compact)]


def test_prepared_keyword_matcher_keeps_the_matching_semantics():
    words = ["rechnung", "Übersicht", "seed phrase", "wallet.dat", "--", "abc", "x"]
    matcher = keywords.KeywordMatcher(words)
    for path in random_paths(3000):
        assert matcher.match(path) == reference_match(path, words), path


def test_prepared_crypto_rules_match_like_the_single_file_classifier():
    rules = bundled_rules()
    matcher = FileRuleMatcher(rules)
    names = [rule["filename_equals"][0] for rule in rules["file_rules"] if rule["filename_equals"]]
    terms = [term for rule in rules["file_rules"] for term in rule["terms"]]
    paths = [*random_paths(1500), *names, *(f"ordner/{term}/datei.txt" for term in terms),
             *(f"{term}_{term}.dat" for term in terms)]
    found = 0
    for path in paths:
        extension = path.rsplit(".", 1)[-1].casefold() if "." in path else ""
        expected = classify_file(path, extension, rules)
        assert matcher.match(path, extension) == expected, path
        found += bool(expected)
    assert found > 10


def test_single_pass_backup_detection_reports_structures_and_shortest_path():
    rules = {"backup_rules": [
        {"id": "ios", "name": "iOS", "confidence": "high", "required_paths": ["MobileSync/Backup"],
         "required_files": ["Manifest.db", "Info.plist"], "required_extensions": []},
        {"id": "glob", "name": "G", "confidence": "low", "required_paths": ["Sicherung/*/Daten"],
         "required_files": [], "required_extensions": ["bak"]},
        {"id": "fehlt", "name": "F", "confidence": "medium", "required_paths": ["nirgends"],
         "required_files": [], "required_extensions": []}]}
    files = [{"path": "Users/a/MobileSync/Backup/123/Manifest.db", "extension": "db"},
             {"path": "Users/a/MobileSync/Backup/123/Info.plist", "extension": "plist"},
             {"path": "Sicherung/2020/Daten/x.bak", "extension": "bak"}]
    directories = [{"path": "Users/a/MobileSync/Backup"}, {"path": "Users/a/MobileSync/Backup/123"}]
    hints = {item["id"]: item for item in find_backup_hints(iter(files), iter(directories), rules)}
    assert sorted(hints) == ["glob", "ios"]
    assert hints["ios"]["path"] == "Users/a/MobileSync/Backup"
    assert hints["ios"]["matched_indicators"] == ["Pfade: MobileSync/Backup", "Dateien: Manifest.db, Info.plist"]


@pytest.mark.parametrize("limit", [0, 1, 5, 40, 500])
def test_bounded_selection_equals_a_stable_sort(limit):
    generator = random.Random(limit)
    values = [(generator.randrange(8), index) for index in range(200)]
    smallest = Smallest(limit)
    for key, value in values:
        smallest.add(key, value)
    assert smallest.values() == [value for _key, value in sorted(values, key=lambda item: item[0])][:limit]


def test_streamed_json_equals_the_regular_format(tmp_path):
    document = {"a": [], "b": {}, "c": [1, {"d": "ä\udcff", "e": None, "f": [True, 1.5]}], "g": "x"}
    write_json(tmp_path / "plain.json", document)
    write_json_stream(tmp_path / "stream.json", {**document, "c": Stream(iter(document["c"]))})
    assert (tmp_path / "stream.json").read_bytes() == (tmp_path / "plain.json").read_bytes()


@pytest.fixture
def scanned(tmp_path, monkeypatch):
    generator = random.Random(3)
    files, seen = [], set()
    for index, path in enumerate(random_paths(900, seed=11)):
        if path in seen and index % 3:
            continue
        seen.add(path)
        stamp = generator.choice([None, 0, 1_600_000_000, 1_718_000_000, 1_718_000_000 + index])
        files.append({"path": path, "size": generator.choice([0, 1, 5, 5, 900]), "partition_slot": "002",
                      "mtime": stamp, "atime": generator.choice([None, 1_500_000_000]), "ctime": None, "crtime": None})
    archive = next(item["path"] for item in files if item["path"].endswith(".zip"))
    containers = {"status": "ok", "containers": [{
        "id": f"002:{archive}", "path": archive, "partition_slot": "002", "format": "zip", "status": "ok",
        "encrypted": True, "truncated": False, "entry_count": 2,
        "entries": [{"path": "Rechnung innen.pdf", "kind": "file", "size": 3, "category": "x"},
                    {"path": "ordner/bitcoin.txt", "kind": "file", "size": 4, "category": "x"}]}]}
    for name, value in (("inspect_device", lambda _d: {}), ("enforce_read_only", lambda _d: None),
                        ("_command", lambda _a: "File System Type: Ext4\n"),
                        ("parse_mmls", lambda _o: [{"allocated": True, "slot": "002", "start_sector": 1}]),
                        ("partition_path_for_start", lambda *_a: tmp_path / "p"),
                        ("readonly_mount_inventory", lambda *_a: (
                            [dict(item) for item in files], [], {"options": "ro"}, json.loads(json.dumps(containers))))):
        monkeypatch.setattr(scanner, name, value)
    store = CaseStore(tmp_path / "casefiles")
    store.start_case("SYNTH", "T", "2024-01-01", "2024-12-31")
    sighting = store.allocate_sighting_number("SYNTH", "T", "/dev/x", {})
    result = scanner.scan(tmp_path / "d", tmp_path / "p", sighting, store.scan_root("SYNTH", sighting),
                          keywords=["rechnung", "bitcoin"],
                          profile_sources=[{"id": "t", "name": "T", "version": "1", "sha256": "x"}],
                          case_period=period_snapshot("2024-01-01", "2024-12-31", {"timezone": "UTC"}))
    record = store.record_scan("SYNTH", sighting, "T", {"path": "/dev/x"}, result)
    return store, record["media"]["id"], result, len(files)


def both(monkeypatch, store, call):
    monkeypatch.setenv("FORENSIC_TRIAGE_INDEX_THRESHOLD_BYTES", "999999999")
    direct = call()
    monkeypatch.setenv("FORENSIC_TRIAGE_INDEX_THRESHOLD_BYTES", "0")
    indexed = call()
    assert list((store.root / ".index-cache" / "explorer").glob("*.sqlite3"))
    return direct, indexed


def test_indexed_file_list_equals_the_direct_reading(scanned, monkeypatch):
    store, media, result, count = scanned
    path = next(csv.DictReader((result / "files.csv").open(encoding="utf-8")))["path"]
    filters = [{}, {"query": "rechnung"}, {"query": "ÜBER"}, {"category": "Archive"}, {"category": "unbekannt"},
               {"keyword": "rechnung"}, {"keyword": "bitcoin"}, {"keyword": "fehlt"}, {"exact_path": path},
               {"archive_status": "encrypted"}, {"archive_status": "unknown"}, {"period_filter": "in"},
               {"period_filter": "out"}, {"keyword": "rechnung", "period_filter": "in", "query": "a"}]
    non_empty = 0
    for chosen in filters:
        for sort in ("", "path", "size", "timestamp"):
            for offset, limit in ((0, 7), (13, 250), (count + 50, 10)):
                direct, indexed = both(monkeypatch, store, lambda: store.file_inventory(
                    media, limit=limit, offset=offset, sort_by=sort, **chosen))
                assert indexed == direct, (chosen, sort, offset)
                non_empty += bool(direct["files"])
    assert non_empty > 60


def test_indexed_directory_view_equals_the_direct_reading(scanned, monkeypatch):
    store, media, _result, _count = scanned
    prefixes, checked = [""], 0
    while prefixes and checked < 60:
        prefix = prefixes.pop(0)
        for offset, limit in ((0, 300), (3, 4)):
            direct, indexed = both(monkeypatch, store,
                                   lambda: store.directory_inventory(media, prefix, limit, offset))
            assert indexed == direct, (prefix, offset)
            if offset == 0:
                prefixes += [item["path"] for item in direct["entries"] if item["kind"] == "directory"]
        checked += 1
    assert checked > 10


def test_explorer_index_leaves_the_snapshot_unchanged(scanned, monkeypatch):
    store, media, result, _count = scanned
    before = {path.name: path.read_bytes() for path in result.rglob("*") if path.is_file()}
    monkeypatch.setenv("FORENSIC_TRIAGE_INDEX_THRESHOLD_BYTES", "0")
    store.file_inventory(media, sort_by="size")
    store.directory_inventory(media)
    assert {path.name: path.read_bytes() for path in result.rglob("*") if path.is_file()} == before
    assert not any(".index-cache" in str(path) for path in store.exportable_files(store.case_path("SYNTH")))
    assert explorer_index.index_threshold() == 0


def test_case_export_is_built_on_disk_and_removed_afterwards(scanned):
    import zipfile
    store = scanned[0]
    with store.case_zip("SYNTH") as target:
        names = zipfile.ZipFile(target).namelist()
        assert any(name.endswith("files.csv") for name in names)
        assert any(name.endswith("scan-manifest.sha256") for name in names)
    assert not target.exists()
    with pytest.raises(RuntimeError):
        with store.case_zip("SYNTH") as target:
            raise RuntimeError("Verbindung abgebrochen")
    assert not target.exists()
