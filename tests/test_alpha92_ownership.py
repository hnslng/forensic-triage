"""Recorded change of ownership (Alpha 92 AP10): protocol first, continue after any cut, way back.

The tests run without root on a table of owners; the last ones do the real thing as root.
"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from forensic_triage import web_prepare

own = web_prepare.ownership
WEB = (54321, 54322)
ROOT = (0, 0)
OPERATOR = (1000, 1000)
AS_ROOT = pytest.mark.skipif(os.geteuid() != 0, reason="Eigentümerwechsel nur als root")


class Cut(BaseException):
    """Like a power failure: nothing of the program runs afterwards."""


class Owners:
    """``os`` with a table of owners instead of real ones; can be cut off before the n-th change."""

    def __init__(self, changeable: bool = True) -> None:
        self.table: dict[int, tuple[int, int]] = {}
        self.changeable, self.left, self.log = changeable, -1, []

    def __getattr__(self, name):
        return getattr(os, name)

    def _info(self, info):
        uid, gid = self.table.get(info.st_ino, ROOT)
        names = ("st_mode", "st_ino", "st_dev", "st_nlink", "st_size", "st_mtime_ns", "st_atime_ns")
        return SimpleNamespace(st_uid=uid, st_gid=gid, **{name: getattr(info, name) for name in names})

    def fstat(self, descriptor):
        return self._info(os.fstat(descriptor))

    def stat(self, name, **options):
        return self._info(os.stat(name, **options))

    def _step(self, what):
        self.log.append(what)
        if self.left == 0:
            raise Cut
        self.left -= 1

    def fchown(self, descriptor, uid, gid):
        self._step("fchown")
        if not self.changeable:
            raise PermissionError(1, "Operation not permitted")
        self.table[os.fstat(descriptor).st_ino] = (uid, gid)

    def rename(self, *arguments):
        self._step("rename")
        os.rename(*arguments)

    def fsync(self, descriptor):
        self._step("fsync")

    def of(self, root: Path) -> dict[str, tuple[int, int]]:
        paths = [root, *root.rglob("*")]
        return {path.relative_to(root).as_posix(): self.table.get(path.lstat().st_ino, ROOT) for path in paths
                if not path.is_symlink()}

    def set(self, path: Path, owner: tuple[int, int]) -> None:
        self.table[path.lstat().st_ino] = owner


@pytest.fixture
def owners(monkeypatch):
    fake = Owners()
    monkeypatch.setattr(own, "os", fake)
    return fake


@pytest.fixture
def data(tmp_path, owners):
    root = tmp_path / "data"
    (root / "F-1/media").mkdir(parents=True)
    (root / "F-2").mkdir()
    for name, text in (("F-1/case.json", "{}"), ("F-1/media/a", "a"), ("F-1/media/b", "b" * 3000), ("F-2/x", "")):
        (root / name).write_text(text)
    owners.set(root / "F-2", OPERATOR)
    owners.set(root / "F-2/x", OPERATOR)
    return root


def handover(tmp_path, **options):
    return own.Handover(*WEB, store=str(tmp_path / "store"), **options)


def lines(tmp_path, name="000001.done"):
    return [json.loads(line) for line in (tmp_path / "store" / name).read_text().splitlines()]


def test_everything_is_recorded_before_the_first_change(tmp_path, owners, data):
    before = owners.of(data)
    owners.left = 3   # cut before the protocol gets its final name
    with pytest.raises(Cut):
        handover(tmp_path).hand_over(str(data))
    assert owners.of(data) == before
    owners.left = -1
    owners.log.clear()
    assert handover(tmp_path).hand_over(str(data)) == 8
    assert set(owners.of(data).values()) == {WEB}
    first = owners.log.index("rename")
    assert owners.log[:first].count("fchown") <= 1  # only the test file


def test_protocol_names_owner_content_and_result(tmp_path, owners, data):
    handover(tmp_path).hand_over(str(data))
    head, *rows = lines(tmp_path)
    assert head["format"] == own.FORMAT and head["directory"] == str(data)
    listed = {row["path"]: row for row in rows if "path" in row}
    assert set(listed) == set(owners.of(data)) and list(listed)[-1] == "."
    assert listed["F-2/x"]["uid"] == 1000 and listed["F-1/media/a"]["uid"] == 0
    assert listed["F-1/media/a"]["sha256"] == "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
    assert rows[-2]["objects"] == 8 and rows[-2]["hashed"] == 4
    assert {key: rows[-1][key] for key in ("changed", "refused", "checked", "content", "later", "different")} == {
        "changed": 8, "refused": 0, "checked": 8, "content": 4, "later": 0, "different": 0}
    assert stat.S_IMODE((tmp_path / "store").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "store/000001.done").stat().st_mode) == 0o600


def test_nothing_to_do_leaves_no_trace(tmp_path, owners, data):
    handover(tmp_path).hand_over(str(data))
    owners.log.clear()
    before = data.stat().st_mtime_ns
    assert handover(tmp_path).hand_over(str(data)) == 0
    assert owners.log == [] and data.stat().st_mtime_ns == before
    assert os.listdir(tmp_path / "store") == ["000001.done"]


def test_cut_off_at_any_point_it_continues_and_can_be_undone(tmp_path, owners, data):
    before = owners.of(data)
    content = {path: path.read_bytes() for path in data.rglob("*") if path.is_file()}
    handover(tmp_path).hand_over(str(data))
    steps = len(owners.log)
    assert steps > 12
    for cut in range(steps):
        for second in (None, 2):  # and once more while it continues
            for path in (tmp_path / "store").glob("*"):
                path.unlink()
            for path in [data, *data.rglob("*")]:
                owners.set(path, before[path.relative_to(data).as_posix()])
            for left in (cut, second):
                if left is not None:
                    owners.left = left
                    try:
                        handover(tmp_path).hand_over(str(data))
                    except Cut:
                        pass
            owners.left = -1
            handover(tmp_path).hand_over(str(data))
            assert set(owners.of(data).values()) == {WEB}, cut
            assert not list((tmp_path / "store").glob("*.open")), cut
            assert all(json.loads(path.read_text().splitlines()[-1])["different"] == 0
                       for path in (tmp_path / "store").glob("*.done"))
            handover(tmp_path).give_back()
            assert owners.of(data) == before, cut
    assert content == {path: path.read_bytes() for path in data.rglob("*") if path.is_file()}


def test_way_back_cut_off_at_any_point_can_be_repeated(tmp_path, owners, data):
    before = owners.of(data)
    handover(tmp_path).hand_over(str(data))
    (data / "F-1/media/b").unlink()
    (data / "F-1/media/b").write_text("neu")       # replaced by the previous release as root
    (data / "F-2/neu").write_text("n")              # new, belongs to the operator's directory
    owners.set(data / "F-2/neu", ROOT)
    handover(tmp_path).hand_over(str(data))
    (data / "F-2/web").mkdir()
    (data / "F-2/web/y").write_text("y")
    for name in ("F-2/web", "F-2/web/y"):
        owners.set(data / name, WEB)
    given = dict(owners.table)
    owners.log.clear()
    saved = {path.name: path.read_bytes() for path in (tmp_path / "store").iterdir()}
    handover(tmp_path).give_back()
    steps, result = len(owners.log), owners.of(data)
    assert result == {**before, "F-2/neu": ROOT, "F-2/web": OPERATOR, "F-2/web/y": OPERATOR}
    for cut in range(steps):
        for path in (tmp_path / "store").iterdir():
            path.unlink()
        for name, raw in saved.items():
            (tmp_path / "store" / name).write_bytes(raw)
        owners.table = dict(given)
        owners.left = cut
        with pytest.raises(Cut):
            handover(tmp_path).give_back()
        owners.left = -1
        handover(tmp_path).give_back()
        assert owners.of(data) == result, cut
        assert not handover(tmp_path).protocols("open", "done")


def test_new_update_after_the_way_back_starts_a_new_protocol(tmp_path, owners, data):
    before = owners.of(data)
    for _ in range(3):
        handover(tmp_path).hand_over(str(data))
        assert len(handover(tmp_path).protocols("done")) == 1
        handover(tmp_path).give_back()
        assert owners.of(data) == before


def test_work_of_the_previous_release_after_a_cut_is_no_deviation(tmp_path, owners, data, capsys):
    owners.left = 8
    with pytest.raises(Cut):
        handover(tmp_path).hand_over(str(data))
    owners.left = -1
    (data / "F-1/case.json").write_text('{"geändert": 1}')
    (data / "F-1/media/a").unlink()
    (data / "F-1/media/b").unlink()
    (data / "F-1/media/b").symlink_to("/etc/passwd")
    handover(tmp_path).hand_over(str(data))
    result = lines(tmp_path)[-1]
    assert result["later"] == 3 and result["different"] == 0
    assert "wird fortgesetzt" in capsys.readouterr().out
    assert set(owners.of(data).values()) == {WEB}


def test_changed_content_is_named(tmp_path, owners, data, capsys):
    one = handover(tmp_path)
    apply = one._apply

    def disturbed(protocol, folder):
        info = (data / "F-1/media/a").stat()
        (data / "F-1/media/a").write_text("z")
        os.utime(data / "F-1/media/a", ns=(info.st_atime_ns, info.st_mtime_ns))
        return apply(protocol, folder)
    one._apply = disturbed
    one.hand_over(str(data))
    assert lines(tmp_path)[-1]["different"] == 1
    assert "WEICHT VOM PROTOKOLL AB: 'F-1/media/a'" in capsys.readouterr().out


def test_links_second_names_and_special_files_are_left_alone(tmp_path, owners, data):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "geheim").write_text("x")
    (data / "link").symlink_to(outside)
    os.link(outside / "geheim", data / "zweiter-name")
    os.mkfifo(data / "fifo")
    handover(tmp_path).hand_over(str(data))
    assert owners.of(outside) == {".": ROOT, "geheim": ROOT}
    assert owners.of(data)["zweiter-name"] == ROOT and owners.of(data)["fifo"] == ROOT
    listed = {row.get("path") for row in lines(tmp_path)}
    assert not listed & {"link", "zweiter-name", "fifo"}
    # The way back does not follow what has been put in place of a listed directory either.
    (data / "F-1").rename(tmp_path / "weg")
    (data / "F-1").symlink_to(outside)
    (outside / "case.json").write_text("{}")
    owners.set(outside / "case.json", OPERATOR)
    handover(tmp_path).give_back()
    assert owners.of(outside)["case.json"] == OPERATOR


def test_unusual_names_survive(tmp_path, owners, data):
    names = ["mit\nzeile", 'quote"\\', "ümlaut", ".", ".."][:3]
    for name in names:
        (data / name).write_text(name)
    try:
        raw = os.fsencode(str(data)) + b"/roh-\xff"
        with open(raw, "wb"):
            pass
    except OSError:
        pass  # not possible on macOS
    before = owners.of(data)
    handover(tmp_path).hand_over(str(data))
    assert set(owners.of(data).values()) == {WEB}
    handover(tmp_path).give_back()
    assert owners.of(data) == before


def test_rollback_keeps_the_top_directory(tmp_path, owners, data):
    with pytest.raises(own.OwnershipError, match="zurückgenommen"):
        handover(tmp_path, going_back=lambda: True).hand_over(str(data))
    assert owners.of(data)["."] == ROOT
    handover(tmp_path).hand_over(str(data))
    assert owners.of(data)["."] == WEB


def test_file_system_without_owners_needs_no_protocol(tmp_path, owners, data, capsys):
    owners.changeable = False
    assert handover(tmp_path).hand_over(str(data)) == 0
    assert "Eigentümer nicht änderbar" in capsys.readouterr().out
    assert not (tmp_path / "store").exists()
    assert sorted(path.name for path in data.iterdir()) == ["F-1", "F-2"]


def test_without_time_the_rest_has_no_checksum(tmp_path, owners, data):
    handover(tmp_path, hash_seconds=0).hand_over(str(data))
    rows = lines(tmp_path)
    assert not any("sha256" in row for row in rows if "path" in row)
    assert rows[-2]["hashed"] == 0 and rows[-1]["checked"] == 8 and rows[-1]["content"] == 0


@pytest.mark.parametrize("damage", [lambda raw: raw[:200] + b"X" + raw[201:], lambda raw: raw[:300], lambda raw: b"", lambda raw: b"[]\n"])
def test_damaged_protocol_is_put_aside_and_never_used(tmp_path, owners, data, damage, capsys):
    owners.left = 8
    with pytest.raises(Cut):
        handover(tmp_path).hand_over(str(data))
    owners.left = -1
    protocol = tmp_path / "store/000001.open"
    protocol.write_bytes(damage(protocol.read_bytes()))
    before = owners.of(data)
    with pytest.raises((own.OwnershipError, ValueError)):
        handover(tmp_path).give_back()
    assert owners.of(data) == before
    handover(tmp_path).hand_over(str(data))
    assert set(owners.of(data).values()) == {WEB} and "beschädigt" in capsys.readouterr().out
    assert len(list((tmp_path / "store").glob("*.damaged"))) == 1
    handover(tmp_path).give_back()
    assert WEB not in owners.of(data).values() and "Nur dort genannte Dateien" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["../x", "a/../../x", "", "a/", ".."])
def test_no_name_leads_out_of_the_directory(tmp_path, name):
    folder = os.open(tmp_path, os.O_RDONLY)
    way = own.Way(folder)
    try:
        with pytest.raises(own.OwnershipError):
            way.parent(name)
    finally:
        way.close()
        os.close(folder)


def test_guard_is_armed_only_on_request(monkeypatch):
    seen = []
    monkeypatch.setattr(own.signal, "alarm", seen.append)
    own.Progress().step()
    assert seen == []
    with own.Progress(stalled=7) as progress:
        progress.step()
    assert seen == [7, 7, 0]


def test_unit_waits_for_large_stores_and_the_manual_return_gives_back():
    base = Path(__file__).resolve().parents[1]
    unit = (base / "deploy/forensic-triage-web.service.in").read_text()
    assert "\nTimeoutStartSec=infinity\n" in unit and " -/var/lib/triagebox-ownership" in unit
    script = (base / "scripts/return_to_previous.sh").read_text()
    assert script.index('if activate "$PREVIOUS"') < script.index("web_prepare.py\" give-back") < script.index("exit 0")
    with pytest.raises(web_prepare.PrepareError):
        web_prepare.refuse_system_path(own.STORE, "/opt/r")


@AS_ROOT
def test_as_root_real_owners_there_and_back(tmp_path):
    root = tmp_path / "data"
    (root / "a").mkdir(parents=True)
    (root / "a/x").write_text("x")
    (root / "a/s").write_text("s")
    (root / "a/s").chmod(0o4755)
    os.chown(root / "a", *OPERATOR)
    os.chown(root / "a/x", *OPERATOR)

    def now():
        return {path.name: (path.stat().st_uid, path.stat().st_gid) for path in [root, *root.rglob("*")]}
    before, content, times = now(), (root / "a/x").read_bytes(), (root / "a/x").stat().st_mtime_ns
    one = own.Handover(*WEB, store=str(tmp_path / "store"))
    assert one.hand_over(str(root)) == 4 and set(now().values()) == {WEB}
    assert json.loads((tmp_path / "store/000001.done").read_text().splitlines()[-1])["different"] == 0
    assert one.give_back() == 4 and now() == before
    assert ((root / "a/x").read_bytes(), (root / "a/x").stat().st_mtime_ns) == (content, times)
