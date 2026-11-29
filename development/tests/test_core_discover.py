"""Discovery pass over a registered root (docs/spec/05_DESIGN_SPEC.md 5.2)."""
from __future__ import annotations

import builtins
import errno
import os
import re
import shutil
import subprocess
from contextlib import closing, contextmanager
from pathlib import Path

import pytest

from casestrata.core import connect
from casestrata.core.accessor import discover, roots
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import casedir

STAMP_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z")
windows_only = pytest.mark.skipif(os.name != "nt", reason="a Windows path form")


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return folder


@pytest.fixture
def conn(case):
    with closing(connect.open_evidence(case, "engine")) as opened:
        yield opened


@pytest.fixture
def evidence(tmp_path) -> Path:
    folder = tmp_path / "evidence"
    (folder / "logs" / "deep").mkdir(parents=True)
    (folder / "empty").mkdir()
    (folder / "Security.evtx").write_bytes(b"ElfFile")
    (folder / "보안 로그.txt").write_bytes(b"")
    (folder / "logs" / "auth.log").write_bytes(b"sshd[1]: ok\n")
    (folder / "logs" / "deep" / "x.bin").write_bytes(b"\x00" * 300)
    return folder


@pytest.fixture
def root(conn, case, evidence) -> roots.Root:
    return register(conn, case, evidence)


def register(conn, case, path, label="kape", source_class="collection") -> roots.Root:
    return roots.register_root(conn, case, path, label, source_class=source_class, approval_uid="apr_1")


def ledger(conn) -> list[tuple]:
    return conn.execute("select lineage, state, state_reason, byte_size from streams order by stream_id").fetchall()


def found(entries) -> list[tuple]:
    return [(entry.lineage, entry.state, entry.reason, entry.byte_size) for entry in entries]


def link_folder(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            pytest.skip("cannot create a symlink here")
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


class Odd:
    """A folder entry the system reports in a way that cannot be produced on every test machine."""

    def __init__(self, child: os.DirEntry, kind: str) -> None:
        self.name, self.path, self._kind = child.name, child.path, kind

    def is_symlink(self) -> bool:
        if self._kind == "denied":
            raise PermissionError(errno.EACCES, "Access is denied")
        if self._kind == "broken":
            raise OSError(errno.EIO, "I/O error")
        return False

    def stat(self, *, follow_symlinks: bool = True):
        return os.stat_result((0o010644, 0, 0, 1, 0, 0, 0, 0, 0, 0))  # a pipe; no reparse tag on any system

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        return False

    def is_file(self, *, follow_symlinks: bool = True) -> bool:
        return False


def listing(monkeypatch, *, odd: dict[str, str] | None = None, fail: dict[str, OSError] | None = None) -> None:
    """Make ``os.scandir`` report some names as odd entries and fail on some folders."""
    real = os.scandir

    @contextmanager
    def scandir(path):
        name = os.path.basename(path)
        if fail and name in fail:
            raise fail[name]
        with real(path) as entries:
            yield [Odd(child, odd[child.name]) if odd and child.name in odd else child for child in entries]

    monkeypatch.setattr(os, "scandir", scandir)


# --- the walk --------------------------------------------------------------------------------------

def test_every_file_is_found_with_its_lineage_and_size(root, evidence):
    entries = list(discover.walk(root))
    assert found(entries) == [
        ("root:kape/Security.evtx", "pending", None, 7),
        ("root:kape/보안 로그.txt", "pending", None, 0),
        ("root:kape/logs/auth.log", "pending", None, 12),
        ("root:kape/logs/deep/x.bin", "pending", None, 300),
    ]  # the files of a folder, then its folders in name order; an empty folder is not a stream
    assert [entry.os_path for entry in entries] == [roots.extended(str(evidence / part)) for part in (
        "Security.evtx", "보안 로그.txt", Path("logs", "auth.log"), Path("logs", "deep", "x.bin"))]


def test_names_are_ordered_by_code_point_whatever_the_system_returns(conn, case, tmp_path):
    folder = tmp_path / "names"
    folder.mkdir()
    for name in ("b.log", "a.log", "C.log", "10.log", "9.log"):
        (folder / name).write_bytes(b"")
    root = register(conn, case, folder, "n")
    names = [entry.lineage for entry in discover.walk(root)]
    # Not the order of a file manager: digits by character, capitals before small letters.
    assert names == [f"root:n/{name}" for name in ("10.log", "9.log", "C.log", "a.log", "b.log")]
    for name in ("b", "a", "C"):
        (folder / name).mkdir()
        (folder / name / "in.log").write_bytes(b"")
    assert [entry.lineage for entry in discover.walk(root)][5:] == [
        "root:n/C/in.log", "root:n/a/in.log", "root:n/b/in.log"]  # folders after the files, in the same order


def test_the_walk_opens_no_file(root, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("discovery opened a file")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(os, "open", forbidden)
    assert len(list(discover.walk(root))) == 4


def test_a_file_root_is_one_stream_named_after_the_file(conn, case, evidence):
    root = register(conn, case, evidence / "logs" / "auth.log", "single")
    assert found(discover.walk(root)) == [("root:single/auth.log", "pending", None, 12)]


def test_structure_characters_in_names_are_escaped(conn, case, tmp_path):
    folder = tmp_path / "odd"
    folder.mkdir()
    (folder / "100%.txt").write_bytes(b"")
    (folder / "a!b.txt").write_bytes(b"")
    assert [entry.lineage for entry in discover.walk(register(conn, case, folder, "o"))] == [
        "root:o/100%25.txt", "root:o/a%21b.txt"]


def test_a_name_that_is_not_text_still_gets_a_row(conn, case, tmp_path):
    folder = tmp_path / "raw"
    folder.mkdir()
    name = "bad\udc80.log"  # Linux: a byte that is not UTF-8. Windows: half of a surrogate pair
    try:
        with open(os.path.join(folder, name), "wb"):
            pass
    except OSError:
        pytest.skip("this file system does not take such a name")
    root = register(conn, case, folder, "r")
    assert [d.entry.lineage for d in discover.discover(conn, root)] == ["root:r/bad%uDC80.log"]
    assert ledger(conn) == [("root:r/bad%uDC80.log", "pending", None, 0)]


def test_a_path_longer_than_260_characters_is_found(conn, case, tmp_path):
    top = tmp_path / "deeproot"
    deep = Path(top, *["d" * 60] * 5)
    os.makedirs(roots.extended(str(deep)))
    try:
        with open(roots.extended(str(deep / "last.log")), "wb") as handle:
            handle.write(b"12345")
        assert len(str(deep)) > 300
        entries = list(discover.walk(register(conn, case, top, "deep")))
        assert found(entries) == [("root:deep/" + "/".join(["d" * 60] * 5) + "/last.log", "pending", None, 5)]
        assert os.stat(entries[0].os_path).st_size == 5  # the path handed on can be opened
    finally:
        shutil.rmtree(roots.extended(str(top)))


@windows_only
def test_names_windows_would_rewrite_are_found_as_they_are(conn, case, tmp_path):
    folder = tmp_path / "trailing"
    folder.mkdir()
    for name in ("report.", "report "):  # without the long form both would open "report"
        with open(roots.extended(str(folder)) + "\\" + name, "wb") as handle:
            handle.write(name.encode())
    try:
        entries = list(discover.walk(register(conn, case, folder, "t")))
        assert [entry.lineage for entry in entries] == ["root:t/report ", "root:t/report."]
        assert [Path(entry.os_path).name for entry in entries] == ["report ", "report."]
        with open(entries[1].os_path, "rb") as handle:
            assert handle.read() == b"report."
    finally:
        shutil.rmtree(roots.extended(str(folder)))


@windows_only
def test_a_long_form_root_that_windows_would_fold_into_another_folder_is_refused(conn, case, tmp_path):
    base = roots.extended(str(tmp_path / "twins"))
    for name, content in (("dot", b"plain"), ("dot.", b"dotted!")):  # two folders; a plain path reaches only the first
        os.makedirs(base + "\\" + name)
        with open(base + "\\" + name + "\\in.log", "wb") as handle:
            handle.write(content)
    with open(base + "\\file.", "wb") as handle:
        handle.write(b"12")
    try:
        # The overlap check compares the plain form, which is the other twin: neither may be registered for it.
        for path in (base + "\\dot.", base + "\\dot.\\", base + "\\dot.\\in.log", base + "\\file.", base + "\\dot "):
            with pytest.raises(CaseStrataError) as caught:
                register(conn, case, path, "dotted")
            assert caught.value.code == "E_INVALID_PARAMS" and caught.value.detail["path"] == path
        assert roots.list_roots(conn) == []
        exact = register(conn, case, base + "\\dot\\", "exact")  # the long form of a plain name is that folder
        assert exact.path == base + "\\dot"
        assert found(discover.walk(exact)) == [("root:exact/in.log", "pending", None, 5)]
        assert found(discover.walk(register(conn, case, tmp_path / "twins" / "dot.", "plain"))) == [
            ("root:plain/in.log", "pending", None, 5)]  # spelled plainly, Windows itself drops the dot
        assert found(discover.walk(register(conn, case, base, "above"))) == [  # and from above both are found
            ("root:above/file.", "pending", None, 2), ("root:above/dot/in.log", "pending", None, 5),
            ("root:above/dot./in.log", "pending", None, 7)]
    finally:
        shutil.rmtree(base)


@windows_only
def test_a_data_stream_of_a_one_letter_file_is_not_read_as_a_drive(conn, case, tmp_path):
    folder = tmp_path / "ads"
    folder.mkdir()
    stream = f"{folder}\\z:s"  # the stream "s" of the file "z"; joining with pathlib would already read a drive
    try:
        with open(stream, "wb") as handle:
            handle.write(b"hidden")
    except OSError:
        pytest.skip("this file system has no alternate data streams")
    assert found(discover.walk(register(conn, case, stream, "ads"))) == [("root:ads/z:s", "pending", None, 6)]


# --- what cannot be read is written down-------------------------------------------------------------

def test_a_link_below_the_root_is_recorded_and_not_followed(conn, root, evidence, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"not evidence")
    link_folder(evidence / "logs" / "away", outside)
    link_folder(evidence / "logs" / "loop", evidence)  # would never end if followed
    lineages = found(discover.walk(root))
    assert ("root:kape/logs/away", "blocked", "link_not_followed", None) in lineages
    assert ("root:kape/logs/loop", "blocked", "link_not_followed", None) in lineages
    assert len(lineages) == 6 and not any("secret" in lineage for lineage, *_ in lineages)


def test_a_link_to_a_file_is_not_followed_either(root, evidence, tmp_path):
    (tmp_path / "secret.txt").write_bytes(b"not evidence")
    try:
        (evidence / "shortcut.txt").symlink_to(tmp_path / "secret.txt")
    except OSError:
        pytest.skip("this account may not create symbolic links")
    assert ("root:kape/shortcut.txt", "blocked", "link_not_followed", None) in found(discover.walk(root))


@pytest.mark.parametrize("error, reason", [
    (PermissionError(errno.EACCES, "Access is denied"), "av_or_acl"),
    (OSError(errno.EIO, "I/O error"), "unreadable"),
])
def test_a_folder_that_cannot_be_listed_is_one_blocked_row(root, evidence, monkeypatch, error, reason):
    listing(monkeypatch, fail={"logs": error})
    entries = list(discover.walk(root))
    assert found(entries) == [
        ("root:kape/Security.evtx", "pending", None, 7),
        ("root:kape/보안 로그.txt", "pending", None, 0),
        ("root:kape/logs", "blocked", reason, None),
    ]
    assert entries[2].os_path == roots.extended(str(evidence / "logs"))


@pytest.mark.parametrize("kind, reason", [("pipe", "special_file"), ("denied", "av_or_acl"), ("broken", "unreadable")])
def test_an_entry_that_is_not_a_readable_file_is_one_blocked_row(root, monkeypatch, kind, reason):
    listing(monkeypatch, odd={"auth.log": kind})
    assert found(discover.walk(root)) == [
        ("root:kape/Security.evtx", "pending", None, 7),
        ("root:kape/보안 로그.txt", "pending", None, 0),
        ("root:kape/logs/auth.log", "blocked", reason, None),
        ("root:kape/logs/deep/x.bin", "pending", None, 300),
    ]


def test_two_spellings_of_one_name_do_not_share_a_lineage_silently(conn, case, tmp_path):
    folder = tmp_path / "forms"
    for name in ("caf\u00e9", "cafe\u0301"):  # composed and decomposed: one name to a reader, two to the disk
        (folder / name).mkdir(parents=True)
        (folder / name / "a.log").write_bytes(b"x")
    (folder / "re\u0301sume\u0301.txt").write_bytes(b"12")
    (folder / "r\u00e9sum\u00e9.txt").write_bytes(b"1")
    if len(os.listdir(folder)) != 4:
        pytest.skip("this file system folds the two spellings into one name")
    assert found(discover.walk(register(conn, case, folder, "f"))) == [
        ("root:f/caf\u00e9", "blocked", "lineage_collision", None),  # the second folder is not entered
        ("root:f/r\u00e9sum\u00e9.txt", "pending", None, 2),
        ("root:f/r\u00e9sum\u00e9.txt", "blocked", "lineage_collision", None),
        ("root:f/caf\u00e9/a.log", "pending", None, 1),
    ]


def test_a_root_that_is_gone_is_an_error_not_an_empty_result(conn, case, evidence, root, monkeypatch):
    single = register(conn, case, evidence / "Security.evtx", "single")
    listing(monkeypatch, fail={"evidence": PermissionError(errno.EACCES, "Access is denied")})
    with pytest.raises(CaseStrataError) as caught:
        list(discover.walk(root))
    assert caught.value.code == "E_NOT_FOUND" and caught.value.detail["path"] == str(evidence)
    monkeypatch.undo()
    shutil.rmtree(evidence)
    for gone in (root, single):
        with pytest.raises(CaseStrataError) as caught:
            discover.discover(conn, gone)
        assert caught.value.code == "E_NOT_FOUND"
    assert ledger(conn) == []


def test_a_file_root_replaced_by_a_folder_is_not_walked(conn, case, evidence):
    single = register(conn, case, evidence / "Security.evtx", "single")
    (evidence / "Security.evtx").unlink()
    (evidence / "Security.evtx").mkdir()
    with pytest.raises(CaseStrataError) as caught:
        list(discover.walk(single))
    assert caught.value.code == "E_NOT_FOUND"


# --- the ledger ------------------------------------------------------------------------------------

def test_every_stream_gets_a_pending_row_before_anything_is_read(conn, root):
    result = discover.discover(conn, root)
    assert ledger(conn) == found(d.entry for d in result) and len(result) == 4
    assert [d.added for d in result] == [True] * 4
    assert [d.stream_id for d in result] == [row[0] for row in conn.execute("select stream_id from streams order by 1")]
    rows = conn.execute("select root_id, origin, stream_uid, sha256, sealed, parent_stream_id, host_id, "
                        "artifact_guess, attempts, discovered_at from streams").fetchall()
    assert {row[:9] for row in rows} == {(root.root_id, "original", None, None, 0, None, 0, None, 0)}
    assert all(STAMP_RE.fullmatch(row[9]) for row in rows)


def test_streams_of_a_query_export_root_are_marked_as_such(conn, case, evidence):
    discover.discover(conn, register(conn, case, evidence, "siem", "query_export"))
    assert {row[0] for row in conn.execute("select origin from streams")} == {"query_export"}


def test_blocked_entries_are_rows_too(conn, root, monkeypatch):
    listing(monkeypatch, odd={"auth.log": "pipe"}, fail={"deep": PermissionError(errno.EACCES, "denied")})
    discover.discover(conn, root)
    assert ledger(conn)[2:] == [("root:kape/logs/auth.log", "blocked", "special_file", None),
                                ("root:kape/logs/deep", "blocked", "av_or_acl", None)]


def test_running_it_again_adds_nothing(conn, root, evidence, monkeypatch):
    listing(monkeypatch, odd={"auth.log": "pipe"})
    first = discover.discover(conn, root)
    again = discover.discover(conn, root)
    assert [(d.stream_id, d.entry) for d in again] == [(d.stream_id, d.entry) for d in first]
    assert [d.added for d in again] == [False] * 4 and len(ledger(conn)) == 4
    monkeypatch.undo()
    (evidence / "new.log").write_bytes(b"1")
    third = discover.discover(conn, root)
    # The file that could not be read before gets a fresh row; the old blocked row stays as the record.
    assert [(d.entry.lineage, d.added) for d in third if d.added] == [
        ("root:kape/new.log", True), ("root:kape/logs/auth.log", True)]
    assert ledger(conn)[2] == ("root:kape/logs/auth.log", "blocked", "special_file", None)
    assert ledger(conn)[4:] == [("root:kape/new.log", "pending", None, 1), ("root:kape/logs/auth.log", "pending", None, 12)]
    assert not any(d.added for d in discover.discover(conn, root)) and len(ledger(conn)) == 6


def test_a_file_that_became_unreadable_gets_a_blocked_row_once(conn, root, monkeypatch):
    discover.discover(conn, root)
    listing(monkeypatch, odd={"auth.log": "denied"})
    for _ in range(2):
        discover.discover(conn, root)
    assert ledger(conn)[4:] == [("root:kape/logs/auth.log", "blocked", "av_or_acl", None)]
    listing(monkeypatch, odd={"auth.log": "pipe"})  # blocked again, for another reason: that is news
    for _ in range(2):
        discover.discover(conn, root)
    assert ledger(conn)[5:] == [("root:kape/logs/auth.log", "blocked", "special_file", None)]


def test_a_folder_that_opens_later_keeps_its_blocked_row(conn, root, monkeypatch):
    listing(monkeypatch, fail={"logs": PermissionError(errno.EACCES, "denied")})
    discover.discover(conn, root)
    monkeypatch.undo()
    discover.discover(conn, root)
    assert ledger(conn)[2:] == [("root:kape/logs", "blocked", "av_or_acl", None),
                                ("root:kape/logs/auth.log", "pending", None, 12),
                                ("root:kape/logs/deep/x.bin", "pending", None, 300)]


def test_a_colliding_pair_stays_two_rows_however_often_it_is_found(conn, case, tmp_path):
    folder = tmp_path / "forms"
    folder.mkdir()
    (folder / "re\u0301sume\u0301.txt").write_bytes(b"12")
    (folder / "r\u00e9sum\u00e9.txt").write_bytes(b"1")
    if len(os.listdir(folder)) != 2:
        pytest.skip("this file system folds the two spellings into one name")
    root = register(conn, case, folder, "f")
    for _ in range(3):
        discover.discover(conn, root)
    assert ledger(conn) == [("root:f/r\u00e9sum\u00e9.txt", "pending", None, 2),
                            ("root:f/r\u00e9sum\u00e9.txt", "blocked", "lineage_collision", None)]


@pytest.mark.parametrize("state, reason, added", [
    ("completed", None, False), ("running", None, False), ("failed", "poison", False),
    ("unsupported", None, False), ("blocked", "archive_budget", False),  # what to retry is the engine's decision
    ("blocked", "av_or_acl", True), ("blocked", "link_not_followed", True),  # blocked here: readable now, so again
])
def test_which_earlier_rows_count_as_already_recorded(conn, root, state, reason, added):
    first = discover.discover(conn, root)[0]
    conn.execute("update streams set state = ?, state_reason = ? where stream_id = ?", (state, reason, first.stream_id))
    again = discover.discover(conn, root)[0]
    assert again.added is added and (again.stream_id == first.stream_id) is not added
    assert len(ledger(conn)) == 4 + added


def test_the_newest_row_of_a_lineage_is_the_one_returned(conn, root):
    first = discover.discover(conn, root)[0]
    newer = conn.execute("insert into streams (root_id, lineage, state, discovered_at) values (?, ?, 'completed', 'x')",
                         (root.root_id, first.entry.lineage)).lastrowid
    assert discover.discover(conn, root)[0].stream_id == newer


def test_two_roots_over_one_folder_keep_separate_ledgers(conn, case, evidence, root):
    other = register(conn, case, evidence, "second")
    discover.discover(conn, root)
    result = discover.discover(conn, other)
    assert all(d.added for d in result) and len(ledger(conn)) == 8
    assert {row[0] for row in conn.execute("select lineage from streams where root_id = ?", (other.root_id,))} == {
        d.entry.lineage for d in result} and all(d.entry.lineage.startswith("root:second/") for d in result)


def test_rows_go_in_batches(conn, root, monkeypatch):
    monkeypatch.setattr(discover, "BATCH", 3)
    statements = []
    conn.set_trace_callback(statements.append)
    result = discover.discover(conn, root)
    conn.set_trace_callback(None)
    assert len(result) == 4 and len(ledger(conn)) == 4
    assert [text for text in statements if text.startswith(("BEGIN", "COMMIT"))] == ["BEGIN IMMEDIATE", "COMMIT"] * 2


def test_a_failure_in_a_batch_leaves_the_earlier_batches(conn, root, monkeypatch):
    monkeypatch.setattr(discover, "BATCH", 3)
    real = discover.record
    calls = []

    def record(conn, root, entries):
        calls.append(len(entries))
        if len(calls) == 2:
            raise RuntimeError("the engine was stopped")
        return real(conn, root, entries)

    monkeypatch.setattr(discover, "record", record)
    with pytest.raises(RuntimeError):
        discover.discover(conn, root)
    assert len(ledger(conn)) == 3 and not conn.in_transaction
    monkeypatch.setattr(discover, "record", real)
    assert [d.added for d in discover.discover(conn, root)] == [False, False, False, True]  # and the rest follows


def test_a_busy_database_is_reported_as_retryable(conn, case, root):
    conn.execute("PRAGMA busy_timeout=50")
    with closing(connect.open_evidence(case, "engine")) as other:
        other.execute("BEGIN IMMEDIATE")
        try:
            with pytest.raises(CaseStrataError) as caught:
                discover.discover(conn, root)
        finally:
            other.execute("ROLLBACK")
    assert caught.value.code == "E_BUSY_RETRY" and ledger(conn) == []
