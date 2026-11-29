"""Registering an evidence root (docs/spec/05_DESIGN_SPEC.md 5.1)."""
from __future__ import annotations

import os
import re
import subprocess
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect
from casestrata.core.accessor import roots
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
    folder.mkdir()
    (folder / "Security.evtx").write_bytes(b"ElfFile")
    return folder


def register(conn, case, path, label="kape", **changes) -> roots.Root:
    arguments = {"source_class": "collection", "approval_uid": "apr_1", **changes}
    return roots.register_root(conn, case, path, label, **arguments)


def refused(call, *args, **kwargs) -> CaseStrataError:
    with pytest.raises(CaseStrataError) as caught:
        call(*args, **kwargs)
    return caught.value


def stored(conn) -> list[tuple]:
    return conn.execute("select label, kind, registered_path, source_class, approval_uid from evidence_roots "
                        "order by root_id").fetchall()


def link_folder(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            pytest.skip("cannot create a symlink here")
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


def test_a_folder_is_registered_with_its_label_and_approval(conn, case, evidence):
    root = register(conn, case, evidence, "kape-ws01", approval_uid="apr_7")
    assert root == roots.Root(root.root_id, "kape-ws01", "dir", str(evidence), "collection", "apr_7", root.registered_at)
    assert STAMP_RE.fullmatch(root.registered_at)
    assert stored(conn) == [("kape-ws01", "dir", str(evidence), "collection", "apr_7")]
    assert roots.get_root(conn, root.root_id) == root


def test_a_single_file_is_a_root_too(conn, case, evidence):
    root = register(conn, case, evidence / "Security.evtx", source_class="query_export")
    assert (root.kind, root.source_class, root.path) == ("file", "query_export", str(evidence / "Security.evtx"))


def test_a_relative_path_is_stored_absolute(conn, case, evidence, monkeypatch):
    monkeypatch.chdir(evidence.parent)
    assert register(conn, case, "evidence").path == str(evidence)


def test_the_root_itself_may_be_reached_through_a_link(conn, case, evidence, tmp_path):
    link_folder(tmp_path / "link", evidence)
    root = register(conn, case, tmp_path / "link")
    assert (root.kind, root.path) == ("dir", str(tmp_path / "link"))  # as the human named it


@pytest.mark.parametrize("label", ["", " kape", "kape ", "a/b", "a\\b", "a!b", "a:b", "a%b", "a\nb", ".", "..",
                                   "\udc80", "x" * 65, 5, None])
def test_a_label_that_cannot_start_a_lineage_is_refused(conn, case, evidence, label):
    assert refused(register, conn, case, evidence, label).code == "E_INVALID_PARAMS"
    assert stored(conn) == []


def test_a_label_is_kept_in_one_unicode_form_and_is_unique_in_it(conn, case, evidence, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    assert register(conn, case, evidence, "cafe\u0301").label == "caf\u00e9"
    error = refused(register, conn, case, other, "caf\u00e9")
    assert error.code == "E_INVALID_PARAMS" and error.detail == {"label": "caf\u00e9"}
    assert register(conn, case, other, "x" * 64).label == "x" * 64  # the longest label
    assert [row[0] for row in stored(conn)] == ["caf\u00e9", "x" * 64]


@pytest.mark.parametrize("changes", [
    {"source_class": "memory"}, {"source_class": None}, {"approval_uid": ""}, {"approval_uid": "  "},
    {"approval_uid": None}, {"approval_uid": 7}, {"approval_uid": "apr_\udc80"}])
def test_class_and_approval_are_checked(conn, case, evidence, changes):
    assert refused(register, conn, case, evidence, **changes).code == "E_INVALID_PARAMS"
    assert stored(conn) == []


@pytest.mark.parametrize("path", [b"evidence", None, 5, "", "evi\udc80dence"])
def test_a_path_that_is_not_storable_text_is_refused(conn, case, path):
    assert refused(register, conn, case, path).code == "E_INVALID_PARAMS"
    assert stored(conn) == []


def test_a_path_that_does_not_exist_is_not_registered(conn, case, tmp_path):
    error = refused(register, conn, case, tmp_path / "nothing")
    assert error.code == "E_NOT_FOUND" and error.detail["path"] == str(tmp_path / "nothing")
    assert stored(conn) == []


def test_a_root_that_is_neither_folder_nor_file_is_refused(conn, case, evidence, monkeypatch):
    real = os.stat

    def stat_as_pipe(path, *args, **kwargs):
        found = real(path, *args, **kwargs)
        if os.path.basename(path) == "Security.evtx":
            return os.stat_result((0o010644, *found[1:10]))
        return found

    monkeypatch.setattr(os, "stat", stat_as_pipe)
    error = refused(register, conn, case, evidence / "Security.evtx")
    assert error.code == "E_INVALID_PARAMS" and error.detail == {"path": str(evidence / "Security.evtx")}
    assert stored(conn) == []


def test_a_root_that_overlaps_the_case_folder_is_refused(conn, case, evidence, tmp_path):
    for path in (case, case / "spool", tmp_path):
        assert refused(register, conn, case, path).code == "E_OUTPUT_UNDER_INPUT"
    link_folder(tmp_path / "link", tmp_path)  # the same overlap behind another name
    assert refused(register, conn, case, tmp_path / "link").code == "E_OUTPUT_UNDER_INPUT"
    assert stored(conn) == []


def test_reading_roots_back(conn, case, evidence, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    first, second = register(conn, case, evidence, "b"), register(conn, case, other, "a")
    assert roots.list_roots(conn) == [first, second]  # in the order of registration, not by label
    for unknown in (second.root_id + 1, 0, -1, None, True, "1", 1.0, 2**70):
        assert refused(roots.get_root, conn, unknown).code == "E_ROOT_NOT_REGISTERED"


def test_a_busy_database_is_reported_as_retryable(conn, case, evidence):
    conn.execute("PRAGMA busy_timeout=50")
    with closing(connect.open_evidence(case, "engine")) as other:
        other.execute("BEGIN IMMEDIATE")
        try:
            assert refused(register, conn, case, evidence).code == "E_BUSY_RETRY"
        finally:
            other.execute("ROLLBACK")
    assert stored(conn) == []


@windows_only
@pytest.mark.parametrize("path, expected", [
    ("C:\\cases\\x", "\\\\?\\C:\\cases\\x"),
    ("\\\\?\\C:\\cases\\x", "\\\\?\\C:\\cases\\x"),
    ("\\\\.\\C:\\cases\\x", "\\\\?\\C:\\cases\\x"),
    ("\\\\server\\share\\x", "\\\\?\\UNC\\server\\share\\x"),
    ("\\\\?\\UNC\\server\\share\\x", "\\\\?\\UNC\\server\\share\\x"),
])
def test_the_path_given_to_windows_is_the_long_form(path, expected):
    assert roots.extended(path) == expected


def volume_form(path: Path) -> str:
    r"""The same path with its drive named by GUID: ``\\?\Volume{...}\rest``."""
    import ctypes

    buffer = ctypes.create_unicode_buffer(64)
    if not ctypes.windll.kernel32.GetVolumeNameForVolumeMountPointW(path.anchor, buffer, len(buffer)):
        pytest.skip("this drive has no volume name")
    return buffer.value + str(path)[len(path.anchor):]


@windows_only
def test_a_volume_named_by_its_guid_is_a_root_like_any_other(conn, case, evidence, tmp_path):
    root = register(conn, case, volume_form(evidence))
    assert (root.kind, root.path, root.os_path) == ("dir", volume_form(evidence), volume_form(evidence))
    assert sorted(os.listdir(root.os_path)) == ["Security.evtx"]
    single = register(conn, case, volume_form(evidence / "Security.evtx"), "single")
    assert (single.kind, single.path) == ("file", volume_form(evidence / "Security.evtx"))
    # The overlap check sees through the spelling, and a name Windows would fold is refused in this form too.
    assert refused(register, conn, case, volume_form(tmp_path), "over").code == "E_OUTPUT_UNDER_INPUT"
    error = refused(register, conn, case, volume_form(evidence) + ".", "dot")
    assert error.code == "E_INVALID_PARAMS" and error.detail == {
        "path": volume_form(evidence) + ".", "normalized": volume_form(evidence)}
    assert [row[0] for row in stored(conn)] == ["kape", "single"]


@windows_only
@pytest.mark.parametrize("tail", [".", " ", "\\.", "\\..\\evidence", "/", "\\sub\\..", "\\Security.evtx."])
def test_a_long_form_path_that_normalizes_to_another_is_refused(conn, case, evidence, tail):
    given = roots.extended(str(evidence)) + tail
    error = refused(register, conn, case, given)
    assert error.code == "E_INVALID_PARAMS" and error.detail["path"] == given
    assert error.detail["normalized"].casefold().startswith(roots.extended(str(evidence)).casefold())
    assert stored(conn) == []


@windows_only
def test_a_long_form_path_in_its_final_form_is_registered_as_written(conn, case, evidence):
    given = roots.extended(str(evidence))
    assert register(conn, case, given + "\\", "a").path == given
    lower = given[:4] + given[4].lower() + given[5:]
    assert register(conn, case, lower, "b").path.casefold() == given.casefold()
    assert register(conn, case, given + "\\Security.evtx", "c").kind == "file"


def test_the_os_path_of_a_root_opens_the_root(conn, case, evidence):
    root = register(conn, case, evidence)
    assert sorted(os.listdir(root.os_path)) == ["Security.evtx"]
    assert root.os_path == (f"\\\\?\\{evidence}" if os.name == "nt" else str(evidence))
