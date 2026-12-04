"""Reading a stream once: hash and spool (docs/spec/05_DESIGN_SPEC.md 5.3)."""
from __future__ import annotations

import errno
import hashlib
import os
import stat
import subprocess
from pathlib import Path

import pytest

from casestrata.core.accessor import roots, spool
from casestrata.core.accessor.spool import Blocked, Spool, SpooledSource
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import casedir

windows_only = pytest.mark.skipif(os.name != "nt", reason="a Windows path form")


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return folder


@pytest.fixture
def evidence(tmp_path) -> Path:
    folder = tmp_path / "evidence"
    (folder / "logs").mkdir(parents=True)
    (folder / "logs" / "auth.log").write_bytes(b"sshd: accepted\n" * 3)
    (folder / "empty").write_bytes(b"")
    return folder


@pytest.fixture
def pool(case) -> Spool:
    return Spool(case)


@pytest.fixture
def small(monkeypatch):
    """A memory limit of 10 bytes, read 4 at a time, so that a few bytes are a "large" stream."""
    monkeypatch.setattr(spool, "MEMORY_MAX", 10)
    monkeypatch.setattr(spool, "CHUNK", 4)


def root_of(path: Path, kind: str = "dir") -> roots.Root:
    return roots.Root(1, "kape", kind, str(path), "collection", "apr_1", "2026-11-27T00:00:00.000000Z")


def os_path(root: roots.Root, *names: str) -> str:
    return os.path.join(root.os_path, *names)


def blocked(call, *args, **kwargs) -> Blocked:
    with pytest.raises(Blocked) as caught:
        call(*args, **kwargs)
    return caught.value


def kept(pool: Spool) -> list[str]:
    return sorted(os.listdir(pool.folder))


def tree(folder: Path) -> list[tuple[str, int, int]]:
    return sorted((str(path.relative_to(folder)), path.stat().st_size, path.stat().st_mtime_ns)
                  for path in folder.rglob("*"))


def junction(link: Path, target: Path) -> None:
    if os.name != "nt":
        link.symlink_to(target, target_is_directory=True)
        return
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


# --- what a spooled stream is -----------------------------------------------------------------------

def test_a_small_file_is_hashed_and_kept_in_memory(pool, evidence):
    root = root_of(evidence)
    before = tree(evidence)
    source = pool.file(root, os_path(root, "logs", "auth.log"))
    content = b"sshd: accepted\n" * 3
    assert (source.sha256, source.size) == (hashlib.sha256(content).digest(), len(content))
    assert source.data == content and source.path is None and kept(pool) == []
    with source.open() as handle:
        assert handle.read(5) == b"sshd:" and handle.seek(-9, os.SEEK_END) and handle.read() == b"accepted\n"
        handle.seek(0)
        handle.write(b"XXXX")  # a reader that scribbles changes its own view only
    assert source.head(4) == b"sshd" and source.head() == content
    assert tree(evidence) == before  # nothing is written beside the original, and it is not touched
    source.discard()  # nothing to remove


def test_bytes_are_taken_as_they_are(pool, evidence):
    content = b"line\r\nline\n\x1a after what a text file calls its end\r\n\x00\xff"
    (evidence / "binary").write_bytes(content)
    root = root_of(evidence)
    source = pool.file(root, os_path(root, "binary"))
    assert source.data == content and source.sha256 == hashlib.sha256(content).digest()


def test_an_empty_file_is_a_stream_too(pool, evidence):
    root = root_of(evidence)
    source = pool.file(root, os_path(root, "empty"))
    assert (source.sha256, source.size, source.data) == (hashlib.sha256(b"").digest(), 0, b"")
    assert source.head() == b""


def test_a_large_stream_goes_to_a_file_named_by_its_hash(pool, evidence, small):
    root = root_of(evidence)
    content = b"sshd: accepted\n" * 3
    source = pool.file(root, os_path(root, "logs", "auth.log"))
    name = hashlib.sha256(content).hexdigest()
    assert (source.sha256.hex(), source.size, source.data) == (name, len(content), None)
    assert source.path == os.path.join(pool.folder, name) and kept(pool) == [name]
    with source.open() as handle:
        assert handle.read() == content and handle.seek(6) == 6 and handle.read(8) == b"accepted"
        assert not handle.writable()
    assert source.head(4) == b"sshd"
    source.discard()
    assert kept(pool) == []
    source.discard()  # twice is fine


@pytest.mark.parametrize("size, on_disk", [(9, False), (10, False), (11, True), (12, True), (13, True)])
def test_the_memory_limit_is_inclusive(pool, small, size, on_disk):
    content = bytes(range(size))
    source = pool.stream([content[at:at + 4] for at in range(0, size, 4)])
    assert (source.sha256, source.size) == (hashlib.sha256(content).digest(), size)
    assert (source.path is not None) is on_disk and (source.data is None) is on_disk
    with source.open() as handle:
        assert handle.read() == content


def test_the_real_limit_is_64_mebibytes():
    assert (spool.MEMORY_MAX, spool.SPOOL_DIR) == (64 * 2**20, "spool")


def test_chunks_of_any_size_are_taken_in_order(pool, small):
    chunks = [b"a", b"", b"bcdefgh", b"", b"ijklmnopqrstu", b"v"]
    source = pool.stream(iter(chunks))
    assert source.size == 22 and source.sha256 == hashlib.sha256(b"".join(chunks)).digest()
    with source.open() as handle:
        assert handle.read() == b"abcdefghijklmnopqrstuv"


def test_the_same_content_twice_gets_two_files(pool, small):
    content = b"the same twelve bytes"
    name = hashlib.sha256(content).hexdigest()
    first, second, third = (pool.stream([content]) for _ in range(3))
    assert kept(pool) == [name, name + ".1", name + ".2"]
    assert first == SpooledSource(first.sha256, len(content), None, os.path.join(pool.folder, name))
    first.discard()  # the others stay readable: each stream owns its copy
    assert kept(pool) == [name + ".1", name + ".2"]
    for source in (second, third):
        with source.open() as handle:
            assert handle.read() == content
    assert pool.stream([content]).path == first.path  # the free name is used again


def test_a_spooled_source_is_shown_and_compared_without_its_content():
    one, other = SpooledSource(b"h" * 32, 3, b"abc"), SpooledSource(b"h" * 32, 3, b"xyz")
    assert "abc" not in repr(one) and one == other
    assert one != SpooledSource(b"h" * 32, 3, None, "spool/x")


def test_the_original_is_opened_once_and_read_in_order(pool, evidence, small, monkeypatch):
    root = root_of(evidence)
    path = os_path(root, "logs", "auth.log")
    real_open, real_read = os.open, os.read
    opened, reads = [], []

    def counting_open(name, flags, *args, **kwargs):
        fd = real_open(name, flags, *args, **kwargs)
        if name == path:
            opened.append((fd, flags))
        return fd

    def counting_read(fd, size):
        if opened and fd == opened[0][0]:
            reads.append(os.lseek(fd, 0, os.SEEK_CUR))
        return real_read(fd, size)

    monkeypatch.setattr(os, "open", counting_open)
    monkeypatch.setattr(os, "read", counting_read)
    source = pool.file(root, path)
    assert len(opened) == 1 and source.size == 45 and source.path is not None
    assert opened[0][1] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND) == 0
    assert reads == sorted(reads)  # never back


def test_a_file_someone_else_has_open_for_writing_is_still_read(pool, evidence):
    root = root_of(evidence)
    with open(evidence / "logs" / "auth.log", "ab"):
        assert pool.file(root, os_path(root, "logs", "auth.log")).size == 45


@windows_only
def test_long_paths_and_names_windows_would_fold_are_read(pool, evidence):
    root = root_of(evidence)
    deep = os_path(root, *["d" * 50] * 6)
    os.makedirs(deep)
    odd = os.path.join(deep, "name. ")
    with open(odd, "wb") as handle:
        handle.write(b"odd")
    assert len(odd) > 300
    assert pool.file(root, odd).data == b"odd"


# --- what stops a read ------------------------------------------------------------------------------

def test_a_file_that_is_gone_is_blocked(pool, evidence):
    root = root_of(evidence)
    error = blocked(pool.file, root, os_path(root, "logs", "rotated.log"))
    assert error.reason == "unreadable" and error.note and str(error).startswith("unreadable: ")
    assert blocked(pool.file, root_of(evidence / "gone", "file"), str(evidence / "gone")).reason == "unreadable"


@pytest.mark.parametrize("step", ["lstat", "open"])
def test_a_refusal_by_the_system_is_blocked_as_such(pool, evidence, monkeypatch, step):
    root = root_of(evidence)

    def refuse(*args, **kwargs):
        raise PermissionError(errno.EACCES, "Access is denied")

    monkeypatch.setattr(os, step, refuse)
    assert blocked(pool.file, root, os_path(root, "logs", "auth.log")).reason == "av_or_acl"


def test_an_open_that_meets_a_link_is_blocked_as_a_link(pool, evidence, monkeypatch):
    root = root_of(evidence)

    def loop(*args, **kwargs):
        raise OSError(errno.ELOOP, "Too many levels of symbolic links")

    monkeypatch.setattr(os, "open", loop)
    assert blocked(pool.file, root, os_path(root, "logs", "auth.log")).reason == "link_not_followed"


def test_a_link_where_discovery_saw_a_file_is_not_followed(pool, evidence, tmp_path, monkeypatch):
    root = root_of(evidence)
    outside = tmp_path / "outside"
    outside.mkdir()
    junction(evidence / "logs" / "link", outside)
    assert blocked(pool.file, root, os_path(root, "logs", "link")).reason == "link_not_followed"
    # A symbolic link to a file, which this account may not be allowed to create: what lstat would say.
    real = os.lstat

    def lstat_as_link(path, *args, **kwargs):
        found = real(path, *args, **kwargs)
        return os.stat_result((stat.S_IFLNK | 0o777, *found[1:10])) if path.endswith("auth.log") else found

    monkeypatch.setattr(os, "lstat", lstat_as_link)
    assert blocked(pool.file, root, os_path(root, "logs", "auth.log")).reason == "link_not_followed"


def test_a_real_symbolic_link_to_a_file_is_not_followed(pool, evidence, tmp_path):
    (tmp_path / "secret").write_bytes(b"not evidence")
    try:
        (evidence / "logs" / "link.log").symlink_to(tmp_path / "secret")
    except OSError:
        pytest.skip("cannot create a symlink here")
    root = root_of(evidence)
    assert blocked(pool.file, root, os_path(root, "logs", "link.log")).reason == "link_not_followed"


def test_a_path_that_now_leads_out_of_the_root_is_blocked(pool, evidence, tmp_path):
    root = root_of(evidence)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "auth.log").write_bytes(b"not evidence")
    # Discovery listed evidence/logs/auth.log; since then "logs" was replaced by a link to another folder.
    (evidence / "logs" / "auth.log").unlink()
    (evidence / "logs").rmdir()
    junction(evidence / "logs", outside)
    error = blocked(pool.file, root, os_path(root, "logs", "auth.log"))
    assert error.reason == "source_changed" and "out of the evidence root" in error.note
    assert kept(pool) == []


def test_a_link_that_stays_inside_the_root_is_no_way_out(pool, evidence):
    root = root_of(evidence)
    junction(evidence / "again", evidence / "logs")
    assert pool.file(root, os_path(root, "again", "auth.log")).size == 45


def test_another_file_at_the_path_when_it_is_opened_is_blocked(pool, evidence, monkeypatch):
    root = root_of(evidence)
    real = os.open

    def swapped(name, flags, *args, **kwargs):
        return real(os_path(root, "empty") if name.endswith("auth.log") else name, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", swapped)
    error = blocked(pool.file, root, os_path(root, "logs", "auth.log"))
    assert error.reason == "source_changed" and "another file" in error.note


@pytest.mark.parametrize("mode, reason", [(stat.S_IFIFO | 0o644, "special_file"), (stat.S_IFCHR | 0o644, "special_file"),
                                          (stat.S_IFDIR | 0o755, "source_changed")])
def test_something_that_is_not_a_regular_file_is_not_opened(pool, evidence, monkeypatch, mode, reason):
    root = root_of(evidence)
    real = os.lstat

    def lstat_as(path, *args, **kwargs):
        found = real(path, *args, **kwargs)
        return os.stat_result((mode, *found[1:10])) if path.endswith("auth.log") else found

    def never(*args, **kwargs):
        raise AssertionError("opened")

    monkeypatch.setattr(os, "lstat", lstat_as)
    monkeypatch.setattr(os, "open", never)
    assert blocked(pool.file, root, os_path(root, "logs", "auth.log")).reason == reason


def test_a_folder_where_a_file_was_is_blocked(pool, evidence):
    root = root_of(evidence)
    assert blocked(pool.file, root, os_path(root, "logs")).reason == "source_changed"


def test_what_was_opened_is_checked_again(pool, evidence, monkeypatch):
    root = root_of(evidence)
    real = os.fstat
    monkeypatch.setattr(os, "fstat", lambda fd: os.stat_result((stat.S_IFIFO | 0o644, *real(fd)[1:10])))
    assert blocked(pool.file, root, os_path(root, "logs", "auth.log")).reason == "special_file"


def test_a_file_root_is_read_through_whatever_the_human_registered(pool, evidence, monkeypatch):
    root = root_of(evidence / "logs" / "auth.log", "file")

    def no_lstat(*args, **kwargs):
        raise AssertionError("a file root is followed, not looked at as a link")

    monkeypatch.setattr(os, "lstat", no_lstat)
    monkeypatch.setattr(spool, "_inside", no_lstat)  # and it has no folder to stay inside (a module function, patch 9-1)
    assert pool.file(root, root.os_path).size == 45


def test_a_real_link_as_a_file_root_is_followed(pool, evidence, tmp_path):
    try:
        (tmp_path / "link.log").symlink_to(evidence / "logs" / "auth.log")
    except OSError:
        pytest.skip("cannot create a symlink here")
    root = root_of(tmp_path / "link.log", "file")
    assert pool.file(root, root.os_path).size == 45


def failing(chunks: list[bytes], error: BaseException):
    yield from chunks
    raise error


@pytest.mark.parametrize("error, reason", [
    (PermissionError(errno.EACCES, "Access is denied"), "av_or_acl"),
    (OSError(errno.EIO, "Input/output error"), "unreadable"),
])
def test_a_read_that_fails_half_way_leaves_nothing_behind(pool, small, error, reason):
    assert blocked(pool.stream, failing([b"0123456789ab", b"cdef"], error)).reason == reason
    assert kept(pool) == []
    assert blocked(pool.stream, failing([b"01"], error)).reason == reason  # before anything reached the disk


def test_a_block_raised_by_the_reader_passes_through(pool, small):
    error = blocked(pool.stream, failing([b"0123456789ab"], Blocked("unreadable", "bad checksum")))
    assert (error.reason, error.note) == ("unreadable", "bad checksum") and kept(pool) == []


def test_an_error_that_is_not_the_streams_is_not_turned_into_a_block(pool, small):
    with pytest.raises(RuntimeError):
        pool.stream(failing([b"0123456789ab"], RuntimeError("a bug")))
    assert kept(pool) == []


@pytest.mark.parametrize("size, fits", [(11, True), (12, True), (13, False), (40, False)])
def test_a_stream_larger_than_allowed_is_stopped(pool, small, size, fits):
    content = bytes(size)
    chunks = [content[at:at + 4] for at in range(0, size, 4)]
    if fits:
        assert pool.stream(chunks, max_bytes=12).size == size
    else:
        error = blocked(pool.stream, chunks, max_bytes=12)
        assert error.reason == "archive_budget" and kept(pool) == []


def test_reading_stops_as_soon_as_the_limit_is_passed(pool, small):
    taken = []

    def endless():
        while True:
            taken.append(1)
            yield b"zero"

    assert blocked(pool.stream, endless(), max_bytes=12).reason == "archive_budget"
    assert len(taken) == 4


def test_a_full_spool_volume_is_an_error_of_its_own(pool, small, monkeypatch):
    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(spool.tempfile, "mkstemp", full)
    with pytest.raises(OSError) as caught:
        pool.stream([b"0123456789ab"])
    assert caught.value.errno == errno.ENOSPC and not isinstance(caught.value, Blocked)
    monkeypatch.undo()
    monkeypatch.setattr(spool, "MEMORY_MAX", 10)
    monkeypatch.setattr(Spool, "_keep", full)  # the copy was written, giving it its name failed
    with pytest.raises(OSError):
        pool.stream([b"0123456789ab"])
    assert kept(pool) == []


def test_a_finished_copy_never_replaces_a_file(pool, small):
    content = b"the same twelve bytes"
    name = hashlib.sha256(content).hexdigest()
    with open(os.path.join(pool.folder, name), "wb") as handle:
        handle.write(b"someone else's")
    source = pool.stream([content])
    assert source.path.endswith(name + ".1")
    with open(os.path.join(pool.folder, name), "rb") as handle:
        assert handle.read() == b"someone else's"


# --- the spool folder -------------------------------------------------------------------------------

def test_the_spool_is_the_folder_inside_the_case(pool, case):
    assert pool.folder == roots.extended(str(case / "spool")) and pool.free_bytes() > 0
    assert os.path.samefile(pool.folder, case / "spool")


def test_a_case_folder_with_a_long_path_still_takes_large_streams(tmp_path, small):
    # 64 hex digits below a case folder of 200 characters: more than the 260 Windows takes as a plain path.
    folder = tmp_path / ("d" * (199 - len(str(tmp_path))))
    casedir.create(folder, "case-0001")
    pool = Spool(folder)
    content = b"more than ten bytes"
    name = hashlib.sha256(content).hexdigest()
    assert len(str(folder)) == 200 and len(str(folder / "spool" / name)) > 260
    first, second = pool.stream([content]), pool.stream([content])
    assert kept(pool) == [name, name + ".1"] and pool.free_bytes() > 0
    with first.open() as handle:
        assert handle.read() == content and second.head(4) == b"more"
    first.discard()
    assert kept(pool) == [name + ".1"] and pool.purge() == 1 and kept(pool) == []


def test_a_folder_that_is_not_a_case_gets_no_spool(evidence):
    with pytest.raises(CaseStrataError) as caught:
        Spool(evidence)
    assert caught.value.code == "E_NOT_FOUND" and not (evidence / "spool").exists()


def test_a_missing_spool_folder_is_made_again(case):
    (case / "spool").rmdir()
    assert Spool(case).stream([b"x"]).size == 1 and (case / "spool").is_dir()


def test_a_spool_that_is_a_link_or_a_file_is_refused(case, evidence):
    (case / "spool").rmdir()
    junction(case / "spool", evidence)  # copies of evidence would land in the evidence folder
    with pytest.raises(CaseStrataError) as caught:
        Spool(case)
    assert caught.value.code == "E_DB_PATH_UNSAFE" and caught.value.detail["path"] == str(case / "spool")
    os.rmdir(case / "spool") if os.name == "nt" else os.unlink(case / "spool")
    (case / "spool").write_bytes(b"")
    with pytest.raises(CaseStrataError) as caught:
        Spool(case)
    assert caught.value.code == "E_DB_PATH_UNSAFE"


def test_purge_removes_what_a_killed_engine_left(pool, small):
    pool.stream([b"0123456789ab"])
    with open(os.path.join(pool.folder, "part-abc"), "wb") as handle:
        handle.write(b"half")
    os.mkdir(os.path.join(pool.folder, "folder"))
    assert pool.purge() == 2 and kept(pool) == ["folder"]
    assert pool.purge() == 0


def test_purge_leaves_a_file_that_is_still_in_use(pool, small, monkeypatch):
    held = pool.stream([b"held by an orphaned worker"])
    pool.stream([b"0123456789ab"])
    real = os.unlink

    def unlink(path, *args, **kwargs):
        if path == held.path:
            raise PermissionError(errno.EACCES, "The process cannot access the file")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", unlink)
    assert pool.purge() == 1 and kept(pool) == [os.path.basename(held.path)]
