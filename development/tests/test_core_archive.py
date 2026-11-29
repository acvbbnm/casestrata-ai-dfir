"""Archive members and resource limits (docs/spec/05_DESIGN_SPEC.md 5.2 and 5.4)."""
from __future__ import annotations

import gzip
import hashlib
import io
import itertools
import os
import stat
import tarfile
import tracemalloc
import warnings
import zipfile
import zlib
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, ids
from casestrata.core.accessor import archive, discover, roots, spool
from casestrata.core.accessor.archive import Budget, Limits, Member, Notice
from casestrata.core.accessor.spool import Blocked, Spool
from casestrata.core.store import casedir

PARENT = "root:kape/collection.zip"


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return folder


@pytest.fixture
def pool(case) -> Spool:
    return Spool(case)


@pytest.fixture
def budget() -> Budget:
    return Budget(Limits(total_bytes=10**9))


def blocked(call, *args, **kwargs) -> Blocked:
    with pytest.raises(Blocked) as caught:
        call(*args, **kwargs)
    return caught.value


def kept(pool: Spool) -> list[str]:
    return sorted(os.listdir(pool.folder))


def make_zip(entries, **options) -> bytes:
    """``entries``: (name or ZipInfo, content[, compression])."""
    buffer = io.BytesIO()
    comment = options.pop("comment", b"")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # duplicate names are on purpose
        with zipfile.ZipFile(buffer, "w", **options) as out:
            out.comment = comment
            for name, content, *method in entries:
                out.writestr(name, content, compress_type=method[0] if method else zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def make_tar(entries, mode="w", **options) -> bytes:
    """``entries``: (name or TarInfo, content or None)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode, **options) as out:
        for name, content in entries:
            info = name if isinstance(name, tarfile.TarInfo) else tarfile.TarInfo(name)
            if content is not None:
                info.size = len(content)
            out.addfile(info, io.BytesIO(content) if content is not None else None)
    return buffer.getvalue()


def typed(name: str, kind: bytes, linkname: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, linkname
    return info


def listing(kind, pool, data, budget, lineage=PARENT):
    source = pool.stream([data])
    found = list(archive.members(kind, source, lineage, pool, budget))
    return (source, [item for item in found if isinstance(item, Member)],
            [item for item in found if isinstance(item, Notice)])


def content_of(source) -> bytes:
    with source.open() as handle:
        return handle.read()


def short(members) -> list[tuple]:
    return [(m.lineage.removeprefix(PARENT), m.byte_size, m.state, m.reason) for m in members]


def patched(data: bytes, marker: bytes, offset: int, value: bytes, which: int = 0) -> bytes:
    """``data`` with ``value`` written ``offset`` bytes after the ``which``-th ``marker``."""
    at = -1
    for _ in range(which + 1):
        at = data.index(marker, at + 1)
    return data[:at + offset] + value + data[at + offset + len(value):]


# --- which files are archives -----------------------------------------------------------------------

@pytest.mark.parametrize("name, head, kind", [
    ("kape.zip", b"PK\x03\x04rest", "zip"), ("KAPE.ZIP", b"PK\x03\x04", "zip"), ("empty.zip", b"PK\x05\x06", "zip"),
    ("report.docx", b"PK\x03\x04", None), ("tool.jar", b"PK\x03\x04", None),   # a ZIP inside, not a collection
    ("notes.zip", b"plain text", None), ("x.zip", b"", None), ("x.zip", b"PK\x07\x08", None),
    ("uac.tar.gz", b"\x1f\x8b\x08", "tar"), ("uac.tgz", b"\x1f\x8b", "tar"), ("UAC.TAR", bytes(257) + b"ustar\x00", "tar"),
    ("uac.tar", bytes(257) + b"ustar  ", "tar"), ("uac.tar", b"\x1f\x8b", "tar"),
    ("auth.log.1.gz", b"\x1f\x8b", "gzip"), ("CT.JSON.GZ", b"\x1f\x8b\x08", "gzip"), ("notes.gz", b"plain", None),
    ("uac.tar", bytes(512), None), ("uac.tar.gz", b"PK\x03\x04", None),
    ("zip", b"PK\x03\x04", None), ("x.tar.bz2", b"BZh9", None),
])
def test_an_archive_is_recognized_by_name_and_content_together(name, head, kind):
    assert archive.kind_of(name, head) == kind


def test_the_defaults_are_the_limits_of_the_design(pool):
    limits = Budget.for_spool(pool).limits
    assert (limits.member_bytes, limits.members, limits.depth, limits.ratio) == (16 * 2**30, 1_000_000, 4, 200)
    assert 0 < limits.total_bytes <= pool.free_bytes() // 2 + 2**30
    assert Budget.for_spool(pool, members=5, total_bytes=7).limits == Limits(7, members=5)
    assert (archive.NAME_MAX, archive.HEADER_MAX) == (4096, 2**20)


# --- ZIP: listing -----------------------------------------------------------------------------------

def test_zip_members_are_listed_from_the_directory_without_unpacking(pool, budget):
    data = make_zip([("C/Windows/System32/winevt/Logs/Security.evtx", b"ElfFile" * 100),
                     ("C/Users/", b""), ("C/Users/kim/NTUSER.DAT", b"regf", zipfile.ZIP_STORED), ("empty", b"")])
    source, members, notices = listing("zip", pool, data, budget)
    assert short(members) == [("!C/Windows/System32/winevt/Logs/Security.evtx", 700, "pending", None),
                              ("!C/Users/kim/NTUSER.DAT", 4, "pending", None), ("!empty", 0, "pending", None)]
    assert notices == [] and all(m.spooled is None and m.where is not None for m in members)
    assert kept(pool) == [] and budget.bytes_left == 10**9 and budget.members_left == 1_000_000 - 4
    assert "where" not in repr(members[0])


def test_zip_entries_with_comments_and_extra_fields_are_stepped_over(pool, budget):
    first, second = zipfile.ZipInfo("first"), zipfile.ZipInfo("second")
    first.comment, first.extra = b"a comment of some length", b"\x99\x99\x04\x00abcd"
    second.comment = b"PK\x01\x02 looks like an entry"
    data = make_zip([(first, b"1"), (second, b"22"), ("third", b"333")], comment=b"archive comment PK\x05\x06")
    source, members, notices = listing("zip", pool, data, budget)
    assert short(members) == [("!first", 1, "pending", None), ("!second", 2, "pending", None),
                              ("!third", 3, "pending", None)] and notices == []
    assert [archive.open_member(source, m, pool, budget).data for m in members] == [b"1", b"22", b"333"]


def test_the_end_record_is_the_one_that_ends_the_file(pool, budget):
    fake = b"PK\x05\x06" + bytes(4) + b"\x01\x00\x01\x00" + (2**20).to_bytes(4, "little") + bytes(4) + b"\x00\x00"
    assert len(fake) == 22
    data = make_zip([("a", b"1"), ("b", b"22")], comment=b"before " + fake + b" after")
    source, members, notices = listing("zip", pool, data, budget)  # the copy in the comment is not it
    assert short(members) == [("!a", 1, "pending", None), ("!b", 2, "pending", None)] and notices == []
    # Bytes appended after the archive: no record ends the file, so the last one is taken.
    appended = make_zip([("a", b"1"), ("b", b"22")]) + b"appended by a careless transfer"
    assert len(listing("zip", pool, appended, budget)[1]) == 2
    assert len(listing("zip", pool, make_zip([("a", b"1")], comment=b"c" * 65535), budget)[1]) == 1


def test_zip_names_are_kept_as_stored(pool, budget):
    names = ["../../etc/passwd", "/abs", "C:\\Windows\\x", "a!b", "50%", "./dot", "cafe\u0301.txt", "\ud55c\uae00.log",
             "a//b", "line\nbreak"]
    # zipfile on Windows writes "\" as "/"; put the backslashes in afterwards, as another tool would store them.
    data = make_zip([(name.replace("\\", "|"), b"x") for name in names]).replace(b"C:|Windows|x", b"C:\\Windows\\x")
    source, members, notices = listing("zip", pool, data, budget)
    assert [m.lineage.removeprefix(PARENT) for m in members] == [
        "!../../etc/passwd", "!/abs", "!C:%5CWindows%5Cx", "!a%21b", "!50%25", "!./dot", "!caf\u00e9.txt",
        "!\ud55c\uae00.log", "!a//b", "!line%0Abreak"]
    assert [m.lineage for m in members] == [ids.member_lineage(PARENT, name) for name in names]
    assert kept(pool) == []  # and no name ever became a path


def test_a_zip_name_without_the_utf8_flag_is_read_as_code_page_437(pool, budget):
    data = make_zip([("resume.txt", b"x")])
    data = data.replace(b"resume.txt", b"r\x82sum\x82.txt")  # both headers; bit 11 is not set for an ASCII name
    assert short(listing("zip", pool, data, budget)[1]) == [("!r\u00e9sum\u00e9.txt", 1, "pending", None)]
    # With bit 11 set the same bytes are not UTF-8: kept as they are, escaped.
    flagged = patched(data, b"PK\x01\x02", 8, b"\x00\x08")
    assert short(listing("zip", pool, flagged, budget)[1]) == [("!r%uDC82sum%uDC82.txt", 1, "pending", None)]


def test_what_this_reader_lists_is_what_zipfile_lists(pool, budget):
    entries = [(f"dir{n % 7}/file{n}.bin", bytes([n % 251]) * (n * 37 % 5000),
                zipfile.ZIP_STORED if n % 3 else zipfile.ZIP_DEFLATED) for n in range(300)]
    data = make_zip(entries)
    source, members, notices = listing("zip", pool, data, budget)
    with zipfile.ZipFile(io.BytesIO(data)) as reference:
        infos = reference.infolist()
        assert [(m.lineage, m.byte_size) for m in members] == [(f"{PARENT}!{i.orig_filename}", i.file_size) for i in infos]
        for member, info in zip(members, infos):
            assert content_of(archive.open_member(source, member, pool, budget)) == reference.read(info)
    assert notices == []


def test_zip64_records_are_read(pool, budget, monkeypatch):
    monkeypatch.setattr(zipfile, "ZIP64_LIMIT", 20)         # sizes above 20 bytes go to the ZIP64 extra field
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 1)  # and more than one entry needs the ZIP64 end record
    data = make_zip([("small", b"abc"), ("large", b"0123456789" * 10, zipfile.ZIP_STORED), ("after", b"z" * 30)])
    monkeypatch.undo()
    assert b"PK\x06\x06" in data and b"PK\x06\x07" in data
    source, members, notices = listing("zip", pool, data, budget)
    assert short(members) == [("!small", 3, "pending", None), ("!large", 100, "pending", None),
                              ("!after", 30, "pending", None)] and notices == []
    assert [content_of(archive.open_member(source, m, pool, budget)) for m in members] == [
        b"abc", b"0123456789" * 10, b"z" * 30]


def test_the_zip64_extra_field_fills_only_the_values_that_overflowed():
    extra = b"\x99\x99\x02\x00zz" + b"\x01\x00\x10\x00" + (5 * 2**32).to_bytes(8, "little") + (7).to_bytes(8, "little")
    mask = 0xFFFFFFFF
    assert archive._zip64(extra, mask, 10, mask) == [5 * 2**32, 10, 7]
    assert archive._zip64(extra, 1, 2, 3) == [1, 2, 3]
    assert archive._zip64(b"", mask, 2, 3) == [mask, 2, 3]
    assert archive._zip64(extra[:14], mask, mask, 3) == [mask, mask, 3]  # cut off: left as it is
    assert archive._zip64(b"\x01\x00", mask, 2, 3) == [mask, 2, 3]


def test_zip_members_that_cannot_be_read_are_listed_as_blocked(pool, budget):
    link = zipfile.ZipInfo("link")
    link.create_system, link.external_attr = 3, (stat.S_IFLNK | 0o777) << 16
    pipe = zipfile.ZipInfo("pipe")
    pipe.create_system, pipe.external_attr = 3, (stat.S_IFIFO | 0o644) << 16
    folder = zipfile.ZipInfo("folder-without-slash")
    folder.create_system, folder.external_attr = 3, (stat.S_IFDIR | 0o755) << 16
    plain = zipfile.ZipInfo("plain")
    plain.create_system, plain.external_attr = 3, (stat.S_IFREG | 0o644) << 16
    dos = zipfile.ZipInfo("dos")
    dos.create_system, dos.external_attr = 0, (stat.S_IFLNK | 0o777) << 16  # not Unix: the bits mean nothing
    data = make_zip([(link, b"/etc/shadow"), (pipe, b""), (folder, b""), (plain, b"p"), (dos, b"d"),
                     ("secret", b"s3cret"), ("packed.bz2", b"b" * 50, zipfile.ZIP_BZIP2), ("twice", b"1"),
                     ("twice", b"22"), ("twi\u0063e", b"333")])
    data = patched(data, b"PK\x01\x02", 8, b"\x01\x00", which=5)  # "secret": encrypted
    source, members, notices = listing("zip", pool, data, budget)
    assert short(members) == [
        ("!link", 11, "blocked", "link_not_followed"), ("!pipe", 0, "blocked", "special_file"),
        ("!plain", 1, "pending", None), ("!dos", 1, "pending", None), ("!secret", 6, "blocked", "encrypted"),
        ("!packed.bz2", 50, "blocked", "unsupported_compression"), ("!twice", 1, "pending", None),
        ("!twice", None, "blocked", "lineage_collision"), ("!twice", None, "blocked", "lineage_collision")]
    assert notices == []
    for member in members:
        if member.state == "blocked":
            with pytest.raises(ValueError):
                archive.open_member(source, member, pool, budget)
    assert content_of(archive.open_member(source, members[6], pool, budget)) == b"1"  # the first of the name


def test_members_without_a_usable_name_are_counted(pool, budget):
    data = make_zip([("ok", b"1"), ("x" * 4096, b"2"), ("y" * 4097, b"3"), ("n", b"4")])
    data = patched(patched(data, b"PK\x01\x02", 28, b"\x00\x00", which=3), b"PK\x01\x02", 46, b"", which=3)
    # the last entry now has a name of length zero (its one name byte reads as the start of the next record)
    source, members, notices = listing("zip", pool, data[:data.rindex(b"PK\x01\x02") + 46] + data[data.rindex(b"PK\x05\x06"):],
                                       budget)
    assert [len(m.lineage) - len(PARENT) - 1 for m in members] == [2, 4096]
    assert Notice("extraction", "degraded", "bad_member_name", "2 members") in notices


@pytest.mark.parametrize("damage, detail", [
    (lambda d: b"this is not a zip at all", "no end record"),
    (lambda d: b"", "no end record"),
    (lambda d: d[:-10], "no end record"),
    (lambda d: patched(d, b"PK\x05\x06", 16, (2**31).to_bytes(4, "little")), "the directory lies outside the file"),
    (lambda d: patched(d, b"PK\x05\x06", 12, (2**31).to_bytes(4, "little")), "the directory lies outside the file"),
])
def test_a_zip_without_a_usable_directory_is_reported(pool, budget, damage, detail):
    data = damage(make_zip([("a", b"1"), ("b", b"2")]))
    source, members, notices = listing("zip", pool, data, budget)
    assert members == [] and notices == [Notice("extraction", "degraded", "damaged_archive", detail)]


def test_a_zip_directory_that_breaks_off_keeps_what_came_before(pool, budget):
    good = make_zip([("a", b"1"), ("b", b"2"), ("c", b"3")])
    broken = patched(good, b"PK\x01\x02", 0, b"XX", which=1)
    source, members, notices = listing("zip", pool, broken, budget)
    assert short(members) == [("!a", 1, "pending", None)]
    assert [(n.reason, n.severity) for n in notices] == [("damaged_archive", "degraded")] and "offset" in notices[0].detail
    # A name length that runs past the end of the file.
    cut = patched(good, b"PK\x01\x02", 28, b"\xff\xff", which=2)
    source, members, notices = listing("zip", pool, cut, budget)
    assert short(members) == [("!a", 1, "pending", None), ("!b", 1, "pending", None)]
    assert [n.reason for n in notices] == ["damaged_archive"] and "cut off" in notices[0].detail


def test_bad_zip64_pointers_are_damage_not_a_crash(pool, budget, monkeypatch):
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 1)
    data = make_zip([("a", b"1"), ("b", b"2")])
    monkeypatch.undo()
    for broken, detail in [(patched(data, b"PK\x06\x07", 8, (2**63).to_bytes(8, "little")), "outside the file"),
                           (patched(data, b"PK\x06\x06", 0, b"XXXX"), "no ZIP64 end record")]:
        source, members, notices = listing("zip", pool, broken, budget)
        assert members == [] and [n.reason for n in notices] == ["damaged_archive"] and detail in notices[0].detail


# --- ZIP: unpacking one member ----------------------------------------------------------------------

def test_a_zip_member_is_unpacked_into_the_spool(pool, budget, monkeypatch):
    monkeypatch.setattr(spool, "MEMORY_MAX", 100)
    big = bytes(range(256)) * 20
    source, members, _ = listing("zip", pool, make_zip([("small", b"hello"), ("big", big),
                                                         ("stored", big, zipfile.ZIP_STORED)]), budget)
    small, large, stored = (archive.open_member(source, member, pool, budget) for member in members)
    assert (small.data, small.sha256, small.path) == (b"hello", hashlib.sha256(b"hello").digest(), None)
    assert large.sha256 == stored.sha256 == hashlib.sha256(big).digest() and content_of(large) == big
    name = hashlib.sha256(big).hexdigest()
    assert kept(pool) == sorted([source.sha256.hex(), name, name + ".1"])  # the archive itself was large too
    assert budget.bytes_left == 10**9 - 5 - 2 * len(big)


def test_a_member_may_be_opened_again(pool, budget):
    source, members, _ = listing("zip", pool, make_zip([("a", b"again")]), budget)
    assert [archive.open_member(source, members[0], pool, budget).data for _ in range(2)] == [b"again", b"again"]


@pytest.mark.parametrize("damage, note", [
    (lambda d: patched(d, b"PK\x03\x04", 30 + 1, b"X"), "checksum"),            # a byte of the stored content
    (lambda d: patched(d, b"PK\x01\x02", 16, b"\x00\x00\x00\x00"), "checksum"),  # the declared CRC
    (lambda d: patched(d, b"PK\x01\x02", 24, (4).to_bytes(4, "little")), "more than the archive declares"),
    (lambda d: patched(d, b"PK\x01\x02", 24, (9).to_bytes(4, "little")), "size or checksum"),
    (lambda d: patched(d, b"PK\x01\x02", 20, (3).to_bytes(4, "little")), "size or checksum"),   # packed size too small
    (lambda d: patched(d, b"PK\x01\x02", 20, (10).to_bytes(4, "little")), "more than the archive declares"),
    (lambda d: patched(patched(d, b"PK\x01\x02", 20, (10**6).to_bytes(4, "little")), b"PK\x01\x02", 24,
                       (10**6).to_bytes(4, "little")), "ends early"),
    (lambda d: patched(d, b"PK\x01\x02", 42, (10**6).to_bytes(4, "little")), "outside the archive"),
    (lambda d: patched(d, b"PK\x01\x02", 42, (2).to_bytes(4, "little")), "no member header"),
])
def test_a_stored_member_that_is_not_what_the_directory_says_is_blocked(pool, budget, damage, note):
    data = damage(make_zip([("a", b"stored", zipfile.ZIP_STORED)]))
    source, members, _ = listing("zip", pool, data, budget)
    error = blocked(archive.open_member, source, members[0], pool, budget)
    assert error.reason == "unreadable" and note in error.note
    assert budget.bytes_left == 10**9 and kept(pool) == []


def test_deflate_data_that_is_broken_or_lies_is_blocked(pool, budget):
    content = os.urandom(3000)
    good = make_zip([("a", content)])
    source, members, _ = listing("zip", pool, patched(good, b"PK\x03\x04", 31, b"\xff\xff\xff\xff\xff"), budget)
    assert blocked(archive.open_member, source, members[0], pool, budget).reason == "unreadable"
    # Cut the packed data short: the stream never reaches its end.
    packed = int.from_bytes(good[good.index(b"PK\x01\x02") + 20:][:4], "little")
    cut = patched(good, b"PK\x01\x02", 20, (packed - 50).to_bytes(4, "little"))
    source, members, _ = listing("zip", pool, cut, budget)
    assert "size or checksum" in blocked(archive.open_member, source, members[0], pool, budget).note


def test_a_deflate_member_much_larger_than_declared_stops_at_the_declared_size(pool, budget, monkeypatch):
    monkeypatch.setattr(archive, "CHUNK", 64)
    bomb = make_zip([("a", bytes(10**6))])
    lying = patched(bomb, b"PK\x01\x02", 24, (100).to_bytes(4, "little"))
    source, members, _ = listing("zip", pool, lying, budget)
    produced = []
    real = zlib.crc32
    monkeypatch.setattr(zlib, "crc32", lambda data, value=0: produced.append(len(data)) or real(data, value))
    assert "more than" in blocked(archive.open_member, source, members[0], pool, budget).note
    assert sum(produced) <= 200  # not a megabyte


def test_deflate_output_arrives_in_bounded_pieces(pool, budget, monkeypatch):
    monkeypatch.setattr(archive, "CHUNK", 64)
    content = bytes(5000) + os.urandom(500) + bytes(5000)
    source, members, _ = listing("zip", pool, make_zip([("a", content)]), budget)
    pieces = []
    real = pool.stream
    monkeypatch.setattr(pool, "stream", lambda chunks, **kw: real((pieces.append(len(c)) or c for c in chunks), **kw))
    assert archive.open_member(source, members[0], pool, budget).sha256 == hashlib.sha256(content).digest()
    assert max(pieces) <= 64 and len(pieces) > 100


# --- limits -----------------------------------------------------------------------------------------

def test_one_member_larger_than_its_limit_is_blocked_and_the_rest_goes_on(pool):
    budget = Budget(Limits(total_bytes=1000, member_bytes=5))
    source, members, _ = listing("zip", pool, make_zip([("a", b"12345"), ("big", b"123456"), ("c", b"1")]), budget)
    assert archive.open_member(source, members[0], pool, budget).size == 5
    error = blocked(archive.open_member, source, members[1], pool, budget)
    assert error.reason == "archive_budget" and not budget.exhausted
    assert archive.open_member(source, members[2], pool, budget).size == 1 and budget.bytes_left == 994


def test_when_the_total_is_used_up_every_later_member_is_blocked(pool):
    budget = Budget(Limits(total_bytes=8))
    source, members, _ = listing("zip", pool, make_zip([("a", b"12345"), ("b", b"12345"), ("c", b"1"), ("d", b"")]),
                                 budget)
    assert archive.open_member(source, members[0], pool, budget).size == 5
    for member in members[1:]:  # "c" would fit, but which members get in must not depend on their order of sizes
        assert blocked(archive.open_member, source, member, pool, budget).reason == "archive_budget"
    assert budget.exhausted and budget.bytes_left == 3


def test_limits_count_bytes_that_come_out_not_bytes_declared(pool):
    budget = Budget(Limits(total_bytes=1000, member_bytes=10))
    assert blocked(budget.spool, pool, iter([b"123456", b"789012"]), 4).reason == "archive_budget"
    assert not budget.exhausted and budget.bytes_left == 1000 and kept(pool) == []
    budget = Budget(Limits(total_bytes=10))
    assert blocked(budget.spool, pool, iter([b"123456", b"789012"]), 4).reason == "archive_budget"
    assert budget.exhausted
    assert blocked(budget.spool, pool, iter([b""]), 0).reason == "archive_budget"
    budget = Budget(Limits(total_bytes=10, member_bytes=10))  # both limits at once: the member's
    assert blocked(budget.spool, pool, iter([b"12345678901"]), 4).reason == "archive_budget" and not budget.exhausted
    assert budget.spool(pool, iter([b"1234567890"]), 10).size == 10 and budget.bytes_left == 0
    assert blocked(budget.spool, pool, iter([b"1"]), 1).reason == "archive_budget" and budget.exhausted


def test_a_block_for_another_reason_does_not_use_up_the_budget(pool):
    budget = Budget(Limits(total_bytes=10))

    def broken():
        yield b"123"
        raise Blocked("unreadable", "bad checksum")

    assert blocked(budget.spool, pool, broken(), 3).reason == "unreadable"
    assert not budget.exhausted and budget.bytes_left == 10


def test_the_listing_stops_at_the_member_limit(pool):
    budget = Budget(Limits(total_bytes=1000, members=3))
    data = make_zip([("a", b"1"), ("dir/", b""), ("b", b"2"), ("c", b"3"), ("d", b"4")])
    source, members, notices = listing("zip", pool, data, budget)
    assert [m.lineage[-1] for m in members] == ["a", "b"]  # the folder entry counted too
    assert notices == [Notice("archive_budget", "blocking", "member_limit", "limit 3")]
    # The limit is the import's: the next archive of the same import lists nothing.
    source, members, notices = listing("zip", pool, data, budget)
    assert members == [] and [n.reason for n in notices] == ["member_limit"]
    tar = make_tar([("a", b"1")])
    assert [n.reason for n in listing("tar", pool, tar, budget)[2]] == ["member_limit"]


def test_a_high_ratio_is_reported_and_not_blocked(pool, budget):
    data = make_zip([("zeros", bytes(2**20)), ("more", bytes(2**20))])
    source, members, notices = listing("zip", pool, data, budget)
    assert len(data) * 200 < 2 * 2**20
    assert notices == [Notice("archive_budget", "info", "high_ratio", f"{2 * 2**20} bytes from {len(data)}")]
    assert archive.open_member(source, members[0], pool, budget).size == 2**20
    plain = make_zip([("text", b"some text that does not repeat itself very much")])
    assert listing("zip", pool, plain, budget)[2] == []
    tar = make_tar([("zeros", bytes(2**21))], "w:gz")
    assert [(n.reason, n.severity) for n in listing("tar", pool, tar, budget)[2]] == [("high_ratio", "info")]


def test_the_ratio_notice_is_strictly_above_the_limit(pool):
    data = make_zip([("a", bytes(1000), zipfile.ZIP_STORED)])
    for ratio, noticed in [(0, True), (1, False)]:
        budget = Budget(Limits(total_bytes=10**6, ratio=ratio))
        assert bool(listing("zip", pool, data, budget)[2]) is noticed
    nothing = make_zip([("empty", b"")])  # 0 bytes from an archive is not "more than" 0 times its size
    assert listing("zip", pool, nothing, Budget(Limits(total_bytes=10**6, ratio=0)))[2] == []


@pytest.mark.parametrize("levels, opened", [(0, True), (3, True), (4, False), (7, False)])
def test_archives_nested_deeper_than_the_limit_are_not_opened(pool, budget, levels, opened):
    lineage = "root:kape/a.zip" + "!inner.zip" * levels
    source = pool.stream([make_zip([("a%21b", b"1")])])
    if opened:
        found = list(archive.members("zip", source, lineage, pool, budget))
        assert [m.lineage for m in found] == [lineage + "!a%2521b"]
    else:
        error = blocked(archive.members, "zip", source, lineage, pool, budget)  # at the call, not at the first member
        assert error.reason == "archive_budget" and "nested" in error.note


def test_an_escaped_exclamation_mark_is_not_a_level(pool, budget):
    lineage = ids.canonical_lineage("kape", "a!b!c!d!e.zip")
    assert lineage.count("!") == 0
    assert len(list(archive.members("zip", pool.stream([make_zip([("x", b"1")])]), lineage, pool, budget))) == 1


def test_an_unknown_kind_is_a_bug(pool, budget):
    with pytest.raises(ValueError):
        archive.members("rar", pool.stream([b""]), PARENT, pool, budget)


# --- tar --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_tar_members_are_spooled_as_they_pass(pool, budget, mode, monkeypatch):
    monkeypatch.setattr(spool, "MEMORY_MAX", 3000)
    big = os.urandom(5000)
    data = make_tar([(typed("var/log", tarfile.DIRTYPE), None), ("var/log/auth.log", b"sshd\n"), ("var/log/big", big),
                     ("empty", b"")], mode)
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [("!var/log/auth.log", 5, "pending", None), ("!var/log/big", 5000, "pending", None),
                              ("!empty", 0, "pending", None)] and notices == []
    assert [m.spooled.sha256 for m in members] == [hashlib.sha256(c).digest() for c in (b"sshd\n", big, b"")]
    assert members[0].spooled.data == b"sshd\n" and content_of(members[1].spooled) == big
    assert members[1].spooled.path is not None and all(m.where is None for m in members)
    assert budget.bytes_left == 10**9 - 5005 and budget.members_left == 1_000_000 - 4


def test_tar_names_are_kept_as_stored(pool, budget):
    long_name = "deep/" * 40 + "file.log"  # needs a pax or GNU long-name record
    names = ["./etc/passwd", "../../x", "/abs", "a!b", "cafe\u0301", "\ud55c\uae00", long_name]
    for fmt in (tarfile.PAX_FORMAT, tarfile.GNU_FORMAT):
        source, members, notices = listing("tar", pool, make_tar([(n, b"x") for n in names], format=fmt), budget)
        assert [m.lineage for m in members] == [ids.member_lineage(PARENT, n) for n in names] and notices == []
    assert members[0].lineage == PARENT + "!./etc/passwd" and members[4].lineage == PARENT + "!caf\u00e9"


def test_tar_name_bytes_that_are_not_utf8_are_kept_escaped(pool, budget):
    data = make_tar([("caf\u00e9.log", b"x")], format=tarfile.USTAR_FORMAT, encoding="latin-1")
    assert short(listing("tar", pool, data, budget)[1]) == [("!caf%uDCE9.log", 1, "pending", None)]


def test_tar_members_that_are_not_files_are_blocked(pool, budget):
    data = make_tar([("real", b"content"), (typed("soft", tarfile.SYMTYPE, "/etc/shadow"), None),
                     (typed("hard", tarfile.LNKTYPE, "real"), None), (typed("pipe", tarfile.FIFOTYPE), None),
                     (typed("dev", tarfile.CHRTYPE), None), ("real", b"second"), ("after", b"a")])
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [
        ("!real", 7, "pending", None), ("!soft", None, "blocked", "link_not_followed"),
        ("!hard", None, "blocked", "link_not_followed"), ("!pipe", None, "blocked", "special_file"),
        ("!dev", None, "blocked", "special_file"), ("!real", None, "blocked", "lineage_collision"),
        ("!after", 1, "pending", None)]
    assert notices == [] and [m.spooled is not None for m in members] == [True, False, False, False, False, False, True]
    assert members[0].spooled.data == b"content"


def test_tar_members_without_a_usable_name_are_counted(pool, budget):
    data = make_tar([("ok", b"1"), ("x" * 4097, b"2"), ("last", b"3")])
    source, members, notices = listing("tar", pool, data, budget)
    assert [m.lineage[-2:] for m in members] == ["ok", "st"]
    assert notices == [Notice("extraction", "degraded", "bad_member_name", "1 members")]


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_a_tar_cut_inside_a_member_blocks_that_member(pool, budget, mode):
    data = make_tar([("first", b"1" * 600), ("second", os.urandom(3000)), ("third", b"3")], mode)
    cut = data[:len(data) * 2 // 3] if mode == "w:gz" else data[:1024 + 512 + 1000]
    source, members, notices = listing("tar", pool, cut, budget)
    assert short(members) == [("!first", 600, "pending", None), ("!second", 3000, "blocked", "unreadable")]
    assert [n.reason for n in notices] in (["damaged_archive"], ["truncated"])
    assert notices[0].severity == "degraded" and budget.bytes_left == 10**9 - 600
    assert kept(pool) == []


def test_a_tar_that_just_stops_is_reported_as_truncated(pool, budget):
    data = make_tar([("first", b"1" * 600), ("second", b"2" * 100)])
    whole = listing("tar", pool, data, budget)
    assert len(whole[1]) == 2 and whole[2] == []
    cut = data[:512 + 1024 + 512 + 512]  # ends exactly after the second member: no end marker
    source, members, notices = listing("tar", pool, cut, budget)
    truncated = [Notice("extraction", "degraded", "truncated", "no end-of-archive marker")]
    assert len(members) == 2 and notices == truncated
    assert listing("tar", pool, cut + bytes(512), budget)[2] == []  # one block of zeros is the marker
    source, members, notices = listing("tar", pool, cut + bytes(100), budget)  # cut inside the next header
    assert len(members) == 2 and notices == truncated
    gz = make_tar([("first", b"1" * 600), ("second", b"2" * 100)], "w:gz")
    assert listing("tar", pool, gz, budget)[2] == []


def test_a_tar_header_that_is_not_one_ends_the_pass_with_a_notice(pool, budget):
    data = make_tar([("first", b"1" * 600), ("second", b"2" * 100), ("third", b"3")])
    broken = data[:1536] + b"\xff" * 512 + data[2048:]  # the header of "second"
    source, members, notices = listing("tar", pool, broken, budget)
    assert short(members) == [("!first", 600, "pending", None)]
    assert notices == [Notice("extraction", "degraded", "damaged_archive", "not a header at offset 1536")]


def test_a_declared_size_that_is_no_size_is_blocked_before_it_reaches_the_ledger(pool, budget, monkeypatch):
    monkeypatch.setattr(zipfile, "ZIP64_LIMIT", 20)
    data = make_zip([("large", b"0123456789" * 10, zipfile.ZIP_STORED), ("large", b"x"), ("ok", b"1")])
    monkeypatch.undo()
    at = data.index(b"PK\x01\x02")
    extra_at = data.index(b"\x01\x00", at + 46 + 5)  # the ZIP64 extra field of the first entry: its unpacked size
    data = data[:extra_at + 4] + (2**63).to_bytes(8, "little") + data[extra_at + 12:]
    source, members, notices = listing("zip", pool, data, budget)
    assert short(members) == [("!large", None, "blocked", "unreadable"), ("!large", None, "blocked", "lineage_collision"),
                              ("!ok", 1, "pending", None)]
    huge = tarfile.TarInfo("huge")
    huge.size = 2**63  # GNU tar writes sizes this large in base 256
    header = huge.tobuf(tarfile.GNU_FORMAT)
    source, members, notices = listing("tar", pool, make_tar([("ok", b"1")])[:1024] + header + bytes(2048), budget)
    assert short(members) == [("!ok", 1, "pending", None), ("!huge", None, "blocked", "unreadable")]
    assert [n.reason for n in notices] == ["damaged_archive"]  # and there is no way past such a member


@pytest.mark.parametrize("data", [b"", b"not a tar at all " * 100, b"\x1f\x8b\x08 not really gzip" * 50, bytes(100)])
def test_something_that_is_not_a_tar_is_reported(pool, budget, data):
    source, members, notices = listing("tar", pool, data, budget)
    assert members == [] and [(n.kind, n.severity, n.reason) for n in notices] == [
        ("extraction", "degraded", "damaged_archive")]


def test_an_empty_tar_has_no_members_and_nothing_to_report(pool, budget):
    assert listing("tar", pool, make_tar([]), budget)[1:] == ([], [])
    assert listing("tar", pool, make_tar([], "w:gz"), budget)[1:] == ([], [])


def bomb_header(kind: bytes, size: int) -> bytes:
    info = tarfile.TarInfo("././@LongLink")
    info.type, info.size = kind, size
    return info.tobuf(tarfile.GNU_FORMAT)


@pytest.mark.parametrize("kind", [tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
                                  tarfile.SOLARIS_XHDTYPE])
def test_a_metadata_record_of_absurd_size_is_not_read_into_memory(pool, budget, kind, monkeypatch):
    good = make_tar([("first", b"1")])[:1024]
    data = good + bomb_header(kind, 2**20 + 1) + bytes(2**20 + 2048)
    reads = []
    real = tarfile._Stream.read
    monkeypatch.setattr(tarfile._Stream, "read", lambda self, size: reads.append(size) or real(self, size))
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [("!first", 1, "pending", None)]
    assert [n.reason for n in notices] == ["damaged_archive"] and "metadata record" in notices[0].detail
    assert max(reads) <= 2**20
    # As the very first record too, where tarfile reads it while opening.
    source, members, notices = listing("tar", pool, data[1024:], budget)
    assert members == [] and [n.reason for n in notices] == ["damaged_archive"]


def test_a_metadata_record_of_negative_size_is_not_taken_off_the_count(pool, budget):
    data = make_tar([("first", b"1")])[:1024] + bomb_header(tarfile.XHDTYPE, -512) + bytes(4096)
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [("!first", 1, "pending", None)]
    assert [n.reason for n in notices] == ["damaged_archive"] and "metadata record of -512 bytes" in notices[0].detail


def test_a_metadata_record_at_the_cap_is_read(pool, budget, monkeypatch):
    monkeypatch.setattr(archive, "HEADER_MAX", 2048)
    monkeypatch.setattr(archive, "NAME_MAX", 10**6)
    fits, too_long = "n" * 1535, "n" * 1536  # counted: the 512-byte header, the name and a terminating NUL
    data = make_tar([(fits, b"1")], format=tarfile.GNU_FORMAT)
    assert len(listing("tar", pool, data, budget)[1]) == 1
    data = make_tar([(too_long, b"1")], format=tarfile.GNU_FORMAT)
    assert [n.reason for n in listing("tar", pool, data, budget)[2]] == ["damaged_archive"]


def meta(kind: bytes, size: int = 200, tag: str = "") -> tuple[tarfile.TarInfo, bytes]:
    """A metadata record of ``size`` bytes: a long name, or one pax record ("<length> <key>=<value>\\n")."""
    header = tarfile.TarInfo("meta")
    header.type = kind
    if not size:
        return header, b""
    if kind == tarfile.GNUTYPE_LONGNAME:
        return header, b"n" * (size - 1) + b"\0"
    start = f"{size} comment={tag}"
    return header, (start + "x" * (size - len(start) - 1) + "\n").encode()


def test_global_pax_headers_add_up_to_the_cap(pool, budget, monkeypatch):
    monkeypatch.setattr(archive, "HEADER_MAX", 1000)
    entries = []
    for n in range(6):
        entries += [meta(tarfile.XGLTYPE, 200, f"{n:03}"), (f"file{n}", b"x")]
    for count, complete in [(5, True), (6, False)]:  # 512-byte padded records are counted by their declared size
        data = make_tar(entries[:count * 2], format=tarfile.USTAR_FORMAT)
        source, members, notices = listing("tar", pool, data, Budget(Limits(total_bytes=1000)))
        sizes = sum(len(body) for _, body in entries[:count * 2:2])
        assert (sizes <= 1000) is complete
        assert (notices == []) is complete and (len(members) == count) is complete


@pytest.mark.parametrize("kind", [tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE])
def test_a_pax_header_counts_with_the_global_headers_it_gets_a_copy_of(pool, budget, kind, monkeypatch):
    # tarfile copies what the global headers said into every extended header, and holds the copies of a row.
    monkeypatch.setattr(archive, "HEADER_MAX", 2000)
    start = [meta(tarfile.XGLTYPE), ("first", b"1")]
    for count, complete in [(2, True), (3, False)]:  # 512 + 0 + 200 each
        data = make_tar(start + [meta(kind, 0)] * count + [("file", b"x")], format=tarfile.USTAR_FORMAT)
        source, members, notices = listing("tar", pool, data, budget)
        assert (len(members), [n.reason for n in notices]) == ((2, []) if complete else (1, ["damaged_archive"]))
    # A long name copies nothing.
    data = make_tar(start + [meta(tarfile.GNUTYPE_LONGNAME, 2)] * 3 + [("file", b"x")], format=tarfile.USTAR_FORMAT)
    assert [len(part) for part in listing("tar", pool, data, budget)[1:]] == [2, 0]
    monkeypatch.undo()  # with the real cap: global headers of almost 1 MiB leave room for one empty header, not two
    start = [meta(tarfile.XGLTYPE, 2**20 - 600), ("first", b"1")]
    for count, complete in [(1, True), (2, False)]:
        data = make_tar(start + [meta(kind, 0)] * count + [("file", b"x")], format=tarfile.USTAR_FORMAT)
        source, members, notices = listing("tar", pool, data, budget)
        assert (len(members), [n.reason for n in notices]) == ((2, []) if complete else (1, ["damaged_archive"]))


@pytest.mark.parametrize("kind", [tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.SOLARIS_XHDTYPE])
def test_metadata_records_in_a_row_are_capped_together(pool, budget, kind, monkeypatch):
    # tarfile holds each record while it reads the next, up to the member they belong to.
    data = make_tar([("first", b"1"), meta(kind), meta(tarfile.XHDTYPE), ("file", b"x"), meta(kind), ("last", b"x")],
                    format=tarfile.USTAR_FORMAT)
    for cap, complete in [(2 * (512 + 200), True), (2 * (512 + 200) - 1, False)]:
        monkeypatch.setattr(archive, "HEADER_MAX", cap)
        source, members, notices = listing("tar", pool, data, budget)
        assert len(members) == (3 if complete else 1)  # after a member the count starts again
        assert [n.reason for n in notices] == ([] if complete else ["damaged_archive"])
    assert "1424 with those before it" in notices[0].detail


def test_a_row_of_empty_metadata_records_is_capped_too(pool, budget, monkeypatch):
    monkeypatch.setattr(archive, "HEADER_MAX", 4 * 512)
    for count, complete in [(4, True), (5, False)]:
        data = make_tar([meta(tarfile.XHDTYPE, 0)] * count + [("file", b"x")], format=tarfile.USTAR_FORMAT)
        source, members, notices = listing("tar", pool, data, budget)
        assert (len(members), [n.reason for n in notices]) == ((1, []) if complete else (0, ["damaged_archive"]))


def test_the_default_cap_stops_a_long_row_of_large_records(pool, budget):
    # 30 pax headers of 512 KiB each in front of one file: tarfile alone would hold all 15 MiB at once.
    data = make_tar([meta(tarfile.XHDTYPE, 2**19, f"{n}") for n in range(30)] + [("file", b"x")], "w:gz",
                    format=tarfile.USTAR_FORMAT)
    source, members, notices = listing("tar", pool, data, budget)
    assert members == [] and [n.reason for n in notices] == ["damaged_archive"]


def old_sparse(name: str, data: bytes, real: int, map_blocks: int, endless: bool = False) -> bytes:
    """An old GNU sparse member (type S). The first pieces of its map are in the header, the rest in
    ``map_blocks`` further blocks, each of which says whether one more follows (``endless``: the last too)."""
    info = tarfile.TarInfo(name)
    info.type, info.size = tarfile.GNUTYPE_SPARSE, len(data)
    block = bytearray(info.tobuf(tarfile.GNU_FORMAT))
    block[386:410] = b"%011o\0%011o\0" % (0, len(data))  # one piece: all the stored data, at offset 0
    block[482] = 1 if map_blocks else 0
    block[483:495] = b"%011o\0" % real
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    more = b"".join(bytes(504) + bytes([endless or n < map_blocks - 1]) + bytes(7) for n in range(map_blocks))
    return bytes(block) + more + data.ljust(-(-len(data) // 512) * 512, b"\0")


def test_the_map_of_an_old_sparse_member_does_not_go_on_forever(pool, budget, monkeypatch):
    monkeypatch.setattr(archive, "HEADER_MAX", 2 * 512)
    after = make_tar([("after", b"a")])
    for blocks in (0, 2):
        source, members, notices = listing("tar", pool, old_sparse("img", b"head", 40, blocks) + after, budget)
        assert short(members) == [("!img", 40, "pending", None), ("!after", 1, "pending", None)] and notices == []
        assert members[0].spooled.data == b"head" + bytes(36)
    source, members, notices = listing("tar", pool, old_sparse("img", b"head", 40, 3) + after, budget)
    assert members == [] and [n.reason for n in notices] == ["damaged_archive"] and "sparse map" in notices[0].detail
    # With the real cap: map blocks without end, each saying that one more follows.
    monkeypatch.undo()
    data = make_tar([("first", b"1")])[:1024] + old_sparse("img", b"", 40, 3000, endless=True)
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [("!first", 1, "pending", None)] and [n.reason for n in notices] == ["damaged_archive"]


@pytest.mark.parametrize("kind", ["tar", "zip"])
def test_telling_names_apart_does_not_keep_the_names(pool, budget, kind):
    # A million names of 4096 characters is what the limits allow; what is kept per name must not be the name.
    names = [f"{n:03}" + "가" * 4093 for n in range(300)]
    if kind == "tar":  # not compressed: tarfile would unpack all of a small .gz at once and hide what is measured
        data = make_tar([(name, b"") for name in names], format=tarfile.GNU_FORMAT)
    else:
        data = make_zip([(name, b"") for name in names])
    found = archive.members(kind, pool.stream([data]), PARENT, pool, budget)
    tracemalloc.start()
    try:
        assert next(found).state == "pending"  # the pass is open now: its buffers are not what is measured
        before = tracemalloc.get_traced_memory()[0]
        assert sum(isinstance(item, Member) for item in itertools.islice(found, 298)) == 298
        grown = tracemalloc.get_traced_memory()[0] - before  # the listing is not over: one member is left
    finally:
        tracemalloc.stop()
    assert grown < 300_000  # the 298 lineages themselves are 2.4 MB
    assert [item.lineage for item in found] == [ids.member_lineage(PARENT, names[-1])]


def test_tar_limits_block_members_without_stopping_the_pass(pool):
    budget = Budget(Limits(total_bytes=20, member_bytes=8))
    data = make_tar([("a", b"12345"), ("big", b"123456789"), ("b", b"12345678"), ("c", b"12345678"), ("d", b"1"),
                     (typed("link", tarfile.SYMTYPE, "a"), None)])
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [
        ("!a", 5, "pending", None), ("!big", 9, "blocked", "archive_budget"), ("!b", 8, "pending", None),
        ("!c", 8, "blocked", "archive_budget"),   # 7 bytes were left
        ("!d", 1, "blocked", "archive_budget"),   # and after that nothing gets in, whatever its size
        ("!link", None, "blocked", "link_not_followed")]
    assert notices == [] and budget.exhausted and budget.bytes_left == 7
    assert [m.spooled is not None for m in members] == [True, False, True, False, False, False]


def test_a_tar_member_blocked_by_a_limit_is_not_read(pool, monkeypatch):
    budget = Budget(Limits(total_bytes=10**6, member_bytes=100))
    data = make_tar([("big", bytes(50_000)), ("after", b"a")])
    taken = []
    real = pool.stream
    monkeypatch.setattr(pool, "stream", lambda chunks, **kw: taken.append(1) or real(chunks, **kw))
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [("!big", 50_000, "blocked", "archive_budget"), ("!after", 1, "pending", None)]
    assert len(taken) == 2  # the archive itself (by the test) and "after"
    del taken[:]
    budget = Budget(Limits(total_bytes=100))  # the same when it is the total that the member does not fit into
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [("!big", 50_000, "blocked", "archive_budget"), ("!after", 1, "blocked", "archive_budget")]
    assert len(taken) == 1 and budget.bytes_left == 100


def test_a_sparse_member_is_limited_by_what_it_expands_to(pool):
    # GNU sparse: 512 bytes of data that stand for a file of 2**40 bytes of holes.
    info = tarfile.TarInfo("sparse.img")
    info.size = 512
    info.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.name": "sparse.img",
                        "GNU.sparse.realsize": str(2**40)}
    sparse_map = b"1\n" + str(2**40 - 16).encode() + b"\n16\n"
    body = sparse_map.ljust(512, b"\0") + b"tail of the file".ljust(512, b"\0")
    info.size = len(body)
    data = make_tar([(info, body), ("after", b"a")], format=tarfile.PAX_FORMAT)
    budget = Budget(Limits(total_bytes=10**6, member_bytes=10**5))
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [("!sparse.img", 2**40, "blocked", "archive_budget"), ("!after", 1, "pending", None)]
    assert kept(pool) == []


def sparse_10(name: str, sparse_map: bytes, data: bytes = b"") -> tuple[tarfile.TarInfo, bytes]:
    """A GNU sparse 1.0 member: its map (a count, then offset and size per piece) stands in front of its data."""
    info = tarfile.TarInfo(name)
    info.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.name": name,
                        "GNU.sparse.realsize": "32"}
    return info, sparse_map.ljust(-(-len(sparse_map) // 512) * 512, b"\0") + data


def test_a_sparse_map_of_absurd_length_is_not_read_into_memory(pool, budget, monkeypatch):
    monkeypatch.setattr(archive, "HEADER_MAX", 2048)
    honest = make_tar([sparse_10("img", b"1\n16\n16\n", b"tail of the file".ljust(512, b"\0")), ("after", b"a")],
                      format=tarfile.PAX_FORMAT)
    source, members, notices = listing("tar", pool, honest, budget)
    assert short(members) == [("!img", 32, "pending", None), ("!after", 1, "pending", None)] and notices == []
    assert members[0].spooled.data == bytes(16) + b"tail of the file"
    bomb = make_tar([("first", b"1"), sparse_10("img", b"100000000\n" + b"0\n" * 4000), ("after", b"a")],
                    format=tarfile.PAX_FORMAT)
    source, members, notices = listing("tar", pool, bomb, budget)
    assert short(members) == [("!first", 1, "pending", None)]
    assert [n.reason for n in notices] == ["damaged_archive"] and "sparse map" in notices[0].detail


def test_whatever_tarfile_raises_on_a_crafted_header_is_damage(pool, budget):
    data = make_tar([("first", b"1"), sparse_10("img", b"not a number\n"), ("after", b"a")], format=tarfile.PAX_FORMAT)
    with pytest.raises(ValueError):  # what tarfile itself does with it
        with tarfile.open(fileobj=io.BytesIO(data)) as reference:
            reference.getmembers()
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [("!first", 1, "pending", None)]
    assert [(n.reason, n.severity) for n in notices] == [("damaged_archive", "degraded")]
    source, members, notices = listing("tar", pool, data[1024:], budget)  # and as the first member
    assert members == [] and [n.reason for n in notices] == ["damaged_archive"]


def test_whatever_tarfile_raises_inside_a_member_blocks_that_member(pool, budget, monkeypatch):
    data = make_tar([("first", b"1"), ("second", b"2")])
    real = tarfile.TarFile.extractfile

    def extractfile(self, member):
        if member.name == "first":
            raise ValueError("a crafted sparse map")
        return real(self, member)

    monkeypatch.setattr(tarfile.TarFile, "extractfile", extractfile)
    source, members, notices = listing("tar", pool, data, budget)
    assert short(members) == [("!first", 1, "blocked", "unreadable"), ("!second", 1, "pending", None)]
    assert notices == [] and budget.bytes_left == 10**9 - 1


def test_a_failing_spool_volume_ends_the_pass_with_its_own_error(pool, budget, monkeypatch):
    data = make_tar([("a", b"1"), ("b", b"2")])
    source = pool.stream([data])

    def full(chunks, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(pool, "stream", full)
    with pytest.raises(OSError) as caught:
        list(archive.members("tar", source, PARENT, pool, budget))
    assert caught.value.errno == 28


def test_a_pass_that_is_abandoned_closes_the_archive(pool, budget, monkeypatch):
    monkeypatch.setattr(spool, "MEMORY_MAX", 10)
    source = pool.stream([make_tar([("a", b"1"), ("b", b"2")])])
    walk = archive.members("tar", source, PARENT, pool, budget)
    assert next(walk).lineage.endswith("!a")
    walk.close()
    source.discard()  # on Windows a file that is still open cannot be removed
    assert kept(pool) == []


# --- the ledger -------------------------------------------------------------------------------------

def test_members_go_into_the_ledger_under_their_archive(pool, budget, case, tmp_path):
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "collection.zip").write_bytes(make_zip([("a", b"1"), ("b", b"22")]))
    with closing(connect.open_evidence(case, "engine")) as conn:
        root = roots.register_root(conn, case, tmp_path / "evidence", "kape", source_class="query_export",
                                   approval_uid="apr_1")
        parent = discover.discover(conn, root)[0]
        source = pool.file(root, parent.entry.os_path)
        found = [m for m in archive.members("zip", source, parent.entry.lineage, pool, budget)]
        found.append(Member(PARENT + "!locked", 9, "blocked", "encrypted"))
        recorded = discover.record(conn, root, found, parent_stream_id=parent.stream_id)
        rows = conn.execute("select stream_id, parent_stream_id, lineage, byte_size, origin, state, state_reason "
                            "from streams order by stream_id").fetchall()
        assert rows == [
            (parent.stream_id, None, PARENT, parent.entry.byte_size, "query_export", "pending", None),
            (recorded[0].stream_id, parent.stream_id, PARENT + "!a", 1, "query_export", "pending", None),
            (recorded[1].stream_id, parent.stream_id, PARENT + "!b", 2, "query_export", "pending", None),
            (recorded[2].stream_id, parent.stream_id, PARENT + "!locked", 9, "query_export", "blocked", "encrypted")]
        assert [d.added for d in recorded] == [True, True, True] and recorded[0].entry is found[0]
        again = discover.record(conn, root, found, parent_stream_id=parent.stream_id)
        assert [(d.stream_id, d.added) for d in again] == [(d.stream_id, False) for d in recorded]
        assert conn.execute("select count(*) from streams").fetchone() == (4,)


# --- a file gzip compressed on its own ---------------------------------------------------------------

GZ = "root:kape/var/log/auth.log.2.gz"


def test_a_gzip_file_is_an_archive_of_one_member_named_without_gz(pool, budget):
    # two gzip members back to back (cat a.gz b.gz) are one file, as gzip -d has it
    data = gzip.compress(b"Nov 21 09:00:00 web01 sshd[1]: a\n") + gzip.compress(b"Nov 21 09:00:01 web01 sshd[2]: b\n")
    _, members, notices = listing(archive.GZIP, pool, data, budget, lineage=GZ)
    (member,) = members
    assert (member.lineage, member.state, notices) == (GZ + "!auth.log.2", "pending", [])
    assert content_of(member.spooled) == b"Nov 21 09:00:00 web01 sshd[1]: a\nNov 21 09:00:01 web01 sshd[2]: b\n"
    assert member.byte_size == len(content_of(member.spooled))


def test_a_name_the_lineage_spells_escaped_is_given_back_as_it_was(pool, budget):
    _, (member,), _ = listing(archive.GZIP, pool, gzip.compress(b"x\n"), budget, lineage="root:kape/a%21b.json.gz")
    assert member.lineage == ids.member_lineage("root:kape/a%21b.json.gz", "a!b.json")


@pytest.mark.parametrize("cut", [6, 30])
def test_gzip_data_cut_short_or_broken_is_a_blocked_member(pool, budget, cut):
    data = gzip.compress(b"line\n" * 200)
    _, (member,), _ = listing(archive.GZIP, pool, data[:-cut], budget, lineage=GZ)
    assert (member.state, member.reason, member.spooled) == ("blocked", discover.UNREADABLE, None)


def test_a_gzip_member_over_its_limit_is_blocked_and_a_high_ratio_is_told(pool):
    data = gzip.compress(bytes(50_000))
    _, (member,), _ = listing(archive.GZIP, pool, data, Budget(Limits(total_bytes=10**9, member_bytes=1000)), lineage=GZ)
    assert (member.state, member.reason) == ("blocked", "archive_budget")
    _, (whole,), notices = listing(archive.GZIP, pool, data, Budget(Limits(total_bytes=10**9, ratio=10)), lineage=GZ)
    assert whole.state == "pending" and [n.reason for n in notices] == [archive.HIGH_RATIO]
