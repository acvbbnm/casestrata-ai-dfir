"""Deterministic identifiers and citation keys (docs/spec/05_DESIGN_SPEC.md 4.1)."""
from __future__ import annotations

import hashlib
import inspect
from pathlib import PurePosixPath, PureWindowsPath

import pytest

from casestrata.core import ids
from casestrata.core.errors import CaseStrataError

CASE = "case-0001"
SHA = bytes(range(32))
LINEAGE = "root:kape_ws01/C/Windows/System32/winevt/Logs/Security.evtx"

# Frozen outputs. A change here means every citation ever written stops resolving.
GOLDEN_STREAM = "e33f7e1744c76bf4e5ca82e8d79eda9b732eec559dd71d15d67ac33feb5c66fa"
GOLDEN_EVENT = "34aa6ec4e1188f15e4394b6de1910b3c"
GOLDEN_FS = "0e17f89431f75b4b19bddf6b9abe9a84"
GOLDEN_USN = "1f770d5e089bd04c018860edf0f7e7b6"


def field(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def by_hand(*materials: bytes) -> bytes:
    """The byte format written out without the module under test."""
    return hashlib.sha256(b"".join(field(m) for m in materials)).digest()


@pytest.fixture
def stream() -> bytes:
    return ids.stream_uid(CASE, LINEAGE, SHA)


def test_golden_vectors(stream):
    assert stream.hex() == GOLDEN_STREAM
    assert ids.event_uid(stream, "off:4096", "TimeCreated").hex() == GOLDEN_EVENT
    assert ids.fs_uid(stream, 5, 5, 0).hex() == GOLDEN_FS
    assert ids.usn_uid(stream, 1048576).hex() == GOLDEN_USN


def test_byte_format_is_length_prefixed_sha256(stream):
    assert stream == by_hand(b"cs2-stream", CASE.encode(), LINEAGE.encode(), SHA)
    assert ids.event_uid(stream, "off:4096", "TimeCreated") == by_hand(
        b"cs2-event", stream, b"off:4096", b"TimeCreated")[:16]
    assert ids.fs_uid(stream, 5, 5, 0) == by_hand(
        b"cs2-fs", stream, (5).to_bytes(8, "big"), (5).to_bytes(8, "big"), (0).to_bytes(8, "big"))[:16]
    assert ids.usn_uid(stream, 1048576) == by_hand(b"cs2-usn", stream, (1048576).to_bytes(8, "big"))[:16]


def test_sizes(stream):
    assert len(stream) == 32
    assert len(ids.event_uid(stream, "off:0", "ts")) == 16
    assert len(ids.fs_uid(stream, 0, 0, 0)) == 16
    assert len(ids.usn_uid(stream, 0)) == 16


def test_adjacent_materials_do_not_run_together(stream):
    assert ids.event_uid(stream, "ab", "c") != ids.event_uid(stream, "a", "bc")
    assert ids.stream_uid("ab", "root:c/d", SHA) != ids.stream_uid("a", "root:bc/d", SHA)
    assert ids.fs_uid(stream, 1, 2, 3) != ids.fs_uid(stream, 3, 2, 1)


def test_each_material_changes_the_identifier(stream):
    other = ids.stream_uid(CASE, LINEAGE, bytes(32))
    assert len({stream, other, ids.stream_uid("case-0002", LINEAGE, SHA),
                ids.stream_uid(CASE, LINEAGE + "x", SHA)}) == 4
    assert len({ids.event_uid(stream, "off:1", "TimeCreated"), ids.event_uid(stream, "off:2", "TimeCreated"),
                ids.event_uid(stream, "off:1", "AccessTime"), ids.event_uid(other, "off:1", "TimeCreated")}) == 4
    assert len({ids.fs_uid(stream, 5, 5, 0), ids.fs_uid(stream, 6, 5, 0), ids.fs_uid(stream, 5, 6, 0),
                ids.fs_uid(stream, 5, 5, 1), ids.fs_uid(other, 5, 5, 0)}) == 5
    assert len({ids.usn_uid(stream, 8), ids.usn_uid(stream, 16), ids.usn_uid(other, 8)}) == 3


def test_kinds_do_not_collide_on_the_same_materials(stream):
    # usn offset 5 and an event whose materials would hash the same bytes still differ by tag.
    assert ids.usn_uid(stream, 5) != ids.fs_uid(stream, 5, 0, 0)


def test_no_time_value_or_parser_name_is_an_identifier_material():
    for function in (ids.stream_uid, ids.event_uid, ids.fs_uid, ids.usn_uid):
        names = set(inspect.signature(function).parameters)
        assert not names & {"ts", "ts_us", "ts_raw", "time", "timestamp", "parser", "parser_version", "norm_hash"}


def test_same_evidence_from_another_folder_and_os_gets_the_same_ids():
    on_windows = PureWindowsPath(r"D:\cases\a\original\ws01").joinpath("C", "Windows", "Security.evtx")
    on_linux = PurePosixPath("/mnt/evidence/2026/ws01/C/Windows/Security.evtx")
    first = ids.canonical_lineage("ws01", on_windows.relative_to(r"D:\cases\a\original\ws01"))
    second = ids.canonical_lineage("ws01", on_linux.relative_to("/mnt/evidence/2026/ws01"))
    third = ids.canonical_lineage("ws01", "C/Windows/Security.evtx")
    assert first == second == third == "root:ws01/C/Windows/Security.evtx"
    assert ids.stream_uid(CASE, first, SHA) == ids.stream_uid(CASE, second, SHA)


def test_lineage_is_nfc_and_keeps_case():
    decomposed = "e\u0301vidence/\u1112\u1161\u11ab.log"
    assert ids.canonical_lineage("r", decomposed) == "root:r/\u00e9vidence/\ud55c.log"
    assert ids.canonical_lineage("r", "Logs/A.TXT") != ids.canonical_lineage("r", "logs/a.txt")
    assert ids.canonical_lineage("e\u0301", "a") == "root:\u00e9/a"


def test_container_members_are_appended_and_kept_whole():
    text = ids.canonical_lineage("uac", "collect/host.tar.gz", ["./live/ps.txt", "../odd", "dir\\file"])
    assert text == "root:uac/collect/host.tar.gz!./live/ps.txt!../odd!dir%5Cfile"


def test_structure_characters_inside_names_are_escaped():
    plain = ids.canonical_lineage("r", "a.zip", ["b"])
    literal = ids.canonical_lineage("r", "a.zip!b")
    assert plain == "root:r/a.zip!b"
    assert literal == "root:r/a.zip%21b"
    assert ids.canonical_lineage("r", "50%.txt") == "root:r/50%25.txt"
    assert ids.canonical_lineage("r", "a%21b") == "root:r/a%2521b"
    assert ids.canonical_lineage("r", "line\nbreak\x7f") == "root:r/line%0Abreak%7F"
    assert ids.canonical_lineage("r", PurePosixPath("back\\slash")) == "root:r/back%5Cslash"
    assert ids.canonical_lineage("r", "bad\udc80name") == "root:r/bad%uDC80name"


def test_lineage_is_always_one_line():
    text = ids.canonical_lineage("r", "a\x85b c d\x9fe", ["m n\r\n"])
    assert text == "root:r/a%85b%u2028c%u2029d%9Fe!m%u2028n%0D%0A"
    assert len(text.splitlines()) == 1
    for label in ("a\x85b", "a b", "a b"):
        with pytest.raises(ValueError):
            ids.canonical_lineage(label, "a")


def test_members_must_be_a_sequence_not_one_string():
    assert ids.canonical_lineage("r", "a.zip", ["abc"]) == "root:r/a.zip!abc"
    assert ids.canonical_lineage("r", "a.zip", ("x", "y")) == "root:r/a.zip!x!y"
    for wrong in ("abc", b"abc"):
        with pytest.raises(TypeError):
            ids.canonical_lineage("r", "a.zip", wrong)


def test_canonical_lineage_can_always_be_stored_as_utf8():
    text = ids.canonical_lineage("r", "bad\udc80name", ["\ud800"])
    text.encode("utf-8")
    assert len(ids.stream_uid(CASE, text, SHA)) == 32


@pytest.mark.parametrize("rel_path", [
    "/etc/passwd", "C:/Windows/x", "C:", "a//b", "a/./b", "a/../b", "..", "", "a/", "dir\\file",
    PureWindowsPath(r"C:\Windows\x"), PureWindowsPath(r"\\server\share\x"), PureWindowsPath(r"\x"),
    PurePosixPath("/etc/passwd"), PurePosixPath("a/../b"), PurePosixPath("."),
])
def test_paths_that_are_not_relative_to_the_root_are_refused(rel_path):
    with pytest.raises(ValueError):
        ids.canonical_lineage("r", rel_path)


@pytest.mark.parametrize("label", ["", "a/b", "a\\b", "a!b", "C:", "a%b", " a", "a ", "a\nb", ".", ".."])
def test_labels_that_would_blur_the_structure_are_refused(label):
    with pytest.raises(ValueError):
        ids.canonical_lineage(label, "a")


def test_a_member_is_appended_to_the_lineage_of_its_container():
    parent = ids.canonical_lineage("kape", "c/a.zip")
    names = ["./etc/passwd", "../x", "a!b", "50%", "C:\\x", "cafe\u0301", "\udc80", " "]
    for name in names:
        assert ids.member_lineage(parent, name) == ids.canonical_lineage("kape", "c/a.zip", [name])
    nested = ids.member_lineage(ids.member_lineage(parent, "inner.zip"), "a!b")
    assert nested == "root:kape/c/a.zip!inner.zip!a%21b" == ids.canonical_lineage("kape", "c/a.zip", ["inner.zip", "a!b"])


@pytest.mark.parametrize("parent, member", [("root:kape/a.zip", ""), ("root:kape/a.zip", None), ("root:kape/a.zip", b"x"),
                                            ("kape/a.zip", "x"), ("", "x"), (None, "x"), ("C:\\a.zip", "x")])
def test_a_member_lineage_needs_a_canonical_parent_and_a_name(parent, member):
    with pytest.raises(ValueError):
        ids.member_lineage(parent, member)


def test_empty_member_is_refused():
    with pytest.raises(ValueError):
        ids.canonical_lineage("r", "a.zip", [""])


def test_wrong_material_types_and_sizes_are_refused(stream):
    with pytest.raises(ValueError):
        ids.stream_uid(CASE, LINEAGE, SHA[:31])
    with pytest.raises(ValueError):
        ids.stream_uid(CASE, "C:/abs/Security.evtx", SHA)
    with pytest.raises(ValueError):
        ids.stream_uid("", LINEAGE, SHA)
    with pytest.raises(ValueError):
        ids.stream_uid(CASE, LINEAGE, SHA.hex())
    with pytest.raises(ValueError):
        ids.event_uid(stream[:16], "off:1", "ts")
    with pytest.raises(ValueError):
        ids.event_uid(stream, "", "ts")
    with pytest.raises(ValueError):
        ids.event_uid(stream, "off:1", "")
    with pytest.raises(ValueError):
        ids.fs_uid(stream, -1, 0, 0)
    with pytest.raises(ValueError):
        ids.usn_uid(stream, 2**64)
    with pytest.raises(TypeError):
        ids.usn_uid(stream, True)
    with pytest.raises(TypeError):
        ids.usn_uid(stream, 1.0)


def test_cite_round_trip(stream):
    event = ids.event_uid(stream, "off:4096", "TimeCreated")
    assert ids.format_cite("ev", event) == f"ev:{GOLDEN_EVENT}"
    assert ids.format_cite("st", stream) == f"st:{GOLDEN_STREAM}"
    for kind, uid in (("st", stream), ("ev", event), ("fs", ids.fs_uid(stream, 5, 5, 0)),
                      ("usn", ids.usn_uid(stream, 8))):
        assert ids.parse_cite(ids.format_cite(kind, uid)) == ids.Cite(kind, uid)


def test_format_cite_refuses_wrong_kind_or_size(stream):
    with pytest.raises(ValueError):
        ids.format_cite("ev", stream)
    with pytest.raises(ValueError):
        ids.format_cite("st", stream[:16])
    with pytest.raises(ValueError):
        ids.format_cite("event", stream[:16])


@pytest.mark.parametrize("text", [
    "", "ev:", f"ev:{GOLDEN_EVENT[:-1]}", f"ev:{GOLDEN_EVENT}0", f"ev:{GOLDEN_EVENT.upper()}",
    f"EV:{GOLDEN_EVENT}", f"ev:{GOLDEN_STREAM}", f"st:{GOLDEN_EVENT}", f"xx:{GOLDEN_EVENT}",
    f" ev:{GOLDEN_EVENT}", f"ev:{GOLDEN_EVENT}\n", f"ev:{'g' * 32}", "12", None, 12,
])
def test_malformed_cites_are_invalid_params(text):
    with pytest.raises(CaseStrataError) as caught:
        ids.parse_cite(text)
    assert caught.value.code == "E_INVALID_PARAMS"
