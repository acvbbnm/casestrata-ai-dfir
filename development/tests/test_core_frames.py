"""The frames between the engine and a worker (docs/spec/05_DESIGN_SPEC.md 5.5)."""
from __future__ import annotations

import dataclasses
import datetime
import io
import struct
import types

import orjson
import pytest

from casestrata.core import frames
from casestrata.core.frames import End, FrameError, Request, Start
from casestrata.core.parsers import ParseIssue, RawRecord

SHA = bytes(range(32))
ALL_BYTES = bytes(range(256)) + b"\r\n\x1a\x00"


def body(kind: bytes, value) -> bytes:
    """The bytes after the length of a frame of ``kind`` that carries ``value`` as its JSON."""
    return kind + orjson.dumps(value)


def record_body(meta, raw: bytes = b"", size: int | None = None) -> bytes:
    data = orjson.dumps(meta)
    return b"R" + struct.pack(">I", len(data) if size is None else size) + data + raw


def framed(*bodies: bytes) -> io.BytesIO:
    return io.BytesIO(b"".join(struct.pack(">I", len(one)) + one for one in bodies))


def reason_of(call, *args) -> str:
    with pytest.raises(FrameError) as caught:
        call(*args)
    return caught.value.reason


ISSUE = {"kind": "extraction", "severity": "degraded", "reason": "why", "ref": "off:1", "lost": 1, "sample": "s"}
REQUEST = {"v": 3, "parser": "text", "lineage": "root:a/x", "sha256": SHA.hex(), "size": 3, "path": None,
           "origin": "original", "artifact": "", "zones": {}, "year_hint": None, "norm_hash": "", "companions": [],
           "rules_hash": "", "rules_dirs": []}


# --- there and back --------------------------------------------------------------------------------

@pytest.mark.parametrize("frame", [
    Request("text", "root:a/x.zip!한글/로그.txt", SHA, 0),
    Request("text", "root:a/x", SHA, 2**40, "\\\\?\\C:\\case\\spool\\" + "ab" * 32),
    Request("registry", "root:a/SYSTEM", SHA, 9, companions=(frames.Companion("LOG1", SHA, 5),
                                                            frames.Companion("LOG2", SHA, 7, "C:/s/x"))),
    Start("text", "1"),
    RawRecord("off:0", {"text": "line"}, b"line\n"),
    RawRecord("mft:5-2", {}, b""),
    RawRecord("off:9", {"a": {"b": [None, True, 1.5, -3, "한글 😀", 2**64 - 1, -2**63]}, "": ""}, ALL_BYTES),
    ParseIssue("why"),
    ParseIssue("decoded_as:cp949", "off:12", "extraction", "info", 0, "sample 한글"),
    ParseIssue("chunk_lost", "off:4096", "recovery", "degraded", 2**63 - 1),
    End(0, 0),
    End(2**63 - 1, 2**63 - 1),
])
def test_a_frame_comes_back_as_it_went(frame):
    data = frames.encode(frame)
    assert struct.unpack(">I", data[:4])[0] == len(data) - 4
    assert list(frames.read(io.BytesIO(data))) == [frame]
    assert frames.decode(data[4:]) == frame


def test_what_is_on_the_wire():
    assert frames.VERSION == 3
    assert frames.encode(End(3, 1)) == b"\x00\x00\x00\x17E" + b'{"records":3,"lost":1}'

    def wire(rest: bytes) -> bytes:
        return struct.pack(">I", len(rest)) + rest

    assert frames.encode(Start("text", "1")) == wire(b'S{"v":3,"parser":"text","version":"1"}')
    meta = b'{"ref":"off:7","fields":{"text":"a"},"norm":null}'
    assert frames.encode(RawRecord("off:7", {"text": "a"}, b"a\r\n")) == wire(
        b"R" + struct.pack(">I", len(meta)) + meta + b"a\r\n")
    assert frames.encode(ParseIssue("long_line", "off:0", severity="info")) == wire(
        b'I{"kind":"extraction","severity":"info","reason":"long_line","ref":"off:0","lost":0,"sample":""}')
    assert frames.encode(Request("text", "root:a/x", SHA, 3)) == wire(
        b'Q{"v":3,"parser":"text","lineage":"root:a/x","sha256":"' + SHA.hex().encode() + b'","size":3,"path":null,'
        b'"origin":"original","artifact":"","zones":{},"year_hint":null,"norm_hash":"","companions":[],'
        b'"rules_hash":"","rules_dirs":[]}')
    assert b',"size":3,"path":"p",' in frames.encode(Request("text", "root:a/x", SHA, 3, "p"))


def test_the_raw_bytes_travel_as_they_are():
    data = frames.encode(RawRecord("off:0", {}, ALL_BYTES))
    assert data.endswith(ALL_BYTES)
    back = frames.decode(data[4:])
    assert back.raw == ALL_BYTES and type(back.raw) is bytes and type(back.fields) is dict


def test_the_fields_may_be_any_mapping():
    data = frames.encode(RawRecord("off:0", types.MappingProxyType({"a": 1}), b""))
    assert frames.decode(data[4:]) == RawRecord("off:0", {"a": 1}, b"")


def test_a_float_that_is_no_number_goes_as_null():
    data = frames.encode(RawRecord("off:0", {"a": float("nan"), "b": float("inf")}, b""))
    assert frames.decode(data[4:]).fields == {"a": None, "b": None}


# --- what cannot be put in a frame -----------------------------------------------------------------

@dataclasses.dataclass
class Thing:
    a: int = 1


class Text(str):
    pass


@pytest.mark.parametrize("fields", [
    {"a": b"bytes"},
    {"a": datetime.datetime(2026, 1, 1)},
    {"a": datetime.date(2026, 1, 1)},
    {"a": Thing()},
    {"a": Text("subclass")},
    {"a": {1: "key that is no string"}},
    {1: "key that is no string"},
    {"a": "\udc80 lone surrogate"},
    {"a": 2**64},
    {"a": -2**63 - 1},
    {"a": {1, 2}},
    {"a": object()},
])
def test_fields_hold_json_and_nothing_else(fields):
    assert reason_of(frames.encode, RawRecord("off:0", fields, b"raw")) == "unserializable"


@pytest.mark.parametrize("frame", [
    RawRecord("", {}, b""),
    RawRecord("x" * 513, {}, b""),
    RawRecord(7, {}, b""),
    RawRecord(None, {}, b""),
    RawRecord(Text("off:0"), {}, b""),
    RawRecord("off:0", [("a", 1)], b""),
    RawRecord("off:0", None, b""),
    RawRecord("off:0", {}, "text"),
    RawRecord("off:0", {}, bytearray(b"raw")),
    RawRecord("off:0", {}, None),
    ParseIssue(""),
    ParseIssue("r" * 201),
    ParseIssue(None),
    ParseIssue("why", "x" * 513),
    ParseIssue("why", None),
    ParseIssue("why", kind="coverage"),
    ParseIssue("why", kind=["extraction"]),
    ParseIssue("why", severity="blocking"),
    ParseIssue("why", severity=None),
    ParseIssue("why", lost=-1),
    ParseIssue("why", lost=True),
    ParseIssue("why", lost=1.0),
    ParseIssue("why", lost=2**63),
    ParseIssue("why", severity="info", lost=1),
    ParseIssue("why", sample="s" * 501),
    ParseIssue("why", sample=None),
    Start("", "1"),
    Start("text", ""),
    Start("n" * 101, "1"),
    Start("text", "v" * 101),
    Start("text", 1),
    End(-1, 0),
    End(0, -1),
    End(True, 0),
    End(0, 1.0),
    End(2**63, 0),
    End(0, 2**63),
    Request("", "root:a/x", SHA, 0),
    Request("n" * 101, "root:a/x", SHA, 0),
    Request("text", "", SHA, 0),
    Request("text", None, SHA, 0),
    Request("text", "root:a/x", SHA[:31], 0),
    Request("text", "root:a/x", SHA + b"\x00", 0),
    Request("text", "root:a/x", SHA.hex(), 0),
    Request("text", "root:a/x", "a" * 32, 0),
    Request("text", "root:a/x", bytearray(32), 0),
    Request("text", "root:a/x", SHA, -1),
    Request("text", "root:a/x", SHA, 1.5),
    Request("text", "root:a/x", SHA, 0, ""),
    Request("text", "root:a/x", SHA, 0, b"path"),
    "a string",
    None,
    {"records": 0, "lost": 0},
])
def test_a_value_out_of_its_range_is_refused(frame):
    assert reason_of(frames.encode, frame) == "invalid"


@pytest.mark.parametrize("frame", [
    RawRecord("x" * 512, {}, b""),
    ParseIssue("r" * 200, "x" * 512, sample="s" * 500),
    ParseIssue("why", "", "recovery", "degraded", 0),
    Start("n" * 100, "v" * 100),
])
def test_a_value_at_the_edge_of_its_range_goes(frame):
    assert frames.decode(frames.encode(frame)[4:]) == frame


def test_a_frame_has_a_largest_size(monkeypatch):
    assert frames.FRAME_MAX == 16 * 2**20
    monkeypatch.setattr(frames, "FRAME_MAX", 100)
    fits = RawRecord("off:0", {}, b"x" * (100 - 5 - len(b'{"ref":"off:0","fields":{},"norm":null}')))
    data = frames.encode(fits)
    assert len(data) == 104 and list(frames.read(io.BytesIO(data))) == [fits]
    assert reason_of(frames.encode, RawRecord("off:0", {}, fits.raw + b"x")) == "too_large"
    assert reason_of(frames.encode, RawRecord("off:0", {"text": "y" * 100}, b"")) == "too_large"
    assert reason_of(lambda: list(frames.read(io.BytesIO(b"\x00\x00\x00\x65" + b"E" * 101)))) == "bad_length"
    monkeypatch.undo()
    assert reason_of(frames.encode, RawRecord("off:0", {}, b"x" * frames.FRAME_MAX)) == "too_large"


# --- what the other side may send ------------------------------------------------------------------

@pytest.mark.parametrize("data", [
    b"",
    b"X" + b'{"records":0,"lost":0}',
    b"e" + b'{"records":0,"lost":0}',
    b"{}",
])
def test_an_unknown_kind_is_refused(data):
    assert reason_of(frames.decode, data) == "unknown_kind"


@pytest.mark.parametrize("data", [
    b"E",
    b"E{",
    b"E[0,0]",
    b'E"text"',
    b"Enull",
    b'E{"records":0}',
    b'E{"records":0,"lost":0,"more":1}',
    b'E{"records":0,"lost":0} trailing',
    b"E\xff\xfe",
    b'I{"kind":"extraction","severity":"info","reason":"\\ud800","ref":"","lost":0,"sample":""}',
    b'I{"kind":"extraction","severity":"info","reason":"\xed\xa0\x80","ref":"","lost":0,"sample":""}',
    b"E" + b"[" * 5000,
    b"R",
    b"R\x00\x00",
    b"R\x00\x00\x00\x05{}",
    b"R\x00\x00\x00\x02{}",
    record_body({"ref": "off:0"}),
    record_body({"ref": "off:0", "fields": {}}),
    record_body({"ref": "off:0", "fields": {}, "norm": None, "raw": "x"}),
    record_body({"ref": "off:0", "fields": [], "norm": None}),
    record_body({"ref": "off:0", "fields": None, "norm": None}),
    record_body({"ref": "off:0", "fields": "text", "norm": None}),
    record_body({"ref": "off:0", "fields": {}, "norm": None}, size=2**32 - 1),
    record_body({"ref": "off:0", "fields": {}, "norm": None}, size=len(b'{"ref":"off:0","fields":{},"norm":null}') + 1),
    record_body({"ref": "off:0", "fields": {}, "norm": None}, size=len(b'{"ref":"off:0","fields":{},"norm":null}') + 4),
    record_body({"ref": "off:0", "fields": {}, "norm": None}, b"raw", size=len(b'{"ref":"off:0","fields":{},"norm":null}') + 4),
    body(b"Q", {**REQUEST, "sha256": "zz" * 32}),
    body(b"Q", {**REQUEST, "sha256": 5}),
    body(b"Q", {**REQUEST, "sha256": None}),
    body(b"Q", {key: value for key, value in REQUEST.items() if key != "path"}),
    body(b"S", {"parser": "text", "version": "1"}),
])
def test_bytes_that_are_not_a_frame_of_their_kind_are_refused(data):
    assert reason_of(frames.decode, data) == "malformed"


@pytest.mark.parametrize("data", [
    record_body({"ref": "", "fields": {}, "norm": None}),
    record_body({"ref": "x" * 513, "fields": {}, "norm": None}),
    record_body({"ref": 5, "fields": {}, "norm": None}),
    record_body({"ref": None, "fields": {}, "norm": None}),
    body(b"I", {**ISSUE, "kind": "poison"}),
    body(b"I", {**ISSUE, "kind": ["extraction"]}),
    body(b"I", {**ISSUE, "kind": {"a": 1}}),
    body(b"I", {**ISSUE, "severity": "blocking"}),
    body(b"I", {**ISSUE, "severity": "info"}),  # with lost 1
    body(b"I", {**ISSUE, "reason": ""}),
    body(b"I", {**ISSUE, "reason": "r" * 201}),
    body(b"I", {**ISSUE, "reason": 1}),
    body(b"I", {**ISSUE, "ref": "x" * 513}),
    body(b"I", {**ISSUE, "ref": None}),
    body(b"I", {**ISSUE, "lost": -1}),
    body(b"I", {**ISSUE, "lost": True}),
    body(b"I", {**ISSUE, "lost": 1.0}),
    body(b"I", {**ISSUE, "lost": "1"}),
    body(b"I", {**ISSUE, "lost": 2**63}),
    b'I{"kind":"extraction","severity":"degraded","reason":"why","ref":"","lost":99999999999999999999999,"sample":""}',
    body(b"I", {**ISSUE, "sample": "s" * 501}),
    body(b"I", {**ISSUE, "sample": 0}),
    body(b"S", {"v": 3, "parser": "", "version": "1"}),
    body(b"S", {"v": 3, "parser": "text", "version": 1}),
    body(b"S", {"v": 3, "parser": "n" * 101, "version": "1"}),
    body(b"E", {"records": -1, "lost": 0}),
    body(b"E", {"records": 0, "lost": None}),
    body(b"E", {"records": False, "lost": 0}),
    body(b"E", {"records": 2**63, "lost": 0}),
    body(b"Q", {**REQUEST, "parser": ""}),
    body(b"Q", {**REQUEST, "lineage": ""}),
    body(b"Q", {**REQUEST, "lineage": 5}),
    body(b"Q", {**REQUEST, "sha256": "ab" * 31}),
    body(b"Q", {**REQUEST, "sha256": ""}),
    body(b"Q", {**REQUEST, "size": -1}),
    body(b"Q", {**REQUEST, "size": "3"}),
    body(b"Q", {**REQUEST, "path": ""}),
    body(b"Q", {**REQUEST, "path": 5}),
])
def test_a_value_out_of_its_range_is_refused_from_the_other_side_too(data):
    assert reason_of(frames.decode, data) == "invalid"


@pytest.mark.parametrize("version", [0, 1, 2, 4, "3", 3.0, True, None, [3]])
def test_both_sides_speak_the_same_version(version):
    assert reason_of(frames.decode, body(b"S", {"v": version, "parser": "text", "version": "1"})) == "version"
    assert reason_of(frames.decode, body(b"Q", {**REQUEST, "v": version})) == "version"


def test_a_good_frame_of_each_kind_from_the_other_side():
    assert frames.decode(body(b"I", ISSUE)) == ParseIssue("why", "off:1", "extraction", "degraded", 1, "s")
    assert frames.decode(body(b"Q", REQUEST)) == Request("text", "root:a/x", SHA, 3, None)
    assert frames.decode(body(b"Q", {**REQUEST, "path": "p"})) == Request("text", "root:a/x", SHA, 3, "p")
    assert frames.decode(record_body({"ref": "off:0", "fields": {"a": [1]}, "norm": None}, b"raw")) == RawRecord(
        "off:0", {"a": [1]}, b"raw")
    assert frames.decode(record_body({"ref": "off:0", "fields": {}, "norm": None}, b"")).raw == b""


# --- reading a stream of frames --------------------------------------------------------------------

SEQUENCE = [Start("text", "1"), RawRecord("off:0", {"text": "a"}, b"a\n"), ParseIssue("why", "off:2"),
            RawRecord("off:2", {"text": "b"}, b"b"), End(2, 0)]


class Dribble(io.RawIOBase):
    """A pipe that hands out one byte at a time, whatever was asked for."""

    def __init__(self, data: bytes) -> None:
        self._inner = io.BytesIO(data)

    def read(self, size: int = -1) -> bytes:
        return self._inner.read(min(size, 1) if size >= 0 else 1)


def test_frames_are_read_in_order_until_the_stream_ends():
    data = b"".join(frames.encode(frame) for frame in SEQUENCE)
    assert list(frames.read(io.BytesIO(data))) == SEQUENCE
    assert list(frames.read(io.BytesIO(b""))) == []
    assert list(frames.read(Dribble(data))) == SEQUENCE


def test_reading_takes_no_byte_beyond_the_frame():
    stream = io.BytesIO(frames.encode(Request("text", "root:a/x", SHA, 3)) + b"abc" + b"rest")
    found = frames.read(stream)
    assert next(found) == Request("text", "root:a/x", SHA, 3)
    assert stream.read(3) == b"abc" and stream.read() == b"rest"


@pytest.mark.parametrize("keep", [1, 2, 3, 4, 5, 20])
def test_a_stream_that_ends_inside_a_frame_is_an_error(keep):
    data = frames.encode(SEQUENCE[0]) + frames.encode(SEQUENCE[1])[:keep]
    found = frames.read(io.BytesIO(data))
    assert next(found) == SEQUENCE[0]
    assert reason_of(next, found) == "truncated"


@pytest.mark.parametrize("length", [0, 16 * 2**20 + 1, 2**32 - 1])
def test_a_length_out_of_range_is_refused_before_anything_is_read(length):
    stream = io.BytesIO(struct.pack(">I", length) + b"E" + b'{"records":0,"lost":0}')
    assert reason_of(lambda: list(frames.read(stream))) == "bad_length"
    assert stream.tell() == 4


def test_a_bad_frame_stops_the_reading():
    stream = framed(body(b"E", {"records": 1, "lost": 0}), b"?junk", body(b"E", {"records": 2, "lost": 0}))
    found = frames.read(stream)
    assert next(found) == End(1, 0)
    assert reason_of(next, found) == "unknown_kind"


class Short(io.RawIOBase):
    """A pipe that hands out at most three bytes at a time."""

    def __init__(self, data: bytes) -> None:
        self._inner = io.BytesIO(data)

    def read(self, size: int = -1) -> bytes:
        return self._inner.read(min(size, 3))


def test_take_asks_again_until_it_has_what_was_asked_for():
    stream = Short(b"abcdefghij")
    assert frames.take(stream, 4) == b"abcd" and frames.take(stream, 5) == b"efghi"  # and not a byte more
    assert frames.take(Dribble(b"abcdef"), 4) == b"abcd"
    assert frames.take(io.BytesIO(b"ab"), 4) == b"ab"
    assert frames.take(io.BytesIO(b"ab"), 0) == b""
    stream = io.BytesIO(b"abcdef")
    assert frames.take(stream, 2) == b"ab" and stream.read() == b"cdef"


def test_the_reason_of_an_error_is_a_code():
    error = FrameError("too_large", "17 bytes")
    assert (error.reason, str(error)) == ("too_large", "too_large: 17 bytes")
    assert str(FrameError("truncated")) == "truncated" and isinstance(error, ValueError)


# --- the normalized form of a record (version 2) -----------------------------------------------------

from casestrata.core.frames import EventTime, Norm, Record  # noqa: E402

TIME = EventTime("Event.System.TimeCreated.SystemTime", "event", 1_700_000_000_000_000, None, 0, "2023-11-14T22:13:20Z",
                 "utc_by_format", "exact")
NAIVE = EventTime("-", "other", None, 5, 0, None, "unknown", "ambiguous")
NORM = Norm("evtx", "ws01", "Security", "auth", {"event_code": "4624", "logon_type": 3, "src_ip": "10.0.0.1"},
            {"record_id": 7, "elevated": True, "score": 1.5, "note": None}, "로그온 성공", (TIME,),
            (("normalization", "not_ip:dst_ip"), ("timelining", "bad_time:x")))


@pytest.mark.parametrize("frame", [
    Record("off:0", {"a": 1}, b"raw", NORM),
    Record("off:0", {}, b"", dataclasses.replace(NORM, host=None, channel="", summary=None, columns={}, attrs={},
                                                times=(NAIVE,), issues=())),
    Request("evtx", "root:a/x", SHA, 3, None, "tool_output", "evtx", {"ws01": ("Asia/Seoul", "host_config")},
            "2026-11-28", "ab" * 32),
])
def test_a_normalized_frame_comes_back_as_it_went(frame):
    assert frames.decode(frames.encode(frame)[4:]) == frame


def test_a_record_without_its_normalized_form_comes_back_as_a_raw_record():
    back = frames.decode(frames.encode(Record("off:0", {}, b"x", None))[4:])
    assert type(back) is RawRecord


@pytest.mark.parametrize("norm", [
    dataclasses.replace(NORM, times=()),
    dataclasses.replace(NORM, times=(TIME, TIME)),
    dataclasses.replace(NORM, times=(TIME,) * 65),
    dataclasses.replace(NORM, times=(dataclasses.replace(TIME, tz_conf="derived"),)),
    dataclasses.replace(NORM, times=(dataclasses.replace(TIME, tz_basis="guessed"),)),
    dataclasses.replace(NORM, times=(dataclasses.replace(TIME, ts_us=None),)),
    dataclasses.replace(NORM, times=(dataclasses.replace(TIME, ts_naive_us=1),)),
    dataclasses.replace(NORM, times=(dataclasses.replace(NAIVE, ts_us=1),)),
    dataclasses.replace(NORM, times=(dataclasses.replace(TIME, ts_unc_us=-1),)),
    dataclasses.replace(NORM, times=(dataclasses.replace(TIME, ts_raw="x" * 513),)),
    dataclasses.replace(NORM, times=(dataclasses.replace(TIME, time_kind="later"),)),
    dataclasses.replace(NORM, times=(dataclasses.replace(TIME, ts_field=""),)),
    dataclasses.replace(NORM, times=(dataclasses.replace(TIME, ts_us=2**63),)),
    dataclasses.replace(NORM, times=[TIME]),
    dataclasses.replace(NORM, artifact=""),
    dataclasses.replace(NORM, host=""),
    dataclasses.replace(NORM, host="h" * 256),
    dataclasses.replace(NORM, lane=""),
    dataclasses.replace(NORM, summary="s" * (32 * 1024 + 1)),
    dataclasses.replace(NORM, columns={"a": [1]}),
    dataclasses.replace(NORM, columns={"a": {"b": 1}}),
    dataclasses.replace(NORM, attrs={"": 1}),
    dataclasses.replace(NORM, attrs={"a": float("nan")}),
    dataclasses.replace(NORM, attrs={"a": "v" * (32 * 1024 + 1)}),
    dataclasses.replace(NORM, issues=(("coverage", "x"),)),
    dataclasses.replace(NORM, issues=(("normalization", ""),)),
    dataclasses.replace(NORM, issues=(("normalization", "x"),) * 33),
    dataclasses.replace(NORM, issues=["normalization:x"]),
    "not a norm",
])
def test_a_normalized_form_out_of_its_range_is_refused(norm):
    assert reason_of(frames.encode, Record("off:0", {}, b"", norm)) == "invalid"


@pytest.mark.parametrize("request_", [
    Request("text", "root:a/x", SHA, 0, origin="copied"),
    Request("text", "root:a/x", SHA, 0, artifact=5),
    Request("text", "root:a/x", SHA, 0, zones={"ws01": ("Asia/Seoul", "guessed")}),
    Request("text", "root:a/x", SHA, 0, zones={"ws01": ["Asia/Seoul", "host_config"]}),
    Request("text", "root:a/x", SHA, 0, zones={"": ("Asia/Seoul", "host_config")}),
    Request("text", "root:a/x", SHA, 0, year_hint="2026-1-1"),
    Request("text", "root:a/x", SHA, 0, norm_hash="ab"),
    Request("text", "root:a/x", SHA, 0, norm_hash=b"x" * 64),
    Request("text", "root:a/x", SHA, 0, companions=[frames.Companion("LOG1", SHA, 1)]),
    Request("text", "root:a/x", SHA, 0, companions=(frames.Companion("LOG1", SHA, 1),) * 2),
    Request("text", "root:a/x", SHA, 0, companions=(frames.Companion("", SHA, 1),)),
    Request("text", "root:a/x", SHA, 0, companions=(frames.Companion("L", b"x", 1),)),
    Request("text", "root:a/x", SHA, 0, companions=(frames.Companion("L", SHA, -1),)),
    Request("text", "root:a/x", SHA, 0, companions=tuple(frames.Companion(str(i), SHA, 1) for i in range(5))),
    Request("text", "root:a/x", SHA, 0, companions=("LOG1",)),
])
def test_a_request_with_normalizing_values_out_of_range_is_refused(request_):
    assert reason_of(frames.encode, request_) == "invalid"


@pytest.mark.parametrize("norm", [
    None, [], {"artifact": "evtx"},
    {"artifact": "evtx", "host": None, "channel": "", "lane": "auth", "columns": {}, "attrs": {}, "summary": None,
     "times": [["-", "other", None, None, 0, None, "unknown"]], "issues": []},
    {"artifact": "evtx", "host": None, "channel": "", "lane": "auth", "columns": [], "attrs": {}, "summary": None,
     "times": [["-", "other", None, None, 0, None, "unknown", "ambiguous"]], "issues": []},
    {"artifact": "evtx", "host": None, "channel": "", "lane": "auth", "columns": {}, "attrs": {}, "summary": None,
     "times": [["-", "other", None, None, 0, None, "unknown", "ambiguous"]], "issues": [["normalization"]]},
])
def test_a_normalized_form_that_is_not_its_shape_is_malformed(norm):
    data = record_body({"ref": "off:0", "fields": {}, "norm": norm})
    if norm is None:
        assert frames.decode(data) == RawRecord("off:0", {}, b"")
    else:
        assert reason_of(frames.decode, data) == "malformed"


def test_zones_that_are_not_pairs_are_malformed():
    assert reason_of(frames.decode, body(b"Q", {**REQUEST, "zones": {"ws01": "Asia/Seoul"}})) == "malformed"
    assert reason_of(frames.decode, body(b"Q", {**REQUEST, "zones": []})) == "malformed"
