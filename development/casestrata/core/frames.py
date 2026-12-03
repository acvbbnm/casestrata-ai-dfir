"""What the engine and a worker say to each other (docs/spec/05_DESIGN_SPEC.md 5.5).

The engine writes one request to the worker's standard input; the worker answers on its standard
output with a start frame, then records and issues in the order of the source, then an end frame.
A worker that ends without the end frame did not finish, whatever it sent before.

A frame is a 4-byte big-endian length followed by that many bytes: one byte for the kind, then

    Q  request   JSON {v, parser, lineage, sha256, size, path, origin, artifact, zones, year_hint, norm_hash,
                       companions, rules_hash}
    S  start     JSON {v, parser, version}
    R  record    4-byte length of the JSON, JSON {ref, fields, norm}, then the raw bytes as they are
    I  issue     JSON {kind, severity, reason, ref, lost, sample}
    E  end       JSON {records, lost}

The raw bytes of a record travel outside the JSON: they are not text and base64 would add a third.

``norm`` is what the worker's normalizer and Timeliner made of the record (version 2, Phase B), or
null when the request asked for no normalizing (``norm_hash`` empty): then the engine stores the
record as Phase A did, without a time. The worker refuses a request whose ``norm_hash`` is not the
hash of its own rule set, so the hash the engine records in ``imports`` is the one that was applied.

Both ends check what they are given with the same rules. The worker ran on bytes an attacker may
have written, so the engine takes nothing from it on trust: a length over ``FRAME_MAX``, an unknown
kind, a missing or extra key, a wrong type or a value out of range is a ``FrameError`` and the
stream fails. Strings are valid Unicode (orjson refuses lone surrogates both ways).
"""
from __future__ import annotations

import dataclasses
import struct
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any, BinaryIO

import orjson

from casestrata.core.parsers import KINDS, SEVERITIES, ParseIssue, RawRecord

VERSION = 3   # 3: a request names the rule folders, a record the fields its matches rest on
FRAME_MAX = 16 * 2**20  # bytes after the length
REF_MAX = 512           # characters of a record_ref
REASON_MAX = 200
SAMPLE_MAX = 500
NAME_MAX = 100          # a parser's name or version
COUNT_MAX = 2**63 - 1   # what an SQLite integer holds
INT_MIN = -(2**63)
VALUE_MAX = 32 * 1024   # characters of one normalized value
TS_RAW_MAX = 512        # characters of a time as the record wrote it
TIMES_MAX = 64          # events one record may make
ISSUES_MAX = 32         # warning reasons one record may give
RULES_MAX = 256         # rules one record may match
MATCHED_MAX = 32        # fields one match may rest on
RULE_DIRS_MAX = 16      # rule folders a person named, besides the rules shipped
PATH_MAX = 4096         # characters of one of them
HOST_MAX = 255
NO_TIME = "-"           # ts_field of an event that no time field made. Part of its event_uid: never change it
TIME_KINDS = ("event", "created", "modified", "accessed", "changed", "executed", "first_seen", "last_seen",
              "collected", "other")
# tz_basis -> the confidences it can come with (design spec 6.4; DST lowers derived to assumed)
CONFIDENCE_OF = {"explicit_offset": ("exact",), "utc_by_format": ("exact",), "user_override": ("derived", "assumed"),
                 "host_config": ("derived", "assumed"), "external_tool": ("assumed",), "year_assumed": ("assumed",),
                 "unknown": ("ambiguous",)}
ISSUE_KINDS = ("normalization", "timelining")

_LENGTH = struct.Struct(">I")
# Dates and dataclasses are not turned into text on the way: a field holds what the source holds.
_STRICT = orjson.OPT_PASSTHROUGH_DATACLASS | orjson.OPT_PASSTHROUGH_DATETIME | orjson.OPT_PASSTHROUGH_SUBCLASS


class FrameError(ValueError):
    """Bytes that are not a frame, or a value that cannot be put in one. ``reason`` is a short code:
    ``truncated``, ``bad_length``, ``unknown_kind``, ``malformed``, ``version`` for bytes read;
    ``invalid``, ``unserializable``, ``too_large`` for a value (``invalid`` for both)."""

    def __init__(self, reason: str, note: str = "") -> None:
        super().__init__(f"{reason}: {note}" if note else reason)
        self.reason = reason


@dataclass(frozen=True)
class Companion:
    """A file the parser reads together with the stream (a hive's transaction logs, 6.1). ``name``
    is what the parser knows it by (``LOG1``); like the stream, ``path`` ``None`` means its content
    follows on standard input, after the stream's and in the order of ``Request.companions``."""
    name: str
    sha256: bytes
    size: int
    path: str | None = None


COMPANIONS_MAX = 4


@dataclass(frozen=True)
class Request:
    """The stream a worker is to parse. ``path`` is its spool file; ``None`` means the content
    follows the request on standard input, ``size`` bytes of it.

    For normalizing: the stream's ``origin`` and ``artifact``, the time zones known for hosts
    (``zones``: host name -> (IANA name, 'host_config' | 'user_override')), the latest date the stream
    can hold (``year_hint``, ISO) and the ``norm_hash`` of the rule set to apply (hex; empty: none)."""
    parser: str
    lineage: str
    sha256: bytes
    size: int
    path: str | None = None
    origin: str = "original"
    artifact: str = ""
    zones: Mapping[str, tuple[str, str]] = dataclasses.field(default_factory=dict)
    year_hint: str | None = None
    norm_hash: str = ""
    companions: tuple[Companion, ...] = ()
    rules_hash: str = ""   # the rule set to evaluate (hex SHA-256); empty: none
    rules_dirs: tuple[str, ...] = ()   # the folders of rules a person named, read besides those shipped


@dataclass(frozen=True)
class EventTime:
    """The time columns of one event a record makes (the Timeliner's ``TimeValue`` plus its field)."""
    ts_field: str
    time_kind: str
    ts_us: int | None
    ts_naive_us: int | None
    ts_unc_us: int
    ts_raw: str | None
    tz_basis: str
    tz_conf: str


@dataclass(frozen=True)
class Norm:
    """What the normalizer and the Timeliner made of one record."""
    artifact: str
    host: str | None
    channel: str
    lane: str
    columns: Mapping[str, Any]
    attrs: Mapping[str, Any]
    summary: str | None
    times: tuple[EventTime, ...]                  # one event each; at least one
    issues: tuple[tuple[str, str], ...] = ()      # (normalization | timelining, reason)
    rules: tuple[str, ...] = ()                   # the uids of the rules the record matched (6.5)
    fqdn: str | None = None                       # the host's full name as written (hosts.fqdn)
    matched: tuple[tuple[str, ...], ...] = ()     # for each of ``rules``, the fields its match rests on; or none at all


@dataclass(frozen=True)
class Record(RawRecord):
    """A record with its normalized form, as a normalizing worker sends it."""
    norm: Norm | None = None


@dataclass(frozen=True)
class Start:
    parser: str
    version: str


@dataclass(frozen=True)
class End:
    records: int  # record frames sent
    lost: int     # the sum of ``lost`` over the issue frames sent


Frame = Request | Start | Record | RawRecord | ParseIssue | End


def _text(value: Any, most: int, least: int = 1) -> bool:
    return type(value) is str and least <= len(value) <= most


def _count(value: Any) -> bool:
    return type(value) is int and 0 <= value <= COUNT_MAX


def _int(value: Any) -> bool:
    return type(value) is int and INT_MIN <= value <= COUNT_MAX


def _scalar(value: Any) -> bool:
    return value is None or _int(value) or type(value) is bool or (type(value) is float and value == value) \
        or _text(value, VALUE_MAX, 0)


def _time(t: Any) -> bool:
    return (isinstance(t, EventTime) and _text(t.ts_field, REF_MAX) and t.time_kind in TIME_KINDS
            and (t.ts_us is None or _int(t.ts_us)) and (t.ts_naive_us is None or _int(t.ts_naive_us))
            and _count(t.ts_unc_us) and (t.ts_raw is None or _text(t.ts_raw, TS_RAW_MAX, 0))
            and t.tz_conf in CONFIDENCE_OF.get(t.tz_basis, ())
            and (t.ts_us is None) == (t.tz_conf == "ambiguous")
            and (t.ts_us is None or t.ts_naive_us is None))


def _norm(n: Any) -> bool:
    if not isinstance(n, Norm):
        return False
    if not (_text(n.artifact, NAME_MAX) and (n.host is None or _text(n.host, HOST_MAX)) and _text(n.channel, HOST_MAX, 0)
            and _text(n.lane, NAME_MAX) and (n.summary is None or _text(n.summary, VALUE_MAX, 0))):
        return False
    for block in (n.columns, n.attrs):
        if not isinstance(block, Mapping) or not all(_text(k, NAME_MAX) and _scalar(v) for k, v in block.items()):
            return False
    if not (isinstance(n.times, tuple) and 1 <= len(n.times) <= TIMES_MAX and all(_time(t) for t in n.times)
            and len({t.ts_field for t in n.times}) == len(n.times)):
        return False
    if not (n.fqdn is None or _text(n.fqdn, HOST_MAX)):
        return False
    if not (isinstance(n.rules, tuple) and len(n.rules) <= RULES_MAX and all(_text(r, REASON_MAX) for r in n.rules)
            and len(set(n.rules)) == len(n.rules)):
        return False
    if not (isinstance(n.matched, tuple) and len(n.matched) in (0, len(n.rules))
            and all(isinstance(m, tuple) and len(m) <= MATCHED_MAX and all(_text(f, NAME_MAX) for f in m)
                    for m in n.matched)):
        return False
    return (isinstance(n.issues, tuple) and len(n.issues) <= ISSUES_MAX
            and all(isinstance(i, tuple) and len(i) == 2 and i[0] in ISSUE_KINDS and _text(i[1], REASON_MAX)
                    for i in n.issues))


def _zones(zones: Any) -> bool:
    return isinstance(zones, Mapping) and all(
        _text(k, HOST_MAX) and isinstance(v, tuple) and len(v) == 2 and _text(v[0], NAME_MAX)
        and v[1] in ("host_config", "user_override") for k, v in zones.items())


def _companion(c: Any) -> bool:
    return (isinstance(c, Companion) and _text(c.name, NAME_MAX) and type(c.sha256) is bytes and len(c.sha256) == 32
            and _count(c.size) and (c.path is None or (type(c.path) is str and c.path != "")))


def _check(frame: Frame) -> None:
    if isinstance(frame, RawRecord):
        fine = _text(frame.record_ref, REF_MAX) and isinstance(frame.fields, Mapping) and type(frame.raw) is bytes
        if fine and isinstance(frame, Record) and frame.norm is not None:
            fine = _norm(frame.norm)
    elif isinstance(frame, ParseIssue):
        fine = (frame.kind in KINDS and frame.severity in SEVERITIES and _text(frame.reason, REASON_MAX)
                and _text(frame.record_ref, REF_MAX, 0) and _text(frame.sample, SAMPLE_MAX, 0)
                and _count(frame.lost) and (frame.lost == 0 or frame.severity == "degraded"))
    elif isinstance(frame, Start):
        fine = _text(frame.parser, NAME_MAX) and _text(frame.version, NAME_MAX)
    elif isinstance(frame, End):
        fine = _count(frame.records) and _count(frame.lost)
    elif isinstance(frame, Request):
        fine = (_text(frame.parser, NAME_MAX) and type(frame.lineage) is str and frame.lineage != ""
                and type(frame.sha256) is bytes and len(frame.sha256) == 32 and _count(frame.size)
                and (frame.path is None or (type(frame.path) is str and frame.path != ""))
                and frame.origin in ("original", "tool_output", "query_export") and _text(frame.artifact, NAME_MAX, 0)
                and _zones(frame.zones) and (frame.year_hint is None or _text(frame.year_hint, 10, 10))
                and _text(frame.norm_hash, 64, 0) and len(frame.norm_hash) in (0, 64)
                and isinstance(frame.companions, tuple) and len(frame.companions) <= COMPANIONS_MAX
                and all(_companion(c) for c in frame.companions)
                and len({c.name for c in frame.companions}) == len(frame.companions)
                and _text(frame.rules_hash, 64, 0) and len(frame.rules_hash) in (0, 64)
                and isinstance(frame.rules_dirs, tuple) and len(frame.rules_dirs) <= RULE_DIRS_MAX
                and all(_text(d, PATH_MAX) for d in frame.rules_dirs))
    else:
        raise FrameError("invalid", f"{type(frame).__name__} is not a frame")
    if not fine:
        raise FrameError("invalid", f"{type(frame).__name__} with a value out of its range")


def _dump(value: dict[str, Any]) -> bytes:
    try:
        return orjson.dumps(value, option=_STRICT)
    except TypeError as exc:  # orjson.JSONEncodeError is one
        raise FrameError("unserializable", str(exc)) from exc


def encode(frame: Frame) -> bytes:
    """The bytes of one frame, length first. Raises ``FrameError`` for a value that cannot go."""
    _check(frame)
    if isinstance(frame, RawRecord):
        norm = frame.norm if isinstance(frame, Record) else None
        meta = _dump({"ref": frame.record_ref, "fields": dict(frame.fields), "norm": None if norm is None else {
            "artifact": norm.artifact, "host": norm.host, "channel": norm.channel, "lane": norm.lane,
            "columns": dict(norm.columns), "attrs": dict(norm.attrs), "summary": norm.summary,
            "times": [[t.ts_field, t.time_kind, t.ts_us, t.ts_naive_us, t.ts_unc_us, t.ts_raw, t.tz_basis, t.tz_conf]
                      for t in norm.times],
            "issues": [list(i) for i in norm.issues], "rules": list(norm.rules), "fqdn": norm.fqdn,
            "matched": [list(m) for m in norm.matched]}})
        body = b"R" + _LENGTH.pack(len(meta)) + meta + frame.raw
    elif isinstance(frame, ParseIssue):
        body = b"I" + _dump({"kind": frame.kind, "severity": frame.severity, "reason": frame.reason,
                             "ref": frame.record_ref, "lost": frame.lost, "sample": frame.sample})
    elif isinstance(frame, Start):
        body = b"S" + _dump({"v": VERSION, "parser": frame.parser, "version": frame.version})
    elif isinstance(frame, End):
        body = b"E" + _dump({"records": frame.records, "lost": frame.lost})
    else:
        body = b"Q" + _dump({"v": VERSION, "parser": frame.parser, "lineage": frame.lineage,
                             "sha256": frame.sha256.hex(), "size": frame.size, "path": frame.path,
                             "origin": frame.origin, "artifact": frame.artifact,
                             "zones": {k: list(v) for k, v in frame.zones.items()},
                             "year_hint": frame.year_hint, "norm_hash": frame.norm_hash,
                             "companions": [[c.name, c.sha256.hex(), c.size, c.path] for c in frame.companions],
                             "rules_hash": frame.rules_hash, "rules_dirs": list(frame.rules_dirs)})
    if len(body) > FRAME_MAX:
        raise FrameError("too_large", f"{len(body)} bytes")
    return _LENGTH.pack(len(body)) + body


def _load(payload: bytes, keys: tuple[str, ...]) -> dict[str, Any]:
    try:
        value = orjson.loads(payload)
    except orjson.JSONDecodeError as exc:
        raise FrameError("malformed", str(exc)) from exc
    if type(value) is not dict or set(value) != set(keys):
        raise FrameError("malformed", "not an object with the keys of its kind")
    return value


def _versioned(value: dict[str, Any]) -> dict[str, Any]:
    if value["v"] != VERSION or type(value["v"]) is not int:
        raise FrameError("version", f"{value['v']!r}, this side speaks {VERSION}")
    return value


def decode(body: bytes) -> Frame:
    """The frame in ``body``, the bytes after the length. Raises ``FrameError``."""
    kind, payload = body[:1], body[1:]
    frame: Frame
    if kind == b"R":
        if len(payload) < _LENGTH.size:
            raise FrameError("malformed", "a record without the length of its JSON")
        (size,) = _LENGTH.unpack_from(payload)
        if size > len(payload) - _LENGTH.size:
            raise FrameError("malformed", "the JSON of a record is longer than its frame")
        value = _load(payload[_LENGTH.size:_LENGTH.size + size], ("ref", "fields", "norm"))
        if type(value["fields"]) is not dict:
            raise FrameError("malformed", "the fields of a record are not an object")
        raw = payload[_LENGTH.size + size:]
        frame = RawRecord(value["ref"], value["fields"], raw) if value["norm"] is None \
            else Record(value["ref"], value["fields"], raw, _load_norm(value["norm"]))
    elif kind == b"I":
        value = _load(payload, ("kind", "severity", "reason", "ref", "lost", "sample"))
        frame = ParseIssue(value["reason"], value["ref"], value["kind"], value["severity"], value["lost"],
                           value["sample"])
    elif kind == b"S":
        value = _versioned(_load(payload, ("v", "parser", "version")))
        frame = Start(value["parser"], value["version"])
    elif kind == b"E":
        value = _load(payload, ("records", "lost"))
        frame = End(value["records"], value["lost"])
    elif kind == b"Q":
        value = _versioned(_load(payload, ("v", "parser", "lineage", "sha256", "size", "path", "origin", "artifact",
                                           "zones", "year_hint", "norm_hash", "companions", "rules_hash",
                                           "rules_dirs")))
        try:
            digest = bytes.fromhex(value["sha256"])
        except (TypeError, ValueError) as exc:
            raise FrameError("malformed", "sha256 is not hex") from exc
        zones = value["zones"]
        if type(zones) is not dict or not all(type(v) is list for v in zones.values()):
            raise FrameError("malformed", "zones is not an object of pairs")
        companions = value["companions"]
        if type(companions) is not list or not all(type(c) is list and len(c) == 4 for c in companions):
            raise FrameError("malformed", "companions is not a list of quadruples")
        try:
            companions = tuple(Companion(c[0], bytes.fromhex(c[1]), c[2], c[3]) for c in companions)
        except (TypeError, ValueError) as exc:
            raise FrameError("malformed", "a companion's sha256 is not hex") from exc
        frame = Request(value["parser"], value["lineage"], digest, value["size"], value["path"], value["origin"],
                        value["artifact"], {k: tuple(v) for k, v in zones.items()}, value["year_hint"],
                        value["norm_hash"], companions, value["rules_hash"],
                        tuple(value["rules_dirs"]) if type(value["rules_dirs"]) is list else ())
    else:
        raise FrameError("unknown_kind", repr(kind))
    _check(frame)
    return frame


def _load_norm(value: Any) -> Norm:
    keys = ("artifact", "host", "channel", "lane", "columns", "attrs", "summary", "times", "issues", "rules", "fqdn",
            "matched")
    if type(value) is not dict or set(value) != set(keys):
        raise FrameError("malformed", "norm is not an object with its keys")
    times, issues = value["times"], value["issues"]
    if type(times) is not list or not all(type(t) is list and len(t) == 8 for t in times):
        raise FrameError("malformed", "times is not a list of eight-item lists")
    if type(issues) is not list or not all(type(i) is list and len(i) == 2 for i in issues):
        raise FrameError("malformed", "issues is not a list of pairs")
    if type(value["columns"]) is not dict or type(value["attrs"]) is not dict:
        raise FrameError("malformed", "columns and attrs are objects")
    if type(value["rules"]) is not list:
        raise FrameError("malformed", "rules is a list")
    if type(value["matched"]) is not list or not all(type(m) is list for m in value["matched"]):
        raise FrameError("malformed", "matched is a list of lists")
    return Norm(value["artifact"], value["host"], value["channel"], value["lane"], value["columns"], value["attrs"],
                value["summary"], tuple(EventTime(*t) for t in times), tuple(tuple(i) for i in issues),
                tuple(value["rules"]), value["fqdn"], tuple(tuple(m) for m in value["matched"]))


def take(stream: BinaryIO, size: int) -> bytes:
    """The next ``size`` bytes of ``stream``; fewer only when it ends first. A pipe may hand out
    less than was asked for, so this asks again."""
    parts = []
    left = size
    while left:
        part = stream.read(left)
        if not part:
            break
        parts.append(part)
        left -= len(part)
    return b"".join(parts)


def read(stream: BinaryIO) -> Iterator[Frame]:
    """The frames in ``stream`` until it ends. Raises ``FrameError`` on anything that is not a frame,
    including an end in the middle of one. Reads no byte beyond the frame it hands out."""
    while True:
        head = take(stream, _LENGTH.size)
        if not head:
            return
        if len(head) < _LENGTH.size:
            raise FrameError("truncated", "the stream ends inside a length")
        (size,) = _LENGTH.unpack(head)
        if not 1 <= size <= FRAME_MAX:
            raise FrameError("bad_length", str(size))
        body = take(stream, size)
        if len(body) < size:
            raise FrameError("truncated", f"{len(body)} of {size} bytes")
        yield decode(body)
