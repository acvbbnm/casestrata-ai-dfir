"""What a query over the evidence gives back, and what it is asked with (docs/spec/05_DESIGN_SPEC.md 8).

Every function that hands out evidence rows returns a ``QueryPage`` or an ``AnalysisResult``. A
bare list cannot say whether it is all there is, so the static check refuses one (architecture 2.2,
rule 6). What the envelope says:

    total, total_kind   how many match: ``exact``, at least so many (``lower_bound``), or ``unknown``
    scan_complete       the predicate was evaluated over everything it applies to
    has_more            there is a next page (normal paging, not a loss)
    completeness        whether the log units the query touches were read whole (8.4)
    coverage            those units, one entry each
    generation          the evidence generation the page was read at

Only ``total == 0``, ``exact``, ``scan_complete`` and ``complete`` together may be read as "none"
(8.2 rule 3, ``QueryPage.says_none``).

A ``Filter`` is the shape of a question; ``Filter.of(mapping)`` checks one that came from outside.
A cursor is opaque to the caller: ``{v, filter_sha256, segment, last_key, generation}`` in base64url.
A cursor made for another filter is ``E_CURSOR_INVALID``; one made at another generation still
works (keyset) and the page says ``generation_changed``.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Generic, Literal, Protocol, TypeVar

from casestrata.core.errors import CaseStrataError

PAGE_DEFAULT = 200
PAGE_MAX = 1000
BUDGET_S = 1.0          # a page's time budget (8.2 rule 2)
BUDGET_MAX_S = 10.0
CURSOR_VERSION = 1
TEXT_MAX = 1000         # one value of a filter
VALUES_MAX = 100        # values of one filter field

Completeness = Literal["complete", "incomplete", "unknown"]
TotalKind = Literal["exact", "lower_bound", "unknown"]
Row = Mapping[str, Any]
T = TypeVar("T")

ORIGINS = ("original", "tool_output", "query_export")
_ATTR_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


@dataclass(frozen=True)
class Spent:
    rows_visited: int = 0
    elapsed_ms: float = 0.0
    bytes: int = 0


@dataclass(frozen=True)
class UnitCoverage:
    """One log unit a query touched (9.1) and what is known of how whole it is."""
    host: str
    artifact: str
    channel: str
    scope: str
    coverage_basis: str                 # observed | declared | none
    first_us: int | None
    last_us: int | None
    event_count: int
    streams: Mapping[str, int]          # sealed streams of the unit by state
    warnings: Mapping[str, int]         # degraded and blocking warnings of those streams
    gaps: tuple[str, ...]               # kinds of the unit's gaps that meet the window
    completeness: Completeness
    reasons: tuple[str, ...]            # why it is not complete
    declared: tuple[Mapping[str, Any], ...] = ()   # the declarations of a derived unit's streams


@dataclass(frozen=True)
class QueryPage:
    rows: tuple[Row, ...]
    total: int | None
    total_kind: TotalKind
    scan_complete: bool
    has_more: bool
    next_cursor: str | None
    excluded: Mapping[str, int]
    completeness: Completeness
    coverage: tuple[UnitCoverage, ...]
    generation: int
    generation_changed: bool
    spent: Spent
    unclassified: int = 0               # streams nobody could classify: counted, never held against completeness
    reasons: tuple[str, ...] = ()       # why the query as a whole is not complete

    @property
    def says_none(self) -> bool:
        """The only reading under which "there is none" may be said (8.2 rule 3)."""
        return (self.total == 0 and self.total_kind == "exact" and self.scan_complete
                and self.completeness == "complete")

    def to_json(self) -> dict[str, Any]:
        out = asdict(self)
        out["says_none"] = self.says_none
        return out

    def cursor_after(self, count: int) -> str | None:
        """The cursor that goes on after the first ``count`` rows of this page: for whoever hands out fewer
        rows than the page holds (an answer cut to a size in bytes). None when the page does not know where
        its rows stand (``placed``). The rows were asked for a second time, with the smaller limit, to get
        that cursor: the page, its count and its coverage were made twice."""
        places = getattr(self, "_places", None)
        if places is None:
            return None
        key, keys, generation, counted = places
        if not 1 <= count <= len(keys):
            return None
        segment, last = keys[count - 1]
        return encode_cursor(key, Position(segment, tuple(last), generation, counted))


def placed(page: QueryPage, key: str, keys: Sequence[tuple[str, Sequence[int]]], generation: int,
           counted: Mapping[str, Any]) -> QueryPage:
    """``page`` with where each of its rows stands ((segment, last key) of each, in order), the key its
    cursors are bound to and the count they carry: what ``cursor_after`` makes a cursor of. It is beside the
    fields of the page, in none of its forms (``to_json``)."""
    if len(keys) == len(page.rows):
        object.__setattr__(page, "_places", (key, tuple(keys), generation, dict(counted)))
    return page


@dataclass(frozen=True)
class ScanReport:
    rows_considered: int
    rows_total: int
    complete: bool
    sampled: bool
    stopped_by: Literal["end", "time_budget", "row_budget", "cancelled"]


@dataclass(frozen=True)
class AnalysisResult(Generic[T]):
    items: tuple[T, ...]
    scan: ScanReport
    completeness: Completeness
    coverage: tuple[UnitCoverage, ...]
    generation: int
    params_sha256: str
    # What the result cannot vouch for, as codes and their detail (a name shared by two identities,
    # a session ID numbered per machine ...). Structured, like absence reasons, so it can be counted.
    notes: tuple[Mapping[str, Any], ...] = ()

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


class Reader(Protocol):
    """An evidence connection (core.connect.open_evidence). The analysis modules take one and hand it
    to the query layer; they never run SQL on it themselves (architecture 2.2, rule 1)."""

    def execute(self, sql: str, parameters: Any = ..., /) -> Any: ...


def params_sha256(**params: Any) -> str:
    """The hash of what an analysis was asked, for ``AnalysisResult.params_sha256``."""
    return hashlib.sha256(json.dumps(params, sort_keys=True, ensure_ascii=False, default=str,
                                     separators=(",", ":")).encode()).hexdigest()


def _values(name: str, value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = (value,)
    if not isinstance(value, (list, tuple)) or len(value) > VALUES_MAX:
        raise _invalid(f"{name}은(는) 값 하나나 {VALUES_MAX}개까지의 목록입니다", field=name)
    out = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            raise _invalid(f"{name}은(는) 텍스트를 받습니다", field=name)
        item = str(item)
        if not item or len(item) > TEXT_MAX or "\x00" in item:
            raise _invalid(f"{name}에 빈 값, 너무 긴 값, NUL 문자가 있습니다", field=name)
        out.append(item)
    return tuple(dict.fromkeys(out))


def _numbers(name: str, value: Any) -> tuple[int, ...]:
    """Whole numbers (a port, a logon type): one or a list. A number written as text is taken as the number."""
    if value is None:
        return ()
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        value = (value,)
    if not isinstance(value, (list, tuple)) or len(value) > VALUES_MAX:
        raise _invalid(f"{name}은(는) 수 하나나 {VALUES_MAX}개까지의 목록입니다", field=name)
    out = []
    for item in value:
        if isinstance(item, str) and item.strip().lstrip("-").isdigit() and len(item) <= 12:
            item = int(item)
        if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 2 ** 32:
            raise _invalid(f"{name}은(는) 0 이상의 수를 받습니다", field=name)
        out.append(item)
    return tuple(dict.fromkeys(out))


def _time(name: str, value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or abs(value) > 2 ** 62:
        raise _invalid(f"{name}은(는) 1970년 UTC부터의 마이크로초입니다", field=name)
    return value


@dataclass(frozen=True)
class Filter:
    """What rows a query is about. Empty fields do not narrow. Values of one field are alternatives;
    fields together all hold. Time is ``from_us <= ts_us < to_us``: a row whose time is not known in
    UTC cannot be in a window, and a page with a window counts those rows in ``excluded['no_time']``."""
    hosts: tuple[str, ...] = ()
    artifacts: tuple[str, ...] = ()
    channels: tuple[str, ...] = ()
    lanes: tuple[str, ...] = ()
    event_codes: tuple[str, ...] = ()
    event_types: tuple[str, ...] = ()
    outcomes: tuple[str, ...] = ()
    accounts: tuple[str, ...] = ()      # actor or target
    actors: tuple[str, ...] = ()
    targets: tuple[str, ...] = ()
    ips: tuple[str, ...] = ()           # source or destination
    src_ips: tuple[str, ...] = ()
    dst_ips: tuple[str, ...] = ()
    processes: tuple[str, ...] = ()     # process_name, case folded
    sessions: tuple[str, ...] = ()
    hashes: tuple[str, ...] = ()        # file_hash, case folded
    origins: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()         # matched by one of these rules (rule_uid)
    detected: bool | None = None        # True: matched by some rule
    dst_ports: tuple[int, ...] = ()     # the port a connection went to
    logon_types: tuple[int, ...] = ()   # how a Windows logon came (3 over the network, 10 by RDP ...)
    attrs: tuple[tuple[str, str], ...] = ()   # attrs.<key> equals the text (no index: a scan)
    contains: str | None = None         # substring of command_line, file_path, process_path, summary (a scan)
    from_us: int | None = None
    to_us: int | None = None

    LISTS = ("hosts", "artifacts", "channels", "lanes", "event_codes", "event_types", "outcomes", "accounts",
             "actors", "targets", "ips", "src_ips", "dst_ips", "processes", "sessions", "hashes", "origins", "rules")
    NUMBERS = ("dst_ports", "logon_types")

    @classmethod
    def of(cls, value: Mapping[str, Any] | Filter | None) -> Filter:
        """A filter from what a caller sent, checked. Unknown keys are refused, not ignored: a
        misspelt field that narrowed nothing would read as an answer to the narrower question."""
        if isinstance(value, Filter):
            return value
        if value is not None and not isinstance(value, Mapping):
            raise _invalid("필터는 객체입니다")
        value = dict(value or {})
        known = {f.name for f in fields(cls)}
        unknown = sorted(set(value) - known)
        if unknown:
            raise _invalid("모르는 필터 필드입니다", fields=unknown[:10], allowed=sorted(known))
        made: dict[str, Any] = {name: _values(name, value.get(name)) for name in cls.LISTS}
        if any(o not in ORIGINS for o in made["origins"]):
            raise _invalid("origins는 original, tool_output, query_export 가운데에서 고릅니다", field="origins")
        attrs = value.get("attrs") or ()
        if isinstance(attrs, Mapping):
            attrs = tuple(attrs.items())
        if not isinstance(attrs, (list, tuple)) or len(attrs) > VALUES_MAX:
            raise _invalid("attrs는 속성: 값 객체입니다", field="attrs")
        pairs = []
        for pair in attrs:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2 or not isinstance(pair[0], str) \
                    or not _ATTR_KEY.fullmatch(pair[0]):
                raise _invalid("attrs의 키는 속성 이름입니다", field="attrs")
            if not isinstance(pair[1], (str, int)) or isinstance(pair[1], bool):
                raise _invalid("attrs의 값은 텍스트 하나입니다(목록은 첫 값만 남습니다)", field="attrs")
            pairs.append((pair[0], _values("attrs", pair[1])[0]))
        made["attrs"] = tuple(sorted(pairs))
        contains = value.get("contains")
        if contains is not None:
            if not isinstance(contains, str) or not contains or len(contains) > TEXT_MAX or "\x00" in contains:
                raise _invalid("contains는 비어 있지 않은 텍스트입니다", field="contains")
        made["contains"] = contains
        detected = value.get("detected")
        if detected is not None and not isinstance(detected, bool):
            raise _invalid("detected는 true나 false입니다", field="detected")
        made["detected"] = detected
        for name in cls.NUMBERS:
            made[name] = _numbers(name, value.get(name))
        made["from_us"] = _time("from_us", value.get("from_us"))
        made["to_us"] = _time("to_us", value.get("to_us"))
        if made["from_us"] is not None and made["to_us"] is not None and made["from_us"] >= made["to_us"]:
            raise _invalid("from_us는 to_us보다 앞이어야 합니다", field="from_us")
        return cls(**made)

    @property
    def windowed(self) -> bool:
        return self.from_us is not None or self.to_us is not None

    @property
    def scans(self) -> bool:
        """The filter has a predicate no index answers (8.2 rule 2)."""
        return bool(self.attrs or self.contains)

    def canonical(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if value in ((), None):
                continue
            out[f.name] = [list(p) for p in value] if f.name == "attrs" else (
                sorted(value) if isinstance(value, tuple) else value)
        return out

    def sha256(self, **extra: Any) -> str:
        body = {"filter": self.canonical(), **extra}
        return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False,
                                         separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Position:
    """Where a page stopped: the segment (``timed`` rows in UTC order, then ``untimed`` rows) and
    the last key read in it."""
    segment: Literal["timed", "untimed"] = "timed"
    last_key: tuple[int, ...] | None = None
    generation: int = 0
    counted: Mapping[str, Any] = field(default_factory=dict)


# The count a cursor carries is the server's, not the caller's: a forged "0, done" would read as an
# exact zero. It is signed with a key of this process; a count without a good signature is dropped
# and counted again (the position itself is only a place to go on from and needs no signature).
_COUNT_KEY = secrets.token_bytes(32)


def _count_mac(filter_sha256: str, counted: Mapping[str, Any]) -> str:
    body = json.dumps({"f": filter_sha256, "c": counted}, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(_COUNT_KEY, body, hashlib.sha256).hexdigest()[:32]


def encode_cursor(filter_sha256: str, position: Position) -> str:
    body = {"v": CURSOR_VERSION, "filter_sha256": filter_sha256, "segment": position.segment,
            "last_key": list(position.last_key) if position.last_key is not None else None,
            "generation": position.generation}
    if position.counted:
        body["counted"] = dict(position.counted)
        body["counted_mac"] = _count_mac(filter_sha256, body["counted"])
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode_cursor(cursor: str, filter_sha256: str) -> Position:
    """The position a cursor names, or E_CURSOR_INVALID when it is damaged or belongs to another
    question."""
    def bad(why: str) -> CaseStrataError:
        return CaseStrataError("E_CURSOR_INVALID", why)
    if not isinstance(cursor, str) or not cursor or len(cursor) > 4096:
        raise bad("커서가 텍스트가 아닙니다")
    try:
        body = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    except (ValueError, UnicodeDecodeError) as exc:
        raise bad("커서가 손상됐습니다") from exc
    if not isinstance(body, dict) or body.get("v") != CURSOR_VERSION:
        raise bad("다른 판의 커서입니다. 처음부터 다시 읽으세요")
    if body.get("filter_sha256") != filter_sha256:
        raise bad("다른 필터의 커서입니다. 같은 필터로 이어 읽으세요")
    segment, key, generation = body.get("segment"), body.get("last_key"), body.get("generation")
    if segment not in ("timed", "untimed") or isinstance(generation, bool) or not isinstance(generation, int):
        raise bad("커서가 손상됐습니다")
    if key is not None:
        size = 2 if segment == "timed" else 1
        if not isinstance(key, list) or len(key) != size or not all(
                isinstance(k, int) and not isinstance(k, bool) for k in key):
            raise bad("커서가 손상됐습니다")
        key = tuple(key)
    counted = body.get("counted") or {}
    if not isinstance(counted, dict):
        raise bad("커서가 손상됐습니다")
    for state in counted.values():
        if not (isinstance(state, list) and len(state) == 3 and all(
                isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in state[:2])
                and isinstance(state[2], bool)):
            raise bad("커서가 손상됐습니다")
    if counted and not hmac.compare_digest(str(body.get("counted_mac", "")), _count_mac(filter_sha256, counted)):
        counted = {}    # not this server's count: counted again
    return Position(segment, key, generation, counted)


def page_size(limit: Any) -> int:
    if limit is None:
        return PAGE_DEFAULT
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= PAGE_MAX:
        raise _invalid(f"limit은 1~{PAGE_MAX}입니다", field="limit")
    return limit


def budget_of(seconds: Any) -> float:
    if seconds is None:
        return BUDGET_S
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not 0 < seconds <= BUDGET_MAX_S:
        raise _invalid(f"budget은 {BUDGET_MAX_S}초까지입니다", field="budget")
    return float(seconds)
