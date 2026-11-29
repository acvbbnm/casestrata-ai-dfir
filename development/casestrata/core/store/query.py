"""The one module that reads ``events`` (docs/spec/05_DESIGN_SPEC.md 8).

Rows come in ``(ts_us, event_id)`` order: the rows whose UTC time is known (segment ``timed``), then
the rows whose time is not (segment ``untimed``, by ``event_id``). A filter with a time window has no
``untimed`` segment; those rows are counted in ``excluded['no_time']`` instead. Only rows of sealed
streams are seen (5.7).

Predicates an index answers go in the SQL. Those it does not (``attrs``, ``contains``, the phrase
check of a search) are evaluated row by row in batches, so a page stops at its time budget with
what it found and a cursor after the last row it looked at, never silently (8.2 rule 2). The count
of a page is ``exact`` when it finished in the budget and ``lower_bound`` otherwise, and the next
page's cursor carries on counting where it stopped.

All of a page is read in one read transaction (8.2 rule 9).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, fields
from typing import Any

from casestrata.core import coverage, ids
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.query import (BUDGET_MAX_S, AnalysisResult, Filter, Position, QueryPage, Row, ScanReport,
                                   Spent, UnitCoverage, budget_of, decode_cursor, encode_cursor, page_size,
                                   params_sha256)

COLUMNS = ("event_code", "event_type", "outcome", "actor_account", "target_account", "logon_type", "session_id",
           "src_ip", "src_port", "dst_ip", "dst_port", "domain", "process_name", "process_path", "command_line",
           "pid", "parent_pid", "parent_name", "file_path", "file_hash", "registry_key")
TEXT_COLUMNS = ("command_line", "file_path", "process_path", "summary")
BATCH = 2000            # rows looked at per step of a scan
COUNT_CHUNK = 50_000    # event ids per step of a count
SEALED = "e.stream_id NOT IN (SELECT stream_id FROM streams WHERE sealed = 0)"
_ROW = ("SELECT e.event_id, e.event_uid, s.stream_uid, s.origin, coalesce(h.name, ''), u.channel, u.scope, "
        "e.artifact, e.lane, e.ts_us, e.ts_naive_us, e.ts_unc_us, e.ts_raw, e.time_kind, e.tz_basis, e.tz_conf, "
        "e.interp_rev, e.summary, e.attrs, (SELECT group_concat(r.rule_uid, char(10)) FROM detections d JOIN rules r "
        "ON r.rule_id = d.rule_id WHERE d.event_id = e.event_id), " + ", ".join(f"e.{c}" for c in COLUMNS) +
        " FROM events e JOIN streams s ON s.stream_id = e.stream_id JOIN log_units u ON u.unit_id = e.unit_id "
        "LEFT JOIN hosts h ON h.host_id = e.host_id")


class _Stopped(Exception):
    """The time budget ran out inside one statement."""


@dataclass
class Conditions:
    """A filter as SQL: what an index answers (``where``) and what is looked at row by row
    (``residual`` in SQL, ``check`` in Python on the raw record)."""
    where: list[str] = field(default_factory=list)
    args: list[Any] = field(default_factory=list)
    residual: list[str] = field(default_factory=list)
    residual_args: list[Any] = field(default_factory=list)
    check: Callable[[sqlite3.Connection, int], bool | None] | None = None   # None: out of budget

    def add(self, clause: str, *args: Any) -> None:
        self.where.append(clause)
        self.args.extend(args)

    @property
    def scans(self) -> bool:
        return bool(self.residual or self.check)


def _in(column: str, values: Sequence[Any]) -> str:
    return f"{column} IN ({','.join('?' * len(values))})"


def conditions(flt: Filter, *, with_time: bool = True) -> Conditions:
    c = Conditions()
    c.add(SEALED)
    if flt.hosts:
        c.add(f"e.host_id IN (SELECT host_id FROM hosts WHERE {_in('name COLLATE NOCASE', flt.hosts)})", *flt.hosts)
    if flt.channels:
        c.add(f"e.unit_id IN (SELECT unit_id FROM log_units WHERE {_in('channel', flt.channels)})", *flt.channels)
    if flt.origins:
        c.add(f"e.stream_id IN (SELECT stream_id FROM streams WHERE {_in('origin', flt.origins)})", *flt.origins)
    for column, values in (("artifact", flt.artifacts), ("lane", flt.lanes), ("event_code", flt.event_codes),
                           ("event_type", flt.event_types), ("outcome", flt.outcomes),
                           ("src_ip", flt.src_ips), ("dst_ip", flt.dst_ips), ("session_id", flt.sessions)):
        if values:
            c.add(_in(f"e.{column}", values), *values)
    # Windows names accounts and programs without regard to case (Prefetch writes EVIL.EXE, 4688
    # evil.exe): a case-sensitive match here would make absence say "absent" of a case variant.
    # NOCASE folds ASCII only, and the BINARY indexes are not used for it.
    for column, values in (("actor_account", flt.actors), ("target_account", flt.targets),
                           ("process_name", flt.processes)):
        if values:
            c.add(_in(f"e.{column} COLLATE NOCASE", values), *values)
    if flt.hashes:  # a hash is the same in either case; the index is on the value as written
        variants = tuple(dict.fromkeys(v for h in flt.hashes for v in (h, h.lower(), h.upper())))
        c.add(_in("e.file_hash", variants), *variants)
    if flt.accounts:
        c.add(f"({_in('e.actor_account COLLATE NOCASE', flt.accounts)} OR "
              f"{_in('e.target_account COLLATE NOCASE', flt.accounts)})", *flt.accounts, *flt.accounts)
    if flt.detected is not None:
        c.add(("" if flt.detected else "NOT ") + "EXISTS (SELECT 1 FROM detections d WHERE d.event_id = e.event_id)")
    if flt.rules:
        c.add("EXISTS (SELECT 1 FROM detections d JOIN rules r ON r.rule_id = d.rule_id WHERE d.event_id = e.event_id "
              f"AND {_in('r.rule_uid', flt.rules)})", *flt.rules)
    if flt.ips:
        c.add(f"({_in('e.src_ip', flt.ips)} OR {_in('e.dst_ip', flt.ips)})", *flt.ips, *flt.ips)
    if with_time and flt.from_us is not None:
        c.add("e.ts_us >= ?", flt.from_us)
    if with_time and flt.to_us is not None:
        c.add("e.ts_us < ?", flt.to_us)
    for key, value in flt.attrs:
        c.residual.append("CAST(json_extract(e.attrs, ?) AS TEXT) = ?")
        c.residual_args += [f"$.{key}", value]
    if flt.contains:
        needle = fold(flt.contains)
        c.residual.append("(" + " OR ".join(f"instr(cs_fold(e.{col}), ?) > 0" for col in TEXT_COLUMNS)
                          + ")")
        c.residual_args += [needle] * len(TEXT_COLUMNS)
    return c


def fold(text: Any) -> str:
    """Case folded the same way for the needle and the data (Unicode, not only ASCII)."""
    return text.casefold() if isinstance(text, str) else ""


def _ready(conn: sqlite3.Connection) -> None:
    """The functions the SQL of this module calls, on this connection."""
    conn.create_function("cs_fold", 1, fold, deterministic=True)


@contextmanager
def _deadline(conn: sqlite3.Connection, at: float) -> Iterator[None]:
    conn.set_progress_handler(lambda: 1 if time.monotonic() > at else 0, 1000)
    try:
        yield
    except sqlite3.OperationalError as exc:
        if "interrupt" in str(exc).lower():
            raise _Stopped() from exc
        raise
    finally:
        conn.set_progress_handler(None, 0)


def generation(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()
    return int(row[0]) if row else 0


def _segment(name: str, key: tuple[int, ...] | None) -> tuple[str, list[Any], str]:
    if name == "timed":
        clause, args = "e.ts_us IS NOT NULL", []
        if key is not None:
            clause += " AND (e.ts_us > ? OR (e.ts_us = ? AND e.event_id > ?))"
            args = [key[0], key[0], key[1]]
        return clause, args, "e.ts_us, e.event_id"
    clause, args = "e.ts_us IS NULL", []
    if key is not None:
        clause += " AND e.event_id > ?"
        args = [key[0]]
    return clause, args, "e.event_id"


@dataclass
class _Found:
    keys: list[tuple[int, tuple[int, ...]]]   # (event_id, key)
    last: tuple[int, ...] | None              # the last key looked at
    ended: bool                               # the segment has nothing after ``last``
    stopped: bool                             # the budget ran out
    visited: int


def _walk(conn: sqlite3.Connection, c: Conditions, segment: str, key: tuple[int, ...] | None, want: int,
          deadline: float) -> _Found:
    """Up to ``want`` matching rows of ``segment`` after ``key``, in order."""
    found: list[tuple[int, tuple[int, ...]]] = []
    visited, last = 0, key
    where = " AND ".join(c.where)
    while len(found) < want:
        clause, args, order = _segment(segment, last)
        keycols = "e.ts_us, e.event_id" if segment == "timed" else "e.event_id"
        if not c.scans:
            sql = f"SELECT e.event_id, {keycols} FROM events e WHERE {where} AND {clause} ORDER BY {order} LIMIT ?"
            try:
                with _deadline(conn, deadline):
                    rows = conn.execute(sql, [*c.args, *args, want - len(found)]).fetchall()
            except _Stopped:
                return _Found(found, last, False, True, visited)
            visited += len(rows)
            found += [(row[0], tuple(row[1:])) for row in rows]
            if rows:
                last = tuple(rows[-1][1:])
            return _Found(found, last, len(found) < want, False, visited)
        flag = " AND ".join(c.residual) or "1"
        sql = (f"SELECT e.event_id, {keycols}, ({flag}), e.raw_id FROM events e WHERE {where} AND {clause} "
               f"ORDER BY {order} LIMIT ?")
        try:
            with _deadline(conn, deadline):
                rows = conn.execute(sql, [*c.residual_args, *c.args, *args, BATCH]).fetchall()
        except _Stopped:
            return _Found(found, last, False, True, visited)
        size = 3 if segment == "timed" else 2
        for row in rows:
            if time.monotonic() > deadline:
                return _Found(found, last, False, True, visited)
            ok = bool(row[size])
            if ok and c.check is not None:
                verdict = c.check(conn, row[size + 1])
                if verdict is None:  # the check's own budget ran out: stop before this row
                    return _Found(found, last, False, True, visited)
                ok = verdict
            visited += 1
            row_key = tuple(row[1:size])
            last = row_key
            if ok:
                found.append((row[0], row_key))
                if len(found) == want:
                    return _Found(found, last, False, False, visited)
        if len(rows) < BATCH:
            return _Found(found, last, True, False, visited)
    return _Found(found, last, False, False, visited)


def _count(conn: sqlite3.Connection, c: Conditions, segment: str, state: list[Any] | None,
           deadline: float) -> list[Any]:
    """``[counted, after_event_id, done]``: how many rows of ``segment`` match, carried on from
    ``state``. Without a scan predicate one statement; with one, ranges of event ids, so it can stop
    at the budget and go on next time."""
    counted, after, done = state if state else (0, 0, False)
    if done:
        return [counted, after, done]
    where = " AND ".join(c.where)
    clause = "e.ts_us IS NOT NULL" if segment == "timed" else "e.ts_us IS NULL"
    if not c.scans:
        try:
            with _deadline(conn, deadline):
                n = conn.execute(f"SELECT count(*) FROM events e WHERE {where} AND {clause}", c.args).fetchone()[0]
        except _Stopped:
            return [0, 0, False]
        return [n, 0, True]
    top = conn.execute("SELECT coalesce(max(event_id), 0) FROM events").fetchone()[0]
    flag = " AND ".join(c.residual) or "1"
    while after < top:
        if time.monotonic() > deadline:
            return [counted, after, False]
        high = after + COUNT_CHUNK
        sql = (f"SELECT e.event_id, e.raw_id FROM events e WHERE e.event_id > ? AND e.event_id <= ? AND {where} "
               f"AND {clause} AND {flag} ORDER BY e.event_id")
        try:
            with _deadline(conn, deadline):
                rows = conn.execute(sql, [after, high, *c.args, *c.residual_args]).fetchall()
        except _Stopped:
            return [counted, after, False]
        if c.check is not None:
            for index, (event_id, raw_id) in enumerate(rows):
                # one row at least each time, so that a slow check still moves on
                verdict = None if index and time.monotonic() > deadline else c.check(conn, raw_id)
                if verdict is None:
                    return [counted, after, False]
                counted += 1 if verdict else 0
                after = event_id
        else:
            counted += len(rows)
        after = high
    return [counted, after, True]


def _rows(conn: sqlite3.Connection, event_ids: Sequence[int]) -> tuple[Row, ...]:
    if not event_ids:
        return ()
    found = {}
    for start in range(0, len(event_ids), 500):
        part = event_ids[start:start + 500]
        for row in conn.execute(f"{_ROW} WHERE e.event_id IN ({','.join('?' * len(part))})", part):
            found[row[0]] = _row(row)
    return tuple(found[i] for i in event_ids if i in found)


def _row(row: Sequence[Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "cite": ids.format_cite("ev", row[1]), "stream": ids.format_cite("st", row[2]), "origin": row[3],
        "host": row[4], "channel": row[5], "scope": row[6], "artifact": row[7], "lane": row[8],
        "ts_us": row[9], "ts_naive_us": row[10], "ts_unc_us": row[11], "ts_raw": row[12], "time_kind": row[13],
        "tz_basis": row[14], "tz_conf": row[15], "interp_rev": row[16], "summary": row[17],
        "attrs": json.loads(row[18]) if row[18] else {},
        "rules": sorted(row[19].split("\n")) if row[19] else []}
    for name, value in zip(COLUMNS, row[20:]):
        if value is not None:
            out[name] = value
    return out


def run(conn: sqlite3.Connection, flt: Filter, c: Conditions, key: str, cursor: str | None, limit: int,
        budget: float, untimed: Conditions | None = None, count: bool = True) -> QueryPage:
    """A page of the rows ``c`` selects. ``key`` is what the cursor is bound to; ``untimed`` the
    conditions without the time window (for counting what the window leaves out). ``count=False``
    leaves the count out (``total_kind='unknown'``, ``scan_complete`` false): for the later pages
    of a scan that counted on its first."""
    started = time.monotonic()
    deadline = started + budget
    _ready(conn)
    with reading(conn):
        now = generation(conn)
        position = decode_cursor(cursor, key) if cursor else Position(generation=now)
        segments = ("timed",) if flt.windowed else ("timed", "untimed")
        if position.segment not in segments:
            raise CaseStrataError("E_CURSOR_INVALID", "커서가 손상됐습니다")
        picked: list[tuple[int, tuple[int, ...]]] = []
        visited = 0
        segment, last = position.segment, position.last_key
        stopped = False
        while True:
            found = _walk(conn, c, segment, last, limit + 1 - len(picked), deadline)
            visited += found.visited
            picked += [(event_id, k) for event_id, k in found.keys]
            last = found.last
            if found.stopped:
                stopped = True
                break
            if len(picked) > limit or not found.ended:
                break
            index = segments.index(segment)
            if index + 1 == len(segments):
                break
            segment, last = segments[index + 1], None

        if len(picked) > limit:
            picked = picked[:limit]
            # a timed key has two parts, an untimed one one
            next_position = Position("timed" if len(picked[-1][1]) == 2 else "untimed", picked[-1][1], now)
            has_more = True
        elif stopped:
            next_position = Position(segment, last, now)
            has_more = True
        else:
            next_position, has_more = None, False

        # The count: carried on from the cursor while the generation is the same.
        carried = position.counted if position.generation == now else {}
        counted: dict[str, Any] = {}
        count_deadline = max(deadline, time.monotonic() + budget / 4)
        total, complete = 0, count
        for seg in segments if count else ():
            state = _count(conn, c, seg, carried.get(seg), count_deadline)
            counted[seg] = state
            total += state[0]
            complete = complete and state[2]
        excluded: dict[str, int] = {}
        if count and flt.windowed and untimed is not None:
            state = _count(conn, untimed, "untimed", carried.get("no_time"), count_deadline)
            counted["no_time"] = state
            excluded["no_time"] = state[0]
            complete = complete and state[2]
        if c.check is not None and getattr(c.check, "unverified", 0):
            complete = False    # rows whose raw text could not be read were kept, not dropped
        if count and not complete and next_position is None:
            # nothing more to page, but more to count: a cursor that only counts
            next_position = Position(segments[-1], last if segment == segments[-1] else None, now)
        if next_position is not None:
            next_position = Position(next_position.segment, next_position.last_key, now,
                                     counted if count else {})
        cover = coverage.measure(conn, flt)
        rows = _rows(conn, [event_id for event_id, _ in picked])
    total_kind = "exact" if complete else ("lower_bound" if total else "unknown")
    return QueryPage(
        rows=rows, total=total if complete or total else None, total_kind=total_kind, scan_complete=complete,
        has_more=has_more, next_cursor=encode_cursor(key, next_position) if next_position else None,
        excluded=excluded, completeness=cover.completeness, coverage=cover.units, generation=now,
        generation_changed=position.generation != now, unclassified=cover.unclassified, reasons=cover.reasons,
        spent=Spent(rows_visited=visited, elapsed_ms=round((time.monotonic() - started) * 1000, 3)))


def select_events(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None = None, *,
                  cursor: str | None = None, limit: int | None = None, budget: float | None = None) -> QueryPage:
    """A page of the events ``flt`` selects (8.1, 8.2)."""
    flt = Filter.of(flt)
    return run(conn, flt, conditions(flt), flt.sha256(kind="events"), cursor, page_size(limit), budget_of(budget),
               untimed=conditions(flt, with_time=False))


@dataclass(frozen=True)
class Count:
    total: int | None
    total_kind: str
    scan_complete: bool


def count_events(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None = None, *,
                 budget: float | None = None) -> Count:
    """How many events ``flt`` selects, within the budget."""
    flt = Filter.of(flt)
    c = conditions(flt)
    deadline = time.monotonic() + budget_of(budget)
    _ready(conn)
    with reading(conn):
        total, complete = 0, True
        for seg in ("timed",) if flt.windowed else ("timed", "untimed"):
            state = _count(conn, c, seg, None, deadline)
            total += state[0]
            complete = complete and state[2]
    if complete:
        return Count(total, "exact", True)
    return Count(total or None, "lower_bound" if total else "unknown", False)


def get_event(conn: sqlite3.Connection, event_uid: bytes | str) -> Row | None:
    """One visible event by its uid (bytes) or citation (``ev:<hex>``); None when there is none."""
    if isinstance(event_uid, str):
        cite = ids.parse_cite(event_uid)
        if cite.kind != "ev":
            raise CaseStrataError("E_INVALID_PARAMS", "이벤트 인용은 ev:로 시작합니다")
        event_uid = cite.uid
    with reading(conn):
        row = conn.execute(f"{_ROW} WHERE e.event_uid = ? AND {SEALED}", (bytes(event_uid),)).fetchone()
    return _row(row) if row else None


# --- for the analysis modules: everything a filter selects, within a budget -----------------------

SCAN_BUDGET_S = 10.0
SCAN_ROWS = 200_000
SCAN_PAGE = 1000
GROUP_KEYS = {"lane": "e.lane", "artifact": "e.artifact", "event_code": "e.event_code",
              "event_type": "e.event_type", "outcome": "e.outcome", "host": "coalesce(h.name, '')",
              "channel": "u.channel", "origin": "s.origin", "process_name": "e.process_name",
              "actor_account": "e.actor_account", "target_account": "e.target_account", "src_ip": "e.src_ip",
              "dst_ip": "e.dst_ip", "logon_type": "e.logon_type", "session_id": "e.session_id",
              "domain": "e.domain", "file_hash": "e.file_hash"}


@dataclass(frozen=True)
class Scanned:
    """All the rows a filter selects, or as many as the budgets allowed, and how far it got."""
    rows: tuple[Row, ...]
    scan: ScanReport
    completeness: str
    coverage: tuple[UnitCoverage, ...]
    generation: int


def scan(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None = None, *,
         budget: float = SCAN_BUDGET_S, rows: int = SCAN_ROWS) -> Scanned:
    """Page through everything ``flt`` selects until the end, the time budget or the row budget.
    What it did not reach is in ``scan`` (``complete`` false, ``stopped_by``), never dropped quietly.
    Only the first page counts (its count is ``rows_total`` when exact)."""
    flt = Filter.of(flt)
    deadline = time.monotonic() + budget
    out: list[Row] = []
    cursor, first, stopped = None, None, "end"
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            stopped = "time_budget"
            break
        if len(out) >= rows:
            stopped = "row_budget"
            break
        page = run(conn, flt, conditions(flt), flt.sha256(kind="events"), cursor, min(SCAN_PAGE, rows - len(out)),
                   min(left, BUDGET_MAX_S), untimed=conditions(flt, with_time=False), count=first is None)
        first = first or page
        out += page.rows
        cursor = page.next_cursor
        if not page.has_more or cursor is None:
            break
    total = first.total if first is not None and first.total_kind == "exact" else None
    report = ScanReport(rows_considered=len(out), rows_total=max(total or 0, len(out)), complete=stopped == "end",
                        sampled=False, stopped_by=stopped)
    return Scanned(tuple(out), report, first.completeness if first else "unknown",
                   first.coverage if first else (), first.generation if first else 0)


@dataclass(frozen=True)
class GroupCount:
    key: tuple[Any, ...]
    count: int


def group_counts(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None, by: Sequence[str], *,
                 bucket_us: int | None = None, budget: float = SCAN_BUDGET_S) -> AnalysisResult[GroupCount]:
    """How many events per value of ``by`` (and per time bucket of ``bucket_us`` when given), over
    the rows ``flt`` selects. An index-answerable filter is one statement; one with a scan predicate
    goes through ``scan`` and says how far it got."""
    flt = Filter.of(flt)
    keys = list(by)
    if not keys and bucket_us is None:
        raise CaseStrataError("E_INVALID_PARAMS", "필드나 시간 구간 하나 이상으로 묶어야 합니다")
    bad = [k for k in keys if k not in GROUP_KEYS]
    if bad:
        raise CaseStrataError("E_INVALID_PARAMS", "이 기준으로는 묶을 수 없습니다", {"by": bad})
    if bucket_us is not None and (isinstance(bucket_us, bool) or not isinstance(bucket_us, int) or bucket_us < 1):
        raise CaseStrataError("E_INVALID_PARAMS", "bucket_us는 양의 마이크로초입니다")
    params = params_sha256(kind="group_counts", filter=flt.canonical(), by=keys, bucket_us=bucket_us)
    c = conditions(flt)
    with reading(conn):
        now = generation(conn)
        cover = coverage.measure(conn, flt)
        if not c.scans:
            columns = [GROUP_KEYS[k] for k in keys]
            if bucket_us is not None:
                columns.append(f"(e.ts_us / {int(bucket_us)}) * {int(bucket_us)}")
            sql = (f"SELECT {', '.join(columns)}, count(*) FROM events e JOIN streams s ON s.stream_id = e.stream_id "
                   "JOIN log_units u ON u.unit_id = e.unit_id LEFT JOIN hosts h ON h.host_id = e.host_id "
                   f"WHERE {' AND '.join(c.where)} {'AND e.ts_us IS NOT NULL' if bucket_us else ''} "
                   f"GROUP BY {', '.join(str(i + 1) for i in range(len(columns)))} ORDER BY {len(columns) + 1} DESC")
            try:
                with _deadline(conn, time.monotonic() + budget):
                    found = conn.execute(sql, c.args).fetchall()
            except _Stopped:
                return AnalysisResult((), ScanReport(0, 0, False, False, "time_budget"), cover.completeness,
                                      cover.units, now, params)
            items = tuple(GroupCount(tuple(row[:-1]), row[-1]) for row in found)
            total = sum(i.count for i in items)
            return AnalysisResult(items, ScanReport(total, total, True, False, "end"), cover.completeness,
                                  cover.units, now, params)
    scanned = scan(conn, flt, budget=budget)
    tally: dict[tuple[Any, ...], int] = {}
    for row in scanned.rows:
        if bucket_us is not None and row.get("ts_us") is None:
            continue
        key = tuple(row.get(k) if k != "host" else row.get("host") for k in keys)
        if bucket_us is not None:
            key += ((row["ts_us"] // bucket_us) * bucket_us,)
        tally[key] = tally.get(key, 0) + 1
    items = tuple(GroupCount(k, n) for k, n in sorted(tally.items(), key=lambda kv: -kv[1]))
    return AnalysisResult(items, scanned.scan, scanned.completeness, scanned.coverage, scanned.generation, params)


@dataclass(frozen=True)
class RuleInfo:
    rule_uid: str
    title: str
    level: str | None
    state: str
    source: str


def rules_info(conn: sqlite3.Connection) -> Mapping[str, RuleInfo]:
    """The rules of the case's rulesets by uid (the latest ruleset's entry when a uid is in two)."""
    with reading(conn):
        return {uid: RuleInfo(uid, title, level, state, source) for uid, title, level, state, source in conn.execute(
            "SELECT r.rule_uid, r.title, r.level, r.state, s.source FROM rules r JOIN rulesets s "
            "ON s.ruleset_id = r.ruleset_id ORDER BY r.ruleset_id, r.rule_id")}


def hosts_info(conn: sqlite3.Connection) -> Mapping[str, Mapping[str, Any]]:
    """The hosts of the case by name: full name and time zone."""
    with reading(conn):
        return {name: {"fqdn": fqdn, "tz_name": tz, "tz_basis": basis} for name, fqdn, tz, basis in conn.execute(
            "SELECT name, fqdn, tz_name, tz_basis FROM hosts WHERE host_id <> 0 ORDER BY name")}


# --- file-system rows ($MFT) ----------------------------------------------------------------------

FS_COLUMNS = ("name", "path", "in_use", "is_dir", "size", "si_created_us", "si_modified_us", "si_changed_us",
              "si_accessed_us", "fn_created_us", "fn_modified_us", "fn_changed_us", "fn_accessed_us", "si_lt_fn",
              "usec_zero", "entry", "sequence", "parent_entry")
FS_CHUNK = 50_000


@dataclass(frozen=True)
class FileFilter:
    hosts: tuple[str, ...] = ()
    names: tuple[str, ...] = ()          # file name, case folded
    path_contains: str | None = None     # part of the path (a scan)
    stomped: bool | None = None          # $SI created before $FN created (si_lt_fn)
    usec_zero: bool | None = None        # $SI times with zero sub-seconds
    in_use: bool | None = None
    created_from_us: int | None = None   # $SI created in [from, to)
    created_to_us: int | None = None

    @classmethod
    def of(cls, value: Mapping[str, Any] | FileFilter | None) -> FileFilter:
        if isinstance(value, FileFilter):
            return value
        if value is not None and not isinstance(value, Mapping):
            raise CaseStrataError("E_INVALID_PARAMS", "파일 필터는 객체입니다")
        value = dict(value or {})
        known = {f.name for f in fields(cls)}
        if set(value) - known:
            raise CaseStrataError("E_INVALID_PARAMS", "모르는 파일 필터 필드입니다", {"fields": sorted(set(value) - known)})
        made: dict[str, Any] = {}
        for name in ("hosts", "names"):
            made[name] = Filter.of({"hosts": value.get(name)}).hosts if value.get(name) is not None else ()
        text = value.get("path_contains")
        if text is not None and (not isinstance(text, str) or not text or len(text) > 1000 or "\x00" in text):
            raise CaseStrataError("E_INVALID_PARAMS", "path_contains는 비어 있지 않은 텍스트입니다")
        made["path_contains"] = text
        for name in ("stomped", "usec_zero", "in_use"):
            flag = value.get(name)
            if flag is not None and not isinstance(flag, bool):
                raise CaseStrataError("E_INVALID_PARAMS", f"{name}은(는) true나 false입니다")
            made[name] = flag
        for name in ("created_from_us", "created_to_us"):
            at = value.get(name)
            if at is not None and (isinstance(at, bool) or not isinstance(at, int)):
                raise CaseStrataError("E_INVALID_PARAMS", f"{name}은(는) 마이크로초입니다")
            made[name] = at
        return cls(**made)


def _fs_where(flt: FileFilter) -> tuple[str, list[Any]]:
    clauses = ["f.fs_source_id IN (SELECT x.fs_source_id FROM fs_sources x JOIN streams s ON s.stream_id = x.stream_id "
               "WHERE s.sealed = 1)"]
    args: list[Any] = []
    if flt.hosts:
        clauses.append(f"f.fs_source_id IN (SELECT x.fs_source_id FROM fs_sources x JOIN hosts h ON h.host_id = x.host_id "
                       f"WHERE {_in('h.name COLLATE NOCASE', flt.hosts)})")
        args += flt.hosts
    if flt.names:
        clauses.append(_in("f.name COLLATE NOCASE", flt.names))
        args += flt.names
    for name, column in (("stomped", "si_lt_fn"), ("usec_zero", "usec_zero"), ("in_use", "in_use")):
        flag = getattr(flt, name)
        if flag is not None:
            clauses.append(f"f.{column} = ?")
            args.append(int(flag))
    if flt.created_from_us is not None:
        clauses.append("f.si_created_us >= ?")
        args.append(flt.created_from_us)
    if flt.created_to_us is not None:
        clauses.append("f.si_created_us < ?")
        args.append(flt.created_to_us)
    if flt.path_contains:
        clauses.append("instr(cs_fold(coalesce(f.path, f.name)), ?) > 0")
        args.append(fold(flt.path_contains))
    return " AND ".join(clauses), args


def select_files(conn: sqlite3.Connection, flt: FileFilter | Mapping[str, Any] | None = None, *,
                 cursor: str | None = None, limit: int | None = None, budget: float | None = None) -> QueryPage:
    """A page of the $MFT rows ``flt`` selects, in ``fs_id`` order, walked in ranges of ids so that a
    page stops at its budget where it got to (and the count likewise)."""
    flt = FileFilter.of(flt)
    limit, budget = page_size(limit), budget_of(budget)
    key = hashlib.sha256(json.dumps({"kind": "files", **{f.name: getattr(flt, f.name) for f in fields(flt)}},
                                    sort_keys=True, default=list).encode()).hexdigest()
    where, args = _fs_where(flt)
    _ready(conn)
    started = time.monotonic()
    deadline = started + budget
    with reading(conn):
        now = generation(conn)
        position = decode_cursor(cursor, key) if cursor else Position(generation=now)
        after = position.last_key[0] if position.last_key else 0
        top = conn.execute("SELECT coalesce(max(fs_id), 0) FROM fs_rows").fetchone()[0]
        picked: list[tuple] = []
        stopped = False
        while after < top and len(picked) <= limit:
            if time.monotonic() > deadline:
                stopped = True
                break
            high = after + FS_CHUNK
            rows = conn.execute(
                f"SELECT f.fs_id, f.fs_uid, coalesce(h.name, ''), {', '.join('f.' + c for c in FS_COLUMNS)} FROM fs_rows f "
                "JOIN fs_sources x ON x.fs_source_id = f.fs_source_id LEFT JOIN hosts h ON h.host_id = x.host_id "
                f"WHERE f.fs_id > ? AND f.fs_id <= ? AND {where} ORDER BY f.fs_id LIMIT ?",
                [after, high, *args, limit + 1 - len(picked)]).fetchall()
            picked += rows
            after = high
        if len(picked) > limit:
            picked = picked[:limit]
            has_more, last = True, picked[-1][0]
        else:
            has_more, last = stopped, after
        state = position.counted.get("files") if position.generation == now else None
        counted = list(state) if state else [0, 0, False]
        count_deadline = max(deadline, time.monotonic() + budget / 4)
        while not counted[2]:
            if counted[1] >= top:
                counted[2] = True
                break
            if time.monotonic() > count_deadline:
                break
            high = counted[1] + FS_CHUNK
            counted[0] += conn.execute(f"SELECT count(*) FROM fs_rows f WHERE f.fs_id > ? AND f.fs_id <= ? AND {where}",
                                       [counted[1], high, *args]).fetchone()[0]
            counted[1] = high
            counted[2] = high >= top
        units = coverage.measure(conn, Filter.of({"hosts": list(flt.hosts), "artifacts": ["mft"]}))
    out = tuple({"cite": ids.format_cite("fs", row[1]), "host": row[2], **dict(zip(FS_COLUMNS, row[3:]))}
                for row in picked)
    complete = bool(counted[2])
    next_position = (Position("timed", (last, 0), now, {} if complete else {"files": counted})
                     if has_more or not complete else None)
    return QueryPage(rows=out, total=counted[0] if complete or counted[0] else None,
                     total_kind="exact" if complete else ("lower_bound" if counted[0] else "unknown"),
                     scan_complete=complete, has_more=has_more,
                     next_cursor=encode_cursor(key, next_position) if next_position else None, excluded={},
                     completeness=units.completeness, coverage=units.units, generation=now,
                     generation_changed=position.generation != now, unclassified=units.unclassified,
                     reasons=units.reasons,
                     spent=Spent(rows_visited=len(picked), elapsed_ms=round((time.monotonic() - started) * 1000, 3)))


def incomplete_streams(conn: sqlite3.Connection) -> AnalysisResult[Mapping[str, Any]]:
    """The streams not read to the end (every state but ``completed``; a duplicate counts with its twin),
    for the report's locked section: a source that was not read is said, not left out."""
    with reading(conn):
        now = generation(conn)
        items = tuple({"stream": ids.format_cite("st", bytes(u)) if u is not None else None, "lineage": lineage,
                       "state": state, "reason": reason}
                      for u, lineage, state, reason in conn.execute(
                          "SELECT stream_uid, lineage, state, state_reason FROM streams WHERE state <> 'completed' "
                          "AND duplicate_of IS NULL ORDER BY stream_id"))
        cover = coverage.measure(conn)
    return AnalysisResult(items, ScanReport(len(items), len(items), True, False, "end"), cover.completeness,
                          cover.units, now, params_sha256(kind="incomplete_streams"))


def get_file(conn: sqlite3.Connection, cite: str) -> Row | None:
    """One visible $MFT row by its citation (``fs:<hex>``); None when there is none."""
    parsed = ids.parse_cite(cite)
    if parsed.kind != "fs":
        raise CaseStrataError("E_INVALID_PARAMS", "파일시스템 인용은 fs:로 시작합니다")
    with reading(conn):
        row = conn.execute(f"SELECT s.origin, coalesce(h.name, ''), {', '.join('f.' + c for c in FS_COLUMNS)} "
                           "FROM fs_rows f JOIN fs_sources x ON x.fs_source_id = f.fs_source_id "
                           "JOIN streams s ON s.stream_id = x.stream_id LEFT JOIN hosts h ON h.host_id = x.host_id "
                           "WHERE f.fs_uid = ? AND s.sealed = 1", (parsed.uid,)).fetchone()
    if row is None:
        return None
    return {"cite": ids.format_cite("fs", parsed.uid), "origin": row[0], "host": row[1],
            **dict(zip(FS_COLUMNS, row[2:]))}


@dataclass(frozen=True)
class Cited:
    cite: str
    kind: str                   # ev | fs | usn
    interp_rev: int             # the event's interpretation revision when cited (0 for fs and usn rows)
    origin: str


def cited(conn: sqlite3.Connection, cite: str) -> Cited:
    """The evidence a citation names, if it exists and is visible (its stream sealed); else
    E_CITE_NOT_FOUND. A malformed citation is E_INVALID_PARAMS."""
    parsed = ids.parse_cite(cite)
    with reading(conn):
        if parsed.kind == "ev":
            row = conn.execute(f"SELECT e.interp_rev, s.origin FROM events e JOIN streams s ON s.stream_id = e.stream_id "
                               f"WHERE e.event_uid = ? AND s.sealed = 1", (parsed.uid,)).fetchone()
        elif parsed.kind in ("fs", "usn"):
            table, column = ("fs_rows", "fs_uid") if parsed.kind == "fs" else ("usn_rows", "usn_uid")
            row = conn.execute(f"SELECT 0, s.origin FROM {table} t JOIN fs_sources x ON x.fs_source_id = t.fs_source_id "
                               f"JOIN streams s ON s.stream_id = x.stream_id WHERE t.{column} = ? AND s.sealed = 1",
                               (parsed.uid,)).fetchone()
        else:
            raise CaseStrataError("E_INVALID_PARAMS", "스트림(st:)은 인용할 증거가 아닙니다", {"cite": cite[:80]})
    if row is None:
        raise CaseStrataError("E_CITE_NOT_FOUND", "인용한 증거가 없습니다", {"cite": cite[:80]})
    return Cited(ids.format_cite(parsed.kind, parsed.uid), parsed.kind, row[0], row[1])


@dataclass(frozen=True)
class CandidateRow:
    candidate_uid: str
    kind: str
    target: str
    why: Mapping[str, Any]
    score: float | None
    first_seen_gen: int
    computed_gen: int
    active: bool


def candidates_of(conn: sqlite3.Connection, *, kinds: Sequence[str] = (), active: bool | None = True
                  ) -> AnalysisResult[CandidateRow]:
    """The engine's remaining candidates (``core/ingest/candidates.py``), as they were last computed."""
    where, args = ["1"], []
    if kinds:
        where.append(_in("kind", kinds))
        args += list(kinds)
    if active is not None:
        where.append("active = ?")
        args.append(int(active))
    with reading(conn):
        now = generation(conn)
        rows = conn.execute(f"SELECT candidate_uid, kind, target, why, score, first_seen_gen, computed_gen, active "
                            f"FROM candidates WHERE {' AND '.join(where)} ORDER BY candidate_id", args).fetchall()
        cover = coverage.measure(conn)
    items = tuple(CandidateRow(u, k, t, json.loads(w), s, f, c, bool(a)) for u, k, t, w, s, f, c, a in rows)
    latest = max((i.computed_gen for i in items), default=now)
    notes = () if latest >= now or not items else ({"code": "candidates_stale", "computed_gen": latest,
                                                    "generation": now,
                                                    "detail": "후보는 마지막 적재 뒤에 계산된 것이다: 그 뒤의 재해석은 반영되지 않았다"},)
    return AnalysisResult(items, ScanReport(len(items), len(items), True, False, "end"), cover.completeness, cover.units,
                          now, params_sha256(kind="candidates", kinds=list(kinds), active=active), notes)


def overview(conn: sqlite3.Connection) -> Mapping[str, Any]:
    """The case at a glance: streams by state and by origin, visible events, the generation."""
    with reading(conn):
        return {"generation": generation(conn),
                "streams": dict(conn.execute("SELECT state, count(*) FROM streams GROUP BY state").fetchall()),
                "origins": dict(conn.execute("SELECT origin, count(*) FROM streams GROUP BY origin").fetchall()),
                "events": conn.execute(f"SELECT count(*) FROM events e WHERE {SEALED}").fetchone()[0]}


def root_of(conn: sqlite3.Connection, root: str | int) -> tuple[int, str] | None:
    """(root_id, label) of a registered evidence root named by label or number."""
    with reading(conn):
        row = conn.execute("SELECT root_id, label FROM evidence_roots WHERE label = ? OR CAST(root_id AS TEXT) = ?",
                           (str(root), str(root))).fetchone()
    return (row[0], row[1]) if row else None


@dataclass(frozen=True)
class StreamRow:
    stream: str | None          # st: citation, once the stream is hashed
    lineage: str
    state: str
    state_reason: str | None
    origin: str
    artifact: str | None
    host: str
    parser: str | None
    records_ok: int
    records_failed: int
    events: int
    sealed: bool


@dataclass(frozen=True)
class StreamsPage:
    rows: tuple[StreamRow, ...]
    total: int
    offset: int
    has_more: bool
    states: Mapping[str, int]
    generation: int


def streams_page(conn: sqlite3.Connection, *, states: Sequence[str] = (), offset: int = 0,
                 limit: int | None = None) -> StreamsPage:
    """The stream ledger (5.6), every stream with its state, in the order it was found."""
    limit = page_size(limit)
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise CaseStrataError("E_INVALID_PARAMS", "offset은 개수입니다")
    where, args = "1", []
    if states:
        where, args = _in("s.state", states), list(states)
    with reading(conn):
        total = conn.execute(f"SELECT count(*) FROM streams s WHERE {where}", args).fetchone()[0]
        rows = conn.execute(
            "SELECT s.stream_uid, s.lineage, s.state, s.state_reason, s.origin, s.artifact_guess, coalesce(h.name, ''), "
            "s.parser, s.records_ok, s.records_failed, s.events_emitted, s.sealed FROM streams s "
            f"LEFT JOIN hosts h ON h.host_id = s.host_id WHERE {where} ORDER BY s.stream_id LIMIT ? OFFSET ?",
            [*args, limit, offset]).fetchall()
        counts = dict(conn.execute("SELECT state, count(*) FROM streams GROUP BY state").fetchall())
        now = generation(conn)
    made = tuple(StreamRow(ids.format_cite("st", r[0]) if r[0] else None, r[1], r[2], r[3], r[4], r[5], r[6], r[7],
                           r[8], r[9], r[10], bool(r[11])) for r in rows)
    return StreamsPage(made, total, offset, offset + len(made) < total, counts, now)


def graph_near(conn: sqlite3.Connection, kind: str, value: str, *, limit: int = 50) -> dict[str, Any]:
    """The lines of the relationship graph (Phase E, E11) at one point: what a host, account, address or
    process is tied to, with how many events say so and one of them to cite."""
    key = value.strip().lower() if kind in ("host", "account", "process") else value.strip()
    with reading(conn):
        row = conn.execute("SELECT node_id FROM nodes WHERE kind = ? AND key = ?", (kind, key)).fetchone()
        if row is None:
            return {"point": f"{kind}:{value}", "lines": []}
        found = conn.execute(
            "SELECT e.edge_id, e.type, e.basis, e.event_count, e.first_us, e.last_us, s.kind, s.display, d.kind, "
            "d.display, (SELECT ev.event_uid FROM edge_events x JOIN events ev ON ev.event_id = x.event_id "
            "WHERE x.edge_id = e.edge_id ORDER BY ev.event_id LIMIT 1) FROM edges e "
            "JOIN nodes s ON s.node_id = e.src JOIN nodes d ON d.node_id = e.dst WHERE e.src = ? OR e.dst = ? "
            "ORDER BY e.event_count DESC, e.edge_id LIMIT ?", (row[0], row[0], max(1, min(int(limit), 500)))).fetchall()
    return {"point": f"{kind}:{value}", "lines": [
        {"type": r[1], "basis": r[2], "events": r[3], "first_us": r[4], "last_us": r[5], "from": f"{r[6]}:{r[7]}",
         "to": f"{r[8]}:{r[9]}", "cite": ids.format_cite("ev", r[10]) if r[10] is not None else None} for r in found]}
