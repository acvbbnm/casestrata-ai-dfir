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

Which index answers a filter is decided here, not left to the planner, for the conditions whose
indexes hold few values over many rows (an account, a program, an event type, a lane). SQLite has
no statistics of a case and takes any equality for a rare one: a lane would take a search for a
rare word over. So one condition leads (``Conditions.lead``) and the others of that kind are written
so that no index is picked for them. Several values of the leading condition are read one by one,
each through its index in time order and only as far as the page goes, and put together: sorting
every row of two lanes to return fifty is what a page must not do.

All of a page is read in one read transaction (8.2 rule 9).
"""
from __future__ import annotations

import hashlib
import heapq
import json
import re
import sqlite3
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, fields, replace
from typing import Any

from casestrata.core import coverage, ids
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.query import (BUDGET_MAX_S, AnalysisResult, Filter, Position, QueryPage, Row, ScanReport,
                                   Spent, UnitCoverage, budget_of, decode_cursor, encode_cursor, page_size,
                                   params_sha256, placed)

COLUMNS = ("event_code", "event_type", "outcome", "actor_account", "target_account", "logon_type", "session_id",
           "src_ip", "src_port", "dst_ip", "dst_port", "domain", "process_name", "process_path", "command_line",
           "pid", "parent_pid", "parent_name", "file_path", "file_hash", "registry_key")
TEXT_COLUMNS = ("command_line", "file_path", "process_path", "summary")
# What ``contains`` reads besides those: the key, which a summary may leave out, and the data written to it
# (patch 9-2: a Run key whose value was ``rundll32 ...\kxwn.lock,VoidFunc`` was not found by "kxwn.lock",
# the value being only in ``attrs``)
TEXT_EXPRESSIONS = tuple(f"e.{col}" for col in TEXT_COLUMNS) + (
    "e.registry_key", "json_extract(e.attrs, '$.registry_value')")
BATCH = 2000            # rows looked at per step of a scan
COUNT_CHUNK = 50_000    # event ids per step of a count
BRANCHES = 16           # values of the leading condition a page reads one by one; more are left to a scan in time order
SEALED = "e.stream_id NOT IN (SELECT stream_id FROM streams WHERE sealed = 0)"
_ROW = ("SELECT e.event_id, e.event_uid, s.stream_uid, s.origin, coalesce(h.name, ''), u.channel, u.scope, "
        "e.artifact, e.lane, e.ts_us, e.ts_naive_us, e.ts_unc_us, e.ts_raw, e.time_kind, e.tz_basis, e.tz_conf, "
        "e.interp_rev, e.summary, e.attrs, (SELECT group_concat(r.rule_uid, char(10)) FROM detections d JOIN rules r "
        "ON r.rule_id = d.rule_id WHERE d.event_id = e.event_id), " + ", ".join(f"e.{c}" for c in COLUMNS) +
        # the fields each of those matches rests on (rule uid -> names), where the rule engine gave them
        ", (SELECT json_group_object(r.rule_uid, json(d.matched)) FROM detections d JOIN rules r "
        "ON r.rule_id = d.rule_id WHERE d.event_id = e.event_id AND d.matched IS NOT NULL)"
        " FROM events e JOIN streams s ON s.stream_id = e.stream_id JOIN log_units u ON u.unit_id = e.unit_id "
        "LEFT JOIN hosts h ON h.host_id = e.host_id")
# the same row without the rules that fired on it: the place of that column is kept, empty
_ROW_PLAIN = ("SELECT e.event_id, e.event_uid, s.stream_uid, s.origin, coalesce(h.name, ''), u.channel, u.scope, "
              "e.artifact, e.lane, e.ts_us, e.ts_naive_us, e.ts_unc_us, e.ts_raw, e.time_kind, e.tz_basis, e.tz_conf, "
              "e.interp_rev, e.summary, e.attrs, NULL, " + ", ".join(f"e.{c}" for c in COLUMNS) +
              " FROM events e JOIN streams s ON s.stream_id = e.stream_id JOIN log_units u ON u.unit_id = e.unit_id "
              "LEFT JOIN hosts h ON h.host_id = e.host_id")


class _Stopped(Exception):
    """The time budget ran out inside one statement."""


@dataclass(frozen=True)
class _Term:
    """One condition of a filter. ``kind`` says what its index is worth:

        fixed    no index answers it, or it goes with any (visible rows, the time window, an outcome)
        strong   few rows: a hash, a session, an address, a rule that fired
        weak     an index SQLite has always been free to take: a host, a channel, an origin, an event code
        narrow   an account or a program: one leads when nothing strong is asked for
        broad    an event type: leads when no account or program does and nothing weak is asked for
        fair     an artifact without an event code: ``ev_artifact_ts`` gives its rows in time order (patch
                 4), so it leads as an event type does, after one. When it does not lead it is written
                 loose wherever rows are wanted in an order: its other index (``ev_code``) holds them in
                 no order of time, and a page through that one read and sorted every row of the artifact
                 (patch 3-1)
        wide     a lane (a handful of them hold the whole case): leads only when nothing else could
        free     added from outside this module (the words of a search): as strong

    ``loose`` is the same test written so that no index is picked for it, with the same arguments;
    ``keys`` the test as alternatives ``column = value``, each one an index gives in time order."""
    kind: str
    clause: str
    args: tuple[Any, ...] = ()
    loose: str | None = None
    keys: tuple[tuple[str, Any], ...] = ()


@dataclass
class Conditions:
    """A filter as SQL: what an index answers (``where``) and what is looked at row by row
    (``residual`` in SQL, ``check`` in Python on the raw record)."""
    terms: list[_Term] = field(default_factory=list)
    residual: list[str] = field(default_factory=list)
    residual_args: list[Any] = field(default_factory=list)
    check: Callable[[sqlite3.Connection, int], bool | None] | None = None   # None: out of budget

    def add(self, clause: str, *args: Any) -> None:
        """A condition from outside this module, which SQLite may answer by an index of its own."""
        self.terms.append(_Term("free", clause, tuple(args)))

    def put(self, kind: str, clause: str, args: Sequence[Any] = (), loose: str | None = None,
            keys: Sequence[tuple[str, Any]] = ()) -> None:
        self.terms.append(_Term(kind, clause, tuple(args), loose, tuple(keys)))

    def lead(self, branches: int | None = None) -> int | None:
        """The condition whose index the statement goes through, or None when SQLite chooses among the
        others as it always has. ``branches``: for a page, which reads the values of the leading
        condition one by one, a condition of more values than that does not lead."""
        kinds = [t.kind for t in self.terms]
        if "free" in kinds or "strong" in kinds:
            return None
        fits = [i for i, t in enumerate(self.terms) if branches is None or len(t.keys) <= branches]
        narrow = [i for i in fits if kinds[i] == "narrow"]
        if narrow:
            return narrow[0]
        if "weak" in kinds:
            return None
        for kind in ("broad", "fair", "wide"):
            found = [i for i in fits if kinds[i] == kind]
            if found:
                return found[0]
        return None

    def all_seen(self) -> Conditions:
        """The same conditions without the test of visibility: for a reading that found no row out of
        sight (``_hidden``). The test costs a look at ``streams`` for every row, and with it no statement
        is answered from an index alone."""
        return replace(self, terms=[t for t in self.terms if t.clause != SEALED])

    def shaped(self, lead: int | None, key: tuple[str, Any] | None = None, *,
               ordered: bool = True) -> tuple[list[str], list[Any]]:
        """The conditions and their arguments with ``lead`` leading (only its alternative ``key``
        when given): an account, a program, an event type or a lane that does not lead is written
        loose, and beside a leading one so is everything SQLite could take an index for instead.
        ``ordered``: the rows are wanted in an order (of time, of ids). A statement that only counts
        them is free to go through the index of an artifact."""
        where: list[str] = []
        args: list[Any] = []
        for index, term in enumerate(self.terms):
            if index == lead and key is not None:
                where.append(f"{key[0]} = ?")
                args.append(key[1])
                continue
            loose = index != lead and (term.kind in ("narrow", "broad", "wide")
                                       or (lead is not None and term.kind in ("weak", "fair"))
                                       or (ordered and term.kind == "fair"))
            where.append(term.loose if loose and term.loose else term.clause)
            args.extend(term.args)
        return where, args

    @property
    def where(self) -> list[str]:
        """For a statement that counts or groups: no order is asked of it. Never empty (``1`` when
        nothing narrows), so that it can be joined into a statement as it is."""
        return self.shaped(self.lead(), ordered=False)[0] or ["1"]

    @property
    def args(self) -> list[Any]:
        return self.shaped(self.lead(), ordered=False)[1]

    @property
    def scans(self) -> bool:
        return bool(self.residual or self.check)


def _in(column: str, values: Sequence[Any]) -> str:
    return f"{column} IN ({','.join('?' * len(values))})"


def _column(c: Conditions, kind: str, column: str, values: Sequence[Any], nocase: bool = False) -> None:
    """``column`` is one of ``values``. A unary plus keeps an index from being picked for the test and
    changes nothing else of it (the comparison is of texts, and the collation is said again)."""
    led = f"e.{column} COLLATE NOCASE" if nocase else f"e.{column}"
    loose = f"(+e.{column}) COLLATE NOCASE" if nocase else f"+e.{column}"
    c.put(kind, _in(led, values), values, _in(loose, values),
          [(led, value) for value in values] if kind in ("narrow", "fair", "broad", "wide") else ())


def conditions(flt: Filter, *, with_time: bool = True) -> Conditions:
    c = Conditions()
    c.put("fixed", SEALED)
    for column, table, key, values in (("host_id", "hosts", "name COLLATE NOCASE", flt.hosts),
                                       ("unit_id", "log_units", "channel", flt.channels),
                                       ("stream_id", "streams", "origin", flt.origins)):
        if values:
            inner = f"IN (SELECT {column} FROM {table} WHERE {_in(key, values)})"
            c.put("weak", f"e.{column} {inner}", values, f"+e.{column} {inner}")
    # an artifact with an event code is looked up by both (``ev_code``, in time order for each pair)
    for kind, column, values in (("weak" if flt.event_codes else "fair", "artifact", flt.artifacts),
                                 ("weak", "event_code", flt.event_codes),
                                 ("fixed", "outcome", flt.outcomes), ("strong", "src_ip", flt.src_ips),
                                 ("strong", "dst_ip", flt.dst_ips), ("strong", "session_id", flt.sessions)):
        if values:
            _column(c, kind, column, values)
    # Windows names accounts and programs without regard to case (Prefetch writes EVIL.EXE, 4688
    # evil.exe): a case-sensitive match here would make absence say "absent" of a case variant.
    # NOCASE folds ASCII only; the indexes of these columns are NOCASE too (ev_actor, ev_target, ev_proc).
    for column, values in (("actor_account", flt.actors), ("target_account", flt.targets),
                           ("process_name", flt.processes)):
        if values:
            _column(c, "narrow", column, values, nocase=True)
    if flt.accounts:
        sides = ("actor_account", "target_account")
        c.put("narrow", "(" + " OR ".join(_in(f"e.{s} COLLATE NOCASE", flt.accounts) for s in sides) + ")",
              tuple(flt.accounts) * 2,
              "(" + " OR ".join(_in(f"(+e.{s}) COLLATE NOCASE", flt.accounts) for s in sides) + ")",
              [(f"e.{s} COLLATE NOCASE", value) for s in sides for value in flt.accounts])
    for kind, column, values in (("broad", "event_type", flt.event_types), ("wide", "lane", flt.lanes)):
        if values:
            _column(c, kind, column, values)
    if flt.hashes:  # a hash is the same in either case; the index is on the value as written
        variants = tuple(dict.fromkeys(v for h in flt.hashes for v in (h, h.lower(), h.upper())))
        c.put("strong", _in("e.file_hash", variants), variants)
    # The events a rule fired on are few beside the events: they are found from ``detections``, by
    # their ids. (A correlated EXISTS reads every event to ask whether a rule fired on it.) The ones
    # no rule fired on are most of the case, and stay a test of each row.
    if flt.detected is True:
        c.put("strong", "e.event_id IN (SELECT event_id FROM detections)")
    elif flt.detected is False:
        c.put("fixed", "NOT EXISTS (SELECT 1 FROM detections d WHERE d.event_id = e.event_id)")
    if flt.rules:
        c.put("strong", "e.event_id IN (SELECT d.event_id FROM detections d JOIN rules r ON r.rule_id = d.rule_id "
                        f"WHERE {_in('r.rule_uid', flt.rules)})", flt.rules)
    if flt.ips:
        c.put("strong", f"({_in('e.src_ip', flt.ips)} OR {_in('e.dst_ip', flt.ips)})", tuple(flt.ips) * 2)
    for column, numbers in (("dst_port", flt.dst_ports), ("logon_type", flt.logon_types)):
        if numbers:     # no index holds either: a test of the rows the other conditions find
            c.put("fixed", _in(f"e.{column}", numbers), numbers)
    if with_time and flt.from_us is not None:
        c.put("fixed", "e.ts_us >= ?", (flt.from_us,))
    if with_time and flt.to_us is not None:
        c.put("fixed", "e.ts_us < ?", (flt.to_us,))
    for key, value in flt.attrs:
        c.residual.append("CAST(json_extract(e.attrs, ?) AS TEXT) = ?")
        c.residual_args += [f"$.{key}", value]
    if flt.contains:
        needle = fold(flt.contains)
        c.residual.append("(" + " OR ".join(f"instr(cs_fold({expr}), ?) > 0" for expr in TEXT_EXPRESSIONS)
                          + ")")
        c.residual_args += [needle] * len(TEXT_EXPRESSIONS)
    return c


def fold(text: Any) -> str:
    """Case folded the same way for the needle and the data (Unicode, not only ASCII)."""
    return text.casefold() if isinstance(text, str) else ""


def _ready(conn: sqlite3.Connection) -> None:
    """The functions the SQL of this module calls, on this connection."""
    conn.create_function("cs_fold", 1, fold, deterministic=True)
    conn.create_function("cs_lower", 1, lambda text: text.lower() if isinstance(text, str) else "", deterministic=True)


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


def _any_untimed(conn: sqlite3.Connection) -> bool:
    """Whether any row is without a UTC time, asked of the index that holds those rows alone. A case with
    none (a cloud's audit log, an EVTX collection) has no second segment to page or to count: looked for
    with the conditions of a filter, it was every row of the case read to find nothing (patch 3-1)."""
    return conn.execute("SELECT 1 FROM events INDEXED BY ev_untimed WHERE ts_us IS NULL LIMIT 1").fetchone() is not None


def _hidden(conn: sqlite3.Connection) -> bool:
    """Whether any row of ``events`` is out of sight in this read transaction: a row of a stream that is
    not sealed (one being written, or what a reading that failed left behind). When none is, the visible
    rows are all the rows and no statement has to test for it.

    A stream that is not sealed is not enough to say so: a file nobody read yet, or one no parser took, is
    unsealed for good and holds no row (hundreds of them in a disk image). So the streams that hold rows
    are walked through the index of ``events`` by stream, one step each, and the first unsealed one
    answers."""
    if conn.execute("SELECT 1 FROM streams WHERE sealed = 0 LIMIT 1").fetchone() is None:
        return False
    return conn.execute(
        "WITH RECURSIVE held(id) AS (SELECT min(stream_id) FROM events UNION ALL "
        "SELECT (SELECT min(stream_id) FROM events WHERE stream_id > held.id) FROM held WHERE held.id IS NOT NULL) "
        "SELECT 1 FROM held JOIN streams s ON s.stream_id = held.id WHERE s.sealed = 0 LIMIT 1").fetchone() is not None


def seen(conn: sqlite3.Connection) -> str:
    """The test of visibility for a statement over ``events e`` written outside this module, in the read
    transaction it is asked in: ``SEALED``, or a test that is always true when no row is out of sight."""
    return SEALED if _hidden(conn) else "1"


def _segment(name: str, key: tuple[int, ...] | None) -> tuple[str, list[Any], str]:
    if name == "timed":
        clause, args = "e.ts_us IS NOT NULL", []
        if key is not None:   # as a row value, so that the index is entered at the page's place
            clause += " AND (e.ts_us, e.event_id) > (?, ?)"
            args = [key[0], key[1]]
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


def _next(c: Conditions, segment: str, last: tuple[int, ...] | None, limit: int, more: str = "",
          more_args: Sequence[Any] = ()) -> tuple[str, list[Any]]:
    """The statement for the next ``limit`` rows of ``segment`` after ``last``, in order: the event
    id, the key (the time and the id, or the id), then the columns of ``more``. When the leading
    condition has several values, each is read on its own, in order and no further than ``limit``,
    and the rows are put together: the first ``limit`` of all are among the first ``limit`` of each."""
    clause, clause_args, order = _segment(segment, last)
    columns = ("e.event_id, e.ts_us, e.event_id" if segment == "timed" else "e.event_id, e.event_id") + more
    lead = c.lead(BRANCHES)
    keys = c.terms[lead].keys if lead is not None else ()
    if len(keys) < 2:
        # A condition of more values than are read one by one still leads, as one list: its index finds
        # the rows and they are sorted. (Nothing led then, and the condition was written loose like the
        # others: every row of the case was walked in time order to find the few. Patch 3-1.) Not a list
        # of artifacts: that many of them are most of the case, which is read in time order as it is.
        if lead is None:
            wide = c.lead()
            lead = wide if wide is not None and c.terms[wide].kind != "fair" else None
        where, args = c.shaped(lead)
        return (f"SELECT {columns} FROM events e WHERE {' AND '.join([*where, clause])} ORDER BY {order} LIMIT ?",
                [*more_args, *args, *clause_args, limit])
    parts, bound = [], []
    for key in keys:
        where, args = c.shaped(lead, key)
        parts.append(f"SELECT * FROM (SELECT {columns} FROM events e WHERE {' AND '.join([*where, clause])} "
                     f"ORDER BY {order} LIMIT ?)")
        bound += [*more_args, *args, *clause_args, limit]
    # UNION, not UNION ALL: a row that has the value in two columns (actor and target) comes once
    return f"{' UNION '.join(parts)} ORDER BY {'2, 1' if segment == 'timed' else '1'} LIMIT ?", [*bound, limit]


def _walk(conn: sqlite3.Connection, c: Conditions, segment: str, key: tuple[int, ...] | None, want: int,
          deadline: float) -> _Found:
    """Up to ``want`` matching rows of ``segment`` after ``key``, in order."""
    found: list[tuple[int, tuple[int, ...]]] = []
    visited, last = 0, key
    while len(found) < want:
        if not c.scans:
            sql, bound = _next(c, segment, last, want - len(found))
            try:
                with _deadline(conn, deadline):
                    rows = conn.execute(sql, bound).fetchall()
            except _Stopped:
                return _Found(found, last, False, True, visited)
            visited += len(rows)
            found += [(row[0], tuple(row[1:])) for row in rows]
            if rows:
                last = tuple(rows[-1][1:])
            return _Found(found, last, len(found) < want, False, visited)
        flag = " AND ".join(c.residual) or "1"
        sql, bound = _next(c, segment, last, BATCH, f", ({flag}), e.raw_id", c.residual_args)
        try:
            with _deadline(conn, deadline):
                rows = conn.execute(sql, bound).fetchall()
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
    clause = "e.ts_us IS NOT NULL" if segment == "timed" else "e.ts_us IS NULL"
    if not c.scans:
        try:
            with _deadline(conn, deadline):
                n = conn.execute(f"SELECT count(*) FROM events e WHERE {' AND '.join(c.where)} AND {clause}",
                                 c.args).fetchone()[0]
        except _Stopped:
            return [0, 0, False]
        return [n, 0, True]
    # by ranges of ids, so nothing leads: the index of a lane would be read whole for every range
    terms, args = c.shaped(None)
    where = " AND ".join(terms) or "1"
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
                rows = conn.execute(sql, [after, high, *args, *c.residual_args]).fetchall()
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


def _rows(conn: sqlite3.Connection, event_ids: Sequence[int], rules: bool = True) -> tuple[Row, ...]:
    """The rows of ``event_ids``, in that order. ``rules=False`` leaves out which rules fired on each
    (``rules``, ``rule_fields``): two more lookups a row, which an analysis of a hundred thousand rows
    that does not read them paid for all the same."""
    if not event_ids:
        return ()
    select = _ROW if rules else _ROW_PLAIN
    found = {}
    for start in range(0, len(event_ids), 500):
        part = event_ids[start:start + 500]
        for row in conn.execute(f"{select} WHERE e.event_id IN ({','.join('?' * len(part))})", part):
            found[row[0]] = _row(row, rules)
    return tuple(found[i] for i in event_ids if i in found)


def _row(row: Sequence[Any], rules: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {
        "cite": ids.format_cite("ev", row[1]), "stream": ids.format_cite("st", row[2]), "origin": row[3],
        "host": row[4], "channel": row[5], "scope": row[6], "artifact": row[7], "lane": row[8],
        "ts_us": row[9], "ts_naive_us": row[10], "ts_unc_us": row[11], "ts_raw": row[12], "time_kind": row[13],
        "tz_basis": row[14], "tz_conf": row[15], "interp_rev": row[16], "summary": row[17],
        "attrs": json.loads(row[18]) if row[18] else {}}
    if rules:
        out["rules"] = sorted(row[19].split("\n")) if row[19] else []
    for name, value in zip(COLUMNS, row[20:]):
        if value is not None:
            out[name] = value
    fields = row[20 + len(COLUMNS)] if rules and len(row) > 20 + len(COLUMNS) else None
    if fields and fields != "{}":
        out["rule_fields"] = json.loads(fields)
    return out


def run(conn: sqlite3.Connection, flt: Filter, c: Conditions, key: str, cursor: str | None, limit: int,
        budget: float, untimed: Conditions | None = None, count: bool = True, cover: bool = True) -> QueryPage:
    """A page of the rows ``c`` selects. ``key`` is what the cursor is bound to; ``untimed`` the
    conditions without the time window (for counting what the window leaves out). ``count=False``
    leaves the count out (``total_kind='unknown'``, ``scan_complete`` false) and ``cover=False`` the
    coverage (``completeness='unknown'``, no units): for the later pages of a scan, which counted and
    measured on its first."""
    started = time.monotonic()
    deadline = started + budget
    _ready(conn)
    with reading(conn):
        now = generation(conn)
        position = decode_cursor(cursor, key) if cursor else Position(generation=now)
        segments = ("timed",) if flt.windowed else ("timed", "untimed")
        if position.segment not in segments:
            raise CaseStrataError("E_CURSOR_INVALID", "커서가 손상됐습니다")
        if not _hidden(conn):
            c, untimed = c.all_seen(), untimed.all_seen() if untimed is not None else None
        picked: list[tuple[int, tuple[int, ...]]] = []
        visited = 0
        segment, last = position.segment, position.last_key
        stopped = False
        asked: list[bool] = []

        def untimed_rows() -> bool:                 # asked once a page, and only when the page gets there
            if not asked:
                asked.append(_any_untimed(conn))
            return asked[0]
        while True:
            if segment == "untimed" and not untimed_rows():
                found = _Found([], last, True, False, 0)
            else:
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
            none = seg == "untimed" and not untimed_rows()
            state = [0, 0, True] if none else _count(conn, c, seg, carried.get(seg), count_deadline)
            counted[seg] = state
            total += state[0]
            complete = complete and state[2]
        excluded: dict[str, int] = {}
        if count and flt.windowed and untimed is not None:
            state = (_count(conn, untimed, "untimed", carried.get("no_time"), count_deadline) if untimed_rows()
                     else [0, 0, True])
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
        measured = coverage.measure(conn, flt) if cover else coverage.Coverage((), "unknown", (), 0)
        rows = _rows(conn, [event_id for event_id, _ in picked])
    total_kind = "exact" if complete else ("lower_bound" if total else "unknown")
    page = QueryPage(
        rows=rows, total=total if complete or total else None, total_kind=total_kind, scan_complete=complete,
        has_more=has_more, next_cursor=encode_cursor(key, next_position) if next_position else None,
        excluded=excluded, completeness=measured.completeness, coverage=measured.units, generation=now,
        generation_changed=position.generation != now, unclassified=measured.unclassified, reasons=measured.reasons,
        spent=Spent(rows_visited=visited, elapsed_ms=round((time.monotonic() - started) * 1000, 3)))
    # where each row stands, for a cursor after any of them (a timed key has two parts, an untimed one one)
    return placed(page, key, [("timed" if len(k) == 2 else "untimed", k) for _, k in picked], now,
                  counted if count else {})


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
        if not _hidden(conn):
            c = c.all_seen()
        total, complete = 0, True
        for seg in ("timed",) if flt.windowed else ("timed", "untimed"):
            if seg == "untimed" and not _any_untimed(conn):
                continue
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


KEYS_AT_ONCE = 500      # keys a lookup of many names in one statement


def _uids(cites: Iterable[str], kinds: Sequence[str]) -> dict[str, tuple[str, bytes]]:
    """(kind, uid) of each citation of ``kinds``, by the citation as it was written; what is no citation
    of them is left out."""
    out: dict[str, tuple[str, bytes]] = {}
    for cite in cites:
        if not isinstance(cite, str) or cite in out:
            continue
        try:
            parsed = ids.parse_cite(cite)
        except CaseStrataError:
            continue
        if parsed.kind in kinds:
            out[cite] = (parsed.kind, bytes(parsed.uid))
    return out


def events_of(conn: sqlite3.Connection, cites: Iterable[str]) -> Mapping[str, Row]:
    """The visible events ``cites`` name (``ev:`` keys), by citation as written: ``KEYS_AT_ONCE`` keys a
    statement, and without which rules fired on each. A list made of ten thousand citations asked for
    each by itself, with two lookups of its detections."""
    asked = _uids(cites, ("ev",))
    by_uid: dict[bytes, list[str]] = {}
    for cite, (_, uid) in asked.items():
        by_uid.setdefault(uid, []).append(cite)
    keys = list(by_uid)
    found: dict[str, Row] = {}
    with reading(conn):
        for start in range(0, len(keys), KEYS_AT_ONCE):
            part = keys[start:start + KEYS_AT_ONCE]
            for row in conn.execute(f"{_ROW_PLAIN} WHERE e.event_uid IN ({','.join('?' * len(part))}) AND s.sealed = 1",
                                    part):
                made = _row(row, False)
                for cite in by_uid[bytes(row[1])]:
                    found[cite] = made
    return found


def files_of(conn: sqlite3.Connection, cites: Iterable[str]) -> Mapping[str, Row]:
    """The visible $MFT rows ``cites`` name (``fs:`` keys), by citation as written, ``KEYS_AT_ONCE`` a statement."""
    asked = _uids(cites, ("fs",))
    by_uid: dict[bytes, list[str]] = {}
    for cite, (_, uid) in asked.items():
        by_uid.setdefault(uid, []).append(cite)
    keys = list(by_uid)
    found: dict[str, Row] = {}
    with reading(conn):
        for start in range(0, len(keys), KEYS_AT_ONCE):
            part = keys[start:start + KEYS_AT_ONCE]
            for row in conn.execute(
                    f"SELECT f.fs_uid, s.origin, coalesce(h.name, ''), {', '.join('f.' + c for c in FS_COLUMNS)} "
                    "FROM fs_rows f JOIN fs_sources x ON x.fs_source_id = f.fs_source_id "
                    "JOIN streams s ON s.stream_id = x.stream_id LEFT JOIN hosts h ON h.host_id = x.host_id "
                    f"WHERE f.fs_uid IN ({','.join('?' * len(part))}) AND s.sealed = 1", part):
                made = {"cite": ids.format_cite("fs", bytes(row[0])), "origin": row[1], "host": row[2],
                        **dict(zip(FS_COLUMNS, row[3:]))}
                for cite in by_uid[bytes(row[0])]:
                    found[cite] = made
    return found


def cited_of(conn: sqlite3.Connection, cites: Iterable[str]) -> Mapping[str, Cited]:
    """What ``cited`` gives for each of ``cites`` that names evidence that is there and visible, by citation
    as written; one that names none is not in the answer. ``KEYS_AT_ONCE`` keys a statement."""
    asked = _uids(cites, ("ev", "fs", "usn"))
    found: dict[str, Cited] = {}
    with reading(conn):
        for kind, sql in (("ev", "SELECT e.event_uid, e.interp_rev, s.origin FROM events e JOIN streams s "
                                 "ON s.stream_id = e.stream_id WHERE e.event_uid IN ({}) AND s.sealed = 1"),
                          ("fs", "SELECT t.fs_uid, 0, s.origin FROM fs_rows t JOIN fs_sources x "
                                 "ON x.fs_source_id = t.fs_source_id JOIN streams s ON s.stream_id = x.stream_id "
                                 "WHERE t.fs_uid IN ({}) AND s.sealed = 1"),
                          ("usn", "SELECT t.usn_uid, 0, s.origin FROM usn_rows t JOIN fs_sources x "
                                  "ON x.fs_source_id = t.fs_source_id JOIN streams s ON s.stream_id = x.stream_id "
                                  "WHERE t.usn_uid IN ({}) AND s.sealed = 1")):
            by_uid: dict[bytes, list[str]] = {}
            for cite, (of, uid) in asked.items():
                if of == kind:
                    by_uid.setdefault(uid, []).append(cite)
            keys = list(by_uid)
            for start in range(0, len(keys), KEYS_AT_ONCE):
                part = keys[start:start + KEYS_AT_ONCE]
                for uid, rev, origin in conn.execute(sql.format(",".join("?" * len(part))), part):
                    for cite in by_uid[bytes(uid)]:
                        found[cite] = Cited(ids.format_cite(kind, bytes(uid)), kind, rev, origin)
    return found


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


def _stream(conn: sqlite3.Connection, c: Conditions, segment: str, room: int, deadline: float,
            rules: bool) -> tuple[list[Row], str]:
    """The rows of ``segment`` in order, ``room`` of them at most, and how the reading ended (``end``,
    ``row_budget``: there is a row more than the room, ``time_budget``). One statement gives their ids in
    order and is fetched from a part at a time; the rows of each part are looked up by id."""
    size = 3 if segment == "timed" else 2
    if c.scans:
        flag = " AND ".join(c.residual) or "1"
        sql, bound = _next(c, segment, None, -1, f", ({flag}), e.raw_id", c.residual_args)    # no end but the room's
    else:
        sql, bound = _next(c, segment, None, room + 1)
    out: list[Row] = []
    cursor = None
    try:
        while True:
            if time.monotonic() >= deadline:           # a budget of nothing reads nothing
                return out, "time_budget"
            with _deadline(conn, deadline):
                if cursor is None:
                    cursor = conn.execute(sql, bound)
                part = cursor.fetchmany(SCAN_PAGE)
            if not part:
                return out, "end"
            picked: list[int] = []
            ended = "end"
            for row in part:
                if c.scans:
                    if not row[size]:
                        continue
                    if c.check is not None:
                        verdict = c.check(conn, row[size + 1])
                        if verdict is None:           # the check's own budget ran out: stop before this row
                            ended = "time_budget"
                            break
                        if not verdict:
                            continue
                if len(out) + len(picked) == room:
                    ended = "row_budget"
                    break
                picked.append(row[0])
            with _deadline(conn, deadline):
                out += _rows(conn, picked, rules)
            if ended != "end":
                return out, ended
    except _Stopped:
        return out, "time_budget"
    finally:
        if cursor is not None:
            cursor.close()


def scan(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None = None, *,
         budget: float = SCAN_BUDGET_S, rows: int = SCAN_ROWS, include_rules: bool = False,
         given: Conditions | None = None) -> Scanned:
    """Everything ``flt`` selects, in the order of a listing, until the end, the time budget or the row
    budget. What it did not reach is in ``scan`` (``complete`` false, ``stopped_by``), never dropped quietly.

    One read transaction, and one statement for each of the two segments, fetched from as the rows are
    taken. (It was a page of a thousand asked for again and again, two hundred times for the rows an
    analysis may read: each page a transaction of its own that found its place again, and sorted again
    whatever its statement had to sort.) ``include_rules`` adds which rules fired on each row (``rules``,
    ``rule_fields``); without it a row has neither key. The rows are counted only when the scan stopped
    before the end: at the end their number is the count. ``given``: the conditions of ``flt`` with what
    the caller added to them (the words of a search, ``core/query/search.py``)."""
    flt = Filter.of(flt)
    c = given if given is not None else conditions(flt)
    started = time.monotonic()
    deadline = started + budget
    _ready(conn)
    out: list[Row] = []
    stopped = "end"
    with reading(conn):
        now = generation(conn)
        if not _hidden(conn):
            c = c.all_seen()
        cover = coverage.measure(conn, flt)
        segments = [s for s in (("timed",) if flt.windowed else ("timed", "untimed"))
                    if s == "timed" or _any_untimed(conn)]
        for segment in segments:
            found, stopped = _stream(conn, c, segment, max(rows - len(out), 0), deadline, include_rules)
            out += found
            if stopped != "end":
                break
        total = len(out)
        if stopped != "end":
            count_deadline = max(deadline, time.monotonic() + budget / 4)
            states = [_count(conn, c, segment, None, count_deadline) for segment in segments]
            total = max(sum(state[0] for state in states), len(out)) if all(state[2] for state in states) else len(out)
    report = ScanReport(rows_considered=len(out), rows_total=total, complete=stopped == "end", sampled=False,
                        stopped_by=stopped)
    return Scanned(tuple(out), report, cover.completeness, cover.units, now)


@dataclass(frozen=True)
class Held:
    """The artifacts the case holds events of, their unit event totals, and the generation of the evidence."""
    artifacts: frozenset[str]
    generation: int
    counts: Mapping[str, int] = field(default_factory=dict)


def artifacts_held(conn: sqlite3.Connection) -> Held:
    """The artifacts the case holds events of, from the ledger of units: no row of ``events`` is read to
    say so. (A unit counts its events as they are written, those of a stream not sealed yet too: an
    artifact named here may still select nothing, never the other way round.)"""
    with reading(conn):
        counts = {row[0]: int(row[1]) for row in conn.execute(
            "SELECT artifact, sum(event_count) FROM log_units WHERE event_count > 0 GROUP BY artifact")}
        return Held(frozenset(counts), generation(conn), counts)


def has_linkable_events(conn: sqlite3.Connection, artifacts: Sequence[str]) -> bool:
    """True if any sealed event of ``artifacts`` carries a column or credential token that can link
    on-premises activity to cloud audit logs (IP, account, session, process/command, or AWS key/ARN)."""
    if not artifacts:
        return False
    marks = ",".join("?" * len(artifacts))
    with reading(conn):
        sealed = "" if not _hidden(conn) else f" AND {SEALED}"
        row = conn.execute(
            f"SELECT 1 FROM events e WHERE e.artifact IN ({marks}){sealed} AND ("
            "e.actor_account IS NOT NULL OR e.target_account IS NOT NULL OR "
            "e.src_ip IS NOT NULL OR e.dst_ip IS NOT NULL OR e.session_id IS NOT NULL OR "
            "e.process_name IS NOT NULL OR e.command_line IS NOT NULL OR "
            "e.summary LIKE '%AKIA%' OR e.summary LIKE '%ASIA%' OR e.summary LIKE '%arn:aws%' OR "
            "e.attrs LIKE '%AKIA%' OR e.attrs LIKE '%ASIA%' OR e.attrs LIKE '%arn:aws%') LIMIT 1",
            list(artifacts),
        ).fetchone()
    return row is not None


def measured(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None = None) -> Scanned:
    """What a scan of ``flt`` would say of the evidence (its generation, how whole it was read, its units)
    without its rows: for an analysis that knows from the ledger that it has nothing to read."""
    flt = Filter.of(flt)
    with reading(conn):
        now = generation(conn)
        cover = coverage.measure(conn, flt)
    return Scanned((), ScanReport(0, 0, True, False, "end"), cover.completeness, cover.units, now)


@dataclass(frozen=True)
class GroupCount:
    key: tuple[Any, ...]
    count: int


GROUP_JOINS = {"host": "LEFT JOIN hosts h ON h.host_id = e.host_id", "channel": "JOIN log_units u ON u.unit_id = e.unit_id",
               "origin": "JOIN streams s ON s.stream_id = e.stream_id"}
GROUPS_LISTED = 100_000     # groups a count hands out: what a screen or a tool can do anything with


def _groups_cut(listed: int, groups: int) -> Mapping[str, Any]:
    return {"code": "groups_cut", "listed": listed, "groups": groups,
            "detail": f"값이 {groups}가지여서 건수가 많은 {listed}가지만 실었다. 건수는 전부 셌다"}


def group_counts(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None, by: Sequence[str], *,
                 bucket_us: int | None = None, budget: float = SCAN_BUDGET_S,
                 limit: int | None = None) -> AnalysisResult[GroupCount]:
    """How many events per value of ``by`` (and per time bucket of ``bucket_us`` when given), over
    the rows ``flt`` selects. An index-answerable filter is one statement; one with a scan predicate
    goes through ``scan`` and says how far it got.

    The statement joins the tables ``by`` names and no other (a count by lane is the index of the lanes
    read once). The groups handed out are the ``limit`` with the most rows (``GROUPS_LISTED`` when not
    given): a field of a value for every row (a session, an address in a year of flow logs) made a list as
    long as the case. Every row is counted all the same (``scan.rows_considered``), and a list that was
    cut says so in a note (``groups_cut``: ``listed`` of ``groups``)."""
    flt = Filter.of(flt)
    keys = list(by)
    if not keys and bucket_us is None:
        raise CaseStrataError("E_INVALID_PARAMS", "필드나 시간 구간 하나 이상으로 묶어야 합니다")
    bad = [k for k in keys if k not in GROUP_KEYS]
    if bad:
        raise CaseStrataError("E_INVALID_PARAMS", "이 기준으로는 묶을 수 없습니다", {"by": bad})
    if bucket_us is not None and (isinstance(bucket_us, bool) or not isinstance(bucket_us, int) or bucket_us < 1):
        raise CaseStrataError("E_INVALID_PARAMS", "bucket_us는 양의 마이크로초입니다")
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= GROUPS_LISTED):
        raise CaseStrataError("E_INVALID_PARAMS", f"limit은 1~{GROUPS_LISTED}입니다")
    listed = limit or GROUPS_LISTED
    params = params_sha256(kind="group_counts", filter=flt.canonical(), by=keys, bucket_us=bucket_us,
                           **({"limit": limit} if limit is not None else {}))
    c = conditions(flt)
    with reading(conn):
        now = generation(conn)
        cover = coverage.measure(conn, flt)
        if not c.scans:
            if not _hidden(conn):
                c = c.all_seen()
            columns = [GROUP_KEYS[k] for k in keys]
            if bucket_us is not None:
                columns.append(f"(e.ts_us / {int(bucket_us)}) * {int(bucket_us)}")
            places = ", ".join(str(i + 1) for i in range(len(columns)))
            joins = " ".join(GROUP_JOINS[k] for k in keys if k in GROUP_JOINS)
            where = [*c.where, *(["e.ts_us IS NOT NULL"] if bucket_us else [])]
            # the groups are made once; how many they are and the rows of all of them are said beside each
            sql = (f"SELECT g.*, count(*) OVER (), sum(g.n) OVER () FROM (SELECT {', '.join(columns)}, count(*) AS n "
                   f"FROM events e {joins} WHERE {' AND '.join(where)} GROUP BY {places}) g "
                   f"ORDER BY g.n DESC, {places} LIMIT ?")
            try:
                with _deadline(conn, time.monotonic() + budget):
                    found = conn.execute(sql, [*c.args, listed]).fetchall()
            except _Stopped:
                return AnalysisResult((), ScanReport(0, 0, False, False, "time_budget"), cover.completeness,
                                      cover.units, now, params)
            items = tuple(GroupCount(tuple(row[:-3]), row[-3]) for row in found)
            groups, total = (found[0][-2], found[0][-1]) if found else (0, 0)
            notes = (_groups_cut(len(items), groups),) if groups > len(items) else ()
            return AnalysisResult(items, ScanReport(total, total, True, False, "end"), cover.completeness,
                                  cover.units, now, params, notes)
    scanned = scan(conn, flt, budget=budget)
    tally: dict[tuple[Any, ...], int] = {}
    for row in scanned.rows:
        if bucket_us is not None and row.get("ts_us") is None:
            continue
        key = tuple(row.get(k) if k != "host" else row.get("host") for k in keys)
        if bucket_us is not None:
            key += ((row["ts_us"] // bucket_us) * bucket_us,)
        tally[key] = tally.get(key, 0) + 1
    ordered = sorted(tally.items(), key=lambda kv: -kv[1])
    items = tuple(GroupCount(k, n) for k, n in ordered[:listed])
    notes = (_groups_cut(len(items), len(ordered)),) if len(ordered) > len(items) else ()
    return AnalysisResult(items, scanned.scan, scanned.completeness, scanned.coverage, scanned.generation, params, notes)


@dataclass(frozen=True)
class ClassGroup:
    """The events of one class on one machine: how many, from when to when, the names seen most with how
    often, and a record of each of those names."""
    host: str
    kind: str
    count: int
    first_us: int | None
    last_us: int | None
    top: tuple[tuple[str, int], ...]
    cites: tuple[str, ...]


_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")


def _host_key(conn: sqlite3.Connection, same_host: Callable[[str], str] | None) -> tuple[str, dict[int, str]]:
    """The machine of a row of ``events e`` as a number to group by, and the name each number stands
    for. ``same_host`` gives the name machines are counted under together (``ws01`` and
    ``ws01.corp.local``): the rows of those are given the number of the first of them. A row of no known
    machine is of machine 0, whose name is empty."""
    hosts = dict(conn.execute("SELECT host_id, name FROM hosts"))
    form = {host_id: (same_host(name) if same_host else name) for host_id, name in hosts.items()}
    first: dict[str, int] = {}
    for host_id in sorted(form):
        first.setdefault(form[host_id], host_id)
    moved = " ".join(f"WHEN {int(i)} THEN {int(first[form[i]])}" for i in sorted(form) if first[form[i]] != i)
    return (f"CASE e.host_id {moved} ELSE coalesce(e.host_id, 0) END" if moved else "coalesce(e.host_id, 0)"), form


@dataclass(frozen=True)
class Rare:
    """A value seen on one machine alone, a few times: where, how often, from when to when, its records."""
    value: str
    host: str
    count: int
    first_us: int | None
    last_us: int | None
    cites: tuple[str, ...]


def rare_values(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None, field: str, *,
                same_host: Callable[[str], str] | None = None, at_most: int = 3, lower: bool = False,
                keep: Callable[[str], bool] | None = None, by_count: bool = True, limit: int = 50,
                budget: float = SCAN_BUDGET_S) -> AnalysisResult[Rare]:
    """The values of ``field`` (a column of an event) that the rows ``flt`` selects hold on one machine
    alone and no more than ``at_most`` times, counted by the database over all of those rows. (Counted
    over the rows a scan handed out, a case of more rows than a scan reads called a program rare that the
    rows not read held a thousand times.) ``lower``: the value in lower case (a program's name).
    ``keep``: the values wanted among them (a public address). The first ``limit`` are handed out, the
    fewest times first when ``by_count`` and by value among equals, with their records; how many there
    are is in the note ``listed_top`` when that is more."""
    flt = Filter.of(flt)
    if field not in COLUMNS:
        raise CaseStrataError("E_INVALID_PARAMS", "이 필드로는 묶을 수 없습니다", {"field": str(field)[:40]})
    params = params_sha256(kind="rare_values", filter=flt.canonical(), field=field, at_most=at_most, lower=lower,
                           by_count=by_count, limit=limit)
    c = conditions(flt)
    _ready(conn)
    value = f"cs_lower(e.{field})" if lower else f"e.{field}"
    with reading(conn):
        now = generation(conn)
        cover = coverage.measure(conn, flt)
        if not _hidden(conn):
            c = c.all_seen()
        host_of, form = _host_key(conn, same_host)
        where = " AND ".join([*c.where, *c.residual, f"e.{field} IS NOT NULL", f"e.{field} <> ''"])
        # the ids of three rows at most are their least, their greatest, and what is left of their sum
        sql = (f"SELECT {value} AS v, min({host_of}), count(*), min(e.ts_us), max(e.ts_us), min(e.event_id), "
               f"max(e.event_id), sum(e.event_id) FROM events e WHERE {where} GROUP BY 1 "
               f"HAVING count(*) <= ? AND min({host_of}) = max({host_of}) ORDER BY {'3, ' if by_count else ''}1")
        try:
            with _deadline(conn, time.monotonic() + budget):
                found = [row for row in conn.execute(sql, [*c.args, *c.residual_args, max(1, min(int(at_most), 3))])
                         if keep is None or keep(str(row[0]))]
                picked = found[:limit]
                wanted: list[int] = []
                for _, _, n, _, _, low, high, total in picked:
                    wanted += sorted({low, high} | ({total - low - high} if n == 3 else set()))
                rows: dict[int, tuple[bytes, int | None]] = {}
                for start in range(0, len(wanted), 500):
                    part = wanted[start:start + 500]
                    for event_id, uid, ts in conn.execute("SELECT event_id, event_uid, ts_us FROM events WHERE event_id IN "
                                                          f"({','.join('?' * len(part))})", part):
                        rows[event_id] = (uid, ts)
        except _Stopped:
            return AnalysisResult((), ScanReport(0, 0, False, False, "time_budget"), cover.completeness, cover.units,
                                  now, params)
    items = []
    for name, host_id, n, first, last, low, high, total in picked:
        mine = sorted({low, high} | ({total - low - high} if n == 3 else set()))
        # in time order, those without a time last, as a listing gives them
        mine.sort(key=lambda i: (rows[i][1] is None, rows[i][1] or 0, i) if i in rows else (True, 0, i))
        items.append(Rare(str(name), form.get(host_id, ""), n, first, last,
                          tuple(ids.format_cite("ev", rows[i][0]) for i in mine if i in rows)))
    considered = sum(row[2] for row in found)
    notes = ({"code": "listed_top", "listed": len(items), "found": len(found)},) if len(found) > len(items) else ()
    return AnalysisResult(tuple(items), ScanReport(considered, considered, True, False, "end"), cover.completeness,
                          cover.units, now, params, notes)


@dataclass(frozen=True)
class Stamp:
    key: tuple[Any, ...]
    ts_us: int


def times(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None, by: Sequence[str], *,
          rows: int = SCAN_ROWS, budget: float = SCAN_BUDGET_S) -> AnalysisResult[Stamp]:
    """The UTC time of every row ``flt`` selects, with its values of ``by`` (the keys of ``group_counts``)
    and nothing else of it: for an analysis that asks of many moments at once whether a record is near
    each (one statement, where a count for each moment was a statement for each). In no order. ``rows``
    at most: more than that and it says it stopped there."""
    flt = Filter.of(flt)
    keys = list(by)
    bad = [k for k in keys if k not in GROUP_KEYS]
    if bad:
        raise CaseStrataError("E_INVALID_PARAMS", "이 기준으로는 묶을 수 없습니다", {"by": bad})
    params = params_sha256(kind="times", filter=flt.canonical(), by=keys)
    c = conditions(flt)
    _ready(conn)
    with reading(conn):
        now = generation(conn)
        cover = coverage.measure(conn, flt)
        if not _hidden(conn):
            c = c.all_seen()
        joins = " ".join(GROUP_JOINS[k] for k in keys if k in GROUP_JOINS)
        where = " AND ".join([*c.where, *c.residual, "e.ts_us IS NOT NULL"])
        columns = ", ".join([*(GROUP_KEYS[k] for k in keys), "e.ts_us"])
        try:
            with _deadline(conn, time.monotonic() + budget):
                found = conn.execute(f"SELECT {columns} FROM events e {joins} WHERE {where} LIMIT ?",
                                     [*c.args, *c.residual_args, rows + 1]).fetchall()
        except _Stopped:
            return AnalysisResult((), ScanReport(0, 0, False, False, "time_budget"), cover.completeness, cover.units,
                                  now, params)
    cut = len(found) > rows
    items = tuple(Stamp(tuple(row[:-1]), row[-1]) for row in found[:rows])
    return AnalysisResult(items, ScanReport(len(items), len(found), not cut, False, "row_budget" if cut else "end"),
                          cover.completeness, cover.units, now, params)


@dataclass(frozen=True)
class Owner:
    address: str
    host: str


def address_owners(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None = None, *,
                   same_host: Callable[[str], str] | None = None,
                   budget: float = SCAN_BUDGET_S) -> AnalysisResult[Owner]:
    """Each address a machine used as its own, with the machine: the source address of a connection the
    record says the machine itself started (``initiated`` true), among the rows ``flt`` selects. One
    line for an address and a machine, counted by the database: the connections of a case are read for
    this by no one."""
    flt = Filter.of(flt)
    params = params_sha256(kind="address_owners", filter=flt.canonical())
    c = conditions(flt)
    _ready(conn)
    started = ("(json_type(e.attrs, '$.initiated') = 'true' OR lower(trim(CAST(json_extract(e.attrs, '$.initiated') "
               "AS TEXT))) = 'true')")
    with reading(conn):
        now = generation(conn)
        cover = coverage.measure(conn, flt)
        if not _hidden(conn):
            c = c.all_seen()
        host_of, form = _host_key(conn, same_host)
        where = " AND ".join([*c.where, *c.residual, "e.src_ip IS NOT NULL", "e.attrs IS NOT NULL", started])
        try:
            with _deadline(conn, time.monotonic() + budget):
                found = conn.execute(f"SELECT e.src_ip, {host_of}, count(*) FROM events e WHERE {where} GROUP BY 1, 2 "
                                     "ORDER BY 1, 2", [*c.args, *c.residual_args]).fetchall()
        except _Stopped:
            return AnalysisResult((), ScanReport(0, 0, False, False, "time_budget"), cover.completeness, cover.units,
                                  now, params)
    items = tuple(Owner(str(address), form.get(host_id, "")) for address, host_id, _ in found)
    total = sum(row[2] for row in found)
    return AnalysisResult(items, ScanReport(total, total, True, False, "end"), cover.completeness, cover.units, now, params)


def class_summary(conn: sqlite3.Connection, flt: Filter | Mapping[str, Any] | None, kinds: Mapping[str, str],
                  names: Mapping[str, str], *, same_host: Callable[[str], str] | None = None, top: int = 5,
                  budget: float = SCAN_BUDGET_S) -> AnalysisResult[ClassGroup]:
    """The events of the types ``kinds`` names (event type -> class), counted for each machine and class
    by the database: no row is handed out to be counted. ``names``: the field of a class its events are
    named by (a column, or a key of the attributes; the path of the file, then the event type, when a row
    has neither). ``same_host`` gives the name two machines are counted under together (a short name).

    One statement groups the rows by machine, class and name, and keeps the ``top`` names of each machine
    and class with a record of each; the sums over all the names of a group are beside them. Stopped at
    the time budget it gives nothing and says so: a part of the rows counted would be a wrong count."""
    flt = replace(Filter.of(flt), event_types=tuple(sorted(kinds)))
    params = params_sha256(kind="class_summary", filter=flt.canonical(), kinds=dict(kinds), names=dict(names), top=top)
    bad = [field for field in names.values() if not _FIELD.fullmatch(field)]
    if bad or not kinds:
        raise CaseStrataError("E_INVALID_PARAMS", "요약할 종류와 이름 필드가 필요합니다", {"fields": bad})
    c = conditions(flt)
    _ready(conn)
    name_of = " ".join(
        f"WHEN ? THEN coalesce(nullif(CAST({'p.' + field if field in COLUMNS else 'NULL'} AS TEXT), ''), "
        f"nullif(CAST(json_extract(p.attrs, '$.{field}') AS TEXT), ''))" for field in names.values())
    with reading(conn):
        now = generation(conn)
        cover = coverage.measure(conn, flt)
        if not _hidden(conn):
            c = c.all_seen()
        host_of, form = _host_key(conn, same_host)
        where = " AND ".join([*c.where, *c.residual])
        read = sorted({field for field in names.values() if field in COLUMNS} | {"file_path"})
        sql = (
            "SELECT * FROM (SELECT g.host, g.k, g.name, g.n, g.id, sum(g.n) OVER w, min(g.low) OVER w, max(g.high) OVER w, "
            "row_number() OVER (PARTITION BY g.host, g.k ORDER BY g.n DESC, g.name) AS place FROM ("
            "SELECT p.host, p.k, coalesce(CASE p.k " + name_of + " END, nullif(p.file_path, ''), p.event_type) AS name, "
            "count(*) AS n, min(p.ts) AS low, max(p.ts) AS high, min(p.id) AS id FROM ("
            f"SELECT {host_of} AS host, CASE e.event_type {' '.join('WHEN ? THEN ?' for _ in kinds)} END AS k, "
            f"e.ts_us AS ts, e.event_id AS id, e.attrs AS attrs, e.event_type AS event_type, "
            f"{', '.join('e.' + column for column in read)} FROM events e WHERE {where}"
            ") p GROUP BY 1, 2, 3) g WINDOW w AS (PARTITION BY g.host, g.k)) WHERE place <= ?")
        bound = [*names, *(v for pair in sorted(kinds.items()) for v in pair), *c.args, *c.residual_args, top]
        try:
            with _deadline(conn, time.monotonic() + budget):
                found = conn.execute(sql, bound).fetchall()
                uids = {}
                wanted = [row[4] for row in found]
                for start in range(0, len(wanted), 500):
                    part = wanted[start:start + 500]
                    uids.update(conn.execute(f"SELECT event_id, event_uid FROM events WHERE event_id IN "
                                             f"({','.join('?' * len(part))})", part))
        except _Stopped:
            return AnalysisResult((), ScanReport(0, 0, False, False, "time_budget"), cover.completeness, cover.units,
                                  now, params)
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for host_id, kind, name, n, event_id, total, low, high, _ in found:
        group = groups.setdefault((form.get(host_id, ""), kind), {"count": total, "low": low, "high": high, "top": [],
                                                                   "cites": []})
        group["top"].append((str(name), n))
        if event_id in uids:
            group["cites"].append(ids.format_cite("ev", uids[event_id]))
    items = tuple(ClassGroup(host, kind, g["count"], g["low"], g["high"], tuple(g["top"]), tuple(g["cites"]))
                  for (host, kind), g in sorted(groups.items()))
    total = sum(item.count for item in items)
    return AnalysisResult(items, ScanReport(total, total, True, False, "end"), cover.completeness, cover.units, now, params)


@dataclass(frozen=True)
class RuleInfo:
    rule_uid: str
    title: str
    level: str | None
    state: str
    source: str
    tags: tuple[str, ...] = ()      # the rule's own (attack.t1059.001 ...)
    skip_reason: str | None = None  # why it is not evaluated, when ``state`` is skipped


def rules_info(conn: sqlite3.Connection) -> Mapping[str, RuleInfo]:
    """The rules of the case's rulesets by uid (the latest ruleset's entry when a uid is in two)."""
    with reading(conn):
        return {uid: RuleInfo(uid, title, level, state, source, tuple(json.loads(tags)) if tags else (), reason)
                for uid, title, level, state, source, tags, reason in conn.execute(
                    "SELECT r.rule_uid, r.title, r.level, r.state, s.source, r.tags, r.skip_reason FROM rules r "
                    "JOIN rulesets s ON s.ruleset_id = r.ruleset_id ORDER BY r.ruleset_id, r.rule_id")}


REASONS_SHOWN = 100     # the reasons rules were skipped for that a summary names


def rules_summary(conn: sqlite3.Connection) -> Mapping[str, Any]:
    """The rule set an engine last ran with: how many of its rules are evaluated and how many are
    skipped, and the skipped by their reason, the most frequent first (design spec 6.5: the two
    numbers are always shown together, so that no rule drops out in silence). ``ruleset`` is None
    when no engine has run on the case yet."""
    with reading(conn):
        row = conn.execute("SELECT ruleset_id, source, license, loaded_at FROM rulesets "
                           "ORDER BY loaded_at DESC, ruleset_id DESC LIMIT 1").fetchone()
        if row is None:
            return {"ruleset": None, "active": 0, "skipped": 0, "reasons": [], "reasons_more": 0}
        ruleset_id, source, license_, loaded_at = row
        states = dict(conn.execute("SELECT state, count(*) FROM rules WHERE ruleset_id = ? GROUP BY state", (ruleset_id,)))
        reasons = conn.execute(
            "SELECT coalesce(skip_reason, ''), count(*), min(rule_uid) FROM rules WHERE ruleset_id = ? AND "
            "state = 'skipped' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT ?", (ruleset_id, REASONS_SHOWN + 1)).fetchall()
        kinds = conn.execute("SELECT count(DISTINCT coalesce(skip_reason, '')) FROM rules WHERE ruleset_id = ? AND "
                             "state = 'skipped'", (ruleset_id,)).fetchone()[0]
    return {"ruleset": {"source": source, "license": license_, "loaded_at": loaded_at},
            "active": states.get("active", 0), "skipped": states.get("skipped", 0),
            "reasons": [{"reason": reason, "count": count, "example": example}
                        for reason, count, example in reasons[:REASONS_SHOWN]],
            "reasons_more": max(0, kinds - REASONS_SHOWN)}


_TRIAGE = re.compile(r"(p\d+): (\d+) of (\d+) files")     # the note of accessor/disk.py for a partition


def triage_scope(conn: sqlite3.Connection) -> Mapping[str, Any]:
    """The partitions of disk images that were read as a triage collection is (``accessor/triage.py``),
    under ``images``: the image, the partition, how many files it lists and how many of them were not
    read. From the note the listing left on the image's ledger row; an image read whole
    (``--full-disk``) has none."""
    out = []
    for lineage, samples in conn.execute(
            "SELECT s.lineage, w.sample_json FROM ingest_warnings w JOIN streams s ON s.stream_id = w.stream_id "
            "WHERE w.reason = 'skipped_os_triage' ORDER BY s.stream_id"):
        try:
            texts = json.loads(samples or "[]")
        except ValueError:
            texts = []
        for text in texts if isinstance(texts, list) else []:
            found = _TRIAGE.match(str(text))
            if found:
                out.append({"image": lineage, "partition": found[1], "skipped": int(found[2]),
                            "listed": int(found[3])})
    return {"images": out}


def host_names(conn: sqlite3.Connection) -> Mapping[str, str]:
    """Every way a host of the evidence is named, in lower case, to the name it has here: its name,
    its full name, and its other names (``host_aliases``). A name the evidence gives a host is that
    host's before it is another's alias."""
    out: dict[str, str] = {}
    known = conn.execute("SELECT name, fqdn FROM hosts WHERE host_id <> 0 ORDER BY host_id").fetchall()
    for name, _ in known:
        out[name.lower()] = name
    for name, fqdn in known:
        if fqdn:
            out.setdefault(fqdn.lower(), name)
    for alias, name in conn.execute("SELECT a.alias, h.name FROM host_aliases a JOIN hosts h ON h.host_id = "
                                    "a.host_id WHERE h.host_id <> 0 ORDER BY a.alias"):
        out.setdefault(alias.lower(), name)
    return out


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


FILE_ORDERS = ("id", "newest")


def _fs_sources(conn: sqlite3.Connection, hosts: Sequence[str]) -> tuple[dict[int, str], bool]:
    """The disks whose rows can be seen (their stream is sealed), of ``hosts`` when given, each with the
    name of its machine; and whether those are all the disks there are. They are a handful: asked for
    once a page, where the test of them inside every statement had SQLite start from the disks and read
    the rows of one through an index of theirs, again for every range of ids."""
    where, args = ["s.sealed = 1"], []
    if hosts:
        where.append(_in("h.name COLLATE NOCASE", hosts))
        args += hosts
    found = conn.execute("SELECT x.fs_source_id, coalesce(h.name, '') FROM fs_sources x JOIN streams s "
                         "ON s.stream_id = x.stream_id LEFT JOIN hosts h ON h.host_id = x.host_id "
                         f"WHERE {' AND '.join(where)}", args).fetchall()
    return dict(found), conn.execute("SELECT count(*) FROM fs_sources").fetchone()[0] == len(found)


def _fs_where(flt: FileFilter, sources: Sequence[int] | None, loose: bool = True) -> tuple[str, list[Any]]:
    """``sources``: the disks to keep to, None for every one. ``loose``: written so that no index is
    picked for it (a walk by the primary key stays one). The flags are written as they are, not bound: the
    index of the files whose times disagree is one of the rows where ``si_lt_fn = 1``."""
    clauses, args = [], []
    if sources is not None:    # ids read from this database in this transaction
        clauses.append(f"{'+' if loose else ''}f.fs_source_id IN ({','.join(str(int(i)) for i in sources)})")
    if flt.names:
        clauses.append(_in("f.name COLLATE NOCASE", flt.names))
        args += flt.names
    for name, column in (("stomped", "si_lt_fn"), ("usec_zero", "usec_zero"), ("in_use", "in_use")):
        flag = getattr(flt, name)
        if flag is not None:
            clauses.append(f"f.{column} = {int(flag)}")
    if flt.created_from_us is not None:
        clauses.append("f.si_created_us >= ?")
        args.append(flt.created_from_us)
    if flt.created_to_us is not None:
        clauses.append("f.si_created_us < ?")
        args.append(flt.created_to_us)
    if flt.path_contains:
        clauses.append("instr(cs_fold(coalesce(f.path, f.name)), ?) > 0")
        args.append(fold(flt.path_contains))
    return " AND ".join(clauses) or "1", args


def _newest(conn: sqlite3.Connection, flt: FileFilter, sources: Sequence[int], position: Position, limit: int,
            deadline: float) -> tuple[list[tuple], list[tuple[str, tuple[int, ...]]], bool]:
    """Up to ``limit`` of the files whose times disagree on the disks ``sources``, after ``position``, each
    with where it stands, and whether the deadline stopped the reading: the latest $SI creation first
    (segment ``timed``, by the creation and the id), then the files without one (``untimed``, by the id:
    a creation time that was wiped is no place in time, and such a file is not left out for it).

    ``fs_stomp`` is by disk and then by $SI creation. Each disk's part of it is read from its end, and the
    disks are merged as they are read: a page reads about its own rows and sorts nothing. (One statement
    over every disk sorted all such files at each page: 196 thousand of 237 thousand on one case, 0.4 s a
    page and ten pages for a brief.)"""
    where, args = _fs_where(flt, None)
    select = (f"SELECT f.fs_id, f.fs_uid, f.fs_source_id, {', '.join('f.' + c for c in FS_COLUMNS)} "
              f"FROM fs_rows f INDEXED BY fs_stomp WHERE f.fs_source_id = ? AND {where}")
    created = 3 + FS_COLUMNS.index("si_created_us")
    last, timed = position.last_key, position.segment == "timed"

    def of(source: int) -> Iterator[tuple]:
        if timed:
            place = " AND f.si_created_us <= ? AND (f.si_created_us < ? OR f.fs_id < ?)" if last else ""
            yield from conn.execute(f"{select} AND f.si_created_us IS NOT NULL{place} "
                                    "ORDER BY f.si_created_us DESC, f.fs_id DESC LIMIT ?",
                                    [source, *args, *((last[0], last[0], last[1]) if last else ()), limit])
        after = last is not None and not timed
        yield from conn.execute(f"{select} AND f.si_created_us IS NULL{' AND f.fs_id < ?' if after else ''} "
                                "ORDER BY f.fs_id DESC LIMIT ?", [source, *args, *((last[0],) if after else ()), limit])

    runs = [of(source) for source in sources]
    picked: list[tuple] = []
    stopped = False
    try:
        with _deadline(conn, deadline):
            for row in heapq.merge(*runs, key=lambda row: (row[created] is not None, row[created] or 0, row[0]),
                                   reverse=True):
                picked.append(row)
                if len(picked) >= limit:
                    break
    except _Stopped:
        stopped = True
    finally:
        for run in runs:        # a statement left part read is closed here, not when the page is let go of
            run.close()
    places = [("timed", (row[created], row[0])) if row[created] is not None else ("untimed", (row[0],))
              for row in picked]
    return picked, places, stopped


def select_files(conn: sqlite3.Connection, flt: FileFilter | Mapping[str, Any] | None = None, *,
                 cursor: str | None = None, limit: int | None = None, budget: float | None = None,
                 order: str = "id") -> QueryPage:
    """A page of the $MFT rows ``flt`` selects. The count goes on with the cursor, finished or not,
    while the evidence is the same: the pages of one listing count once.

    A filter an index answers (names, or the files whose $SI creation is before their $FN one) is one
    statement through that index and one that counts. Any other is walked in ranges of ids by the
    primary key, so that a page stops at its budget where it got to (and the count likewise). Every
    statement runs under the deadline of the page: one that is stopped leaves a page without rows that
    says there is more, to be asked again from the same place.

    ``order``: ``id`` (the order the rows were read from the disks in: all of the first machine's, then
    the next one's) or ``newest``, for the files whose times disagree alone: by $SI creation, latest
    first, whatever the machine, and after those the files without a $SI creation (``_newest``)."""
    flt = FileFilter.of(flt)
    limit, budget = page_size(limit), budget_of(budget)
    if order not in FILE_ORDERS:
        raise CaseStrataError("E_INVALID_PARAMS", "order는 id나 newest입니다", {"order": str(order)[:40]})
    if order == "newest" and flt.stomped is not True:
        raise CaseStrataError("E_INVALID_PARAMS", "newest 순서는 stomped가 true인 목록에서만 씁니다")
    key = hashlib.sha256(json.dumps({"kind": "files", **({"order": order} if order != "id" else {}),
                                     **{f.name: getattr(flt, f.name) for f in fields(flt)}},
                                    sort_keys=True, default=list).encode()).hexdigest()
    indexed = bool(flt.names) or flt.stomped is True
    table = "fs_rows f" if flt.names or flt.stomped is not True else "fs_rows f INDEXED BY fs_stomp"
    select = f"SELECT f.fs_id, f.fs_uid, f.fs_source_id, {', '.join('f.' + c for c in FS_COLUMNS)} FROM {table}"
    _ready(conn)
    started = time.monotonic()
    deadline = started + budget
    with reading(conn):
        now = generation(conn)
        position = decode_cursor(cursor, key) if cursor else Position(generation=now)
        sources, every = _fs_sources(conn, flt.hosts)
        where, args = _fs_where(flt, None if every else sorted(sources), loose=bool(flt.names) or not indexed)
        top = conn.execute("SELECT coalesce(max(fs_id), 0) FROM fs_rows").fetchone()[0]
        picked: list[tuple] = []
        stopped = False
        last: tuple[int, ...] | None = position.last_key
        segment = position.segment
        places: list[tuple[str, tuple[int, ...]]] | None = None
        if order == "newest":
            picked, places, stopped = _newest(conn, flt, sorted(sources), position, limit + 1, deadline)
            has_more = stopped or len(picked) > limit
            picked, places = picked[:limit], places[:limit]
            if places:
                segment, last = places[-1]
        elif indexed:
            try:
                with _deadline(conn, deadline):
                    picked = conn.execute(f"{select} WHERE {where}{' AND f.fs_id > ?' if last else ''} "
                                          "ORDER BY f.fs_id LIMIT ?",
                                          [*args, *((last[0],) if last else ()), limit + 1]).fetchall()
            except _Stopped:
                stopped = True
            has_more = stopped or len(picked) > limit
            picked = picked[:limit]
            if picked:
                last = (picked[-1][0], 0)
        else:
            after = last[0] if last else 0
            while after < top and len(picked) <= limit:
                if time.monotonic() > deadline:
                    stopped = True
                    break
                high = after + FS_CHUNK
                try:
                    with _deadline(conn, deadline):
                        picked += conn.execute(f"{select} WHERE f.fs_id > ? AND f.fs_id <= ? AND {where} "
                                               "ORDER BY f.fs_id LIMIT ?",
                                               [after, high, *args, limit + 1 - len(picked)]).fetchall()
                except _Stopped:
                    stopped = True
                    break
                after = high
            if len(picked) > limit:
                picked = picked[:limit]
                has_more, last = True, (picked[-1][0], 0)
            else:
                has_more, last = stopped, (after, 0)
        state = position.counted.get("files") if position.generation == now else None
        counted = list(state) if state else [0, 0, False]
        count_deadline = max(deadline, time.monotonic() + budget / 4)
        while not counted[2]:
            if counted[1] >= top:
                counted[2] = True
                break
            if time.monotonic() > count_deadline:
                break
            high = top if indexed else counted[1] + FS_CHUNK          # an index answers the whole of it at once
            try:
                with _deadline(conn, count_deadline):
                    counted[0] += conn.execute(f"SELECT count(*) FROM {table} WHERE f.fs_id > ? AND f.fs_id <= ? "
                                               f"AND {where}", [counted[1], high, *args]).fetchone()[0]
            except _Stopped:
                break
            counted[1] = high
            counted[2] = high >= top
        units = coverage.measure(conn, Filter.of({"hosts": list(flt.hosts), "artifacts": ["mft"]}))
    out = tuple({"cite": ids.format_cite("fs", row[1]), "host": sources.get(row[2], ""),
                 **dict(zip(FS_COLUMNS, row[3:]))} for row in picked)
    complete = bool(counted[2])
    next_position = Position(segment, last, now, {"files": counted}) if has_more or not complete else None
    page = QueryPage(rows=out, total=counted[0] if complete or counted[0] else None,
                     total_kind="exact" if complete else ("lower_bound" if counted[0] else "unknown"),
                     scan_complete=complete, has_more=has_more,
                     next_cursor=encode_cursor(key, next_position) if next_position else None, excluded={},
                     completeness=units.completeness, coverage=units.units, generation=now,
                     generation_changed=position.generation != now, unclassified=units.unclassified,
                     reasons=units.reasons,
                     spent=Spent(rows_visited=len(picked), elapsed_ms=round((time.monotonic() - started) * 1000, 3)))
    return placed(page, key, places if places is not None else [("timed", (row[0], 0)) for row in picked],
                  now, {"files": counted})


MINUTE_US = 60_000_000


@dataclass(frozen=True)
class Apart:
    """The files whose creation times disagree that were made apart from any bulk creation (the newest $SI
    creation first, ``listed`` of them at most), how many there are of those (``apart``), how many files
    have creation times that disagree at all (``considered``), and whether the table was read to its end."""
    rows: tuple[Mapping[str, Any], ...]
    apart: int
    considered: int
    complete: bool


def stomped_apart(conn: sqlite3.Connection, hosts: Sequence[str] = (), *, bulk: int, limit: int,
                  budget: float = SCAN_BUDGET_S, within: tuple[int, int] | None = None) -> Apart:
    """The files whose $SI creation is not their $FN one and that were made apart from a bulk creation: no
    more than ``bulk`` files of that disk have their $FN creation in the minute of this one, the one before
    and the one after. A file whose $SI creation was wiped, is after its $FN one or is out of ``within``
    (the creation times a disk that is read can have) is one whatever its minute holds. Each row says how
    many files were made around it (``made_near``).

    A system that was installed is made of files whose $SI creation is before their $FN one: the image or
    the package keeps the time a file was built, and $FN is when it was laid down. On a case of two
    Windows disks they were 195,662 of 237,136 files, laid down thousands to the minute. A file a person
    set the times of is made in a minute that holds a few. No package gives a file a creation that is not
    there, one after the name was written or one out of any disk's time.

    The rows are all those whose creation times differ, not the ones marked ``si_lt_fn``: that mark is a
    time of $SI before the same time of $FN, and a file whose $SI times were all wiped or all set forward
    has none.

    No index has the $FN creation: the table is read once, and only what a minute counts and the ids of the
    files that may be candidates are kept (a minute past ``bulk`` keeps none of the others). Both readings
    run under ``budget``; stopped, nothing can be said of any file (what a minute holds is not known), and
    ``complete`` is false."""
    _ready(conn)
    deadline = time.monotonic() + budget
    low, high = within if within is not None else (-(1 << 63), (1 << 63) - 1)
    counted: dict[tuple[int, int], int] = {}
    odd: dict[tuple[int, int], list[tuple[int, int | None]] | None] = {}
    sure: list[tuple[tuple[int, int], int, int | None]] = []
    considered = 0
    with reading(conn):
        sources, every = _fs_sources(conn, hosts)
        if not sources:
            return Apart((), 0, 0, True)
        only = "" if every else f" AND f.fs_source_id IN ({','.join(str(int(i)) for i in sorted(sources))})"
        rows: dict[int, tuple] = {}
        try:
            with _deadline(conn, deadline):
                for fs_id, source, made, created, differs, marked in conn.execute(
                        "SELECT f.fs_id, f.fs_source_id, f.fn_created_us, f.si_created_us, "
                        "f.si_created_us IS NULL OR f.si_created_us <> f.fn_created_us, "
                        "f.si_created_us IS NULL OR f.si_created_us > f.fn_created_us "
                        "OR f.si_created_us NOT BETWEEN ? AND ? "
                        f"FROM fs_rows f WHERE f.fn_created_us IS NOT NULL{only}", (low, high)):
                    key = (source, made // MINUTE_US)
                    counted[key] = counted.get(key, 0) + 1
                    if not differs:
                        continue
                    considered += 1
                    if marked:
                        sure.append((key, fs_id, created))
                        continue
                    kept = odd.setdefault(key, [])
                    if kept is not None:
                        if counted[key] > bulk:
                            odd[key] = None                    # a bulk creation by this minute alone
                        else:
                            kept.append((fs_id, created))

            def near(key: tuple[int, int]) -> int:
                return counted.get((key[0], key[1] - 1), 0) + counted[key] + counted.get((key[0], key[1] + 1), 0)
            found = [(created, fs_id, around) for key, kept in odd.items() if kept and (around := near(key)) <= bulk
                     for fs_id, created in kept]
            found += [(created, fs_id, near(key)) for key, fs_id, created in sure]
            # the newest first; a creation time that was wiped is no place in time and comes after those
            found.sort(key=lambda item: (item[0] is not None, item[0] or 0, item[1]), reverse=True)
            listed = found[:max(0, limit)]
            with _deadline(conn, deadline):
                for at in range(0, len(listed), KEYS_AT_ONCE):
                    some = [fs_id for _, fs_id, _ in listed[at:at + KEYS_AT_ONCE]]
                    for row in conn.execute(f"SELECT f.fs_id, f.fs_uid, f.fs_source_id, "
                                            f"{', '.join('f.' + c for c in FS_COLUMNS)} "
                                            f"FROM fs_rows f WHERE f.fs_id IN ({','.join('?' * len(some))})", some):
                        rows[row[0]] = row
        except _Stopped:
            return Apart((), 0, considered, False)
    out = tuple({"cite": ids.format_cite("fs", rows[fs_id][1]), "host": sources.get(rows[fs_id][2], ""),
                 **dict(zip(FS_COLUMNS, rows[fs_id][3:])), "made_near": made_near}
                for _, fs_id, made_near in listed if fs_id in rows)
    return Apart(out, len(found), considered, True)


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


def _in_turn(groups: Sequence[Sequence[Any]], limit: int) -> list[Any]:
    """Up to ``limit`` rows, in turn from each group (the first of every group, then the second of every
    group, ...): what a report lists of a long part (``docx.picked``), made of the first rows of each kind."""
    out: list[Any] = []
    depth = 0
    while len(out) < limit and any(depth < len(group) for group in groups):
        for group in groups:
            if depth < len(group) and len(out) < limit:
                out.append(group[depth])
        depth += 1
    return out


def candidates_counted(conn: sqlite3.Connection, *, skip: Collection[str] = (), listed: int = 20) -> Mapping[str, Any]:
    """The active candidates but those of ``skip`` (the ones a person handled), counted: ``total``, ``by``
    ((kind, how many), the most first) and ``listed`` of them, in turn from each kind in the order the kinds
    first appear (all of them, in their order, when there are no more than ``listed``).

    The counts are made by the database and the rows listed are the first of each kind: a case had ten
    thousand candidates, and the report's screen read every one to say how many there were."""
    skip = sorted(set(skip))
    with reading(conn):
        by = dict(conn.execute("SELECT kind, count(*) FROM candidates WHERE active = 1 GROUP BY kind").fetchall())
        gone: dict[str, int] = {}
        for start in range(0, len(skip), KEYS_AT_ONCE):
            part = skip[start:start + KEYS_AT_ONCE]
            for kind, n in conn.execute("SELECT kind, count(*) FROM candidates WHERE active = 1 AND candidate_uid IN "
                                        f"({','.join('?' * len(part))}) GROUP BY kind", part):
                gone[kind] = gone.get(kind, 0) + n
        counts = {kind: n - gone.get(kind, 0) for kind, n in by.items() if n > gone.get(kind, 0)}
        total = sum(counts.values())
        skipped = set(skip)
        firsts: list[list[tuple[int, str, str, str]]] = []
        for kind, n in counts.items():
            want = min(n, listed)
            rows = [row for row in conn.execute(
                "SELECT candidate_id, candidate_uid, kind, target FROM candidates WHERE active = 1 AND kind = ? "
                "ORDER BY candidate_id LIMIT ?", (kind, want + gone.get(kind, 0))) if row[1] not in skipped]
            firsts.append(rows[:want])
    firsts.sort(key=lambda rows: rows[0][0])
    rows = sorted(row for group in firsts for row in group) if total <= listed else _in_turn(firsts, listed)
    return {"total": total, "by": sorted(counts.items(), key=lambda item: (-item[1], item[0])),
            "listed": [{"candidate": uid, "kind": kind, "target": target} for _, uid, kind, target in rows]}


_REASON_CODE = ("CASE WHEN instr(state_reason, ':') > 0 THEN substr(state_reason, 1, instr(state_reason, ':') - 1) "
                "ELSE state_reason END")


def incomplete_counted(conn: sqlite3.Connection, kind_of: Callable[[Mapping[str, Any]], str], *,
                       listed: int = 20) -> Mapping[str, Any]:
    """The streams not read to the end (as ``incomplete_streams`` gives them), counted: ``total``, ``by``
    ((kind, how many), the most first; the kind of a stream is ``kind_of`` its state and reason) and
    ``listed`` of them, in turn from each kind (all of them, in their order, when there are no more).

    The database counts them by state and by the code its reason begins with; ``kind_of`` is asked once
    for each such pair, not for each stream. An image of a disk leaves hundreds of thousands of files
    nobody reads, and the report's screen made a row of each to count them."""
    def row(u: Any, lineage: str, state: str, reason: Any) -> dict[str, Any]:
        return {"stream": ids.format_cite("st", bytes(u)) if u is not None else None, "lineage": lineage,
                "state": state, "reason": reason}

    select = "SELECT stream_id, stream_uid, lineage, state, state_reason FROM streams WHERE "
    with reading(conn):
        pairs = conn.execute(f"SELECT state, {_REASON_CODE}, count(*), min(stream_id) FROM streams "
                             "WHERE state <> 'completed' AND duplicate_of IS NULL GROUP BY 1, 2").fetchall()
        kinds: dict[str, list[tuple[int, str, Any]]] = {}        # kind -> (first stream, state, code) of its pairs
        counts: dict[str, int] = {}
        for state, code, n, first in pairs:
            kind = kind_of({"state": state, "reason": code})
            kinds.setdefault(kind, []).append((first, state, code))
            counts[kind] = counts.get(kind, 0) + n
        total = sum(counts.values())
        if total <= listed:
            rows = [row(*r[1:]) for r in conn.execute(
                select + "state <> 'completed' AND duplicate_of IS NULL ORDER BY stream_id")]
        else:
            # the kinds in the order their first streams stand; of a kind the first streams of its pairs: the
            # ``listed`` first of a kind are among the first ``listed`` of each of its ``listed`` first pairs
            firsts = []
            for kind in sorted(kinds, key=lambda k: min(kinds[k]))[:listed]:
                found: list[tuple[Any, ...]] = []
                for _, state, code in sorted(kinds[kind])[:listed]:
                    found += conn.execute(select + f"state = ? AND {_REASON_CODE} IS ? AND duplicate_of IS NULL "
                                          "ORDER BY stream_id LIMIT ?", (state, code, listed)).fetchall()
                firsts.append([row(*r[1:]) for r in sorted(found)[:listed]])
            rows = _in_turn(firsts, listed)
    return {"total": total, "by": sorted(counts.items(), key=lambda item: (-item[1], item[0])), "listed": rows}


def overview(conn: sqlite3.Connection) -> Mapping[str, Any]:
    """The case at a glance: streams by state and by origin, visible events, the generation. The events
    are those the sealed streams say they gave (what the writer put there at each seal): no row of
    ``events`` is read, where counting the visible ones read every row of the case at each look."""
    with reading(conn):
        return {"generation": generation(conn),
                "streams": dict(conn.execute("SELECT state, count(*) FROM streams GROUP BY state").fetchall()),
                "origins": dict(conn.execute("SELECT origin, count(*) FROM streams GROUP BY origin").fetchall()),
                "events": conn.execute("SELECT coalesce(sum(events_emitted), 0) FROM streams WHERE sealed = 1"
                                       ).fetchone()[0]}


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
    parsers: Mapping[str, int] = field(default_factory=dict)   # of the whole ledger, as ``states`` is


def streams_page(conn: sqlite3.Connection, *, states: Sequence[str] = (), parsers: Sequence[str] = (),
                 offset: int = 0, limit: int | None = None) -> StreamsPage:
    """The stream ledger (5.6), every stream with its state, in the order it was found. ``states`` and
    ``parsers`` narrow the rows (the six that failed among a hundred thousand); the counts beside
    them are of the whole ledger."""
    limit = page_size(limit)
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise CaseStrataError("E_INVALID_PARAMS", "offset은 개수입니다")
    where, args = "1", []
    if states:
        where, args = _in("s.state", states), list(states)
    if parsers:
        where, args = f"{where} AND {_in('s.parser', parsers)}", [*args, *parsers]
    with reading(conn):
        total = conn.execute(f"SELECT count(*) FROM streams s WHERE {where}", args).fetchone()[0]
        rows = conn.execute(
            "SELECT s.stream_uid, s.lineage, s.state, s.state_reason, s.origin, s.artifact_guess, coalesce(h.name, ''), "
            "s.parser, s.records_ok, s.records_failed, s.events_emitted, s.sealed FROM streams s "
            f"LEFT JOIN hosts h ON h.host_id = s.host_id WHERE {where} ORDER BY s.stream_id LIMIT ? OFFSET ?",
            [*args, limit, offset]).fetchall()
        counts = dict(conn.execute("SELECT state, count(*) FROM streams GROUP BY state").fetchall())
        by_parser = dict(conn.execute("SELECT parser, count(*) FROM streams WHERE parser IS NOT NULL "
                                      "GROUP BY parser ORDER BY parser").fetchall())
        now = generation(conn)
    made = tuple(StreamRow(ids.format_cite("st", r[0]) if r[0] else None, r[1], r[2], r[3], r[4], r[5], r[6], r[7],
                           r[8], r[9], r[10], bool(r[11])) for r in rows)
    return StreamsPage(made, total, offset, offset + len(made) < total, counts, now, by_parser)


WAITING = ("pending", "running", "rebuilding")     # the states of a stream that is not read to an end yet
STOPPED = "engine_stopped"   # and a cancelled stream with this reason: its engine was stopped, the next ingest reads it


def progress(conn: sqlite3.Connection) -> Mapping[str, Any]:
    """How far the reading has come: the streams found, those read to an end (whatever the end was), those
    that wait, the share done, and the events the sealed streams gave."""
    with reading(conn):
        by_state = dict(conn.execute("SELECT state, count(*) FROM streams GROUP BY state").fetchall())
        events = conn.execute("SELECT coalesce(sum(events_emitted), 0) FROM streams WHERE sealed = 1").fetchone()[0]
        stopped = conn.execute("SELECT count(*) FROM streams WHERE state = 'cancelled' AND state_reason = ?",
                               (STOPPED,)).fetchone()[0]
    total = sum(by_state.values())
    waiting = sum(by_state.get(state, 0) for state in WAITING) + stopped
    return {"total": total, "done": total - waiting, "waiting": waiting, "by_state": by_state, "events": events,
            "percent": round(100.0 * (total - waiting) / total, 1) if total else 0.0}


def graph_near(conn: sqlite3.Connection, kind: str, value: str, *, limit: int = 50) -> dict[str, Any]:
    """The lines of the relationship graph (Phase E, E11) at one point: what a host, account, address or
    process is tied to, with how many events say so and one of them to cite. The lines with the most
    events come first; when the point has more than ``limit``, ``truncated`` says so and ``total`` how many."""
    key = value.strip().lower() if kind in ("host", "account", "process") else value.strip()
    limit = max(1, min(int(limit), 500))
    with reading(conn):
        row = conn.execute("SELECT node_id FROM nodes WHERE kind = ? AND key = ?", (kind, key)).fetchone()
        if row is None:
            return {"point": f"{kind}:{value}", "lines": [], "total": 0, "truncated": False}
        total = conn.execute("SELECT count(*) FROM edges WHERE src = ? OR dst = ?", (row[0], row[0])).fetchone()[0]
        found = conn.execute(
            "SELECT e.edge_id, e.type, e.basis, e.event_count, e.first_us, e.last_us, s.kind, s.display, d.kind, "
            "d.display, (SELECT ev.event_uid FROM edge_events x JOIN events ev ON ev.event_id = x.event_id "
            "WHERE x.edge_id = e.edge_id ORDER BY ev.event_id LIMIT 1) FROM edges e "
            "JOIN nodes s ON s.node_id = e.src JOIN nodes d ON d.node_id = e.dst WHERE e.src = ? OR e.dst = ? "
            "ORDER BY e.event_count DESC, e.edge_id LIMIT ?", (row[0], row[0], limit)).fetchall()
    return {"point": f"{kind}:{value}", "total": total, "truncated": total > len(found), "lines": [
        {"type": r[1], "basis": r[2], "events": r[3], "first_us": r[4], "last_us": r[5], "from": f"{r[6]}:{r[7]}",
         "to": f"{r[8]}:{r[9]}", "cite": ids.format_cite("ev", r[10]) if r[10] is not None else None} for r in found]}
