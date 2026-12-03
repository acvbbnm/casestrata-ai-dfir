"""How the event filters are answered (hardening Phase 2, 2-1): a filter on an account, a program, an
event type, a lane or "a rule fired" reads ``events`` through an index, never from end to end, and
what it returns is what it returned before.

The plans are those of the statements a page really ran (the connection's trace), not of SQL written
again here.
"""
from __future__ import annotations

import random
import re

import pytest

from casestrata.core.query import search
from casestrata.core.store import query as q
from query_case import SECOND, T0, Case, reader, rec

LANES = ("auth", "process", "network")
TYPES = ("logon", "process_create", "network_connect", None)
ACCOUNTS = ("corp\\alice", "CORP\\Alice", "corp\\bob", "nt authority\\system", None)
PROGRAMS = ("cmd.exe", "CMD.EXE", "powershell.exe", None)


def rows_of(seed: int = 11, n: int = 160) -> list[dict]:
    rng = random.Random(seed)
    out = []
    for i in range(n):
        out.append({"ref": f"r{i:03d}", "at": None if rng.random() < 0.2 else T0 + rng.randrange(40) * SECOND,
                    "lane": rng.choice(LANES), "event_type": rng.choice(TYPES), "actor": rng.choice(ACCOUNTS),
                    "target": rng.choice(ACCOUNTS), "process": rng.choice(PROGRAMS), "rule": rng.random() < 0.15})
    return out


@pytest.fixture(scope="module")
def filled(tmp_path_factory):
    case = Case(tmp_path_factory.mktemp("plans"))
    case.rules(("r1", "rule one", "high"))
    data = rows_of()
    records = []
    for row in data:
        columns = {"event_code": "1", "event_type": row["event_type"], "actor_account": row["actor"],
                   "target_account": row["target"], "process_name": row["process"]}
        records.append(rec(row["ref"], at=row["at"], lane=row["lane"], summary=row["ref"],
                           columns={k: v for k, v in columns.items() if v is not None},
                           rules=("r1",) if row["rule"] else ()))
    case.stream(records)
    yield case, data
    case.close()


def traced(conn, run) -> list[str]:
    """The statements that select or count the events of a filter, as ``run`` executed them, with their
    values. What coverage reads of a log unit is not among them, nor the rows looked up by their ids.
    (They began with the test of visibility until patch 4, which leaves it out when no row is out of sight.)"""
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    try:
        run()
    finally:
        conn.set_trace_callback(None)
    return [s for s in seen if "FROM events e WHERE " in s and not s.startswith("SELECT g.unit_id")]


def plan(conn, statement: str) -> list[tuple[int, int, str]]:
    return [(row[0], row[1], row[3]) for row in conn.execute("EXPLAIN QUERY PLAN " + statement)]


def reads(lines) -> list[tuple[int, int, str]]:
    """The steps of a plan that read the events table."""
    return [line for line in lines if re.match(r"(SCAN|SEARCH) e\b", line[2])]


def page_plans(case, flt, run=None):
    with reader(case) as conn:
        statements = traced(conn, run(conn) if run else lambda: q.select_events(conn, flt, limit=5))
        assert statements, "the page read no events"
        return [(s, plan(conn, s)) for s in statements]


ONE_VALUE = [({"actors": ["CORP\\ALICE"]}, ("ev_actor",)), ({"targets": ["corp\\bob"]}, ("ev_target",)),
             ({"processes": ["Cmd.exe"]}, ("ev_proc",)), ({"event_types": ["logon"]}, ("ev_type",)),
             ({"lanes": ["auth"]}, ("ev_lane",)), ({"accounts": ["corp\\alice"]}, ("ev_actor", "ev_target")),
             ({"detected": True}, ("INTEGER PRIMARY KEY",)), ({"rules": ["r1"]}, ("INTEGER PRIMARY KEY",))]


@pytest.mark.parametrize("flt, indexes", ONE_VALUE, ids=[next(iter(f)) for f, _ in ONE_VALUE])
def test_a_filter_an_index_answers_does_not_read_events_from_end_to_end(filled, flt, indexes):
    case, _ = filled
    for statement, lines in page_plans(case, flt):
        steps = reads(lines)
        assert steps, statement
        for _, _, detail in steps:
            assert detail.startswith("SEARCH e USING"), (detail, statement)
            # the rows of the page are fetched by their ids; everything else goes through the filter's index
            assert any(name in detail for name in indexes + ("INTEGER PRIMARY KEY",)), (detail, statement)
        if "ORDER BY" in statement or "count(*)" in statement:
            assert any(name in detail for _, _, detail in steps for name in indexes), statement


MANY_VALUES = [{"lanes": ["auth", "process"]}, {"event_types": ["logon", "process_create", "network_connect"]},
               {"actors": ["corp\\alice", "corp\\bob"]}, {"processes": ["cmd.exe", "powershell.exe"]},
               {"accounts": ["corp\\alice"]}, {"accounts": ["corp\\alice", "corp\\bob"]}]


@pytest.mark.parametrize("flt", MANY_VALUES, ids=[f"{next(iter(f))}{len(next(iter(f.values())))}" for f in MANY_VALUES])
def test_several_values_are_read_in_time_order_each_and_not_sorted_whole(filled, flt):
    """A page of several values must not read every row of them to sort it: each value is read
    through its index in time order, as far as the page needs, and the few rows are put together."""
    case, _ = filled
    pages = [(s, lines) for s, lines in page_plans(case, flt) if "ORDER BY" in s and "count(*)" not in s]
    assert pages
    for statement, lines in pages:
        steps = reads(lines)
        assert len(steps) >= 2, statement
        sorts = {parent for _, parent, detail in lines if "TEMP B-TREE FOR ORDER BY" in detail}
        for _, parent, detail in steps:
            assert re.match(r"SEARCH e USING (COVERING )?INDEX", detail), (detail, statement)   # covering since patch 4
            assert parent not in sorts, ("the rows of a value are sorted after they are read", detail, statement)


def test_a_later_page_starts_at_its_place_in_the_index(filled):
    case, _ = filled
    with reader(case) as conn:
        first = q.select_events(conn, {"lanes": ["auth"]}, limit=3)
        statements = traced(conn, lambda: q.select_events(conn, {"lanes": ["auth"]}, limit=3, cursor=first.next_cursor))
        paged = [s for s in statements if "ORDER BY" in s and "IS NOT NULL" in s]
        assert paged
        for statement in paged:
            assert any("ev_lane (lane=? AND ts_us>?" in d for _, _, d in plan(conn, statement)), statement


def test_a_text_search_is_not_led_by_a_lane_or_an_account(filled):
    """The words of a search are rarer than a lane: the index of the lane must not take the search over."""
    case, _ = filled

    def run(conn):
        return lambda: search.search(conn, "r001", "word", {"lanes": ["auth"], "actors": ["corp\\alice"]}, limit=5)
    for statement, lines in page_plans(case, None, run):
        for _, _, detail in reads(lines):
            assert "ev_lane" not in detail and "ev_actor" not in detail, (detail, statement)


def test_a_lane_does_not_take_over_from_an_address_or_a_host(filled):
    case, _ = filled
    for flt in ({"lanes": ["auth"], "src_ips": ["10.0.0.9"]}, {"lanes": ["auth"], "hosts": ["ws01"]},
                {"event_types": ["logon"], "event_codes": ["1"], "artifacts": ["evtx"]}):
        for statement, lines in page_plans(case, flt):
            for _, _, detail in reads(lines):
                assert "ev_lane" not in detail and "ev_type" not in detail, (detail, statement)


def expected(data, keep) -> list[str]:
    kept = [(i, row) for i, row in enumerate(data) if keep(row)]
    timed = sorted((row["at"], i, row["ref"]) for i, row in kept if row["at"] is not None)
    return [ref for _, _, ref in timed] + [row["ref"] for _, row in kept if row["at"] is None]


def same(value, *wanted) -> bool:
    return value is not None and value.lower() in {w.lower() for w in wanted}


FILTERS = [
    ({"lanes": ["auth"]}, lambda r: r["lane"] == "auth"),
    ({"lanes": ["auth", "network"]}, lambda r: r["lane"] in ("auth", "network")),
    ({"event_types": ["logon", "process_create"]}, lambda r: r["event_type"] in ("logon", "process_create")),
    ({"actors": ["CORP\\ALICE"]}, lambda r: same(r["actor"], "corp\\alice")),
    ({"actors": ["corp\\alice", "corp\\bob"]}, lambda r: same(r["actor"], "corp\\alice", "corp\\bob")),
    ({"targets": ["nt authority\\system", "corp\\bob"]}, lambda r: same(r["target"], "nt authority\\system", "corp\\bob")),
    ({"processes": ["cmd.exe"]}, lambda r: same(r["process"], "cmd.exe")),
    ({"accounts": ["corp\\alice"]}, lambda r: same(r["actor"], "corp\\alice") or same(r["target"], "corp\\alice")),
    ({"accounts": ["corp\\alice", "corp\\bob"]},
     lambda r: same(r["actor"], "corp\\alice", "corp\\bob") or same(r["target"], "corp\\alice", "corp\\bob")),
    ({"detected": True}, lambda r: r["rule"]),
    ({"detected": False}, lambda r: not r["rule"]),
    ({"rules": ["r1"], "lanes": ["auth", "process"]}, lambda r: r["rule"] and r["lane"] in ("auth", "process")),
    ({"lanes": ["auth", "process"], "actors": ["corp\\alice", "corp\\bob"], "event_types": ["logon"]},
     lambda r: r["lane"] in ("auth", "process") and same(r["actor"], "corp\\alice", "corp\\bob") and r["event_type"] == "logon"),
    ({"lanes": ["auth", "process"], "contains": "r0"}, lambda r: r["lane"] in ("auth", "process") and "r0" in r["ref"]),
    ({"accounts": ["corp\\alice"], "from_us": T0 + 5 * SECOND, "to_us": T0 + 30 * SECOND},
     lambda r: (same(r["actor"], "corp\\alice") or same(r["target"], "corp\\alice"))
     and r["at"] is not None and T0 + 5 * SECOND <= r["at"] < T0 + 30 * SECOND),
]


@pytest.mark.parametrize("flt, keep", FILTERS, ids=[",".join(f) for f, _ in FILTERS])
def test_the_pages_hold_the_same_rows_in_the_same_order_whatever_index_leads(filled, flt, keep):
    case, data = filled
    want = expected(data, keep)
    got, cursor, pages = [], None, 0
    with reader(case) as conn:
        while True:
            page = q.select_events(conn, flt, limit=7, cursor=cursor)
            got += [row["summary"] for row in page.rows]
            pages += 1
            if pages == 1:
                assert (page.total, page.total_kind) == (len(want), "exact")
            cursor = page.next_cursor
            if not page.has_more or cursor is None or pages > 200:
                break
        assert q.count_events(conn, flt).total == len(want)
        assert [row["summary"] for row in q.scan(conn, flt).rows] == want
    assert got == want
