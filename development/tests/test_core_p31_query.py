"""Patch 3-1, which index answers a filter (``store/query.py``), as measured on real cases.

    more event types than a page reads one by one (the 22 of ``execution``): nothing led, and the types
      were written so that no index is taken for them. Every row of the case was walked in time order to
      find the few: 1.2 s on a case of 400,000 events, 5 s on one of 1.2 million (4 rows found)
    an event type beside an artifact (``share_accessed`` of ``evtx``): the artifact kept the type from
      leading, its index holds no time order, and every row of the artifact was read and sorted
    an artifact alone: the same sort, of every row of the artifact for every page (20 pages of 1.2 million
      CloudTrail rows: 19.7 s, against 0.015 s in time order)
    the rows without a UTC time: looked for by every page and every count, in a case that has none

The plans are those of the statements a page really ran (the connection's trace).
"""
from __future__ import annotations

import re

import pytest

from casestrata.core.analysis import crossref
from casestrata.core.store import query as q
from query_case import SECOND, T0, Case, reader, rec
from test_core_query_plans import expected, filled, page_plans, plan, reads, traced  # noqa: F401  (filled is a fixture)

MANY = ["logon", "process_create", "network_connect"] + [f"other_{n:02}" for n in range(19)]     # 22: more than BRANCHES


def paged(lines_of):
    return [(s, lines) for s, lines in lines_of if "ORDER BY" in s and "count(*)" not in s]


def sorted_whole(lines) -> bool:
    return any("TEMP B-TREE FOR ORDER BY" in detail for _, _, detail in lines)


def all_pages(case, flt, limit=7) -> tuple[list[str], int]:
    got, cursor, pages, total = [], None, 0, None
    with reader(case) as conn:
        while True:
            page = q.select_events(conn, flt, limit=limit, cursor=cursor)
            got += [row["summary"] for row in page.rows]
            pages += 1
            total = page.total if pages == 1 else total
            cursor = page.next_cursor
            if not page.has_more or cursor is None or pages > 200:
                break
    return got, total


# --- more values than a page reads one by one ----------------------------------------------------------

def test_more_event_types_than_branches_still_go_through_the_index_of_the_type(filled):
    case, data = filled
    assert len(MANY) > q.BRANCHES
    pages = paged(page_plans(case, {"event_types": MANY}))
    assert pages
    for statement, lines in pages:
        assert "+e.event_type" not in statement, statement
        for _, _, detail in reads(lines):
            assert re.match(r"SEARCH e USING (COVERING )?INDEX ev_type", detail), (detail, statement)   # it was ev_ts: every row, in time order


def test_the_pages_of_many_event_types_hold_the_same_rows_in_the_same_order(filled):
    case, data = filled
    want = expected(data, lambda r: r["event_type"] in MANY)
    got, total = all_pages(case, {"event_types": MANY})
    assert got == want and total == len(want)
    with reader(case) as conn:
        assert [row["summary"] for row in q.scan(conn, {"event_types": MANY}).rows] == want


def test_more_programs_than_branches_go_through_the_index_of_the_program(filled):
    case, data = filled
    programs = ["cmd.exe", "powershell.exe"] + [f"tool{n:02}.exe" for n in range(20)]
    pages = paged(page_plans(case, {"processes": programs}))
    assert pages
    for statement, lines in pages:
        assert all(re.match(r"SEARCH e USING (COVERING )?INDEX ev_proc", detail) for _, _, detail in reads(lines)), statement
    want = expected(data, lambda r: (r["process"] or "").lower() in programs)
    assert all_pages(case, {"processes": programs}) == (want, len(want))


# --- an artifact without an event code -----------------------------------------------------------------

def test_an_event_type_leads_beside_an_artifact_without_an_event_code(filled):
    """``share_accessed`` of ``evtx``, as the analysis of movement asks."""
    case, data = filled
    flt = {"event_types": ["logon"], "artifacts": ["evtx"]}
    pages = paged(page_plans(case, flt))
    assert pages
    for statement, lines in pages:
        assert not sorted_whole(lines), statement              # it read every row of the artifact and sorted them
        for _, _, detail in reads(lines):
            assert "ev_type" in detail and "ev_code" not in detail, (detail, statement)
    want = expected(data, lambda r: r["event_type"] == "logon")
    assert all_pages(case, flt) == (want, len(want))


def test_an_artifact_alone_is_read_in_time_order_and_not_sorted_whole(filled):
    case, data = filled
    pages = paged(page_plans(case, {"artifacts": ["evtx"]}))
    assert pages
    for statement, lines in pages:
        assert not sorted_whole(lines), statement
        assert not any("ev_code" in detail for _, _, detail in reads(lines)), statement
    want = expected(data, lambda r: True)
    assert all_pages(case, {"artifacts": ["evtx"]}) == (want, len(want))
    assert all_pages(case, {"artifacts": ["syslog"]}) == ([], 0)


def test_an_artifact_with_an_event_code_is_still_looked_up_by_both(filled):
    case, _ = filled
    pages = paged(page_plans(case, {"artifacts": ["evtx"], "event_codes": ["1"]}))
    assert pages and all(any("ev_code (artifact=? AND event_code=?" in detail for _, _, detail in reads(lines))
                         for _, lines in pages)


# --- the rows without a time ---------------------------------------------------------------------------

@pytest.fixture
def timed(tmp_path):
    case = Case(tmp_path)
    case.stream([rec(f"r{n}", at=T0 + n * SECOND, summary=f"r{n}", columns={"event_code": "1", "event_type": "logon"})
                 for n in range(30)])
    yield case
    case.close()


def without_time(statements):
    return [s for s in statements if "e.ts_us IS NULL" in s]


def of_events(conn, run) -> list[str]:
    """Every statement ``run`` asked of the events with the conditions of a filter (a page, a count by
    ranges of ids)."""
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    try:
        run()
    finally:
        conn.set_trace_callback(None)
    return [s for s in seen if "FROM events e WHERE" in s]


def test_a_case_with_no_row_without_a_time_does_not_look_for_one(timed):
    """Every page went on to the rows without a time, and every count counted them: with a condition no
    index answers that is every row of the case, read to find none."""
    with reader(timed) as conn:
        for flt in ({}, {"event_types": MANY}, {"contains": "r1"}):
            asked = of_events(conn, lambda: q.select_events(conn, flt, limit=50))
            assert asked and not without_time(asked), (flt, without_time(asked))
            asked = of_events(conn, lambda: q.count_events(conn, flt))
            assert asked and not without_time(asked), (flt, without_time(asked))
        # a window leaves those rows out and counts them (excluded['no_time']): nothing to count here either
        page = None

        def windowed():
            nonlocal page
            page = q.select_events(conn, {"from_us": T0, "to_us": T0 + 10 * SECOND}, limit=50)
        assert not without_time(of_events(conn, windowed))
        assert page.total == 10 and page.excluded == {"no_time": 0} and page.total_kind == "exact"
        assert q.select_events(conn, {}, limit=50).total == 30


def test_whether_there_is_a_row_without_a_time_is_asked_of_its_index(timed):
    seen: list[str] = []
    with reader(timed) as conn:
        conn.set_trace_callback(seen.append)
        q.select_events(conn, {}, limit=50)
        conn.set_trace_callback(None)
        probes = [s for s in seen if "ts_us IS NULL" in s and "LIMIT 1" in s]
        assert len(probes) == 1, seen                                # once a page, not once a segment and a count
        (step,) = [d for _, _, d in plan(conn, probes[0])]
        assert step.endswith("USING INDEX ev_untimed"), step         # the index that holds those rows alone (ev_naive until patch 4): one entry read


def test_the_rows_without_a_time_still_come_after_the_others(filled):
    case, data = filled
    want = expected(data, lambda r: True)
    assert any(row["at"] is None for row in data)
    assert all_pages(case, {}) == (want, len(want))
    with reader(case) as conn:
        assert q.count_events(conn, {}).total == len(want)
        page = q.select_events(conn, {"from_us": T0, "to_us": T0 + 40 * SECOND}, limit=5)
        assert page.excluded == {"no_time": sum(1 for row in data if row["at"] is None)}


# --- the records that name a machine as their target ---------------------------------------------------

def test_a_machine_is_looked_up_in_explicit_credentials_by_their_type(tmp_path):
    """``event_codes: [4648]`` alone has no index (``ev_code`` begins with the artifact): every row of the
    case was walked for it."""
    case = Case(tmp_path)
    try:
        case.stream([rec("x", host="ws01", at=T0, lane="auth",
                         columns={"event_code": "4648", "event_type": "explicit_credentials", "domain": "SRV02",
                                  "target_account": "admin"})] +
                    [rec(f"n{n}", host="ws01", at=T0 + n * SECOND, columns={"event_code": "4624", "event_type": "logon"})
                     for n in range(1, 20)])
        with reader(case) as conn:
            found = None

            def run():
                nonlocal found
                found = crossref.cross_reference(conn, "host", "srv02")
            asked = traced(conn, run)
            assert [(hit.host, hit.fields[0]["field"]) for hit in found.items] == [("ws01", "domain")]
            assert not [s for s in asked if "event_code IN ('4648')" in s], asked
            mine = [s for s in asked if "'explicit_credentials'" in s and "ORDER BY" in s]
            assert mine and all(any("ev_type" in d for _, _, d in reads(plan(conn, s))) for s in mine)
    finally:
        case.close()
