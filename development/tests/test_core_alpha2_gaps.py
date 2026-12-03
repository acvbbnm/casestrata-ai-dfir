"""The second alpha test (2026-12-02): 278 event logs cut out of 22 machines made a case no screen could
open. One unit had 29,207 gaps (record numbers that do not follow: the files are excerpts) and

- measuring the coverage searched the events of the unit around every one of them (83 seconds, and the
  overview, the events, the candidates and the brief all measure it),
- ``/api/coverage/gaps`` sent 30,121 gaps in one answer of 9.26 MB,
- every gap was a line of its own in the collection requests (1.36 MB) and a candidate of its own.

What is kept: every gap stays in ``unit_gaps`` and the judgment of an absence reads them as they are.
What is listed for a person is at most ``coverage.STRETCHES`` stretches of jumps for one unit: the jumps
nearest in time are said as one stretch, with how many they are and how many records they miss.
"""
from __future__ import annotations

import json
import time
from contextlib import closing

import pytest

from casestrata.core import connect, coverage, expect, viewer
from casestrata.core.analysis import contradictions
from casestrata.core.query import Filter
from query_case import SECOND, T0, Case, reader, rec

MINUTE = 60 * SECOND
DAY = 86_400 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def unit_of(case, **options) -> int:
    case.stream([rec("a", at=T0, attrs={"record_id": 1}), rec("b", at=T0 + SECOND, attrs={"record_id": 2})], **options)
    return case.conn.execute("SELECT max(unit_id) FROM log_units").fetchone()[0]


def jumps(case, unit: int, starts: list[int], *, missing: int = 2, width: int = SECOND) -> None:
    """Gaps of record numbers, written as the engine writes them: one row for each, naming the record the
    numbers go on with."""
    event = case.conn.execute("SELECT max(event_id) FROM events WHERE unit_id = ?", (unit,)).fetchone()[0]
    with connect.immediate(case.conn):
        case.conn.executemany(
            "INSERT INTO unit_gaps (unit_id, start_us, end_us, kind, evidence_event_id, detail) "
            "VALUES (?, ?, ?, 'record_id_jump', ?, ?)",
            [(unit, at, at + width, event,
              json.dumps({"after": n * 10, "before": n * 10 + missing + 1, "missing": missing}))
             for n, at in enumerate(starts)])


def steps(conn, work) -> tuple[int, object]:
    """How much the database worked for ``work``, in thousands of steps of its machine."""
    count = [0]

    def tick():
        count[0] += 1

    conn.set_progress_handler(tick, 1000)
    try:
        return count[0], work()
    finally:
        count.append(count[0])
        conn.set_progress_handler(None, 0)


def test_measuring_the_coverage_does_not_search_the_events_for_every_gap(case):
    # a busy log: 1,500 events in ten minutes, and 1,500 places where its record numbers jump
    case.stream([rec(str(n), at=T0 + n * (MINUTE * 10 // 1500), attrs={"record_id": n * 3}) for n in range(1500)])
    unit = case.conn.execute("SELECT unit_id FROM log_units").fetchone()[0]
    assert case.conn.execute("SELECT count(*) FROM unit_gaps WHERE unit_id = ?", (unit,)).fetchone()[0] == 1499
    with reader(case) as conn:
        count = [0]
        conn.set_progress_handler(lambda: count.__setitem__(0, count[0] + 1), 1000)
        found = coverage.measure(conn)
        conn.set_progress_handler(None, 0)
    assert found.units[0].gaps == ("record_id_jump",) and found.completeness == "incomplete"
    assert count[0] < 400, count[0]                      # it was 18,000: every gap looked at the events around it


def test_a_restart_and_a_stop_are_still_told_apart_and_in_the_order_they_came(case):
    stop, start = {"event_code": "1100"}, {"event_code": "4608"}
    case.stream([rec("1", at=T0, attrs={"record_id": 1}), rec("2", at=T0 + 5 * SECOND, attrs={"record_id": 9}),
                 rec("3", at=T0 + MINUTE, columns=stop, attrs={"record_id": 10}),
                 rec("4", at=T0 + 2 * MINUTE, columns=start, attrs={"record_id": 11}),
                 rec("5", at=T0 + DAY, columns=stop, attrs={"record_id": 12})])
    with reader(case) as conn:
        found = coverage.measure(conn)
        assert found.units[0].gaps == ("record_id_jump", "logging_stopped:restart", "logging_stopped")
        late = coverage.measure(conn, Filter.of({"from_us": T0 + DAY - SECOND}))
        assert late.units[0].gaps == ("logging_stopped",)             # only what meets the window


def test_the_jumps_of_one_unit_are_listed_as_twenty_stretches_at_most(case):
    unit = unit_of(case)
    # three busy days, each with 200 jumps a few seconds apart
    days = [T0 + day * DAY for day in (1, 5, 9)]
    jumps(case, unit, [start + n * 5 * SECOND for start in days for n in range(200)], missing=3)
    with reader(case) as conn:
        listed = [g for g in coverage.gaps(conn) if g.kind == "record_id_jump"]
        every = coverage.gaps(conn, stretches=None)
    assert len(every) == 600 and len(listed) == coverage.STRETCHES == 20
    assert sum(g.detail.get("jumps", 1) for g in listed) == 600                 # none is left out
    assert sum(g.detail["missing"] for g in listed) == 600 * 3
    for gap in listed:                                                            # no stretch runs over two days
        assert any(day <= gap.start_us and gap.end_us <= day + 200 * 5 * SECOND + SECOND for day in days), gap
    assert [g.start_us for g in listed] == sorted(g.start_us for g in listed)
    assert all(g.evidence and g.evidence.startswith("ev:") for g in listed)     # where its first jump was seen


def test_a_unit_with_few_jumps_is_listed_as_it_was(case):
    unit = unit_of(case)
    jumps(case, unit, [T0 + n * MINUTE for n in range(1, 21)])
    with reader(case) as conn:
        listed = coverage.gaps(conn)
    assert len(listed) == 20 and all(set(g.detail) == {"after", "before", "missing"} for g in listed)


def test_the_stretches_are_of_the_jumps_that_meet_the_window(case):
    unit = unit_of(case)
    jumps(case, unit, [T0 + DAY + n * MINUTE for n in range(100)] + [T0 + 30 * DAY + n * MINUTE for n in range(100)])
    with reader(case) as conn:
        late = coverage.gaps(conn, Filter.of({"from_us": T0 + 29 * DAY}))
    assert sum(g.detail.get("jumps", 1) for g in late) == 100 and len(late) <= 20
    assert min(g.start_us for g in late) >= T0 + 30 * DAY


def test_a_gap_an_event_marks_is_never_folded_into_a_stretch(case):
    cleared = {"event_code": "1102"}
    case.stream([rec(str(n), at=T0 + n * MINUTE, columns=cleared, attrs={"record_id": n + 1}) for n in range(30)])
    with reader(case) as conn:
        listed = [g for g in coverage.gaps(conn) if g.kind == "log_cleared"]
    assert len(listed) == 30 and all(g.evidence and g.evidence.startswith("ev:") for g in listed)


def test_the_requests_and_the_candidates_are_of_the_stretches(case):
    unit = unit_of(case)
    jumps(case, unit, [T0 + DAY + n * 2 * SECOND for n in range(4000)])
    with reader(case) as conn:
        requests = [i for i in expect.collection_requests(conn).items if i.code == "log_gap"]
        found = [c for c in contradictions.detect(conn).items if c.kind == "log_gap"]
    assert 1 <= len(requests) <= 20                    # it was 4,000 lines
    assert min(i.from_us for i in requests) == T0 + DAY and max(i.to_us for i in requests) == T0 + DAY + 7999 * SECOND
    assert len(found) <= 20 and sum(c.detail["detail"].get("jumps", 1) for c in found) == 4000


def test_the_gaps_of_a_case_cut_out_of_many_logs_are_an_answer_a_screen_can_take(case):
    unit = unit_of(case)
    jumps(case, unit, [T0 + DAY + n * SECOND for n in range(30_000)], width=SECOND // 2)
    app = viewer.App(case.dir)
    status, body = app.answer("GET", "/api/coverage/gaps", "")
    assert status == 200 and body["recorded"] == 30_000 and len(body["gaps"]) <= 20
    assert len(json.dumps(body)) < 20_000              # it was 9.26 MB
    for path in ("/api/overview", "/api/coverage/requests", "/api/events", "/api/candidates", "/api/triage"):
        began = time.perf_counter()
        status, _ = app.answer("GET", path, "limit=20" if path == "/api/events" else "")
        assert status == 200 and time.perf_counter() - began < 3.0, (path, time.perf_counter() - began)


def test_an_absence_is_judged_by_the_gaps_that_meet_its_window_only(case):
    """The judgment reads every gap as it is (no stretches): it asks the database for those of its window
    instead of reading all of them for each question."""
    case.stream([rec(str(n), at=T0 + n * SECOND, columns={"event_code": "4688", "process_name": "a.exe"},
                     attrs={"record_id": n + 1}) for n in range(5)], artifact="evtx")
    unit = case.conn.execute("SELECT unit_id FROM log_units").fetchone()[0]
    jumps(case, unit, [T0 + 40 * DAY + n * SECOND for n in range(3000)])
    with reader(case) as conn:
        asked: list[str] = []
        conn.set_trace_callback(lambda sql: asked.append(sql) if "FROM unit_gaps" in sql else None)
        count = [0]
        conn.set_progress_handler(lambda: count.__setitem__(0, count[0] + 1), 1000)
        verdict = expect.evaluate(conn, "win_process_creation", {"host": "ws01", "from_us": T0 - MINUTE,
                                                                 "to_us": T0 + MINUTE, "process": "zz.exe"})
        conn.set_progress_handler(None, 0)
        conn.set_trace_callback(None)
    assert not [r for r in verdict.reasons if r.get("code") == "log_gap"]       # the jumps are forty days later
    assert count[0] < 300, count[0]
