"""Patch 3-1, the judgment of an absence on a busy log (``expect.evaluate``).

    every gap of the unit that meets the window was a reason of the result: a unit cut out of a busy log
      has tens of thousands of jumps, and all of them went into the result, the database, the answer of the
      tool and the report
    "was it being recorded" counted every record of the kind before the window to know there is one
    "times near the window" asked for rows without a time or vague ones within the window in one condition:
      no index answers the two together, and every row of the unit was read
    the list of what to check again measured the units once more for every expectation

    the jumps of a unit are one reason for a kind: how many, from the first to the last, and one to look at
    a log that was cleared or a service that stopped is still a reason of its own
"""
from __future__ import annotations

import json
from contextlib import closing
from dataclasses import replace

import pytest

from casestrata.core import connect, expect, frames
from query_case import SECOND, T0, Case, reader, rec
from test_core_expect import HOUR, WINDOW, checked, codes, expectation, judged, logons  # noqa: F401
from test_core_query_plans import plan

JUMPS = 3000


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def busy(count: int = JUMPS, **more):
    """A Security log over six hours with ``count`` jumps in its record numbers: every other record is gone."""
    step = 6 * HOUR // (count + 1)
    return [rec(f"l{n}", at=T0 + n * step, attrs={"record_id": 1 + 2 * n},
                columns={"event_code": "4624", "outcome": "success", "target_account": "alice"}, **more)
            for n in range(count + 1)]


def trace(conn, run):
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    try:
        out = run()
    finally:
        conn.set_trace_callback(None)
    return out, seen


# --- b: the gaps ---------------------------------------------------------------------------------------

def test_the_jumps_of_a_unit_are_one_reason_that_says_how_many(case):
    case.stream(busy())
    whole = {"host": "ws01", "from_us": T0, "to_us": T0 + 6 * HOUR}
    with reader(case) as conn:
        in_window = conn.execute("SELECT count(*), min(start_us), max(end_us) FROM unit_gaps WHERE kind = 'record_id_jump'").fetchone()
        found = expect.evaluate(conn, "win_logon_success", {**whole, "account": "mallory"})
    assert in_window[0] == JUMPS
    assert found.result == "unverifiable"
    (jumps,) = [r for r in found.reasons if r["code"] == "log_gap"]              # it was three thousand reasons
    assert (jumps["gap"], jumps["jumps"]) == ("record_id_jump", JUMPS)
    assert (jumps["from_us"], jumps["to_us"]) == (in_window[1], in_window[2])
    assert jumps["ref"].startswith("ev:") and jumps["channel"] == "Security"
    assert len(json.dumps(found.reasons)) < 2000


def test_the_jumps_counted_are_those_that_meet_the_window(case):
    case.stream(busy())
    with reader(case) as conn:
        low, high = WINDOW["from_us"], WINDOW["to_us"]
        wide = expect.evaluate(conn, "win_logon_success", {**WINDOW, "account": "mallory"}).widened
        met = conn.execute("SELECT count(*), min(start_us), max(end_us) FROM unit_gaps WHERE kind = 'record_id_jump' "
                           "AND start_us < ? AND end_us >= ?", (wide[1], wide[0])).fetchone()
        found = expect.evaluate(conn, "win_logon_success", {**WINDOW, "account": "mallory"})
    (jumps,) = [r for r in found.reasons if r["code"] == "log_gap"]
    assert 0 < met[0] < JUMPS and (jumps["jumps"], jumps["from_us"], jumps["to_us"]) == met
    assert low < high


def test_one_jump_is_a_reason_as_it_was_and_a_cleared_log_is_always_its_own(case):
    events = [e for e in logons() if e.norm.attrs["record_id"] not in (5, 6, 7)]
    case.stream(events + [rec("c", at=T0 + 2 * HOUR + 60 * SECOND, columns={"event_code": "1102"}, attrs={"record_id": 1000}),
                          rec("d", at=T0 + 2 * HOUR + 90 * SECOND, columns={"event_code": "1102"}, attrs={"record_id": 1001})])
    found = judged(case, account="mallory")
    cleared = [r for r in found.reasons if r["code"] == "log_cleared"]
    assert len(cleared) == 2 and all("jumps" not in r and r["ref"].startswith("ev:") for r in cleared)
    jumps = [r for r in found.reasons if r["code"] == "log_gap" and r["gap"] == "record_id_jump"]
    assert jumps and all("jumps" not in r or r["jumps"] > 1 for r in jumps)


def test_the_result_of_a_check_kept_in_the_database_is_small(case):
    case.stream(busy())
    uid = expectation(case, params={"host": "ws01", "from_us": T0, "to_us": T0 + 6 * HOUR, "account": "mallory"})
    checked(case, uid)
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        (size,) = an.execute("SELECT length(reasons_json) FROM inv_expectation_runs").fetchone()
    assert size < 2000, size                                        # it was some 600 KB for three thousand jumps


# --- d, e: asked of the index, and no further than the answer ------------------------------------------

def test_whether_it_was_recorded_stops_at_the_records_it_needs(case):
    """4688 is not logged by default: records of it in the window say it was (patch 9-3: in the window, not before
    it). One is enough."""
    case.stream([rec(f"p{n}", at=WINDOW["from_us"] + n * SECOND, attrs={"record_id": n + 1},
                     columns={"event_code": "4688", "process_name": "cmd.exe"}) for n in range(500)])
    with reader(case) as conn:
        found, asked = trace(conn, lambda: expect.evaluate(conn, "win_process_creation", {**WINDOW, "process": "evil.exe"}))
    assert "event_not_logged" not in codes(found) and found.logging_basis[0]["proof"] == "in_window"
    recorded = [s for s in asked if "event_code IN ('4688')" in s and "SELECT 1 FROM events WHERE artifact" in s]
    assert recorded and all("LIMIT 1" in s for s in recorded), recorded   # it counted all five hundred


def test_times_near_the_window_are_asked_as_two_looks_an_index_answers(case):
    case.stream(logons() + [rec("n", at=None, naive_at=T0 + 2 * HOUR, attrs={"record_id": 500})])
    with reader(case) as conn:
        found, asked = trace(conn, lambda: expect.evaluate(conn, "win_logon_success", {**WINDOW, "account": "mallory"}))
        assert codes(found) == ["ambiguous_time"]
        (reason,) = found.reasons
        assert reason["untimed"] is True and reason["vague_in_window"] is False
        vague = [s for s in asked if "tz_conf NOT IN" in s]
        assert len(vague) == 1 and "ts_us IS NULL OR" not in vague[0], vague
        steps = [d for _, _, d in plan(conn, vague[0]) if d.startswith(("SEARCH", "SCAN")) and "events" in d]
        assert len(steps) == 2 and all("ev_unit (unit_id=? AND ts_us" in d for d in steps), steps


def test_a_vague_time_within_the_window_is_still_told_from_one_without(case):
    # a syslog line's time with the year taken from elsewhere (``assumed``): known, and not known to be exact
    at = T0 + 2 * HOUR + 5 * SECOND
    row = rec("v", at=at, attrs={"record_id": 501})
    row = replace(row, norm=replace(row.norm, times=(
        frames.EventTime("time", "event", at, None, 0, str(at), "year_assumed", "assumed"),)))
    case.stream(logons() + [row])
    found = judged(case, account="mallory")
    (reason,) = [r for r in found.reasons if r["code"] == "ambiguous_time"]
    assert reason["untimed"] is False and reason["vague_in_window"] is True


# --- what to check again -------------------------------------------------------------------------------

def test_the_list_of_what_to_check_again_measures_the_units_once(case):
    case.stream(logons())
    case.stream(logons(host="web01"))
    uids = [expectation(case, f"exp{n}", params={**WINDOW, "host": ("ws01", "web01")[n % 2], "account": f"user{n}"})
            for n in range(12)]
    for uid in uids:
        checked(case, uid)
    case.stream([rec("x", host="ws01", at=T0 + 9 * HOUR, attrs={"record_id": 99})])
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        found, asked = trace(ev, lambda: expect.recheck_candidates(ev, an))
        # what a result rests on is the same whether it is taken from the measure of the case or measured alone
        whole = expect.coverage.measure(ev)
        for host in ("ws01", "web01"):
            assert expect.signature(ev, host, "evtx", ("Security",), cover=whole) == \
                expect.signature(ev, host, "evtx", ("Security",))
    assert {r.expectation_uid: r.why for r in found.items} == {uid: "units_changed" for uid in uids[::2]}
    assert len([s for s in asked if "FROM log_units u JOIN hosts h" in s]) == 1, asked       # it was one and twelve more
