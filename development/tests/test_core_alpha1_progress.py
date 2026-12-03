"""The first alpha test with a real case (2026-12-01), an ingest nobody could see: the viewer showed a
job as waiting and said nothing of the engine that was not running; while an engine ran, how far it
had come was nowhere; and the six streams that failed were six rows among 141,702.

The overview says whether an engine is there for the jobs that wait and how far the reading has
come; the ledger is asked for by state and by parser.
"""
from __future__ import annotations

import datetime
from contextlib import closing

import pytest

from casestrata.core import connect, control, viewer
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, rec


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("a", at=T0), rec("b", at=T0 + SECOND)], name="Security.evtx")
    made.stream([rec("p", at=T0, artifact="prefetch", channel="")], name="X.pf", artifact="prefetch")
    made.pending("later.evtx")
    made.pending("later2.evtx")
    yield made
    made.close()


def overview(case) -> dict:
    app = viewer.App(case.dir)
    with closing(connect.open_evidence(case.dir, "viewer")) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        return app.overview(ev, an, None)


def beat(case, seconds_ago: float) -> None:
    """An engine whose last sign of life was ``seconds_ago``."""
    when = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=seconds_ago)).isoformat()
    with closing(connect.open_control(case.dir)) as conn:
        control.engine_started(conn, 4321, "boot", "1.0.0")
        with connect.immediate(conn):
            conn.execute("UPDATE engine_state SET heartbeat_at = ? WHERE id = 1", (when,))


def ask(case, state: str | None = None) -> str:
    with closing(connect.open_control(case.dir)) as conn:
        job = control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
        if state == "running":
            control.claim_next(conn)
    return job.job_uid


def test_a_job_that_waits_with_no_engine_is_said_with_what_to_run(case):
    ask(case)
    engine = overview(case)["engine"]
    assert (engine["alive"], engine["queued"], engine["running"], engine["needed"]) == (False, 1, 0, True)
    assert engine["command"] == f'casestrata engine "{case.dir}"'           # quoted: pasted whole when the path has spaces


def test_an_engine_that_was_heard_from_lately_is_there(case):
    ask(case)
    beat(case, 3)
    engine = overview(case)["engine"]
    assert (engine["alive"], engine["needed"]) == (True, False) and engine["age_s"] < 30
    beat(case, 300)                                       # it went away with the job still waiting
    engine = overview(case)["engine"]
    assert (engine["alive"], engine["needed"]) == (False, True)


def test_with_nothing_to_do_no_engine_is_needed(case):
    engine = overview(case)["engine"]
    assert (engine["queued"], engine["running"], engine["needed"]) == (0, 0, False)


def test_a_running_job_whose_engine_is_silent_for_long_is_said_too(case):
    ask(case, "running")
    beat(case, 45)                                        # a long step of a live engine: not yet
    assert overview(case)["engine"]["needed"] is False
    beat(case, 600)                                       # it died with the job running
    engine = overview(case)["engine"]
    assert (engine["running"], engine["needed"]) == (1, True)


def test_how_far_the_reading_has_come(case):
    progress = overview(case)["progress"]
    assert (progress["total"], progress["done"], progress["waiting"]) == (4, 2, 2)
    assert progress["percent"] == 50.0 and progress["events"] == 3
    assert progress["by_state"] == {"completed": 2, "pending": 2}
    with closing(connect.open_control(case.dir)) as conn:
        job = control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
        control.claim_next(conn)
        control.set_inflight(conn, job.job_uid, "root:kape/later.evtx", attempt=1)
    assert overview(case)["progress"]["reading"] == ["root:kape/later.evtx"]


def test_the_ledger_is_asked_for_by_state_and_by_parser(case):
    with closing(connect.open_evidence(case.dir, "viewer")) as ev:
        waiting = store_query.streams_page(ev, states=("pending",))
        assert [row.state for row in waiting.rows] == ["pending", "pending"] and waiting.total == 2
        one = store_query.streams_page(ev, parsers=("prefetch",))
        assert [row.parser for row in one.rows] == ["prefetch"] and one.total == 1
        assert store_query.streams_page(ev, states=("completed",), parsers=("prefetch", "evtx")).total == 2
        assert store_query.streams_page(ev, states=("failed",)).total == 0
        assert one.states == {"completed": 2, "pending": 2}                 # of the whole ledger, whatever was asked
        assert one.parsers == {"evtx": 1, "prefetch": 1}
    app = viewer.App(case.dir)
    with closing(connect.open_evidence(case.dir, "viewer")) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        page = app.routes[("GET", "/api/streams")](ev, an, viewer.Query("state=completed&parser=prefetch"))
    assert [row.parser for row in page.rows] == ["prefetch"]
