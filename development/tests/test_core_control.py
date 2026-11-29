"""Job queue in control.sqlite (docs/spec/05_DESIGN_SPEC.md 5.1, 5.6, 7.4)."""
from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, control
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import casedir, schema

STAMP_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z")
RAW_JOB = ("insert into jobs(job_uid,type,params_json,requested_by,approval_uid,state,created_at)"
           " values(?,?,?,?,?,?,'2026-11-27T00:00:00.000000Z')")


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return folder


@pytest.fixture
def conn(case):
    with closing(connect.open_control(case)) as opened:
        yield opened


def refused(call, *args, **kwargs) -> CaseStrataError:
    with pytest.raises(CaseStrataError) as caught:
        call(*args, **kwargs)
    return caught.value


def human(conn, job_type="ingest", **params) -> control.Job:
    return control.request(conn, job_type, params, requested_by="human")


def running(conn) -> control.Job:
    human(conn)
    return control.claim_next(conn)


def states(conn) -> list[str]:
    return [row[0] for row in conn.execute("select state from jobs order by job_id")]


def messages(conn, job_uid) -> list[tuple[int, str, str]]:
    return [(event.seq, event.level, event.message) for event in control.events(conn, job_uid)]


# --- the vocabulary is the schema's ----------------------------------------------------------------

@pytest.mark.parametrize("column, names", [
    ("type", control.JOB_TYPES), ("requested_by", control.REQUESTERS), ("state", control.STATES),
    ("stage", control.STAGES), ("level", control.LEVELS),
])
def test_names_are_the_ones_the_schema_allows(column, names):
    listed = re.search(rf"\b{column}\s+TEXT[^,]*?CHECK \({column} IN \(([^)]*)\)", schema.ddl("control"), re.S)
    assert tuple(re.findall(r"'(\w+)'", listed.group(1))) == names


def test_ungated_types_are_the_ones_the_schema_lets_an_ai_queue():
    listed = re.search(r"OR type IN \(([^)]*)\)\)", schema.ddl("control"))
    assert frozenset(re.findall(r"'(\w+)'", listed.group(1))) == control.UNGATED_TYPES
    assert set(control.END_STATES) < set(control.STATES)


# --- requests --------------------------------------------------------------------------------------

def test_a_human_request_is_queued(conn):
    job = control.request(conn, "ingest", {"root_id": 1, "note": "웹 서버 수집본", "deep": {"a": [1, 2.5, None]}},
                          requested_by="human")
    assert job.state == "queued" and job.requested_by == "human" and job.approval_uid is None
    assert job.params == {"root_id": 1, "note": "웹 서버 수집본", "deep": {"a": [1, 2.5, None]}}
    assert re.fullmatch(r"[0-9a-f]{32}", job.job_uid) and STAMP_RE.fullmatch(job.created_at)
    assert (job.stage, job.cancel_requested, job.attempts, job.result) == (None, False, 0, None)
    assert (job.error_code, job.error_detail, job.started_at, job.finished_at) == (None, None, None, None)
    assert control.get(conn, job.job_uid) == job
    assert human(conn).job_uid != job.job_uid


def test_a_human_request_may_name_its_approval(conn):
    job = control.request(conn, "register_root", {}, requested_by="human", approval_uid="apr_1")
    assert job.state == "queued" and job.approval_uid == "apr_1"


@pytest.mark.parametrize("job_type", sorted(set(control.JOB_TYPES) - control.UNGATED_TYPES))
def test_an_ai_request_that_changes_evidence_waits_for_a_human(conn, job_type):
    job = control.request(conn, job_type, {"path": "D:\\new"}, requested_by="ai")
    assert job.state == "awaiting_human" and job.approval_uid is None
    assert control.claim_next(conn) is None


@pytest.mark.parametrize("job_type", sorted(control.UNGATED_TYPES))
def test_an_ai_may_queue_derived_work_itself(conn, job_type):
    assert control.request(conn, job_type, {}, requested_by="ai").state == "queued"


def test_an_ai_request_cannot_bring_its_own_approval(conn):
    for job_type in ("ingest", "rescan_rules"):
        error = refused(control.request, conn, job_type, {}, requested_by="ai", approval_uid="apr_1")
        assert error.code == "E_HUMAN_ONLY"
    assert states(conn) == []


@pytest.mark.parametrize("job_type, params, requested_by, approval_uid", [
    ("wipe", {}, "human", None),
    (None, {}, "human", None),
    ("ingest", {}, "engine", None),
    ("ingest", {}, None, None),
    ("ingest", None, "human", None),
    ("ingest", [1], "human", None),
    ("ingest", "{}", "human", None),
    ("ingest", {"when": float("nan")}, "human", None),
    ("ingest", {"found": {1, 2}}, "human", None),
    ("ingest", {1: "numbered"}, "human", None),      # would come back as {"1": ...}
    ("ingest", {"pair": (1, 2)}, "human", None),     # would come back as a list
    ("ingest", {"raw": b"bytes"}, "human", None),
    ("ingest", {}, "human", ""),
    ("ingest", {}, "human", "  "),
    ("ingest", {}, "human", 7),
    ("ingest", {}, "human", "apr_\ud800"),           # not text SQLite can hold
])
def test_a_malformed_request_is_refused_and_leaves_no_row(conn, job_type, params, requested_by, approval_uid):
    error = refused(control.request, conn, job_type, params, requested_by=requested_by, approval_uid=approval_uid)
    assert error.code == "E_INVALID_PARAMS"
    error.body()
    assert states(conn) == []


def test_a_file_name_that_is_not_text_goes_through_the_queue_unchanged(conn):
    # Bytes of a file name that are not text reach Python as lone surrogates (os.fsdecode), and JSON
    # from a client can spell one too. SQLite takes no such string as it is.
    odd = "var/log/bad\udc80.log"
    job = control.request(conn, "ingest", {"path": odd, odd: ["웹01", odd]}, requested_by="ai")
    assert job.params == {"path": odd, odd: ["웹01", odd]} and control.get(conn, job.job_uid) == job
    stored = conn.execute("select params_json from jobs").fetchone()[0]
    assert "\\udc80" in stored and stored.isascii()
    # Text without such a character is stored readable.
    human(conn, note="웹 서버")
    assert "웹 서버" in conn.execute("select params_json from jobs order by job_id desc").fetchone()[0]


def test_the_engine_can_always_report_about_such_a_file(conn):
    odd = "var/log/bad\udc80.log"
    job = running(conn)
    assert control.add_event(conn, job.job_uid, "error", f"{odd}: 읽기 실패") == 1
    assert messages(conn, job.job_uid) == [(1, "error", "var/log/bad\\udc80.log: 읽기 실패")]  # spelled out, not lost
    done = control.finish(conn, job.job_uid, {"failed": [odd]})
    assert done.state == "finished" and done.result == {"failed": [odd]}
    failed = control.fail(conn, running(conn).job_uid, "E_NOT_FOUND", f"cannot open {odd}")
    assert (failed.state, failed.error_detail) == ("failed", "cannot open var/log/bad\\udc80.log")
    # An identifier is not rewritten: it is refused, or simply names no job.
    last = running(conn)
    assert refused(control.fail, conn, last.job_uid, "E_\udc80").code == "E_INVALID_PARAMS"
    assert control.get(conn, last.job_uid) == last
    for call in (control.get, control.cancel, control.events, control.finish):
        error = refused(call, conn, "job\ud800")
        assert error.code == "E_NOT_FOUND"
        error.body()


# --- a human decides -------------------------------------------------------------------------------

def test_authorize_lets_a_waiting_request_into_the_queue(conn):
    waiting = control.request(conn, "ingest", {"path": "D:\\new"}, requested_by="ai")
    job = control.authorize(conn, waiting.job_uid, "apr_7")
    assert (job.state, job.approval_uid, job.finished_at) == ("queued", "apr_7", None)
    assert messages(conn, job.job_uid) == [(1, "info", "authorized by a human")]
    assert control.claim_next(conn).job_uid == job.job_uid


def test_reject_ends_a_waiting_request(conn):
    waiting = control.request(conn, "export", {}, requested_by="ai")
    job = control.reject(conn, waiting.job_uid, "apr_8")
    assert (job.state, job.approval_uid) == ("cancelled", "apr_8") and STAMP_RE.fullmatch(job.finished_at)
    assert messages(conn, job.job_uid) == [(1, "info", "rejected by a human")]
    assert control.claim_next(conn) is None
    # Decided once: neither decision can be taken again.
    for decide in (control.authorize, control.reject):
        error = refused(decide, conn, job.job_uid, "apr_9")
        assert error.code == "E_INVALID_PARAMS"
        assert error.detail == {"job_uid": job.job_uid, "state": "cancelled", "allowed": ["awaiting_human"]}
    assert control.get(conn, job.job_uid) == job


@pytest.mark.parametrize("decide", [control.authorize, control.reject])
def test_a_decision_needs_an_approval_and_a_waiting_job(conn, decide):
    waiting = control.request(conn, "ingest", {}, requested_by="ai")
    queued = human(conn)
    for approval_uid in ("", " ", None, 3, "apr_\udfff"):
        assert refused(decide, conn, waiting.job_uid, approval_uid).code == "E_INVALID_PARAMS"
    assert refused(decide, conn, queued.job_uid, "apr_1").detail["state"] == "queued"
    for unknown in ("no-such-job", None, 1):
        assert refused(decide, conn, unknown, "apr_1").code == "E_NOT_FOUND"
    assert states(conn) == ["awaiting_human", "queued"]
    assert control.get(conn, waiting.job_uid).approval_uid is None and messages(conn, waiting.job_uid) == []


def test_the_schema_holds_the_gate_under_this_module(conn):
    # What the functions above promise does not rest on their own checks alone.
    waiting = control.request(conn, "ingest", {}, requested_by="ai")
    for state in ("queued", "running", "finished", "failed", "cancelled"):
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            conn.execute("update jobs set state = ? where job_uid = ?", (state, waiting.job_uid))
    assert control.get(conn, waiting.job_uid).state == "awaiting_human"


# --- cancel ----------------------------------------------------------------------------------------

def test_cancel_of_a_queued_job_is_immediate(conn):
    job = control.cancel(conn, human(conn).job_uid)
    assert job.state == "cancelled" and not job.cancel_requested and STAMP_RE.fullmatch(job.finished_at)
    assert messages(conn, job.job_uid) == [(1, "info", "cancelled before it started")]
    assert control.claim_next(conn) is None


def test_cancel_of_a_running_job_asks_the_engine(conn):
    job = control.cancel(conn, running(conn).job_uid)
    assert (job.state, job.cancel_requested, job.finished_at) == ("running", True, None)
    assert control.cancel(conn, job.job_uid) == job  # asking twice changes nothing
    assert messages(conn, job.job_uid) == [(1, "info", "cancel requested")]
    done = control.confirm_cancel(conn, job.job_uid)
    assert done.state == "cancelled" and STAMP_RE.fullmatch(done.finished_at)
    assert control.cancel(conn, job.job_uid) == done
    # The flag stays on the ended row; it does not let the engine end the job a second time.
    assert refused(control.confirm_cancel, conn, job.job_uid).detail["state"] == "cancelled"
    assert control.get(conn, job.job_uid) == done


def test_a_late_cancel_leaves_an_ended_job_as_it_is(conn):
    finished = control.finish(conn, running(conn).job_uid, {"streams": {"completed": 3}})
    failed = control.fail(conn, running(conn).job_uid, "E_BUSY_RETRY")
    for job in (finished, failed):
        assert control.cancel(conn, job.job_uid) == job
        assert messages(conn, job.job_uid) == []


def test_cancel_does_not_decide_a_waiting_request(conn):
    waiting = control.request(conn, "ingest", {}, requested_by="ai")
    error = refused(control.cancel, conn, waiting.job_uid)
    assert error.code == "E_INVALID_PARAMS" and error.detail["state"] == "awaiting_human"
    assert control.get(conn, waiting.job_uid) == waiting
    assert refused(control.cancel, conn, "no-such-job").code == "E_NOT_FOUND"


def test_confirm_cancel_needs_a_request(conn):
    job = running(conn)
    error = refused(control.confirm_cancel, conn, job.job_uid)
    assert error.code == "E_INVALID_PARAMS" and error.detail["cancel_requested"] is False
    queued = human(conn)
    assert refused(control.confirm_cancel, conn, queued.job_uid).detail["state"] == "queued"
    assert states(conn) == ["running", "queued"]


# --- the engine's side -----------------------------------------------------------------------------

def test_jobs_are_claimed_oldest_first_and_once(case, conn):
    first, second, third = human(conn, n=1), human(conn, n=2), human(conn, n=3)
    with closing(connect.open_control(case)) as other:
        claimed = [control.claim_next(conn), control.claim_next(other), control.claim_next(conn)]
        assert [job.job_uid for job in claimed] == [first.job_uid, second.job_uid, third.job_uid]
        assert control.claim_next(other) is None and control.claim_next(conn) is None
    for job in claimed:
        assert (job.state, job.attempts, job.stage) == ("running", 1, None) and STAMP_RE.fullmatch(job.started_at)


def test_stage_follows_a_running_job(conn):
    job = running(conn)
    for stage in control.STAGES:
        assert control.set_stage(conn, job.job_uid, stage).stage == stage
    assert refused(control.set_stage, conn, job.job_uid, "upload").code == "E_INVALID_PARAMS"
    assert refused(control.set_stage, conn, job.job_uid, None).code == "E_INVALID_PARAMS"
    queued = human(conn)
    assert refused(control.set_stage, conn, queued.job_uid, "discover").detail["state"] == "queued"
    assert control.get(conn, job.job_uid).stage == "graph" and control.get(conn, queued.job_uid).stage is None


def test_finish_keeps_the_result(conn):
    job = running(conn)
    control.set_stage(conn, job.job_uid, "evidence")
    done = control.finish(conn, job.job_uid, {"streams": {"completed": 4, "failed": 1}, "host": "웹01"})
    assert done.state == "finished" and done.result == {"streams": {"completed": 4, "failed": 1}, "host": "웹01"}
    assert done.stage == "evidence" and STAMP_RE.fullmatch(done.finished_at) and done.error_code is None
    assert control.finish(conn, running(conn).job_uid).result is None
    # Ended is ended.
    for again in (lambda: control.finish(conn, job.job_uid), lambda: control.fail(conn, job.job_uid, "E_X"),
                  lambda: control.set_stage(conn, job.job_uid, "graph")):
        error = refused(again)
        assert error.code == "E_INVALID_PARAMS" and error.detail["allowed"] == ["running"]
    assert control.get(conn, job.job_uid) == done


def test_fail_keeps_the_cause(conn):
    failed = control.fail(conn, running(conn).job_uid, "E_OUTPUT_UNDER_INPUT", "root 3 overlaps the case folder")
    assert (failed.state, failed.error_code) == ("failed", "E_OUTPUT_UNDER_INPUT")
    assert failed.error_detail == "root 3 overlaps the case folder" and failed.result is None
    assert STAMP_RE.fullmatch(failed.finished_at)
    assert control.fail(conn, running(conn).job_uid, "E_BUSY_RETRY").error_detail is None


def test_ending_a_job_checks_its_arguments_first(conn):
    job = running(conn)
    for call in (lambda: control.finish(conn, job.job_uid, [1]),
                 lambda: control.finish(conn, job.job_uid, {"n": float("inf")}),
                 lambda: control.fail(conn, job.job_uid, ""),
                 lambda: control.fail(conn, job.job_uid, None),
                 lambda: control.fail(conn, job.job_uid, "E_X", {"not": "text"})):
        assert refused(call).code == "E_INVALID_PARAMS"
    for call in (control.finish, lambda c, uid: control.fail(c, uid, "E_X")):
        assert refused(call, conn, human(conn).job_uid).detail["state"] == "queued"
        assert refused(call, conn, "no-such-job").code == "E_NOT_FOUND"
    assert control.get(conn, job.job_uid) == job


def test_a_starting_engine_requeues_what_a_dead_one_left_running(conn):
    interrupted = running(conn)
    control.set_stage(conn, interrupted.job_uid, "evidence")
    stopping = control.cancel(conn, running(conn).job_uid)
    finished = control.finish(conn, running(conn).job_uid)
    queued = human(conn)
    waiting = control.request(conn, "ingest", {}, requested_by="ai")

    moved = control.requeue_interrupted(conn)
    assert [job.job_uid for job in moved] == [interrupted.job_uid, stopping.job_uid]
    again, stopped = moved
    assert (again.state, again.stage, again.started_at, again.attempts) == ("queued", None, None, 1)
    assert stopped.state == "cancelled" and STAMP_RE.fullmatch(stopped.finished_at)
    assert messages(conn, again.job_uid) == [(1, "warning", "the engine stopped while this job ran; queued again")]
    assert messages(conn, stopped.job_uid)[-1] == (
        2, "warning", "the engine stopped while this job ran; cancelled as requested")
    for untouched in (finished, queued, waiting):
        assert control.get(conn, untouched.job_uid) == untouched
    assert control.requeue_interrupted(conn) == []

    # It was requested before the job behind it, so it runs before it, and the attempt is counted.
    retried = control.claim_next(conn)
    assert (retried.job_uid, retried.attempts) == (interrupted.job_uid, 2)
    assert control.claim_next(conn).job_uid == queued.job_uid


# --- reading ---------------------------------------------------------------------------------------

def test_jobs_are_listed_newest_first(conn):
    done = control.finish(conn, running(conn).job_uid)
    waiting = control.request(conn, "ingest", {}, requested_by="ai")
    queued = human(conn)
    assert control.list_jobs(conn) == [queued, waiting, done]
    assert control.list_jobs(conn, limit=2) == [queued, waiting]
    assert control.list_jobs(conn, states=("finished", "awaiting_human")) == [waiting, done]
    assert control.list_jobs(conn, states=("failed",)) == [] and control.list_jobs(conn, states=()) == []
    for bad in ({"states": ("done",)}, {"states": (None,)}, {"limit": 0}, {"limit": True}, {"limit": "5"},
                {"limit": 2**63}):
        assert refused(control.list_jobs, conn, **bad).code == "E_INVALID_PARAMS"
    assert control.list_jobs(conn, limit=2**63 - 1) == [queued, waiting, done]  # the largest integer SQLite binds
    assert refused(control.get, conn, "no-such-job").detail == {"job_uid": "no-such-job"}


def test_progress_lines_are_numbered_per_job(conn):
    first, second = human(conn), human(conn)
    assert [control.add_event(conn, first.job_uid, level, text) for level, text in (
        ("info", "discovered 12 streams"), ("warning", "Security.evtx: 3 records dropped"),
        ("error", "웹01/access.log 읽기 실패"))] == [1, 2, 3]
    assert control.add_event(conn, second.job_uid, "info", "started") == 1
    assert messages(conn, first.job_uid) == [
        (1, "info", "discovered 12 streams"), (2, "warning", "Security.evtx: 3 records dropped"),
        (3, "error", "웹01/access.log 읽기 실패")]
    assert all(STAMP_RE.fullmatch(event.at) for event in control.events(conn, first.job_uid))
    assert [event.seq for event in control.events(conn, first.job_uid, after=1)] == [2, 3]
    assert [event.seq for event in control.events(conn, first.job_uid, after=1, limit=1)] == [2]
    assert control.events(conn, first.job_uid, after=3) == [] and len(control.events(conn, second.job_uid)) == 1


def test_a_malformed_progress_line_is_refused(conn):
    job = human(conn)
    for level, text in (("debug", "x"), (None, "x"), ("info", ""), ("info", "  "), ("info", None)):
        assert refused(control.add_event, conn, job.job_uid, level, text).code == "E_INVALID_PARAMS"
    assert refused(control.add_event, conn, "no-such-job", "info", "x").code == "E_NOT_FOUND"
    for bad in ({"after": -1}, {"after": 1.5}, {"limit": 0}, {"after": 2**63}, {"limit": 2**70}):
        assert refused(control.events, conn, job.job_uid, **bad).code == "E_INVALID_PARAMS"
    assert control.events(conn, job.job_uid, after=2**63 - 1, limit=2**63 - 1) == []
    assert refused(control.events, conn, "no-such-job").code == "E_NOT_FOUND"
    assert control.events(conn, job.job_uid) == []


# --- rows and locks this module did not make -----------------------------------------------------------

@pytest.mark.parametrize("stored", ["not json", "[1, 2]", "7", '"text"', ""])
def test_a_row_with_unreadable_params_still_moves_through_the_queue(conn, stored):
    # Every process may write control.sqlite. Such a row must not stop the engine from taking the next job.
    conn.execute(RAW_JOB, ("foreign", "ingest", stored, "human", None, "queued"))
    conn.execute("update jobs set stage = 'graph'")  # nor does a stage it was given count for the run to come
    job = control.claim_next(conn)
    assert job.job_uid == "foreign" and job.params is None and job.stage is None
    assert control.list_jobs(conn) == [job]
    assert control.fail(conn, "foreign", "E_INVALID_PARAMS", "params are not a JSON object").state == "failed"


def test_a_held_write_lock_is_reported_as_busy(case, conn):
    # Every change is one write transaction that waits for the lock at its start. A change that began
    # as a read would fail at its first write with a bare sqlite3 error, after having looked at old rows.
    active = running(conn).job_uid
    stopping = control.cancel(conn, running(conn).job_uid).job_uid
    waiting = control.request(conn, "ingest", {}, requested_by="ai").job_uid
    queued = human(conn).job_uid
    before = control.list_jobs(conn)
    conn.execute("pragma busy_timeout=50")
    with closing(connect.open_control(case)) as holder:
        holder.execute("begin immediate")
        for call in (lambda: human(conn),
                     lambda: control.authorize(conn, waiting, "apr_1"),
                     lambda: control.reject(conn, waiting, "apr_1"),
                     lambda: control.cancel(conn, queued),
                     lambda: control.cancel(conn, active),
                     lambda: control.claim_next(conn),
                     lambda: control.set_stage(conn, active, "discover"),
                     lambda: control.finish(conn, active),
                     lambda: control.fail(conn, active, "E_X"),
                     lambda: control.confirm_cancel(conn, stopping),
                     lambda: control.requeue_interrupted(conn),
                     lambda: control.add_event(conn, active, "info", "x")):
            error = refused(call)
            assert error.code == "E_BUSY_RETRY" and error.retryable
        assert control.list_jobs(conn) == before  # reading does not wait for the writer
        assert control.get(conn, active).state == "running" and control.events(conn, active) == []
        holder.execute("rollback")
    assert control.list_jobs(conn) == before
    assert control.claim_next(conn).job_uid == queued


# --- streams a worker is on ------------------------------------------------------------------------

def inflight(conn) -> list[tuple]:
    return [(row.job_uid, row.lineage, row.worker_pid, row.attempt) for row in control.list_inflight(conn)]


def test_a_stream_is_written_down_before_its_worker_and_again_with_the_pid(conn):
    job = running(conn)
    assert control.list_inflight(conn) == []
    control.set_inflight(conn, job.job_uid, "root:kape/a.log", attempt=1)
    (first,) = control.list_inflight(conn)
    assert first == control.Inflight(job.job_uid, "root:kape/a.log", 0, 1, first.started_at)
    assert STAMP_RE.fullmatch(first.started_at)
    control.set_inflight(conn, job.job_uid, "root:kape/a.log", attempt=1, worker_pid=4321)
    (second,) = control.list_inflight(conn)
    assert second == control.Inflight(job.job_uid, "root:kape/a.log", 4321, 1, first.started_at)
    assert not conn.in_transaction


def test_a_later_attempt_replaces_the_row_and_starts_its_own_time(conn, monkeypatch):
    job = running(conn)
    stamps = iter(["2026-11-28T00:00:00.000000Z", "2026-11-28T00:00:01.000000Z", "2026-11-28T00:00:02.000000Z"])
    monkeypatch.setattr(control, "_now", lambda: next(stamps))
    control.set_inflight(conn, job.job_uid, "root:kape/a.log", attempt=1, worker_pid=10)
    control.set_inflight(conn, job.job_uid, "root:kape/a.log", attempt=2)
    assert control.list_inflight(conn) == [
        control.Inflight(job.job_uid, "root:kape/a.log", 0, 2, "2026-11-28T00:00:01.000000Z")]
    control.set_inflight(conn, job.job_uid, "root:kape/a.log", attempt=2, worker_pid=11)
    assert control.list_inflight(conn) == [
        control.Inflight(job.job_uid, "root:kape/a.log", 11, 2, "2026-11-28T00:00:01.000000Z")]


def test_rows_are_listed_by_job_and_lineage_and_end_one_at_a_time(conn):
    first, second = running(conn), running(conn)
    control.set_inflight(conn, second.job_uid, "root:kape/b.log", attempt=1, worker_pid=3)
    control.set_inflight(conn, first.job_uid, "root:kape/z.log", attempt=1, worker_pid=1)
    control.set_inflight(conn, first.job_uid, "root:kape/a.log", attempt=2, worker_pid=2)
    assert inflight(conn) == [(first.job_uid, "root:kape/a.log", 2, 2), (first.job_uid, "root:kape/z.log", 1, 1),
                              (second.job_uid, "root:kape/b.log", 3, 1)]
    control.end_inflight(conn, first.job_uid, "root:kape/z.log")
    control.end_inflight(conn, first.job_uid, "root:kape/b.log")  # another job's stream: not this row
    control.end_inflight(conn, first.job_uid, "root:kape/never.log")
    assert inflight(conn) == [(first.job_uid, "root:kape/a.log", 2, 2), (second.job_uid, "root:kape/b.log", 3, 1)]
    assert not conn.in_transaction


def test_an_engine_that_starts_forgets_every_row(conn):
    job = running(conn)
    assert control.clear_inflight(conn) == 0
    for name in ("a", "b", "c"):
        control.set_inflight(conn, job.job_uid, f"root:kape/{name}", attempt=1)
    assert control.clear_inflight(conn) == 3
    assert control.list_inflight(conn) == []
    assert not conn.in_transaction


@pytest.mark.parametrize("lineage, options", [
    ("", {"attempt": 1}), ("  ", {"attempt": 1}), ("root:kape/\udc80", {"attempt": 1}), (None, {"attempt": 1}),
    ("root:kape/a", {"attempt": 0}), ("root:kape/a", {"attempt": True}), ("root:kape/a", {"attempt": "1"}),
    ("root:kape/a", {"attempt": 1, "worker_pid": -1}), ("root:kape/a", {"attempt": 1, "worker_pid": 1.5}),
])
def test_a_row_that_cannot_be_right_is_refused(conn, lineage, options):
    job = running(conn)
    assert refused(control.set_inflight, conn, job.job_uid, lineage, **options).code == "E_INVALID_PARAMS"
    assert control.list_inflight(conn) == []


def test_an_engine_that_starts_writes_down_who_it_is(conn, monkeypatch):
    assert control.engine_state(conn) is None
    control.heartbeat(conn)  # nothing to keep going yet: no row appears
    assert control.engine_state(conn) is None
    stamps = iter(["2026-11-28T00:00:00.000000Z", "2026-11-28T00:00:05.000000Z", "2026-11-28T00:01:00.000000Z"])
    monkeypatch.setattr(control, "_now", lambda: next(stamps))
    control.engine_started(conn, 4321, "boot-a", "2.0.0")
    assert control.engine_state(conn) == control.EngineState(
        4321, "boot-a", "2.0.0", "2026-11-28T00:00:00.000000Z", "2026-11-28T00:00:00.000000Z")
    control.heartbeat(conn)
    assert control.engine_state(conn) == control.EngineState(
        4321, "boot-a", "2.0.0", "2026-11-28T00:00:00.000000Z", "2026-11-28T00:00:05.000000Z")
    control.engine_started(conn, 99, "boot-b", "2.0.1")  # the next engine replaces the row
    assert control.engine_state(conn) == control.EngineState(
        99, "boot-b", "2.0.1", "2026-11-28T00:01:00.000000Z", "2026-11-28T00:01:00.000000Z")
    assert conn.execute("select count(*) from engine_state").fetchone() == (1,)
    assert not conn.in_transaction


@pytest.mark.parametrize("pid, token, version", [(0, "t", "v"), (-1, "t", "v"), (True, "t", "v"), ("1", "t", "v"),
                                                 (1, "", "v"), (1, None, "v"), (1, "t", ""), (1, "t", "\udc80")])
def test_an_engine_row_that_cannot_be_right_is_refused(conn, pid, token, version):
    assert refused(control.engine_started, conn, pid, token, version).code == "E_INVALID_PARAMS"
    assert control.engine_state(conn) is None


def test_inflight_rows_belong_to_a_job_that_exists(conn):
    assert refused(control.set_inflight, conn, "job_nope", "root:kape/a", attempt=1).code == "E_NOT_FOUND"
    assert refused(control.end_inflight, conn, "job_nope", "root:kape/a").code == "E_NOT_FOUND"
    assert not conn.in_transaction
