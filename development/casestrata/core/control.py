"""Job queue in control.sqlite (docs/spec/05_DESIGN_SPEC.md 5.1, 5.6, 7.4).

Every long-running piece of work is a row in ``jobs``. The viewer, the CLI and the MCP server put
requests in; the engine takes them out one at a time.

    request ─┬─> awaiting_human ─ authorize ─> queued ─ claim_next ─> running ─┬─> finished
             │         └─ reject ─> cancelled     └─ cancel ─> cancelled       ├─> failed
             └─> queued                                                        └─> cancelled

A request from an AI for work that changes evidence or its interpretation waits in
``awaiting_human``. It leaves that state only with the ID of a human's approval record, and the
schema refuses the row otherwise (the CHECK on ``jobs``), so a bug in this module cannot queue it
either. Turning the request down takes an approval ID as well: the refusal is a human decision of
the same kind. Whether the approval exists and what it decided is checked by the caller that made
it (the viewer, after the passphrase); this file is a queue, the approval chain lives in
analysis.sqlite.

Cancelling a running job only raises a flag. The engine owns the worker processes, so it is the
engine that stops them and then writes ``cancelled``.

The queue is not the record of what was ingested. That is evidence.sqlite (``imports``,
``streams``); control.sqlite can be lost and the case is still whole.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from casestrata.core.connect import immediate
from casestrata.core.errors import CaseStrataError

JOB_TYPES = ("register_root", "ingest", "reparse", "reinterpret", "rescan_rules", "derive_graph",
             "derive_candidates", "export", "verify_originals")
REQUESTERS = ("human", "ai")
STATES = ("awaiting_human", "queued", "running", "finished", "failed", "cancelled")
END_STATES = ("finished", "failed", "cancelled")
STAGES = ("discover", "leads", "evidence", "graph")
LEVELS = ("info", "warning", "error")
# Derived data only: rebuilt from what the case already holds, so an AI may queue these itself.
UNGATED_TYPES = frozenset({"rescan_rules", "derive_graph", "derive_candidates"})

_COLUMNS = ("job_uid, type, params_json, requested_by, approval_uid, state, stage, cancel_requested, attempts, "
            "result_json, error_code, error_detail, created_at, started_at, finished_at")
_INT64_MAX = 2**63 - 1  # the largest integer SQLite binds


@dataclass(frozen=True)
class Job:
    job_uid: str
    type: str
    params: dict[str, Any] | None  # None: the stored text is not a JSON object (the row was not written here)
    requested_by: str
    approval_uid: str | None
    state: str
    stage: str | None
    cancel_requested: bool
    attempts: int
    result: dict[str, Any] | None
    error_code: str | None
    error_detail: str | None
    created_at: str
    started_at: str | None
    finished_at: str | None


@dataclass(frozen=True)
class JobEvent:
    seq: int
    at: str
    level: str
    message: str


@dataclass(frozen=True)
class EngineState:
    pid: int
    boot_token: str  # another value for every start: tells an engine from the one before it with the same pid
    engine_version: str
    started_at: str
    heartbeat_at: str


@dataclass(frozen=True)
class Inflight:
    job_uid: str
    lineage: str
    worker_pid: int  # 0: written down, the worker not started yet
    attempt: int
    started_at: str  # when this attempt was written down


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _invalid(message: str, **detail: object) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail)


def _dump(name: str, value: object) -> str:
    """JSON text of an object, refused unless reading it back gives the same object."""
    if not isinstance(value, dict):
        raise _invalid(f"{name}은(는) JSON 객체여야 합니다", found=type(value).__name__)
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if not _storable(text):
            # A file name with bytes that are not text reaches Python as lone surrogates. SQLite cannot
            # take those, the \uXXXX spelling of JSON can, and it reads back as the same string.
            text = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
        same = json.loads(text) == value
    except (TypeError, ValueError, RecursionError) as exc:
        raise _invalid(f"{name}을(를) JSON으로 쓸 수 없습니다", reason=str(exc)) from exc
    if not same:  # a tuple, a number as a key: stored as something else than what was given
        raise _invalid(f"{name}은(는) JSON으로 쓰면 값이 바뀝니다")
    return text


def _load(text: object) -> dict[str, Any] | None:
    try:
        value = json.loads(text) if isinstance(text, str) else None
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _storable(text: str) -> bool:
    """Can SQLite take this text? Not if it holds a lone surrogate: that has no UTF-8 form."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _name(name: str, value: object) -> str:
    """An identifier: refused when empty or not storable."""
    if not isinstance(value, str) or not value.strip() or not _storable(value):
        raise _invalid(f"{name}은(는) 비어 있지 않은 문자열이어야 합니다")
    return value


def _line(name: str, value: object) -> str:
    """Free text for a person to read. What cannot be stored is spelled out (``\\udc80``), not refused:
    a progress line or the cause of a failure must not get lost over a file name."""
    if not isinstance(value, str) or not value.strip():
        raise _invalid(f"{name}은(는) 비어 있지 않은 문자열이어야 합니다")
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


def _one_of(name: str, value: object, allowed: tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise _invalid(f"모르는 {name}입니다", allowed=list(allowed))
    return value


def _count(name: str, value: object, least: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not least <= value <= _INT64_MAX:
        raise _invalid(f"{name}은(는) {least}~{_INT64_MAX} 사이의 정수여야 합니다")
    return value


def _job(row: tuple) -> Job:
    return Job(job_uid=row[0], type=row[1], params=_load(row[2]), requested_by=row[3], approval_uid=row[4],
               state=row[5], stage=row[6], cancel_requested=bool(row[7]), attempts=row[8], result=_load(row[9]),
               error_code=row[10], error_detail=row[11], created_at=row[12], started_at=row[13],
               finished_at=row[14])


def _find(conn: sqlite3.Connection, job_uid: object) -> tuple[int, Job]:
    row = None
    if isinstance(job_uid, str) and _storable(job_uid):
        row = conn.execute(f"SELECT job_id, {_COLUMNS} FROM jobs WHERE job_uid = ?", (job_uid,)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "작업이 없습니다", {"job_uid": str(job_uid)})
    return row[0], _job(row[1:])


def _move(conn: sqlite3.Connection, job_uid: str, allowed: tuple[str, ...], assignments: str,
          args: tuple = (), *, event: str | None = None) -> Job:
    """One state change in one write transaction: look, check, write. ``assignments`` is fixed SQL text."""
    with immediate(conn):
        job_id, job = _find(conn, job_uid)
        if job.state not in allowed:
            raise _invalid("작업이 이 일을 할 수 있는 상태가 아닙니다",
                           job_uid=job.job_uid, state=job.state, allowed=list(allowed))
        conn.execute(f"UPDATE jobs SET {assignments} WHERE job_id = ?", (*args, job_id))
        if event is not None:
            _append_event(conn, job_id, "info", event)
        return _find(conn, job_uid)[1]


def _append_event(conn: sqlite3.Connection, job_id: int, level: str, message: str) -> int:
    seq = conn.execute("SELECT coalesce(max(seq), 0) + 1 FROM job_events WHERE job_id = ?", (job_id,)).fetchone()[0]
    conn.execute("INSERT INTO job_events(job_id, seq, at, level, message) VALUES (?, ?, ?, ?, ?)",
                 (job_id, seq, _now(), level, message))
    return seq


# --- requests ----------------------------------------------------------------------------------

def request(conn: sqlite3.Connection, job_type: str, params: dict[str, Any], *, requested_by: str,
            approval_uid: str | None = None) -> Job:
    """Put a request into the queue and return it.

    ``state`` of the result tells the caller what happened: ``queued``, or ``awaiting_human`` for
    an AI request that a human has to authorize first. What ``params`` must hold is the business
    of the code that runs the job type.
    """
    _one_of("job type", job_type, JOB_TYPES)
    _one_of("requester", requested_by, REQUESTERS)
    text = _dump("params", params)
    if approval_uid is not None:
        if requested_by == "ai":
            raise CaseStrataError("E_HUMAN_ONLY", "AI 요청은 스스로 승인을 달 수 없습니다",
                                  {"type": job_type})
        _name("approval_uid", approval_uid)
    waits = requested_by == "ai" and job_type not in UNGATED_TYPES
    job_uid = uuid.uuid4().hex
    with immediate(conn):
        conn.execute("INSERT INTO jobs(job_uid, type, params_json, requested_by, approval_uid, state, created_at) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (job_uid, job_type, text, requested_by, approval_uid,
                      "awaiting_human" if waits else "queued", _now()))
        return _find(conn, job_uid)[1]


PENDING = ("awaiting_human", "queued", "running")


def request_once(conn: sqlite3.Connection, job_type: str, params: dict[str, Any], *, requested_by: str,
                 same: tuple[str, ...]) -> tuple[Job, bool]:
    """``request``, unless a job of the type whose params have the same values of ``same`` is waiting, queued or
    running: then that job, and True (Sprint 2B: an AI that proposes the same tool run twice adds no second
    one). The look and the insert are one write transaction, so two proposals at once make one job."""
    _one_of("job type", job_type, JOB_TYPES)
    _one_of("requester", requested_by, REQUESTERS)
    text = _dump("params", params)
    waits = requested_by == "ai" and job_type not in UNGATED_TYPES
    with immediate(conn):
        for job_uid, given in conn.execute(
                f"SELECT job_uid, params_json FROM jobs WHERE type = ? AND state IN ({','.join('?' * len(PENDING))}) "
                "ORDER BY job_id", (job_type, *PENDING)).fetchall():
            had = _load(given) or {}
            if all(had.get(key) == params.get(key) for key in same):
                return _find(conn, job_uid)[1], True
        job_uid = uuid.uuid4().hex
        conn.execute("INSERT INTO jobs(job_uid, type, params_json, requested_by, approval_uid, state, created_at) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (job_uid, job_type, text, requested_by, None, "awaiting_human" if waits else "queued", _now()))
        return _find(conn, job_uid)[1], False


def authorize(conn: sqlite3.Connection, job_uid: str, approval_uid: str, *,
              params: dict[str, Any] | None = None) -> Job:
    """A human lets a waiting request into the queue. ``approval_uid`` names the approval record. ``params``:
    what the approval signed when it is more than the request held (the isolation of a tool run), written
    in the same step as the queueing."""
    _name("approval_uid", approval_uid)
    if params is None:
        return _move(conn, job_uid, ("awaiting_human",), "state = 'queued', approval_uid = ?", (approval_uid,),
                     event="authorized by a human")
    return _move(conn, job_uid, ("awaiting_human",), "state = 'queued', approval_uid = ?, params_json = ?",
                 (approval_uid, _dump("params", params)), event="authorized by a human")


def reject(conn: sqlite3.Connection, job_uid: str, approval_uid: str) -> Job:
    """A human turns a waiting request down. It ends as ``cancelled`` and never runs."""
    _name("approval_uid", approval_uid)
    return _move(conn, job_uid, ("awaiting_human",),
                 "state = 'cancelled', approval_uid = ?, finished_at = ?", (approval_uid, _now()),
                 event="rejected by a human")


def cancel(conn: sqlite3.Connection, job_uid: str) -> Job:
    """Cancel a queued job at once, or ask the engine to stop a running one.

    A job that has already ended comes back unchanged: a cancel that arrives late is not an error.
    A request still waiting for a human is turned down with ``reject``.
    """
    with immediate(conn):
        job_id, job = _find(conn, job_uid)
        if job.state == "queued":
            conn.execute("UPDATE jobs SET state = 'cancelled', finished_at = ? WHERE job_id = ?", (_now(), job_id))
            _append_event(conn, job_id, "info", "cancelled before it started")
        elif job.state == "running":
            if not job.cancel_requested:
                conn.execute("UPDATE jobs SET cancel_requested = 1 WHERE job_id = ?", (job_id,))
                _append_event(conn, job_id, "info", "cancel requested")
        elif job.state not in END_STATES:
            raise _invalid("작업이 이 일을 할 수 있는 상태가 아닙니다", job_uid=job.job_uid, state=job.state,
                           allowed=["queued", "running", *END_STATES])
        return _find(conn, job_uid)[1]


# --- the engine's side ---------------------------------------------------------------------------

def claim_next(conn: sqlite3.Connection) -> Job | None:
    """Take the oldest queued job and mark it running. None when nothing is queued."""
    with immediate(conn):
        row = conn.execute("SELECT job_id, job_uid FROM jobs WHERE state = 'queued' ORDER BY job_id LIMIT 1").fetchone()
        if row is None:
            return None
        conn.execute("UPDATE jobs SET state = 'running', stage = NULL, attempts = attempts + 1, started_at = ? "
                     "WHERE job_id = ?", (_now(), row[0]))
        return _find(conn, row[1])[1]


def set_stage(conn: sqlite3.Connection, job_uid: str, stage: str) -> Job:
    _one_of("stage", stage, STAGES)
    return _move(conn, job_uid, ("running",), "stage = ?", (stage,))


def finish(conn: sqlite3.Connection, job_uid: str, result: dict[str, Any] | None = None) -> Job:
    """The job ran to its end. Streams that failed on the way belong in ``result``, not in the state."""
    text = None if result is None else _dump("result", result)
    return _move(conn, job_uid, ("running",), "state = 'finished', result_json = ?, finished_at = ?", (text, _now()))


def fail(conn: sqlite3.Connection, job_uid: str, error_code: str, error_detail: str | None = None) -> Job:
    _name("error_code", error_code)
    if error_detail is not None:
        error_detail = _line("error_detail", error_detail)
    return _move(conn, job_uid, ("running",),
                 "state = 'failed', error_code = ?, error_detail = ?, finished_at = ?",
                 (error_code, error_detail, _now()))


def confirm_cancel(conn: sqlite3.Connection, job_uid: str) -> Job:
    """The engine has stopped the work of a running job whose cancel was requested."""
    with immediate(conn):
        job_id, job = _find(conn, job_uid)
        if job.state != "running" or not job.cancel_requested:
            raise _invalid("이 실행 중인 작업에는 취소 요청이 없습니다", job_uid=job.job_uid, state=job.state,
                           cancel_requested=job.cancel_requested)
        conn.execute("UPDATE jobs SET state = 'cancelled', finished_at = ? WHERE job_id = ?", (_now(), job_id))
        return _find(conn, job_uid)[1]


def requeue_interrupted(conn: sqlite3.Connection) -> list[Job]:
    """Called by a starting engine, after it holds the engine lock.

    A job still ``running`` then was left behind by an engine that died. It goes back into the queue
    (``attempts`` keeps counting), or ends as ``cancelled`` if a cancel had been requested.
    """
    with immediate(conn):
        rows = conn.execute("SELECT job_id, job_uid, cancel_requested FROM jobs WHERE state = 'running' "
                            "ORDER BY job_id").fetchall()
        for job_id, _, cancel_requested in rows:
            if cancel_requested:
                conn.execute("UPDATE jobs SET state = 'cancelled', finished_at = ? WHERE job_id = ?",
                             (_now(), job_id))
                _append_event(conn, job_id, "warning", "the engine stopped while this job ran; cancelled as requested")
            else:
                conn.execute("UPDATE jobs SET state = 'queued', stage = NULL, started_at = NULL WHERE job_id = ?",
                             (job_id,))
                _append_event(conn, job_id, "warning", "the engine stopped while this job ran; queued again")
        return [_find(conn, job_uid)[1] for _, job_uid, _ in rows]


# --- reading -----------------------------------------------------------------------------------

def get(conn: sqlite3.Connection, job_uid: str) -> Job:
    return _find(conn, job_uid)[1]


def list_jobs(conn: sqlite3.Connection, *, states: tuple[str, ...] | None = None, limit: int = 100) -> list[Job]:
    """Newest first. ``states`` narrows the list."""
    _count("limit", limit, 1)
    where, args = "", []
    if states is not None:
        args = [_one_of("state", state, STATES) for state in states]
        where = f"WHERE state IN ({', '.join('?' * len(args))})" if args else "WHERE 0"
    rows = conn.execute(f"SELECT {_COLUMNS} FROM jobs {where} ORDER BY job_id DESC LIMIT ?", (*args, limit))
    return [_job(row) for row in rows]


def add_event(conn: sqlite3.Connection, job_uid: str, level: str, message: str) -> int:
    """Append one line to the job's progress log and return its sequence number (1, 2, ...)."""
    _one_of("level", level, LEVELS)
    message = _line("message", message)
    with immediate(conn):
        job_id, _ = _find(conn, job_uid)
        return _append_event(conn, job_id, level, message)


def events(conn: sqlite3.Connection, job_uid: str, *, after: int = 0, limit: int = 500) -> list[JobEvent]:
    """Progress log in order, starting behind sequence number ``after``."""
    _count("after", after, 0)
    _count("limit", limit, 1)
    job_id, _ = _find(conn, job_uid)
    rows = conn.execute("SELECT seq, at, level, message FROM job_events WHERE job_id = ? AND seq > ? "
                        "ORDER BY seq LIMIT ?", (job_id, after, limit))
    return [JobEvent(*row) for row in rows]


# --- streams a worker is on --------------------------------------------------------------------

def set_inflight(conn: sqlite3.Connection, job_uid: str, lineage: str, *, attempt: int, worker_pid: int = 0) -> None:
    """Write down that a worker is on this stream of the job. Called before the worker is started
    (``worker_pid`` 0) and again once its pid is known; a later attempt replaces the row. The engine
    marks an archive it reads itself in the same way, with its own pid.

    For people to look at while the engine runs, and for the next engine: a row that is still here
    when an engine starts names what the one before died on. What was half written is known from
    evidence.sqlite.
    """
    lineage = _name("lineage", lineage)
    _count("attempt", attempt, 1)
    _count("worker_pid", worker_pid, 0)
    with immediate(conn):
        job_id, _ = _find(conn, job_uid)
        conn.execute(
            "INSERT INTO inflight_streams (job_id, lineage, worker_pid, attempt, started_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (job_id, lineage) DO UPDATE SET worker_pid = excluded.worker_pid, attempt = excluded.attempt, "
            "started_at = CASE WHEN attempt = excluded.attempt THEN started_at ELSE excluded.started_at END",
            (job_id, lineage, worker_pid, attempt, _now()))


def end_inflight(conn: sqlite3.Connection, job_uid: str, lineage: str) -> None:
    """The worker on this stream is gone, however it ended. Nothing happens when no row says it was there."""
    with immediate(conn):
        job_id, _ = _find(conn, job_uid)
        conn.execute("DELETE FROM inflight_streams WHERE job_id = ? AND lineage = ?", (job_id, lineage))


def list_inflight(conn: sqlite3.Connection) -> list[Inflight]:
    rows = conn.execute("SELECT j.job_uid, i.lineage, i.worker_pid, i.attempt, i.started_at FROM inflight_streams i "
                        "JOIN jobs j USING (job_id) ORDER BY i.job_id, i.lineage")
    return [Inflight(*row) for row in rows]


def clear_inflight(conn: sqlite3.Connection) -> int:
    """Forget every row; how many there were. For an engine that starts: the workers of the one
    before it are not its own."""
    with immediate(conn):
        return conn.execute("DELETE FROM inflight_streams").rowcount


# --- the engine --------------------------------------------------------------------------------

def engine_started(conn: sqlite3.Connection, pid: int, boot_token: str, engine_version: str) -> None:
    """Write down which engine has the case now: one row, replaced by every engine that starts.

    For people to look at. Whether an engine runs is decided by the engine lock, never by this row.
    """
    _count("pid", pid, 1)
    _name("boot_token", boot_token)
    _name("engine_version", engine_version)
    now = _now()
    with immediate(conn):
        conn.execute("INSERT OR REPLACE INTO engine_state (id, pid, boot_token, engine_version, started_at, "
                     "heartbeat_at) VALUES (1, ?, ?, ?, ?, ?)", (pid, boot_token, engine_version, now, now))


def heartbeat(conn: sqlite3.Connection) -> None:
    """The engine that wrote the row is still going."""
    with immediate(conn):
        conn.execute("UPDATE engine_state SET heartbeat_at = ? WHERE id = 1", (_now(),))


def engine_state(conn: sqlite3.Connection) -> EngineState | None:
    row = conn.execute("SELECT pid, boot_token, engine_version, started_at, heartbeat_at FROM engine_state "
                       "WHERE id = 1").fetchone()
    return EngineState(*row) if row else None
