"""Gaps in a log unit, found when a stream is sealed (docs/spec/05_DESIGN_SPEC.md 9.1).

A gap is where the log says it is not whole: records are missing, the log was cleared, logging
stopped, a chunk could not be read. Absence (9.3) never answers "absent" across one.

    record_id_jump   EVTX EventRecordIDs that do not follow each other (per log unit, in ID order)
    log_cleared      the log's own clearing event (Security 1102, System 104)
    logging_stopped  the event log service stopped (Security 1100), the audit daemon stopped or its
                     configuration changed (auditd DAEMON_END, DAEMON_ABORT, CONFIG_CHANGE), CloudTrail
                     logging was stopped or the trail deleted (StopLogging, DeleteTrail): from that
                     event to the next one of the unit. A CloudTrail call that was refused (it has an
                     ``errorCode``) stopped nothing and is no gap.
                     Auditing of a subcategory taken away (Security 4719 whose changes remove Success
                     or Failure): from that event until everything taken away of that subcategory
                     has been given back (Success by Success added, Failure by Failure added), and
                     with no end when it is not. The log goes on recording everything else, so the
                     next event of the unit says nothing about what was switched off. A 4719 that
                     only adds auditing is no gap; one that does not say what changed (read before
                     the mapping kept it) is a gap with no end.
    chunk_lost       the stream lost records it could not read; where is not known

Runs inside the transaction that seals the stream, on its events only, so a stream and its gaps
become visible together. ``time_jump`` and ``rotation_missing`` need a policy and the sibling files
of a rotated log; they are not found here yet.

``follow`` finds the spans and the gaps again after the times of a host's events were read again.
"""
from __future__ import annotations

import json
import sqlite3

# (artifact, channel in lower case or None for any, event code) -> the kind of gap the event marks
MARKERS = {
    ("evtx", "security", "1102"): "log_cleared",
    ("evtx", "system", "104"): "log_cleared",
    ("evtx", "security", "1100"): "logging_stopped",
    ("evtx", "security", "4719"): "logging_stopped",
    ("auditd", None, "DAEMON_END"): "logging_stopped",
    ("auditd", None, "DAEMON_ABORT"): "logging_stopped",
    ("auditd", None, "CONFIG_CHANGE"): "logging_stopped",
    ("cloudtrail", None, "StopLogging"): "logging_stopped",
    ("cloudtrail", None, "DeleteTrail"): "logging_stopped",
}
_MARKED = sorted({k[0] for k in MARKERS})
_INSERT = ("INSERT INTO unit_gaps (unit_id, start_us, end_us, kind, evidence_event_id, detail) "
           "VALUES (?, ?, ?, ?, ?, ?)")
# Security 4719, AuditPolicyChanges. Microsoft Learn (4719(S): System audit policy was changed) gives
# the four meanings and the sample "%%8448, %%8450"; the numbers are the message IDs of msaudite.dll
# (8448 Success removed, 8449 Success Added, 8450 Failure removed, 8451 Failure added).
_AUDIT_REMOVED = {"%%8448": "success", "%%8450": "failure"}
_AUDIT_ADDED = {"%%8449": "success", "%%8451": "failure"}


def record(conn: sqlite3.Connection, stream_id: int, artifact: str, lost: int) -> int:
    """Write the gaps of one stream; how many. Inside the caller's transaction."""
    rows = []
    origin = conn.execute("SELECT origin FROM streams WHERE stream_id = ?", (stream_id,)).fetchone()
    # In a derived unit a filter skips record numbers as a matter of course: no jump is a gap there (9.5).
    if artifact == "evtx" and origin is not None and origin[0] == "original":
        rows += _jumps(conn, stream_id)
    if artifact in _MARKED:
        rows += _markers(conn, stream_id, artifact)
    if lost:
        unit = conn.execute("SELECT min(unit_id) FROM unit_streams WHERE stream_id = ?", (stream_id,)).fetchone()[0]
        if unit is not None:
            rows.append((unit, None, None, "chunk_lost", None, json.dumps({"stream_id": stream_id, "lost": lost})))
    conn.executemany(_INSERT, rows)
    return len(rows)


def _jumps(conn: sqlite3.Connection, stream_id: int) -> list[tuple]:
    out = []
    before: tuple | None = None
    for unit, rid, event_id, ts in conn.execute(
            "SELECT unit_id, CAST(json_extract(attrs, '$.record_id') AS INTEGER) AS rid, min(event_id), min(ts_us) "
            "FROM events WHERE stream_id = ? AND json_valid(attrs) AND json_extract(attrs, '$.record_id') IS NOT NULL "
            "GROUP BY unit_id, rid ORDER BY unit_id, rid", (stream_id,)):
        if before is not None and before[0] == unit and rid - before[1] > 1:
            out.append((unit, before[3], ts, "record_id_jump", event_id,
                        json.dumps({"after": before[1], "before": rid, "missing": rid - before[1] - 1})))
        before = (unit, rid, event_id, ts)
    return out


def _audit_change(attrs: str | None) -> tuple[str | None, set[str], set[str]] | None:
    """(subcategory, the kinds of auditing taken away, the kinds added) of a 4719, the kinds being
    ``success`` and ``failure``; None when the event does not say what changed."""
    try:
        found = json.loads(attrs) if attrs else {}
    except ValueError:
        found = {}
    changes = found.get("audit_changes") if isinstance(found, dict) else None
    if not isinstance(changes, str) or not any(mark in changes for mark in (*_AUDIT_REMOVED, *_AUDIT_ADDED)):
        return None
    sub = found.get("audit_subcategory")
    return (sub.lower() if isinstance(sub, str) else None,
            {kind for mark, kind in _AUDIT_REMOVED.items() if mark in changes},
            {kind for mark, kind in _AUDIT_ADDED.items() if mark in changes})


def _audit_gaps(found: list[tuple]) -> list[tuple]:
    """The gaps the 4719 events of one stream make, the events in the order they were recorded.

    Per unit and subcategory, what is switched off is kept: a gap starts at the event that takes a
    kind of auditing away while nothing was off, and ends at the event after which nothing is off any
    more. Success taken away and failure added leaves success off (a logon is recorded as a success
    only), so that gap goes on. An event that does not say what changed is a gap with no end."""
    out = []
    off: dict[tuple[int, str | None], set[str]] = {}
    started: dict[tuple[int, str | None], tuple] = {}   # (time, event, the kinds first taken away)
    for event_id, unit, ts, _channel, code, attrs in found:
        change = _audit_change(attrs) if ts is not None else None
        if change is None:
            out.append((unit, ts, None, "logging_stopped", event_id,
                        json.dumps({"event_code": code, "subcategory": None, "says": "unknown"})))
            continue
        sub, removed, added = change
        key = (unit, sub)
        before = off.get(key, set())
        now = (before | removed) - added
        if not before and now:
            started[key] = (ts, event_id, sorted(now))
        elif before and not now:
            since, first, kinds = started.pop(key)
            out.append((unit, since, ts, "logging_stopped", first,
                        json.dumps({"event_code": code, "subcategory": sub, "says": "removed", "off": kinds})))
        off[key] = now
    for (unit, sub), (since, first, kinds) in started.items():   # never given back in this stream
        out.append((unit, since, None, "logging_stopped", first,
                    json.dumps({"event_code": "4719", "subcategory": sub, "says": "removed", "off": kinds})))
    return out


def _markers(conn: sqlite3.Connection, stream_id: int, artifact: str) -> list[tuple]:
    out = []
    codes = sorted({k[2] for k in MARKERS if k[0] == artifact})
    found = conn.execute(
        "SELECT e.event_id, e.unit_id, e.ts_us, lower(u.channel), e.event_code, e.attrs FROM events e "
        "JOIN log_units u ON u.unit_id = e.unit_id WHERE e.stream_id = ? AND e.artifact = ? "
        "AND e.event_code IN (" + ", ".join("?" * len(codes)) + ") ORDER BY e.event_id",
        (stream_id, artifact, *codes)).fetchall()
    policy = [row for row in found if (artifact, row[3], row[4]) == ("evtx", "security", "4719")]
    # In the order of their times, not of their place in the file: a log that wrapped, or one that was
    # recovered, gives its records out of order, and "taken away at 11" read before "given at 9" made
    # a gap that ended before it began (no gap, and "not there" said of the hours auditing was off).
    # One whose time is not known cannot be placed: it comes last, as an event that says nothing.
    policy.sort(key=lambda row: (row[2] is None, row[2] or 0, row[0]))
    out += _audit_gaps(policy)
    said: set[tuple] = set()
    for event_id, unit, ts, channel, code, attrs in found:
        kind = MARKERS.get((artifact, channel, code)) or MARKERS.get((artifact, None, code))
        if kind is None or (artifact, channel, code) == ("evtx", "security", "4719"):
            continue
        if artifact == "cloudtrail" and _refused(attrs):
            continue        # a call AWS refused (errorCode) stopped nothing: the log went on
        if kind == "log_cleared":
            gap = (unit, None, ts, kind)
        else:
            following = conn.execute("SELECT min(ts_us) FROM events WHERE unit_id = ? AND stream_id = ? "
                                     "AND ts_us > ?", (unit, stream_id, ts)).fetchone()[0] if ts is not None else None
            gap = (unit, ts, following, kind)
        if artifact == "cloudtrail" and gap in said and ts is not None:
            continue        # CloudTrail's times are whole seconds: two stops in one second are one gap
        said.add(gap)
        out.append((*gap, event_id, json.dumps({"event_code": code})))
    return sorted(out, key=lambda row: row[4])   # in the order of the events that mark them


def _refused(attrs: str | None) -> bool:
    """Whether a CloudTrail event has an ``errorCode`` (kept as its ``status``): the call was not done."""
    try:
        found = json.loads(attrs) if attrs else {}
    except ValueError:
        return False
    return isinstance(found, dict) and bool(found.get("status"))


def follow(conn: sqlite3.Connection, host_id: int) -> None:
    """The spans and gaps of a host's log units, from its events as they are now. Inside the caller's
    transaction, after the times of the host's events were read again (its zone found or given, a
    year, a renormalization).

    The first and last time of a unit and of each of its streams are written when a stream is sealed,
    and a gap carries the times of the events that mark it. Left as they were, a unit whose events
    moved by hours would still be said to span the old hours, and an absence check would answer for
    a window the log does not hold (or refuse one it does)."""
    units = [u for (u,) in conn.execute("SELECT unit_id FROM log_units WHERE host_id = ?", (host_id,))]
    if not units:
        return
    marks = ",".join("?" * len(units))
    # One pass over the host's events. Only the streams that are sealed have a row in unit_streams, so
    # the events of one still being read change nothing here (its span is added when it is sealed).
    # A stream with no events in a unit keeps the span it has: the span of a $J is that of its
    # usn_rows, which no zone or renormalization moves.
    spans = conn.execute(f"SELECT min(ts_us), max(ts_us), unit_id, stream_id FROM events WHERE unit_id IN ({marks}) "
                         "GROUP BY unit_id, stream_id", units).fetchall()
    conn.executemany("UPDATE unit_streams SET first_us = ?, last_us = ? WHERE unit_id = ? AND stream_id = ?", spans)
    conn.execute(f"UPDATE log_units SET first_us = (SELECT min(s.first_us) FROM unit_streams s WHERE s.unit_id = "
                 f"log_units.unit_id), last_us = (SELECT max(s.last_us) FROM unit_streams s WHERE s.unit_id = "
                 f"log_units.unit_id) WHERE unit_id IN ({marks})", units)
    streams: dict[int, set[str]] = {}
    for stream_id, artifact in conn.execute(
            "SELECT us.stream_id, u.artifact FROM unit_streams us JOIN log_units u ON u.unit_id = us.unit_id "
            f"WHERE us.unit_id IN ({marks})", units):
        streams.setdefault(stream_id, set()).add(artifact)
    for stream_id, artifacts in sorted(streams.items()):
        # chunk_lost has no time and names no event: it stays
        conn.execute("DELETE FROM unit_gaps WHERE kind <> 'chunk_lost' AND evidence_event_id IN "
                     "(SELECT event_id FROM events WHERE stream_id = ?)", (stream_id,))
        origin = conn.execute("SELECT origin FROM streams WHERE stream_id = ?", (stream_id,)).fetchone()
        rows: list[tuple] = []
        if "evtx" in artifacts and origin is not None and origin[0] == "original":
            rows += _jumps(conn, stream_id)
        for artifact in sorted(artifacts & set(_MARKED)):
            rows += _markers(conn, stream_id, artifact)
        conn.executemany(_INSERT, rows)
