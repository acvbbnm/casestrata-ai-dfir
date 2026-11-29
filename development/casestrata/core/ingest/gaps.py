"""Gaps in a log unit, found when a stream is sealed (docs/spec/05_DESIGN_SPEC.md 9.1).

A gap is where the log says it is not whole: records are missing, the log was cleared, logging
stopped, a chunk could not be read. Absence (9.3) never answers "absent" across one.

    record_id_jump   EVTX EventRecordIDs that do not follow each other (per log unit, in ID order)
    log_cleared      the log's own clearing event (Security 1102, System 104)
    logging_stopped  auditing changed or the event log service stopped (Security 4719, 1100), the audit
                     daemon stopped or its configuration changed (auditd DAEMON_END, DAEMON_ABORT,
                     CONFIG_CHANGE), CloudTrail logging was stopped or the trail deleted (StopLogging,
                     DeleteTrail): from that event to the next one of the unit
    chunk_lost       the stream lost records it could not read; where is not known

Runs inside the transaction that seals the stream, on its events only, so a stream and its gaps
become visible together. ``time_jump`` and ``rotation_missing`` need a policy and the sibling files
of a rotated log; they are not found here yet.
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


def _markers(conn: sqlite3.Connection, stream_id: int, artifact: str) -> list[tuple]:
    out = []
    codes = sorted({k[2] for k in MARKERS if k[0] == artifact})
    for event_id, unit, ts, channel, code in conn.execute(
            "SELECT e.event_id, e.unit_id, e.ts_us, lower(u.channel), e.event_code FROM events e "
            "JOIN log_units u ON u.unit_id = e.unit_id WHERE e.stream_id = ? AND e.artifact = ? "
            "AND e.event_code IN (" + ", ".join("?" * len(codes)) + ") ORDER BY e.event_id",
            (stream_id, artifact, *codes)):
        kind = MARKERS.get((artifact, channel, code)) or MARKERS.get((artifact, None, code))
        if kind is None:
            continue
        if kind == "log_cleared":
            out.append((unit, None, ts, kind, event_id, json.dumps({"event_code": code})))
        else:
            following = conn.execute("SELECT min(ts_us) FROM events WHERE unit_id = ? AND stream_id = ? "
                                     "AND ts_us > ?", (unit, stream_id, ts)).fetchone()[0] if ts is not None else None
            out.append((unit, ts, following, kind, event_id, json.dumps({"event_code": code})))
    return out
