"""Which log units a query touches and how whole they were read (docs/spec/05_DESIGN_SPEC.md 8.4).

A log unit is (host, artifact, channel, scope) (9.1). The units a filter touches are the ones its
host, artifact and channel fields allow; no such field means every unit of the case.

    complete    every stream of the unit is ``completed``, none has a degraded or blocking warning,
                no gap of the unit meets the window, and nothing of the same kind is left unread
    incomplete  a loss is known: a ``partial`` stream, a degraded or blocking warning, a gap that
                meets the window, a ``failed``, ``blocked`` or ``parser_missing`` stream of the
                unit's artifact on its host
    unknown     it cannot be told yet: a stream not read yet (``pending``, ``running``,
                ``rebuilding``, ``cancelled``), or one that failed on a host nobody knows

A known loss is stated over a doubt: ``incomplete`` before ``unknown``. A derived unit (5.10) never
makes a query complete or incomplete: with no observed unit among those touched the answer is
``unknown``. A stream nobody could classify (``unsupported``) is counted, not held against anyone.

Streams of an export root, and streams a parser said are derived, are left out of the checks on
what is unread: a failed export says nothing about the original logs.
"""
from __future__ import annotations

import json
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

from casestrata.core.query import Completeness, Filter, UnitCoverage

UNREAD = ("pending", "running", "rebuilding", "cancelled")
LOST = ("failed", "blocked", "parser_missing")


# A shutdown and the startup after it: Windows starting up (4608) this soon after the event log service
# stopped (1100) makes that gap a restart
RESTART_US = 10 * 60 * 1_000_000

@dataclass(frozen=True)
class Coverage:
    units: tuple[UnitCoverage, ...]
    completeness: Completeness
    reasons: tuple[str, ...]
    unclassified: int


def _overlaps(start: int | None, end: int | None, low: int | None, high: int | None) -> bool:
    """Does the gap [start, end] meet the window [low, high)? An open end is unbounded."""
    return (start is None or high is None or start < high) and (end is None or low is None or end >= low)


def _where(flt: Filter) -> tuple[str, list[Any]]:
    clauses, args = [], []
    if flt.hosts:
        clauses.append(f"h.name COLLATE NOCASE IN ({','.join('?' * len(flt.hosts))})")
        args += flt.hosts
    if flt.artifacts:
        clauses.append(f"u.artifact IN ({','.join('?' * len(flt.artifacts))})")
        args += flt.artifacts
    if flt.channels:
        clauses.append(f"u.channel IN ({','.join('?' * len(flt.channels))})")
        args += flt.channels
    return (" AND ".join(clauses) or "1"), args


def measure(conn: sqlite3.Connection, flt: Filter | None = None) -> Coverage:
    """The units ``flt`` touches and the completeness of a query over them. Inside the caller's
    read transaction, so that it agrees with the rows read in it."""
    flt = flt or Filter()
    where, args = _where(flt)
    units = conn.execute(
        "SELECT u.unit_id, u.host_id, h.name, u.artifact, u.channel, u.scope, u.coverage_basis, u.first_us, "
        f"u.last_us, u.event_count FROM log_units u JOIN hosts h ON h.host_id = u.host_id WHERE {where} "
        "ORDER BY h.name, u.artifact, u.channel, u.scope", args).fetchall()
    ids = [row[0] for row in units]
    states: dict[int, Counter] = defaultdict(Counter)
    warns: dict[int, Counter] = defaultdict(Counter)
    declared: dict[int, list[dict[str, Any]]] = defaultdict(list)
    gaps: dict[int, list[str]] = defaultdict(list)
    if ids:
        marks = ",".join("?" * len(ids))
        for unit, state, count in conn.execute(
                "SELECT us.unit_id, s.state, count(*) FROM unit_streams us JOIN streams s ON s.stream_id = us.stream_id "
                f"WHERE us.unit_id IN ({marks}) AND s.sealed = 1 GROUP BY us.unit_id, s.state", ids):
            states[unit][state] = count
        for unit, severity, count in conn.execute(
                "SELECT us.unit_id, w.severity, count(*) FROM unit_streams us JOIN streams s ON s.stream_id = us.stream_id "
                "JOIN ingest_warnings w ON w.stream_id = us.stream_id "
                f"WHERE us.unit_id IN ({marks}) AND s.sealed = 1 AND w.severity IN ('degraded', 'blocking') "
                "GROUP BY us.unit_id, w.severity", ids):
            warns[unit][severity] = count
        # The event log service also stops (1100) when the machine shuts down: when Windows starts up (4608)
        # in the unit soon after, the gap is a restart. Still a gap, but said as one.
        for unit, start, end, kind, restart in conn.execute(
                "SELECT g.unit_id, g.start_us, g.end_us, g.kind, g.kind = 'logging_stopped' "
                "AND json_valid(g.detail) AND json_extract(g.detail, '$.event_code') = '1100' AND g.start_us IS NOT NULL "
                "AND EXISTS (SELECT 1 FROM events e WHERE e.unit_id = g.unit_id AND e.event_code = '4608' "
                "AND e.ts_us > g.start_us AND e.ts_us <= g.start_us + ?) "
                f"FROM unit_gaps g WHERE g.unit_id IN ({marks}) ORDER BY g.gap_id", (RESTART_US, *ids)):
            kind = f"{kind}:restart" if restart else kind
            if _overlaps(start, end, flt.from_us, flt.to_us) and kind not in gaps[unit]:
                gaps[unit].append(kind)
        for unit, product, filter_kind, low, high, hosts in conn.execute(
                "SELECT DISTINCT us.unit_id, m.product, m.filter_kind, m.window_from_us, m.window_to_us, m.hosts_json "
                "FROM unit_streams us JOIN source_manifests m ON m.manifest_id = us.manifest_id "
                f"WHERE us.unit_id IN ({marks})", ids):
            declared[unit].append({"product": product, "filter_kind": filter_kind, "window_from_us": low,
                                   "window_to_us": high, "hosts": json.loads(hosts)})

    # What is not read, or was lost before it became a stream of any unit: the case's streams of the
    # original evidence, by state, classification and host.
    loose = conn.execute(
        "SELECT s.state, s.artifact_guess, s.host_id, count(*) FROM streams s JOIN evidence_roots r "
        "ON r.root_id = s.root_id WHERE s.sealed = 0 AND s.origin = 'original' AND r.source_class = 'collection' "
        f"AND s.state IN ({','.join('?' * (len(UNREAD) + len(LOST)))}) GROUP BY s.state, s.artifact_guess, s.host_id",
        (*UNREAD, *LOST)).fetchall()
    unclassified = conn.execute("SELECT count(*) FROM streams WHERE state = 'unsupported'").fetchone()[0]

    made = []
    for unit_id, host_id, host, artifact, channel, scope, basis, first, last, count in units:
        reasons = []
        if states[unit_id].get("partial"):
            reasons.append("partial_stream")
        if warns[unit_id]:
            reasons.append("degraded_warning")
        reasons += [f"gap:{kind}" for kind in gaps[unit_id]]
        doubt = []
        for state, guess, on, n in loose:
            same_kind = guess == artifact or (guess is None and state in UNREAD)
            if not same_kind:
                continue
            if state in UNREAD:
                if on in (host_id, 0) or host_id == 0:
                    doubt.append(f"unread:{state}")
            elif on == host_id and host_id != 0:
                reasons.append(f"lost:{state}")
            elif on == 0 or host_id == 0:
                doubt.append(f"maybe_lost:{state}")
        if not states[unit_id]:
            doubt.append("no_sealed_stream")
        value: Completeness = "incomplete" if reasons else ("unknown" if doubt else "complete")
        made.append(UnitCoverage(
            host=host, artifact=artifact, channel=channel, scope=scope, coverage_basis=basis, first_us=first,
            last_us=last, event_count=count, streams=dict(states[unit_id]), warnings=dict(warns[unit_id]),
            gaps=tuple(gaps[unit_id]), completeness=value, reasons=tuple(dict.fromkeys(reasons + doubt)),
            declared=tuple(declared[unit_id])))

    observed = [u for u in made if u.coverage_basis == "observed"]
    reasons: list[str] = []
    if not observed:
        overall: Completeness = "unknown"
        reasons.append("no_observed_unit")
    elif any(u.completeness == "incomplete" for u in observed):
        overall = "incomplete"
    elif any(u.completeness == "unknown" for u in observed):
        overall = "unknown"
    else:
        overall = "complete"
    # Something unread that no unit names yet (a stream still pending has no kind) may still land
    # in the units asked about.
    if overall == "complete" and any(state in UNREAD for state, *_ in loose):
        overall = "unknown"
    for unit in observed:
        reasons += [r for r in unit.reasons if r not in reasons]
    return Coverage(tuple(made), overall, tuple(reasons), unclassified)


def not_counted(cover: Coverage) -> dict[str, Any] | None:
    """The units the case's completeness leaves out (design 5.10): an export's or a tool's units never
    raise or lower it, so how many there are, and how many say they are not whole, is said beside it."""
    derived = [u for u in cover.units if u.coverage_basis != "observed"]
    if not derived:
        return None
    return {"units": len(derived), "incomplete": sum(1 for u in derived if u.completeness == "incomplete"),
            "detail": "내보내기·도구 산출물 단위는 완결성 판정에 들지 않는다(단위별 completeness를 본다)"}


def unit_coverage(conn: sqlite3.Connection, flt: Filter | None = None) -> tuple[UnitCoverage, ...]:
    return measure(conn, flt).units


def completeness(conn: sqlite3.Connection, flt: Filter | None = None) -> Completeness:
    return measure(conn, flt).completeness


@dataclass(frozen=True)
class Gap:
    host: str
    artifact: str
    channel: str
    scope: str
    coverage_basis: str
    kind: str
    start_us: int | None
    end_us: int | None
    evidence: str | None        # ev: citation of the event that marks it (1102, 4719 ...)
    detail: Any


def gaps(conn: sqlite3.Connection, flt: Filter | None = None) -> tuple[Gap, ...]:
    """The gaps of the units ``flt`` touches (9.1), those that meet its window."""
    from casestrata.core import ids
    flt = flt or Filter()
    where, args = _where(flt)
    out = []
    for host, artifact, channel, scope, basis, kind, start, end, event_uid, detail in conn.execute(
            "SELECT h.name, u.artifact, u.channel, u.scope, u.coverage_basis, g.kind, g.start_us, g.end_us, e.event_uid, "
            "g.detail FROM unit_gaps g JOIN log_units u ON u.unit_id = g.unit_id JOIN hosts h ON h.host_id = u.host_id "
            f"LEFT JOIN events e ON e.event_id = g.evidence_event_id WHERE {where} ORDER BY g.start_us, g.gap_id", args):
        if _overlaps(start, end, flt.from_us, flt.to_us):
            detail = json.loads(detail) if detail else None
            if kind == "logging_stopped" and (detail or {}).get("event_code") == "1100" and start is not None:
                # Windows starting up in the unit soon after makes it a restart (measure says the same)
                after = conn.execute(
                    "SELECT e.event_uid FROM events e JOIN events m ON m.unit_id = e.unit_id WHERE m.event_uid = ? "
                    "AND e.event_code = '4608' AND e.ts_us > ? AND e.ts_us <= ? ORDER BY e.ts_us LIMIT 1",
                    (event_uid, start, start + RESTART_US)).fetchone()
                if after is not None:
                    detail = {**detail, "restart": ids.format_cite("ev", after[0])}
            out.append(Gap(host, artifact, channel, scope, basis, kind, start, end,
                           ids.format_cite("ev", event_uid) if event_uid else None, detail))
    return tuple(out)
