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

A query is never ``complete`` beside a stream that was lost (``failed``, ``blocked``, ``parser_missing``):
of the whole case it is ``incomplete``; of some units ``unknown`` at best, when the lost stream may have
held more of them (docs/PATCHES.md, patch 3). The units themselves keep the rules above. A partition of an
image that holds no data (zeros, the Microsoft Reserved partition) is no loss; the EFI system partition is
one of the case alone; a volume that holds data is one of the hosts of its image (patch 3-1).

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
# A partition of an image that was not read, by the reason on its row (``accessor.disk``): one that holds no
# data of anyone (a partition of zeros, the Microsoft Reserved partition), one that holds the loader and no
# log (the EFI system partition), and one that holds data nobody could read
NO_DATA = ("empty_partition", "reserved_partition")
NO_LOGS = ("efi_partition",)
DATA_VOLUMES = ("unsupported_lvm", "encrypted_volume", "unknown_filesystem", "unsupported_filesystem",
                "damaged_filesystem", "image_short")
VOLUMES = NO_DATA + NO_LOGS + DATA_VOLUMES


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


def _window(flt: Filter) -> tuple[str, tuple[Any, ...]]:
    """``_overlaps`` as a condition on ``unit_gaps g``, with its arguments."""
    return ("(g.start_us IS NULL OR ? IS NULL OR g.start_us < ?) AND (g.end_us IS NULL OR ? IS NULL OR g.end_us >= ?)",
            (flt.to_us, flt.to_us, flt.from_us, flt.from_us))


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
        # The kinds of gap of each unit that meet the window, in the order each first came. A unit cut out
        # of a busy log has tens of thousands of jumps: they are grouped by the database, not read one by
        # one. The event log service also stops (1100) when the machine shuts down: when Windows starts up
        # (4608) in the unit soon after, the gap is a restart, still a gap but said as one. Only those stops
        # are looked at one at a time (the search around every gap of a unit took 83 seconds on such a case).
        window, bounds = _window(flt)
        stops = "g.kind = 'logging_stopped' AND g.start_us IS NOT NULL"
        first: list[tuple[int, int, str]] = [(gap_id, unit, kind) for unit, kind, gap_id in conn.execute(
            f"SELECT g.unit_id, g.kind, min(g.gap_id) FROM unit_gaps g WHERE g.unit_id IN ({marks}) AND NOT ({stops}) "
            f"AND {window} GROUP BY g.unit_id, g.kind", (*ids, *bounds))]
        first += [(gap_id, unit, "logging_stopped:restart" if restart else "logging_stopped")
                  for unit, gap_id, restart in conn.execute(
                      "SELECT g.unit_id, g.gap_id, json_valid(g.detail) AND json_extract(g.detail, '$.event_code') = '1100' "
                      "AND EXISTS (SELECT 1 FROM events e WHERE e.unit_id = g.unit_id AND e.event_code = '4608' "
                      "AND e.ts_us > g.start_us AND e.ts_us <= g.start_us + ?) "
                      f"FROM unit_gaps g WHERE g.unit_id IN ({marks}) AND {stops} AND {window}",
                      (RESTART_US, *ids, *bounds))]
        for _, unit, kind in sorted(first):
            if kind not in gaps[unit]:
                gaps[unit].append(kind)
        for unit, product, filter_kind, low, high, hosts in conn.execute(
                "SELECT DISTINCT us.unit_id, m.product, m.filter_kind, m.window_from_us, m.window_to_us, m.hosts_json "
                "FROM unit_streams us JOIN source_manifests m ON m.manifest_id = us.manifest_id "
                f"WHERE us.unit_id IN ({marks})", ids):
            declared[unit].append({"product": product, "filter_kind": filter_kind, "window_from_us": low,
                                   "window_to_us": high, "hosts": json.loads(hosts)})

    # What is not read, or was lost before it became a stream of any unit: the case's streams of the
    # original evidence, by state, classification and host.
    # A partition of an image that was not read is a blocked row with the reason on it: one that holds no
    # data of anyone is left out here (its row stays in the ledger), the others are told apart further down.
    volume = f"CASE WHEN s.state = 'blocked' AND s.state_reason IN ({','.join('?' * len(VOLUMES))}) THEN s.state_reason END"
    found = conn.execute(
        f"SELECT s.state, s.artifact_guess, s.host_id, {volume}, count(*) FROM streams s JOIN evidence_roots r "
        "ON r.root_id = s.root_id WHERE s.sealed = 0 AND s.origin = 'original' AND r.source_class = 'collection' "
        f"AND s.state IN ({','.join('?' * (len(UNREAD) + len(LOST)))}) GROUP BY s.state, s.artifact_guess, s.host_id, 4",
        (*VOLUMES, *UNREAD, *LOST)).fetchall()
    loose = [row for row in found if row[3] not in NO_DATA]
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
        for state, guess, on, _, n in loose:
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
    # What was lost is a loss of the case whatever its kind (the second alpha test: the root file system of
    # a Linux image was a volume nobody could read, no log of the system came in, and the case said
    # ``complete``). Asked of the whole case, a lost stream is a known loss. Asked of some units, a lost
    # stream that may have held more of them (no kind, or theirs; no host, or theirs) is a doubt. A unit
    # keeps what its own streams say: what an absence check asks of it is not changed by a volume of no kind.
    #
    # A partition that was not read (patch 3-1). One that holds no data (``NO_DATA``) was left out above. The
    # EFI system partition holds the loader, no log of any host: a loss of the case, no doubt of a narrowed
    # query. A volume that holds data (LVM2, encrypted, a file system nobody reads) is of the hosts of its
    # image: asked of other hosts it is no doubt; when nobody knows whose the image is, it is one of all.
    narrowed = bool(flt.hosts or flt.artifacts or flt.channels)
    hosts, kinds = {row[1] for row in units}, {row[3] for row in units}
    placed = False
    for state, guess, on, why, _ in loose:
        if state not in LOST:
            continue
        if not narrowed:
            overall = "incomplete"
            reasons += [r for r in (f"lost:{state}",) if r not in reasons]
        elif why in NO_LOGS:
            continue
        elif why is not None and flt.hosts:
            placed = True
        elif (guess is None or guess in kinds) and (on == 0 or on in hosts or 0 in hosts):
            overall = "unknown" if overall == "complete" else overall
            reasons += [r for r in (f"maybe_lost:{state}",) if r not in reasons]
    if placed and any(not owners or owners & hosts or 0 in hosts for owners in _volume_hosts(conn)):
        overall = "unknown" if overall == "complete" else overall
        reasons += [r for r in ("maybe_lost:blocked",) if r not in reasons]
    return Coverage(tuple(made), overall, tuple(reasons), unclassified)


def _volume_hosts(conn: sqlite3.Connection) -> list[set[int]]:
    """For each volume that holds data and was not read: the hosts of the streams of its image (the files of
    its other partitions), none when no stream of the image names one."""
    out = []
    for root, lineage in conn.execute(
            "SELECT s.root_id, s.lineage FROM streams s JOIN evidence_roots r ON r.root_id = s.root_id "
            "WHERE s.sealed = 0 AND s.origin = 'original' AND r.source_class = 'collection' AND s.state = 'blocked' "
            f"AND s.state_reason IN ({','.join('?' * len(DATA_VOLUMES))})", DATA_VOLUMES).fetchall():
        image = lineage.rpartition("!")[0]
        # every member of the image: its lineage is the image's, a "!" and the path ('"' is the character after "!")
        out.append({host for (host,) in conn.execute(
            "SELECT DISTINCT host_id FROM streams WHERE root_id = ? AND lineage > ? AND lineage < ? AND host_id <> 0",
            (root, image + "!", image + '"'))} if image else set())
    return out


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


# The gaps of one unit that come from the order of its records (no event marks one) are listed as this
# many stretches at most. A log cut out of a busy one has tens of thousands of them.
STRETCHES = 20
SEQUENCE = ("record_id_jump", "time_jump")


def _stretches(members: list[Gap], most: int) -> list[Gap]:
    """``members`` (the gaps of one kind of one unit, by time) as ``most`` gaps at most: the ones nearest
    in time are said as one, from the first's start to the last's end, with how many they are (``jumps``)
    and how many records they miss together. The widest quiet stretches between them are where they part."""
    timed = [g for g in members if g.start_us is not None and g.end_us is not None]
    loose = [g for g in members if g.start_us is None or g.end_us is None]
    groups: list[list[Gap]] = [loose] if loose else []
    room = max(1, most - len(groups))
    if timed:
        timed.sort(key=lambda g: (g.start_us, g.end_us))
        reach, apart = timed[0].end_us, []
        for at, gap in enumerate(timed[1:], 1):
            apart.append((gap.start_us - reach, -at))           # the wider first; of equals the earlier
            reach = max(reach, gap.end_us)
        cuts = sorted(-at for _, at in sorted(apart, reverse=True)[:room - 1])
        groups += [timed[low:high] for low, high in zip([0, *cuts], [*cuts, len(timed)])]
    out = []
    for group in groups:
        if len(group) == 1:
            out.append(group[0])
            continue
        head = group[0]
        details = [g.detail if isinstance(g.detail, dict) else {} for g in group]
        detail: dict[str, Any] = {"jumps": len(group)}
        if all(isinstance(d.get("missing"), int) for d in details):
            detail["missing"] = sum(d["missing"] for d in details)
        for name, source in (("after", details[0]), ("before", details[-1])):
            if name in source:
                detail[name] = source[name]
        starts = [g.start_us for g in group if g.start_us is not None]
        ends = [g.end_us for g in group if g.end_us is not None]
        whole = len(starts) == len(group) and len(ends) == len(group)
        # it points at the record its first jump was seen at: where a person starts to look
        out.append(Gap(head.host, head.artifact, head.channel, head.scope, head.coverage_basis, head.kind,
                       min(starts) if whole else None, max(ends) if whole else None, head.evidence, detail))
    return out


def gaps_recorded(conn: sqlite3.Connection, flt: Filter | None = None) -> int:
    """How many gaps ``gaps`` stands for: the rows of ``unit_gaps`` of the units ``flt`` touches that meet
    its window, each one counted."""
    flt = flt or Filter()
    where, args = _where(flt)
    window, bounds = _window(flt)
    return conn.execute("SELECT count(*) FROM unit_gaps g JOIN log_units u ON u.unit_id = g.unit_id "
                        f"JOIN hosts h ON h.host_id = u.host_id WHERE {where} AND {window}", (*args, *bounds)).fetchone()[0]


def gaps(conn: sqlite3.Connection, flt: Filter | None = None, *, stretches: int | None = STRETCHES) -> tuple[Gap, ...]:
    """The gaps of the units ``flt`` touches (9.1), those that meet its window, by when they begin.

    The jumps of one unit (``SEQUENCE``) are listed as ``stretches`` gaps at most (``_stretches``); None
    lists every one. A cleared log or a stopped service is always a gap of its own. This is what is listed
    for a person and for the AI: the judgment of an absence reads ``unit_gaps`` itself."""
    from casestrata.core import ids
    from casestrata.core.connect import reading
    flt = flt or Filter()
    where, args = _where(flt)
    window, bounds = _window(flt)
    found: list[tuple[int, Gap]] = []
    runs: dict[tuple[int, str], list[tuple[int, Gap]]] = defaultdict(list)
    with reading(conn):
        rows = conn.execute(
            "SELECT g.gap_id, g.unit_id, h.name, u.artifact, u.channel, u.scope, u.coverage_basis, g.kind, g.start_us, "
            "g.end_us, e.event_uid, g.detail FROM unit_gaps g JOIN log_units u ON u.unit_id = g.unit_id "
            "JOIN hosts h ON h.host_id = u.host_id LEFT JOIN events e ON e.event_id = g.evidence_event_id "
            f"WHERE {where} AND {window} ORDER BY g.start_us, g.gap_id", (*args, *bounds)).fetchall()
        restarts: dict[int, bytes] = {}
        for gap_id, unit, *_, kind, start, _end, _uid, detail in rows:
            if kind != "logging_stopped" or start is None or not detail or '"1100"' not in detail:
                continue
            if (json.loads(detail) or {}).get("event_code") != "1100":
                continue
            # Windows starting up in the unit soon after makes it a restart. The unit is the gap's own, as
            # ``measure`` asks it: asked through the event the gap names, a stop that names none was never
            # a restart here while the measure said it was.
            after = conn.execute(
                "SELECT e.event_uid FROM events e WHERE e.unit_id = ? AND e.event_code = '4608' AND e.ts_us > ? "
                "AND e.ts_us <= ? ORDER BY e.ts_us LIMIT 1", (unit, start, start + RESTART_US)).fetchone()
            if after is not None:
                restarts[gap_id] = after[0]
    for gap_id, unit, host, artifact, channel, scope, basis, kind, start, end, event_uid, detail in rows:
        detail = json.loads(detail) if detail else None
        if gap_id in restarts:
            detail = {**detail, "restart": ids.format_cite("ev", restarts[gap_id])}
        gap = Gap(host, artifact, channel, scope, basis, kind, start, end,
                  ids.format_cite("ev", event_uid) if event_uid else None, detail)
        if stretches is not None and kind in SEQUENCE:
            runs[(unit, kind)].append((gap_id, gap))
        else:
            found.append((gap_id, gap))
    for members in runs.values():
        if len(members) <= stretches:
            found += members
            continue
        # a stretch stands where its first jump stood
        made = _stretches([gap for _, gap in members], stretches)
        first = {id(gap): gap_id for gap_id, gap in members}
        low = min(gap_id for gap_id, _ in members)
        found += [(first.get(id(gap), low), gap) for gap in made]
    found.sort(key=lambda item: (item[1].start_us is not None, item[1].start_us or 0, item[0]))
    return tuple(gap for _, gap in found)
