"""Absence and the collection requests it leads to (docs/spec/05_DESIGN_SPEC.md 9.3 to 9.6).

``evaluate`` judges one template with its parameters against the evidence:

    present       the predicate matched in the window (in any unit, derived ones too: an export
                  drops events, it does not make them up)
    absent        all six conditions hold and nothing matched in the widened window
    unverifiable  anything else, with the conditions that failed as structured reasons

The six conditions (9.3), over the observed units of the host for the template's artifact and channel:

    a  such a unit exists and its events span the widened window       not_collected, log_not_retained,
                                                                         derived_source
    b  no gap of it meets the widened window                            log_gap, log_cleared
    c  its streams are whole, nothing in the case is unread, nothing
       of its kind failed on its host or on no known host, and what      incomplete_ingest, parser_gap,
       the template needs (its baseline artifact table entry) was        not_interpreted, untyped,
       interpreted where it was collected: typed records of it came      no_records
       out (6.1.2)
    d  the event was being recorded (logged_by_default, or one of the
       template's logging_evidence holds)                               event_not_logged
    e  the times near the window are exact or derived                   ambiguous_time
    f  the predicate was evaluated over all of it                       scan_incomplete

The window is widened by the policy's clock skew and the largest time uncertainty of the unit's events
near it. A match in the widening but not in the window is no "present", and no "absent" either.

``check_expected`` runs the check of one expectation of the analysis database and adds the result to
``inv_expectation_runs`` (results only grow: a recheck leaves the earlier one). An expectation with a
free predicate instead of a template can only come out ``present`` or ``unverifiable`` (the schema's
trigger refuses anything else).

Rechecking after new evidence is never automatic (docs/decisions/002): ``recheck_candidates`` says
which expectations' units changed since their latest result, and a person or the AI asks again.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from bisect import bisect_left
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from itertools import product
from typing import Any

from casestrata.core import coverage, ids
from casestrata.core import scope as scope_mod
from casestrata.core import policy as policy_mod
from casestrata.core.connect import immediate, reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.parsers import path_of
from casestrata.core.parsers.collector_logs import kape_lineage
from casestrata.core.query import VALUES_MAX, AnalysisResult, Filter, ScanReport, UnitCoverage
from casestrata.core.store import query as store_query

COUNT_BUDGET_S = 5.0
LOST = {"lost:failed": "incomplete_ingest", "lost:blocked": "incomplete_ingest", "lost:parser_missing": "parser_gap",
        "maybe_lost:failed": "incomplete_ingest", "maybe_lost:blocked": "incomplete_ingest",
        "maybe_lost:parser_missing": "parser_gap"}


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Verdict:
    result: str                          # present | absent | unverifiable
    reasons: tuple[Mapping[str, Any], ...]
    hits_total: int
    scan_complete: bool
    coverage_basis: str                  # of the units the result rests on
    coverage: tuple[UnitCoverage, ...]
    signature: str                       # of those units as they were (recheck_candidates)
    window: tuple[int, int]
    widened: tuple[int, int]
    predicate: Mapping[str, Any]         # the filter actually evaluated (9.4: shown, not described)
    template_id: str | None
    policy_hash: str
    policy_origin: str
    generation: int


@dataclass(frozen=True)
class ExpectationRun:
    run_id: int
    expectation_uid: str
    verdict: Verdict


def _reason(code: str, *, host: str = "", artifact: str = "", channel: str = "", scope: str = "",
            from_us: int | None = None, to_us: int | None = None, ref: str | None = None,
            **extra: Any) -> dict[str, Any]:
    out = {"code": code, "cond": policy_mod.REASONS[code], "host": host, "artifact": artifact, "channel": channel,
           "scope": scope, "from_us": from_us, "to_us": to_us}
    if ref:
        out["ref"] = ref
    out.update(extra)
    return out


def _unseen_code(status: str | None) -> str:
    """The reason an entry the template is judged through gives when it was not made into typed records
    (condition c, 6.1.2): read but untyped and read with none of it in the file ask different things of
    people than a format no parser read."""
    return status if status in ("untyped", "no_records") else "not_interpreted"


def _param(name: str, kind: str, value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)) or not str(value) or len(str(value)) > 1000:
        raise _invalid(f"매개변수 {name}({kind})는 텍스트입니다", param=name)
    return str(value)


def _bind(template: policy_mod.Template, params: Mapping[str, Any]) -> tuple[str, int, int, dict[str, Any]]:
    """host, window and the filter fields of a template's predicate with ``params`` put in."""
    if not isinstance(params, Mapping):
        raise _invalid("params는 객체입니다")
    allowed = {name for name in template.params if name != "window"} | {"from_us", "to_us", "window"}
    unknown = sorted(set(params) - allowed)
    if unknown:
        raise _invalid("모르는 매개변수입니다", params=unknown[:10], template=template.id, allowed=sorted(allowed))
    host = _param("host", "host", params.get("host"))
    low, high = params.get("from_us"), params.get("to_us")
    window = params.get("window")
    if window is not None:   # the template's window (time_range): {from_us, to_us} or [from_us, to_us]
        if low is not None or high is not None:
            raise _invalid("기간은 window나 from_us·to_us 중 하나로 줍니다", template=template.id)
        if isinstance(window, Mapping) and set(window) == {"from_us", "to_us"}:
            low, high = window["from_us"], window["to_us"]
        elif isinstance(window, (list, tuple)) and len(window) == 2:
            low, high = window
        else:
            raise _invalid("window는 {from_us, to_us}나 [from_us, to_us]입니다", template=template.id)
    if any(isinstance(v, bool) or not isinstance(v, int) for v in (low, high)) or low >= high:
        raise _invalid("기간은 마이크로초로 from_us가 to_us보다 앞입니다", template=template.id)
    fields: dict[str, Any] = {}
    for name, value in template.predicate.items():
        target = policy_mod.PREDICATE_FIELDS[name]
        if isinstance(value, str):  # a parameter
            pname = value[1:]
            kind = template.params[pname]
            given = params.get(pname)
            if given is None:
                if not kind.endswith("?"):
                    raise _invalid(f"매개변수 {pname}이(가) 필요합니다", template=template.id)
                continue
            value = _param(pname, kind, given)
            # a program named without its extension is the program (sdclt is sdclt.exe)
            fields[target] = [value, value + ".exe"] if target == "processes" and "." not in value else [value]
        else:
            fields[target] = list(value)
    return host, low, high, fields


def _units(conn: sqlite3.Connection, host: str, artifact: str, channels: tuple[str, ...]) -> list[tuple]:
    where, args = "h.name = ? COLLATE NOCASE AND u.artifact = ?", [host, artifact]
    if channels:
        where += f" AND u.channel IN ({','.join('?' * len(channels))})"
        args += list(channels)
    return conn.execute("SELECT u.unit_id, u.coverage_basis, u.first_us, u.last_us, u.channel, u.scope FROM log_units u "
                        f"JOIN hosts h ON h.host_id = u.host_id WHERE {where} ORDER BY u.unit_id", args).fetchall()


def judged_units(conn: sqlite3.Connection, template_id: str | None, params: Mapping[str, Any],
                 predicate: Mapping[str, Any] | None, policy: policy_mod.Policy | None = None) -> list[int]:
    """The log units a check of this expectation looks at now: those of its template's artifact and
    channels on its host, or of a free predicate that names one host and one artifact. An approval of
    the expectation rests on them (``digest.digest_input``): a result of "none there" cites nothing,
    and without them more of the very log it was judged on would leave the approval as it was."""
    policy = policy or policy_mod.builtin()
    if template_id is not None:
        template = policy.templates.get(template_id)
        host = params.get("host")
        if template is None or not isinstance(host, str):
            return []
        return [u[0] for u in _units(conn, host, template.artifact, template.channels)]
    try:
        flt = Filter.of(dict(predicate or {}))
    except CaseStrataError:
        return []
    if len(flt.hosts) != 1 or len(flt.artifacts) != 1:
        return []
    return [u[0] for u in _units(conn, flt.hosts[0], flt.artifacts[0], tuple(flt.channels))]


def _unread(conn: sqlite3.Connection) -> list[tuple]:
    return conn.execute(
        "SELECT s.stream_uid, s.state, s.lineage FROM streams s JOIN evidence_roots r ON r.root_id = s.root_id "
        f"WHERE s.sealed = 0 AND s.origin = 'original' AND r.source_class = 'collection' AND s.state IN "
        f"({','.join('?' * len(coverage.UNREAD))}) ORDER BY s.stream_id LIMIT 5", coverage.UNREAD).fetchall()


def unread_streams(conn: sqlite3.Connection) -> int:
    """The streams of the case not read yet: a part of every signature."""
    return conn.execute(
        f"SELECT count(*) FROM streams WHERE sealed = 0 AND state IN ({','.join('?' * len(coverage.UNREAD))})",
        coverage.UNREAD).fetchone()[0]


def signature(conn: sqlite3.Connection, host: str, artifact: str, channels: tuple[str, ...], *,
              cover: coverage.Coverage | None = None, unread: int | None = None) -> str:
    """What a result rests on, so that a later look can tell whether it may have changed: the units
    of (host, artifact, channel) with their streams, warnings and gaps, and what is unread in the case.

    ``cover``: a measure of the whole case without a window, when the caller has one: its units of this
    host, artifact and channels are what a measure of them alone gives, and nothing is measured again.
    (The measure a judgment makes is of its window, and names the gaps within it: it is another measure,
    and a signature made of it would change with the window asked about.) ``unread``: what
    ``unread_streams`` gives, when the caller makes many signatures of one state of the case."""
    if cover is None:
        units = coverage.measure(conn, Filter.of({"hosts": [host], "artifacts": [artifact],
                                                  "channels": list(channels)})).units
    else:
        named = {str(host).lower()}
        units = tuple(u for u in cover.units if u.host.lower() in named and u.artifact == artifact
                      and (not channels or u.channel in channels))
    body = [[u.host.lower(), u.artifact, u.channel, u.scope, u.coverage_basis, u.first_us, u.last_us, u.event_count,
             sorted(u.streams.items()), sorted(u.warnings.items()), list(u.gaps)] for u in units]
    if unread is None:
        unread = unread_streams(conn)
    raw = json.dumps({"units": body, "unread": unread}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def evaluate(conn: sqlite3.Connection, template_id: str, params: Mapping[str, Any],
             policy: policy_mod.Policy | None = None) -> Verdict:
    """Judge one template against the evidence ``conn`` (read only), in one read transaction."""
    policy = policy or policy_mod.builtin()
    template = policy.templates.get(template_id)
    if template is None:
        raise _invalid("그런 템플릿이 없습니다", template=template_id)
    host, low, high, fields = _bind(template, params)
    base = {"hosts": [host], "artifacts": [template.artifact], "channels": list(template.channels)}
    with reading(conn):
        now = store_query.generation(conn)
        units = _units(conn, host, template.artifact, template.channels)
        observed = [u for u in units if u[1] == "observed"]
        derived = [u for u in units if u[1] != "observed"]
        obs_ids = [u[0] for u in observed]
        marks = ",".join("?" * len(obs_ids))
        skew = policy.clock_skew_us
        unc = 0
        if obs_ids:
            unc = conn.execute(f"SELECT coalesce(max(ts_unc_us), 0) FROM events WHERE unit_id IN ({marks}) "
                               "AND ts_us >= ? AND ts_us < ?", (*obs_ids, low - skew, high + skew)).fetchone()[0]
        wide = (low - skew - unc, high + skew + unc)
        cover = coverage.measure(conn, Filter.of({**base, "from_us": wide[0], "to_us": wide[1]}))
        reasons: list[dict[str, Any]] = []
        unit_of = {(u.channel, u.scope): u for u in cover.units}
        # What the template is judged through: collected but not made into events is no "not there"
        held = scope_mod.state(conn, template.needs, host) if template.needs else None
        unseen = held in scope_mod.NOT_INTERPRETED

        # a: an observed unit whose events span the widened window
        if not observed:
            if derived:
                for unit_id, basis, first, last, channel, scope in derived:
                    shown = unit_of.get((channel, scope))
                    declared = list(shown.declared) if shown else []
                    # the count within what was declared (9.5), or within the window when nothing was;
                    # a count that did not finish is said as unknown, never as 0
                    spans = [(d["window_from_us"], d["window_to_us"]) for d in declared
                             if d.get("window_from_us") is not None and d.get("window_to_us") is not None] or \
                        [(low, high)]
                    hits: int | None = 0
                    for start, end in spans:
                        counted = store_query.count_events(conn, {**base, "channels": [channel], **fields,
                                                                  "from_us": start, "to_us": max(end, start + 1)},
                                                           budget=COUNT_BUDGET_S)
                        hits = None if hits is None or not counted.scan_complete else hits + (counted.total or 0)
                    reasons.append(_reason("derived_source", host=host, artifact=template.artifact, channel=channel,
                                           scope=scope, from_us=low, to_us=high, declared=declared, hits=hits,
                                           hits_within="declared" if declared and spans[0] != (low, high)
                                           else "window"))
            elif unseen:
                reasons.append(_reason(_unseen_code(held), host=host, artifact=template.artifact, from_us=low,
                                       to_us=high, entry=template.needs, status=held))
            elif held in ("pending", "lost"):
                reasons.append(_reason("incomplete_ingest", host=host, artifact=template.artifact, from_us=low,
                                       to_us=high, entry=template.needs, why=held))
            else:
                reasons.append(_reason("not_collected", host=host, artifact=template.artifact,
                                       channel=",".join(template.channels), from_us=low, to_us=high))
        else:
            names = dict(artifact=template.artifact, channel=",".join(sorted({u[4] for u in observed})))
            # Each channel on its own: the event could be in any of them, so every one must span the
            # window (two regions that each cover half of it cover none of it). Scopes of one channel
            # (live, a shadow copy) add up.
            by_channel: dict[str, list[tuple]] = {}
            for unit in observed:
                by_channel.setdefault(unit[4], []).append(unit)
            # A channel the template names and nothing observed holds: the event could have been
            # there, so what the other channels say is not the whole answer.
            for channel in template.channels:
                if channel not in by_channel:
                    reasons.append(_reason("not_collected", host=host, artifact=template.artifact, channel=channel,
                                           from_us=wide[0], to_us=wide[1], why="channel_not_collected"))
            for channel, units in sorted(by_channel.items()):
                # The spans of its scopes, joined where they meet. Two that leave a hole between them
                # do not cover the hole: the earliest start and the latest end say nothing of it.
                runs: list[list[int]] = []
                for first, last in sorted((u[2], u[3]) for u in units if u[2] is not None and u[3] is not None):
                    if runs and first <= runs[-1][1]:
                        runs[-1][1] = max(runs[-1][1], last)
                    else:
                        runs.append([first, last])
                if not runs:
                    reasons.append(_reason("log_not_retained", host=host, artifact=template.artifact, channel=channel,
                                           from_us=wide[0], to_us=wide[1]))
                    reasons.append(_reason("not_collected", host=host, artifact=template.artifact, channel=channel,
                                           from_us=wide[0], to_us=wide[1]))
                    continue
                holding = next((run for run in runs if run[0] <= wide[0] <= run[1]), None)
                if holding is not None:
                    if holding[1] < wide[1]:
                        reasons.append(_reason("not_collected", host=host, artifact=template.artifact, channel=channel,
                                               from_us=holding[1], to_us=wide[1]))
                    continue
                later = [run for run in runs if run[0] > wide[0]]
                if later:
                    reasons.append(_reason("log_not_retained", host=host, artifact=template.artifact, channel=channel,
                                           from_us=wide[0], to_us=later[0][0]))
                if runs[-1][1] < wide[1]:
                    reasons.append(_reason("not_collected", host=host, artifact=template.artifact, channel=channel,
                                           from_us=runs[-1][1], to_us=wide[1]))

            # b: gaps
            # Those that meet the window. A log that was cleared, a service that stopped, a part of a file
            # that was lost: each is a reason of its own. The jumps of a unit cut out of a busy log are tens
            # of thousands: the database counts them, and they are one reason for a kind (how many, from
            # the first to the last, and the record the first was seen at). As it was every one was a
            # reason, kept in the result, the database, the answer of the tool and the report (patch 3-1).
            meets, bounds = coverage._window(Filter(from_us=wide[0], to_us=wide[1]))
            sequence = ",".join("?" * len(coverage.SEQUENCE))
            gaps: list[tuple] = [(*row, 1) for row in conn.execute(
                "SELECT g.gap_id, g.kind, g.start_us, g.end_us, u.channel, u.scope, e.event_uid FROM unit_gaps g "
                "JOIN log_units u ON u.unit_id = g.unit_id LEFT JOIN events e ON e.event_id = g.evidence_event_id "
                f"WHERE g.unit_id IN ({marks}) AND g.kind NOT IN ({sequence}) AND {meets}",
                (*obs_ids, *coverage.SEQUENCE, *bounds))]
            for first, kind, start, end, channel, scope, count in conn.execute(
                    "SELECT min(g.gap_id), g.kind, CASE WHEN count(g.start_us) = count(*) THEN min(g.start_us) END, "
                    "CASE WHEN count(g.end_us) = count(*) THEN max(g.end_us) END, u.channel, u.scope, count(*) "
                    "FROM unit_gaps g JOIN log_units u ON u.unit_id = g.unit_id "
                    f"WHERE g.unit_id IN ({marks}) AND g.kind IN ({sequence}) AND {meets} GROUP BY g.unit_id, g.kind",
                    (*obs_ids, *coverage.SEQUENCE, *bounds)).fetchall():
                seen_at = conn.execute("SELECT e.event_uid FROM unit_gaps g JOIN events e ON e.event_id = g.evidence_event_id "
                                       "WHERE g.gap_id = ?", (first,)).fetchone()
                gaps.append((first, kind, start, end, channel, scope, seen_at[0] if seen_at else None, count))
            for _, kind, start, end, channel, scope, event_uid, count in sorted(gaps, key=lambda gap: gap[0]):
                reasons.append(_reason("log_cleared" if kind == "log_cleared" else "log_gap", host=host,
                                       artifact=template.artifact, channel=channel, scope=scope, from_us=start,
                                       to_us=end, ref=ids.format_cite("ev", event_uid) if event_uid else None,
                                       gap=kind, **({"jumps": count} if count > 1 else {})))

            # c: whole streams, nothing unread, nothing of the kind lost
            for unit in cover.units:
                if unit.coverage_basis != "observed":
                    continue
                for why in unit.reasons:
                    code = LOST.get(why) or ("incomplete_ingest" if why in ("partial_stream", "degraded_warning")
                                             else None)
                    if code:
                        reasons.append(_reason(code, host=host, artifact=unit.artifact, channel=unit.channel,
                                               scope=unit.scope, from_us=low, to_us=high, why=why))
            for stream_uid, state, lineage in _unread(conn):
                reasons.append(_reason("incomplete_ingest", host=host, artifact=template.artifact, from_us=low,
                                       to_us=high, ref=ids.format_cite("st", stream_uid) if stream_uid else None,
                                       why=f"unread:{state}", lineage=lineage))
            if unseen:
                reasons.append(_reason(_unseen_code(held), host=host, artifact=template.artifact, from_us=low,
                                       to_us=high, entry=template.needs, status=held))
            elif template.needs and held is None:
                # The unit is the artifact's (all browser databases, all of a hive kind, all syslog), the entry the
                # template is judged through is one file of it: Cookies over the window says nothing of History.
                reasons.append(_reason("not_collected", host=host, artifact=template.artifact, from_us=low,
                                       to_us=high, entry=template.needs, why="entry_not_collected"))

            # d: was it being recorded
            if not template.logged_by_default:
                held = False
                for item in template.logging_evidence:
                    code = item.get("same_unit_event_code")
                    if code is not None:
                        # no further than the records it takes to say so (every one before the window was counted)
                        need = max(1, int(item.get("min_count", 1)))
                        n = conn.execute(
                            f"SELECT count(*) FROM (SELECT 1 FROM events WHERE unit_id IN ({marks}) AND event_code = ? "
                            "AND ts_us IS NOT NULL AND ts_us < ? LIMIT ?)", (*obs_ids, str(code), wide[1], need)
                        ).fetchone()[0]
                        held = held or n >= need
                if not held:
                    reasons.append(_reason("event_not_logged", host=host, **names, from_us=low, to_us=high,
                                           template=template.id))

            # e: times near the window
            # Is there a row of these units without a UTC time, or one within the window whose time is not
            # exact: two looks, each through the index of a unit in time order, each stopping at the first.
            # (Asked as one condition, "without a time or vague within the window", no index answered it and
            # every row of the unit was read to count them. Patch 3-1.)
            untimed, vague = conn.execute(
                f"SELECT EXISTS (SELECT 1 FROM events WHERE unit_id IN ({marks}) AND ts_us IS NULL LIMIT 1), "
                f"EXISTS (SELECT 1 FROM events WHERE unit_id IN ({marks}) AND ts_us >= ? AND ts_us < ? "
                "AND tz_conf NOT IN ('exact', 'derived') LIMIT 1)", (*obs_ids, *obs_ids, *wide)).fetchone()
            if untimed or vague:
                reasons.append(_reason("ambiguous_time", host=host, **names, from_us=wide[0], to_us=wide[1],
                                       untimed=bool(untimed), vague_in_window=bool(vague)))

        # f: the predicate over all of it
        strict = store_query.count_events(conn, {**base, **fields, "from_us": low, "to_us": high},
                                          budget=COUNT_BUDGET_S)
        strict_observed = store_query.count_events(conn, {**base, **fields, "from_us": low, "to_us": high,
                                                          "origins": ["original"]}, budget=COUNT_BUDGET_S)
        near = store_query.count_events(conn, {**base, **fields, "from_us": wide[0], "to_us": wide[1],
                                               "origins": ["original"]}, budget=COUNT_BUDGET_S)
        complete = strict.scan_complete and near.scan_complete and strict_observed.scan_complete
        sig = signature(conn, host, template.artifact, template.channels)

    hits = strict.total or 0
    if hits > 0:
        result = "present"
        basis = "observed" if (strict_observed.total or 0) > 0 else (
            "declared" if any(u[1] == "declared" for u in derived) else "none")
        reasons = []
    else:
        if not complete:
            reasons.append(_reason("scan_incomplete", host=host, artifact=template.artifact, from_us=wide[0],
                                   to_us=wide[1]))
        elif (near.total or 0) > 0:
            reasons.append(_reason("ambiguous_time", host=host, artifact=template.artifact, from_us=wide[0],
                                   to_us=wide[1], near_window=near.total))
        result = "unverifiable" if reasons else "absent"
        basis = "observed" if observed else ("declared" if any(u[1] == "declared" for u in derived) else "none")
    predicate = Filter.of({**base, **fields, "from_us": low, "to_us": high}).canonical()
    return Verdict(result, tuple(reasons), hits, complete, basis, cover.units, sig, (low, high), wide, predicate,
                   template.id, policy.policy_hash.hex(), policy.origin, now)


@dataclass(frozen=True)
class Ground:
    """What the evidence of one machine can say of a template whatever the window asked about
    (``ground``). ``certain``: the reasons a judgment of any window there would give, so that none of
    them can be ``absent``. ``spans``: for each channel its observed units hold, the stretches of time
    they hold records of, joined where they meet."""
    template_id: str
    host: str
    certain: tuple[str, ...]
    spans: Mapping[str, tuple[tuple[int, int], ...]]
    skew_us: int

    def may_be_absent(self, low: int, high: int) -> bool:
        """Whether a judgment of ``[low, high)`` could be ``absent``. False is certain: a reason holds
        for every window, or the window, widened by the clock skew alone, is not inside one stretch of a
        channel (widened further by the uncertainty of the times it is still not). True is not: the
        gaps, the lost streams and the times near the window are what ``evaluate`` looks at."""
        if self.certain:
            return False
        wide = (low - self.skew_us, high + self.skew_us)
        return all(any(start <= wide[0] and wide[1] <= end for start, end in spans) for spans in self.spans.values())


def ground(conn: sqlite3.Connection, template_id: str, host: str,
           policy: policy_mod.Policy | None = None) -> Ground:
    """What ``evaluate`` finds of a template on a machine before it looks at a window: is the log there
    as it was collected, was the event being recorded, is anything of the case unread, are there records
    without a time. For an analysis that has many moments of one machine to judge (every run a Prefetch
    file gives): asked once for the machine, it says which of them a full judgment is worth making for.
    Each test is the one ``evaluate`` makes, with the window left out where that can only add reasons."""
    policy = policy or policy_mod.builtin()
    template = policy.templates.get(template_id)
    if template is None:
        raise _invalid("그런 템플릿이 없습니다", template=template_id)
    certain: list[str] = []
    spans: dict[str, tuple[tuple[int, int], ...]] = {}
    with reading(conn):
        observed = [u for u in _units(conn, host, template.artifact, template.channels) if u[1] == "observed"]
        if not observed:     # an export, an entry not made into events, nothing collected: each is a reason
            return Ground(template.id, host, ("not_observed",), {}, policy.clock_skew_us)
        obs_ids = [u[0] for u in observed]
        marks = ",".join("?" * len(obs_ids))
        by_channel: dict[str, list[tuple]] = {}
        for unit in observed:
            by_channel.setdefault(unit[4], []).append(unit)
        if any(channel not in by_channel for channel in template.channels):
            certain.append("not_collected")
        for channel, units in sorted(by_channel.items()):
            runs: list[list[int]] = []
            for first, last in sorted((u[2], u[3]) for u in units if u[2] is not None and u[3] is not None):
                if runs and first <= runs[-1][1]:
                    runs[-1][1] = max(runs[-1][1], last)
                else:
                    runs.append([first, last])
            spans[channel] = tuple((first, last) for first, last in runs)
            if not runs:
                certain.append("log_not_retained")
        if _unread(conn):
            certain.append("incomplete_ingest")
        if template.needs:
            held = scope_mod.state(conn, template.needs, host)
            if held in scope_mod.NOT_INTERPRETED:
                certain.append(_unseen_code(held))
            elif held is None:
                certain.append("not_collected")
        if not template.logged_by_default:
            recorded = False
            for item in template.logging_evidence:
                code = item.get("same_unit_event_code")
                if code is not None:      # at any time at all: before a window there are no more of them than this
                    need = max(1, int(item.get("min_count", 1)))
                    n = conn.execute(
                        f"SELECT count(*) FROM (SELECT 1 FROM events WHERE unit_id IN ({marks}) AND event_code = ? "
                        "AND ts_us IS NOT NULL LIMIT ?)", (*obs_ids, str(code), need)).fetchone()[0]
                    recorded = recorded or n >= need
            if not recorded:
                certain.append("event_not_logged")
        if conn.execute(f"SELECT EXISTS (SELECT 1 FROM events WHERE unit_id IN ({marks}) AND ts_us IS NULL LIMIT 1)",
                        obs_ids).fetchone()[0]:
            certain.append("ambiguous_time")
    return Ground(template.id, host, tuple(dict.fromkeys(certain)), spans, policy.clock_skew_us)


def _plain(text: Any) -> str:
    """As the database compares names without regard to case (NOCASE): the ASCII letters lowered."""
    return str(text).encode("utf-8").lower().decode("utf-8")


def recorded(conn: sqlite3.Connection, template_id: str, asked: Sequence[Mapping[str, Any]], *,
             policy: policy_mod.Policy | None = None, budget: float = COUNT_BUDGET_S) -> list[bool | None]:
    """For each set of parameters of ``asked`` (a host, a window, what the template's predicate takes):
    whether the template's record is in that window, which is what makes a judgment ``present``. True
    or False as ``evaluate`` would find it, or None where the reading stopped before it could tell.

    The records are read once for all of them: the times of every record of the template that has any
    of the values asked for, on any of the hosts, between the first window and the last. A count for
    each window was a statement for each."""
    policy = policy or policy_mod.builtin()
    template = policy.templates.get(template_id)
    if template is None:
        raise _invalid("그런 템플릿이 없습니다", template=template_id)
    bound = [_bind(template, params) for params in asked]
    if not bound:
        return []
    # The fields that tell one of them from another: those that are not the same in all, which is those
    # that are not everywhere what the first has. One pass: each compared with every other was the square
    # of their number, in a loop no time budget stops.
    first = bound[0][3]
    varying = sorted({name for _, _, _, fields in bound for name in (*fields, *first)
                      if fields.get(name) != first.get(name)})
    keys = {"processes": "process_name", "actors": "actor_account", "targets": "target_account",
            "src_ips": "src_ip", "dst_ips": "dst_ip", "event_codes": "event_code"}
    if any(name not in keys for name in varying) or any(name not in fields for name in varying
                                                         for _, _, _, fields in bound):
        return [None] * len(bound)                      # nothing to tell the records of one from another's by
    fixed = {name: values for name, values in bound[0][3].items() if name not in varying}

    def same(name: str, value: Any) -> str:             # as the filter compares that field
        return _plain(value) if name in ("hosts", "processes", "actors", "targets") else str(value)
    hosts = sorted({_plain(host) for host, _, _, _ in bound})
    values = {name: sorted({same(name, v) for _, _, _, fields in bound for v in fields[name]}) for name in varying}
    low, high = min(b[1] for b in bound), max(b[2] for b in bound)
    by = ["host", *(keys[name] for name in varying)]
    seen: dict[tuple, list[int]] = {}
    whole = True
    deadline = time.monotonic() + budget

    def read(narrowed: dict[str, Any], names: list[str]) -> None:
        nonlocal whole
        if not names:
            found = store_query.times(conn, {**narrowed, "from_us": low, "to_us": high}, by,
                                      budget=max(0.0, deadline - time.monotonic()))
            whole = whole and found.scan.complete
            for stamp in found.items:
                key = (_plain(stamp.key[0] or ""), *(same(name, v) if v is not None else "" for name, v in
                                                     zip(varying, stamp.key[1:])))
                seen.setdefault(key, []).append(stamp.ts_us)
            return
        for start in range(0, len(values[names[0]]), VALUES_MAX):     # as many values as a filter takes
            read({**narrowed, names[0]: values[names[0]][start:start + VALUES_MAX]}, names[1:])
    for start in range(0, len(hosts), VALUES_MAX):
        read({"hosts": hosts[start:start + VALUES_MAX], "artifacts": [template.artifact],
              "channels": list(template.channels), **fixed}, list(varying))
    for stamps in seen.values():
        stamps.sort()
    out: list[bool | None] = []
    for host, start, end, fields in bound:
        hit = False
        for key in product([_plain(host)], *([same(name, v) for v in fields[name]] for name in varying)):
            stamps = seen.get(key)
            if stamps and bisect_left(stamps, start) < bisect_left(stamps, end):
                hit = True
                break
        out.append(True if hit else (False if whole else None))
    return out


def evaluate_free(conn: sqlite3.Connection, predicate: Mapping[str, Any], params: Mapping[str, Any],
                  policy: policy_mod.Policy | None = None) -> Verdict:
    """A free predicate (a filter of core/query, with the window of ``params`` when the predicate has
    none): ``present`` or ``unverifiable``, never ``absent`` (9.2)."""
    policy = policy or policy_mod.builtin()
    if not isinstance(predicate, Mapping):
        raise _invalid("자유 조건은 필터 객체입니다")
    merged = dict(predicate)
    for key in ("from_us", "to_us"):
        if key not in merged and isinstance(params, Mapping) and params.get(key) is not None:
            merged[key] = params[key]
    flt = Filter.of(merged)
    with reading(conn):
        now = store_query.generation(conn)
        counted = store_query.count_events(conn, flt, budget=COUNT_BUDGET_S)
        cover = coverage.measure(conn, flt)
        host = flt.hosts[0] if len(flt.hosts) == 1 else ""
        artifact = flt.artifacts[0] if len(flt.artifacts) == 1 else ""
        sig = signature(conn, host, artifact, flt.channels) if host and artifact else ""
    window = (flt.from_us if flt.from_us is not None else 0, flt.to_us if flt.to_us is not None else 0)
    if (counted.total or 0) > 0:
        result, reasons = "present", ()
    else:
        found = [_reason("free_predicate", host=host, artifact=artifact, from_us=flt.from_us, to_us=flt.to_us)]
        if not counted.scan_complete:
            found.append(_reason("scan_incomplete", host=host, artifact=artifact, from_us=flt.from_us, to_us=flt.to_us))
        result, reasons = "unverifiable", tuple(found)
    basis = "observed" if any(u.coverage_basis == "observed" for u in cover.units) else (
        "declared" if any(u.coverage_basis == "declared" for u in cover.units) else "none")
    return Verdict(result, reasons, counted.total or 0, counted.scan_complete, basis, cover.units, sig, window,
                   window, flt.canonical(), None, policy.policy_hash.hex(), policy.origin, now)


def check_expected(evidence: sqlite3.Connection, analysis: sqlite3.Connection, expectation_uid: str, *,
                   policy: policy_mod.Policy | None = None) -> ExpectationRun:
    """Check one expectation and add the result to ``inv_expectation_runs``."""
    row = analysis.execute("SELECT expectation_id, template_id, params_json, predicate_json FROM inv_expectations "
                           "WHERE expectation_uid = ?", (expectation_uid,)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 기대 증거가 없습니다", {"expectation_uid": expectation_uid})
    expectation_id, template_id, params_json, predicate_json = row
    params = json.loads(params_json)
    policy = policy or policy_mod.builtin()
    if template_id is not None:
        verdict = evaluate(evidence, template_id, params, policy)
    else:
        verdict = evaluate_free(evidence, json.loads(predicate_json), params, policy)
    body = {"units": [asdict(u) for u in verdict.coverage], "signature": verdict.signature,
            "window": list(verdict.window), "widened": list(verdict.widened), "predicate": verdict.predicate,
            "template_id": verdict.template_id}
    with immediate(analysis):
        run_id = analysis.execute(
            "INSERT INTO inv_expectation_runs (expectation_id, result, reasons_json, hits_total, scan_complete, "
            "coverage_basis, coverage_json, policy_hash, policy_origin, generation, checked_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (expectation_id, verdict.result, json.dumps(list(verdict.reasons), ensure_ascii=False),
             verdict.hits_total, int(verdict.scan_complete), verdict.coverage_basis,
             json.dumps(body, ensure_ascii=False, sort_keys=True), bytes.fromhex(verdict.policy_hash),
             verdict.policy_origin, verdict.generation, _now())).lastrowid
    return ExpectationRun(run_id, expectation_uid, verdict)


# --- what to look at again ------------------------------------------------------------------------

@dataclass(frozen=True)
class Recheck:
    expectation_uid: str
    hypothesis_uid: str
    last_result: str
    last_generation: int
    why: str                    # units_changed | never_checked


def _latest(analysis: sqlite3.Connection) -> list[tuple]:
    """The latest result of every expectation, with its reasons (they were asked for again, one statement
    for each expectation that could not be checked)."""
    return analysis.execute(
        "SELECT x.expectation_uid, h.hypothesis_uid, x.template_id, x.params_json, x.predicate_json, r.result, "
        "r.generation, r.coverage_json, r.reasons_json "
        "FROM inv_expectations x JOIN inv_hypotheses h ON h.hypothesis_id = x.hypothesis_id "
        "LEFT JOIN inv_expectation_runs r ON r.run_id = (SELECT max(run_id) FROM inv_expectation_runs "
        "WHERE expectation_id = x.expectation_id) ORDER BY x.expectation_id").fetchall()


def recheck_candidates(evidence: sqlite3.Connection, analysis: sqlite3.Connection, *,
                       policy: policy_mod.Policy | None = None) -> AnalysisResult[Recheck]:
    """The expectations whose units changed since their latest result, or that were never checked."""
    policy = policy or policy_mod.builtin()
    items = []
    rows = _latest(analysis)
    with reading(evidence):
        now = store_query.generation(evidence)
        cover = coverage.measure(evidence)
        unread = unread_streams(evidence)        # once: it was counted again for every expectation
        for uid, hypothesis, template_id, params_json, predicate_json, result, generation, body, _ in rows:
            if result is None:
                items.append(Recheck(uid, hypothesis, "", 0, "never_checked"))
                continue
            if generation == now:
                continue
            stored = json.loads(body).get("signature", "")
            params = json.loads(params_json)
            if template_id is not None and template_id in policy.templates:
                t = policy.templates[template_id]
                current = signature(evidence, str(params.get("host", "")), t.artifact, t.channels, cover=cover,
                                    unread=unread)
            else:
                flt = Filter.of(json.loads(predicate_json or "{}"))
                current = (signature(evidence, flt.hosts[0], flt.artifacts[0], flt.channels, cover=cover,
                                     unread=unread)
                           if len(flt.hosts) == 1 and len(flt.artifacts) == 1 else "")
            if not stored or current != stored:
                items.append(Recheck(uid, hypothesis, result, generation, "units_changed"))
    return AnalysisResult(tuple(items), ScanReport(len(rows), len(rows), True, False, "end"), cover.completeness,
                          cover.units, now, hashlib.sha256(b"recheck_candidates").hexdigest())


# --- what an export has that the original does not (9.5) ------------------------------------------

@dataclass(frozen=True)
class ExportOnly:
    cite: str              # the derived event
    host: str
    artifact: str
    channel: str
    record_id: int
    ts_us: int | None
    observed_range: tuple[int, int]   # the record numbers the original unit holds


def export_only(conn: sqlite3.Connection, *, hosts: Sequence[str] = (), from_us: int | None = None,
                to_us: int | None = None, budget: float | None = None,
                limit: int | None = None) -> AnalysisResult[ExportOnly]:
    """Events of an export or a tool's output whose record number falls inside the range the original
    log of the same (host, artifact, channel) holds, but which the original does not have. The original
    was read whole there, so a missing record there is a clue to deletion or tampering (9.5). The
    result of an expectation is not changed by it: it is ``present``; this is a candidate for a person.

    ``hosts`` and the time (``from_us <= ts_us < to_us``, of the export's event) narrow it in the
    database: asked for one machine it read the exports of every one and dropped the others' afterwards.
    It stops at ``limit`` candidates (``row_budget``) or at ``budget`` seconds (``time_budget``) and says
    so. The record number of a row is worked out once (it was read out of the attributes twice a row)."""
    items: list[ExportOnly] = []
    hosts = [str(host) for host in hosts]
    stopped = "end"
    deadline = time.monotonic() + budget if budget is not None else None
    # the number as a column of a subquery (its LIMIT keeps it from being folded into the outer statement)
    numbered = ("SELECT r.event_uid, r.rid, r.ts_us FROM (SELECT e.event_id, e.event_uid, e.ts_us, "
                "CAST(json_extract(e.attrs, '$.record_id') AS INTEGER) AS rid FROM events e WHERE e.unit_id = ? "
                "AND e.attrs IS NOT NULL AND {more} LIMIT -1) r WHERE r.rid IS NOT NULL{order}")
    window, bounds = [], []
    if from_us is not None:
        window.append("e.ts_us >= ?")
        bounds.append(int(from_us))
    if to_us is not None:
        window.append("e.ts_us < ?")
        bounds.append(int(to_us))

    def run(sql: str, args: Sequence[Any]) -> list[tuple]:
        if deadline is None:
            return conn.execute(sql, args).fetchall()
        with store_query._deadline(conn, deadline):
            return conn.execute(sql, args).fetchall()
    with reading(conn):
        now = store_query.generation(conn)
        seen = store_query.seen(conn)
        named = f"AND h.name COLLATE NOCASE IN ({','.join('?' * len(hosts))}) " if hosts else ""
        pairs = conn.execute(
            "SELECT d.unit_id, o.unit_id, h.name, d.artifact, d.channel FROM log_units d JOIN log_units o "
            "ON o.host_id = d.host_id AND o.artifact = d.artifact AND o.channel = d.channel "
            "AND o.coverage_basis = 'observed' JOIN hosts h ON h.host_id = d.host_id "
            f"WHERE d.coverage_basis <> 'observed' AND d.host_id <> 0 {named}ORDER BY d.unit_id", hosts).fetchall()
        considered = 0
        try:
            for derived_unit, observed_unit, host, artifact, channel in pairs:
                held = {rid for _, rid, _ in run(numbered.format(more=seen, order=""), (observed_unit,))}
                if not held:
                    continue
                low, high = min(held), max(held)
                for event_uid, rid, ts in run(numbered.format(more=" AND ".join([seen, *window]),
                                                              order=" ORDER BY r.event_id"), (derived_unit, *bounds)):
                    considered += 1
                    if low <= rid <= high and rid not in held:
                        if limit is not None and len(items) >= limit:
                            stopped = "row_budget"
                            break
                        items.append(ExportOnly(ids.format_cite("ev", event_uid), host, artifact, channel, rid, ts,
                                                (low, high)))
                if stopped != "end":
                    break
        except store_query._Stopped:
            stopped = "time_budget"
        cover = coverage.measure(conn)
    asked = {"hosts": sorted(h.lower() for h in hosts), "from_us": from_us, "to_us": to_us, "limit": limit}
    params = b"export_only" + (json.dumps(asked, sort_keys=True).encode() if any(v not in ([], None) for v in asked.values())
                               else b"")
    return AnalysisResult(tuple(items), ScanReport(considered, considered, stopped == "end", False, stopped),
                          cover.completeness, cover.units, now, hashlib.sha256(params).hexdigest())


# --- collection requests --------------------------------------------------------------------------

@dataclass(frozen=True)
class CollectionRequest:
    code: str
    action: str
    request: str
    host: str
    artifact: str
    channel: str
    scope: str
    from_us: int | None
    to_us: int | None
    refs: tuple[str, ...]               # the first ``LISTED`` of them
    paths: tuple[str, ...]              # the files concerned, as their lineage: the first ``LISTED``
    hypotheses: tuple[str, ...]         # what waits for it
    expectations: tuple[str, ...]
    sources: tuple[str, ...]            # expectation | gap | stream | unit
    refs_total: int = 0                 # how many references the line has, listed or not
    paths_total: int = 0


LISTED = 20     # the references and the files a line lists; the file for whoever collects next has all (``listed=None``)


# A volume of an image that is not read, by the reason on its row: the code of its request (the second
# alpha test: the root file system of a Linux image was in LVM, and the request said "collect it again")
VOLUMES = {"unsupported_lvm": "lvm_not_read"}
# the parsers of a database (ESE: ntds.dit, WebCache, SRUM, UAL, BITS): a file of theirs always holds tables
DATABASES = ("ese",)

# what a memory image is asked to give, as memory tool plugins (core/parsers/memory_tools.py)
MEMORY_PLUGINS = frozenset({"process", "cmdline", "netscan", "malfind", "svcscan", "dlllist"})
MEMORY_TOOLS = ("volatility", "memprocfs")


def _copied(evidence: sqlite3.Connection, add: Any) -> None:
    """KAPE's CopyLog against what was put in (F13, F17): a copied file whose SHA-1 differs from the one KAPE
    wrote down was changed after it was collected (the spool keeps a SHA-1 since schema 6; a stream read
    before has none, and then the size is compared); one that is not there was left out. Only when the
    collection is laid out as KAPE writes it (some copied file is found where the log says), so that a
    container output (VHDX) is not taken for files left out."""
    # The copy logs that were read to an end (a stream is seen once it is sealed, 5.7), and with them the
    # root each is in: a log speaks of the files of its own collection.
    copied = evidence.execute(
        "SELECT coalesce(h.name, ''), e.file_path, json_extract(e.attrs, '$.file_size'), s.lineage, min(e.event_uid), "
        "json_extract(e.attrs, '$.sha1'), s.root_id "
        "FROM events e JOIN streams s ON s.stream_id = e.stream_id LEFT JOIN hosts h ON h.host_id = e.host_id "
        "WHERE e.event_type = 'file_collected' AND s.parser = 'kape_log' AND s.sealed = 1 "
        "GROUP BY e.raw_id ORDER BY min(e.event_id)").fetchall()
    if not copied:
        return
    logged = sorted({row[6] for row in copied})
    held = {path_of(lineage): (lineage, size, sha1) for lineage, size, sha1 in evidence.execute(
        "SELECT lineage, byte_size, sha1 FROM streams WHERE origin = 'original' "
        f"AND root_id IN ({','.join('?' * len(logged))})", logged)}
    found = [(row, held.get(kape_lineage(row[3], row[1]) or "")) for row in copied]
    if not any(stream for _, stream in found):
        return
    for (host, _, size, log, uid, sha1, _), stream in found:
        if stream is None:
            add("collected_file_missing", "event", host, "collector_log", path=log, ref=ids.format_cite("ev", uid))
            continue
        if sha1 and stream[2] is not None:
            changed = bytes(stream[2]).hex() != str(sha1).lower()
        else:
            changed = size is not None and stream[1] is not None and int(size) != stream[1]
        if changed:
            add("collected_file_changed", "event", host, "collector_log", path=stream[0], ref=ids.format_cite("ev", uid))


def collection_requests(evidence: sqlite3.Connection, analysis: sqlite3.Connection | None = None, *,
                        policy: policy_mod.Policy | None = None, listed: int | None = LISTED
                        ) -> AnalysisResult[CollectionRequest]:
    """What to ask the collectors for (9.6), from three places: the latest ``unverifiable`` result of
    each expectation, the gaps of the observed units, and the streams that were not read whole (with
    the derived units nobody declared). One line per (host, artifact, channel, code) and overlapping
    time; each line names the hypotheses and expectations waiting on it.

    ``listed``: how many references and files a line lists; None lists every one (the file handed to
    whoever collects next: a file a copy log names and the collection lacks is in no other list)."""
    policy = policy or policy_mod.builtin()
    found: list[dict[str, Any]] = []

    def add(code: str, source: str, host: str = "", artifact: str = "", channel: str = "", scope: str = "",
            from_us: int | None = None, to_us: int | None = None, ref: str | None = None, path: str | None = None,
            hypothesis: str | None = None, expectation: str | None = None, kind: str | None = None) -> None:
        found.append({"code": code, "source": source, "host": host or "", "artifact": artifact or "",
                      "channel": channel or "", "scope": scope or "", "from_us": from_us, "to_us": to_us,
                      "ref": ref, "path": path, "hypothesis": hypothesis, "expectation": expectation, "kind": kind})

    considered = 0
    counted: list[tuple[dict[str, Any], Any, str]] = []      # the jumps a check counted as one reason
    if analysis is not None:
        for uid, hypothesis, _, _, _, result, _, _, reasons in _latest(analysis):
            if result != "unverifiable":
                continue
            for reason in json.loads(reasons):
                considered += 1
                if reason.get("jumps"):
                    counted.append((reason, hypothesis, uid))
                    continue
                add(reason["code"], "expectation", reason.get("host", ""), reason.get("artifact", ""),
                    reason.get("channel", ""), reason.get("scope", ""), reason.get("from_us"), reason.get("to_us"),
                    reason.get("ref"), reason.get("lineage"), hypothesis, uid)
    with reading(evidence):
        now = store_query.generation(evidence)
        # the gaps as they are listed: the jumps of one unit are stretches (a unit cut out of a busy log
        # has tens of thousands of jumps, and each was a line here)
        for gap in coverage.gaps(evidence):
            if gap.coverage_basis != "observed":
                continue
            considered += 1
            add("log_cleared" if gap.kind == "log_cleared" else "log_gap", "gap", gap.host, gap.artifact, gap.channel,
                gap.scope, gap.start_us, gap.end_us, gap.evidence, kind=gap.kind)
        # A check says of the jumps of a unit "so many, from the first to the last" (``evaluate``). That
        # stretch is of the reason, not a gap: as a stretch of its own it joined gaps hours apart, and
        # every other gap of the unit between them, into one line. The check waits on the gaps of that
        # kind it met, each as it is listed above; only when none of them is listed does its own stretch stand.
        listed_gaps = [item for item in found if item["source"] == "gap"]
        for reason, hypothesis, uid in counted:
            low, high = reason.get("from_us"), reason.get("to_us")
            key = (str(reason.get("host", "")).lower(), reason.get("artifact", ""), reason.get("channel", ""),
                   reason["code"], reason.get("gap"))
            # the stretch is from the first jump's beginning to the last one's end, both ends its own: a
            # jump between two records of one instant begins and ends at such an end
            met = [gap for gap in listed_gaps
                   if (gap["host"].lower(), gap["artifact"], gap["channel"], gap["code"], gap["kind"]) == key
                   and (gap["from_us"] is None or high is None or gap["from_us"] <= high)
                   and (gap["to_us"] is None or low is None or gap["to_us"] >= low)]
            for gap in met:
                add(reason["code"], "expectation", gap["host"], gap["artifact"], gap["channel"], gap["scope"],
                    gap["from_us"], gap["to_us"], hypothesis=hypothesis, expectation=uid, kind=gap["kind"])
            if not met:
                add(reason["code"], "expectation", reason.get("host", ""), reason.get("artifact", ""),
                    reason.get("channel", ""), reason.get("scope", ""), low, high, reason.get("ref"),
                    reason.get("lineage"), hypothesis, uid)
        for stream_uid, state, why, guess, host, lineage in evidence.execute(
                "SELECT s.stream_uid, s.state, s.state_reason, s.artifact_guess, h.name, s.lineage FROM streams s "
                "JOIN hosts h ON h.host_id = s.host_id WHERE s.state IN ('failed', 'blocked', 'parser_missing') "
                "ORDER BY s.stream_id"):
            considered += 1
            if state == "blocked" and why in coverage.NO_DATA:
                continue                                   # a partition with no data in it: nothing to ask for
            if state == "blocked" and why == "unsupported_archive":
                continue                                   # 7z/RAR is requested below as locked_archive
            code = "parser_gap" if state == "parser_missing" else "incomplete_ingest"
            if state == "blocked" and why in VOLUMES:      # a volume that is not read: said as what it is
                code = VOLUMES[why]
            add(code, "stream", host, guess or "",
                ref=ids.format_cite("st", stream_uid) if stream_uid else None, path=lineage)
        # A database read to its end that gave no record at all: the ledger says the file is done, and
        # nothing came of it (ntds.dit, 20 MB, ``completed`` with ``records_ok = 0``). A database is never
        # empty the way a log nothing was written to is, so this is said; of other formats it is not.
        marks = ",".join("?" * len(DATABASES))
        for stream_uid, guess, host, lineage in evidence.execute(
                "SELECT s.stream_uid, s.artifact_guess, h.name, s.lineage FROM streams s "
                "JOIN hosts h ON h.host_id = s.host_id WHERE s.state IN ('completed', 'partial') AND s.sealed = 1 "
                f"AND s.origin = 'original' AND s.parser IN ({marks}) AND s.records_ok = 0 AND s.events_emitted = 0 "
                "AND s.byte_size > 0 ORDER BY s.stream_id", DATABASES):
            considered += 1
            add("read_no_records", "stream", host, guess or "",
                ref=ids.format_cite("st", stream_uid) if stream_uid else None, path=lineage)
        for host, artifact, channel, scope in evidence.execute(
                "SELECT h.name, u.artifact, u.channel, u.scope FROM log_units u JOIN hosts h ON h.host_id = u.host_id "
                "WHERE u.coverage_basis = 'none' ORDER BY u.unit_id"):
            considered += 1
            add("derived_source", "unit", host, artifact, channel, scope)
        cover = coverage.measure(evidence)
        placed = scope_mod.streams_of(evidence)
        held = scope_mod.measure(evidence, streams=placed)
        for seen in held.collectors:
            for item in seen.missing:
                considered += 1
                add("not_collected", "collection", artifact=item.id, path=f"root:{seen.root}", ref=seen.collector)
        memory_hosts, unified_hosts = [], []
        for host_scope in held.hosts:
            for item in host_scope.items:
                if item.status in ("not_interpreted", "untyped"):
                    considered += 1
                    add(item.status, "scope", host_scope.host, item.id)
                elif item.id == "locked_archives" and item.streams:
                    considered += 1
                    add("locked_archive", "scope", host_scope.host, item.id)
                elif item.id == "memory_images" and item.streams:
                    memory_hosts.append(host_scope.host)
                elif item.id == "macos_unified_log" and item.streams:
                    unified_hosts.append(host_scope.host)
        # an archive member that is encrypted, or a 7z/RAR archive the engine cannot unpack
        for host, lineage, stream_uid in evidence.execute(
                "SELECT coalesce(h.name, ''), s.lineage, s.stream_uid FROM streams s "
                "LEFT JOIN hosts h ON h.host_id = s.host_id "
                "WHERE s.state = 'blocked' AND s.state_reason IN ('encrypted', 'unsupported_archive') "
                "ORDER BY s.stream_id"):
            considered += 1
            add("locked_archive", "stream", host, "locked_archives", path=lineage,
                ref=ids.format_cite("st", stream_uid) if stream_uid else None)
        # decision 24: a memory image is read through what Volatility or MemProcFS made of it. Asked of each
        # machine by what was made of its own image (patch 3-1: asked of the case, the output of one machine
        # answered for the images of all the others). Output placed under no machine is one image's when
        # the case has one image, and nobody's when it has several.
        if memory_hosts:
            of_stream = scope_mod.hosts_read_by(placed, MEMORY_TOOLS)
            plugins: dict[str, set[str]] = {}
            for stream_id, code in evidence.execute(
                    "SELECT DISTINCT e.stream_id, e.event_code FROM events e JOIN streams s ON s.stream_id = e.stream_id "
                    f"WHERE s.parser IN ({','.join('?' * len(MEMORY_TOOLS))}) AND e.event_code IS NOT NULL", MEMORY_TOOLS):
                for host in of_stream.get(stream_id, {""}):
                    plugins.setdefault(host, set()).add(code)
            for host in memory_hosts:
                considered += 1
                seen = plugins.get(host.lower(), set()) | (plugins.get("", set()) if len(memory_hosts) == 1 else set())
                if not seen:
                    add("memory_not_analyzed", "scope", host, "memory_images")
                for plugin in sorted(MEMORY_PLUGINS - seen) if seen else ():
                    add("memory_plugin_missing", "scope", host, "memory_images", ref=plugin)
        # the unified log's own files: read through what log show makes of them (PHASE_F_PLAN F12, F19),
        # by machine as the memory images are
        if unified_hosts:
            exported = {host for hosts in scope_mod.hosts_read_by(placed, ("macos_unified_log_json",),
                                                                  ("completed", "partial")).values() for host in hosts}
            for host in unified_hosts:
                if host.lower() in exported or (len(unified_hosts) == 1 and "" in exported):
                    continue
                considered += 1
                add("unified_log_not_exported", "scope", host, "macos_unified_log")
        # what the collection tools wrote they could not collect (F13)
        # (the file is in the event the ref names; the path is the tool's record it is in)
        for host, lineage, uid in evidence.execute(
                "SELECT coalesce(h.name, ''), s.lineage, min(e.event_uid) FROM events e "
                "JOIN streams s ON s.stream_id = e.stream_id LEFT JOIN hosts h ON h.host_id = e.host_id "
                "WHERE e.event_type IN ('file_not_collected', 'collection_error') GROUP BY e.raw_id ORDER BY min(e.event_id)"):
            considered += 1
            add("collection_failed", "event", host, "collector_log", path=lineage, ref=ids.format_cite("ev", uid))
        _copied(evidence, add)

    items = [_request(line, policy, listed) for line in _lines(found)]
    return AnalysisResult(tuple(items), ScanReport(considered, considered, True, False, "end"), cover.completeness,
                          cover.units, now, hashlib.sha256(b"collection_requests:" + policy.policy_hash).hexdigest())


def _lines(found: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """What was found, as lines: the items of one (host, artifact, channel, code) whose stretches of time
    meet, each line's items in the order they came and the lines in the order their first item came.

    The stretches of a key are put in the order they begin and joined in one pass (a stretch without a
    beginning begins before all, one without an end ends after all). As it was, each was compared with the
    lines before it one by one and joined the first it met: thousands of stretches of one unit were
    compared pair by pair, and two that meet only through a third stayed two lines (patch 3-1)."""
    keyed: dict[tuple[str, str, str, str], list[int]] = {}
    for at, item in enumerate(found):
        keyed.setdefault((item["host"].lower(), item["artifact"], item["channel"], item["code"]), []).append(at)
    lines: list[list[int]] = []
    for members in keyed.values():
        members.sort(key=lambda at: (found[at]["from_us"] is not None, found[at]["from_us"] or 0, at))
        line: list[int] = []
        ends: int | None = 0                        # where the line being put together ends; None: it has no end
        for at in members:
            low, high = found[at]["from_us"], found[at]["to_us"]
            if line and ends is not None and low is not None and low > ends:
                lines.append(line)
                line = []
            if not line:
                ends = high
            elif ends is not None:
                ends = None if high is None else max(ends, high)
            line.append(at)
        lines.append(line)
    for line in lines:
        line.sort()
    lines.sort(key=lambda line: line[0])
    return [[found[at] for at in line] for line in lines]


def _request(line: list[dict[str, Any]], policy: policy_mod.Policy, listed: int | None = LISTED) -> CollectionRequest:
    """One line of the requests. Its references and files are listed up to ``listed`` (None: every one)
    and counted whole: which of them it already had was looked up in a list, and a machine with twenty
    thousand files that were not read was hundreds of millions of steps, all of them carried to the
    screen (patch 3-1)."""
    first = line[0]
    low = None if any(item["from_us"] is None for item in line) else min(item["from_us"] for item in line)
    high = None if any(item["to_us"] is None for item in line) else max(item["to_us"] for item in line)
    kept: dict[str, list[str]] = {}
    seen: dict[str, set[str]] = {}
    for name, field_, limit in (("refs", "ref", listed), ("paths", "path", listed), ("hypotheses", "hypothesis", None),
                                ("expectations", "expectation", None), ("sources", "source", None)):
        values, had = kept.setdefault(name, []), seen.setdefault(name, set())
        for item in line:
            value = item[field_]
            if value and value not in had:
                had.add(value)
                if limit is None or len(values) < limit:
                    values.append(value)
    action = policy.actions[first["code"]]
    return CollectionRequest(first["code"], action.action, action.request, first["host"], first["artifact"],
                             first["channel"], first["scope"], low, high, tuple(kept["refs"]), tuple(kept["paths"]),
                             tuple(kept["hypotheses"]), tuple(kept["expectations"]), tuple(kept["sources"]),
                             refs_total=len(seen["refs"]), paths_total=len(seen["paths"]))
