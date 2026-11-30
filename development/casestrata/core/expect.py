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
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from casestrata.core import coverage, ids
from casestrata.core import scope as scope_mod
from casestrata.core import policy as policy_mod
from casestrata.core.connect import immediate, reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.parsers import path_of
from casestrata.core.parsers.collector_logs import kape_lineage
from casestrata.core.query import AnalysisResult, Filter, ScanReport, UnitCoverage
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


def _unread(conn: sqlite3.Connection) -> list[tuple]:
    return conn.execute(
        "SELECT s.stream_uid, s.state, s.lineage FROM streams s JOIN evidence_roots r ON r.root_id = s.root_id "
        f"WHERE s.sealed = 0 AND s.origin = 'original' AND r.source_class = 'collection' AND s.state IN "
        f"({','.join('?' * len(coverage.UNREAD))}) ORDER BY s.stream_id LIMIT 5", coverage.UNREAD).fetchall()


def signature(conn: sqlite3.Connection, host: str, artifact: str, channels: tuple[str, ...]) -> str:
    """What a result rests on, so that a later look can tell whether it may have changed: the units
    of (host, artifact, channel) with their streams, warnings and gaps, and what is unread in the case."""
    cover = coverage.measure(conn, Filter.of({"hosts": [host], "artifacts": [artifact], "channels": list(channels)}))
    body = [[u.host.lower(), u.artifact, u.channel, u.scope, u.coverage_basis, u.first_us, u.last_us, u.event_count,
             sorted(u.streams.items()), sorted(u.warnings.items()), list(u.gaps)] for u in cover.units]
    unread = conn.execute(
        f"SELECT count(*) FROM streams WHERE sealed = 0 AND state IN ({','.join('?' * len(coverage.UNREAD))})",
        coverage.UNREAD).fetchone()[0]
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
            for channel, units in sorted(by_channel.items()):
                firsts = [u[2] for u in units if u[2] is not None]
                lasts = [u[3] for u in units if u[3] is not None]
                first, last = (min(firsts) if firsts else None), (max(lasts) if lasts else None)
                if first is None or first > wide[0]:
                    reasons.append(_reason("log_not_retained", host=host, artifact=template.artifact, channel=channel,
                                           from_us=wide[0], to_us=first if first is not None else wide[1]))
                if last is None or last < wide[1]:
                    reasons.append(_reason("not_collected", host=host, artifact=template.artifact, channel=channel,
                                           from_us=last if last is not None else wide[0], to_us=wide[1]))

            # b: gaps
            for kind, start, end, channel, scope, event_uid in conn.execute(
                    "SELECT g.kind, g.start_us, g.end_us, u.channel, u.scope, e.event_uid FROM unit_gaps g "
                    "JOIN log_units u ON u.unit_id = g.unit_id LEFT JOIN events e ON e.event_id = g.evidence_event_id "
                    f"WHERE g.unit_id IN ({marks}) ORDER BY g.gap_id", obs_ids):
                if coverage._overlaps(start, end, wide[0], wide[1]):
                    reasons.append(_reason("log_cleared" if kind == "log_cleared" else "log_gap", host=host,
                                           artifact=template.artifact, channel=channel, scope=scope, from_us=start,
                                           to_us=end, ref=ids.format_cite("ev", event_uid) if event_uid else None,
                                           gap=kind))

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
                        n = conn.execute(f"SELECT count(*) FROM events WHERE unit_id IN ({marks}) AND event_code = ? "
                                         "AND ts_us IS NOT NULL AND ts_us < ?", (*obs_ids, str(code), wide[1])
                                         ).fetchone()[0]
                        held = held or n >= item.get("min_count", 1)
                if not held:
                    reasons.append(_reason("event_not_logged", host=host, **names, from_us=low, to_us=high,
                                           template=template.id))

            # e: times near the window
            vague = conn.execute(
                f"SELECT count(*) FROM events WHERE unit_id IN ({marks}) AND (ts_us IS NULL OR (ts_us >= ? AND "
                "ts_us < ? AND tz_conf NOT IN ('exact', 'derived')))", (*obs_ids, *wide)).fetchone()[0]
            if vague:
                reasons.append(_reason("ambiguous_time", host=host, **names, from_us=wide[0], to_us=wide[1],
                                       events=vague))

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
    return analysis.execute(
        "SELECT x.expectation_uid, h.hypothesis_uid, x.template_id, x.params_json, x.predicate_json, r.result, "
        "r.generation, r.coverage_json FROM inv_expectations x JOIN inv_hypotheses h ON h.hypothesis_id = x.hypothesis_id "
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
        for uid, hypothesis, template_id, params_json, predicate_json, result, generation, body in rows:
            if result is None:
                items.append(Recheck(uid, hypothesis, "", 0, "never_checked"))
                continue
            if generation == now:
                continue
            stored = json.loads(body).get("signature", "")
            params = json.loads(params_json)
            if template_id is not None and template_id in policy.templates:
                t = policy.templates[template_id]
                current = signature(evidence, str(params.get("host", "")), t.artifact, t.channels)
            else:
                flt = Filter.of(json.loads(predicate_json or "{}"))
                current = (signature(evidence, flt.hosts[0], flt.artifacts[0], flt.channels)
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


def export_only(conn: sqlite3.Connection) -> AnalysisResult[ExportOnly]:
    """Events of an export or a tool's output whose record number falls inside the range the original
    log of the same (host, artifact, channel) holds, but which the original does not have. The original
    was read whole there, so a missing record there is a clue to deletion or tampering (9.5). The
    result of an expectation is not changed by it: it is ``present``; this is a candidate for a person."""
    items = []
    with reading(conn):
        now = store_query.generation(conn)
        pairs = conn.execute(
            "SELECT d.unit_id, o.unit_id, h.name, d.artifact, d.channel FROM log_units d JOIN log_units o "
            "ON o.host_id = d.host_id AND o.artifact = d.artifact AND o.channel = d.channel "
            "AND o.coverage_basis = 'observed' JOIN hosts h ON h.host_id = d.host_id "
            "WHERE d.coverage_basis <> 'observed' AND d.host_id <> 0 ORDER BY d.unit_id").fetchall()
        considered = 0
        for derived_unit, observed_unit, host, artifact, channel in pairs:
            held = {rid for (rid,) in conn.execute(
                f"SELECT CAST(json_extract(e.attrs, '$.record_id') AS INTEGER) FROM events e WHERE e.unit_id = ? "
                f"AND {store_query.SEALED} AND json_extract(e.attrs, '$.record_id') IS NOT NULL", (observed_unit,))}
            if not held:
                continue
            low, high = min(held), max(held)
            for event_uid, rid, ts in conn.execute(
                    "SELECT e.event_uid, CAST(json_extract(e.attrs, '$.record_id') AS INTEGER), e.ts_us FROM events e "
                    f"WHERE e.unit_id = ? AND {store_query.SEALED} AND json_extract(e.attrs, '$.record_id') IS NOT NULL "
                    "ORDER BY e.event_id", (derived_unit,)):
                considered += 1
                if low <= rid <= high and rid not in held:
                    items.append(ExportOnly(ids.format_cite("ev", event_uid), host, artifact, channel, rid, ts,
                                            (low, high)))
        cover = coverage.measure(conn)
    return AnalysisResult(tuple(items), ScanReport(considered, considered, True, False, "end"), cover.completeness,
                          cover.units, now, hashlib.sha256(b"export_only").hexdigest())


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
    refs: tuple[str, ...]
    paths: tuple[str, ...]              # the files concerned, as their lineage
    hypotheses: tuple[str, ...]         # what waits for it
    expectations: tuple[str, ...]
    sources: tuple[str, ...]            # expectation | gap | stream | unit


def _meets(a: tuple[int | None, int | None], b: tuple[int | None, int | None]) -> bool:
    return (a[0] is None or b[1] is None or a[0] <= b[1]) and (b[0] is None or a[1] is None or b[0] <= a[1])


# what a memory image is asked to give, as memory tool plugins (core/parsers/memory_tools.py)
MEMORY_PLUGINS = frozenset({"process", "cmdline", "netscan", "malfind", "svcscan", "dlllist"})


def _copied(evidence: sqlite3.Connection, add: Any) -> None:
    """KAPE's CopyLog against what was put in (F13, F17): a copied file whose SHA-1 differs from the one KAPE
    wrote down was changed after it was collected (the spool keeps a SHA-1 since schema 6; a stream read
    before has none, and then the size is compared); one that is not there was left out. Only when the
    collection is laid out as KAPE writes it (some copied file is found where the log says), so that a
    container output (VHDX) is not taken for files left out."""
    copied = evidence.execute(
        "SELECT coalesce(h.name, ''), e.file_path, json_extract(e.attrs, '$.file_size'), s.lineage, min(e.event_uid), "
        "json_extract(e.attrs, '$.sha1') "
        "FROM events e JOIN streams s ON s.stream_id = e.stream_id LEFT JOIN hosts h ON h.host_id = e.host_id "
        "WHERE e.event_type = 'file_collected' AND s.parser = 'kape_log' GROUP BY e.raw_id ORDER BY min(e.event_id)").fetchall()
    if not copied:
        return
    held = {path_of(lineage): (lineage, size, sha1) for lineage, size, sha1 in evidence.execute(
        "SELECT lineage, byte_size, sha1 FROM streams WHERE origin = 'original'")}
    found = [(row, held.get(kape_lineage(row[3], row[1]) or "")) for row in copied]
    if not any(stream for _, stream in found):
        return
    for (host, _, size, log, uid, sha1), stream in found:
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
                        policy: policy_mod.Policy | None = None) -> AnalysisResult[CollectionRequest]:
    """What to ask the collectors for (9.6), from three places: the latest ``unverifiable`` result of
    each expectation, the gaps of the observed units, and the streams that were not read whole (with
    the derived units nobody declared). One line per (host, artifact, channel, code) and overlapping
    time; each line names the hypotheses and expectations waiting on it."""
    policy = policy or policy_mod.builtin()
    found: list[dict[str, Any]] = []

    def add(code: str, source: str, host: str = "", artifact: str = "", channel: str = "", scope: str = "",
            from_us: int | None = None, to_us: int | None = None, ref: str | None = None, path: str | None = None,
            hypothesis: str | None = None, expectation: str | None = None) -> None:
        found.append({"code": code, "source": source, "host": host or "", "artifact": artifact or "",
                      "channel": channel or "", "scope": scope or "", "from_us": from_us, "to_us": to_us,
                      "ref": ref, "path": path, "hypothesis": hypothesis, "expectation": expectation})

    considered = 0
    if analysis is not None:
        for uid, hypothesis, _, _, _, result, _, _ in _latest(analysis):
            if result != "unverifiable":
                continue
            reasons = analysis.execute(
                "SELECT r.reasons_json FROM inv_expectation_runs r JOIN inv_expectations x "
                "ON x.expectation_id = r.expectation_id WHERE x.expectation_uid = ? ORDER BY r.run_id DESC LIMIT 1",
                (uid,)).fetchone()[0]
            for reason in json.loads(reasons):
                considered += 1
                add(reason["code"], "expectation", reason.get("host", ""), reason.get("artifact", ""),
                    reason.get("channel", ""), reason.get("scope", ""), reason.get("from_us"), reason.get("to_us"),
                    reason.get("ref"), reason.get("lineage"), hypothesis, uid)
    with reading(evidence):
        now = store_query.generation(evidence)
        for host, artifact, channel, scope, kind, start, end, event_uid in evidence.execute(
                "SELECT h.name, u.artifact, u.channel, u.scope, g.kind, g.start_us, g.end_us, e.event_uid "
                "FROM unit_gaps g JOIN log_units u ON u.unit_id = g.unit_id JOIN hosts h ON h.host_id = u.host_id "
                "LEFT JOIN events e ON e.event_id = g.evidence_event_id WHERE u.coverage_basis = 'observed' "
                "ORDER BY g.gap_id"):
            considered += 1
            add("log_cleared" if kind == "log_cleared" else "log_gap", "gap", host, artifact, channel, scope, start,
                end, ids.format_cite("ev", event_uid) if event_uid else None)
        for stream_uid, state, guess, host, lineage in evidence.execute(
                "SELECT s.stream_uid, s.state, s.artifact_guess, h.name, s.lineage FROM streams s "
                "JOIN hosts h ON h.host_id = s.host_id WHERE s.state IN ('failed', 'blocked', 'parser_missing') "
                "ORDER BY s.stream_id"):
            considered += 1
            add("parser_gap" if state == "parser_missing" else "incomplete_ingest", "stream", host, guess or "",
                ref=ids.format_cite("st", stream_uid) if stream_uid else None, path=lineage)
        for host, artifact, channel, scope in evidence.execute(
                "SELECT h.name, u.artifact, u.channel, u.scope FROM log_units u JOIN hosts h ON h.host_id = u.host_id "
                "WHERE u.coverage_basis = 'none' ORDER BY u.unit_id"):
            considered += 1
            add("derived_source", "unit", host, artifact, channel, scope)
        cover = coverage.measure(evidence)
        held = scope_mod.measure(evidence)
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
        # an archive member that is encrypted is no stream of an entry: it was blocked as it was listed
        for host, lineage, stream_uid in evidence.execute(
                "SELECT coalesce(h.name, ''), s.lineage, s.stream_uid FROM streams s "
                "LEFT JOIN hosts h ON h.host_id = s.host_id "
                "WHERE s.state = 'blocked' AND s.state_reason = 'encrypted' ORDER BY s.stream_id"):
            considered += 1
            add("locked_archive", "stream", host, "locked_archives", path=lineage,
                ref=ids.format_cite("st", stream_uid) if stream_uid else None)
        # decision 24: a memory image is read through what Volatility or MemProcFS made of it
        if memory_hosts:
            plugins = {code for (code,) in evidence.execute(
                "SELECT DISTINCT e.event_code FROM events e JOIN streams s ON s.stream_id = e.stream_id "
                "WHERE s.parser IN ('volatility', 'memprocfs') AND e.event_code IS NOT NULL")}
            for host in memory_hosts:
                considered += 1
                if not plugins:
                    add("memory_not_analyzed", "scope", host, "memory_images")
                for plugin in sorted(MEMORY_PLUGINS - plugins) if plugins else ():
                    add("memory_plugin_missing", "scope", host, "memory_images", ref=plugin)
        # the unified log's own files: read through what log show makes of them (PHASE_F_PLAN F12, F19)
        if unified_hosts:
            exported = evidence.execute("SELECT 1 FROM streams WHERE parser = 'macos_unified_log_json' "
                                        "AND state IN ('completed', 'partial') LIMIT 1").fetchone()
            for host in unified_hosts if exported is None else ():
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

    lines: list[dict[str, Any]] = []
    for item in found:
        key = (item["host"].lower(), item["artifact"], item["channel"], item["code"])
        span = (item["from_us"], item["to_us"])
        for line in lines:
            if line["key"] == key and _meets(line["span"], span):
                low = None if line["span"][0] is None or span[0] is None else min(line["span"][0], span[0])
                high = None if line["span"][1] is None or span[1] is None else max(line["span"][1], span[1])
                line["span"] = (low, high)
                break
        else:
            line = {"key": key, "span": span, "first": item, "refs": [], "paths": [], "hypotheses": [],
                    "expectations": [], "sources": []}
            lines.append(line)
        for name, value in (("refs", item["ref"]), ("paths", item["path"]), ("hypotheses", item["hypothesis"]),
                            ("expectations", item["expectation"]), ("sources", item["source"])):
            if value and value not in line[name]:
                line[name].append(value)
    items = []
    for line in lines:
        first = line["first"]
        action = policy.actions[first["code"]]
        items.append(CollectionRequest(first["code"], action.action, action.request, first["host"], first["artifact"],
                                       first["channel"], first["scope"], line["span"][0], line["span"][1],
                                       tuple(line["refs"]), tuple(line["paths"]), tuple(line["hypotheses"]),
                                       tuple(line["expectations"]), tuple(line["sources"])))
    return AnalysisResult(tuple(items), ScanReport(considered, considered, True, False, "end"), cover.completeness,
                          cover.units, now, hashlib.sha256(b"collection_requests:" + policy.policy_hash).hexdigest())
