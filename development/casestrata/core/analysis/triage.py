"""A first look at a case: what the engine found, ranked (Evidence Atlas ``triage_brief.py`` on the query layer).

Findings come from rule detections, contradictions, lateral movement, links between the premises and
the cloud, and anomalies. Each is in one tier:

    analyst_verified  a person pinned one of its records (the pins are passed in; adoption is Phase D)
    corroborated      independent sources agree: detections of two or more artifact families read from
                      the original evidence, on the same machine, close in time; or a link to the cloud
                      shown to be the same actor (a credential, a session or an approved mapping)
    signal            anything else: one detection, a homonym, an export alone, a ranking

A copy of the original (an export, a tool's output) never makes a second family: a Hayabusa hit on
an EVTX the case also holds is the same evidence twice. A homonym (``alex`` on the VPN and in IAM) is
never ``corroborated`` (FR-03).
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from casestrata.core.analysis import anomaly, contradictions, host_form, lateral, result
from casestrata.core.query import AnalysisResult, Filter, Reader, params_sha256
from casestrata.core.store import query as q

SECOND = 1_000_000
LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
TIERS = {"analyst_verified": 0, "corroborated": 1, "signal": 2}
ANOMALIES_KEPT = 20   # the highest scores only: a ranking, not findings


@dataclass
class Finding:
    kind: str                   # detection | contradiction:<kind> | lateral | hybrid_pivot | anomaly | summary:<class>
    title: str
    host: str
    tier: str
    level: str
    first_us: int | None
    last_us: int | None
    cites: list[str]
    families: list[str] = field(default_factory=list)
    basis: str = ""
    detail: dict[str, Any] = field(default_factory=dict)


SUMMARY_CLASSES = {"execution": "process_name", "configuration": "autorun_name", "device": "device_id",
                   "presence": "process_name"}   # presence: what was there, not what ran (F0)
SUMMARY_TOP = 5


def _class_summary(conn: Reader, base: Mapping[str, Any], budget: float) -> tuple[list[Finding], Any]:
    """Per host, what the execution, configuration (persistence), device and presence evidence holds: how many events,
    when, and the names seen most (F16). A summary to start from, informational: it accuses nothing."""
    from casestrata.core import normalize

    rules = normalize.default()
    wanted = rules.event_types(*SUMMARY_CLASSES)
    scan = q.scan(conn, {**base, "event_types": list(wanted)}, budget=budget)
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in scan.rows:
        kind = rules.evidence_of(row.get("event_type"))
        if kind not in SUMMARY_CLASSES:
            continue
        key = (host_form(row.get("host")), kind)
        group = groups.setdefault(key, {"count": 0, "first": None, "last": None, "cites": [], "names": defaultdict(int)})
        group["count"] += 1
        when = row.get("ts_us")
        if when is not None:
            group["first"] = when if group["first"] is None else min(group["first"], when)
            group["last"] = when if group["last"] is None else max(group["last"], when)
        if len(group["cites"]) < 5:
            group["cites"].append(row["cite"])
        field_name = SUMMARY_CLASSES[kind]
        name = row.get(field_name) or row.get("attrs", {}).get(field_name) or row.get("file_path") or row.get("event_type")
        group["names"][str(name)] += 1
    out = []
    for (host, kind), group in sorted(groups.items()):
        top = sorted(group["names"].items(), key=lambda kv: (-kv[1], kv[0]))[:SUMMARY_TOP]
        out.append(Finding(f"summary:{kind}", f"{kind} {group['count']}건", host, "signal", "informational",
                           group["first"], group["last"], group["cites"], basis="evidence_class",
                           detail={"count": group["count"], "top": [{"name": n, "count": c} for n, c in top]}))
    return out, scan


def brief(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *, pins: Iterable[str] = (),
          identity_mappings: Sequence[tuple[str, str]] = (), window_minutes: int = 30, limit: int = 50,
          budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Finding]:
    base = Filter.of(flt).canonical()
    pinned = set(pins)
    window = max(1, int(window_minutes)) * 60 * SECOND
    rules = q.rules_info(conn)
    detected = q.scan(conn, {**base, "detected": True}, budget=budget)
    findings: list[Finding] = []
    notes: list[dict[str, Any]] = []

    # A rule's hits on the original evidence and on copies (exports, tool output) are separate
    # findings: a copy's artifact never becomes a second family, nor its time a span of the original.
    groups: dict[tuple[str, str, bool], Finding] = {}
    for row in detected.rows:
        for uid in row.get("rules") or ():
            info = rules.get(uid)
            key = (uid, host_form(row.get("host")), row["origin"] == "original")
            found = groups.get(key)
            if found is None:
                found = groups[key] = Finding("detection", info.title if info else uid, key[1], "signal",
                                              (info.level if info and info.level else "medium"), row.get("ts_us"),
                                              row.get("ts_us"), [], detail={"rule_uid": uid, "count": 0,
                                                                           "origins": [], "artifacts": []})
            found.detail["count"] += 1
            if row.get("ts_us") is not None:
                found.first_us = row["ts_us"] if found.first_us is None else min(found.first_us, row["ts_us"])
                found.last_us = row["ts_us"] if found.last_us is None else max(found.last_us, row["ts_us"])
            if len(found.cites) < 5:
                found.cites.append(row["cite"])
            if row["origin"] not in found.detail["origins"]:
                found.detail["origins"].append(row["origin"])
            if row["artifact"] not in found.detail["artifacts"]:
                found.detail["artifacts"].append(row["artifact"])
    detections = list(groups.values())
    for finding in detections:
        # families: artifacts of the original evidence among this host's detections near this one
        families = set()
        for other in detections:
            if other.host != finding.host or other.detail["origins"] != ["original"]:
                continue
            if finding.first_us is None or other.first_us is None:
                continue
            if other.first_us <= (finding.last_us or finding.first_us) + window and \
                    (other.last_us or other.first_us) >= finding.first_us - window:
                families |= {a for a in other.detail["artifacts"]}
        finding.families = sorted(families) if finding.detail["origins"] == ["original"] else []
        if finding.detail["origins"] == ["original"] and len(families) >= 2:
            finding.tier, finding.basis = "corroborated", "families:" + "+".join(finding.families)
        else:
            finding.basis = ("derived_only" if "original" not in finding.detail["origins"]
                             else "single_family:" + "+".join(finding.families or finding.detail["artifacts"]))
    findings += detections

    found_contra = contradictions.detect(conn, base, budget=budget)
    for item in found_contra.items:
        findings.append(Finding(f"contradiction:{item.kind}", item.kind, item.host, "signal",
                                "high" if item.kind in ("ran_unlogged", "export_only") else "medium", item.ts_us,
                                item.ts_us, list(item.cites), basis="contradiction", detail=item.detail))
    moves = lateral.lateral_movement(conn, base, budget=budget)
    for hop in moves.items:
        findings.append(Finding("lateral", f"{hop.method} {hop.src} -> {hop.dst}", hop.dst, "signal", "medium",
                                hop.first_us, hop.last_us, list(hop.cites), basis=hop.basis,
                                detail={"account": hop.account, "count": hop.count}))
    pivots = lateral.hybrid_pivot(conn, base, window_minutes=window_minutes, identity_mappings=identity_mappings,
                                  budget=budget)
    for pivot in pivots.items:
        proven = pivot.corroborated_identity and pivot.confidence == "high"
        findings.append(Finding("hybrid_pivot", f"{pivot.bridge} {pivot.value}", host_form(pivot.onprem.host),
                                "corroborated" if proven else "signal", "high" if proven else "medium",
                                pivot.onprem.ts_us, pivot.cloud.ts_us, [pivot.onprem.cite, pivot.cloud.cite],
                                basis=pivot.basis, detail={"confidence": pivot.confidence}))
    odd = anomaly.detect(conn, base, budget=budget)
    for item in odd.items[:ANOMALIES_KEPT]:
        findings.append(Finding("anomaly", f"{item.kind} {item.value[:80]}", item.host, "signal", "low",
                                item.first_us, item.last_us, list(item.cites), basis="ranking",
                                detail={"score": item.score, **item.features}))
    if len(odd.items) > ANOMALIES_KEPT:
        notes.append({"code": "anomalies_top", "listed": ANOMALIES_KEPT, "found": len(odd.items),
                      "detail": "이상 징후는 점수가 높은 것만 넣었다(anomalies 도구에 전부 있다)"})

    summary, classes = _class_summary(conn, base, budget)
    findings += summary

    for finding in findings:
        # A summary of a class (summary:<class>) counts events and accuses nothing: a pinned sample of it does
        # not make the count a finding the analyst checked.
        if pinned & set(finding.cites) and not finding.kind.startswith("summary:"):
            finding.tier, finding.basis = "analyst_verified", "analyst_pin"
    findings.sort(key=lambda f: (TIERS[f.tier], LEVELS.get(f.level, 5), f.first_us is None, f.first_us or 0))
    if len(findings) > limit:
        notes.append({"code": "listed_top", "listed": limit, "found": len(findings)})
    # the notes of the analyses it is made of, each said with where it came from: a count in one of
    # them (anomaly's listed_top) is not a count of the brief's findings
    for name, part in (("contradictions", found_contra), ("lateral", moves), ("hybrid_pivot", pivots),
                       ("anomaly", odd)):
        notes += [n for n in ({**n, "from": name} for n in part.notes) if n not in notes]
    scans = [detected, classes]
    out = result(findings[:limit], scans, params_sha256(kind="triage", filter=base, pins=sorted(pinned),
                                                       mappings=sorted(identity_mappings), window=window_minutes,
                                                       limit=limit), notes)
    parts = (found_contra, moves, pivots, odd)
    if not all(p.scan.complete for p in parts) and out.scan.complete:
        stopped = next(p.scan.stopped_by for p in parts if not p.scan.complete)
        out = replace(out, scan=replace(out.scan, complete=False, stopped_by=stopped),
                      notes=out.notes + ({"code": "scan_incomplete", "stopped_by": stopped,
                                          "detail": "일부 분석이 예산 안에 끝나지 않았다"},))
    return out
