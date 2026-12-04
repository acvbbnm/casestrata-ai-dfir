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

Within a tier the order is by what a finding rests on (``order``): a rule of high weight, a move
between hosts or to the cloud, a rule of less weight, an anomaly, a time mismatch of a file, a
summary. Of the time mismatches (``$SI`` before ``$FN``) the first ``TIMESTOMPS_KEPT`` stand for the
rest: an installer makes them by the thousand, and in the first run on a real case they were all
that the brief held.

Two kinds of move are what a domain does by itself and stand with the time mismatches, not with the
other moves (patch 9-2: 27 of the first 50 lines of the hold-out run on APT29 Day2 were these, and
the WinRM hop of the intrusion was 22nd). A logon of a computer account (``utica$``): the machine
reading its policy, a collector reading its log. A flow to a service of a machine that
``SHARED_SOURCES`` or more machines reach: the domain controller every machine asks, the collector
every machine sends its events to. A hop of the intrusion is one source to a service the others do
not use. Each such finding says why (``detail["routine"]``) and the lateral analysis lists every hop
as it was.
"""
from __future__ import annotations

import time
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from casestrata.core.analysis import anomaly, contradictions, host_form, lateral, result, stop_of
from casestrata.core.query import AnalysisResult, Filter, Reader, params_sha256
from casestrata.core.store import query as q

SECOND = 1_000_000
LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
TIERS = {"analyst_verified": 0, "corroborated": 1, "signal": 2}
ANOMALIES_KEPT = 20   # the highest scores only: a ranking, not findings
TIMESTOMPS_KEPT = 20  # of the files whose times disagree: the rest is in the remaining candidates
TIMESTOMP = "contradiction:timestomp"
HEAVY = ("critical", "high")
PARTS = 6             # the readings a brief is made of, which share its time
SHARED_SOURCES = 3    # machines that reach one service of one machine make it a service they share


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


def _rests_on(finding: Finding) -> int:
    """Where a finding stands among those of its tier, by what it rests on."""
    kind = finding.kind
    if kind == "detection":
        return 0 if finding.level in HEAVY else 3
    if kind == TIMESTOMP:
        return 5
    if kind.startswith("contradiction:"):          # a program that ran with no record, a record only in an export
        return 1 if finding.level in HEAVY else 3
    if kind in ("lateral", "hybrid_pivot"):
        return 5 if finding.detail.get("routine") else 2
    if kind == "anomaly":
        return 4
    return 6                                       # a summary of a class of evidence: it accuses nothing


def order(finding: Finding) -> tuple:
    """The key the brief is sorted by: the tier, what the finding rests on, its weight, its time."""
    return (TIERS[finding.tier], _rests_on(finding), LEVELS.get(finding.level, 5), finding.first_us is None,
            finding.first_us or 0)


def computer_account(account: str | None) -> bool:
    """``DOMAIN\\host$``, ``host$@domain``: the account of a machine, not of a person."""
    name = (account or "").rsplit("\\", 1)[-1].split("@", 1)[0].strip()
    return len(name) > 1 and name.endswith("$")


def routine_moves(hops: Sequence[Any]) -> dict[int, dict[str, Any]]:
    """For the hops (``lateral.Hop``) a domain makes by itself, by their place in ``hops``: why."""
    sources: dict[tuple[str, str], set[str]] = defaultdict(set)
    for hop in hops:
        if hop.method.startswith("flow:"):
            sources[(hop.dst, hop.method)].add(hop.src)
    out: dict[int, dict[str, Any]] = {}
    for n, hop in enumerate(hops):
        if computer_account(hop.account):
            out[n] = {"why": "computer_account"}
        elif hop.method.startswith("flow:") and len(sources[(hop.dst, hop.method)]) >= SHARED_SOURCES:
            out[n] = {"why": "shared_service", "sources": len(sources[(hop.dst, hop.method)])}
    return out


SUMMARY_CLASSES = {"execution": "process_name", "configuration": "autorun_name", "device": "device_id",
                   "presence": "process_name"}   # presence: what was there, not what ran (F0)
SUMMARY_TOP = 5


def _class_summary(conn: Reader, base: Mapping[str, Any], budget: float) -> tuple[list[Finding], Any]:
    """Per host, what the execution, configuration (persistence), device and presence evidence holds: how many events,
    when, and the names seen most (F16). A summary to start from, informational: it accuses nothing.

    The database counts (``store/query.py`` ``class_summary``): every event of those classes, whatever
    their number. Read row by row it was the first two hundred thousand of them, and a count of those.
    The records a summary cites are one of each name it lists."""
    from casestrata.core import normalize

    rules = normalize.default()
    kinds = {event_type: rules.evidence_of(event_type) for event_type in rules.event_types(*SUMMARY_CLASSES)}
    found = q.class_summary(conn, base, kinds, SUMMARY_CLASSES, same_host=host_form, top=SUMMARY_TOP, budget=budget)
    out = [Finding(f"summary:{group.kind}", f"{group.kind} {group.count}건", group.host, "signal", "informational",
                   group.first_us, group.last_us, list(group.cites), basis="evidence_class",
                   detail={"count": group.count, "top": [{"name": name, "count": count} for name, count in group.top]})
           for group in found.items]
    return out, found


def brief(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *, pins: Iterable[str] = (),
          identity_mappings: Sequence[tuple[str, str]] = (), window_minutes: int = 30, limit: int = 50,
          budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Finding]:
    """``budget``: the time the whole brief has. Its six readings (the detections, the contradictions, the
    two kinds of movement, the anomalies, the summaries) share it: each is given its share of what is
    left when its turn comes, so what one does not use the later ones have. (Each had the whole budget
    to itself, and a brief of ten seconds took two minutes on a case where every part ran out.)"""
    base = Filter.of(flt).canonical()
    pinned = set(pins)
    window = max(1, int(window_minutes)) * 60 * SECOND
    rules = q.rules_info(conn)
    deadline = time.monotonic() + budget
    turns = [PARTS]

    def share() -> float:
        left = max(0.0, deadline - time.monotonic()) / turns[0]
        turns[0] = max(1, turns[0] - 1)
        return left
    detected = q.scan(conn, {**base, "detected": True}, budget=share(), include_rules=True)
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

    found_contra = contradictions.detect(conn, base, budget=share())
    stamps: list[Finding] = []
    for item in found_contra.items:
        made = Finding(f"contradiction:{item.kind}", item.kind, item.host, "signal",
                       "high" if item.kind in ("ran_unlogged", "export_only") else "medium", item.ts_us,
                       item.ts_us, list(item.cites), basis="contradiction", detail=item.detail)
        (stamps if made.kind == TIMESTOMP else findings).append(made)
    # the time mismatches: one a person pinned is a finding whatever their number; of the others the
    # latest stand for the rest (what was put on the disk last is what an intrusion would have put)
    kept = [f for f in stamps if pinned & set(f.cites)]
    others = sorted((f for f in stamps if not pinned & set(f.cites)),
                    key=lambda f: (f.first_us is None, -(f.first_us or 0), f.cites))
    findings += kept + others[:TIMESTOMPS_KEPT]
    if len(others) > TIMESTOMPS_KEPT:
        notes.append({"code": "timestomps_top", "listed": TIMESTOMPS_KEPT, "found": len(others),
                      "detail": f"파일 시각 불일치($SI<$FN) {len(others)}건 가운데 최근 {TIMESTOMPS_KEPT}건만 넣었다"
                                "(전부는 남은 후보의 타임스톰핑에 있다)"})
    moves = lateral.lateral_movement(conn, base, budget=share())
    routine = routine_moves(moves.items)
    for n, hop in enumerate(moves.items):
        detail = {"account": hop.account, "count": hop.count}
        if n in routine:
            detail["routine"] = routine[n]
        findings.append(Finding("lateral", f"{hop.method} {hop.src} -> {hop.dst}", hop.dst, "signal",
                                "low" if n in routine else "medium", hop.first_us, hop.last_us, list(hop.cites),
                                basis=hop.basis, detail=detail))
    if routine:
        notes.append({"code": "routine_moves", "found": len(routine),
                      "detail": f"컴퓨터 계정의 로그온과 호스트 {SHARED_SOURCES}대 이상이 함께 가는 서비스로의 흐름 "
                                f"{len(routine)}건은 도메인이 스스로 하는 통신일 수 있어 아래로 내렸다"
                                "(호스트 간 이동 목록에는 모두 있다)"})
    pivots = lateral.hybrid_pivot(conn, base, window_minutes=window_minutes, identity_mappings=identity_mappings,
                                  budget=share())
    for pivot in pivots.items:
        proven = pivot.corroborated_identity and pivot.confidence == "high"
        findings.append(Finding("hybrid_pivot", f"{pivot.bridge} {pivot.value}", host_form(pivot.onprem.host),
                                "corroborated" if proven else "signal", "high" if proven else "medium",
                                pivot.onprem.ts_us, pivot.cloud.ts_us, [pivot.onprem.cite, pivot.cloud.cite],
                                basis=pivot.basis, detail={"confidence": pivot.confidence, "count": pivot.count}))
    odd = anomaly.detect(conn, base, budget=share())
    for item in odd.items[:ANOMALIES_KEPT]:
        findings.append(Finding("anomaly", f"{item.kind} {item.value[:80]}", item.host, "signal", "low",
                                item.first_us, item.last_us, list(item.cites), basis="ranking",
                                detail={"score": item.score, **item.features}))
    if len(odd.items) > ANOMALIES_KEPT:
        notes.append({"code": "anomalies_top", "listed": ANOMALIES_KEPT, "found": len(odd.items),
                      "detail": "이상 징후는 점수가 높은 것만 넣었다(anomalies 도구에 전부 있다)"})

    summary, classes = _class_summary(conn, base, share())
    findings += summary

    for finding in findings:
        # A summary of a class (summary:<class>) counts events and accuses nothing: a pinned sample of it does
        # not make the count a finding the analyst checked.
        if pinned & set(finding.cites) and not finding.kind.startswith("summary:"):
            finding.tier, finding.basis = "analyst_verified", "analyst_pin"
    findings.sort(key=order)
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
    # The analyses it is made of stop on their own. The brief says so when its own scans ended, and also
    # when they stopped at the rows and an analysis ran out of time: the time is the reason said (stop_of),
    # because a brief cut by the time is worth making again.
    cut = [p.scan.stopped_by for p in (found_contra, moves, pivots, odd) if not p.scan.complete]
    stopped = stop_of(([] if out.scan.complete else [out.scan.stopped_by]) + cut)
    if cut and (out.scan.complete or stopped != out.scan.stopped_by):
        out = replace(out, scan=replace(out.scan, complete=False, stopped_by=stopped),
                      notes=out.notes + ({"code": "scan_incomplete", "stopped_by": stopped,
                                          "detail": "일부 분석이 예산 안에 끝나지 않았다"},))
    return out
