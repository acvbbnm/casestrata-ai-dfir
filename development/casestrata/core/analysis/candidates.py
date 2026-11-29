"""The remaining candidates and where each stands (Evidence Atlas ``candidates.py`` written again; design spec 7.3).

The engine computes the candidates from the evidence (``core/ingest/candidates.py``). Where each
stands comes from the analysis database when it is read:

    handled      a person decided it (linked, unrelated, more): an approval-backed review. Only a
                 person handles a candidate (architecture 3, "남은 후보 처리")
    explained    the reasoning cites one of its records, but no person has decided it
    proposed     the AI proposed a link, no more
    open         nothing yet

``explained`` is not ``handled``: a citation is an author's claim, and the candidate stays in the
count of what is left for a person.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from casestrata.core import reasoning
from casestrata.core.query import AnalysisResult, Reader
from casestrata.core.store import query as q

STATES = ("handled", "explained", "proposed", "open")


@dataclass
class Candidate:
    candidate_uid: str
    kind: str
    target: str
    state: str
    why: dict[str, Any]
    cited_by: list[dict[str, Any]] = field(default_factory=list)
    review: dict[str, Any] | None = None
    proposals: list[dict[str, Any]] = field(default_factory=list)


def list_candidates(evidence: Reader, analysis: Reader | None = None, *, kinds: tuple[str, ...] = (),
                    states: tuple[str, ...] = ()) -> AnalysisResult[Candidate]:
    from casestrata.core.errors import CaseStrataError
    from casestrata.core.ingest.candidates import KINDS
    bad = [k for k in kinds if k not in KINDS] + [s for s in states if s not in STATES]
    if bad:
        raise CaseStrataError("E_INVALID_PARAMS", "모르는 후보 종류나 상태입니다", {"values": bad[:10]})
    found = q.candidates_of(evidence, kinds=kinds)
    cited = reasoning.cited_keys(analysis) if analysis is not None else {}
    handled = reasoning.candidate_handling(analysis) if analysis is not None else {}
    items = []
    for row in found.items:
        why = dict(row.why)
        by = [entry for cite in why.get("cites") or () for entry in cited.get(cite, ())]
        info = handled.get(row.candidate_uid, {})
        state = ("handled" if info.get("review") else "explained" if by else
                 "proposed" if info.get("proposals") else "open")
        if states and state not in states:
            continue
        items.append(Candidate(row.candidate_uid, row.kind, row.target, state, why, by, info.get("review"),
                               info.get("proposals", [])))
    order = {s: i for i, s in enumerate(reversed(STATES))}
    items.sort(key=lambda c: (order[c.state], c.kind, c.target))
    notes = list(found.notes)
    if analysis is None:
        notes.append({"code": "analysis_not_read", "detail": "분석 DB를 읽지 않아 모든 후보를 open으로 보였다"})
    left = sum(1 for c in items if c.state != "handled")
    notes.append({"code": "left_for_a_person", "count": left})
    return AnalysisResult(tuple(items), found.scan, found.completeness, found.coverage, found.generation,
                          found.params_sha256, tuple(notes))
