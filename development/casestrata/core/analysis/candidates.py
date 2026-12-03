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

from dataclasses import asdict, dataclass, field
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


LIMIT_DEFAULT = 100
LIMIT_MAX = 500


def _checked(kinds: tuple[str, ...], states: tuple[str, ...]) -> None:
    from casestrata.core.errors import CaseStrataError
    from casestrata.core.ingest.candidates import KINDS
    bad = [k for k in kinds if k not in KINDS] + [s for s in states if s not in STATES]
    if bad:
        raise CaseStrataError("E_INVALID_PARAMS", "모르는 후보 종류나 상태입니다", {"values": bad[:10]})


def _standing(evidence: Reader, analysis: Reader | None, kinds: tuple[str, ...]):
    """Every candidate of ``kinds`` with where it stands, in the order they are listed, and what the
    engine's listing said beside them."""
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
        items.append(Candidate(row.candidate_uid, row.kind, row.target, state, why, by, info.get("review"),
                               info.get("proposals", [])))
    order = {s: i for i, s in enumerate(reversed(STATES))}
    items.sort(key=lambda c: (order[c.state], c.kind, c.target))
    notes = list(found.notes)
    if analysis is None:
        notes.append({"code": "analysis_not_read", "detail": "분석 DB를 읽지 않아 모든 후보를 open으로 보였다"})
    return found, items, notes


def list_candidates(evidence: Reader, analysis: Reader | None = None, *, kinds: tuple[str, ...] = (),
                    states: tuple[str, ...] = ()) -> AnalysisResult[Candidate]:
    _checked(kinds, states)
    found, items, notes = _standing(evidence, analysis, kinds)
    if states:
        items = [c for c in items if c.state in states]
    left = sum(1 for c in items if c.state != "handled")
    notes.append({"code": "left_for_a_person", "count": left})
    return AnalysisResult(tuple(items), found.scan, found.completeness, found.coverage, found.generation,
                          found.params_sha256, tuple(notes))


def page(evidence: Reader, analysis: Reader | None = None, *, kinds: tuple[str, ...] = (),
         states: tuple[str, ...] = (), limit: int | None = None, offset: int = 0) -> dict[str, Any]:
    """One page of the candidates (``LIMIT_DEFAULT`` of them, ``LIMIT_MAX`` at most) and the counts of all.

    A case has ten thousand candidates and a screen shows a hundred: the rest is said as numbers.
    ``counts_by_kind`` is of every kind among the states chosen and ``counts_by_state`` of every state
    among the kinds chosen (each is what the other choice would give), ``kinds_present`` the kinds the
    case has at all, ``total`` how many match both. What is left for a person is counted over all that
    match, not over the page."""
    from casestrata.core.errors import CaseStrataError
    from casestrata.core.ingest.candidates import KINDS
    _checked(kinds, states)
    limit = LIMIT_DEFAULT if limit is None else limit
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= LIMIT_MAX:
        raise CaseStrataError("E_INVALID_PARAMS", f"limit은 1~{LIMIT_MAX}입니다", {"field": "limit"})
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise CaseStrataError("E_INVALID_PARAMS", "offset은 개수입니다", {"field": "offset"})
    found, every, notes = _standing(evidence, analysis, ())
    by_kind: dict[str, int] = {}
    by_state: dict[str, int] = {}
    present: set[str] = set()
    matching = []
    for c in every:
        present.add(c.kind)
        of_kind = not kinds or c.kind in kinds
        of_state = not states or c.state in states
        if of_state:
            by_kind[c.kind] = by_kind.get(c.kind, 0) + 1
        if of_kind:
            by_state[c.state] = by_state.get(c.state, 0) + 1
        if of_kind and of_state:
            matching.append(c)
    notes.append({"code": "left_for_a_person", "count": sum(1 for c in matching if c.state != "handled")})
    shown = matching[offset:offset + limit]
    return {"items": [asdict(c) for c in shown], "total": len(matching), "limit": limit, "offset": offset,
            "has_more": offset + len(shown) < len(matching),
            "counts_by_kind": {k: by_kind[k] for k in KINDS if k in by_kind},
            "counts_by_state": {s: by_state[s] for s in STATES if s in by_state},
            "kinds_present": [k for k in KINDS if k in present],
            "scan": asdict(found.scan), "completeness": found.completeness, "generation": found.generation,
            "params_sha256": found.params_sha256, "notes": notes}
