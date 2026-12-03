"""The second alpha test (2026-12-02): the screen of the remaining candidates froze the browser tab. A real
case had 10,218 open candidates and ``/api/candidates`` sent all of them in one answer of 6 MB, each
with the state of the person's handling worked out; the screen made a table row for each.

The answer is a page now: a hundred candidates unless asked otherwise, five hundred at most, with how
many there are of each kind and in each state so the screen can say what is left without the rows.
"""
from __future__ import annotations

import json
from contextlib import closing

import pytest

from casestrata.core import connect, reasoning, viewer
from casestrata.core.analysis import candidates as listing
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import candidates
from query_case import SECOND, T0, Case, reader, rec
from test_core_viewer import q, request


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def detections(case, rules: int) -> None:
    """One candidate for each rule (a rule matched on one machine), and one cleared log."""
    case.rules(*((f"r{n:04}", f"rule {n}", "high") for n in range(rules)))
    case.stream([rec(str(n), at=T0 + n * SECOND, rules=(f"r{n:04}",)) for n in range(rules)]
                + [rec("c", at=T0 + rules * SECOND, columns={"event_code": "1102"}, attrs={"record_id": 9})])
    candidates.refresh(case.conn)


def analysis(case):
    return closing(connect.open_analysis(case.dir, "mcp"))


def test_the_candidates_come_a_page_at_a_time_with_the_counts_of_all(case):
    detections(case, 130)
    with reader(case) as ev:
        first = listing.page(ev)
        assert (first["total"], first["limit"], first["offset"], len(first["items"]), first["has_more"]) == \
            (131, 100, 0, 100, True)
        assert first["counts_by_kind"] == {"detection": 130, "log_gap": 1}
        assert first["counts_by_state"] == {"open": 131}
        rest = listing.page(ev, offset=100)
        assert (len(rest["items"]), rest["has_more"], rest["offset"]) == (31, False, 100)
        seen = [c["candidate_uid"] for c in first["items"] + rest["items"]]
        assert len(set(seen)) == 131                              # no candidate twice, none left out
        assert seen == [c.candidate_uid for c in listing.list_candidates(ev).items]   # the order of the whole list
        some = listing.page(ev, kinds=("log_gap",), limit=5)
        assert (some["total"], [c["kind"] for c in some["items"]]) == (1, ["log_gap"])
        # the counts of the kinds are of every kind (the tabs of the screen), the chosen one or not
        assert some["counts_by_kind"] == {"detection": 130, "log_gap": 1}
        assert some["counts_by_state"] == {"open": 1}             # ... and the states are of the kind chosen


def test_the_counts_follow_what_the_analysis_says_of_each_candidate(case):
    detections(case, 3)
    with reader(case) as ev, analysis(case) as an:
        found = {c.target: c for c in listing.list_candidates(ev).items}
        hyp = reasoning.open_hypothesis(an, "t", "s")
        reasoning.cite(an, ev, "hypothesis", hyp, found["rule:r0000@ws01"].why["cites"][0], "supports")
        reasoning.propose_link(an, found["rule:r0001@ws01"].candidate_uid, "연결로 보인다")
        page = listing.page(ev, an)
        assert page["counts_by_state"] == {"explained": 1, "proposed": 1, "open": 2}
        only = listing.page(ev, an, states=("open",))
        assert (only["total"], {c["state"] for c in only["items"]}) == (2, {"open"})
        assert only["counts_by_state"] == {"explained": 1, "proposed": 1, "open": 2}   # of every state
        assert only["counts_by_kind"] == {"detection": 1, "log_gap": 1}                # of the states chosen
        assert only["kinds_present"] == ["detection", "log_gap"]


@pytest.mark.parametrize("bad", [{"limit": 0}, {"limit": 501}, {"limit": True}, {"offset": -1}, {"offset": "3"}])
def test_a_page_no_one_can_ask_for_is_refused(case, bad):
    detections(case, 2)
    with reader(case) as ev, pytest.raises(CaseStrataError) as refused:
        listing.page(ev, **bad)
    assert refused.value.code == "E_INVALID_PARAMS"


def test_a_page_past_the_end_is_empty_and_says_how_many_there_are(case):
    detections(case, 2)
    with reader(case) as ev:
        page = listing.page(ev, offset=50, limit=500)
    assert (page["items"], page["total"], page["has_more"]) == ([], 3, False)


def test_the_viewer_answers_with_a_page_and_judges_only_its_rows(case, monkeypatch):
    detections(case, 240)
    judged: list[str] = []
    real = viewer.digest.states_of

    def counted(ev, an, targets):       # the judgments of a page are read together (patch 4)
        targets = list(targets)
        judged.extend(uid for _, uid in targets)
        return real(ev, an, targets)

    monkeypatch.setattr(viewer.digest, "states_of", counted)
    server = viewer.serve(case.dir)
    port = server.server_address[1]
    try:
        status, body = request(port, "GET", "/api/candidates?" + q(states="open"))
        assert status == 200 and (body["total"], len(body["items"]), body["limit"]) == (241, 100, 100)
        assert len(judged) == 100                                 # it was every candidate of the case
        assert all("judgment" in item for item in body["items"])
        assert len(json.dumps(body)) < 200_000                    # 241 candidates were 150 KB a hundred ago
        for key in ("scan", "completeness", "generation", "notes", "counts_by_kind", "counts_by_state"):
            assert key in body
        status, more = request(port, "GET", "/api/candidates?" + q(states="open", offset=200, limit=500))
        assert status == 200 and len(more["items"]) == 41 and more["has_more"] is False
        status, refused = request(port, "GET", "/api/candidates?" + q(limit=9999))
        assert status == 400 and refused["code"] == "E_INVALID_PARAMS"
    finally:
        server.shutdown()
        server.server_close()


def test_what_is_left_for_a_person_is_counted_over_all_the_candidates_not_the_page(case):
    detections(case, 130)
    with reader(case) as ev:
        page = listing.page(ev, limit=10)
    notes = {n["code"]: n for n in page["notes"]}
    assert notes["left_for_a_person"]["count"] == 131
