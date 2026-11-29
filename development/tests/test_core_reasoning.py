"""The reasoning record in the analysis database, and the remaining candidates (core/reasoning.py,
core/ingest/candidates.py, core/analysis/candidates.py)."""
import sqlite3
from contextlib import closing

import pytest

from casestrata.core import connect, expect, reasoning
from casestrata.core.analysis import candidates as listing
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import candidates
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

HOUR = 3600 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def analysis(case, role="mcp"):
    return closing(connect.open_analysis(case.dir, role))


def first_cite(case):
    with reader(case) as conn:
        return store_query.select_events(conn).rows[0]["cite"]


def test_a_hypothesis_grows_expectations_citations_gaps_and_decisions_and_reads_back_as_a_tree(case):
    case.stream([rec("1", at=T0)])
    cite = first_cite(case)
    with analysis(case) as an, reader(case) as ev:
        root = reasoning.open_hypothesis(an, "침입 경로", "VPN으로 들어왔다")
        child = reasoning.open_hypothesis(an, "횡이동", "ws01에서 srv02로", parent_uid=root)
        exp = reasoning.add_expectation(an, child, "4624 유형 3", "expect_present", template_id="win_logon_success",
                                        params={"host": "ws01", "from_us": T0 - HOUR, "to_us": T0 + HOUR})
        reasoning.cite(an, ev, "expectation", exp, cite, "supports", note="로그온")
        reasoning.mark_gap(an, "VPN 로그 없음", "not_collected", hypothesis_uid=root)
        reasoning.record_decision(an, "다음은?", "srv02", "로그온 기록", options=["srv02", "db01"], hypothesis_uid=child)
        assert reasoning.update_hypothesis(an, root, statement="VPN 계정 탈취로 들어왔다") == 2
        assert reasoning.update_hypothesis(an, root, status="supported", reason="인용 1건") == 2
        expect.check_expected(ev, an, exp)
        found = reasoning.tree(an)
    (top,) = found
    assert top["proposed_status"] == "supported" and top["rev"] == 2 and top["gaps"][0]["reason"] == "not_collected"
    (kid,) = top["children"]
    assert kid["expectations"][0]["latest"]["result"] == "present"
    assert kid["citations"][0]["cite"] == cite and kid["decisions"][0]["chosen"] == "srv02"


def test_a_citation_of_evidence_that_is_not_there_is_refused(case):
    case.stream([rec("1")])
    case.stream([rec("2", at=T0 + SECOND)], seal=False)
    with analysis(case) as an, reader(case) as ev:
        hyp = reasoning.open_hypothesis(an, "t", "s")
        for bad, code in (("ev:" + "0" * 32, "E_CITE_NOT_FOUND"), ("nonsense", "E_INVALID_PARAMS"),
                          ("st:" + "0" * 64, "E_INVALID_PARAMS")):
            with pytest.raises(CaseStrataError) as found:
                reasoning.cite(an, ev, "hypothesis", hyp, bad, "supports")
            assert found.value.code == code
        with pytest.raises(CaseStrataError) as found:
            reasoning.cite(an, ev, "hypothesis", "hyp_missing", first_cite(case), "supports")
        assert found.value.code == "E_NOT_FOUND"


def test_an_expectation_is_checked_when_it_is_made_and_never_changed_after(case):
    with analysis(case) as an:
        hyp = reasoning.open_hypothesis(an, "t", "s")
        for kwargs in ({"template_id": "nope", "params": {}}, {"template_id": "win_logon_success", "params": {}},
                       {"predicate": {"host": "x"}}, {}):
            with pytest.raises(CaseStrataError):
                reasoning.add_expectation(an, hyp, "d", "expect_absent", **kwargs)
        uid = reasoning.add_expectation(an, hyp, "d", "expect_absent", predicate={"hosts": ["ws01"]})
        with pytest.raises(sqlite3.DatabaseError), connect.immediate(an):
            an.execute("UPDATE inv_expectations SET description = 'x' WHERE expectation_uid = ?", (uid,))


def test_the_ai_cannot_write_a_judgment(case):
    with analysis(case) as an, pytest.raises(sqlite3.DatabaseError):
        with connect.immediate(an):
            an.execute("INSERT INTO candidate_reviews (approval_uid, candidate_uid, decision, created_at) "
                       "VALUES ('apr', 'cand_x', 'linked', 'now')")


def test_candidates_are_computed_from_the_evidence_and_stand_by_what_the_analysis_says(case):
    case.rules(("r1", "odd logon", "high"))
    case.stream([rec("1", at=T0, rules=("r1",)), rec("c", at=T0 + SECOND, columns={"event_code": "1102"},
                                                      attrs={"record_id": 9})])
    candidates.refresh(case.conn)
    with reader(case) as ev:
        found = {c.kind: c for c in listing.list_candidates(ev).items}
    assert set(found) == {"detection", "log_gap"} and found["detection"].state == "open"
    assert found["detection"].target == "rule:r1@ws01"
    cite = found["detection"].why["cites"][0]
    with analysis(case) as an, reader(case) as ev:
        hyp = reasoning.open_hypothesis(an, "t", "s")
        reasoning.cite(an, ev, "hypothesis", hyp, cite, "supports")
        reasoning.propose_link(an, found["log_gap"].candidate_uid, "안티포렌식으로 보인다")
        listed = {c.kind: c for c in listing.list_candidates(ev, an).items}
        notes = {n["code"]: n for n in listing.list_candidates(ev, an).notes}
    assert listed["detection"].state == "explained" and listed["log_gap"].state == "proposed"
    assert notes["left_for_a_person"]["count"] == 2   # explained is not handled: a person still decides


def test_a_candidate_the_evidence_no_longer_holds_goes_inactive_not_away(case):
    case.rules(("r1", "odd logon", "high"))
    case.stream([rec("1", at=T0, rules=("r1",))])
    candidates.refresh(case.conn)
    case.conn.execute("DELETE FROM detections")
    candidates.refresh(case.conn)
    assert case.conn.execute("SELECT kind, active FROM candidates").fetchall() == [("detection", 0)]
