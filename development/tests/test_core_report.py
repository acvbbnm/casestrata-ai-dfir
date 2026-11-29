"""The report, its seal and the impact list (design spec 10.7, 10.9, 9.4)."""
from __future__ import annotations

import csv
import io
from contextlib import closing

import pytest

from casestrata.core import board, connect, decide, digest, expect, impact, reasoning, report, seal
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
EVIL = "=HYPERLINK(\"http://x\")"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("1", at=T0, columns={"event_code": "4624", "outcome": "success", "actor_account": EVIL,
                                          "src_ip": "203.0.113.9"}),
                 rec("2", at=T0 + SECOND, columns={"event_code": "4688", "outcome": "success",
                                                   "actor_account": "-svc", "file_hash": "ab" * 32},
                     summary="<script>alert(1)</script>"),
                 rec("3", at=T0 + 2 * SECOND, columns={"event_code": "4625", "outcome": "failure",
                                                       "src_ip": "198.51.100.77"})])   # cited by an AI pin only
    yield made
    made.close()


def viewer(case):
    return closing(connect.open_analysis(case.dir, "viewer"))


def key_of(case):
    with viewer(case) as an, connect.immediate(an):
        return seal.create_key(an, "correct horse battery", params=FAST)


def cites(case):
    with reader(case) as ev:
        return [r["cite"] for r in store_query.select_events(ev).rows]


def adopt(case, key, kind, uid):
    with viewer(case) as an, reader(case) as ev:
        view = digest.review(ev, an, kind, uid, "adopt")["view_digest"]
        return decide.approve(ev, an, key, target_kind=kind, target_id=uid, decision="adopt", view_digest=view)


def drafted_chain(case):
    first, second = cites(case)[:2]
    with viewer(case) as an, reader(case) as ev:
        chain = board.chain(an, "AI 초안 사슬")
        board.add_step(an, ev, chain, first, "로그온")
        board.add_step(an, ev, chain, second, "실행")
    return chain


# --- sections ---------------------------------------------------------------------------------

def test_sections_are_versions_and_the_locked_one_is_written_by_nobody(case):
    with viewer(case) as an:
        assert report.save_section(an, "kisa", "1_overview", "AI 초안", origin="ai", author="ai") == 1
        assert report.save_section(an, "kisa", "1_overview", "사람이 고침", origin="human", author="human") == 2
        for who in ("ai", "human"):
            with pytest.raises(CaseStrataError) as locked:
                report.save_section(an, "kisa", report.LOCKED, "덮어쓰기", origin=who, author=who)
            assert locked.value.code == "E_LOCKED_SECTION"
        latest = {s["id"]: s["latest"] for s in report.sections(an)}
        assert latest["1_overview"]["body"] == "사람이 고침" and latest["1_overview"]["versions"] == 2
        assert [v["origin"] for v in report.history(an, "kisa", "1_overview")] == ["ai", "human"]


def test_a_no_trace_claim_must_rest_on_an_absent_check(case):
    with viewer(case) as an, reader(case) as ev:
        hyp = reasoning.open_hypothesis(an, "로그온", "로그온이 있었다")
        exp = reasoning.add_expectation(an, hyp, "4624", "expect_present", template_id="win_logon_success",
                                        params={"host": "ws01", "from_us": T0 - 3600 * SECOND, "to_us": T0 + 3600 * SECOND})
        expect.check_expected(ev, an, exp)
        run_id = an.execute("SELECT max(run_id) FROM inv_expectation_runs").fetchone()[0]
        with pytest.raises(CaseStrataError) as refused:
            report.save_section(an, "kisa", "4_detail", "흔적 없음", origin="ai", author="ai", negative_claims=[run_id])
    assert refused.value.code == "E_ABSENT_POLICY"


# --- impact list ------------------------------------------------------------------------------

def test_nothing_from_a_draft_is_confirmed_until_a_person_adopts_it(case):
    key = key_of(case)
    chain = drafted_chain(case)
    with viewer(case) as an, reader(case) as ev:
        before = impact.build(ev, an)
    assert before["items"] and {i["grade"] for i in before["items"]} == {"suspected"}
    assert before["header"]["sealed"] is False and before["header"]["chain_head"]["seq"] == 0
    adopt(case, key, "chain", chain)
    with viewer(case) as an, reader(case) as ev:
        after = impact.build(ev, an)
    grades = {(i["kind"], i["value"]): i["grade"] for i in after["items"]}
    assert grades[("ip", "203.0.113.9")] == "confirmed" and grades[("host", "ws01")] == "confirmed"
    assert after["header"]["chain_head"]["seq"] == 1
    # the person edits nothing, the AI adds a pin: its values stay suspected
    with viewer(case) as an, reader(case) as ev:
        board.pin(an, ev, cites(case)[2], "AI 핀")
        pinned = {(i["kind"], i["value"]): i["grade"] for i in impact.build(ev, an)["items"]
                  if any(s.startswith("pin:") for s in i["sources"])}
    assert pinned[("ip", "198.51.100.77")] == "suspected"


def test_a_stale_adoption_makes_its_items_suspected_again(case):
    key = key_of(case)
    chain = drafted_chain(case)
    adopt(case, key, "chain", chain)
    with viewer(case) as an, reader(case) as ev:
        steps = board.listing(an)["chains"][0]["steps"]
        board.edit(an, "chain_step", steps[0]["step_uid"], {"title": "사람이 고친 제목"}, origin="human")
        grades = {i["grade"] for i in impact.build(ev, an)["items"]}
    assert grades == {"suspected"}


def test_csv_cells_cannot_start_a_formula(case):
    key_of(case)
    drafted_chain(case)
    with viewer(case) as an, reader(case) as ev:
        text = impact.to_csv(impact.build(ev, an))
    lines = text.splitlines()
    assert lines[0].startswith("# ") and "sealed=false" in lines[1]
    rows = list(csv.DictReader(io.StringIO("\n".join(lines[2:]))))
    values = {r["value"] for r in rows}
    assert "'" + EVIL in values and "'-svc" in values and EVIL not in values
    assert all(not cell.startswith(impact.FORMULA_START) for r in rows for cell in r.values())


# --- the seal -----------------------------------------------------------------------------------

def test_a_sealed_report_is_stored_whole_and_renders_the_same_every_time(case):
    key = key_of(case)
    chain = drafted_chain(case)
    adopt(case, key, "chain", chain)
    with viewer(case) as an:
        report.save_section(an, "kisa", "4_detail", f"근거 {cites(case)[1]} <b>굵게</b> <script>x()</script>", origin="human",
                            author="human")
    with viewer(case) as an, reader(case) as ev:
        seen = decide.report_review(ev, an)
        approval, sha = decide.seal_report(ev, an, key, seen["view_digest"])
        assert sha == seen["snapshot_sha256"] and approval.decision == "seal"
        body = report.snapshot(an, sha)
        assert body["chain_head"]["seq"] == 1 and body["citations"] == [cites(case)[1]]
        assert body["locked"]["unhandled_candidates"] == [] and body["impact"]
        assert an.execute("SELECT count(*) FROM report_snapshots").fetchone()[0] == 1
        found = seal.verify_chain(an, seal.keyring(an, "correct horse battery"))
    assert [r.status for r in found["rows"]] == ["valid", "valid"]
    page = report.render_html(body)
    assert page == report.render_html(body) and report.render_markdown(body) == report.render_markdown(body)
    assert "<b>굵게</b>" not in page and "&lt;b&gt;굵게&lt;/b&gt;" in page and "<script" not in page and "&lt;script&gt;x()" in page


def test_a_change_after_the_preview_is_409_and_a_stale_basis_is_refused(case):
    key = key_of(case)
    chain = drafted_chain(case)
    adopt(case, key, "chain", chain)
    with viewer(case) as an, reader(case) as ev:
        seen = decide.report_review(ev, an)
        report.save_section(an, "kisa", "5_conclusion", "AI가 끼워 넣은 문장", origin="ai", author="ai")
        with pytest.raises(CaseStrataError) as mismatch:
            decide.seal_report(ev, an, key, seen["view_digest"])
        assert mismatch.value.code == "E_DIGEST_MISMATCH"
        steps = board.listing(an)["chains"][0]["steps"]
        board.edit(an, "chain_step", steps[0]["step_uid"], {"summary": "바뀜"}, origin="human")
        again = decide.report_review(ev, an)
        assert again["stale"]
        with pytest.raises(CaseStrataError) as stale:
            decide.seal_report(ev, an, key, again["view_digest"])
        assert stale.value.code == "E_SEAL_STALE"
        assert an.execute("SELECT count(*) FROM report_snapshots").fetchone()[0] == 0


def test_the_ai_cannot_edit_what_a_person_adopted(case):
    key = key_of(case)
    chain = drafted_chain(case)
    adopt(case, key, "chain", chain)
    with viewer(case) as an:
        with pytest.raises(CaseStrataError) as refused:
            board.edit(an, "chain", chain, {"name": "AI가 바꾼 이름"}, origin="ai")
    assert refused.value.code == "E_HUMAN_ONLY"
    with viewer(case) as an:
        step = board.listing(an)["chains"][0]["steps"][0]["step_uid"]
        with pytest.raises(CaseStrataError) as part:
            board.edit(an, "chain_step", step, {"title": "AI가 바꾼 단계"}, origin="ai")
    assert part.value.code == "E_HUMAN_ONLY"
