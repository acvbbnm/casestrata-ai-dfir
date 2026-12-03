"""A kill chain checked against the evidence it cites (requirement FR-06.4; core/chaincheck.py): what
the evidence contradicts fails, what cannot be told or needs a person's look warns, and the tool an AI
runs leaves the answers in ``inv_checks``."""
from __future__ import annotations

import json
from contextlib import closing

import pytest

from casestrata.core import board, chaincheck, connect, reasoning
from casestrata.core.errors import CaseStrataError
from casestrata.core.mcp_server import Server
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

MINUTE = 60 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def cites(case):
    with reader(case) as ev:
        return {row["summary"]: row["cite"] for row in store_query.select_events(ev).rows}


def chain_of(case, steps, links=()):
    """A chain an AI drafts: ``steps`` are (title, cite), ``links`` (from title, to title, basis)."""
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        chain = board.chain(ai, "침입")
        uids = {title: board.add_step(ai, ev, chain, cite, title) for title, cite in steps}
        for cause, effect, basis in links:
            board.link(ai, chain, uids[cause], uids[effect], basis, "이어진다")
    return chain, uids


def verified(case, chain=None):
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        return chaincheck.verify(ev, an, chain)


def answers(found, check):
    (chain,) = found["chains"]
    return next(c for c in chain["checks"] if c["check"] == check)


def codes(found, check):
    return [(item["result"], item["code"]) for item in answers(found, check)["items"]]


def test_a_chain_whose_links_the_evidence_bears_passes_every_check(case):
    case.stream([rec("a", at=T0, summary="logon", columns={"event_code": "4624", "session_id": "0x3e7"}),
                 rec("b", at=T0 + MINUTE, summary="process", columns={"event_code": "4688", "session_id": "0x3e7"})])
    found_cites = cites(case)
    chain, _ = chain_of(case, [("로그온", found_cites["logon"]), ("실행", found_cites["process"])],
                        [("로그온", "실행", "direct_reference")])
    found = verified(case, chain)
    (one,) = found["chains"]
    assert (one["chain"], one["steps"], one["links"], one["result"]) == (chain, 2, 1, "pass")
    assert [c["check"] for c in one["checks"]] == list(chaincheck.CHECKS)
    assert all(c["result"] == "pass" and c["items"] == [] for c in one["checks"])


def test_an_effect_before_its_cause_fails_and_a_guessed_time_only_warns(case):
    case.stream([rec("a", at=T0, summary="early"), rec("b", at=T0 + MINUTE, summary="late"),
                 rec("d", at=None, naive_at=T0, summary="untimed")])
    # the time of an export is what the product says it was: a guess as to which of two came first
    case.stream([rec("c", at=T0 - MINUTE, summary="guessed", derived=True)], root=case.export_root)
    c = cites(case)
    chain, uids = chain_of(case, [("늦은 것", c["late"]), ("이른 것", c["early"]), ("추정", c["guessed"]), ("미상", c["untimed"])],
                           [("늦은 것", "이른 것", "temporal_hypothesis"),      # the cause is a minute after its effect
                            ("이른 것", "추정", "temporal_hypothesis"),          # so is this one, but one time is a guess
                            ("이른 것", "늦은 것", "temporal_hypothesis"),       # in order
                            ("이른 것", "미상", "temporal_hypothesis")])         # one has no time
    found = verified(case, chain)
    assert codes(found, "time_order") == [("fail", "effect_before_cause"), ("warn", "order_unsure"), ("warn", "time_unknown")]
    first = answers(found, "time_order")["items"][0]
    assert first["steps"] == [uids["늦은 것"], uids["이른 것"]] and first["cites"] == [c["late"], c["early"]]
    assert answers(found, "time_order")["result"] == "fail" and found["chains"][0]["result"] == "fail"


def test_a_basis_that_says_more_than_the_two_records_carry_warns(case):
    case.stream([rec("a", at=T0, summary="one", columns={"event_code": "4624", "target_account": "alice"}),
                 rec("b", at=T0 + MINUTE, summary="two", columns={"event_code": "4688", "process_path": "c:\\x.exe"}),
                 rec("c", at=T0 + 2 * MINUTE, summary="three", columns={"event_code": "4688", "actor_account": "ALICE"})])
    case.stream([rec("d", at=T0 + 3 * MINUTE, summary="four", artifact="syslog", channel="auth", columns={})],
                artifact="syslog")
    c = cites(case)
    chain, _ = chain_of(case, [("하나", c["one"]), ("둘", c["two"]), ("셋", c["three"]), ("넷", c["four"])],
                        [("하나", "둘", "direct_reference"),                    # nothing in common
                         ("하나", "셋", "direct_reference"),                    # the same account, written in another case
                         ("하나", "둘", "cross_artifact_corroboration"),        # both of the Security log of one machine
                         ("하나", "넷", "cross_artifact_corroboration"),        # two logs
                         ("하나", "둘", "temporal_hypothesis")])                # claims nothing more
    assert codes(verified(case, chain), "basis") == [("warn", "no_shared_value"), ("warn", "same_log")]


def test_a_gap_of_a_log_over_a_step_or_between_two_linked_steps_warns(case):
    case.stream([rec("a", at=T0, summary="before"), rec("b", at=T0 + 10 * MINUTE, summary="after"),
                 rec("c", at=T0 + 4 * MINUTE, summary="inside")])
    with connect.immediate(case.conn):
        case.conn.execute("INSERT INTO unit_gaps (unit_id, start_us, end_us, kind) VALUES "
                          "((SELECT unit_id FROM log_units LIMIT 1), ?, ?, 'log_cleared')",
                          (T0 + 3 * MINUTE, T0 + 5 * MINUTE))
    c = cites(case)
    chain, uids = chain_of(case, [("앞", c["before"]), ("뒤", c["after"])], [("앞", "뒤", "temporal_hypothesis")])
    found = verified(case, chain)
    assert codes(found, "log_gap") == [("warn", "gap_between")]
    assert "evtx/Security (log_cleared)" in answers(found, "log_gap")["items"][0]["detail"]
    inside, _ = chain_of(case, [("안", c["inside"])])
    assert codes(verified(case, inside), "log_gap") == [("warn", "step_in_gap")]


def test_a_step_that_rests_on_a_hypothesis_nobody_judged_or_with_an_open_rival_warns(case):
    case.stream([rec("a", summary="one")])
    c = cites(case)
    chain, uids = chain_of(case, [("하나", c["one"])])
    with closing(connect.open_analysis(case.dir, "mcp")) as ai:
        question = reasoning.open_hypothesis(ai, "어떻게 들어왔나", "침투 경로")
        mine = reasoning.open_hypothesis(ai, "피싱", "첨부 문서", parent_uid=question)
        reasoning.open_hypothesis(ai, "VPN 계정 탈취", "유출된 계정", parent_uid=question)
        board.refer(ai, uids["하나"], "hypothesis", mine)
    found = verified(case, chain)
    assert codes(found, "reviewed") == [("warn", "not_judged"), ("warn", "rival_open")]
    assert answers(found, "reviewed")["items"][0]["steps"] == [uids["하나"]]


def test_a_citation_that_no_longer_reads_fails_and_one_reinterpreted_since_warns(case):
    case.stream([rec("a", summary="one"), rec("b", summary="two")])
    c = cites(case)
    chain, uids = chain_of(case, [("하나", c["one"]), ("둘", c["two"])])
    with closing(connect.open_analysis(case.dir, "viewer")) as an, connect.immediate(an):
        an.execute("UPDATE chain_steps SET cite = ? WHERE step_uid = ?", ("ev:" + "0" * 32, uids["하나"]))
        an.execute("UPDATE chain_steps SET cite_rev = cite_rev + 7 WHERE step_uid = ?", (uids["둘"],))
    found = verified(case, chain)
    assert codes(found, "citation") == [("fail", "citation_gone"), ("warn", "reinterpreted")]
    assert found["chains"][0]["result"] == "fail"


def test_every_chain_is_checked_when_none_is_named_and_an_unknown_one_is_refused(case):
    case.stream([rec("a", summary="one")])
    c = cites(case)
    first, _ = chain_of(case, [("하나", c["one"])])
    second, _ = chain_of(case, [("하나", c["one"])])
    assert [chain["chain"] for chain in verified(case)["chains"]] == [first, second]
    with pytest.raises(CaseStrataError) as refused:
        verified(case, "chn_none")
    assert refused.value.code == "E_NOT_FOUND"


def test_the_tool_an_ai_runs_leaves_what_it_found_in_the_record_of_checks(case):
    case.stream([rec("a", at=T0, summary="early"), rec("b", at=T0 + MINUTE, summary="late")])
    c = cites(case)
    chain, _ = chain_of(case, [("늦은 것", c["late"]), ("이른 것", c["early"])], [("늦은 것", "이른 것", "direct_reference")])
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                       "params": {"clientInfo": {"name": "test", "version": "1"}}})
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "verify_chain", "arguments": {"chain_uid": chain}}})
        body = json.loads(reply["result"]["content"][0]["text"])
        assert reply["result"]["isError"] is False and body["recorded"] == len(chaincheck.CHECKS)
        assert body["chains"][0]["result"] == "fail"
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        rows = an.execute("SELECT target_kind, target_id, check_kind, result, origin, detail, cites_json FROM inv_checks "
                          "ORDER BY check_id").fetchall()
        assert [(r[2], r[3]) for r in rows] == [("citation", "pass"), ("time_order", "fail"), ("basis", "warn"),
                                               ("log_gap", "pass"), ("reviewed", "pass")]
        assert {(r[0], r[1], r[4]) for r in rows} == {("chain", chain, "system")}
        failed = rows[1]
        assert json.loads(failed[5])[0]["code"] == "effect_before_cause" and sorted(json.loads(failed[6])) == sorted(c.values())
        assert rows[0][5] is None                                    # a check that passed says nothing more
        assert [r["check"] for r in chaincheck.recorded(an)] == list(reversed(chaincheck.CHECKS))
        with pytest.raises(Exception, match="E_IMMUTABLE"):         # the record is added to, never rewritten
            an.execute("UPDATE inv_checks SET result = 'pass'")
