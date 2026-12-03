"""The attack flow screen's data (core/flow.py) and the ATT&CK technique of a kill chain step (redesign of
2026-11-29): tracks in time order, one arrow per change of place inside a chain, the steps by tactic and
technique, and a technique that is an ATT&CK ID or nothing."""
from __future__ import annotations

from contextlib import closing

import pytest

from casestrata.core import attack_areas, board, cli, connect, digest, flow, seal, decide
from casestrata.core import map as map_mod
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"
MINUTE = 60 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def test_a_chain_moving_between_hosts_is_one_arrow_its_steps_a_track_and_the_tactics_a_matrix(case):
    case.stream([rec("a", host="ws01", at=T0), rec("b", host="ws01", at=T0 + MINUTE),
                 rec("c", host="srv02", at=T0 + 2 * MINUTE)])
    with reader(case) as ev:
        rows = store_query.select_events(ev).rows
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        chain = board.chain(ai, "침입")
        board.add_step(ai, ev, chain, rows[0]["cite"], "피싱 문서 실행", stage="initial_access", technique="T1204.002",
                       summary="사용자가 첨부 문서를 열었다")
        board.add_step(ai, ev, chain, rows[2]["cite"], "PsExec로 srv02 실행", stage="lateral_movement", technique="t1021.002")
        board.add_step(ai, ev, chain, rows[1]["cite"], "자격 증명 덤프", stage="credential_access")
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        found = flow.build(ev, an)
    (track,) = found["tracks"]
    titles = [next(s["title"] for s in found["steps"] if s["step"] == uid) for uid in track["steps"]]
    assert titles == ["피싱 문서 실행", "자격 증명 덤프", "PsExec로 srv02 실행"]   # the records' times, not the order written
    assert {z["key"] for z in found["zones"]} == {"host:ws01", "host:srv02"}
    assert [(m["from"], m["to"], len(m["steps"])) for m in found["moves"]] == [("host:ws01", "host:srv02", 1)]
    by_tactic = {c["tactic"]: [t["technique"] for t in c["techniques"]] for c in found["matrix"]}
    assert by_tactic["initial_access"] == ["T1204.002"] and by_tactic["lateral_movement"] == ["T1021.002"]
    assert by_tactic["credential_access"] == [None] and by_tactic["impact"] == []
    assert next(c for c in found["matrix"] if c["tactic"] == "lateral_movement")["id"] == "TA0008"
    first = next(s for s in found["steps"] if s["title"] == "피싱 문서 실행")
    assert (first["summary"], first["state"], first["host"]) == ("사용자가 첨부 문서를 열었다", "ai", "ws01")


def test_two_chains_side_by_side_in_time_do_not_zigzag_between_their_hosts(case):
    case.stream([rec("a", host="ws01", at=T0), rec("b", host="srv02", at=T0 + MINUTE),
                 rec("c", host="ws01", at=T0 + 2 * MINUTE), rec("d", host="srv02", at=T0 + 3 * MINUTE)])
    with reader(case) as ev:
        rows = store_query.select_events(ev).rows
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        one, two = board.chain(ai, "ws01"), board.chain(ai, "srv02")
        for row in rows:
            board.add_step(ai, ev, one if row["host"] == "ws01" else two, row["cite"], row["host"])
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        assert flow.build(ev, an)["moves"] == []


@pytest.mark.parametrize("bad", ["T59", "TA0001", "T1059.1", "1059", "T1059.001x", 1059])
def test_a_technique_is_an_attack_id_or_nothing(case, bad):
    case.stream([rec("a", at=T0)])
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        chain = board.chain(ai, "사슬")
        cite = store_query.select_events(ev).rows[0]["cite"]
        with pytest.raises(CaseStrataError) as caught:
            board.add_step(ai, ev, chain, cite, "단계", technique=bad)
        step = board.add_step(ai, ev, chain, cite, "단계", technique="")
        board.edit(ai, "chain_step", step, {"technique": "T1059.001"})
        with pytest.raises(CaseStrataError):
            board.edit(ai, "chain_step", step, {"technique": "T1"})
    assert caught.value.code == "E_INVALID_PARAMS"
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        assert an.execute("SELECT technique FROM chain_steps").fetchone()[0] == "T1059.001"


def test_a_step_adopted_without_a_technique_stays_valid_and_one_given_later_makes_it_stale(case):
    case.stream([rec("a", at=T0)])
    with closing(connect.open_analysis(case.dir, "viewer")) as an, connect.immediate(an):
        key = seal.create_key(an, PASS, params=FAST)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        chain = board.chain(ai, "사슬")
        step = board.add_step(ai, ev, chain, store_query.select_events(ev).rows[0]["cite"], "단계")
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        # without a technique the body is the one approvals made before the column (schema 3) hashed: the
        # same six keys, so such an approval is not called stale after `casestrata migrate`
        bodies: dict = {}
        target, _, _ = digest._target(ev, an, "chain_step", step, None, bodies)
        assert set(bodies["body"]) == {"position", "stage", "cite", "title", "summary", "chain"}
        assert target["body_sha256"] == digest._sha(bodies["body"])
        seen = digest.review(ev, an, "chain_step", step, "adopt")["view_digest"]
        decide.approve(ev, an, key, target_kind="chain_step", target_id=step, decision="adopt", view_digest=seen)
        assert not digest.state_of(ev, an, "chain_step", step)["stale"]
    with closing(connect.open_analysis(case.dir, "viewer")) as an, connect.immediate(an):
        an.execute("UPDATE chain_steps SET technique = 'T1059' WHERE step_uid = ?", (step,))
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        assert digest.state_of(ev, an, "chain_step", step)["stale"]


def test_a_step_is_adopted_by_an_approval_in_force_of_it_or_of_its_chain_as_the_board_says(case):
    """The flow screen and the report's checklist said "adopted" of a step whose approval had gone stale,
    and not of the steps of a chain a person adopted whole: the board says the other way round."""
    case.stream([rec("a", at=T0), rec("b", at=T0 + MINUTE)])
    with closing(connect.open_analysis(case.dir, "viewer")) as an, connect.immediate(an):
        key = seal.create_key(an, PASS, params=FAST)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        rows = store_query.select_events(ev).rows
        chain = board.chain(ai, "사슬")
        first = board.add_step(ai, ev, chain, rows[0]["cite"], "첫 단계", stage="execution")
        board.add_step(ai, ev, chain, rows[1]["cite"], "둘째 단계", stage="persistence")

    cites = [r["cite"] for r in rows]

    def states():
        """The flow's states of the two steps; the map's points and bands and the attack areas say the same."""
        with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
            said = [s["state"] for s in sorted(flow.build(ev, an)["steps"], key=lambda s: s["position"])]
            drawn = map_mod.build(ev, an)
            points = {p["id"]: p["state"] for p in drawn["points"]}
            assert [points[c] for c in cites] == said, (points, said)
            counted = attack_areas._steps(ev, an)
            assert sum(c["adopted"] for c in counted.values()) == said.count("adopted"), counted
            return said

    def adopt(kind, uid):
        with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
            seen = digest.review(ev, an, kind, uid, "adopt")["view_digest"]
            decide.approve(ev, an, key, target_kind=kind, target_id=uid, decision="adopt", view_digest=seen)
    adopt("chain_step", first)
    assert states() == ["adopted", "ai"]
    with closing(connect.open_analysis(case.dir, "viewer")) as an, connect.immediate(an):
        an.execute("UPDATE chain_steps SET technique = 'T1059' WHERE step_uid = ?", (first,))
    assert states() == ["ai", "ai"]                     # its evidence changed: no longer adopted
    adopt("chain", chain)
    assert states() == ["adopted", "adopted"]


def test_the_migrate_command_says_a_current_case_is_current(case, capsys):
    assert cli.main(["migrate", str(case.dir)]) == 0
    assert capsys.readouterr().out.strip() == "current"


def test_the_ai_gives_its_own_step_a_technique_over_mcp_but_not_a_persons(case):
    from casestrata.core.mcp_server import Server
    case.stream([rec("a", at=T0)])
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        cite = store_query.select_events(ev).rows[0]["cite"]
        mine = board.add_step(ai, ev, board.chain(ai, "사슬"), cite, "AI 단계")
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        theirs = board.add_step(an, ev, board.chain(an, "사람", origin="human"), cite, "사람 단계", origin="human")

    def edit(server, uid):
        return server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "edit_step", "arguments": {"step_uid": uid, "technique": "t1566.001", "because": "기법 보강"}}})["result"]
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        done, refused = edit(server, mine), edit(server, theirs)
    assert done["isError"] is False and refused["isError"] is True
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        assert an.execute("SELECT technique, rev FROM chain_steps WHERE step_uid = ?", (mine,)).fetchone() == ("T1566.001", 2)
        assert an.execute("SELECT technique FROM chain_steps WHERE step_uid = ?", (theirs,)).fetchone() == (None,)
