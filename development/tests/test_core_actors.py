"""Attackers (Phase E, E2): the AI proposes, a person adopts through the approval chain."""
import json
from contextlib import closing

import pytest

from casestrata.core import actors, connect, decide, digest, seal
from casestrata.core.errors import CaseStrataError
from casestrata.core.mcp_server import Server
from query_case import SECOND, T0, Case, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec(str(i), at=T0 + i * SECOND, columns={"event_code": "4624", "target_account": "kim"})
                 for i in range(3)])
    yield made
    made.close()


def an_of(case):
    return closing(connect.open_analysis(case.dir, "viewer"))


def judge(case, key, uid, decision="adopt", **kw):
    with an_of(case) as an, reader(case) as ev:
        seen = digest.review(ev, an, "actor", uid, decision, proposal=kw.get("proposal"))["view_digest"]
        return decide.approve(ev, an, key, target_kind="actor", target_id=uid, decision=decision, view_digest=seen, **kw)


def key_of(case):
    with an_of(case) as an, connect.immediate(an):
        return seal.create_key(an, PASS, params=FAST)


def state(case, uid):
    with an_of(case) as an, reader(case) as ev:
        return digest.state_of(ev, an, "actor", uid)


def test_an_adopted_attacker_goes_stale_when_its_members_change_but_not_when_it_is_renamed(case):
    key = key_of(case)
    with closing(connect.open_analysis(case.dir, "mcp")) as an:
        uid = actors.propose(an, "흐름 A", ["host:WS01", "account:kim"], rationale="같은 계정과 장비")
    judge(case, key, uid)
    assert state(case, uid)["stale"] is False
    with an_of(case) as an:
        actors.label(an, uid, name="랜섬웨어 조직", color=3)
    assert state(case, uid)["stale"] is False
    with closing(connect.open_analysis(case.dir, "mcp")) as an:
        assert actors.assign(an, uid, add=["ip:10.0.0.5"]) == 2
    assert state(case, uid)["stale"] is True


def test_one_point_may_belong_to_two_attackers_and_a_bad_ref_is_refused(case):
    with an_of(case) as an:
        a = actors.propose(an, "A", ["ip:203.0.113.7"], origin="human")
        b = actors.propose(an, "B", ["ip:203.0.113.7"], origin="human")
        found = {x["actor_uid"]: x for x in actors.listing(an)}
        assert found[a]["members"] == found[b]["members"] == ["ip:203.0.113.7"]
        assert found[a]["color"] != found[b]["color"]
        with pytest.raises(CaseStrataError):
            actors.propose(an, "C", ["no kind"])
        with pytest.raises(CaseStrataError):
            actors.label(an, a, color=12)


def test_the_ai_proposes_and_assigns_through_mcp_but_cannot_adopt(case):
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        names = {t["name"] for t in server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
        assert {"actors", "propose_actor", "assign_actor"} <= names and "adopt_actor" not in names
        reply = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "propose_actor", "arguments": {"name": "A", "members": ["host:WS01"], "rationale": "r",
                                                   "because": "다른 도구를 쓴다"}}})
        body = json.loads(reply["result"]["content"][0]["text"])
        with closing(connect.open_analysis(case.dir, "mcp")) as an:
            with pytest.raises(Exception):
                an.execute("INSERT INTO approvals (seq) VALUES (1)")
            step = an.execute("SELECT found_refs FROM explore_steps WHERE tool_name = 'propose_actor'").fetchone()
        assert json.loads(step[0]) == [f"actor:{body['actor_uid']}"]
