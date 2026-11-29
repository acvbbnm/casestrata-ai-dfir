"""The investigation map (Phase E, E3 and E5): a simulated AI session becomes points, lines, states,
order, attackers and kill chain bands."""
import http.client
import json
from contextlib import closing

import pytest

from casestrata.core import actors, board, connect, decide, digest, map as map_mod, reasoning, seal, viewer
from casestrata.core.mcp_server import Server
from query_case import SECOND, T0, Case, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("vpn", at=T0, columns={"event_code": "4624", "target_account": "kim", "src_ip": "203.0.113.7"},
                     summary="kim VPN 로그온"),
                 rec("rdp", at=T0 + 60 * SECOND, columns={"event_code": "4624", "target_account": "kim",
                                                         "logon_type": 10}, summary="kim 원격 로그온"),
                 rec("priv", at=T0 + 120 * SECOND, columns={"event_code": "4672", "target_account": "kim"},
                     summary="kim 특수 권한"),
                 rec("local", at=None, naive_at=T0, columns={"event_code": "1"}, summary="시간대 없는 기록")])
    yield made
    made.close()


def call(server, tool, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": tool, "arguments": arguments}})
    body = json.loads(reply["result"]["content"][0]["text"])
    assert not reply["result"]["isError"], body
    return body


def cites(case):
    with reader(case) as ev:
        from casestrata.core.store import query
        return {r["summary"]: r["cite"] for r in query.select_events(ev).rows}


def session(case):
    """An AI that starts from the privilege event, goes back to the remote logon, weighs two ways in and
    drops one, looks for an account that is not there, and drafts a chain."""
    found = cites(case)
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        priv = found["kim 특수 권한"]
        call(server, "query_events", filter={"targets": ["kim"]}, because="권한 상승 알림의 계정부터",
             **{"from": [priv]})
        rdp = found["kim 원격 로그온"]
        call(server, "get_event", cite=rdp, **{"from": [priv]}, because="권한 상승 직전 로그온")
        phish = call(server, "open_hypothesis", title="피싱 메일", statement="메일로 들어왔다", **{"from": [rdp]},
                     because="원격 로그온 전 경로")["hypothesis_uid"]
        vpn_h = call(server, "open_hypothesis", title="VPN 계정 탈취", statement="VPN으로 들어왔다",
                     **{"from": [rdp]}, because="외부 IP")["hypothesis_uid"]
        call(server, "update_hypothesis", hypothesis_uid=phish, status="refuted", reason="메일 기록이 없다")
        call(server, "query_events", filter={"targets": ["nobody"]}, **{"from": ["account:nobody"]}, because="공범?")
        chain = call(server, "draft_chain", name="흐름 A")["chain_uid"]
        s1 = call(server, "draft_step", chain_uid=chain, cite=found["kim VPN 로그온"], title="VPN 로그온",
                  stage="initial access")["step_uid"]
        s2 = call(server, "draft_step", chain_uid=chain, cite=rdp, title="원격 접속", stage="lateral movement")["step_uid"]
        s3 = call(server, "draft_step", chain_uid=chain, cite=priv, title="권한 상승", stage="권한 상승")["step_uid"]
        call(server, "draft_link", chain_uid=chain, from_step=s1, to_step=s2, basis="direct_reference",
             rationale="같은 계정")
        call(server, "draft_link", chain_uid=chain, from_step=s2, to_step=s3, basis="temporal_hypothesis",
             rationale="시간상 앞뒤")
        actor = call(server, "propose_actor", name="A", members=[f"step:{s1}", f"step:{s2}", f"step:{s3}"],
                     rationale="같은 계정")["actor_uid"]
    return {"priv": priv, "rdp": rdp, "phish": phish, "vpn_h": vpn_h, "steps": (s1, s2, s3), "actor": actor,
            "vpn": found["kim VPN 로그온"], "local": found["시간대 없는 기록"]}


def build(case):
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        return map_mod.build(ev, an)


def test_a_session_becomes_a_map_with_four_states_order_and_a_star(case):
    made = session(case)
    found = build(case)
    points = {p["id"]: p for p in found["points"]}
    assert points[made["priv"]]["star"] and not points[made["rdp"]]["star"]
    assert points[f"hyp:{made['phish']}"]["state"] == "closed"
    assert points[f"hyp:{made['phish']}"]["why"] == {"considered": "원격 로그온 전 경로", "closed": "메일 기록이 없다"}
    assert points[f"hyp:{made['vpn_h']}"]["state"] == "hypothesis"
    assert points[made["rdp"]]["state"] == "ai"
    dead = [p for p in found["points"] if p["kind"] == "dead_end"]
    assert len(dead) == 1 and dead[0]["state"] == "closed"
    assert points[made["vpn"]]["order"] < points[made["rdp"]]["order"] < points[made["priv"]]["order"]
    explore = [l for l in found["lines"] if l["kind"] == "explore" and l["from"] == made["priv"]]
    assert {l["to"] for l in explore} >= {made["rdp"]} and explore[0]["because"]
    bases = {l["basis"] for l in found["lines"] if l["kind"] == "chain"}
    assert bases == {"direct_reference", "temporal_hypothesis"}


def test_the_bands_follow_the_attacker_and_adoption_darkens_points_and_lines(case):
    made = session(case)
    found = build(case)
    band = next(b for b in found["bands"] if b["actor"] == made["actor"])
    assert [s["stage"] for s in band["stages"]] == ["initial_access", "lateral_movement", "privilege_escalation"]
    assert {s["state"] for s in band["stages"]} == {"ai"}
    with closing(connect.open_analysis(case.dir, "viewer")) as an, connect.immediate(an):
        key = seal.create_key(an, PASS, params=FAST)
    for kind, uid in (("chain_step", made["steps"][0]), ("actor", made["actor"])):
        with closing(connect.open_analysis(case.dir, "viewer")) as an, reader(case) as ev:
            seen = digest.review(ev, an, kind, uid, "adopt")["view_digest"]
            decide.approve(ev, an, key, target_kind=kind, target_id=uid, decision="adopt", view_digest=seen)
    found = build(case)
    points = {p["id"]: p for p in found["points"]}
    assert points[made["vpn"]]["state"] == "adopted" and points[made["rdp"]]["state"] == "ai"
    assert next(a for a in found["actors"] if a["actor_uid"] == made["actor"])["state"] == "adopted"
    assert made["actor"] in points[made["vpn"]]["actors"]


def test_a_point_without_a_zone_goes_to_the_undated_lane(case):
    with closing(connect.open_analysis(case.dir, "mcp")) as an, reader(case) as ev:
        board.pin(an, ev, cites(case)["시간대 없는 기록"], "현지 시각만 있는 기록")
    found = build(case)
    assert found["undated"] == [cites(case)["시간대 없는 기록"]]


def test_stage_words_are_read_into_tactics():
    assert map_mod.stage_of("Lateral Movement") == "lateral_movement"
    assert map_mod.stage_of("랜섬웨어 암호화") == "impact"
    assert map_mod.stage_of("무엇인지 모름") is None


def test_the_viewer_gives_the_map_and_a_version_that_moves_when_the_ai_works(case):
    server = viewer.serve(case.dir, kdf_params=FAST)
    port = server.server_address[1]
    try:
        def get(path):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
            reply = conn.getresponse()
            body = json.loads(reply.read())
            conn.close()
            return reply.status, body
        status, before = get("/api/changes")
        assert status == 200
        session(case)
        status, after = get("/api/changes")
        assert after["version"] != before["version"]
        status, found = get("/api/map")
        assert status == 200 and found["points"] and found["version"] == after["version"]
    finally:
        server.shutdown()
        server.server_close()


def test_the_shared_view_carries_the_point_a_person_picked_and_the_points_the_ai_marks(case):
    made = session(case)
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        reasoning.write_focus(an, "human", {"screen": "map", "selected": made["rdp"], "label": "원격 접속"})
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        assert call(server, "focus_read")["payload"]["selected"] == made["rdp"]
        call(server, "focus_suggest", payload={"highlight": [made["vpn"], made["rdp"]], "note": "근거 둘"})
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "focus_suggest", "arguments": {"payload": {"highlight": ["<script>"]}}}})
        assert reply["result"]["isError"]
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        assert reasoning.read_focus(an, "ai")["payload"]["highlight"] == [made["vpn"], made["rdp"]]
