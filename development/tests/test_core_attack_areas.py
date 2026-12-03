"""The areas of an attack a case has looked at (requirement FR-07.3; core/attack_areas.py): for each
ATT&CK tactic, the kill chain steps placed in it beside the signs the evidence holds, so that an area
with signs and no step shows."""
from __future__ import annotations

import json
from contextlib import closing

import pytest

from casestrata.core import attack_areas, board, connect, normalize
from casestrata.core import map as map_mod
from casestrata.core.mcp_server import Server
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def built(case):
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        return attack_areas.build(ev, an)


def area(found, tactic):
    return next(a for a in found["areas"] if a["tactic"] == tactic)


def test_every_technique_a_mapping_names_has_its_tactics_in_the_table():
    by_type = normalize.default().attack_by_type()
    assert len(by_type) > 20
    named = {technique.split(".")[0] for hints in by_type.values() for technique in hints}
    assert named <= set(attack_areas.TECHNIQUE_TACTICS), sorted(named - set(attack_areas.TECHNIQUE_TACTICS))
    for technique, tactics in attack_areas.TECHNIQUE_TACTICS.items():
        assert tactics and set(tactics) <= set(map_mod.STAGES), technique
    assert attack_areas.tactics_of("t1053.005") == ("execution", "persistence", "privilege_escalation")
    assert attack_areas.tactics_of("T9999") == () and attack_areas.tactics_of(None) == ()


def test_a_rules_tags_name_its_tactics_or_else_its_techniques_do():
    assert attack_areas.tag_tactics(["attack.persistence", "attack.t1053.005", "car.2013-08-001"]) == ("persistence",)
    assert attack_areas.tag_tactics(["attack.t1053.005"]) == ("execution", "persistence", "privilege_escalation")
    assert attack_areas.tag_tactics(["attack.privilege-escalation", "attack.Command_And_Control"]) == \
        ("privilege_escalation", "command_and_control")
    assert attack_areas.tag_tactics(["tlp.white"]) == () and attack_areas.tag_tactics(None) == ()


def test_an_area_is_told_by_its_steps_and_else_by_the_signs_the_evidence_holds(case):
    by_type = normalize.default().attack_by_type()
    typed = next(name for name, hints in by_type.items()
                 if set(attack_areas.tactics_of(hints[0])) == {"defense_evasion"} and len(hints) == 1)
    case.rules(("r-lateral", "원격 서비스 설치", "high"), ("r-plain", "태그 없는 규칙", "low"))
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE rules SET tags = ? WHERE rule_uid = 'r-lateral'",
                          (json.dumps(["attack.lateral-movement", "attack.t1021.002"]),))
    case.stream([rec("a", at=T0, summary="one", rules=("r-lateral",)), rec("b", at=T0 + SECOND, summary="two", rules=("r-lateral",)),
                 rec("c", at=T0 + 2 * SECOND, summary="three", rules=("r-plain",)),
                 rec("d", at=T0 + 3 * SECOND, summary="four", columns={"event_code": "1102", "event_type": typed}),
                 rec("e", at=T0 + 4 * SECOND, summary="five")])
    with reader(case) as ev:
        cites = {row["summary"]: row["cite"] for row in store_query.select_events(ev).rows}
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        chain = board.chain(ai, "침입")
        board.add_step(ai, ev, chain, cites["five"], "피싱 문서 실행", stage="initial_access")
        board.add_step(ai, ev, chain, cites["five"], "단계", technique="T1059.001")     # no stage: by its technique
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as person:
        board.add_step(person, ev, board.chain(person, "사람의 사슬", origin="human"), cites["one"], "지속", stage="persistence",
                       origin="human")
    found = built(case)
    assert [a["tactic"] for a in found["areas"]] == list(map_mod.STAGES)
    lateral = area(found, "lateral_movement")
    assert (lateral["state"], lateral["detections"], lateral["events"], lateral["steps_draft"]) == ("unchecked", 2, 0, 0)
    assert lateral["signs"] == [{"kind": "rule", "name": "r-lateral", "title": "원격 서비스 설치", "count": 2}]
    evasion = area(found, "defense_evasion")
    assert (evasion["state"], evasion["events"]) == ("unchecked", 1) and evasion["signs"][0]["name"] == typed
    assert (area(found, "initial_access")["state"], area(found, "initial_access")["steps_draft"]) == ("draft", 1)
    assert (area(found, "execution")["state"], area(found, "execution")["steps_draft"]) == ("draft", 1)
    assert (area(found, "persistence")["state"], area(found, "persistence")["steps_adopted"]) == ("adopted", 1)
    assert area(found, "impact") == {**area(found, "impact"), "state": "quiet", "detections": 0, "events": 0, "signs": []}
    assert found["counts"] == {"adopted": 1, "draft": 2, "unchecked": 2, "quiet": len(map_mod.STAGES) - 5}
    assert (area(found, "lateral_movement")["id"], area(found, "lateral_movement")["label"]) == ("TA0008", "횡이동")
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        assert [u["tactic"] for u in attack_areas.unchecked(ev, an)] == ["defense_evasion", "lateral_movement"]


def test_the_signs_of_a_stream_that_is_not_sealed_are_not_seen(case):
    case.rules(("r-lateral", "원격 서비스 설치", "high"))
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE rules SET tags = ? WHERE rule_uid = 'r-lateral'", (json.dumps(["attack.lateral_movement"]),))
    case.stream([rec("a", rules=("r-lateral",))], seal=False)
    assert area(built(case), "lateral_movement")["state"] == "quiet"


def test_an_ai_is_told_of_the_unchecked_areas_with_the_overview_and_can_ask_for_all(case):
    case.rules(("r-lateral", "원격 서비스 설치", "high"))
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE rules SET tags = ? WHERE rule_uid = 'r-lateral'", (json.dumps(["attack.lateral_movement"]),))
    case.stream([rec("a", rules=("r-lateral",))])
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                       "params": {"clientInfo": {"name": "test", "version": "1"}}})

        def call(name):
            reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}}})
            assert reply["result"]["isError"] is False
            return json.loads(reply["result"]["content"][0]["text"])
        overview = call("case_overview")
        assert overview["unchecked_areas"] == [{"tactic": "lateral_movement", "label": "횡이동", "detections": 1, "events": 0}]
        assert [a["state"] for a in call("attack_areas")["areas"] if a["tactic"] == "lateral_movement"] == ["unchecked"]
