"""The first alpha test with a real case (2026-12-01), points of the investigation map that hang on
nothing: getting the case ready (``propose_evidence_root``, ``case_overview``, ``artifact_scope``) was
a step of the map, and its schema offered ``from``. The AI filled it with the names it had then, the
folder names of the evidence (``host:DC01``, ``host:DESKTOP-SDN1RPT``); the hosts the evidence names
came later, in lower case (``host:desktop-sdn1rpt``), and the map kept both: one point of the
investigation and one that nothing led to or from.

Getting ready and asking how the case stands is no look at a clue: such a call is no step. And a
host is one point however it was written: in lower case, and by the name the evidence gives it when
what was written is its other name.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing

import pytest

from casestrata.core import connect, map as map_mod, mcp_server
from casestrata.core.mcp_server import NOT_STEPS, PREPARES, Server
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("logon", at=T0, host="desktop-sdn1rpt", columns={"event_code": "4624", "target_account": "rick"},
                     summary="rick 로그온"),
                 rec("service", at=T0 + SECOND, host="citadel-dc01", columns={"event_code": "7045"},
                     summary="서비스 등록")])
    yield made
    made.close()


@pytest.fixture
def server(case):
    with closing(Server(case.dir)) as made:
        made.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        yield made


def call(server, tool, /, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": tool, "arguments": arguments}})
    return json.loads(reply["result"]["content"][0]["text"]), reply["result"]["isError"]


def steps(case):
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        an.row_factory = sqlite3.Row
        return [dict(r) for r in an.execute("SELECT * FROM explore_steps ORDER BY step_id")]


def build(case):
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        return map_mod.build(ev, an)


# --- getting ready is no step ---------------------------------------------------------------------

def test_getting_the_case_ready_is_no_step_of_the_map(server, case, tmp_path):
    (tmp_path / "more").mkdir()
    for tool, arguments in (("case_overview", {}), ("artifact_scope", {}), ("coverage_units", {}), ("streams", {}),
                            ("case_memory", {}),
                            ("propose_evidence_root", {"path": str(tmp_path / "more"), "label": "more"})):
        body, error = call(server, tool, **arguments)
        assert not error, (tool, body)
        # a client that still sends where it started from is not turned down for it, and no point is made
        body, error = call(server, tool, **arguments, **{"from": ["host:DC01", "host:DESKTOP-SDN1RPT"]},
                           because="사건 준비") if tool != "propose_evidence_root" else ({}, False)
        assert not error, (tool, body)
    assert steps(case) == []
    assert build(case)["points"] == []


def test_those_tools_do_not_offer_from(server):
    assert {"propose_evidence_root", "case_overview", "artifact_scope"} <= PREPARES <= NOT_STEPS
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = {t["name"]: t["inputSchema"]["properties"] for t in reply["result"]["tools"]}
    for name in PREPARES:
        assert "from" not in tools[name] and "because" not in tools[name], name
    assert "from" in tools["query_events"] and "from" in tools["collection_requests"]      # a look at clues still is


def test_a_look_into_the_evidence_is_a_step_as_before(server, case):
    call(server, "case_overview")
    call(server, "query_events", filter={"hosts": ["citadel-dc01"]}, **{"from": ["host:citadel-dc01"]}, because="DC부터")
    assert [s["tool_name"] for s in steps(case)] == ["query_events"]


# --- a host is one point --------------------------------------------------------------------------

def test_a_host_is_written_down_in_lower_case(server, case):
    call(server, "query_events", filter={"hosts": ["desktop-sdn1rpt"]}, because="PC",
         **{"from": ["host:DESKTOP-SDN1RPT", "host:desktop-sdn1rpt", "account:Rick", "ip:10.42.85.115"]})
    (step,) = steps(case)
    assert json.loads(step["from_refs"]) == ["host:desktop-sdn1rpt", "account:Rick", "ip:10.42.85.115"]


def test_a_host_written_in_two_ways_before_is_one_point(case, server, monkeypatch):
    """What a session before this change wrote down stays as written; the map reads it as one host."""
    monkeypatch.setattr(mcp_server, "_normal", lambda ref: ref)            # as it was written down then
    for ref in ("host:DESKTOP-SDN1RPT", "host:desktop-sdn1rpt", "host:Desktop-SDN1RPT.C137.local"):
        call(server, "group_counts", by=["event_code"], because="x", **{"from": [ref]})
    assert [json.loads(s["from_refs"]) for s in steps(case)] == [
        ["host:DESKTOP-SDN1RPT"], ["host:desktop-sdn1rpt"], ["host:Desktop-SDN1RPT.C137.local"]]
    with closing(connect.open_evidence(case.dir, "engine")) as ev, connect.immediate(ev):
        ev.execute("UPDATE hosts SET fqdn = 'desktop-sdn1rpt.c137.local' WHERE name = 'desktop-sdn1rpt'")
    points = build(case)["points"]
    assert [p["id"] for p in points if p["kind"] == "entity"] == ["host:desktop-sdn1rpt"]
    (point,) = [p for p in points if p["id"] == "host:desktop-sdn1rpt"]
    assert len(point["steps"]) == 3


def test_another_name_of_a_host_is_the_host(case):
    with closing(connect.open_evidence(case.dir, "engine")) as ev, connect.immediate(ev):
        host_id = ev.execute("SELECT host_id FROM hosts WHERE name = 'citadel-dc01'").fetchone()[0]
        ev.execute("INSERT INTO host_aliases (alias, host_id, basis) VALUES ('DC01', ?, 'human')", (host_id,))
    with reader(case) as ev:
        names = store_query.host_names(ev)
    assert names["dc01"] == names["citadel-dc01"] == "citadel-dc01" and "nobody" not in names
    assert map_mod.canonical("host:DC01", names) == "host:citadel-dc01"
    assert map_mod.canonical("host:Unknown-PC", names) == "host:unknown-pc"         # no host of the evidence: lower case
    assert map_mod.canonical("account:Rick", names) == "account:Rick"               # only hosts
    assert map_mod.canonical("ev:AbC", names) == "ev:AbC"


# --- a step of a chain is the record it cites -----------------------------------------------------

def test_a_step_or_a_pin_named_as_where_a_look_started_is_the_record_it_cites(server, case):
    """The AI went on from a step it had drafted (``from: ["step:stp_..."]``): the map drew a point
    named ``step:stp_7d7d0c66...`` beside the record the step cites. The step is that record."""
    with reader(case) as ev:
        cites = {row["summary"]: row["cite"] for row in store_query.select_events(ev).rows}
    chain, _ = call(server, "draft_chain", name="침입")
    step, _ = call(server, "draft_step", chain_uid=chain["chain_uid"], cite=cites["서비스 등록"], title="서비스로 상주",
                   stage="persistence")
    pin, _ = call(server, "draft_pin", cite=cites["rick 로그온"], title="rick 로그온")
    call(server, "query_events", filter={"hosts": ["citadel-dc01"]}, because="상주 뒤에 무엇을 했나",
         **{"from": [f"step:{step['step_uid']}", f"pin:{pin['pin_uid']}"]})
    points = {p["id"]: p for p in build(case)["points"]}
    assert not [ref for ref in points if ref.startswith(("step:", "pin:"))]
    assert points[cites["서비스 등록"]]["label"] == "서비스로 상주"
    looked = max(s["step_id"] for s in steps(case))
    assert looked in points[cites["서비스 등록"]]["steps"] and looked in points[cites["rick 로그온"]]["steps"]


def test_a_step_that_is_gone_is_named_without_its_id(server, case):
    call(server, "query_events", filter={"hosts": ["citadel-dc01"]}, because="x", **{"from": ["step:stp_0123456789abcdef"]})
    (point,) = [p for p in build(case)["points"] if p["kind"] == "entity"]
    assert point["label"] == "킬체인 단계(없어짐)" and "stp_" not in point["label"]


def test_a_chain_named_as_where_a_look_started_is_named_by_its_name(server, case):
    """Found by the second review: a chain that is there was drawn as "킬체인(없어짐)" (only steps and pins
    were looked up, and every other record of the board was taken for gone)."""
    chain, _ = call(server, "draft_chain", name="침입 경로")
    there = f"chain:{chain['chain_uid']}"
    gone = there[:-12] + "0123456789ab"
    call(server, "query_events", filter={"hosts": ["citadel-dc01"]}, because="x", **{"from": [there, gone]})
    labels = {p["id"]: p["label"] for p in build(case)["points"]}
    assert labels[there] == "침입 경로"
    assert labels[gone] == "킬체인(없어짐)"


def test_a_point_a_look_started_from_keeps_its_name(server, case):
    """Found by the review of this work: every clue given as ``from`` got no label at all (the name of a
    record of the board that is gone was passed for every kind, and for the others it is nothing)."""
    with reader(case) as ev:
        cites = {row["summary"]: row["cite"] for row in store_query.select_events(ev).rows}
    call(server, "query_events", filter={"hosts": ["citadel-dc01"]}, because="x",
         **{"from": ["host:citadel-dc01", "account:rick", cites["rick 로그온"]]})
    labels = {p["id"]: p["label"] for p in build(case)["points"]}
    assert labels["host:citadel-dc01"] == "host:citadel-dc01" and labels["account:rick"] == "account:rick"
    assert labels[cites["rick 로그온"]] == "rick 로그온"
    assert None not in labels.values()
