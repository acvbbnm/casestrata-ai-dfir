"""The AI exploration record (Phase E, E1): every MCP tool call is a step of the investigation map."""
import json
import sqlite3
from contextlib import closing

import pytest

from casestrata.core import connect
from casestrata.core.mcp_server import Server
from query_case import SECOND, T0, Case, rec


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec(str(i), at=T0 + i * SECOND, columns={"event_code": "4624", "outcome": "success",
                                                          "target_account": "kim" if i % 2 else "lee"})
                 for i in range(6)])
    yield made
    made.close()


@pytest.fixture
def server(case):
    with closing(Server(case.dir)) as made:
        made.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"clientInfo": {"name": "test", "version": "1"}}})
        yield made


def call(server, name, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}})
    return json.loads(reply["result"]["content"][0]["text"]), reply["result"]["isError"]


def steps(case):
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        an.row_factory = sqlite3.Row
        return [dict(r) for r in an.execute("SELECT * FROM explore_steps ORDER BY step_id")]


def test_each_call_is_a_step_that_follows_on_from_the_clue_it_started_from(server, case):
    page, _ = call(server, "query_events", filter={"targets": ["kim"]}, because="kim 계정의 로그온부터 본다")
    first = page["rows"][0]["cite"]
    call(server, "corroborate", cite=first, **{"from": [first, "account:kim"]}, because="다른 출처가 있나")
    made, _ = call(server, "open_hypothesis", title="kim 탈취", statement="kim 계정이 탈취됐다",
                   **{"from": [first]}, because="밤 시간 로그온")
    found = steps(case)
    assert [s["tool_name"] for s in found] == ["query_events", "corroborate", "open_hypothesis"]
    assert found[0]["because"] == "kim 계정의 로그온부터 본다" and first in json.loads(found[0]["found_refs"])
    assert json.loads(found[1]["from_refs"]) == [first, "account:kim"]
    assert json.loads(found[2]["found_refs"]) == [f"hyp:{made['hypothesis_uid']}"]
    assert found[2]["dead_end"] == 0 and found[0]["session_id"] == found[2]["session_id"] is not None


def test_a_look_that_finds_nothing_is_a_dead_end_and_a_made_record_never_is(server, case):
    call(server, "query_events", filter={"targets": ["nobody"]}, because="없는 계정")
    call(server, "collection_requests")
    found = steps(case)
    assert [(s["tool_name"], s["dead_end"], s["found_count"]) for s in found] == [
        ("query_events", 1, 0), ("collection_requests", 0, 0)]


def test_a_ref_that_is_not_kind_and_value_is_refused_and_the_shared_view_is_not_a_step(server, case):
    body, error = call(server, "query_events", **{"from": ["just text"]})
    assert error and body["code"] == "E_INVALID_PARAMS"
    body, error = call(server, "query_events", because=" ")
    assert error and body["code"] == "E_INVALID_PARAMS"
    call(server, "focus_read")
    assert steps(case) == []


def test_steps_are_kept_as_written(server, case):
    call(server, "collection_requests", because="처음")
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        with pytest.raises(sqlite3.DatabaseError):
            an.execute("UPDATE explore_steps SET because = 'x'")
        with pytest.raises(sqlite3.DatabaseError):
            an.execute("DELETE FROM explore_steps")


def test_every_tool_offers_from_and_because_except_the_shared_view(server):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = {t["name"]: t["inputSchema"]["properties"] for t in reply["result"]["tools"]}
    assert "from" in tools["search"] and "because" in tools["draft_step"]
    assert "from" not in tools["focus_read"]


def test_the_instructions_tell_the_ai_how_the_map_is_drawn(server):
    reply = server.handle({"jsonrpc": "2.0", "id": 9, "method": "initialize", "params": {}})
    text = reply["result"]["instructions"]
    assert "from" in text and "because" in text and "propose_actor" in text and "review_note" in text
