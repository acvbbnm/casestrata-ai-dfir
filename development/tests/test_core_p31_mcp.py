"""Patch 3-1, the impact list over MCP: an answer larger than its budget was cut and said to go on from
``next_offset``, and the tool took no ``offset``: asked again with it, the call was ``E_INVALID_PARAMS``,
and what was past the first 24 KiB could not be read by any call.
"""
from __future__ import annotations

import json
from contextlib import closing

import pytest

from casestrata.core import board, connect
from casestrata.core.mcp_server import BYTES_DEFAULT, Server
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec
from test_core_mcp_server import call

ROWS = 300


def size(body) -> int:
    """As the server measures an answer against its budget."""
    return len(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode())


@pytest.fixture
def server(tmp_path):
    """A case whose impact list is some six hundred items: an account and an address of each of three
    hundred events the AI pinned."""
    made = Case(tmp_path)
    made.stream([rec(str(n), at=T0 + n * SECOND,
                     columns={"event_code": "4624", "actor_account": f"user{n:04}", "src_ip": f"10.9.{n // 250}.{n % 250}"})
                 for n in range(ROWS)])
    with reader(made) as ev, closing(connect.open_analysis(made.dir, "mcp")) as ai:
        for row in store_query.select_events(ev, limit=ROWS).rows:
            board.pin(ai, ev, row["cite"], "AI 초안")
    with closing(Server(made.dir)) as serving:
        serving.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                        "params": {"clientInfo": {"name": "test", "version": "1"}}})
        yield serving
    made.close()


def test_the_impact_list_goes_on_from_the_offset_it_names(server):
    first, error = call(server, "impact_list")
    assert not error and first["truncated"] is True and first["items_more"] is True
    total = first["items_total"]
    assert total >= 2 * ROWS and 0 < first["next_offset"] == len(first["items"]) < total
    assert size(first) <= BYTES_DEFAULT + 512
    second, error = call(server, "impact_list", offset=first["next_offset"])
    assert not error, second                                    # it was E_INVALID_PARAMS: the tool took no offset
    assert second["offset"] == first["next_offset"] and second["items"]
    seen, page, calls = list(first["items"]), second, 2
    while True:
        seen += page["items"]
        if not page["items_more"]:
            break
        page, error = call(server, "impact_list", offset=page["next_offset"])
        calls += 1
        assert not error and calls < 200
    keys = [(item["kind"], item["value"]) for item in seen]
    assert len(keys) == len(set(keys)) == total                 # every item once, none lost between two pages
    assert {f"user{n:04}" for n in range(ROWS)} <= {value for kind, value in keys if kind == "account"}
    assert "truncated" not in page and "next_offset" not in page


def test_the_impact_list_says_it_takes_an_offset_and_a_budget(server):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    (tool,) = [t for t in reply["result"]["tools"] if t["name"] == "impact_list"]
    assert {"offset", "max_bytes"} <= set(tool["inputSchema"]["properties"])
    small, error = call(server, "impact_list", max_bytes=4096)
    assert not error and size(small) <= 4096 + 512
    past, error = call(server, "impact_list", offset=10_000)
    assert not error and past["items"] == [] and past["items_more"] is False
