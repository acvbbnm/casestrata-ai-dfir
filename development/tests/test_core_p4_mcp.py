"""Patch 4, part 2-4: an answer over MCP is made once and of what it holds.

An answer cut to its budget was asked for twice (the page, its count and its coverage again, for the cursor
of the rows that fit), the candidates and the units of the whole case were listed and turned into text for
the few an answer holds, and the overview carried every log unit of the case."""
from __future__ import annotations

import json
from contextlib import closing

import pytest

from casestrata.core import connect, mcp_server
from casestrata.core.analysis import candidates as listing
from casestrata.core.mcp_server import BYTES_DEFAULT, Server
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, rec
from test_core_mcp_server import call

HOSTS = ("ws01", "srv02", "dc03")


def size(body) -> int:
    return len(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode())


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def serving(case):
    made = Server(case.dir)
    made.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                 "params": {"clientInfo": {"name": "test", "version": "1"}}})
    return closing(made)


def wide(case, count: int = 300) -> None:
    """Events of three machines, each some 700 bytes as an answer carries it."""
    case.stream([rec(str(n), at=T0 + n * SECOND, host=HOSTS[n % 3], summary=f"event {n} " + "s" * 400,
                     columns={"event_code": "4624", "actor_account": f"user{n:04}"}) for n in range(count)])
    case.stream([rec(f"u{n}", at=None, naive_at=T0 + n * SECOND, host="ws01", summary="no zone " + "s" * 400)
                 for n in range(20)])                    # rows without a time: the second segment of a page


def counted(monkeypatch, module, name: str) -> list[dict]:
    """The keyword arguments of every call of ``module.name`` from now on."""
    calls: list[dict] = []
    real = getattr(module, name)

    def watched(*args, **kwargs):
        calls.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(module, name, watched)
    return calls


# --- a page cut to its budget ------------------------------------------------------------------------

def test_a_page_cut_to_its_budget_is_asked_of_the_store_once(case, monkeypatch):
    wide(case)
    calls = counted(monkeypatch, store_query, "select_events")
    with serving(case) as server:
        first, error = call(server, "query_events", limit=200)
        assert not error and first["truncated"] is True and first["has_more"] is True
        assert 0 < len(first["rows"]) == first["limit_lowered_to"] < 200 and size(first) <= BYTES_DEFAULT + 512
        assert len(calls) == 1                         # it was two: the page, then the page of the rows that fit
        seen, page, asked = list(first["rows"]), first, 1
        while page["has_more"]:
            page, error = call(server, "query_events", limit=200, cursor=page["next_cursor"])
            asked += 1
            assert not error and asked < 100
            seen += page["rows"]
        assert len(calls) == asked                     # one reading of the store for each answer
    cites = [row["cite"] for row in seen]
    with closing(connect.open_evidence(case.dir, "viewer")) as ev:
        whole = [row["cite"] for row in store_query.select_events(ev, limit=1000).rows]
    assert cites == whole and len(cites) == 320        # every row once and in order, across both segments


def test_a_page_cut_to_its_budget_is_within_it_with_its_cursor(case):
    """The cursor of the last row given is part of the answer: put in after the rows were fitted, it took
    a cut answer over its budget, and ``over_budget`` (a row too big even alone) was said of rows that fit."""
    wide(case, 60)
    with serving(case) as server:
        over, cut = [], 0
        for budget in range(8250, 30000, 250):
            body, error = call(server, "query_events", limit=200, max_bytes=budget)
            assert not error
            if body.get("truncated"):
                cut += 1
                assert body["has_more"] is True and body["next_cursor"] and len(body["rows"]) == body["limit_lowered_to"]
            if body.get("over_budget"):
                over.append((budget, size(body)))
    assert cut > 50 and not over, over


def test_one_row_that_fits_until_its_cursor_is_beside_it_is_cut_and_said(case):
    """A budget one row fits and no second: with the cursor of that row and the words of the cut beside
    it the answer was over its budget by some four hundred bytes, ``over_budget`` and nothing said cut."""
    case.stream([rec(str(n), at=T0 + n * SECOND, summary=f"event {n} " + "s" * 1900,
                     columns={"event_code": "4624", "command_line": f"c {n} " + "x" * 1900}) for n in range(12)])
    with serving(case) as server:
        silent, cut, seen = [], 0, []
        for budget in range(4096, 9000, 11):
            body, error = call(server, "query_events", limit=200, max_bytes=budget)
            assert not error and body["rows"]
            if body.get("truncated"):
                cut += 1
                assert body["has_more"] is True and body["next_cursor"]
            if body.get("over_budget") and not body["clipped_fields"]:
                silent.append((budget, size(body)))
        page, error = call(server, "query_events", limit=200, max_bytes=4855)       # one of them, read to the end
        while True:
            assert not error
            seen += [row["cite"] for row in page["rows"]]
            if not page["has_more"]:
                break
            page, error = call(server, "query_events", limit=200, max_bytes=4855, cursor=page["next_cursor"])
    assert cut > 300 and not silent, silent[:5]
    assert len(seen) == len(set(seen)) == 12


def test_the_filter_an_ai_is_told_of_names_every_field_a_filter_takes():
    """``dst_ports`` and ``logon_types`` were taken by the filter and not said in the schema of the tools."""
    import dataclasses
    import re

    from casestrata.core.query import Filter
    told = set(re.findall(r"[a-z_]+", mcp_server.FILTER["description"].split(":", 1)[1]))
    assert {field.name for field in dataclasses.fields(Filter)} <= told


def test_a_search_cut_to_its_budget_goes_on_after_the_last_row_given(case, monkeypatch):
    case.stream([rec(str(n), at=T0 + n * SECOND, fields={"m": f"needle {'x' * 900} {n}"}, summary="s" * 300)
                 for n in range(90)])
    from casestrata.core.query import search as text_search
    calls = counted(monkeypatch, text_search, "search")
    with serving(case) as server:
        seen, cursor, asked = [], None, 0
        while True:
            page, error = call(server, "search", text="needle", limit=80, **({"cursor": cursor} if cursor else {}))
            asked += 1
            assert not error and asked < 100
            seen += [row["cite"] for row in page["rows"]]
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]
    assert len(seen) == len(set(seen)) == 90 and len(calls) == asked


def test_with_no_limit_given_a_page_is_asked_for_as_many_rows_as_its_budget_may_hold(case, monkeypatch):
    wide(case)
    calls = counted(monkeypatch, store_query, "select_events")
    with serving(case) as server:
        small, error = call(server, "query_events", max_bytes=8192)
        assert not error and calls[-1]["limit"] == mcp_server.ROWS_LEAST       # it asked for 200 whatever the budget
        usual, error = call(server, "query_events")
        assert not error and calls[-1]["limit"] == BYTES_DEFAULT // mcp_server.ROW_BYTES < 200
        large, error = call(server, "query_events", max_bytes=mcp_server.BYTES_MAX)
        assert not error and calls[-1]["limit"] == min(200, mcp_server.BYTES_MAX // mcp_server.ROW_BYTES)
        given, error = call(server, "query_events", limit=7)
        assert not error and calls[-1]["limit"] == 7 and len(given["rows"]) == 7


# --- the candidates, a page of them --------------------------------------------------------------------

def many_candidates(case, count: int) -> None:
    case.stream([rec(str(n), at=T0 + n * SECOND) for n in range(3)])
    with connect.immediate(case.conn):
        case.conn.executemany(
            "INSERT INTO candidates (candidate_uid, kind, target, why, score, first_seen_gen, computed_gen) "
            "VALUES (?, ?, ?, ?, 0.5, 1, 1)",
            [(f"cand_{n:05d}", ("detection", "timestomp")[n % 2], f"target {n}", json.dumps({"note": "w" * 300}))
             for n in range(count)])


def test_the_candidates_are_handed_out_a_page_of_the_store_at_a_time(case, monkeypatch):
    many_candidates(case, 450)
    monkeypatch.setattr(listing, "list_candidates", lambda *a, **k: pytest.fail("every candidate was listed"))
    pages = counted(monkeypatch, listing, "page")
    with serving(case) as server:
        first, error = call(server, "candidates")
        assert not error and first["items_total"] == 450 and first["truncated"] is True
        assert first["counts_by_kind"] == {"detection": 225, "timestomp": 225}
        assert 0 < first["next_offset"] == len(first["items"]) < 100 and size(first) <= BYTES_DEFAULT + 512
        seen, page, asked = list(first["items"]), first, 1
        while page["items_more"]:
            page, error = call(server, "candidates", offset=page["next_offset"])
            asked += 1
            assert not error and asked < 100 and pages[-1]["offset"] == page["offset"]
            seen += page["items"]
        assert "next_offset" not in page and "truncated" not in page
        only, error = call(server, "candidates", kinds=["timestomp"], limit=5)
        assert not error and len(only["items"]) == 5 and only["items_total"] == 225 and only["next_offset"] == 5
    uids = [item["candidate_uid"] for item in seen]
    assert len(uids) == len(set(uids)) == 450


# --- the overview and the units -------------------------------------------------------------------------

def many_units(case) -> None:
    """Three machines with two hundred channels each: six hundred log units, each machine's from a file of its own."""
    for host in HOSTS:
        made = case.stream([rec(f"{host}-{n}", at=T0 + n * SECOND, host=host, channel=f"Channel-{n:03d}")
                            for n in range(200)], name=f"{host}/Security.evtx")
        with connect.immediate(case.conn):          # the file is that machine's, as the engine says of a collection
            case.conn.execute("UPDATE streams SET host_id = (SELECT host_id FROM hosts WHERE name = ?) "
                              "WHERE stream_id = (SELECT max(stream_id) FROM streams)", (host,))


def test_the_overview_counts_the_units_of_each_machine_and_lists_none(case):
    many_units(case)
    with serving(case) as server:
        body, error = call(server, "case_overview")
    assert not error and "units" not in body and body["units_total"] == 600
    assert [(h["host"], h["units"], h["events"], h["complete"] + h["incomplete"] + h["unknown"])
            for h in body["units_by_host"]] == [(host, 200, 200, 200) for host in sorted(HOSTS)]
    assert all(h["artifacts"] == ["evtx"] and h["first_us"] == T0 for h in body["units_by_host"])
    assert "clipped_fields" in body and not any("units" in c for c in body["clipped_fields"])
    assert size(body) < 8000                      # the list of six hundred units was most of an answer's budget


def test_the_units_are_asked_for_a_machine_and_a_page_at_a_time(case):
    many_units(case)
    with serving(case) as server:
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = {t["name"]: t["inputSchema"]["properties"] for t in reply["result"]["tools"]}
        assert {"host", "offset", "limit", "filter"} <= set(tools["coverage_units"])
        assert {"host", "offset", "limit"} <= set(tools["artifact_scope"])
        one, error = call(server, "coverage_units", host="srv02", limit=50)
        assert not error and one["units_total"] == 200 and len(one["units"]) <= 50
        assert {u["host"] for u in one["units"]} == {"srv02"} and one["units_more"] is True
        seen, page = list(one["units"]), one
        while page["units_more"]:
            page, error = call(server, "coverage_units", host="srv02", limit=50, offset=page["next_offset"])
            assert not error and page["offset"] == len(seen)
            seen += page["units"]
        assert len({u["channel"] for u in seen}) == len(seen) == 200
        every, error = call(server, "coverage_units")
        assert not error and every["units_total"] == 600 and every["completeness"] and every["truncated"] is True
        past, error = call(server, "coverage_units", offset=5000)
        assert not error and past["units"] == [] and past["units_more"] is False
        scope, error = call(server, "artifact_scope", host="DC03")
        assert not error and [h["host"] for h in scope["hosts"]] == ["dc03"] and scope["hosts_total"] == 1
        scope, error = call(server, "artifact_scope", limit=2)
        assert not error and len(scope["hosts"]) == 2 and scope["hosts_total"] == 3 and scope["next_offset"] == 2
        scope, error = call(server, "artifact_scope", limit=2, offset=2)
        assert not error and len(scope["hosts"]) == 1 and scope["hosts_more"] is False and "counts" in scope


# --- the report's locked section over MCP ------------------------------------------------------------------

def test_the_ai_gets_the_locked_section_counted_and_not_read(case, monkeypatch):
    many_candidates(case, 120)
    monkeypatch.setattr(store_query, "candidates_of", lambda *a, **k: pytest.fail("every candidate was read"))
    monkeypatch.setattr(store_query, "incomplete_streams", lambda *a, **k: pytest.fail("every stream was read"))
    with serving(case) as server:
        body, error = call(server, "report_sections")
    assert not error and body["locked"]["totals"]["unhandled_candidates"] == 120
    assert len(body["locked"]["unhandled_candidates"]) == 20
    assert body["locked"]["by"]["unhandled_candidates"] == [["detection", 60], ["timestomp", 60]]
