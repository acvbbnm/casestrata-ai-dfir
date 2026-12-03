"""The first alpha test with a real case (2026-12-01), what is said of what was not looked at.

``collection_requests`` lists what to ask the collectors for and what to have analysed elsewhere. The
AI never called it: nothing told it to, and a report was drafted that said nothing of what was missing.
The server's instructions now say to call it before a conclusion and before a report is drafted.

And the image of a system disk is read as a triage collection is (``accessor/triage.py``): how many of
its files were not read is said where the case's coverage is asked for (``case_overview``, the coverage
tab of the viewer), not only in the ledger row of the image.
"""
from __future__ import annotations

import json
from contextlib import closing

import pytest

from casestrata.core import connect, control, viewer
from casestrata.core.mcp_server import INSTRUCTIONS, Server
from casestrata.core.store import query as store_query
from test_core_alpha1_triage import system_disk
from test_core_engine import ask_ingest, ask_root, case, run  # noqa: F401

import disk_build as d

__all__ = ["case"]


def call(server, name, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}})
    body = json.loads(reply["result"]["content"][0]["text"])
    assert not reply["result"]["isError"], body
    return body


# --- what is left to collect ----------------------------------------------------------------------

def test_the_instructions_say_to_ask_what_is_left_to_collect_before_the_report():
    line = next(line for line in INSTRUCTIONS.splitlines() if "collection_requests" in line)
    assert "보고서" in line and "반드시" in line and "추가 수집" in line and "외부" in line
    assert "draft_report_section" in line                      # the call it comes before


def test_the_tool_says_when_it_is_called(case):
    with closing(Server(case)) as server:
        first = server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        assert "collection_requests" in first["result"]["instructions"]
        listed = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    (tool,) = [t for t in listed if t["name"] == "collection_requests"]
    assert "보고서" in tool["description"] and "마무리" in tool["description"]


# --- what a triage read left ----------------------------------------------------------------------

@pytest.fixture
def imaged(case, tmp_path):
    """A case with the image of a system disk ingested; ``full`` asks for the whole disk."""
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "c-drive.dd").write_bytes(d.mbr(system_disk()))
    ask_root(case, folder)
    assert run(case)

    def ingest(full: bool = False):
        if full:
            with closing(connect.open_control(case)) as conn:
                control.request(conn, "ingest", {"root_id": 1, "full_disk": True}, requested_by="human")
        else:
            ask_ingest(case)
        assert run(case)
        return case
    return ingest


def test_an_image_read_as_a_triage_collection_is_named_with_what_it_left(imaged):
    case = imaged()
    with closing(connect.open_evidence(case, "viewer")) as ev:
        (found,) = store_query.triage_scope(ev)["images"]
    assert found["image"] == "root:kape/c-drive.dd" and found["partition"] == "p1"
    assert found["skipped"] == 16 and found["listed"] > 16
    with closing(Server(case)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        overview = call(server, "case_overview")
    assert overview["triage_scope"]["images"] == [found]
    assert "--full-disk" in overview["triage_scope"]["note"] and "$MFT" in overview["triage_scope"]["note"]


def test_the_viewer_gives_it_with_the_coverage(imaged):
    case = imaged()
    app = viewer.App(case)
    try:
        with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
            found = app.routes[("GET", "/api/coverage/matrix")](ev, an, None)
    finally:
        close = getattr(app, "close", None)
        if close:
            close()
    assert [(t["image"], t["skipped"]) for t in found["triage"]] == [("root:kape/c-drive.dd", 16)]


def test_a_whole_disk_and_a_case_without_an_image_name_none(imaged, case):
    with closing(connect.open_evidence(case, "viewer")) as ev:
        assert store_query.triage_scope(ev) == {"images": []}
    with closing(Server(case)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        assert "triage_scope" not in call(server, "case_overview")
    imaged(full=True)
    with closing(connect.open_evidence(case, "viewer")) as ev:
        assert store_query.triage_scope(ev) == {"images": []}
