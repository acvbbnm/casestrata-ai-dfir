"""The first alpha test with a real case (2026-12-01), the shared screen: the viewer an MCP server
started died with that server, and the server went on naming the dead port.

An AI client on Windows runs its MCP servers inside a job object that ends every process in it when
the client lets go. The viewer was started in that job. It is now asked to be started outside it
(``CREATE_BREAKAWAY_FROM_JOB``), with the flags of before where the job does not allow that; and the
address the server gives is the one of the viewer that answers now.
"""
from __future__ import annotations

import json
from contextlib import closing

import pytest

from casestrata.core import launch
from casestrata.core.mcp_server import Server
from casestrata.core.store import casedir

BREAKAWAY = 0x01000000


@pytest.fixture
def case(tmp_path):
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return folder


def started_with(monkeypatch, refuse_breakaway: bool) -> list[int]:
    seen: list[int] = []

    def popen(argv, **options):
        seen.append(options.get("creationflags", 0))
        if refuse_breakaway and options.get("creationflags", 0) & BREAKAWAY:
            raise PermissionError(5, "Access is denied")       # the job does not let a process leave it
        return object()
    monkeypatch.setattr(launch.subprocess, "Popen", popen)
    monkeypatch.setattr(launch.sys, "platform", "win32")
    for name, value in (("CREATE_NEW_PROCESS_GROUP", 0x200), ("DETACHED_PROCESS", 0x8)):
        monkeypatch.setattr(launch.subprocess, name, value, raising=False)
    return seen


def test_the_viewer_is_started_outside_the_job_of_the_process_that_starts_it(case, monkeypatch):
    seen = started_with(monkeypatch, refuse_breakaway=False)
    assert launch.ensure(case, browser=False, wait_s=0.0) is None      # nothing answers: the start is what is looked at
    assert len(seen) == 1 and seen[0] & BREAKAWAY and seen[0] & 0x200 and seen[0] & 0x8


def test_where_the_job_keeps_its_processes_the_viewer_is_started_as_before(case, monkeypatch):
    seen = started_with(monkeypatch, refuse_breakaway=True)
    assert launch.ensure(case, browser=False, wait_s=0.0) is None
    assert len(seen) == 2 and seen[0] & BREAKAWAY and not seen[1] & BREAKAWAY and seen[1] == 0x200 | 0x8


def test_on_other_systems_the_viewer_is_started_in_a_session_of_its_own(case, monkeypatch):
    seen: list[dict] = []
    monkeypatch.setattr(launch.subprocess, "Popen", lambda argv, **options: seen.append(options))
    monkeypatch.setattr(launch.sys, "platform", "linux")
    launch.ensure(case, browser=False, wait_s=0.0)
    assert len(seen) == 1 and seen[0]["creationflags"] == 0 and seen[0]["start_new_session"] is True


def call(server, name, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}})
    return json.loads(reply["result"]["content"][0]["text"])


def test_the_address_a_server_gives_is_that_of_the_viewer_that_answers_now(case, tmp_path, monkeypatch):
    """The viewer the server found when it started is gone and another serves the case on another port
    (a person started it by hand): the proposal names the one that answers. With none, it names none."""
    (tmp_path / "evidence").mkdir()
    alive = {"url": "http://127.0.0.1:50002/"}
    monkeypatch.setattr(launch, "running", lambda case_dir: alive["url"])
    with closing(Server(case)) as server:
        server.viewer_url = "http://127.0.0.1:50001/"            # what it was when the server started
        first = server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                               "params": {"clientInfo": {"name": "test", "version": "1"}}})
        assert "http://127.0.0.1:50002/#map" in first["result"]["instructions"]
        assert "50001" not in first["result"]["instructions"]
        said = call(server, "propose_evidence_root", path=str(tmp_path / "evidence"), label="kape")
        assert said["viewer"] == "http://127.0.0.1:50002/"
        alive["url"] = None
        (tmp_path / "more").mkdir()
        said = call(server, "propose_evidence_root", path=str(tmp_path / "more"), label="more")
        assert said["viewer"] is None and "casestrata viewer" in said["next"]
