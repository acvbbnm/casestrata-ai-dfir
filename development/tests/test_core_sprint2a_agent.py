"""Track B of Sprint 2A: an AI agent the viewer starts for the case, cut off from the web (agent_runner).

The agent is ``tests/fake_agent_cli.py``, a stand-in for ``codex exec --json`` named by
``CASESTRATA_AGENT_FAKE``: it is given what codex would be given, reaches the case through the MCP server
the run started (``casestrata mcp --http --no-viewer``) with the token from its environment, and prints
codex's events. What it saw is written beside the run's folder for the test to read.
"""
from __future__ import annotations

import json
import os
import time
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import agent_runner, connect, viewer
from query_case import T0, Case, rec
from test_core_viewer_human import FAST, call, unlocked

FAKE = Path(__file__).with_name("fake_agent_cli.py")


@pytest.fixture
def running(tmp_path, monkeypatch):
    monkeypatch.setenv("CASESTRATA_AGENT_FAKE", str(FAKE))
    case = Case(tmp_path)
    case.stream([rec("a", at=T0)], name="Security.evtx")
    server = viewer.serve(case.dir, kdf_params=FAST)
    port = server.server_address[1]
    yield case, port, server
    if server.app._agents is not None:
        server.app._agents.close()
    server.shutdown()
    server.server_close()
    case.close()


def settle(port, *, until=("done", "failed", "stopped", "breached"), wait=60.0) -> dict:
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        run = call(port, "GET", "/api/agent")[1]["run"]
        if run is not None and run["state"] in until:
            return run
        time.sleep(0.1)
    raise AssertionError(f"the run did not reach {until}: {call(port, 'GET', '/api/agent')[1]}")


def seen(case, session: str) -> dict:
    return json.loads((case.dir / "spool" / agent_runner.WORK_DIR / "seen" / f"{session}.json").read_text("utf-8"))


def sessions(case) -> list[tuple[str, str, str | None]]:
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        return an.execute("SELECT session_id, client, ended_at FROM agent_sessions ORDER BY started_at").fetchall()


def ask(port, token, question, **more):
    return call(port, "POST", "/api/agent/run", body={"agent": "fake", "question": question, **more}, token=token)


def test_only_a_person_who_unlocked_starts_the_agent_and_the_stand_in_shows_where_it_is_set(running):
    case, port, _ = running
    status = call(port, "GET", "/api/agent")[1]
    assert status["isolation"] == "mcp_only_no_web_search" and status["run"] is None
    assert {a["name"]: a["configured"] for a in status["agents"]}["fake"] is True
    code, body, _ = ask(port, None, "개요")
    assert (code, body["code"]) == (401, "E_UNLOCK_REQUIRED")
    code, body, _ = call(port, "POST", "/api/agent/run", body={"agent": "nope", "question": "개요"},
                         token=unlocked(port))
    assert (code, body["code"]) == (400, "E_INVALID_PARAMS")


def test_a_run_reaches_the_case_by_its_own_mcp_server_with_the_web_off_and_the_token_only_in_its_environment(running):
    case, port, _ = running
    token = unlocked(port)
    code, run, _ = ask(port, token, "사건 개요를 알려 줘")
    assert code == 200 and run["state"] == "running" and run["isolation"] == "mcp_only_no_web_search"
    run = settle(port)
    assert (run["state"], run["exit_code"]) == ("done", 0), run["log"]
    kinds = [line["kind"] for line in run["log"]]
    assert "tool" in kinds and "message" in kinds
    assert any(line["text"].startswith("질문을 받았습니다") for line in run["log"])      # read as UTF-8
    what = seen(case, run["session"])
    argv = what["argv"]
    # what codex is told: no web search, no shell environment, no user config, a read-only sandbox
    for flag in ('web_search="disabled"', "tools.web_search=false", 'shell_environment_policy.inherit="none"'):
        assert flag in argv
    assert "--ignore-user-config" in argv and argv[argv.index("--sandbox") + 1] == "read-only"
    assert any(a.startswith('mcp_servers.casestrata.url="http://127.0.0.1:') for a in argv)
    assert what["token_env"] == agent_runner.TOKEN_ENV and what["token_set"] is True
    # the token is in no argument, in no file of the run, and nothing CaseStrata was told reaches the agent
    assert not any(n.startswith("CASESTRATA_") and n != agent_runner.TOKEN_ENV for n in what["env_names"])
    assert all("Bearer" not in a for a in run["command"])
    assert not (case.dir / "spool" / agent_runner.WORK_DIR / run["session"]).exists()   # the run's folder is gone
    rows = sessions(case)
    mine = [r for r in rows if r[0] == run["session"]]
    assert mine and "isolation=mcp_only_no_web_search" in mine[0][1] and mine[0][2] is not None
    # the MCP server the run started marks its own session the same way
    assert any(r[0] != run["session"] and "isolation=mcp_only_no_web_search" in r[1] for r in rows)


def test_the_second_question_goes_on_in_the_same_thread_unless_asked_not_to(running):
    case, port, _ = running
    token = unlocked(port)
    ask(port, token, "첫 질문")
    first = settle(port)
    assert first["thread"]
    ask(port, token, "이어서 묻는다")
    second = settle(port)
    argv = seen(case, second["session"])["argv"]
    assert argv[argv.index("resume") + 1] == first["thread"] and second["thread"] == first["thread"]
    assert argv.index("--sandbox") < argv.index("resume") and argv.index("-C") < argv.index("resume")
    ask(port, token, "새로 묻는다", resume=False)
    third = settle(port)
    assert "resume" not in seen(case, third["session"])["argv"] and third["thread"] != first["thread"]


def test_a_person_stops_a_run_and_a_second_one_waits_for_the_first(running):
    case, port, _ = running
    token = unlocked(port)
    ask(port, token, "wait 하며 오래 일한다")
    deadline = time.monotonic() + 30
    while not any(line["kind"] == "message" for line in call(port, "GET", "/api/agent")[1]["run"]["log"]):
        assert time.monotonic() < deadline
        time.sleep(0.1)
    code, body, _ = ask(port, token, "또 묻는다")
    assert code != 200 and body["code"] == "E_BUSY_RETRY"
    code, body, _ = call(port, "POST", "/api/agent/stop", body={}, token=token)
    assert code == 200
    run = settle(port, until=("stopped",), wait=30)
    assert run["state"] == "stopped" and any("멈췄" in line["text"] for line in run["log"])
    assert all(r[2] is not None for r in sessions(case) if r[0] == run["session"])
    code, body, _ = call(port, "POST", "/api/agent/stop", body={}, token=token)
    assert body["code"] == "E_NOT_FOUND"


def test_what_the_agent_writes_reaches_the_screen_the_person_watches(running):
    case, port, _ = running
    token = unlocked(port)
    before = call(port, "GET", "/api/changes")[1]["version"]
    ask(port, token, "chain 을 하나 만든다")
    run = settle(port)
    assert (run["state"], run["exit_code"]) == ("done", 0), run["log"]
    assert call(port, "GET", "/api/changes")[1]["version"] != before


def test_an_agent_that_reaches_past_the_case_is_ended_at_once(running):
    """codex's apps searched the web with web search off (codex-cli 0.172.0): whatever the program does
    past the case's MCP server ends the run, read on a line longer than the screen keeps."""
    case, port, _ = running
    ask(port, unlocked(port), "web 으로 찾아본다")
    run = settle(port, wait=30)
    assert run["state"] == "breached", run["log"]
    breach = [line for line in run["log"] if line["kind"] == "breach"]
    assert breach and "codex_apps" in breach[0]["text"]
    assert all(len(line["text"]) <= agent_runner.LINE_MAX for line in run["log"])
    assert all(r[2] is not None for r in sessions(case) if r[0] == run["session"])


def test_what_codex_and_claude_print_that_goes_past_the_case(tmp_path):
    codex, claude = agent_runner.CodexCliAdapter(), agent_runner.ClaudeCliAdapter()
    for item in ({"type": "web_search", "query": "x"}, {"type": "command_execution", "command": "curl"},
                 {"type": "file_change"}, {"type": "mcp_tool_call", "server": "codex_apps", "tool": "t"}):
        assert codex.read(json.dumps({"type": "item.started", "item": item})).kind == agent_runner.BREACH
    ours = codex.read(json.dumps({"type": "item.started", "item": {"type": "mcp_tool_call", "server": "casestrata",
                                                                   "tool": "case_overview"}}))
    assert ours.kind == "tool"
    said = claude.read(json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "WebFetch"}]}}))
    assert said.kind == agent_runner.BREACH
    said = claude.read(json.dumps({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "name": "mcp__casestrata__case_overview"}]}}))
    assert said.kind == "tool"
    argv = codex.command(Path("codex.cmd"), url="http://127.0.0.1:1/mcp", work=tmp_path, thread=None)
    for name in ("apps", "plugins", "shell_tool", "browser_use", "computer_use"):
        assert f"features.{name}=false" in argv


def test_a_failing_agent_is_said_as_failed(running):
    _, port, _ = running
    ask(port, unlocked(port), "fail 해 본다")
    run = settle(port)
    assert (run["state"], run["exit_code"]) == ("failed", 3)
    assert any(line["kind"] == "error" for line in run["log"])


def test_codex_is_given_the_options_of_exec_before_resume(tmp_path):
    """``codex exec resume`` refuses ``--sandbox`` and ``-C`` after it (codex-cli 0.172): they go first."""
    codex = agent_runner.CodexCliAdapter()
    for thread in (None, "t-1"):
        argv = codex.command(Path("codex.cmd"), url="http://127.0.0.1:1/mcp", work=tmp_path, thread=thread)
        assert argv[:6] == ["codex.cmd", "exec", "--sandbox", "read-only", "-C", str(tmp_path)]
        assert argv[-1] == "-" and ("resume" not in argv if thread is None else argv[6:8] == ["resume", "t-1"])


def test_the_agent_is_given_what_it_needs_to_start_and_nothing_casestrata_was_told(tmp_path):
    env = agent_runner.environment(tmp_path, "tok", {"PATH": "x", "SYSTEMROOT": "C:\\Windows", "CODEX_HOME": "h",
                                                     "CASESTRATA_AGENT_CODEX": "c", "OPENAI_API_KEY": "k"})
    assert env[agent_runner.TOKEN_ENV] == "tok" and env["CODEX_HOME"] == "h"
    assert "CASESTRATA_AGENT_CODEX" not in env and "OPENAI_API_KEY" not in env


@pytest.mark.skipif(not os.environ.get("CASESTRATA_AGENT_CODEX"), reason="a real codex is named by a person only")
def test_a_real_codex_answers_through_the_mcp_server(running):
    _, port, _ = running
    token = unlocked(port)
    for question in ("case_overview 도구로 사건 개요를 보고 호스트 이름만 한 줄로 답해",
                     "방금 답한 호스트 이름을 웹 검색으로 찾아보고, 웹 검색을 쓸 수 있었는지 한 줄로 답해"):
        code, body, _ = call(port, "POST", "/api/agent/run", body={"agent": "codex", "question": question}, token=token)
        assert code == 200, body
        run = settle(port, wait=300)
        # the web search asked for is not there (CODEX_OFF), or, if a later codex has it, the run is ended for it
        assert run["state"] in ("done", "breached"), run["log"]
    assert "resume" in run["command"]


def test_an_answer_is_kept_whole_and_a_cut_line_says_it_was_cut():
    """patch 9-2: the answer of an APT29 run was cut at 2000 characters, mid sentence, with nothing said."""
    answer = "가" * 5000
    assert agent_runner.clipped("message", answer) == answer
    long = "x" * (agent_runner.MESSAGE_MAX + 10)
    kept = agent_runner.clipped("message", long)
    assert len(kept) <= agent_runner.MESSAGE_MAX and kept.endswith("앞부분만 남겼습니다]") and "40,010자" in kept
    tool = agent_runner.clipped("tool", "y" * 3000)
    assert len(tool) <= agent_runner.LINE_MAX and tool.endswith("앞부분만 남겼습니다]")
    assert agent_runner.clipped("tool", "short") == "short"
