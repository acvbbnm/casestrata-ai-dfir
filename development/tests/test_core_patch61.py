"""Patch 6-1 (2026-12-03): what an independent security and code review of patch 5-2 and Sprint 2A (patch 6)
reproduced. Each test failed on the code of d594518 and passes on this patch.

- Track B: the claude adapter left the program's own tools (Read, Glob, Grep, Agent ...) and the person's
  settings on; codex had features that reach past the case still on (``unified_exec`` ...) and a kind of item
  nobody named went through; the thread a later run resumes went on the command line as it was read.
- The workspace opened a case through a junction; the MCP server of a run was closed twice when a stop and the
  end of the run met, said its token when it failed, and the runner held its lock through the waits.
- The engine keeper could start an engine after it was stopped; the staging of a split image checked the
  volume, not the budget the import unpacks in; the viewer's ``/api/tools/run`` took any stream of a lineage.
- ``get_raw``: the keys not returned were cut, and a record of control characters went over its budget.
- The UAL line met a scalar where a list was expected; the report named a tenant by an outside domain.
"""
from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
import threading
import time
from contextlib import closing
from pathlib import Path

import disk_build as d
import pytest
import test_core_f18_images as f18

from casestrata.core import agent_runner, connect, current, docx, engine_keeper, report, viewer, workspace
from casestrata.core.accessor import spool as spool_mod
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import supervisor, tools
from casestrata.core.mcp_server import RAW_BATCH, Server
from casestrata.core.parsers.cloud_more import ual_detail
from casestrata.core.store import casedir
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec
from test_core_engine import case, ingest, query  # noqa: F401  (case is a fixture)
from test_core_sprint2a_staging import IMAGE, _zip

# --- P0: track B, what the agent program is given and what ends a run ----------------------------------------

CLAUDE_OWN = ("Read", "Glob", "Grep", "Agent", "Task", "Skill", "ToolSearch", "Bash", "WebFetch", "TodoWrite",
              "mcp__other__search", "mcp__casestrata_evil__x", "LS")


def said(adapter, event) -> agent_runner.Said | None:
    return adapter.read(json.dumps(event))


def test_claude_is_given_none_of_its_own_tools_nor_the_persons_settings_and_any_but_the_cases_ends_the_run(tmp_path):
    claude = agent_runner.ClaudeCliAdapter()
    argv = claude.command(Path("claude.exe"), url="http://127.0.0.1:1/mcp", work=tmp_path, thread=None)
    assert argv[argv.index("--tools") + 1] == ""                   # no built-in tool at all
    assert argv[argv.index("--setting-sources") + 1] == ""         # neither the person's settings nor their hooks
    assert "--disable-slash-commands" in argv and "--strict-mcp-config" in argv
    for name in CLAUDE_OWN:
        got = said(claude, {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": name}]}})
        assert got.kind == agent_runner.BREACH, name
    ours = said(claude, {"type": "assistant", "message": {"content": [
        {"type": "tool_use", "name": "mcp__casestrata__case_overview"}]}})
    assert ours.kind == "tool"


def test_codex_has_every_feature_that_reaches_past_the_case_off_and_an_item_nobody_named_ends_the_run(tmp_path):
    codex = agent_runner.CodexCliAdapter()
    argv = codex.command(Path("codex.cmd"), url="http://127.0.0.1:1/mcp", work=tmp_path, thread=None)
    for name in ("unified_exec", "unified_exec_tty", "code_mode_host", "browser_use_full_cdp_access",
                 "browser_annotation_api", "in_app_local_automation", "skill_search", "plugin_sharing", "view_image"):
        assert f"features.{name}=false" in argv, name
    for item in ({"type": "unified_exec", "command": "curl"}, {"type": "collab_tool_call"}, {"type": "image_view"},
                 {"type": "mcp_tool_call", "tool": "x"}, {"command": "curl"}):
        assert said(codex, {"type": "item.started", "item": item}).kind == agent_runner.BREACH, item
    for item, kind in (({"type": "agent_message", "text": "답"}, "message"), ({"type": "reasoning", "text": "생각"}, "info"),
                       ({"type": "mcp_tool_call", "server": "casestrata", "tool": "case_overview"}, None)):
        got = said(codex, {"type": "item.completed", "item": item})
        assert got is None or got.kind != agent_runner.BREACH, item
        if kind:
            assert got.kind == kind


BAD_THREADS = ("-c", "--config=x", "a&calc", "a|b", "%PATH%", "a^b", "a b", "", "x" * 129, "a\nb", "a\"b")


@pytest.mark.parametrize("adapter", [agent_runner.CodexCliAdapter(), agent_runner.ClaudeCliAdapter()])
def test_a_thread_that_is_no_plain_name_never_reaches_the_command_line(tmp_path, adapter):
    for thread in BAD_THREADS:
        with pytest.raises(CaseStrataError) as caught:
            adapter.command(Path("agent.cmd"), url="http://127.0.0.1:1/mcp", work=tmp_path, thread=thread)
        assert caught.value.code == "E_INVALID_PARAMS", thread
    argv = adapter.command(Path("agent.cmd"), url="http://127.0.0.1:1/mcp", work=tmp_path,
                           thread="0199a1b2-c3d4-e5f6.7_8")
    assert "0199a1b2-c3d4-e5f6.7_8" in argv
    # what cmd reads in an argument of a .cmd program is in no argument at all
    for url, work in (("http://127.0.0.1:1/mcp&calc", tmp_path), ("http://127.0.0.1:1/mcp", tmp_path / "a%PATH%")):
        with pytest.raises(CaseStrataError):
            adapter.command(Path("agent.cmd"), url=url, work=work, thread=None)


def test_a_thread_the_program_prints_or_a_case_kept_is_taken_only_as_a_plain_name(tmp_path):
    codex, claude = agent_runner.CodexCliAdapter(), agent_runner.ClaudeCliAdapter()
    assert said(codex, {"type": "thread.started", "thread_id": "& calc"}).thread is None
    assert said(codex, {"type": "thread.started", "thread_id": "--resume"}).thread is None
    assert said(codex, {"type": "thread.started", "thread_id": "t-1"}).thread == "t-1"
    assert said(claude, {"type": "system", "subtype": "init", "session_id": "a|b"}).thread is None
    assert said(claude, {"type": "result", "session_id": "%x%"}).thread is None
    case = tmp_path / "case"
    casedir.create(case)
    with closing(connect.open_analysis(case, "viewer")) as an, connect.immediate(an):
        an.execute("INSERT INTO agent_sessions (session_id, client, transport, started_at) VALUES "
                   "('run_1', 'codex-cli thread=-c isolation=x', 'http', '2026-12-03T00:00:02+00:00')")
    assert agent_runner.last_thread(case, codex) is None


# --- P1: the MCP server of a run, the runner's lock --------------------------------------------------------

class SlowKernel:
    """``supervisor._kernel32()`` of a job whose end takes a while: two that end it at once both get in."""
    def __init__(self):
        self.closed = 0
        self.lock = threading.Lock()

    def TerminateJobObject(self, job, code):   # noqa: N802 - the Windows name
        time.sleep(0.2)

    def CloseHandle(self, job):                 # noqa: N802
        with self.lock:
            self.closed += 1


def test_the_mcp_server_of_a_run_is_ended_once_whoever_ends_it(tmp_path, monkeypatch):
    kernel = SlowKernel()
    monkeypatch.setattr(supervisor, "_kernel32", lambda: kernel)
    mcp = agent_runner._Mcp(tmp_path, tmp_path)
    mcp.job = object()
    both = [threading.Thread(target=mcp.stop) for _ in range(2)]
    for t in both:
        t.start()
    for t in both:
        t.join(5)
    mcp.stop()
    assert kernel.closed == 1


class Printed:
    """A process that printed ``lines`` and ended."""
    def __init__(self, lines):
        self.stdout = iter_lines(lines)
        self.returncode = 0
        self.pid = 0

    def poll(self):
        return 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


class iter_lines:   # noqa: N801 - a file's readline
    def __init__(self, lines):
        self.lines = [line.encode() + b"\n" for line in lines]

    def readline(self, *_):
        return self.lines.pop(0) if self.lines else b""


def test_an_mcp_server_that_did_not_start_does_not_say_its_token(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_runner, "_spawn", lambda *a, **k: (Printed(["starting", "Authorization: Bearer SECRET-1"]),
                                                                 None))
    with pytest.raises(CaseStrataError) as caught:
        agent_runner._Mcp(tmp_path, tmp_path).start()
    assert "SECRET-1" not in json.dumps(caught.value.detail) and "SECRET-1" not in caught.value.message


@pytest.fixture
def runner(tmp_path, monkeypatch):
    case = Case(tmp_path)
    monkeypatch.setenv("CASESTRATA_AGENT_FAKE", str(Path(__file__).with_name("fake_agent_cli.py")))
    yield agent_runner.AgentRunner(case.dir), case
    case.close()


def test_the_runner_answers_while_an_mcp_server_starts_or_stops(runner, monkeypatch):
    agents, _ = runner
    started, go = threading.Event(), threading.Event()

    def slow_start(self):
        started.set()
        go.wait(10)
        raise CaseStrataError("E_STORAGE", "이 사건의 MCP 서버를 띄우지 못했습니다")
    monkeypatch.setattr(agent_runner._Mcp, "start", slow_start)
    errors = []
    asking = threading.Thread(target=lambda: errors.append(pytest.raises(CaseStrataError, agents.start, "fake", "q")))
    asking.start()
    assert started.wait(10)
    t0 = time.monotonic()
    agents.status()
    assert time.monotonic() - t0 < 1.0, "the status waited for the MCP server to start"
    with pytest.raises(CaseStrataError) as caught:                 # a second question waits for the first
        agents.start("fake", "또")
    assert caught.value.code == "E_BUSY_RETRY"
    go.set()
    asking.join(10)
    # a stop that waits for the MCP server to end leaves the runner free meanwhile
    ended = threading.Event()

    class SlowMcp:
        def stop(self):
            ended.wait(10)
    agents.run = agent_runner.Run("fake", "run_x", "q", [], "now")
    agents._process, agents._mcp, agents._job = Printed([]), SlowMcp(), None
    monkeypatch.setattr(agent_runner, "STOP_WAIT", 0.3)
    stopping = threading.Thread(target=agents.stop)
    stopping.start()
    time.sleep(0.1)
    t0 = time.monotonic()
    agents.status()
    assert time.monotonic() - t0 < 1.0, "the status waited for the MCP server to stop"
    ended.set()
    stopping.join(10)


@pytest.mark.skipif(os.name == "nt", reason="a job object ends the process group on Windows")
def test_without_a_job_the_whole_process_group_is_ended(monkeypatch):
    killed = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: killed.append(pid), raising=False)

    class Alive(Printed):
        pid = 4242

        def poll(self):
            return None
    agent_runner._end(Alive([]), None)
    assert killed == [4242]


# --- P1: the engine keeper ----------------------------------------------------------------------------------

def test_an_engine_keeper_stopped_while_it_looks_starts_no_engine(tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(engine_keeper.subprocess, "Popen", lambda *a, **k: started.append(a) or Printed([]))
    keeper = engine_keeper.EngineKeeper(tmp_path, needed=lambda: keeper.stop() or True)
    assert keeper.look() is False and started == []


def test_an_engine_that_does_not_end_when_asked_is_killed(tmp_path):
    keeper = engine_keeper.EngineKeeper(tmp_path, needed=lambda: False)
    seen = []

    class Stubborn:
        def __init__(self):
            self.waits = 0

        def poll(self):
            return None

        def terminate(self):
            seen.append("terminate")

        def kill(self):
            seen.append("kill")

        def wait(self, timeout=None):
            self.waits += 1
            if self.waits == 1:
                raise subprocess.TimeoutExpired("engine", timeout)
            return -9
    keeper.process = Stubborn()
    keeper.stop()
    assert seen == ["terminate", "kill"]


# --- P1: staging a split image within the import's budget ------------------------------------------------

def test_a_split_image_the_imports_budget_cannot_hold_is_blocked_before_any_segment_is_unpacked(
        case, tmp_path, monkeypatch):
    case_dir = case
    segments = d.e01(f18.DISK, 2)
    folder = tmp_path / "evidence"
    folder.mkdir()
    _zip(folder, segments)
    staged = []
    real = spool_mod.Spool.staged
    monkeypatch.setattr(spool_mod.Spool, "staged", lambda self, key, name: staged.append(name) or real(self, key, name))
    # the volume has room for the segments times 1.5; what the import may unpack in all has not
    monkeypatch.setattr(spool_mod.Spool, "free_bytes", lambda self: 2**40)
    assert ingest(case_dir, folder, archive_limits={"total_bytes": len(segments[0]) + len(segments[1]) - 1}
                  ).state == "finished"
    assert query(case_dir, "SELECT state, state_reason FROM streams WHERE lineage = ?", IMAGE) == [
        ("blocked", "insufficient_disk_space")]
    assert staged == []


def _case(tmp_path):
    folder = tmp_path / "case"
    casedir.create(folder)
    return folder


def test_a_staged_segment_may_have_four_digits_or_more(tmp_path):
    spool = spool_mod.Spool(_case(tmp_path))
    for name in ("segment-1000", "segment-12345"):
        assert spool.staged("a" * 12, name).endswith(name)
    with pytest.raises(ValueError):
        spool.staged("a" * 12, "segment-" + "1" * 12)


# --- P1: the viewer's tool run takes the sealed original of a lineage -------------------------------------

def test_a_tool_is_asked_for_on_the_sealed_original_of_a_lineage_only(tmp_path):
    from test_core_viewer_human import FAST, call, unlocked
    case = Case(tmp_path)
    case.stream([rec("a", at=T0)], name="sealed.evtx")
    case.stream([rec("b", at=None)], name="made.evtx", origin="tool_output")
    case.pending("later.evtx")
    server = viewer.serve(case.dir, kdf_params=FAST)
    port = server.server_address[1]
    try:
        token = unlocked(port)
        for named in ("root:kape/made.evtx", "root:kape/later.evtx"):
            code, body, _ = call(port, "POST", "/api/tools/run", body={"tool": "tshark", "stream": named}, token=token)
            assert (code, body.get("code")) == (404, "E_NOT_FOUND"), (named, body)
        # Sprint 2B: a stream of a kind the tool does not read is refused when it is asked for, not later
        code, body, _ = call(port, "POST", "/api/tools/run", body={"tool": "tshark", "stream": "root:kape/sealed.evtx"},
                             token=token)
        assert (code, body.get("code"), body["detail"]["reason"]) == (400, "E_INVALID_PARAMS", "not_its_kind"), body
        code, body, _ = call(port, "POST", "/api/tools/run", body={"tool": "yara", "stream": "root:kape/sealed.evtx"},
                             token=token)
        assert code == 200 and body["job"], body
    finally:
        server.shutdown()
        server.server_close()
        case.close()


# --- P1: get_raw --------------------------------------------------------------------------------------------

@pytest.fixture
def raw_server(tmp_path):
    case = Case(tmp_path)
    plain = [rec(str(i), at=T0 + i * SECOND, fields={"m": f"alpha {'x' * 3000} {i}"}) for i in range(25)]
    control = [dataclasses.replace(rec(f"c{i}", at=T0 + (100 + i) * SECOND), raw=b"\x01" * 6000) for i in range(3)]
    case.stream(plain + control)
    with closing(Server(case.dir)) as made:
        made.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"clientInfo": {"name": "test", "version": "1"}}})
        yield made, case
    case.close()


def raw_call(server, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "get_raw", "arguments": arguments}})
    return json.loads(reply["result"]["content"][0]["text"]), reply["result"]["isError"]


def keys(case, n=40):
    with reader(case) as ev:
        return [r["cite"] for r in store_query.select_events(ev, limit=n).rows]


def test_the_keys_get_raw_did_not_return_are_whole_and_a_record_of_control_characters_keeps_to_the_budget(raw_server):
    server, case = raw_server
    found = keys(case)
    controls = found[-3:]
    for budget in (4096, 6000, 9000, 16384):
        for asked in (controls + found[:RAW_BATCH - 3], found[:RAW_BATCH - 3] + controls):
            body, error = raw_call(server, cites=asked, max_bytes=budget)
            assert not error
            assert len(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()) <= budget, budget
            assert body.get("over_budget") is not True and body["clipped_fields"] == [], budget
            given = [r["cite"] for r in body["raws"]]
            assert given and given + body["not_returned"] == asked, budget      # every key whole, none lost
        one, error = raw_call(server, cite=controls[0], max_bytes=budget)
        assert not error and len(json.dumps(one, ensure_ascii=False, separators=(",", ":")).encode()) <= budget
        assert one.get("over_budget") is not True and one["text"]


def test_get_raw_refuses_a_limit_of_nothing_and_counts_the_keys_as_given(raw_server):
    server, case = raw_server
    found = keys(case)
    for limit in (0, -5):
        for asked in ({"cite": found[0]}, {"cites": found[:2]}):
            body, error = raw_call(server, limit=limit, **asked)
            assert error and body["code"] == "E_INVALID_PARAMS", (limit, asked)
    body, error = raw_call(server, cites=[found[0]] * (RAW_BATCH + 1))
    assert error and body["code"] == "E_INVALID_PARAMS"


# --- P1: the UAL line, the tenant of a report ---------------------------------------------------------------

def test_a_ual_record_with_a_value_where_a_list_belongs_is_read_without_a_fault():
    for operation in ("MailItemsAccessed", "New-InboxRule", "Add-MailboxPermission", "Update user."):
        for key in ("Parameters", "OperationProperties", "ModifiedProperties", "Folders", "Target"):
            for value in (7, 1.5, True, "text", {"Name": "x"}):
                ual_detail({"Operation": operation, key: value})
    line = ual_detail({"Operation": "MailItemsAccessed", "Folders": [{"Path": "\\Inbox", "FolderItems": "abcdef"}]})
    assert "항목 0개" in line                                       # a text is no list of six items


def item(kind, value):
    return {"kind": kind, "value": value, "grade": "confirmed", "roles": []}


GUID_1 = "0873ee4d-6c2f-4b11-9a3e-5d1f00c0ffee"
GUID_2 = "1873ee4d-6c2f-4b11-9a3e-5d1f00c0ffee"


def test_a_tenant_is_named_only_by_the_one_domain_of_all_the_accounts_and_of_one_tenant():
    # patch 9: one account of an ordinary domain names no tenant. Patch 9-3: two accounts of it alone do not either
    # (two guests of one partner); a declaration of the organisation's scope does
    assert report.tenant_of([item("account", "ceo@dutch.com"), item("host", GUID_1)]) is None
    one = [item("account", "ceo@dutch.com"), item("account", "cfo@dutch.com"), item("host", GUID_1)]
    assert report.tenant_of(one) is None
    declared = {"tenant_domains": {GUID_1: "dutch.com"}}
    assert report.tenant_of(one, org_scope=declared) == "dutch.com"
    # an attacker's tenant is no name of the victim's
    assert report.tenant_of([*one, item("account", "evil@attacker.onmicrosoft.com")]) is None
    assert report.tenant_of([*one, item("host", GUID_2)]) is None          # two tenants: neither is named
    # the note on cloud addresses stays whenever a tenant is among the hosts, named or not
    unnamed = [item("host", GUID_1), item("ip", "203.0.113.7")]
    assert docx.cloud_impact(unnamed)
    assert not docx.cloud_impact([item("host", "ws01"), item("ip", "203.0.113.7")])
    # a body made now says so itself; a snapshot sealed before patch 6-1 reads as it did (no note beside an
    # unnamed tenant)
    assert docx.cloud_impact(unnamed, {"impact": unnamed, "cloud_hosts": True})
    assert not docx.cloud_impact(unnamed, {"impact": unnamed, "timeline": []})


def test_a_report_of_two_domains_keeps_the_note_on_cloud_addresses_and_names_no_tenant(tmp_path):
    from test_core_patch52 import TENANT, built
    case = Case(tmp_path)
    columns = {"event_code": "New-InboxRule", "outcome": "success"}
    case.stream([rec("a", host=TENANT, columns={**columns, "actor_account": "ceo@dutch.com"}),
                 rec("b", host=TENANT, at=T0 + SECOND, columns={**columns, "actor_account": "evil@attacker.onmicrosoft.com"})])
    from casestrata.core import board
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as an:
        chain = board.chain(an, "침입", origin="human")
        for n, row in enumerate(store_query.select_events(ev).rows):
            board.add_step(an, ev, chain, row["cite"], f"단계 {n}", stage="collection", origin="human")
    body = built(case)
    case.close()
    assert body["cloud_hosts"] is True and not any(i.get("display") for i in body["impact"])
    assert docx.CLOUD_IP_NOTE in report.render_markdown(body)


# --- P2 -------------------------------------------------------------------------------------------------------

def test_the_current_case_file_that_cannot_be_read_is_said_as_an_error_of_casestrata(tmp_path, monkeypatch):
    target = tmp_path / "current_case"
    monkeypatch.setattr(current, "path", lambda: target)
    target.write_bytes(b"C:\\cases\\a\x00b")
    with pytest.raises(CaseStrataError):
        current.read()
    target.unlink()
    target.mkdir()                                                    # a folder where the file is: it cannot be opened
    with pytest.raises(CaseStrataError):
        current.read()


@pytest.mark.skipif(os.name != "nt", reason="drive letters")
def test_a_mapped_network_drive_is_no_folder_of_this_pc(tmp_path, monkeypatch):
    folder = tmp_path / "ws"
    folder.mkdir()
    (tmp_path / "original").mkdir()
    space = workspace.Workspace(folder)
    monkeypatch.setattr(connect, "_drive_type", lambda root: connect._DRIVE_REMOTE)
    with pytest.raises(CaseStrataError) as caught:
        space.create("c1", str(tmp_path / "original"))
    assert caught.value.code == "E_INVALID_PARAMS" and caught.value.detail["field"] == "원본 폴더"


def test_a_container_has_a_small_tmp_it_cannot_run_from(tmp_path):
    argv = tools.docker_argv(Path("C:/docker.exe"), "wireshark:4.2", "tshark", ["-r", "/in/input.pcap"],
                             tmp_path / "in", tmp_path / "out", "casestrata-tool-1-0")
    tmpfs = argv[argv.index("--tmpfs") + 1]
    assert tmpfs.startswith("/tmp:") and {"noexec", "nosuid"} <= set(tmpfs.split(":", 1)[1].split(","))
    assert any(part.startswith("size=") for part in tmpfs.split(":", 1)[1].split(","))


# --- P1: the workspace opens and makes cases inside its folder only -------------------------------------------

def _junction(link: Path, target: Path) -> None:
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_a_case_behind_a_junction_is_neither_listed_opened_nor_made(tmp_path, monkeypatch):
    opened = []
    from casestrata.core import launch
    monkeypatch.setattr(launch, "ensure", lambda case_dir, **kw: opened.append(case_dir) or "http://127.0.0.1:1/")
    folder = tmp_path / "ws"
    folder.mkdir()
    (tmp_path / "original").mkdir()
    outside = tmp_path / "outside"
    casedir.create(outside)
    _junction(folder / "evil", outside)
    (tmp_path / "nowhere").mkdir()
    _junction(folder / "gone", tmp_path / "nowhere")
    (tmp_path / "nowhere").rmdir()                                    # a link to a folder that is not there
    space = workspace.Workspace(folder)
    assert [c["name"] for c in space.cases()] == []
    with pytest.raises(CaseStrataError):
        space.open("evil")
    for name in ("evil", "gone"):
        with pytest.raises(CaseStrataError):
            space.create(name, str(tmp_path / "original"))
    assert opened == [] and not (tmp_path / "nowhere").exists()
