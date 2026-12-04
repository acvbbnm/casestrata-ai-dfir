"""An AI agent run from the viewer, cut off from the web (Sprint 2A, track B).

In the second alpha test an AI app a person connected to the case searched the web with values it had
read from the evidence: the tenant's ``OrganizationId`` and the ``Id`` of audit records went to a search
engine. Here CaseStrata starts the agent itself, for the case that is open, and gives it nothing else:

    * an MCP server over HTTP for this case alone (``casestrata mcp --http``, a process of its own: the
      viewer's memory holds the unlocked approval key), on 127.0.0.1 and a port of its own, with a bearer
      token made for this run; the URL and the name of the variable that holds the token are given to the
      agent on its command line, the token in its environment, and neither is written anywhere
    * the agent's web search off, its sandbox read-only, its own configuration (and the MCP servers named
      there) not read, and an empty folder of the case as its working folder. Turning web search off is
      not enough for codex: its ``apps`` (the account's connectors, server ``codex_apps``) search the web
      too (seen with codex-cli 0.172.0), so what reaches past the case is turned off by feature
      (``CODEX_OFF``), the shell with it
    * claude is given none of its own tools (``--tools ""``: no Read, Glob, Grep, Agent, Bash ...), none
      of the person's settings or hooks (``--setting-sources ""``) and no skills: the case's MCP server
      is all it has
    * what the agent does is read as it prints it, against what it may do: its words, its reasoning and a
      tool of the case's server (codex's plan list too). Anything else (a tool of another server or of
      the program itself, a web search, a command, a file change, a kind of item nobody named) ends the
      run at once (state ``breached``, the line said). A program that gains a new way out in a later
      version is stopped when it uses it, not trusted to have none
    * the thread a run resumes, as the program printed it or a case kept it, is taken only as a plain name
      (``THREAD``), and no argument holds what cmd reads in the arguments of a ``.cmd`` program
    * no shell: the program is started with an argument list, and the person's question goes to it on
      its standard input (a ``.cmd`` program would read a quote or a ``&`` in an argument as cmd does)
    * the program is the one a person named, by its whole path: ``CASESTRATA_AGENT_<NAME>``. None is
      searched for on the search path (as the external tools, decision record 006)

IDA Pro beside the case (Sprint 3), only when a person asks for it at a run (``allow_ida``) and has named the
address of IDA Pro's MCP server (``CASESTRATA_IDA_MCP_URL``): ``http`` on 127.0.0.1 or localhost alone, so
that nothing of the case reaches past this PC that way. The agent then has a second server, ``ida``, and of its
tools only the ones that read (``IDA_READONLY_TOOLS``: decompiling, disassembling, functions, strings,
imports, cross references, types, the database's facts). A tool that would change the database (a patch,
a rename, a type set, a comment), drive the debugger or run a script, or any tool not on that list, ends the
run as any other way out does (``breach``). The run is marked ``ISOLATION_IDA``; without both, a run is as it
was, and a tool of an ``ida`` server ends it.

What a run was cut off from is said where its session is kept: a row of ``agent_sessions`` whose client
names the adapter, the agent's own thread and its isolation (``ISOLATION`` or ``ISOLATION_IDA``); the MCP
server's own session row carries the same mark. A later question resumes the thread of the last run of that adapter. A run can be stopped:
the program and whatever it started end with it (a Windows job object, as a worker's).

The adapters build the command lines their programs document (``codex exec --help`` of codex-cli
0.172.0; ``claude --help``) and read what the programs print, a JSON object a line. ``FakeCliAdapter``
is the stand-in the tests run: a Python script that prints such lines and calls the MCP server.
"""
from __future__ import annotations

import collections
import contextlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from casestrata.core import connect
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import supervisor, tools

ENV = "CASESTRATA_AGENT_"
TOKEN_ENV = "CASESTRATA_MCP_TOKEN"     # the variable the agent finds the bearer token in
ISOLATION = "mcp_only_no_web_search"
SERVER_NAME = "casestrata"
WORK_DIR = "agent"                     # under the case's spool: one empty folder a run
LOG_MAX = 400                          # lines of a run kept for the screen
LINE_MAX = 2000                        # characters of one line kept for the screen
MESSAGE_MAX = 40_000                   # ... of what the agent said: its answer is the report a person reads
                                       # (patch 9-2: an answer was cut at 2000 characters, mid sentence)
READ_MAX = 16 * 2**20                  # bytes of one line read whole: what it says is judged before it is cut
QUESTION_MAX = 8000
# codex features that reach past the case (``codex features list``, codex-cli 0.172.0: those on by default
# that run a command, drive a browser or the desktop, look at a file or reach a service); a name a version
# does not know is left alone by codex
CODEX_OFF = ("apps", "plugins", "remote_plugin", "plugin_sharing", "browser_use", "browser_use_external",
             "browser_use_full_cdp_access", "browser_annotation_api", "in_app_browser", "in_app_local_automation",
             "computer_use", "image_generation", "view_image", "multi_agent", "tool_suggest", "skill_search",
             "skill_mcp_dependency_install", "shell_tool", "unified_exec", "unified_exec_tty", "code_mode_host",
             "hooks")
BREACH = "breach"                      # the kind of a line that ends the run: the agent went past the case
# a thread as it may go on a command line: a plain name (codex and claude name theirs by a UUID). Nothing
# that begins as an option, and nothing cmd reads in an argument of a .cmd program (& | % ^ < > quotes)
THREAD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
CMD_READS = frozenset('&|%^<>"\r\n\x00')
URL = re.compile(r"http://127\.0\.0\.1:[0-9]{1,5}/mcp")
# IDA Pro's MCP server (Sprint 3): on this PC alone, by the address a person named
IDA_ENV = "CASESTRATA_IDA_MCP_URL"
IDA_SERVER = "ida"
ISOLATION_IDA = "mcp_and_ida_readonly_no_web_search"
IDA_URL = re.compile(r"http://(?:127\.0\.0\.1|localhost):([0-9]{1,5})(?:/[A-Za-z0-9._~-]{1,64}){0,4}/?")
# The tools of ida-pro-mcp that only read the database (the names of its 0.1.0 plugin, and of the releases
# before it). Anything else of the ``ida`` server ends the run: a patch, a rename, a comment, a type or a
# function defined, the debugger (dbg_*), a script (py_eval, py_exec_file), saving the database.
IDA_READONLY_TOOLS = frozenset({
    # ida-pro-mcp 0.1.0
    "server_health", "lookup_funcs", "int_convert", "list_funcs", "func_query", "list_globals", "entity_query",
    "imports", "imports_query", "find_regex", "search_text", "decompile", "disasm", "func_profile",
    "analyze_batch", "xrefs_to", "xref_query", "xrefs_to_field", "callees", "find_bytes", "basic_blocks", "find",
    "insn_query", "export_funcs", "callgraph", "analyze_function", "analyze_component", "trace_data_flow",
    "get_bytes", "get_int", "get_string", "get_global_value", "stack_frame", "read_struct", "search_structs",
    "type_query", "type_inspect", "survey_binary",
    # earlier releases
    "check_connection", "get_metadata", "get_function_by_name", "get_function_by_address", "get_current_address",
    "get_current_function", "convert_number", "list_functions", "list_strings", "list_strings_filter",
    "list_globals_filter", "list_imports", "list_local_types", "decompile_function", "disassemble_function",
    "get_xrefs_to", "get_xrefs_to_field", "get_entry_points", "get_callees", "get_callers",
    "get_defined_structures", "get_stack_frame_variables"})
# what a tool not on the list most often is, for the screen
IDA_WRITES = re.compile(r"(?i)^(?:patch|put_|set_|rename|define_|declare_|undefine|make_data|append_comments|"
                        r"add_bookmark|force_recompile|enum_upsert|type_apply|infer_types|delete_|idb_save|"
                        r"dbg_|start_process|continue|eval|exec|py_|run_script|diff_before_after)")
MEMORY = 4 * 2**30
STOP_WAIT = 10.0
CLIENT_MAX = 200


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Said:
    """One line of what the agent printed, as the screen shows it."""
    kind: str                       # message, tool, error, info, breach
    text: str
    thread: str | None = None       # the agent's own thread, when the line names it


def clipped(kind: str, text: str) -> str:
    """A line as the screen keeps it: whole up to its limit, and past it cut with the cut said, never cut
    without a word (a reader takes a cut answer for the whole one)."""
    most = MESSAGE_MAX if kind == "message" else LINE_MAX
    if len(text) <= most:
        return text
    note = f"\n[화면에는 {len(text):,}자 가운데 앞부분만 남겼습니다]"
    return text[:most - len(note)] + note


class AgentAdapter:
    """How one agent program is started and how what it prints is read."""
    name = ""
    setting = ""

    def program(self, environ: Mapping[str, str]) -> Path:
        text = environ.get(self.setting, "").strip()
        if not text:
            raise CaseStrataError("E_NOT_FOUND", "AI 에이전트 프로그램의 경로가 설정되지 않았습니다",
                                  {"agent": self.name, "setting": self.setting})
        path = Path(text)
        if not path.is_absolute() or not path.is_file():
            raise CaseStrataError("E_INVALID_PARAMS", "AI 에이전트 프로그램의 경로는 있는 파일의 전체 경로입니다",
                                  {"agent": self.name, "setting": self.setting})
        return path

    def command(self, program: Path, *, url: str, work: Path, thread: str | None, ida: str | None = None) -> list[str]:
        raise NotImplementedError

    def files(self, url: str, work: Path, ida: str | None = None) -> None:
        """What the program reads from its working folder (none by default)."""

    def read(self, line: str, ida: bool = False) -> Said | None:
        raise NotImplementedError


def thread_name(value: object) -> str | None:
    """``value`` when it is a thread as it may go on a command line (``THREAD``), else None."""
    return value if isinstance(value, str) and THREAD.fullmatch(value) else None


def ida_address(text: object) -> bool:
    """Whether ``text`` is an address of IDA Pro's MCP server this code takes: ``http`` on 127.0.0.1 or localhost,
    a port of 1..65535, and a path of plain segments (no ``.`` or ``..``)."""
    found = IDA_URL.fullmatch(text) if isinstance(text, str) else None
    if found is None or not 0 < int(found.group(1)) < 65536:
        return False
    path = text.split("://", 1)[1].partition("/")[2]
    return not any(segment in (".", "..") for segment in path.split("/"))


def ida_url(environ: Mapping[str, str]) -> str:
    """The address of IDA Pro's MCP server a person named (``CASESTRATA_IDA_MCP_URL``), refused unless it is
    ``http`` on 127.0.0.1 or localhost with a port (``ida_address``): nothing of the case goes past this PC that way."""
    text = environ.get(IDA_ENV, "").strip()
    if not text:
        raise CaseStrataError("E_NOT_FOUND", "IDA Pro MCP 서버의 주소가 설정되지 않았습니다", {"setting": IDA_ENV})
    if not ida_address(text):
        raise CaseStrataError("E_INVALID_PARAMS", "IDA Pro MCP 서버는 이 PC(127.0.0.1, localhost)의 http 주소만 받습니다",
                              {"setting": IDA_ENV, "reason": "not_loopback"})
    return text


def ida_tool(name: object) -> Said | None:
    """None when ``name`` is a tool of IDA Pro's MCP that only reads, else the line that ends the run."""
    if isinstance(name, str) and name in IDA_READONLY_TOOLS:
        return None
    shown = str(name)[:60]
    if isinstance(name, str) and IDA_WRITES.match(name):
        return Said(BREACH, f"IDA 데이터베이스를 바꾸거나 디버거·스크립트를 쓰는 도구: {shown}")
    return Said(BREACH, f"읽기 전용 목록에 없는 IDA 도구: {shown}")


def _checked(program: Path, url: str, work: Path, thread: str | None, ida: str | None = None) -> None:
    """What of an agent's command line is not written here: none of it can be read as an option or by cmd.
    The arguments CaseStrata writes itself are fixed text."""
    if thread is not None and thread_name(thread) is None:
        raise CaseStrataError("E_INVALID_PARAMS", "이어 갈 대화의 ID가 올바르지 않습니다", {"argument": "thread"})
    if not URL.fullmatch(url):
        raise CaseStrataError("E_INVALID_PARAMS", "MCP 서버의 주소가 올바르지 않습니다", {"argument": "url"})
    if ida is not None and not ida_address(ida):
        raise CaseStrataError("E_INVALID_PARAMS", "IDA Pro MCP 서버의 주소가 올바르지 않습니다",
                              {"argument": "ida", "reason": "not_loopback"})
    for what, text in (("program", str(program)), ("work", str(work))):
        if text.startswith("-") or CMD_READS.intersection(text):
            raise CaseStrataError("E_INVALID_PARAMS", "경로에 명령줄이 달리 읽는 글자(& | % ^ < > 따옴표)가 있습니다",
                                  {"argument": what})


def _json(line: str) -> dict[str, Any] | None:
    try:
        value = json.loads(line)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


class CodexCliAdapter(AgentAdapter):
    """``codex exec --json``: a JSON event a line; ``thread.started`` names the thread to resume."""
    name = "codex"
    setting = ENV + "CODEX"

    def command(self, program: Path, *, url: str, work: Path, thread: str | None, ida: str | None = None) -> list[str]:
        _checked(program, url, work, thread, ida)
        # ``--sandbox`` and ``-C`` belong to ``exec``: ``exec resume`` does not take them after it (codex-cli 0.172)
        head = [str(program), "exec", "--sandbox", "read-only", "-C", str(work)]
        if thread:
            head += ["resume", thread]
        # IDA Pro's server, its reading tools alone offered (``enabled_tools``); what is read below ends the run
        # at any other, whatever codex was told
        beside = [] if ida is None else [
            "-c", f'mcp_servers.{IDA_SERVER}.url="{ida}"',
            "-c", f"mcp_servers.{IDA_SERVER}.enabled_tools=" + json.dumps(sorted(IDA_READONLY_TOOLS)),
            "-c", f'mcp_servers.{IDA_SERVER}.default_tools_approval_mode="approve"']
        return [*head, "--json", "--skip-git-repo-check", "--ignore-user-config", "--ignore-rules", *beside,
                "-c", 'web_search="disabled"', "-c", "tools.web_search=false",
                "-c", "shell_environment_policy.inherit=\"none\"",
                "-c", f'mcp_servers.{SERVER_NAME}.url="{url}"',
                "-c", f'mcp_servers.{SERVER_NAME}.bearer_token_env_var="{TOKEN_ENV}"',
                # no one answers codex's own prompt in exec: the tools of this one server are let through, and
                # what needs a person is held by the server itself (awaiting_human), not by codex
                "-c", f'mcp_servers.{SERVER_NAME}.default_tools_approval_mode="approve"',
                *(arg for name in CODEX_OFF for arg in ("-c", f"features.{name}=false")),
                "-"]                                     # the question comes on standard input

    # what a codex item is that never stays inside the case, by name for the screen
    OUTSIDE = {"web_search": "웹 검색", "command_execution": "명령 실행", "file_change": "파일 변경"}
    # what an item may be: the agent's words, its reasoning, its plan list, an error it reports, and a tool of
    # the case's server (``mcp_tool_call``, looked at by its server). Any other item ends the run.
    INSIDE = frozenset({"agent_message", "reasoning", "todo_list", "error", "mcp_tool_call"})

    def read(self, line: str, ida: bool = False) -> Said | None:
        event = _json(line)
        if event is None:
            return Said("info", line) if line.strip() else None
        kind = event.get("type")
        if kind == "thread.started":
            return Said("info", "대화 시작", thread_name(event.get("thread_id")))
        if kind in ("error", "turn.failed"):
            error = event.get("error")
            text = event.get("message") or (error.get("message") if isinstance(error, dict) else error)
            return Said("error", str(text or kind))
        item = event.get("item") if isinstance(kind, str) and kind.startswith("item.") else None
        if isinstance(item, dict):
            what = item.get("type")
            if what in self.OUTSIDE:
                return Said(BREACH, f"{self.OUTSIDE[what]}: {json.dumps(item, ensure_ascii=False)[:300]}")
            if what not in self.INSIDE:
                return Said(BREACH, f"허용하지 않은 동작({str(what)[:40]}): {json.dumps(item, ensure_ascii=False)[:300]}")
            if what == "mcp_tool_call" and item.get("server") != SERVER_NAME:
                if not (ida and item.get("server") == IDA_SERVER):
                    return Said(BREACH, f"다른 MCP 서버의 도구: {item.get('server', '')} {item.get('tool', '')}".strip())
                refused = ida_tool(item.get("tool"))
                if refused is not None:
                    return refused
            if what == "agent_message" and kind == "item.completed":
                return Said("message", str(item.get("text") or ""))
            if what == "mcp_tool_call" and kind == "item.started":
                return Said("tool", f"{item.get('server', '')} {item.get('tool', '')}".strip())
            if what == "reasoning" and kind == "item.completed":
                return Said("info", str(item.get("text") or "")[:300])
        if kind == "turn.completed":
            return Said("info", "답을 마쳤습니다")
        return None


class ClaudeCliAdapter(AgentAdapter):
    """``claude -p --output-format stream-json``: the MCP server is the only one (``--strict-mcp-config``),
    the program's own tools are none (``--tools ""``), and the person's settings, hooks and skills are not
    read (``--setting-sources ""``, ``--disable-slash-commands``). A tool that is not the case's server's
    ends the run, whatever the program was told."""
    name = "claude"
    setting = ENV + "CLAUDE"
    CONFIG = "mcp.json"
    OURS = f"mcp__{SERVER_NAME}__"

    IDA = f"mcp__{IDA_SERVER}__"

    def files(self, url: str, work: Path, ida: str | None = None) -> None:
        # the token is not in the file: the program reads it from its environment
        servers: dict[str, Any] = {SERVER_NAME: {
            "type": "http", "url": url, "headers": {"Authorization": "Bearer ${" + TOKEN_ENV + "}"}}}
        if ida is not None:
            servers[IDA_SERVER] = {"type": "http", "url": ida}
        (work / self.CONFIG).write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")

    def command(self, program: Path, *, url: str, work: Path, thread: str | None, ida: str | None = None) -> list[str]:
        _checked(program, url, work, thread, ida)
        # of IDA Pro's server only its reading tools are allowed by name: any other waits for a permission no
        # one gives in -p, and is read below as the end of the run
        allowed = f"mcp__{SERVER_NAME}" + ("" if ida is None else
                                           "," + ",".join(self.IDA + name for name in sorted(IDA_READONLY_TOOLS)))
        out = [str(program), "-p", "--output-format", "stream-json", "--verbose",
               "--tools", "", "--setting-sources", "", "--disable-slash-commands",
               "--mcp-config", str(work / self.CONFIG), "--strict-mcp-config",
               "--allowedTools", allowed,
               "--disallowedTools", "WebSearch,WebFetch,Bash,Edit,Write,NotebookEdit,Read,Glob,Grep,Agent,Task,"
                                    "Skill,ToolSearch"]
        if thread:
            out += ["--resume", thread]
        return out

    def read(self, line: str, ida: bool = False) -> Said | None:
        event = _json(line)
        if event is None:
            return Said("info", line) if line.strip() else None
        kind = event.get("type")
        if kind == "system" and event.get("subtype") == "init":
            return Said("info", "대화 시작", thread_name(event.get("session_id")))
        if kind == "assistant":
            message = event.get("message")
            content = message.get("content") if isinstance(message, dict) else None
            content = content if isinstance(content, list) else []
            texts = [str(c.get("text", "")) for c in content if isinstance(c, dict) and c.get("type") == "text"]
            tools_ = [str(c.get("name", "")) for c in content if isinstance(c, dict)
                      and c.get("type") in ("tool_use", "server_tool_use")]
            outside = [t for t in tools_ if not t.startswith(self.OURS) and not (ida and t.startswith(self.IDA))]
            if outside:
                return Said(BREACH, "케이스 밖의 도구: " + ", ".join(outside)[:300])
            for name in tools_:
                refused = ida_tool(name[len(self.IDA):]) if name.startswith(self.IDA) else None
                if refused is not None:
                    return refused
            if tools_:
                return Said("tool", ", ".join(tools_))
            if texts:
                return Said("message", "\n".join(texts))
        if kind == "result":
            return Said("error" if event.get("is_error") else "info", "답을 마쳤습니다",
                        thread_name(event.get("session_id")))
        return None


class FakeCliAdapter(CodexCliAdapter):
    """The stand-in of the tests: ``CASESTRATA_AGENT_FAKE`` names a Python script that prints what
    ``codex exec --json`` prints. It is run with this Python, given the same arguments as codex."""
    name = "fake"
    setting = ENV + "FAKE"

    def command(self, program: Path, *, url: str, work: Path, thread: str | None, ida: str | None = None) -> list[str]:
        codex = super().command(program, url=url, work=work, thread=thread, ida=ida)
        return [sys.executable, "-I", *codex]


ADAPTERS: dict[str, AgentAdapter] = {a.name: a for a in (CodexCliAdapter(), ClaudeCliAdapter(), FakeCliAdapter())}


def adapter(name: object) -> AgentAdapter:
    found = ADAPTERS.get(name) if isinstance(name, str) else None
    if found is None:
        raise CaseStrataError("E_INVALID_PARAMS", "그런 AI 에이전트 어댑터가 없습니다",
                              {"agent": str(name)[:40], "known": sorted(ADAPTERS)})
    return found


def environment(work: Path, token: str, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """What the agent is started with: what a program needs to start (``tools.PASSED``), where its own
    sign-in is kept (``CODEX_HOME``, ``CLAUDE_CONFIG_DIR`` when a person set them), and the token. Not
    what CaseStrata was told (``CASESTRATA_*``) or a key that happens to be set."""
    environ = os.environ if environ is None else environ
    env = tools.environment(work, environ)
    for name in ("CODEX_HOME", "CLAUDE_CONFIG_DIR"):
        if environ.get(name):
            env[name] = environ[name]
    env[TOKEN_ENV] = token
    return env


# --- the agent's thread, kept with the case --------------------------------------------------------

def _client(found: AgentAdapter, thread: str | None, isolation: str = ISOLATION) -> str:
    return f"{found.name}-cli thread={thread or '-'} isolation={isolation}"[:CLIENT_MAX]


def last_thread(case_dir: str | os.PathLike[str], found: AgentAdapter) -> str | None:
    """The thread of the last run of ``found`` in this case that named one."""
    with closing(connect.open_analysis(case_dir, "viewer")) as analysis:
        # agent_sessions has no rowid: of runs begun in the same second, the one that ended last (or runs)
        rows = analysis.execute("SELECT client FROM agent_sessions WHERE session_id LIKE 'run_%' AND client LIKE ? "
                                "ORDER BY started_at DESC, ended_at IS NULL DESC, ended_at DESC",
                                (f"{found.name}-cli thread=%",)).fetchall()
    for (client,) in rows:
        thread = client.split("thread=", 1)[1].split(" ", 1)[0]
        if thread and thread != "-":
            return thread_name(thread)          # one that is no plain name is not resumed: a new thread begins
    return None


def _record(case_dir: str | os.PathLike[str], session: str, found: AgentAdapter, thread: str | None,
            ended: bool, isolation: str = ISOLATION) -> None:
    client = _client(found, thread, isolation)
    with closing(connect.open_analysis(case_dir, "viewer")) as analysis, connect.immediate(analysis):
        if analysis.execute("SELECT 1 FROM agent_sessions WHERE session_id = ?", (session,)).fetchone() is None:
            analysis.execute("INSERT INTO agent_sessions (session_id, client, transport, started_at) VALUES (?, ?, ?, ?)",
                             (session, client, "http", _now()))
        else:
            analysis.execute("UPDATE agent_sessions SET client = ? WHERE session_id = ?", (client, session))
        if ended:
            analysis.execute("UPDATE agent_sessions SET ended_at = ? WHERE session_id = ?", (_now(), session))


# --- one run ----------------------------------------------------------------------------------------

MCP_WAIT = 30.0


def _spawn(argv: Sequence[str], cwd: Path, env: Mapping[str, str] | None, *, stdin: Any) -> tuple[subprocess.Popen, Any]:
    """Start a program with no shell, in a Windows job object of its own (as a worker is): it and whatever
    it starts end when the job is ended, or when the viewer that holds the job dies. (process, job or None)"""
    options: dict[str, Any] = {}
    if os.name == "nt":
        options["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
                                    | supervisor.CREATE_SUSPENDED)
    else:
        options["start_new_session"] = True
    process = subprocess.Popen(list(argv), shell=False, cwd=str(cwd), env=None if env is None else dict(env),  # noqa: S603
                               stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **options)
    try:
        _, job = supervisor._confine(process, MEMORY)
        if os.name == "nt":
            supervisor._resume(process)
    except BaseException:
        process.kill()
        raise
    return process, job


def _kill(process: subprocess.Popen) -> None:
    """End a program started by ``_spawn`` that has no job object: on POSIX its whole process group (it was
    started in a session of its own), so that what it started ends with it."""
    if process.poll() is not None:
        return
    if os.name != "nt":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except OSError:
            pass
    with contextlib.suppress(OSError):
        process.kill()


def _end(process: subprocess.Popen | None, job: Any) -> None:
    """End a program started by ``_spawn``, and what it started. The job's handle is closed here: whoever
    calls this owns it, and no one else does (``_Mcp.stop``)."""
    if job is not None:
        supervisor._kernel32().TerminateJobObject(job, 1)
        supervisor._kernel32().CloseHandle(job)
    elif process is not None:
        _kill(process)
    if process is not None:
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(STOP_WAIT)


BEARER = re.compile(r"(Bearer\s+)\S+", re.IGNORECASE)


class _Mcp:
    """The MCP server of one run: ``casestrata mcp <case> --http --no-viewer`` as a process of its own. The
    viewer holds the person's unlocked approval key in its memory; an MCP server never shares a process
    with it (design spec 3.2). The server prints its address and the bearer token it made, read here from
    its standard output and given to the agent alone. It is ended once, whoever ends it first (a stop, a
    breach, the end of the run): the others find nothing left to end."""

    def __init__(self, case_dir: Path, work: Path, isolation: str = ISOLATION) -> None:
        self.case_dir, self.work, self.isolation = case_dir, work, isolation
        self.url: str | None = None
        self.token: str | None = None
        self.process: subprocess.Popen | None = None
        self.job: Any = None
        self._lock = threading.Lock()

    def start(self) -> None:
        process, job = _spawn([sys.executable, "-m", "casestrata", "mcp", str(self.case_dir), "--http",
                               "--port", "0", "--no-viewer", "--isolation", self.isolation],
                              self.work, None, stdin=subprocess.DEVNULL)
        with self._lock:
            self.process, self.job = process, job
        said: list[str] = []

        def read() -> None:
            for raw in iter(process.stdout.readline, b""):          # type: ignore[union-attr]
                line = raw.decode("utf-8", "replace").strip()
                said.append(line)
                if line.startswith("Authorization: Bearer "):
                    return
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        reader.join(MCP_WAIT)
        url = next((s for s in said if s.startswith("http://127.0.0.1:") and s.endswith("/mcp")), None)
        token = next((s.split(" ", 2)[2] for s in said if s.startswith("Authorization: Bearer ")), None)
        if url is None or token is None:
            self.stop()
            # what it said is kept for the person, but never the token it made
            raise CaseStrataError("E_STORAGE", "이 사건의 MCP 서버를 띄우지 못했습니다",
                                  {"said": BEARER.sub(r"\1***", " | ".join(said))[-300:]})
        self.url, self.token = url, token
        # what it prints after this is not read: drained, so that it never waits on a full pipe
        threading.Thread(target=lambda: [None for _ in iter(process.stdout.readline, b"")],  # type: ignore[union-attr]
                         daemon=True).start()

    def stop(self) -> None:
        with self._lock:
            process, job = self.process, self.job
            self.process = self.job = None
        _end(process, job)


@dataclass
class Run:
    agent: str
    session: str
    question: str
    command: list[str]              # the argument list, the token in none of it
    started_at: str
    thread: str | None = None
    state: str = "running"          # running, done, failed, stopped, breached
    exit_code: int | None = None
    breached: bool = False          # it went past the case and was ended (BREACH)
    lines: collections.deque = field(default_factory=lambda: collections.deque(maxlen=LOG_MAX))
    isolation: str = ISOLATION      # ISOLATION_IDA when IDA Pro's reading tools were beside the case's

    def view(self) -> dict[str, Any]:
        return {"agent": self.agent, "session": self.session, "thread": self.thread, "state": self.state,
                "isolation": self.isolation, "exit_code": self.exit_code, "started_at": self.started_at,
                "question": self.question, "command": self.command,
                "log": [{"kind": s.kind, "text": s.text} for s in self.lines]}


class AgentRunner:
    """The runs of one case, one at a time. The viewer holds one.

    Its lock is held for what changes its state, never through a wait: the MCP server of a run is started
    (up to ``MCP_WAIT``) and ended (up to ``STOP_WAIT``) outside it, so that the screen asking for the
    state is answered meanwhile. A question asked while a run starts waits for it (``_starting``)."""

    def __init__(self, case_dir: str | os.PathLike[str], *, environ: Mapping[str, str] | None = None,
                 on_change: Callable[[], None] = lambda: None) -> None:
        self.case_dir = Path(case_dir)
        self.environ = dict(os.environ if environ is None else environ)
        self.on_change = on_change
        self._lock = threading.Lock()
        self.run: Run | None = None
        self._process: subprocess.Popen | None = None
        self._job: Any = None
        self._mcp: _Mcp | None = None
        self._stopping = False
        self._starting = False
        self._closed = False

    def status(self) -> dict[str, Any]:
        """The adapters (whether a person named their program), and the last run with what it said."""
        agents = []
        for name, found in ADAPTERS.items():
            configured = bool(self.environ.get(found.setting, "").strip())
            if name != "fake" or configured:          # the stand-in of the tests shows only where it is set
                agents.append({"name": name, "configured": configured, "setting": found.setting})
        ida = {"configured": bool(self.environ.get(IDA_ENV, "").strip()), "setting": IDA_ENV,
               "isolation": ISOLATION_IDA}
        with self._lock:
            return {"isolation": ISOLATION, "agents": agents, "ida": ida,
                    "run": self.run.view() if self.run is not None else None}

    def start(self, agent: object, question: object, *, resume: bool = True, allow_ida: bool = False) -> dict[str, Any]:
        found = adapter(agent)
        if not isinstance(question, str) or not question.strip() or len(question) > QUESTION_MAX:
            raise CaseStrataError("E_INVALID_PARAMS", f"질문은 {QUESTION_MAX}자 이하의 글입니다", {"argument": "question"})
        program = found.program(self.environ)
        # IDA Pro beside the case only when asked for at this run and named on this PC; never by a setting alone
        ida = ida_url(self.environ) if allow_ida is True else None
        isolation = ISOLATION_IDA if ida is not None else ISOLATION
        with self._lock:
            if self._closed:
                raise CaseStrataError("E_BUSY_RETRY", "사건 화면이 닫히는 중입니다")
            if self._starting or (self.run is not None and self.run.state == "running"):
                raise CaseStrataError("E_BUSY_RETRY", "AI가 이미 일하고 있습니다. 끝나거나 멈춘 뒤에 다시 묻습니다")
            self._starting = True
        mcp: _Mcp | None = None
        work: Path | None = None
        try:
            thread = last_thread(self.case_dir, found) if resume else None
            session = f"run_{secrets.token_hex(8)}"
            work = self.case_dir / "spool" / WORK_DIR / session
            shutil.rmtree(work, ignore_errors=True)
            work.mkdir(parents=True)
            mcp = _Mcp(self.case_dir, work, isolation)
            mcp.start()                   # up to MCP_WAIT, the lock not held
            argv = found.command(program, url=mcp.url, work=work, thread=thread, ida=ida)    # type: ignore[arg-type]
            found.files(mcp.url, work, ida)    # type: ignore[arg-type]
            with self._lock:
                if self._closed:
                    raise CaseStrataError("E_BUSY_RETRY", "사건 화면이 닫히는 중입니다")
                run = self.run = Run(found.name, session, question, argv, _now(), thread=thread, isolation=isolation)
                self._stopping = False
                _record(self.case_dir, session, found, thread, ended=False, isolation=isolation)
                try:
                    process, self._job = _spawn(argv, work, environment(work, mcp.token, self.environ),  # type: ignore[arg-type]
                                                stdin=subprocess.PIPE)
                except OSError as exc:
                    run.state = "failed"
                    _record(self.case_dir, session, found, thread, ended=True, isolation=isolation)
                    raise CaseStrataError("E_INVALID_PARAMS", "AI 에이전트 프로그램을 시작할 수 없습니다",
                                          {"agent": found.name, "error": type(exc).__name__}) from None
                self._process, self._mcp = process, mcp
        except BaseException:
            if mcp is not None:
                mcp.stop()
            if work is not None:
                shutil.rmtree(work, ignore_errors=True)
            raise
        finally:
            with self._lock:
                self._starting = False
        threading.Thread(target=self._follow, args=(found, run, process, question, mcp, work), daemon=True).start()
        self.on_change()
        return run.view()

    def close(self) -> None:
        """The viewer stops: a run that goes on is stopped with it, and none starts after."""
        with self._lock:
            self._closed = True
        with contextlib.suppress(CaseStrataError):
            self.stop()

    def _follow(self, found: AgentAdapter, run: Run, process: subprocess.Popen, question: str, mcp: _Mcp,
                work: Path) -> None:
        try:
            with contextlib.suppress(OSError, ValueError):
                process.stdin.write(question.encode("utf-8"))   # type: ignore[union-attr]
                process.stdin.close()                           # type: ignore[union-attr]
            breached = False
            with_ida = run.isolation == ISOLATION_IDA
            for raw in iter(lambda: process.stdout.readline(READ_MAX), b""):     # type: ignore[union-attr]
                said = found.read(raw.decode("utf-8", "replace").rstrip("\r\n"), ida=with_ida)
                if said is None:
                    continue
                said = Said(said.kind, clipped(said.kind, said.text), thread_name(said.thread))
                cut = False
                with self._lock:
                    run.lines.append(said)
                    if said.thread and said.thread != run.thread:
                        run.thread = said.thread
                        _record(self.case_dir, run.session, found, run.thread, ended=False, isolation=run.isolation)
                    if said.kind == BREACH and not breached:
                        # past the case: the program and what it started end now, before it goes on
                        breached = run.breached = cut = True
                        run.lines.append(Said("error", "격리를 벗어나는 동작이 보여 실행을 끊었습니다"))
                        if self._job is not None:
                            supervisor._kernel32().TerminateJobObject(self._job, 1)
                        else:
                            _kill(process)
                if cut:
                    mcp.stop()                 # its wait is not the lock's
                self.on_change()
            process.wait()
        finally:
            mcp.stop()
            with self._lock:
                _end(None, self._job)          # what the agent started and left behind ends with the run
                self._job, self._mcp = None, None
                run.exit_code = process.returncode
                run.state = ("breached" if run.breached else "stopped" if self._stopping
                             else "done" if process.returncode == 0 else "failed")
                self._process = None
                _record(self.case_dir, run.session, found, run.thread, ended=True, isolation=run.isolation)
            shutil.rmtree(work, ignore_errors=True)
            self.on_change()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            process, run, mcp = self._process, self.run, self._mcp
            if process is None or run is None:
                raise CaseStrataError("E_NOT_FOUND", "멈출 AI 실행이 없습니다")
            self._stopping = True
            run.lines.append(Said("info", "사람이 멈췄습니다"))
            if self._job is not None:
                supervisor._kernel32().TerminateJobObject(self._job, 1)
            else:
                _kill(process)
        if mcp is not None:
            mcp.stop()                         # its wait is not the lock's
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(STOP_WAIT)
        deadline = time.monotonic() + STOP_WAIT
        while time.monotonic() < deadline and self.run is run and run.state == "running":
            time.sleep(0.05)
        return self.status()
