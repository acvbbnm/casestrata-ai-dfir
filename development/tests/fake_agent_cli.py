"""A stand-in for ``codex exec --json`` (tests/test_core_sprint2a_agent.py): reads the question on standard
input, finds the MCP server and its token where codex would (``-c mcp_servers.casestrata.url=...``, the
variable named by ``bearer_token_env_var``), calls two of its tools, and prints codex's JSON events.

What it was started with is written to ``argv.json`` in its working folder's parent's ``seen`` folder,
for the test to read: the folder of the run itself is removed when the run ends.

A question with ``wait`` in it waits until it is stopped; one with ``fail`` exits with 3; one with ``web``
starts a web search the way codex's ``apps`` did (a tool of the ``codex_apps`` server, on a line longer
than the screen keeps) and then waits: the run is to be ended for it. One with ``ida`` calls a reading tool
of IDA Pro's server; ``ida-patch`` then a tool that would patch the database, and waits to be ended.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
import uuid
from pathlib import Path


def say(**event) -> None:
    sys.stdout.write(json.dumps(event, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def setting(argv: list[str], key: str) -> str | None:
    for i, arg in enumerate(argv):
        if arg == "-c" and i + 1 < len(argv) and argv[i + 1].startswith(key + "="):
            return argv[i + 1].split("=", 1)[1].strip('"')
    return None


def call(url: str, token: str, message: dict) -> dict:
    request = urllib.request.Request(url, data=json.dumps(message).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request, timeout=30) as reply:       # noqa: S310 - 127.0.0.1 of the test
        return json.loads(reply.read() or b"null")


def main() -> int:
    sys.stdin.reconfigure(encoding="utf-8")        # as codex reads and prints: -I leaves the console's code page
    sys.stdout.reconfigure(encoding="utf-8")
    argv = sys.argv[1:]
    question = sys.stdin.read()
    work = Path.cwd()
    seen = work.parent / "seen"
    seen.mkdir(exist_ok=True)
    env_name = setting(argv, "mcp_servers.casestrata.bearer_token_env_var")
    (seen / f"{work.name}.json").write_text(json.dumps({
        "argv": argv, "question": question, "cwd": str(work), "token_env": env_name,
        "token_set": bool(env_name and os.environ.get(env_name)),
        "env_names": sorted(os.environ)}), encoding="utf-8")
    thread = argv[argv.index("resume") + 1] if "resume" in argv else str(uuid.uuid4())
    say(type="thread.started", thread_id=thread)
    say(type="turn.started")
    url = setting(argv, "mcp_servers.casestrata.url")
    token = os.environ.get(env_name or "", "")
    call(url, token, {"jsonrpc": "2.0", "id": 0, "method": "initialize",
                      "params": {"clientInfo": {"name": "fake-codex", "version": "1"}}})
    say(type="item.started", item={"type": "mcp_tool_call", "server": "casestrata", "tool": "case_overview"})
    call(url, token, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "case_overview", "arguments": {"because": "사건 개요부터 본다"}}})
    if "chain" in question:         # a write: the map the person watches changes with it
        say(type="item.started", item={"type": "mcp_tool_call", "server": "casestrata", "tool": "draft_chain"})
        made = call(url, token, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                 "params": {"name": "draft_chain", "arguments": {"name": "대역 킬체인",
                                                                                 "because": "흐름을 묶는다"}}})
        if "error" in made or (made.get("result") or {}).get("isError"):
            say(type="error", message=json.dumps(made, ensure_ascii=False)[:300])
            return 4
    say(type="item.completed", item={"type": "agent_message", "text": f"질문을 받았습니다: {question.strip()[:40]}"})
    if "web" in question:
        say(type="item.started", item={"type": "mcp_tool_call", "arguments": {"q": "x" * 3000},
                                       "server": "codex_apps", "tool": "search_service.web_run"})
    # IDA Pro's server (Sprint 3): a tool that reads, then (``ida-patch``) one that would change the database
    if "ida" in question:
        say(type="item.started", item={"type": "mcp_tool_call", "server": "ida", "tool": "decompile"})
        say(type="item.completed", item={"type": "mcp_tool_call", "server": "ida", "tool": "decompile"})
    if "ida-patch" in question:
        say(type="item.started", item={"type": "mcp_tool_call", "server": "ida", "tool": "patch_asm"})
    if "wait" in question or "web" in question or "ida-patch" in question:
        while True:
            time.sleep(0.2)
    if "fail" in question:
        say(type="error", message="일부러 실패")
        return 3
    say(type="turn.completed", usage={})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
