"""Regression tests for the MCP, reasoning, viewer and screen defects closed in the 2026-12 hardening (Phase 1-4)."""
from __future__ import annotations

import re
import socket
import threading
import time
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import actors, connect, decide, digest, mcp_server, reasoning, seal, viewer
from casestrata.core.analysis import crossref
from casestrata.core.errors import CaseStrataError
from query_case import SECOND, T0, Case, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"
SCREENS = Path(viewer.__file__).parent / "static" / "js" / "screens"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("1", at=T0, columns={"event_code": "4624", "outcome": "success", "target_account": "kim"})])
    yield made
    made.close()


def viewer_an(case):
    return closing(connect.open_analysis(case.dir, "viewer"))


def key_of(case):
    with viewer_an(case) as an, connect.immediate(an):
        return seal.create_key(an, PASS, params=FAST)


def judge(case, key, kind, uid, decision, **kw):
    with viewer_an(case) as an, reader(case) as ev:
        seen = digest.review(ev, an, kind, uid, decision, proposal=kw.get("proposal"))["view_digest"]
        return decide.approve(ev, an, key, target_kind=kind, target_id=uid, decision=decision, view_digest=seen, **kw)


def refused(code, call, *args, **kw):
    with pytest.raises(CaseStrataError) as found:
        call(*args, **kw)
    assert found.value.code == code, found.value.code


# --- MCP arguments ----------------------------------------------------------------------------------

def test_an_array_argument_is_checked_by_the_type_its_schema_gives_its_items():
    numbers = {"type": "array", "items": {"type": "integer"}}
    mcp_server._check_type("negative_claims", numbers, [1, 2])           # the run IDs of absence checks
    refused("E_INVALID_PARAMS", mcp_server._check_type, "negative_claims", numbers, ["1"])
    refused("E_INVALID_PARAMS", mcp_server._check_type, "negative_claims", numbers, [True])
    mcp_server._check_type("cites", {"type": "array"}, ["ev:ab"])        # no items given: text, as before
    mcp_server._check_type("cites", {"type": "array", "items": {"type": "string"}}, ["ev:ab"])
    refused("E_INVALID_PARAMS", mcp_server._check_type, "cites", {"type": "array"}, [1])
    refused("E_INVALID_PARAMS", mcp_server._check_type, "cites", {"type": "array"}, "ev:ab")


def test_every_array_argument_of_every_tool_says_what_its_items_are(case):
    server = mcp_server.Server(case.dir)
    try:
        loose = []
        for tool in server.tools.values():
            for name, schema in tool.properties.items():
                if schema.get("type") == "array" and schema.get("items", {}).get("type") not in ("string", "integer"):
                    loose.append(f"{tool.name}.{name}")
        assert loose == []
    finally:
        server.close()


# --- the reasoning record ---------------------------------------------------------------------------

def test_a_reason_without_a_status_is_refused_and_not_dropped(case):
    with viewer_an(case) as an:
        hyp = reasoning.open_hypothesis(an, "가설", "kim이 로그온했다")
        refused("E_INVALID_PARAMS", reasoning.update_hypothesis, an, hyp, reason="이유만", statement="다른 문장")
        refused("E_INVALID_PARAMS", reasoning.update_hypothesis, an, hyp, status="supported", reason="  ")
        assert reasoning.update_hypothesis(an, hyp, status="supported", reason="4624가 있다") == 1


def test_the_ai_does_not_rewrite_a_hypothesis_a_person_wrote(case):
    key = key_of(case)
    with viewer_an(case) as an:
        mine = reasoning.open_hypothesis(an, "사람의 가설", "사람이 썼다", origin="human")
        draft = reasoning.open_hypothesis(an, "AI의 가설", "AI가 썼다")
        refused("E_HUMAN_ONLY", reasoning.update_hypothesis, an, mine, statement="AI가 고쳤다")
        reasoning.update_hypothesis(an, mine, status="supported", reason="근거가 있다")   # a proposal: any hypothesis
        assert reasoning.update_hypothesis(an, mine, statement="사람이 고쳤다", origin="human") == 2
        assert reasoning.update_hypothesis(an, draft, statement="AI가 고쳤다") == 2
    judge(case, key, "hypothesis", draft, "accept")
    with viewer_an(case) as an, reader(case) as ev:
        # its own draft, judged: it may still rewrite it, and the person's judgment is stale then
        assert reasoning.update_hypothesis(an, draft, statement="판정 뒤에 고쳤다") == 3
        assert digest.state_of(ev, an, "hypothesis", draft)["stale"] is True


def test_an_attackers_members_are_checked_and_a_persons_attacker_is_the_persons(case):
    key = key_of(case)
    with viewer_an(case) as an:
        uid = actors.propose(an, "공격자 A", ["ip:203.0.113.9"])
        refused("E_INVALID_PARAMS", actors.assign, an, uid, ["ip:198.51.100.7"], ["ip:198.51.100.7"])
        refused("E_INVALID_PARAMS", actors.assign, an, uid, None, None)
        refused("E_INVALID_PARAMS", actors.assign, an, uid, "ip:198.51.100.7")
        assert actors.assign(an, uid, ["ip:198.51.100.7"]) == 2
        theirs = actors.propose(an, "사람의 공격자", ["ip:192.0.2.1"], origin="human")
        refused("E_HUMAN_ONLY", actors.assign, an, theirs, ["ip:192.0.2.2"])
        assert actors.assign(an, theirs, ["ip:192.0.2.2"], origin="human") == 2
    judge(case, key, "actor", uid, "adopt")
    with viewer_an(case) as an, reader(case) as ev:
        # its own proposal, adopted: it may still change it, and the adoption is stale then (FUNC-024)
        assert actors.assign(an, uid, ["ip:192.0.2.3"]) == 3
        assert digest.state_of(ev, an, "actor", uid)["stale"] is True


# --- the viewer -------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/\\\\attacker\\share\\x.js", "/..\\..\\secret.txt", "/C:/Windows/win.ini",
                                  "/c:\\Windows\\win.ini", "//attacker/share/x.js", "/js/..%5c..%5cx", "/js/a\x00.js",
                                  "/../viewer.py", "/js/../../viewer.py", "/index.html.", "/js/app.js."])
def test_a_hostile_name_is_refused_before_anything_is_looked_up(path, monkeypatch):
    def touched(self, *args, **kw):
        raise AssertionError(f"the file system was asked about {self}")

    monkeypatch.setattr(Path, "resolve", touched)
    monkeypatch.setattr(Path, "is_file", touched)
    assert viewer.static_file(path) is None


def test_the_viewers_own_files_are_still_served():
    assert viewer.static_file("/").name == "index.html"
    assert viewer.static_file("/js/screens/timeline.js").name == "timeline.js"
    assert viewer.static_file("/js/screens/nothing.js") is None
    assert viewer.static_file("/js") is None


def silent(port, wait=5.0):
    """Connect, say nothing, and see whether the server lets go: the seconds until it closed, or None."""
    began = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=wait) as conn:
        try:
            return time.monotonic() - began if conn.recv(1) == b"" else None
        except (TimeoutError, socket.timeout):
            return None
        except ConnectionError:
            return time.monotonic() - began


def test_the_viewer_lets_go_of_a_connection_that_says_nothing(case, monkeypatch):
    assert 0 < viewer.Handler.timeout <= 120
    monkeypatch.setattr(viewer.Handler, "timeout", 0.3)
    server = viewer.serve(case.dir)
    try:
        assert silent(server.server_address[1]) is not None
    finally:
        server.shutdown()
        server.server_close()


def test_the_mcp_http_transport_lets_go_of_a_connection_that_says_nothing(monkeypatch):
    assert 0 < mcp_server.HTTP_TIMEOUT <= 120
    monkeypatch.setattr(mcp_server, "HTTP_TIMEOUT", 0.3)
    httpd, _token = mcp_server.http_server(object())   # one thread: a silent client would hold it for ever
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        assert silent(httpd.server_address[1]) is not None
    finally:
        httpd.shutdown()
        httpd.server_close()


# --- the screens and what they ask for ---------------------------------------------------------------

def test_every_key_the_timeline_screen_cross_references_by_is_one_the_api_takes():
    source = (SCREENS / "timeline.js").read_text(encoding="utf-8")
    block = source[source.index("const keys = ["):source.index(".filter(")]
    asked = set(re.findall(r'\["([a-z_]+)",\s*row\.', block))
    assert asked and asked <= set(crossref.KEY_TYPES), asked - set(crossref.KEY_TYPES)


def test_a_program_is_found_across_sources_by_its_name(case):
    case.stream([rec("p1", at=T0 + SECOND, lane="process", columns={"event_code": "4688", "process_name": "cmd.exe"}),
                 rec("p2", at=T0 + 2 * SECOND, lane="process", columns={"event_code": "4688", "process_name": "calc.exe"})])
    case.stream([rec("f1", at=T0 + 3 * SECOND, artifact="prefetch", channel="", lane="process",
                     columns={"event_code": "prefetch", "process_name": "CMD.EXE"})], artifact="prefetch")
    with reader(case) as conn:
        found = crossref.cross_reference(conn, "process", "C:\\Windows\\System32\\cmd")
    hits = [(h.artifact, h.strength, h.fields[0]["field"]) for h in found.items if h.strength == "exact"]
    assert sorted(hits) == [("evtx", "exact", "process_name"), ("prefetch", "exact", "process_name")]


def test_the_brief_screen_reads_the_approval_of_a_memory_entry_by_the_field_the_api_gives(case):
    key = key_of(case)
    target, proposal = decide.mapping_proposal("corp-kim", "kim@corp.example")
    judge(case, key, "reinterpretation", target, "authorize", proposal=proposal, note="같은 사람")
    with viewer_an(case) as an:
        entry = reasoning.case_memory(an)[0]   # what GET /api/memory gives the screen
    source = (SCREENS / "brief.js").read_text(encoding="utf-8")
    line = next(text for text in source.splitlines() if 'title: "승인"' in text)
    used = set(re.findall(r"\bm\.([a-z_]+)", line))
    assert used and used <= set(entry), used - set(entry)
    assert entry["approved"] is True
