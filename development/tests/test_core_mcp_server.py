"""The MCP server (core/mcp_server.py, architecture 4.3): what tools it has and has not, the evidence
mark, the byte budget, the record of each call, and the stdio transport."""
import io
import json
from contextlib import closing

import pytest

from casestrata.core import connect
from casestrata.core.mcp_server import BYTES_DEFAULT, Server
from query_case import SECOND, T0, Case, rec

HUMAN_ONLY = ("approve", "adopt", "seal", "register_root", "declare", "unlock", "review_candidate", "set_policy")


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec(str(i), at=T0 + i * SECOND, fields={"m": f"alpha {'x' * 2000} {i}"},
                     summary="s" * 900) for i in range(60)])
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
    result = reply["result"]
    return json.loads(result["content"][0]["text"]), result["isError"]


def test_it_has_no_tool_a_person_alone_may_use(server):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = {t["name"] for t in reply["result"]["tools"]}
    assert {"query_events", "search", "check_expected", "cite", "draft_pin", "request_ingest"} <= names
    assert not any(word in name for name in names for word in HUMAN_ONLY)
    for tool in reply["result"]["tools"]:
        assert tool["inputSchema"]["additionalProperties"] is False


def test_an_answer_of_evidence_is_marked_and_fits_its_budget_by_asking_for_fewer_rows(server):
    body, error = call(server, "query_events", limit=60)
    assert not error and body["untrusted_evidence"] is True
    assert len(json.dumps(body, ensure_ascii=False).encode()) <= BYTES_DEFAULT + 512
    assert body["has_more"] and body["next_cursor"] and body["limit_lowered_to"] < 60
    # whole rows, as many as fit (2026-12-01): none is cut to make room, and the page says it was the budget
    assert body["truncated"] is True and len(body["rows"]) == body["limit_lowered_to"]
    assert all(len(row["summary"]) == 900 for row in body["rows"])
    assert not any(".rows" in path for path in body["clipped_fields"])
    seen, cursor = [], None
    while True:
        page, _ = call(server, "query_events", **({"cursor": cursor} if cursor else {}), limit=60)
        seen += [r["cite"] for r in page["rows"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert len(seen) == len(set(seen)) == 60   # cut by the budget, not lost
    assert "truncated" not in page and not page["has_more"]   # the last page holds what was left: it was not cut


def test_a_page_that_holds_all_there_is_does_not_say_it_was_cut(tmp_path):
    """Fewer rows than were asked for is what the end of the data looks like. Said to be cut, with no
    cursor to go on by, an AI would take a whole answer for a part of one."""
    made = Case(tmp_path)
    made.stream([rec(str(i), at=T0 + i * SECOND) for i in range(5)])
    try:
        with closing(Server(made.dir)) as server:
            server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"clientInfo": {"name": "t"}}})
            for arguments in ({}, {"limit": 50}, {"limit": 1000}, {"limit": 5}):
                body, error = call(server, "query_events", **arguments)
                assert not error and len(body["rows"]) == 5 and not body["has_more"] and body["next_cursor"] is None
                assert "truncated" not in body and "limit_lowered_to" not in body, arguments
            nothing, _ = call(server, "search", text="no-such-word-anywhere")
            assert nothing["rows"] == [] and "truncated" not in nothing and "limit_lowered_to" not in nothing
            files, _ = call(server, "files", filter={})
            assert "truncated" not in files
    finally:
        made.close()


def test_a_list_too_long_for_the_budget_goes_on_by_offset(server, case):
    case.stream([rec(f"h{i}", host=f"host-with-a-long-name-{i:03d}", at=T0 + i * SECOND) for i in range(300)])
    first, _ = call(server, "group_counts", by=["host"], max_bytes=4096)
    assert first["items_total"] == 301 and first["items_more"] and 1 <= first["items_returned"] < 301
    second, _ = call(server, "group_counts", by=["host"], max_bytes=4096, offset=first["next_offset"])
    assert second["offset"] == first["next_offset"] and second["items_returned"] >= 1


def test_an_error_is_the_catalog_body_and_unknown_arguments_are_refused(server):
    body, error = call(server, "get_raw", cite="ev:" + "0" * 32)
    assert error and body["code"] == "E_NOT_FOUND"
    body, error = call(server, "query_events", filtr={})
    assert error and body["code"] == "E_INVALID_PARAMS"
    body, error = call(server, "request_ingest", root="nowhere")
    assert error and body["code"] == "E_ROOT_NOT_REGISTERED"


def test_each_call_is_kept_with_what_it_answered(server, case):
    call(server, "query_events", limit=5)
    call(server, "get_raw", cite="ev:" + "0" * 32)
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        rows = an.execute("SELECT tool_name, actor, total, total_kind, scan_complete, error_code, session_id IS NOT NULL "
                          "FROM tool_runs ORDER BY run_id").fetchall()
        sessions = an.execute("SELECT client, transport FROM agent_sessions").fetchall()
    assert rows == [("query_events", "ai", 60, "exact", 1, None, 1), ("get_raw", "ai", None, None, None, "E_NOT_FOUND", 1)]
    assert sessions == [("test 1", "stdio")]


def test_the_reasoning_record_goes_through_and_absence_needs_a_template(server):
    hyp, _ = call(server, "open_hypothesis", title="t", statement="s")
    exp, _ = call(server, "add_expectation", hypothesis_uid=hyp["hypothesis_uid"], description="d",
                  polarity="expect_absent", template_id="win_logon_success",
                  params={"host": "ws01", "from_us": T0 - 3600 * SECOND, "to_us": T0 + 3600 * SECOND})
    run, error = call(server, "check_expected", expectation_uid=exp["expectation_uid"])
    assert not error and run["verdict"]["result"] in ("present", "absent", "unverifiable")
    rows, _ = call(server, "query_events", limit=1)
    cited, error = call(server, "cite", target_kind="hypothesis", target_id=hyp["hypothesis_uid"],
                        cite=rows["rows"][0]["cite"], stance="supports")
    assert not error and cited["citation_id"] >= 1


def test_an_ingest_request_of_a_registered_root_is_queued_for_the_engine(server, case):
    body, error = call(server, "request_ingest", root="kape")
    assert not error and body["state"] in ("queued", "awaiting_human")


def test_the_ai_suggests_but_does_not_move_the_persons_screen(server, case):
    call(server, "focus_suggest", payload={"screen": "timeline", "cite": "ev:" + "1" * 32})
    body, _ = call(server, "focus_read")
    assert body["payload"] is None   # the person's slot is untouched
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        (slot, payload), = an.execute("SELECT slot, payload FROM focus_state").fetchall()
    assert slot == "ai" and json.loads(payload)["screen"] == "timeline"


def test_the_stdio_transport_answers_line_by_line_and_says_parse_errors(case):
    lines = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
             json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}), "{not json",
             json.dumps({"jsonrpc": "2.0", "id": 2, "method": "nope"})]
    out = io.StringIO()
    with closing(Server(case.dir)) as server:
        server.serve(io.StringIO("\n".join(lines) + "\n"), out)
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [r.get("id") for r in replies] == [1, None, 2]
    assert replies[0]["result"]["protocolVersion"] and replies[1]["error"]["code"] == -32700
    assert replies[2]["error"]["code"] == -32601


# --- the HTTP transport (architecture 4.3: its own port and a bearer token made per run) ----------

def loopback_post_is_rewritten() -> bool:
    """Whether something on this machine changes the answer to a request of ``/mcp`` on the loopback
    before the client reads it (docs/known-failures.md: on the PC this was found on, the
    ``Content-Length`` of the answer is taken out and ``transfer-encoding: chunked`` put in, with the
    body left as it was, which no HTTP client can read; it goes by the path, whatever the method,
    and another path passes untouched).

    A bare socket answers with fixed bytes and a client reads them: if they do not arrive as sent,
    the HTTP transport cannot be tried here, whatever the server under test does."""
    import http.client
    import socket
    import threading

    body = b'{"probe":true}'
    answer = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode()
              + b"\r\nConnection: close\r\n\r\n" + body)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)

    def serve():
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(10)
            got = b""
            try:
                while b"\r\n\r\n" not in got:
                    part = conn.recv(65536)
                    if not part:
                        break
                    got += part
                conn.sendall(answer)
            except OSError:
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        client = http.client.HTTPConnection("127.0.0.1", listener.getsockname()[1], timeout=10)
        client.request("POST", "/mcp", body=b"{}", headers={"Content-Type": "application/json"})
        reply = client.getresponse()
        length = reply.getheader("Content-Length")
        data = reply.read()
        client.close()
    except (OSError, http.client.HTTPException):
        return True
    finally:
        listener.close()
        thread.join(timeout=10)
    return data != body or length != str(len(body))


def test_the_http_transport_needs_the_token_and_refuses_a_browser_page(tmp_path):
    import http.client
    import queue
    import threading

    from casestrata.core import mcp_server

    rewritten = loopback_post_is_rewritten()

    made = Case(tmp_path)
    made.stream([rec("1", at=T0)])
    ready: queue.Queue = queue.Queue()

    def run():   # the case connections live on the thread that serves, as in main()
        with closing(mcp_server.Server(made.dir, transport="http")) as server:
            httpd, token = mcp_server.http_server(server)
            ready.put((httpd, token))
            httpd.serve_forever()
            httpd.server_close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    httpd, token = ready.get(timeout=10)
    port = httpd.server_address[1]

    def post(body, headers, path="/mcp"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", path, body=json.dumps(body), headers={"Host": f"127.0.0.1:{port}", **headers})
        reply = conn.getresponse()
        data = reply.read()
        conn.close()
        try:
            return reply.status, json.loads(data) if data else None
        except ValueError:
            return reply.status, None

    hello = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "t"}}}
    auth = {"Authorization": f"Bearer {token}"}
    try:
        if rewritten:
            # The answers of /mcp do not arrive here as they were sent. The server refuses before it
            # looks at the path, so what it refuses is tried on a path nothing rewrites; what it
            # answers on /mcp itself (200, 202) cannot be read on this machine.
            other = "/rpc"
            assert post(hello, {}, other)[0] == 401
            assert post(hello, {"Authorization": "Bearer wrong"}, other)[0] == 401
            assert post(hello, {**auth, "Origin": "http://evil.example"}, other)[0] == 403
            assert post(hello, auth, other)[0] == 404              # with the token: no such path
            pytest.skip("something on this machine rewrites the answers of /mcp on the loopback (docs/known-failures.md): "
                        "the refusals were tried on another path, the answers of /mcp itself could not be read")
        assert post(hello, {})[0] == 401
        assert post(hello, {"Authorization": "Bearer wrong"})[0] == 401
        assert post(hello, {**auth, "Origin": "http://evil.example"})[0] == 403
        status, body = post(hello, auth)
        assert status == 200 and body["result"]["serverInfo"]
        status, body = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, auth)
        names = [t["name"] for t in body["result"]["tools"]]
        assert status == 200 and not any(w in n for n in names for w in ("approve", "seal", "adopt", "unlock"))
        assert post({"jsonrpc": "2.0", "method": "notifications/initialized"}, auth)[0] == 202
    finally:
        httpd.shutdown()
        thread.join(timeout=10)
    with closing(connect.open_analysis(made.dir, "viewer")) as an:
        assert an.execute("SELECT transport FROM agent_sessions").fetchone()[0] == "http"
    made.close()


def test_the_ai_drafts_report_sections_but_not_the_locked_one_and_reads_the_impact_list(server):
    made, error = call(server, "draft_report_section", section_id="1_overview", body="AI 초안", negative_claims=[])
    assert not error and made["version"] == 1
    refused, error = call(server, "draft_report_section", section_id="auto_gaps_candidates", body="덮어쓰기")
    assert refused["code"] == "E_LOCKED_SECTION"
    sections, error = call(server, "report_sections")
    assert not error and {s["id"]: s for s in sections["sections"]}["1_overview"]["active"]["origin"] == "ai"
    listed, error = call(server, "impact_list")
    assert not error and listed["header"]["sealed"] is False


def test_the_overview_says_how_many_export_units_its_completeness_leaves_out(case, server):
    plain, _ = call(server, "case_overview")
    assert "not_counted" not in plain
    case.stream([rec("x", at=T0, derived=True, columns={"event_code": "1102"}, attrs={"record_id": 1})],
                root=case.export_root)
    body, error = call(server, "case_overview")
    assert not error and body["completeness"] == plain["completeness"]   # an export neither raises nor lowers it
    assert body["not_counted"]["units"] == 1 and body["not_counted"]["incomplete"] == 1


# --- patch 9-2 -------------------------------------------------------------------------------------------

def test_a_name_no_event_has_is_said_beside_its_zero_rows(server):
    body, error = call(server, "query_events", filter={"event_types": ["process_create"]})
    assert not error and body["rows"] == []
    assert body["not_in_case"]["event_types"] == ["process_create"] and "없다는 근거가 아니다" in body["not_in_case"]["note"]
    body, _ = call(server, "search", text="alpha", filter={"lanes": ["auth", "nope"]})
    assert body["not_in_case"]["lanes"] == ["nope"]
    body, _ = call(server, "query_events", filter={"lanes": ["auth"]})
    assert "not_in_case" not in body and body["rows"]
    # one name given as text, as the filter takes it, is checked too
    body, _ = call(server, "query_events", filter={"event_types": "process_create"})
    assert body["not_in_case"]["event_types"] == ["process_create"]
    body, _ = call(server, "query_events", filter={"lanes": "nope"})
    assert body["not_in_case"]["lanes"] == ["nope"]


def test_a_substring_is_found_in_the_value_written_to_a_registry_key(tmp_path):
    made = Case(tmp_path)
    run_key = r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\WebCache"
    made.stream([rec("reg", lane="registry", channel="Microsoft-Windows-Sysmon/Operational",
                     columns={"event_code": "13", "event_type": "registry_set", "registry_key": run_key},
                     attrs={"registry_value": r"rundll32.exe C:\Users\u\AppData\Roaming\kxwn.lock,VoidFunc"},
                     summary="레지스트리 값 설정")])
    made.close()
    with closing(Server(made.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                       "params": {"clientInfo": {"name": "test", "version": "1"}}})
        for needle in ("kxwn.lock", r"currentversion\run"):
            body, error = call(server, "search", text=needle, mode="substring")
            assert not error and len(body["rows"]) == 1, needle
