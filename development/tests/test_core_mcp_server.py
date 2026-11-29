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
    assert any(path.endswith(".summary") for path in body["clipped_fields"])
    seen, cursor = [], None
    while True:
        page, _ = call(server, "query_events", **({"cursor": cursor} if cursor else {}), limit=60)
        seen += [r["cite"] for r in page["rows"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert len(seen) == len(set(seen)) == 60   # cut by the budget, not lost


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

def test_the_http_transport_needs_the_token_and_refuses_a_browser_page(tmp_path):
    import http.client
    import queue
    import threading

    from casestrata.core import mcp_server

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

    def post(body, headers):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", "/mcp", body=json.dumps(body), headers={"Host": f"127.0.0.1:{port}", **headers})
        reply = conn.getresponse()
        data = reply.read()
        conn.close()
        return reply.status, json.loads(data) if data else None

    hello = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "t"}}}
    auth = {"Authorization": f"Bearer {token}"}
    try:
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
