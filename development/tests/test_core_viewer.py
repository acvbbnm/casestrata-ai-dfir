"""The viewer's read paths (core/viewer.py, architecture 4.2): the envelope, Host and Origin checks,
the catalog error body, raw records one at a time, and the person's slot of the shared view."""
import http.client
import json
import urllib.parse

import pytest

from casestrata.core import viewer
from query_case import SECOND, T0, Case, rec


@pytest.fixture
def running(tmp_path):
    case = Case(tmp_path)
    case.stream([rec(str(i), at=T0 + i * SECOND, columns={"event_code": "4624", "target_account": "alice"})
                 for i in range(3)])
    server = viewer.serve(case.dir)
    yield case, server.server_address[1]
    server.shutdown()
    server.server_close()
    case.close()


def request(port, method, path, *, host=None, origin=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Host": host or f"127.0.0.1:{port}"}
    if origin:
        headers["Origin"] = origin
    data = json.dumps(body).encode() if body is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=headers)
    reply = conn.getresponse()
    raw = reply.read()
    conn.close()
    return reply.status, json.loads(raw) if raw and reply.getheader("Content-Type", "").startswith("application/json") \
        else raw


def q(**params):
    return urllib.parse.urlencode({k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in params.items()})


def test_events_come_in_the_envelope_and_are_marked_as_evidence(running):
    _, port = running
    status, body = request(port, "GET", "/api/events?" + q(filter={"targets": ["alice"]}, limit=2))
    assert status == 200 and body["untrusted_evidence"] is True
    for key in ("rows", "total", "total_kind", "scan_complete", "has_more", "next_cursor", "excluded", "completeness",
                "coverage", "generation", "generation_changed"):
        assert key in body
    assert (body["total"], body["total_kind"], len(body["rows"]), body["has_more"]) == (3, "exact", 2, True)
    status, more = request(port, "GET", "/api/events?" + q(filter={"targets": ["alice"]}, limit=2,
                                                            cursor=body["next_cursor"]))
    assert [r["cite"] for r in more["rows"]] not in ([r["cite"] for r in body["rows"]],) and len(more["rows"]) == 1


def test_a_host_or_origin_not_the_viewers_own_is_refused(running):
    _, port = running
    status, body = request(port, "GET", "/api/overview", host="evil.example")
    assert status == 403 and body["code"] == "E_ORIGIN_REJECTED"
    status, body = request(port, "PUT", "/api/focus", body={"payload": {"screen": "x"}})
    assert status == 403 and body["code"] == "E_ORIGIN_REJECTED"
    status, body = request(port, "PUT", "/api/focus", origin="http://evil.example", body={"payload": {}})
    assert status == 403


def test_errors_are_the_catalog_body_with_its_status(running):
    _, port = running
    status, body = request(port, "GET", "/api/raw/ev:" + "0" * 32)
    assert status == 404 and body["code"] == "E_NOT_FOUND" and set(body) >= {"code", "message", "retryable", "detail"}
    status, body = request(port, "GET", "/api/events?filter=" + urllib.parse.quote('{"host": "x"}'))
    assert status == 400 and body["code"] == "E_INVALID_PARAMS"
    status, body = request(port, "GET", "/api/nowhere")
    assert status == 404


def test_a_raw_record_is_one_at_a_time_and_the_overview_and_ledger_answer(running):
    _, port = running
    _, page = request(port, "GET", "/api/events?" + q(limit=1))
    cite = page["rows"][0]["cite"]
    status, body = request(port, "GET", f"/api/raw/{cite}?limit=5")
    assert status == 200 and body["clipped"] and len(body["text"]) == 5
    status, body = request(port, "GET", f"/api/event/{cite}")
    assert status == 200 and body["row"]["cite"] == cite
    _, overview = request(port, "GET", "/api/overview")
    assert overview["events"] == 3 and overview["completeness"] == "complete"
    _, streams = request(port, "GET", "/api/streams")
    assert streams["total"] == 1 and streams["rows"][0]["state"] == "completed"


def test_the_person_writes_their_own_slot_of_the_shared_view(running):
    _, port = running
    origin = f"http://127.0.0.1:{port}"
    status, _ = request(port, "PUT", "/api/focus", origin=origin, body={"payload": {"screen": "timeline"}})
    assert status == 200
    _, body = request(port, "GET", "/api/focus")
    assert body["human"]["payload"] == {"screen": "timeline"} and body["ai"]["payload"] is None


def test_the_analyses_answer_as_analysis_results(running):
    _, port = running
    for path in ("/api/triage", "/api/contradictions", "/api/anomalies", "/api/candidates", "/api/coverage/requests",
                 "/api/lateral", "/api/hybrid", "/api/lanes", "/api/crossref?key_type=account&value=alice"):
        status, body = request(port, "GET", path)
        assert status == 200, (path, body)
        inner = body.get("result", body)
        assert "items" in inner and "scan" in inner and "completeness" in inner, path
