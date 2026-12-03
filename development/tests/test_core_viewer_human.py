"""The person's write paths of the viewer over HTTP (architecture 4.2; design spec 10.2, 10.5)."""
from __future__ import annotations

import http.client
import json
import urllib.parse
from contextlib import closing

import pytest

from casestrata.core import board, connect, control, viewer
from query_case import SECOND, T0, Case, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"


@pytest.fixture
def running(tmp_path):
    case = Case(tmp_path)
    case.stream([rec(str(i), at=T0 + i * SECOND, columns={"event_code": "4624", "target_account": "=alice"})
                 for i in range(2)])
    (tmp_path / "more").mkdir()
    server = viewer.serve(case.dir, kdf_params=FAST)
    yield case, server.server_address[1], tmp_path
    server.shutdown()
    server.server_close()
    case.close()


def call(port, method, path, *, body=None, token=None, match=None, origin=True):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    headers = {"Host": f"127.0.0.1:{port}"}
    if origin and method != "GET":
        headers["Origin"] = f"http://127.0.0.1:{port}"
    if token:
        headers["X-CS-Unlock"] = token
    if match:
        headers["If-Match"] = f'"{match}"'
    data = json.dumps(body).encode() if body is not None else None
    conn.request(method, path, body=data, headers=headers)
    reply = conn.getresponse()
    raw = reply.read()
    conn.close()
    kind = reply.getheader("Content-Type", "")
    return reply.status, (json.loads(raw) if raw and kind.startswith("application/json") else raw), reply


def q(value):
    return urllib.parse.quote(json.dumps(value))


def unlocked(port):
    status, body, _ = call(port, "POST", "/api/setup", body={"passphrase": PASS})
    assert status == 200
    return body["token"]


def first_cite(port):
    return call(port, "GET", "/api/events")[1]["rows"][0]["cite"]


def test_no_write_without_the_session_and_the_page_hands_out_no_token(running):
    case, port, _ = running
    status, body, reply = call(port, "GET", "/")
    assert status == 200 and reply.getheader("Set-Cookie") is None
    assert call(port, "GET", "/api/unlock")[1] == {"has_passphrase": False, "unlocked": False, "idle_s": 900,
                                                   "retry_after_s": 0}
    pin = {"cite": first_cite(port), "title": "핀"}
    status, body, _ = call(port, "POST", "/api/board/pins", body=pin)
    assert (status, body["code"]) == (401, "E_UNLOCK_REQUIRED")
    token = unlocked(port)
    status, body, _ = call(port, "POST", "/api/board/pins", body=pin, token=token, origin=False)
    assert (status, body["code"]) == (403, "E_ORIGIN_REJECTED")
    status, body, _ = call(port, "POST", "/api/board/pins", body=pin, token=token)
    assert status == 200 and body["pin_uid"].startswith("pin_")
    assert call(port, "POST", "/api/lock", body={})[0] == 200
    assert call(port, "POST", "/api/board/pins", body=pin, token=token)[0] == 401


def test_a_judgment_carries_the_digest_of_what_the_screen_showed(running):
    case, port, _ = running
    token = unlocked(port)
    with closing(connect.open_analysis(case.dir, "mcp")) as an, closing(connect.open_evidence(case.dir, "viewer")) as ev:
        pin = board.pin(an, ev, first_cite(port), "AI 초안")
    seen = call(port, "GET", f"/api/review/pin/{pin}?decision=adopt")[1]
    ask = {"target_kind": "pin", "target_id": pin, "decision": "adopt"}
    status, body, _ = call(port, "POST", "/api/approvals", body=ask, token=token)
    assert status == 400   # no If-Match
    with closing(connect.open_analysis(case.dir, "mcp")) as an:
        board.edit(an, "pin", pin, {"note": "AI가 화면 뒤에서 고침"})
    status, body, _ = call(port, "POST", "/api/approvals", body=ask, token=token, match=seen["view_digest"])
    assert (status, body["code"]) == (409, "E_DIGEST_MISMATCH")
    fresh = body["detail"]["view_digest"]
    assert call(port, "GET", f"/api/review/pin/{pin}?decision=adopt")[1]["view_digest"] == fresh
    status, body, _ = call(port, "POST", "/api/approvals", body=ask, token=token, match=fresh)
    assert status == 200 and body["approval"]["decision"] == "adopt"
    listing = call(port, "GET", "/api/board")[1]
    assert listing["pins"][0]["judgment"]["decision"] == "adopt" and listing["pins"][0]["judgment"]["stale"] is False


def test_roots_and_ai_requests_need_the_passphrase_again(running):
    case, port, base = running
    token = unlocked(port)
    proposal = {"path": str(base / "more"), "label": "more", "source_class": "collection"}
    view = call(port, "GET", f"/api/review/evidence_root/more?decision=authorize&proposal={q(proposal)}")[1]
    ask = {"path": proposal["path"], "label": "more"}
    status, body, _ = call(port, "POST", "/api/roots", body=ask, token=token, match=view["view_digest"])
    assert (status, body["code"]) == (401, "E_REAUTH_REQUIRED")
    status, body, _ = call(port, "POST", "/api/roots", body={**ask, "passphrase": "wrong passphrase!"}, token=token,
                           match=view["view_digest"])
    assert (status, body["code"]) == (401, "E_UNLOCK_INVALID")
    status, body, _ = call(port, "POST", "/api/roots", body={**ask, "passphrase": PASS}, token=token,
                           match=view["view_digest"])
    assert status == 200 and body["job"]["state"] == "queued"
    assert body["job"]["approval_uid"] == body["approval"]["approval_uid"]

    with closing(connect.open_control(case.dir)) as ctl:
        asked = control.request(ctl, "ingest", {"root_id": 1}, requested_by="ai")
    seen = call(port, "GET", f"/api/review/job/{asked.job_uid}?decision=reject")[1]
    assert seen["job"]["state"] == "awaiting_human"
    status, body, _ = call(port, "POST", f"/api/jobs/{asked.job_uid}/authorize", token=token, match=seen["view_digest"],
                           body={"decision": "reject", "note": "아직 아님", "passphrase": PASS})
    assert status == 200 and body["job"]["state"] == "cancelled"
    assert call(port, "GET", "/api/overview")[1]["awaiting_human"] == 0


def test_the_report_is_sealed_with_the_passphrase_and_the_impact_list_is_exported(running):
    case, port, _ = running
    token = unlocked(port)
    status, body, _ = call(port, "POST", "/api/report/section", token=token,
                           body={"section_id": "1_overview", "body": "개요 <script>x</script>"})
    assert status == 200 and body["version"] == 1
    status, body, _ = call(port, "POST", "/api/report/section", token=token,
                           body={"section_id": "auto_gaps_candidates", "body": "덮어쓰기"})
    assert (status, body["code"]) == (403, "E_LOCKED_SECTION")
    chain = call(port, "POST", "/api/board/chains", token=token, body={"name": "사슬"})[1]["chain_uid"]
    call(port, "POST", "/api/board/steps", token=token, body={"chain_uid": chain, "cite": first_cite(port),
                                                                "title": "로그온"})
    preview = call(port, "GET", "/api/report/preview")[1]
    status, body, _ = call(port, "POST", "/api/report/seal", token=token, match=preview["view_digest"],
                           body={"passphrase": PASS})
    assert status == 200 and body["snapshot_sha256"] == preview["snapshot_sha256"]
    status, page, reply = call(port, "GET", f"/api/report/snapshot/{body['snapshot_sha256']}?format=html")
    assert status == 200 and b"<script>x" not in page and b"&lt;script&gt;x" in page
    assert "default-src 'none'" in reply.getheader("Content-Security-Policy")
    verified = call(port, "GET", "/api/seal/verify", token=token)[1]
    assert [r["status"] for r in verified["rows"]] == ["valid"]
    # The fixture's root names an approval nobody signed, and the seals are not intact with such a root.
    assert [(u["label"], u["reason"]) for u in verified["unapproved"]] == [("kape", "no_such_approval")]
    assert verified["intact"] is False

    status, data, reply = call(port, "POST", "/api/export/impact", token=token, body={"format": "csv"})
    assert status == 200 and "attachment" in reply.getheader("Content-Disposition")
    text = data.decode("utf-8-sig")
    assert "'=alice" in text and "sealed=false" in text and "\n=alice" not in text and ",=alice" not in text


def test_the_unlock_is_locked_after_five_failures(running):
    case, port, _ = running
    unlocked(port)
    for _ in range(5):
        assert call(port, "POST", "/api/unlock", body={"passphrase": "not the passphrase"})[0] == 401
    status, body, _ = call(port, "POST", "/api/unlock", body={"passphrase": PASS})
    assert (status, body["code"]) == (429, "E_UNLOCK_LOCKED") and body["detail"]["retry_after_s"] > 0
