"""Regression tests for what the Phase D review found (three areas: approval, viewer, report and export)."""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import board, case_export, connect, decide, digest, reasoning, report, seal, viewer
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"
REPO = Path(__file__).resolve().parents[1]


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


def ring(case):
    with viewer_an(case) as an:
        return seal.keyring(an, PASS)


# --- approval -----------------------------------------------------------------------------------

def test_an_identity_mapping_can_be_revoked(case):
    key = key_of(case)
    target, proposal = decide.mapping_proposal("corp-kim", "kim@corp.example")
    made = judge(case, key, "reinterpretation", target, "authorize", proposal=proposal, note="같은 사람")
    judge(case, key, "reinterpretation", target, "revoke", note="다른 사람이었다",
          proposal={**proposal, "revokes": made.approval_uid})
    with viewer_an(case) as an:
        assert reasoning.approved_mappings(an) == []


def test_a_root_counts_as_approved_only_by_an_authorize_of_that_root(case, tmp_path):
    key = key_of(case)
    target, proposal = decide.mapping_proposal("a", "b")
    borrowed = judge(case, key, "reinterpretation", target, "authorize", proposal=proposal, note="x")
    folder = tmp_path / "more"
    folder.mkdir()
    with closing(connect.open_evidence(case.dir, "engine")) as ev:
        from casestrata.core.accessor import roots
        roots.register_root(ev, case.dir, folder, "borrowed", source_class="collection",
                            approval_uid=borrowed.approval_uid)
    with reader(case) as ev, viewer_an(case) as an:
        found = digest.verify_seals(ev, an, ring(case))
    assert {u["label"] for u in found["unapproved"]} >= {"borrowed", "kape"}

    good = decide.root_proposal(str(tmp_path / "good"), "good")
    (tmp_path / "good").mkdir()
    approval = judge(case, key, "evidence_root", "good", "authorize", proposal=good)
    with closing(connect.open_evidence(case.dir, "engine")) as ev:
        from casestrata.core.accessor import roots
        roots.register_root(ev, case.dir, tmp_path / "good", "good", source_class="collection",
                            approval_uid=approval.approval_uid)
    with reader(case) as ev, viewer_an(case) as an:
        found = digest.verify_seals(ev, an, ring(case))
    assert "good" not in {u["label"] for u in found["unapproved"]}


def test_a_re_normalization_of_other_streams_does_not_make_an_approval_stale(case):
    key = key_of(case)
    with reader(case) as ev, viewer_an(case) as an:
        cite = store_query.select_events(ev).rows[0]["cite"]
        hyp = reasoning.open_hypothesis(an, "로그온", "kim이 로그온했다", origin="human")
        reasoning.cite(an, ev, "hypothesis", hyp, cite, "supports")
    judge(case, key, "hypothesis", hyp, "accept")
    with connect.immediate(case.conn):
        case.conn.execute("INSERT INTO interp_revisions (kind, scope_json, params_json, norm_hash, started_at) "
                          "VALUES ('renormalize', '{\"stream_ids\": [999]}', '{}', randomblob(32), 'now')")
    with reader(case) as ev, viewer_an(case) as an:
        assert digest.state_of(ev, an, "hypothesis", hyp)["stale"] is False
    with connect.immediate(case.conn):
        case.conn.execute("INSERT INTO interp_revisions (kind, scope_json, params_json, norm_hash, started_at) "
                          "VALUES ('renormalize', '{\"stream_ids\": null}', '{}', randomblob(32), 'now')")
    with reader(case) as ev, viewer_an(case) as an:
        assert digest.state_of(ev, an, "hypothesis", hyp)["stale"] is True


def test_a_passphrase_that_is_not_text_is_refused_before_the_case_is_made(tmp_path):
    with pytest.raises(CaseStrataError) as bad:
        seal.check_passphrase("correct horse \udcff battery")
    assert bad.value.code == "E_INVALID_PARAMS"
    made = subprocess.run([sys.executable, "-m", "casestrata", "init", str(tmp_path / "c")], cwd=REPO,
                          input=b"short\n", capture_output=True, timeout=120)
    assert made.returncode == 2 and not (tmp_path / "c" / "analysis.sqlite").exists()


def test_a_saved_search_saved_again_keeps_its_id(case):
    with viewer_an(case) as an:
        first = board.save_search(an, "a", {"text": "x"})
        board.save_search(an, "b", {"text": "y"})
        assert board.save_search(an, "a", {"text": "z"}) == first


@pytest.mark.skipif(sys.platform != "win32", reason="a junction is a Windows thing")
def test_the_export_does_not_go_into_the_case_folder_through_a_junction(case, tmp_path):
    import _winapi
    link = tmp_path / "link"
    _winapi.CreateJunction(str(case.dir), str(link))
    with pytest.raises(CaseStrataError) as inside:
        case_export.export(case.dir, link / "b.zip")
    assert inside.value.code == "E_OUTPUT_UNDER_INPUT" and not (case.dir / "b.zip").exists()


# --- report and export ----------------------------------------------------------------------------

def _package(case, tmp_path):
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    package = out / "case.zip"
    return package, case_export.export(case.dir, package)


def _rewrite(src, dst, *, manifest=None, drop=(), add=()):
    with zipfile.ZipFile(src) as a, zipfile.ZipFile(dst, "w") as b:
        for item in a.infolist():
            if item.filename in drop:
                continue
            data = json.dumps(manifest).encode() if manifest is not None and item.filename == "manifest.json" \
                else a.read(item)
            b.writestr(item.filename, data)
        for name, data in add:
            b.writestr(name, data)


def test_a_package_missing_a_database_or_of_another_case_does_not_verify(case, tmp_path):
    package, manifest = _package(case, tmp_path)
    fewer = tmp_path / "out" / "fewer.zip"
    _rewrite(package, fewer, manifest={**manifest, "files": {"analysis.sqlite": manifest["files"]["analysis.sqlite"]}},
             drop=("evidence.sqlite", "control.sqlite"))
    assert not case_export.verify(fewer)["intact"]
    other = tmp_path / "out" / "other.zip"
    _rewrite(package, other, manifest={**manifest, "case_uid": "some-other-case"})
    assert not case_export.verify(other)["intact"]
    later = tmp_path / "out" / "later.zip"
    _rewrite(package, later, manifest={**manifest, "generation": 999})
    assert not case_export.verify(later)["intact"]


def test_a_member_name_never_becomes_a_path_outside_the_check(case, tmp_path):
    package, manifest = _package(case, tmp_path)
    evil = tmp_path / "out" / "evil.zip"
    _rewrite(package, evil, manifest={**manifest, "files": {**manifest["files"], "D:evil": {"sha256": "0", "size": 4}}},
             add=(("D:evil", b"evil"),))
    found = case_export.verify(evil)
    assert not found["intact"]


def test_a_sealed_report_renders_from_its_snapshot_and_lists_unchecked_negative_claims(case):
    key = key_of(case)
    with viewer_an(case) as an:
        report.save_section(an, "kisa", "4_detail", "공격자의 흔적이 없다", origin="human", author="human")
    with viewer_an(case) as an, reader(case) as ev:
        seen = decide.report_review(ev, an)
        assert [c["section"] for c in seen["checklist"]] == ["4_detail"]
        _approval, sha = decide.seal_report(ev, an, key, seen["view_digest"])
        body = report.snapshot(an, sha)
    report.template.cache_clear()
    original = report.TEMPLATES
    try:
        report.TEMPLATES = Path("no such folder")
        assert body["template"]["name"] in report.render_html(body)   # no template file needed
    finally:
        report.TEMPLATES = original
        report.template.cache_clear()


# --- viewer -------------------------------------------------------------------------------------

@pytest.fixture
def running(case):
    server = viewer.serve(case.dir, kdf_params=FAST)
    yield case, server.server_address[1]
    server.shutdown()
    server.server_close()


def call(port, method, path, body=None, token=None, match=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    headers = {"Host": f"127.0.0.1:{port}"}
    if method != "GET":
        headers["Origin"] = f"http://127.0.0.1:{port}"
    if token:
        headers["X-CS-Unlock"] = token
    if match:
        headers["If-Match"] = f'"{match}"'
    conn.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=headers)
    reply = conn.getresponse()
    data = reply.read()
    conn.close()
    kind = reply.getheader("Content-Type", "")
    return reply.status, (json.loads(data) if data and kind.startswith("application/json") else data), reply


def test_a_grant_does_not_go_through_the_session_alone(running):
    case, port = running
    token = call(port, "POST", "/api/setup", {"passphrase": PASS})[1]["token"]
    target, proposal = decide.mapping_proposal("a", "b")
    from urllib.parse import quote
    seen = call(port, "GET", f"/api/review/reinterpretation/{quote(target)}?decisions=authorize"
                f"&proposal={quote(json.dumps(proposal))}")[1]["reviews"]["authorize"]
    ask = {"target_kind": "reinterpretation", "target_id": target, "decision": "authorize", "proposal": proposal,
           "note": "같은 사람"}
    status, body, _ = call(port, "POST", "/api/approvals", ask, token, seen["view_digest"])
    assert (status, body["code"]) == (401, "E_REAUTH_REQUIRED")
    status, body, _ = call(port, "POST", "/api/approvals/grant", {**ask, "passphrase": PASS}, token,
                           seen["view_digest"])
    assert status == 200 and body["approval"]["decision"] == "authorize"
    assert seen["target_body"] == proposal


def test_every_choice_of_a_judgment_comes_from_one_read_and_the_stix_file_is_a_download(running):
    case, port = running
    with closing(connect.open_analysis(case.dir, "mcp")) as an:
        hyp = reasoning.open_hypothesis(an, "가설", "AI가 쓴 주장")
    found = call(port, "GET", f"/api/review/hypothesis/{hyp}?decisions=accept,reject")[1]["reviews"]
    assert set(found) == {"accept", "reject"} and found["accept"]["target_body"]["statement"] == "AI가 쓴 주장"
    assert found["accept"]["view_digest"] != found["reject"]["view_digest"]
    status, data, reply = call(port, "GET", "/api/export/stix")
    assert status == 200 and "attachment" in reply.getheader("Content-Disposition")
    assert b"untrusted_evidence" not in data
    mission = call(port, "GET", "/api/mission")[1]
    assert {"total", "ai_total", "ai_zero"} <= set(mission)
