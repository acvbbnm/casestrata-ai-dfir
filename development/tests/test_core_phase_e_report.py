"""The seal fixes the investigation record, and the skeleton goes out as DOCX and CSV (Phase E, E10a/E10b)."""
import http.client
import io
import json
import zipfile
from contextlib import closing

import pytest

from casestrata.core import connect, decide, digest, docx, report, seal, viewer
from query_case import reader
from test_core_map import FAST, PASS, case, session  # noqa: F401  (the fixture and the simulated AI)


def adopt(case, key, kind, uid):
    with closing(connect.open_analysis(case.dir, "viewer")) as an, reader(case) as ev:
        seen = digest.review(ev, an, kind, uid, "adopt")["view_digest"]
        return decide.approve(ev, an, key, target_kind=kind, target_id=uid, decision="adopt", view_digest=seen)


def sealed(case):
    made = session(case)
    with closing(connect.open_analysis(case.dir, "viewer")) as an, connect.immediate(an):
        key = seal.create_key(an, PASS, params=FAST)
    steps = [adopt(case, key, "chain_step", s) for s in made["steps"]]
    adopt(case, key, "actor", made["actor"])
    with closing(connect.open_analysis(case.dir, "viewer")) as an, reader(case) as ev:
        seen = decide.report_review(ev, an)
        approval, sha = decide.seal_report(ev, an, key, seen["view_digest"])
    return made, key, steps, approval, sha


def test_the_seal_holds_the_adopted_record_and_a_revoked_adoption_makes_it_stale(case):
    made, key, steps, approval, sha = sealed(case)
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        body = report.snapshot(an, sha)
    record = body["record"]
    assert {p["id"] for p in record["points"]} == {made["vpn"], made["rdp"], made["priv"]}
    assert [b["actor"] for b in record["bands"]] == [made["actor"]]
    assert [s["stage"] for s in record["bands"][0]["stages"]] == ["initial_access", "lateral_movement",
                                                                  "privilege_escalation"]
    assert all(e["stream"] for e in record["evidence"])
    with closing(connect.open_analysis(case.dir, "viewer")) as an, reader(case) as ev:
        assert digest.state_of(ev, an, "report", "kisa")["stale"] is False
        seen = digest.review(ev, an, "chain_step", made["steps"][0], "revoke",
                             proposal={"revokes": steps[0].approval_uid})["view_digest"]
        decide.approve(ev, an, key, target_kind="chain_step", target_id=made["steps"][0], decision="revoke",
                       view_digest=seen, note="다시 보니 아니다", proposal={"revokes": steps[0].approval_uid})
        assert digest.state_of(ev, an, "report", "kisa")["stale"] is True


def test_the_docx_and_csv_come_from_the_snapshot_with_its_seal_on_them(case):
    made, key, steps, approval, sha = sealed(case)
    server = viewer.serve(case.dir, kdf_params=FAST)
    port = server.server_address[1]
    try:
        def get(path):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
            reply = conn.getresponse()
            data = reply.read()
            conn.close()
            return reply, data
        reply, data = get(f"/api/report/snapshot/{sha}?format=docx")
        assert reply.status == 200 and "attachment" in reply.getheader("Content-Disposition")
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            assert {"[Content_Types].xml", "_rels/.rels", "word/document.xml"} <= set(z.namelist())
            document = z.read("word/document.xml").decode()
        assert f"봉인 번호 {approval.seq}" in document and sha in document and "권한 상승" in document
        reply, data = get(f"/api/report/snapshot/{sha}?format=timeline.csv")
        text = data.decode("utf-8-sig")
        assert text.splitlines()[0] == f"# snapshot_sha256,{sha}" and made["priv"] in text
    finally:
        server.shutdown()
        server.server_close()


def test_the_timeline_csv_names_an_attacker_no_one_adopted_as_the_docx_does():
    record = {"actors": [{"actor_uid": "act_a", "name": "VPN 공격자", "members": ["ev:1"]}],
              "points": [{"id": "ev:1", "label": "VPN", "actors": ["act_a"]},
                         {"id": "ev:2", "label": "RDP", "actors": ["act_b", "act_c"]}],
              "evidence": [{"cite": "ev:1", "ts_us": 1, "host": "h", "stream": "st:1"},
                           {"cite": "ev:2", "ts_us": 2, "host": "h", "stream": "st:1"}]}
    out = viewer.App._snapshot_csv(None, {"record": record}, "ab" * 32, "timeline.csv").data.decode("utf-8-sig")
    rows = out.splitlines()
    assert rows[2].split(",")[4] == "VPN 공격자"
    # two attackers no one adopted are one unnamed attacker, never an internal ID
    assert rows[3].split(",")[4] == docx.UNNAMED_ACTOR and "act_" not in out


def test_a_string_from_the_evidence_stays_text_in_the_docx():
    out = docx.report({"template": {"name": "보고서"}, "sections": [{"title": "<w:p>", "body": "a</w:t><w:b/>\x01"}],
                       "impact": [], "record": {}}, {"seq": 1, "approval_uid": "apr_x", "sha256": "00"})
    with zipfile.ZipFile(io.BytesIO(out)) as z:
        document = z.read("word/document.xml").decode()
    assert "&lt;w:p&gt;" in document and "a&lt;/w:t&gt;&lt;w:b/&gt;" in document and "\x01" not in document
    import xml.dom.minidom
    xml.dom.minidom.parseString(document)   # well formed


def test_a_report_sealed_before_the_record_was_part_of_the_seal_is_not_called_stale(case):
    made, key, steps, approval, sha = sealed(case)
    with closing(connect.open_analysis(case.dir, "viewer")) as an, reader(case) as ev:
        cur = an.execute("select target_kind, target_id, decision, digest_input, sealed_digest from approvals "
                         "where approval_uid = ?", (approval.approval_uid,))
        row = dict(zip([d[0] for d in cur.description], cur.fetchone()))
        sealed_input = json.loads(row["digest_input"])
        assert "record" in sealed_input["checks"][0]
        seen = digest.review(ev, an, "chain_step", made["steps"][0], "revoke",
                             proposal={"revokes": steps[0].approval_uid})["view_digest"]
        decide.approve(ev, an, key, target_kind="chain_step", target_id=made["steps"][0], decision="revoke",
                       view_digest=seen, note="다시 본다", proposal={"revokes": steps[0].approval_uid})
        assert digest.is_stale(ev, an, row)
        # the same seal as an older version wrote it: the snapshot only, with no record in its checks
        old = {**row, "digest_input": json.dumps({**sealed_input, "checks": [{"report": "0" * 64}]})}
        assert not digest.is_stale(ev, an, old)
