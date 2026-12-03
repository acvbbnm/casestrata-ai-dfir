"""Phase D gates (design spec 16): the five counterexamples of the 67/100 audit (the Evidence Atlas file
test_p0_hardening.py) on the core, and a case package that checks itself.

P0-1  a person's judgment is not changed by a later AI write; a person's report section is not
         replaced by a later AI draft; the AI cannot make an allowlist entry count.
P0-2  sources that could not be read are in the ledger and in the report; a source not fully
         read blocks a false ``absent``; a causal link needs its reason; a queued job can be stopped.
P0-3  the case package is one consistent copy that verifies; analyses say how far they scanned.
"""
from __future__ import annotations

import io
import zipfile
from contextlib import closing

import pytest

from casestrata.core import (board, case_export, connect, control, decide, digest, expect, reasoning, report, seal)
from casestrata.core.accessor import roots
from casestrata.core.analysis import anomaly
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest.engine import Engine
from casestrata.core.store import casedir
from casestrata.core.store import query as store_query
import net_build as nb
from query_case import SECOND, T0, Case, approve_roots, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"
HOUR = 3600 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def viewer(case):
    return closing(connect.open_analysis(case.dir, "viewer"))


def key_of(case):
    with viewer(case) as an, connect.immediate(an):
        return seal.create_key(an, PASS, params=FAST)


def judge(case, key, kind, uid, decision, **kw):
    with viewer(case) as an, reader(case) as ev:
        seen = digest.review(ev, an, kind, uid, decision, proposal=kw.get("proposal"))["view_digest"]
        return decide.approve(ev, an, key, target_kind=kind, target_id=uid, decision=decision, view_digest=seen, **kw)


# --- P0-1 -------------------------------------------------------------------------------------

def test_p0_1_a_judgment_goes_stale_when_the_ai_changes_what_was_judged(case):
    case.stream([rec("1", at=T0)])
    key = key_of(case)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        cite = store_query.select_events(ev).rows[0]["cite"]
        hyp = reasoning.open_hypothesis(ai, "침입", "VPN으로 들어왔다")
        reasoning.cite(ai, ev, "hypothesis", hyp, cite, "supports")
    judge(case, key, "hypothesis", hyp, "accept")
    with closing(connect.open_analysis(case.dir, "mcp")) as ai:
        reasoning.update_hypothesis(ai, hyp, status="refuted", reason="AI가 뒤집음")   # a proposal, not a judgment
    with viewer(case) as an, reader(case) as ev:
        state = digest.state_of(ev, an, "hypothesis", hyp)
        tree = reasoning.tree(an)
    assert state["decision"] == "accept" and state["stale"] is True   # the person must look again
    assert tree[0]["proposed_status"] == "refuted"                     # what the AI says stays a proposal
    with closing(connect.open_analysis(case.dir, "mcp")) as ai, pytest.raises(Exception):
        ai.execute("INSERT INTO inv_reviews (approval_uid, target_kind, target_id, verdict, created_at) "
                   "VALUES ('apr_x', 'hypothesis', ?, 'accept', 'now')", (hyp,))


def test_p0_1_a_persons_section_stays_the_body_and_the_ai_cannot_make_an_allowlist_count(case):
    key = key_of(case)
    with viewer(case) as an:
        report.save_section(an, "kisa", "5_conclusion", "사람이 쓴 결론", origin="human", author="human")
    with closing(connect.open_analysis(case.dir, "mcp")) as ai:
        report.save_section(ai, "kisa", "5_conclusion", "AI가 덧쓴 결론", origin="ai", author="ai")
    with viewer(case) as an, reader(case) as ev:
        found = {s["id"]: s for s in report.sections(an)}["5_conclusion"]
        body = report.build(ev, an)
    assert found["active"]["body"] == "사람이 쓴 결론" and found["pending_ai"]["body"] == "AI가 덧쓴 결론"
    assert {s["id"]: s["body"] for s in body["sections"]}["5_conclusion"] == "사람이 쓴 결론"

    hyp_approval = None
    with viewer(case) as an:
        uid = reasoning.open_hypothesis(an, "가설", "문장", origin="human")
    hyp_approval = judge(case, key, "hypothesis", uid, "accept")
    with closing(connect.open_analysis(case.dir, "mcp")) as ai, connect.immediate(ai):
        # an approval of something else, borrowed: the foreign key holds, the entry still does not count
        ai.execute("INSERT INTO case_memory (entry_type, key_text, value_json, origin, approval_uid, created_at) "
                   "VALUES ('allowlist', 'process:evil.exe', '{}', 'ai', ?, 'now')", (hyp_approval.approval_uid,))
    with viewer(case) as an:
        assert reasoning.approved_allowlist(an) == []


# --- P0-2 -------------------------------------------------------------------------------------

def test_p0_2_sources_that_could_not_be_read_are_in_the_ledger_and_the_report(tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "disk.bin").write_bytes(bytes(range(256)))                       # no parser
    (folder / "cut.pcap").write_bytes(nb.pcap(nb.session())[:-10])              # cut inside a packet
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as bundle:
        bundle.writestr("../escape.log", "out of the archive\n")               # Zip Slip
        bundle.writestr("ok.log", "sshd accepted\n")
    (folder / "bundle.zip").write_bytes(data.getvalue())
    case_dir = tmp_path / "case"
    casedir.create(case_dir, "case-gate")
    with closing(connect.open_evidence(case_dir, "engine")) as ev:
        root = roots.register_root(ev, case_dir, folder, "kape", source_class="collection", approval_uid="apr_1")
    with closing(connect.open_control(case_dir)) as ctl:
        control.request(ctl, "ingest", {"root_id": root.root_id}, requested_by="human")
    assert Engine(case_dir, workers=2).run(once=True)
    with closing(connect.open_evidence(case_dir, "viewer")) as ev, \
            closing(connect.open_analysis(case_dir, "viewer")) as an:
        states = dict(ev.execute("SELECT lineage, state FROM streams").fetchall())
        locked = report.locked_section(ev, an)
    assert states["root:kape/disk.bin"] in ("unsupported", "parser_missing")
    assert states["root:kape/cut.pcap"] == "partial"
    # CaseStrata never turns a member name into a disk path (design spec 5.2): "../" stays text in the lineage
    assert "root:kape/bundle.zip!../escape.log" in states
    assert not (tmp_path / "escape.log").exists() and not (case_dir / "escape.log").exists()
    listed = {s["lineage"]: s["state"] for s in locked["incomplete_sources"]}
    assert listed["root:kape/disk.bin"] == states["root:kape/disk.bin"] and listed["root:kape/cut.pcap"] == "partial"
    assert "root:kape/bundle.zip!ok.log" not in listed
    assert "미완 출처" in report.render_markdown({"template": {"id": "kisa"}, "generation": 1, "renderer": "t",
                                                "chain_head": {"seq": 0, "mac": "0"}, "sections": [],
                                                "locked": locked, "impact": [], "citations": []})


def test_p0_2_a_source_not_fully_read_blocks_absent_and_a_link_needs_its_reason(case):
    case.stream([rec("1", at=T0, columns={"event_code": "4688", "outcome": "success"}, lane="process")], lost=3)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        hyp = reasoning.open_hypothesis(ai, "로그온 없음", "원격 로그온이 없었다")
        exp = reasoning.add_expectation(ai, hyp, "4624 없음", "expect_absent", template_id="win_logon_success",
                                        params={"host": "ws01", "from_us": T0 - HOUR, "to_us": T0 + HOUR})
        verdict = expect.check_expected(ev, ai, exp)
        chain = board.chain(ai, "사슬")
        cite = store_query.select_events(ev).rows[0]["cite"]
        a = board.add_step(ai, ev, chain, cite, "하나")
        b = board.add_step(ai, ev, chain, cite, "둘")
        with pytest.raises(CaseStrataError) as empty:
            board.link(ai, chain, a, b, "temporal_hypothesis", "  ")
    assert verdict.verdict.result == "unverifiable" and verdict.verdict.reasons
    assert empty.value.code == "E_INVALID_PARAMS"
    with closing(connect.open_control(case.dir)) as ctl:
        queued = control.request(ctl, "ingest", {"root_id": 1}, requested_by="human")
        assert control.cancel(ctl, queued.job_uid).state == "cancelled"


# --- P0-3 -------------------------------------------------------------------------------------

def test_p0_3_the_case_package_verifies_and_a_changed_copy_does_not(case, tmp_path):
    case.stream([rec(str(i), at=T0 + i * SECOND) for i in range(3)])
    key = key_of(case)
    approve_roots(case, key)       # the root's approval is in the chain, as in a case a person made
    with viewer(case) as an:
        uid = reasoning.open_hypothesis(an, "가설", "문장", origin="human")
    judge(case, key, "hypothesis", uid, "needs_more")
    package = tmp_path / "out" / "case.zip"
    package.parent.mkdir()
    manifest = case_export.export(case.dir, package)
    assert manifest["chain_head"]["seq"] == 2 and set(manifest["files"]) == {"evidence.sqlite", "analysis.sqlite",
                                                                              "control.sqlite"}
    good = case_export.verify(package, expected_head=manifest["chain_head"]["mac"])
    assert good["intact"] and good["chain_head"] == manifest["chain_head"]
    with pytest.raises(CaseStrataError) as inside:
        case_export.export(case.dir, case.dir / "again.zip")
    assert inside.value.code == "E_OUTPUT_UNDER_INPUT"

    changed = tmp_path / "out" / "changed.zip"
    with zipfile.ZipFile(package) as src, zipfile.ZipFile(changed, "w") as dst:
        for item in src.infolist():
            data = src.read(item)
            dst.writestr(item, data[:-1] + bytes([data[-1] ^ 1]) if item.filename == "analysis.sqlite" else data)
    assert not case_export.verify(changed)["intact"]
    assert not case_export.verify(package, expected_head="00" * 32)["intact"]


def test_an_export_to_a_folder_that_is_not_there_is_an_error_line_not_a_traceback(case, tmp_path, capsys):
    from casestrata.core import cli
    case.stream([rec("0", at=T0)])
    missing = tmp_path / "nowhere" / "case.zip"
    with pytest.raises(CaseStrataError) as caught:
        case_export.export(case.dir, missing)
    assert caught.value.code == "E_NOT_FOUND" and caught.value.detail["path"] == str(missing.parent)
    assert cli.main(["export", str(case.dir), str(missing)]) == 1
    err = capsys.readouterr().err
    assert err.startswith("E_NOT_FOUND: ") and "Traceback" not in err and not missing.parent.exists()


def test_p0_3_an_analysis_says_how_far_it_scanned(case):
    case.stream([rec(str(i), at=T0 + i * SECOND) for i in range(5)])
    with reader(case) as ev:
        found = anomaly.detect(ev)
    assert found.scan.rows_total >= found.scan.rows_considered and found.scan.stopped_by in (
        "end", "time_budget", "row_budget", "cancelled")
    assert found.completeness in ("complete", "incomplete", "unknown")


# --- the AI layer of the accuracy bench (17.3): reported, no pass mark ---------------------------

def test_the_ai_layer_is_scored_against_an_answer_key(case):
    import json as _json

    from casestrata.core import accuracy_ai
    from casestrata.core.mcp_server import Server

    case.stream([rec("1", at=T0, columns={"event_code": "4624", "outcome": "success", "target_account": "kim"}),
                 rec("2", at=T0 + 60 * SECOND, columns={"event_code": "4688", "outcome": "success",
                                                         "actor_account": "kim"}, lane="process")])
    key = {"facts": [{"id": "logon", "host": "ws01", "entity": "kim", "action": "4624", "at_us": T0, "tolerance_s": 30},
                     {"id": "exfil", "host": "ws01", "entity": "kim", "action": "5156", "at_us": T0}]}

    def call(server, name, **arguments):
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": arguments}})
        return _json.loads(reply["result"]["content"][0]["text"])

    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                       "params": {"clientInfo": {"name": "model-x", "version": "1"}}})
        rows = call(server, "query_events", limit=10)["rows"]
        logon = next(r["cite"] for r in rows if r.get("event_code") == "4624")
        hyp = call(server, "open_hypothesis", title="로그온", statement="kim이 로그온했다")["hypothesis_uid"]
        call(server, "cite", target_kind="hypothesis", target_id=hyp, cite=logon, stance="supports")
        call(server, "cite", target_kind="hypothesis", target_id=hyp, cite="ev:" + "0" * 32, stance="supports")
        call(server, "open_hypothesis", title="유출", statement="근거 없이 쓴 주장")
    score = accuracy_ai.score_run(case.dir, key)
    assert score.model == "model-x 1" and score.facts_found == ("logon",)
    assert score.key_fact_recall == 0.5 and score.rejected_citation_rate == 0.5
    assert score.citation_fit == 1.0 and score.unsupported_claim_rate == 0.5
    summary = accuracy_ai.summarize([score, score])
    assert summary["key_fact_recall"] == {"mean": 0.5, "variance": 0.0, "measured_runs": 2} and "pass" not in summary
