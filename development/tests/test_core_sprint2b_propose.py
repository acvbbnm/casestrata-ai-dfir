"""The blind spots said with how they can be answered, and a tool run the AI proposes (Sprint 2B Pillar 1).

A collection request is A (an adapter can be run here on a stream the case holds: the line names it and the streams),
B (more can be taken out of what is here) or C (collect again, ask someone else). The AI proposes a run with an
adapter's name, a stream's key and a reason, and nothing else: no program, argument, rules path or setting. The run
waits for a person, is one job however often it is proposed, and runs once a person approves it."""
from __future__ import annotations

import json
import sys
from contextlib import closing
from pathlib import Path

import pytest

import net_build as nb
from casestrata.core import connect, control, decide, digest, expect, ids, policy, seal
from casestrata.core.ingest import tools
from casestrata.core.ingest.engine import Engine
from casestrata.core.mcp_server import Server
from test_core_engine import PASSPHRASE, case, query  # noqa: F401  (case is a fixture)

HERE = Path(__file__).parent
MEMORY = b"\x00" * 4096 + b"evil.exe" + b"\x00" * 4096


def run(case) -> bool:
    return Engine(case, workers=2).run(once=True)


def call(server, name, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}})
    return json.loads(reply["result"]["content"][0]["text"]), reply["result"]["isError"]


@pytest.fixture
def evidence(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "host.mem").write_bytes(MEMORY)
    (folder / "c.pcap").write_bytes(nb.pcap(nb.session()))
    (folder / "notes.txt").write_text("hello\n", encoding="utf-8")
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "register_root", {"path": str(folder), "label": "kape", "source_class": "collection"},
                        requested_by="human", approval_uid="apr_1")
    assert run(case)
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
    assert run(case)
    return folder


def cite_of(case, name: str) -> str:
    (uid,), = query(case, "SELECT stream_uid FROM streams WHERE lineage LIKE ? AND origin = 'original'", "%/" + name)
    return ids.format_cite("st", bytes(uid))


def requests(case) -> list[expect.CollectionRequest]:
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        return list(expect.collection_requests(ev, an).items)


# --- A / B / C -------------------------------------------------------------------------------------------------

def test_every_reason_has_a_way_it_is_answered():
    assert set(expect.RESOLUTION) == set(policy.REASONS)
    assert set(expect.RESOLUTION.values()) <= {expect.EXTRACT, expect.HANDOFF}     # A is never by the code alone


def test_a_memory_image_and_a_capture_are_answered_here_with_the_streams_named(case, evidence):
    lines = {r.code: r for r in requests(case)}
    memory = lines["memory_not_analyzed"]
    assert (memory.resolution_class, memory.suggested_tools) == ("A_local_cli", ("vol3",))
    assert memory.target_streams == (cite_of(case, "host.mem"),)
    capture = lines["pcap_payload_not_read"]
    # Sprint 3: the files it carried as well (tshark_objects, the same program)
    assert (capture.resolution_class, capture.suggested_tools) == ("A_local_cli", ("tshark", "tshark_objects"))
    assert capture.target_streams == (cite_of(case, "c.pcap"),) and capture.action == "tool"


def test_a_line_no_stream_here_answers_is_b_or_c_by_its_code(case, tmp_path):
    # a memory image inside a ZIP: no adapter runs on a member of an archive yet, so it is more to take out (B)
    import zipfile
    folder = tmp_path / "zipped"
    folder.mkdir()
    with zipfile.ZipFile(folder / "collection.zip", "w") as made:
        made.writestr("host.mem", MEMORY)
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "register_root", {"path": str(folder), "label": "zipped", "source_class": "collection"},
                        requested_by="human", approval_uid="apr_1")
    assert run(case)
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
    assert run(case)
    lines = {r.code: r for r in requests(case)}
    memory = lines["memory_not_analyzed"]
    assert (memory.resolution_class, memory.suggested_tools, memory.target_streams) == ("B_additional_extract", (), ())
    assert all(r.resolution_class == "C_external_handoff" for r in lines.values()
               if r.code in ("not_collected", "log_gap", "locked_archive", "lvm_not_read"))


def test_a_capture_tshark_read_is_no_longer_asked_about(case, evidence, tmp_path, monkeypatch, capsys):
    from casestrata.core import cli
    seen = tmp_path / "tshark_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_TSHARK", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_TSHARK_ARGS",
                       json.dumps(["-I", str(HERE / "fake_tshark.py"), str(seen), "{input}"]))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    assert cli.main(["tool", str(case), "tshark", cite_of(case, "c.pcap")]) == 0
    capsys.readouterr()
    assert run(case)
    # Sprint 3: what was said in it is read; the files it carried are still to be cut out (tshark_objects)
    capture = next(r for r in requests(case) if r.code == "pcap_payload_not_read")
    assert capture.suggested_tools == ("tshark_objects",)


# --- propose_tool_run --------------------------------------------------------------------------------------------

def test_a_proposal_waits_for_a_person_and_is_one_job_however_often_it_is_made(case, evidence):
    with closing(Server(case)) as server:
        body, error = call(server, "propose_tool_run", tool="vol3", stream_uid=cite_of(case, "host.mem"),
                           reason="메모리 이미지가 분석되지 않았다", because="사각지대 선확인")
        assert not error and body["state"] == "awaiting_human" and body["already_pending"] is False
        again, error = call(server, "propose_tool_run", tool="vol3", stream_uid=cite_of(case, "host.mem")[3:],
                            reason="다시 제안")
        assert not error and again["already_pending"] is True and again["job_uid"] == body["job_uid"]
        other, _ = call(server, "propose_tool_run", tool="yara", stream_uid=cite_of(case, "host.mem"), reason="규칙 검사")
        assert other["already_pending"] is False and other["job_uid"] != body["job_uid"]
    with closing(connect.open_control(case)) as ctl:
        job = control.get(ctl, body["job_uid"])
    assert (job.type, job.requested_by, job.approval_uid) == ("ingest", "ai", None)
    assert job.params == {"root_id": 1, "tool": "vol3", "stream": cite_of(case, "host.mem"),
                          "reason": "메모리 이미지가 분석되지 않았다"}
    assert run(case) and query(case, "SELECT count(*) FROM external_tool_runs") == [(0,)]     # not run unapproved


@pytest.mark.parametrize(("arguments", "code"), [
    ({"tool": "powershell", "stream_uid": "{host}", "reason": "r"}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "C:\\Windows\\System32\\config\\SAM", "reason": "r"}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "\\\\attacker\\share\\x.mem", "reason": "r"}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "root:kape/host.mem", "reason": "r"}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "st:" + "00" * 32, "reason": "r"}, "E_NOT_FOUND"),
    ({"tool": "vol3", "stream_uid": "{host}", "reason": ""}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "{host}", "reason": "x" * 1001}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "{notes}", "reason": "r"}, "E_INVALID_PARAMS"),           # not a memory image
    ({"tool": "tshark", "stream_uid": "{host}", "reason": "r"}, "E_INVALID_PARAMS"),          # not a capture
    # what the AI may never give: a program, its arguments, a rules path, a setting
    ({"tool": "yara", "stream_uid": "{host}", "reason": "r", "rules": "C:\\evil.yar"}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "{host}", "reason": "r", "args": ["--plugin-dirs", "C:\\x"]}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "{host}", "reason": "r", "path": "C:\\vol.exe"}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "{host}", "reason": "r", "sandbox": "process_only"}, "E_INVALID_PARAMS"),
    ({"tool": "vol3", "stream_uid": "{host}", "reason": "r", "env": {"CASESTRATA_TOOL_VOL3": "C:\\x"}}, "E_INVALID_PARAMS"),
])
def test_what_the_ai_gives_is_an_adapter_a_key_and_a_reason_and_nothing_else(case, evidence, arguments, code):
    named = {"{host}": cite_of(case, "host.mem"), "{notes}": cite_of(case, "notes.txt")}
    arguments = {k: named.get(v, v) if isinstance(v, str) else v for k, v in arguments.items()}
    with closing(Server(case)) as server:
        body, error = call(server, "propose_tool_run", **arguments)
    assert error and body["code"] == code, body
    with closing(connect.open_control(case)) as ctl:
        assert [j for j in control.list_jobs(ctl) if j.requested_by == "ai"] == []


def test_a_person_approves_the_proposal_and_the_engine_runs_it(case, evidence, tmp_path, monkeypatch):
    seen = tmp_path / "vol3_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_ARGS",
                       json.dumps(["-I", str(HERE / "fake_vol3.py"), str(seen), "-q", "-r", "json", "-f", "{input}",
                                   "{plugin}"]))
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_PLUGINS", json.dumps(["windows.pslist"]))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    with closing(Server(case)) as server:
        body, _ = call(server, "propose_tool_run", tool="vol3", stream_uid=cite_of(case, "host.mem"), reason="메모리 미분석")
    with closing(connect.open_control(case)) as ctl, closing(connect.open_evidence(case, "viewer")) as ev, \
            closing(connect.open_analysis(case, "viewer")) as an:
        key = seal.open_key(an, PASSPHRASE)
        job = control.get(ctl, body["job_uid"])
        view = digest.review(ev, an, decide.job_kind(job), job.job_uid, "authorize",
                             proposal=decide.job_proposal(job))["view_digest"]
        granted = decide.grant_job(ctl, ev, an, key, job.job_uid, "authorize", view)
    assert granted.state == "queued" and granted.approval_uid
    assert run(case)
    with closing(connect.open_control(case)) as ctl:
        done = control.get(ctl, body["job_uid"])
    assert done.state == "finished", done.error_detail
    assert query(case, "SELECT tool, exit_code FROM external_tool_runs") == [("vol3", 0)]
    assert {r.code for r in requests(case)}.isdisjoint({"memory_not_analyzed"})
    # the approval signed what the person saw: the tool, the stream and the AI's reason
    with closing(connect.open_analysis(case, "viewer")) as an:
        (signed,), = an.execute("SELECT json_extract(digest_input, '$.proposal.params') FROM approvals "
                                "WHERE target_id = ?", (job.job_uid,)).fetchall()
    assert json.loads(signed)["reason"] == "메모리 미분석" and json.loads(signed)["tool"] == "vol3"


def test_the_viewer_shows_the_person_what_the_tool_run_is(case, evidence):
    from casestrata.core import viewer
    with closing(Server(case)) as server:
        body, _ = call(server, "propose_tool_run", tool="yara", stream_uid=cite_of(case, "notes.txt"), reason="의심 문자열")
    with closing(connect.open_control(case)) as ctl, closing(connect.open_evidence(case, "viewer")) as ev:
        shown = viewer._tool_proposal(ev, control.get(ctl, body["job_uid"]))
    (sha,), = query(case, "SELECT sha256 FROM streams WHERE lineage LIKE '%notes.txt'")
    assert shown["tool"] == "yara" and shown["reason"] == "의심 문자열" and shown["isolation"] == "process_only"
    assert shown["stream"]["name"] == "notes.txt" and shown["stream"]["sha256_12"] == bytes(sha).hex()[:12]
    assert shown["stream"]["lineage"].endswith("notes.txt")

