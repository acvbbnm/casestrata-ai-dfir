"""The shared screen comes up with the AI, and an AI's evidence folder takes one confirmation (Phase E, E7)."""
import json
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, control, decide, digest, launch, seal, viewer
from casestrata.core.ingest.engine import Engine
from casestrata.core.mcp_server import Server
from casestrata.core.store import casedir

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return folder


@pytest.fixture
def evidence(tmp_path) -> Path:
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "auth.log").write_bytes(b"sshd accepted kim\nsshd failed root\n")
    return folder


def call(server, tool, **arguments):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": tool, "arguments": arguments}})
    return json.loads(reply["result"]["content"][0]["text"]), reply["result"]["isError"]


def test_an_ai_proposal_takes_one_signature_to_register_and_read_the_folder(case, evidence):
    with closing(Server(case)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        body, error = call(server, "propose_evidence_root", path=str(evidence), label="kape",
                           note="FS01에서 KAPE로 수집", because="비어 있던 횡이동 구간")
    assert not error and body["state"] == "awaiting_human"
    with closing(connect.open_analysis(case, "viewer")) as an, connect.immediate(an):
        key = seal.create_key(an, PASS, params=FAST)
    with closing(connect.open_control(case)) as ctl, closing(connect.open_evidence(case, "viewer")) as ev, \
            closing(connect.open_analysis(case, "viewer")) as an:
        job = control.get(ctl, body["job_uid"])
        seen = digest.review(ev, an, decide.job_kind(job), job.job_uid, "authorize",
                             proposal=decide.job_proposal(job))["view_digest"]
        decide.grant_job(ctl, ev, an, key, job.job_uid, "authorize", seen)
    assert Engine(case, workers=1).run(once=True)
    with closing(connect.open_control(case)) as ctl:
        jobs = {j.type: j for j in control.list_jobs(ctl)}
    assert jobs["register_root"].state == "finished" and jobs["ingest"].state == "finished"
    assert jobs["ingest"].approval_uid == jobs["register_root"].approval_uid
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        assert ev.execute("select count(*) from events").fetchone()[0] == 2
        found = digest.verify_seals(ev, an, seal.keyring(an, PASS))
    assert found["unapproved"] == []


def test_a_person_can_turn_an_ai_folder_down_and_nothing_is_registered(case, evidence):
    with closing(Server(case)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        body, _ = call(server, "propose_evidence_root", path=str(evidence), label="kape")
    with closing(connect.open_analysis(case, "viewer")) as an, connect.immediate(an):
        key = seal.create_key(an, PASS, params=FAST)
    with closing(connect.open_control(case)) as ctl, closing(connect.open_evidence(case, "viewer")) as ev,             closing(connect.open_analysis(case, "viewer")) as an:
        job = control.get(ctl, body["job_uid"])
        seen = digest.review(ev, an, decide.job_kind(job), job.job_uid, "reject",
                             proposal=decide.job_proposal(job))["view_digest"]
        assert decide.grant_job(ctl, ev, an, key, job.job_uid, "reject", seen,
                                note="수집 범위가 아님").state == "cancelled"
    Engine(case, workers=1).run(once=True)
    with closing(connect.open_evidence(case, "viewer")) as ev:
        assert ev.execute("select count(*) from evidence_roots").fetchone()[0] == 0


def test_a_proposal_that_overlaps_the_case_or_does_not_exist_is_refused_before_anyone_signs(case, tmp_path):
    with closing(Server(case)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        body, error = call(server, "propose_evidence_root", path=str(case), label="self")
        assert error and body["code"] == "E_OUTPUT_UNDER_INPUT"
        for path in ("\\\\attacker\\share\\kape", "//attacker/share", "\\\\?\\UNC\\attacker\\share", "relative\\kape",
                     "C:\\ev\x00"):
            body, error = call(server, "propose_evidence_root", path=path, label="x")
            assert error and body["code"] == "E_INVALID_PARAMS", path
    with closing(connect.open_control(case)) as ctl:
        assert control.list_jobs(ctl) == []


def test_a_proposal_is_judged_by_its_text_and_the_folder_is_looked_at_only_after_the_signature(case, tmp_path,
                                                                                               monkeypatch):
    import os
    touched = []
    for name in ("stat", "lstat", "scandir", "listdir"):   # Path.exists and friends come down to these
        real = getattr(os, name)
        monkeypatch.setattr(os, name, lambda p, *a, _real=real, **k: (touched.append(str(p)), _real(p, *a, **k))[1])
    missing = tmp_path / "nowhere"
    with closing(Server(case)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        touched.clear()
        body, error = call(server, "propose_evidence_root", path=str(missing), label="x")
    assert not error and body["state"] == "awaiting_human"
    assert not [p for p in touched if "nowhere" in p]    # nothing was opened before a person signed
    monkeypatch.undo()
    with closing(connect.open_analysis(case, "viewer")) as an, connect.immediate(an):
        key = seal.create_key(an, PASS, params=FAST)
    with closing(connect.open_control(case)) as ctl, closing(connect.open_evidence(case, "viewer")) as ev, \
            closing(connect.open_analysis(case, "viewer")) as an:
        job = control.get(ctl, body["job_uid"])
        seen = digest.review(ev, an, decide.job_kind(job), job.job_uid, "authorize",
                             proposal=decide.job_proposal(job))["view_digest"]
        decide.grant_job(ctl, ev, an, key, job.job_uid, "authorize", seen)
    Engine(case, workers=1).run(once=True)
    with closing(connect.open_control(case)) as ctl:
        assert control.get(ctl, body["job_uid"]).error_code == "E_NOT_FOUND"


def test_a_running_viewer_is_found_and_reused_and_the_mcp_process_has_no_key(case, monkeypatch):
    assert launch.running(case) is None
    server = viewer.serve(case, kdf_params=FAST)
    try:
        launch.write_state(case, server.server_address[1])
        url = launch.running(case)
        assert url == f"http://127.0.0.1:{server.server_address[1]}/"
        started = []
        monkeypatch.setattr(launch.subprocess, "Popen", lambda *a, **k: started.append(a))
        assert launch.ensure(case, browser=False) == url and started == []
        with closing(Server(case)) as mcp:
            mcp.viewer_url = url
            reply = mcp.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
            assert url in reply["result"]["instructions"]
            assert not any(isinstance(v, seal.Key) for v in vars(mcp).values())
        launch.clear_state(case)
        assert launch.running(case) is None
    finally:
        server.shutdown()
        server.server_close()


def test_a_state_file_left_behind_never_leads_to_another_cases_viewer(case, tmp_path):
    other = tmp_path / "other"
    casedir.create(other, "case-0002")
    server = viewer.serve(other, kdf_params=FAST)   # another case's viewer now has the port
    try:
        port = server.server_address[1]
        launch.write_state(case, port)               # as if this case's viewer had died without cleaning up
        assert launch.running(case) is None
        launch.write_state(other, port)
        assert launch.running(other) == f"http://127.0.0.1:{port}/"
        state = json.loads((other / launch.STATE).read_text(encoding="utf-8"))
        (other / launch.STATE).write_text(json.dumps({**state, "pid": state["pid"] + 1}), encoding="utf-8")
        assert launch.running(other) is None         # the same case, but not the process that wrote it
    finally:
        server.shutdown()
        server.server_close()
