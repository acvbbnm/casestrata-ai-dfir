"""Sprint 3 adapters (decision record 006): tshark_objects (the files a capture carried), capa (what a file can do),
7z (a .7z/.rar the engine does not open) and readpst (an Outlook PST), with stand-ins for the programs.

The programs that write files (tshark --export-objects, 7z x, readpst) never hand the engine those files as evidence:
the engine describes each (size, SHA-256, kind by its first bytes, the start of a text file) or puts mbox files one
after the other, and the files go with the run. A link or a second name among them is refused, never followed; past
the limits the rest is counted and said; a program that writes too much is stopped. Every new adapter keeps what
every adapter keeps: a named program at a checked path, no shell, a copy, ``tool_output``, a row of
``external_tool_runs``, Docker's flags, and the isolation an approval signed."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

import net_build as nb
from casestrata.core import cli, connect, control, decide, digest, expect, ids, local_path, seal
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import tools
from casestrata.core.ingest.engine import Engine
from casestrata.core.mcp_server import Server
from test_core_engine import PASSPHRASE, case, query  # noqa: F401  (case is a fixture)

HERE = Path(__file__).parent
FAKE_TSHARK = HERE / "fake_tshark.py"
FAKE_7Z = HERE / "fake_7z.py"
FAKE_READPST = HERE / "fake_readpst.py"
FAKE_CAPA = HERE / "fake_capa.py"
FAKE_DOCKER = HERE / "fake_docker.py"
SEVEN = b"7z\xbc\xaf\x27\x1c\x00\x04" + os.urandom(512)
PST = b"!BDN" + b"\x00" * 4 + b"SM" + os.urandom(1024)
windows = pytest.mark.skipif(os.name != "nt", reason="the stand-ins are started through .cmd files and junctions")


def run(case) -> bool:
    return Engine(case, workers=2).run(once=True)


def job(case, job_uid) -> control.Job:
    with closing(connect.open_control(case)) as conn:
        return control.get(conn, job_uid)


def junction(link: Path, target: Path) -> None:
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


def wrapper(tmp_path: Path, fake: Path, seen: Path) -> Path:
    """A program for an adapter with several steps (no argument list of a person's): a .cmd that starts the stand-in
    with SEEN first."""
    made = tmp_path / f"{fake.stem}.cmd"
    made.write_text(f'@"{sys.executable}" -I "{fake}" "{seen}" %*\r\n', encoding="ascii")
    return made


@pytest.fixture
def evidence(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "c.pcap").write_bytes(nb.pcap(nb.session()))
    (folder / "box.7z").write_bytes(SEVEN)
    (folder / "mail.pst").write_bytes(PST)
    (folder / "notes.txt").write_bytes(b"a note\n")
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


def ask(case, tool: str, named: str, capsys) -> control.Job:
    assert cli.main(["tool", str(case), tool, named]) == 0
    job_uid = capsys.readouterr().out.strip().splitlines()[-1]
    run(case)
    return job(case, job_uid)


def events(case, artifact: str) -> list[tuple]:
    return query(case, "SELECT event_code, event_type, file_hash, file_path, attrs FROM events WHERE artifact = ? "
                       "ORDER BY event_id", artifact)


def tool_runs(case) -> list[tuple]:
    return query(case, "SELECT tool, exit_code, args_json, output_stream_id FROM external_tool_runs ORDER BY tool_run_id")


@pytest.fixture
def objects(tmp_path, monkeypatch):
    seen = tmp_path / "tshark_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_TSHARK", str(wrapper(tmp_path, FAKE_TSHARK, seen)))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    return seen


def mode(seen: Path, name: str, value: str) -> None:
    seen.with_name(name).write_text(value, encoding="utf-8")


# --- the streams each adapter is run on ------------------------------------------------------------------------

def state_of(case, name: str) -> tuple:
    found, = query(case, "SELECT state, state_reason FROM streams WHERE lineage LIKE ? AND origin = 'original'",
                   "%/" + name)
    return found


def test_the_streams_each_new_adapter_takes(case, evidence):
    assert state_of(case, "mail.pst") == ("unsupported", None)
    assert state_of(case, "box.7z") == ("blocked", "unsupported_archive")
    with closing(connect.open_evidence(case, "viewer")) as ev:
        assert tools.target(ev, tools.adapter("tshark_objects"), cite_of(case, "c.pcap"))
        assert tools.target(ev, tools.adapter("7z"), cite_of(case, "box.7z"))
        assert tools.target(ev, tools.adapter("readpst"), cite_of(case, "mail.pst"))
        assert tools.target(ev, tools.adapter("capa"), cite_of(case, "notes.txt"))
        for tool, name in (("7z", "notes.txt"), ("7z", "mail.pst"), ("readpst", "box.7z"), ("tshark_objects", "notes.txt")):
            with pytest.raises(CaseStrataError) as caught:
                tools.target(ev, tools.adapter(tool), cite_of(case, name))
            assert caught.value.detail["reason"] in (tools.NOT_TAKEN, tools.NOT_READ), (tool, name)


def test_a_capture_asks_for_both_tshark_runs_and_a_pst_and_a_7z_for_theirs(case, evidence):
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        lines = {r.code: r for r in expect.collection_requests(ev, an).items}
    capture = lines["pcap_payload_not_read"]
    assert (capture.resolution_class, capture.suggested_tools) == ("A_local_cli", ("tshark", "tshark_objects"))
    archive = lines["locked_archive"]
    assert (archive.resolution_class, archive.suggested_tools) == ("A_local_cli", ("7z",))
    assert archive.target_streams == (cite_of(case, "box.7z"),)
    pst = lines["mail_pst_not_read"]
    assert (pst.artifact, pst.action, pst.resolution_class, pst.suggested_tools, pst.target_streams) == \
        ("mail_pst", "tool", "A_local_cli", ("readpst",), (cite_of(case, "mail.pst"),))


# --- tshark_objects -----------------------------------------------------------------------------------------------

@windows
def test_the_files_a_capture_carried_are_described_and_none_is_kept(case, evidence, objects, capsys):
    done = ask(case, "tshark_objects", cite_of(case, "c.pcap"), capsys)
    assert done.state == "finished", done.error_detail
    assert done.result["tool_run"]["output"]["origin"] == "tool_output"
    got = {json.loads(attrs)["object_name"]: (code, kind, sha, json.loads(attrs))
           for code, kind, sha, _, attrs in events(case, "tshark_objects")}
    from fake_tshark import OBJECTS
    for protocol, files in OBJECTS.items():
        for name, data in files:
            code, kind, sha, attrs = got[name]
            assert (code, kind, sha, attrs["protocol"]) == ("object", "file_transfer", hashlib.sha256(data).hexdigest(),
                                                            protocol)
            assert attrs["file_size"] == len(data)
    assert got["payload.exe"][3]["item_type"] == "application/x-dosexec" and "message" not in got["payload.exe"][3]
    assert got["a.ps1"][3]["message"].startswith("IEX (New-Object")
    assert "\ufffd" in got["mail.eml"][3]["message"]               # bytes that are no UTF-8, kept as U+FFFD
    (tool, code, args, out), = tool_runs(case)
    assert (tool, code) == ("tshark_objects", 0) and out is not None
    recorded = json.loads(args)
    assert recorded["sandbox"] == "process_only" and recorded["objects"]["kept"] == 4
    assert [step[step.index("--export-objects") + 1] for step in recorded["steps"]] == \
        ["http,{outdir}/objects/http", "smb,{outdir}/objects/smb", "imf,{outdir}/objects/imf"]
    calls = json.loads(objects.read_text(encoding="utf-8"))
    assert len(calls) == 3 and not [n for c in calls for n in c["env_names"] if n.upper().startswith("CASESTRATA")]
    # nothing that was cut out of the capture is left on the PC: not an .exe, not the work folder
    assert not list((case / "spool").glob("tool-*")) and not list(case.rglob("payload.exe"))
    assert query(case, "SELECT origin, parser FROM streams WHERE origin = 'tool_output'") == \
        [("tool_output", "tshark_objects")]


@windows
def test_past_five_hundred_files_the_rest_are_counted_and_said(case, evidence, objects, capsys):
    mode(objects, "tshark_objects_mode.txt", "many")
    done = ask(case, "tshark_objects", cite_of(case, "c.pcap"), capsys)
    assert done.state == "finished", done.error_detail
    rows = events(case, "tshark_objects")
    assert sum(1 for code, *_ in rows if code == "object") == tools.OBJECTS_MAX
    limit = [json.loads(attrs) for code, kind, *_, attrs in rows if code == "limit"]
    assert limit == [{"reason": "files_max"}]
    (args,), = query(case, "SELECT args_json FROM external_tool_runs")
    assert json.loads(args)["objects"] == {"kept": 500, "refused": 0, "left": 104, "bytes": json.loads(args)["objects"]["bytes"],
                                           "limit": "files_max"}


@windows
def test_a_junction_among_the_files_is_refused_and_not_followed(case, evidence, objects, tmp_path, capsys):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"what is on the PC, not in the capture\n")
    mode(objects, "tshark_objects_mode.txt", "junction")
    done = ask(case, "tshark_objects", cite_of(case, "c.pcap"), capsys)
    assert done.state == "finished", done.error_detail
    rows = events(case, "tshark_objects")
    refused = [json.loads(attrs) for code, *_, attrs in rows if code == "refused"]
    assert refused == [{"object_name": "link", "protocol": "smb", "reason": tools.LINK}]
    assert hashlib.sha256(b"what is on the PC, not in the capture\n").hexdigest() not in {r[2] for r in rows}
    assert (outside / "secret.txt").exists()          # neither read nor removed through the junction


@windows
def test_a_second_name_of_a_file_of_the_pc_is_refused(case, evidence, objects, tmp_path, capsys):
    (tmp_path / "outside.txt").write_bytes(b"a file of the PC\n")
    mode(objects, "tshark_objects_mode.txt", "hardlink")
    done = ask(case, "tshark_objects", cite_of(case, "c.pcap"), capsys)
    assert done.state == "finished", done.error_detail
    refused = [json.loads(attrs) for code, *_, attrs in events(case, "tshark_objects") if code == "refused"]
    assert refused == [{"object_name": "hard.txt", "protocol": "http", "reason": tools.HARD_LINK}]
    assert (tmp_path / "outside.txt").read_bytes() == b"a file of the PC\n"


@windows
def test_a_program_that_writes_past_the_budget_is_stopped_and_what_it_wrote_said(tmp_path, monkeypatch, objects):
    monkeypatch.setattr(tools, "WATCH_EVERY", 0.0)
    mode(objects, "tshark_objects_mode.txt", "big")
    work = tmp_path / "work"
    work.mkdir()
    (work / "input.pcap").write_bytes(nb.pcap(nb.session()))
    ran = tools.run(tools.adapter("tshark_objects"), work / "input.pcap", work, budget=1024)
    assert ran.exit_code == tools.STOPPED and ran.output is not None
    lines = [json.loads(line) for line in ran.output.read_bytes().splitlines()]
    assert lines[-1]["kind"] == "limit" and lines[-1]["reason"] == "bytes_max"
    assert dict(ran.more)["objects"]["limit"] == "bytes_max"


@windows
def test_a_protocol_that_fails_is_said_and_the_files_of_the_others_are_kept(case, evidence, objects, capsys):
    # patch 8-1: before it, the IMF step failing left the HTTP and SMB files unwritten
    mode(objects, "tshark_objects_mode.txt", "fail")
    done = ask(case, "tshark_objects", cite_of(case, "c.pcap"), capsys)
    assert done.state == "finished", done.error_detail
    (tool, code, args, out), = tool_runs(case)
    assert (tool, code) == ("tshark_objects", 0) and out is not None
    assert json.loads(args)["failed_steps"] == [{"step": "imf", "exit_code": 2}]
    rows = events(case, "tshark_objects")
    assert sorted(json.loads(attrs)["object_name"] for c, *_, attrs in rows if c == "object") == \
        ["a.ps1", "payload.exe", "secret.docx"]
    failed, = [json.loads(attrs) for c, kind, *_, attrs in rows if c == "run_error"]
    assert (failed["protocol"], failed["reason"], failed["status"]) == ("imf", "step_failed", "2")


@windows
def test_a_run_where_every_protocol_fails_is_written_down_with_nothing_read(case, evidence, objects, capsys):
    mode(objects, "tshark_objects_mode.txt", "all_fail")
    done = ask(case, "tshark_objects", cite_of(case, "c.pcap"), capsys)
    assert done.state == "finished", done.error_detail
    (tool, code, _, out), = tool_runs(case)
    assert (tool, code, out) == ("tshark_objects", 2, None)
    assert events(case, "tshark_objects") == []


@windows
def test_a_capture_cut_into_files_is_no_longer_asked_for_them(case, evidence, objects, capsys):
    ask(case, "tshark_objects", cite_of(case, "c.pcap"), capsys)
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        capture = next(r for r in expect.collection_requests(ev, an).items if r.code == "pcap_payload_not_read")
    assert capture.suggested_tools == ("tshark",)


# --- 7z -----------------------------------------------------------------------------------------------------------

@pytest.fixture
def seven(tmp_path, monkeypatch):
    seen = tmp_path / "7z_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_7Z", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_7Z_ARGS", json.dumps(
        ["-I", str(FAKE_7Z), str(seen), "x", "-y", "-bd", "-p", "-o{outdir}/extracted", "{input}"]))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    return seen


def test_the_members_7zip_extracts_are_described_and_the_archive_stays_as_it_was(case, evidence, seven, capsys):
    done = ask(case, "7z", cite_of(case, "box.7z"), capsys)
    assert done.state == "finished", done.error_detail
    from fake_7z import MEMBERS
    got = {path: (code, kind, sha) for code, kind, sha, path, _ in events(case, "archive_manifest")}
    assert got == {name: ("object", "file_seen", hashlib.sha256(data).hexdigest()) for name, data in MEMBERS}
    assert query(case, "SELECT state, state_reason FROM streams WHERE lineage LIKE '%/box.7z' AND origin = 'original'") \
        == [("blocked", "unsupported_archive")]
    (tool, code, args, out), = tool_runs(case)
    assert (tool, code) == ("7z", 0) and json.loads(args)["members"]["kept"] == 2
    # the members are not evidence of their own: no stream is made of them
    assert query(case, "SELECT count(*) FROM streams WHERE lineage LIKE '%agent.exe'") == [(0,)]
    # the archive is still to be unpacked by a person to read its members: asked for, with no tool now
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        archive = next(r for r in expect.collection_requests(ev, an).items if r.code == "locked_archive")
    assert archive.suggested_tools == () and archive.resolution_class != "A_local_cli"


def test_a_wrong_password_is_said_with_what_was_extracted(case, evidence, seven, capsys):
    mode(seven, "7z_mode.txt", "password")
    done = ask(case, "7z", cite_of(case, "box.7z"), capsys)
    assert done.state == "finished", done.error_detail
    rows = events(case, "archive_manifest")
    error = [json.loads(attrs) for code, *_, attrs in rows if code == "run_error"]
    assert len(error) == 1 and error[0]["reason"] == "password" and error[0]["status"] == "2"
    assert "Wrong password" in error[0]["message"]
    assert [path for code, _, _, path, _ in rows if code == "object"] == ["docs/report.txt"]
    (tool, code, _, out), = tool_runs(case)
    assert (tool, code) == ("7z", 2) and out is not None          # the exit code as 7-Zip gave it


def test_an_archive_7zip_cannot_open_is_said_as_such(case, evidence, seven, capsys):
    mode(seven, "7z_mode.txt", "broken")
    done = ask(case, "7z", cite_of(case, "box.7z"), capsys)
    assert done.state == "finished", done.error_detail
    error = [json.loads(attrs) for code, *_, attrs in events(case, "archive_manifest")]
    assert len(error) == 1 and error[0]["reason"] == "error"


@windows
def test_a_junction_among_the_members_is_refused(case, evidence, seven, tmp_path, capsys):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "secret.txt").write_bytes(b"not the archive's\n")
    mode(seven, "7z_mode.txt", "junction")
    done = ask(case, "7z", cite_of(case, "box.7z"), capsys)
    assert done.state == "finished", done.error_detail
    refused = [json.loads(attrs) for code, *_, attrs in events(case, "archive_manifest") if code == "refused"]
    assert refused == [{"object_name": "docs/link", "reason": tools.LINK}]
    assert (tmp_path / "outside" / "secret.txt").exists()


# --- readpst ------------------------------------------------------------------------------------------------------

@pytest.fixture
def readpst(tmp_path, monkeypatch):
    seen = tmp_path / "readpst_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_READPST", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_READPST_ARGS", json.dumps(
        ["-I", str(FAKE_READPST), str(seen), "-q", "-D", "-o", "{outdir}/pst", "{input}"]))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    return seen


def test_the_mail_of_a_pst_is_read_as_mbox_under_the_pst(case, evidence, readpst, capsys):
    done = ask(case, "readpst", cite_of(case, "mail.pst"), capsys)
    assert done.state == "finished", done.error_detail
    assert query(case, "SELECT parser, origin FROM streams WHERE origin = 'tool_output'") == \
        [("readpst_mbox", "tool_output")]
    subjects = sorted(json.loads(attrs).get("subject") for *_, attrs in events(case, "mail"))
    assert subjects == ["invoice", "password reset", "re: invoice"]
    (args,), = query(case, "SELECT args_json FROM external_tool_runs")
    folders = {f["name"]: f for f in json.loads(args)["mailboxes"]["folders"]}
    assert folders["Contacts"] == {"name": "Contacts", "taken": False, "reason": "not_mbox",
                                   "bytes": len(b"BEGIN:VCARD\nFN:Kim\nEND:VCARD\n")}
    assert folders["Inbox"]["taken"] and folders["Deleted Items"]["taken"]
    # read now: still a PST no parser reads, but no longer one readpst is to be run on
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        pst = next(r for r in expect.collection_requests(ev, an).items if r.code == "mail_pst_not_read")
    assert (pst.suggested_tools, pst.target_streams) == ((), ())


# --- capa ---------------------------------------------------------------------------------------------------------

@pytest.fixture
def capa(tmp_path, monkeypatch):
    seen = tmp_path / "capa_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_CAPA", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_CAPA_ARGS", json.dumps(["-I", str(FAKE_CAPA), str(seen), "-j", "{input}"]))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    return seen


def test_capa_rules_that_matched_are_detections_and_library_rules_are_left_out(case, evidence, capa, capsys):
    done = ask(case, "capa", cite_of(case, "notes.txt"), capsys)
    assert done.state == "finished", done.error_detail
    rows = events(case, "capa")
    names = {json.loads(attrs)["rule_name"]: (kind, sha, json.loads(attrs)) for _, kind, sha, _, attrs in rows}
    assert set(names) == {"inject thread", "receive data"}
    kind, sha, attrs = names["inject thread"]
    assert kind == "security_alert" and sha == hashlib.sha256(b"a note\n").hexdigest()
    assert attrs["comment"] == "T1055 Process Injection" and attrs["message"].startswith("E1055 Defense Evasion")


def test_capa_that_matches_nothing_or_cannot_read_the_file(case, evidence, capa, capsys):
    mode(capa, "capa_mode.txt", "none")
    assert ask(case, "capa", cite_of(case, "notes.txt"), capsys).state == "finished"
    assert events(case, "capa") == []
    mode(capa, "capa_mode.txt", "fail")
    assert ask(case, "capa", cite_of(case, "notes.txt"), capsys).state == "finished"
    assert [(tool, code, out is None) for tool, code, _, out in tool_runs(case)] == [("capa", 0, False), ("capa", 14, True)]


# --- in a container -----------------------------------------------------------------------------------------------

@pytest.fixture
def docker(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("the stand-in Docker client is a .cmd file")

    def client(fake: Path) -> Path:
        seen = tmp_path / "docker_seen.json"
        made = tmp_path / f"docker-{fake.stem}.cmd"
        made.write_text(f'@"{sys.executable}" -I "{FAKE_DOCKER}" "{seen}" "{fake}" %*\r\n', encoding="ascii")
        monkeypatch.setenv("CASESTRATA_TOOL_DOCKER", str(made))
        monkeypatch.setenv("CASESTRATA_TOOL_SANDBOX", "docker")
        return seen
    return client


@pytest.mark.parametrize(("tool", "fake", "name", "artifact"), [
    ("tshark_objects", FAKE_TSHARK, "c.pcap", "tshark_objects"),
    ("7z", FAKE_7Z, "box.7z", "archive_manifest"),
    ("readpst", FAKE_READPST, "mail.pst", "mail"),
    ("capa", FAKE_CAPA, "notes.txt", "capa"),
])
def test_each_new_adapter_runs_in_a_container_with_no_network_and_a_read_only_copy(
        case, evidence, docker, tmp_path, monkeypatch, capsys, tool, fake, name, artifact):
    seen = docker(fake)
    monkeypatch.setenv(f"CASESTRATA_TOOL_{tool.upper()}_IMAGE", f"{tool}:1")
    done = ask(case, tool, cite_of(case, name), capsys)
    assert done.state == "finished", done.error_detail
    assert done.result["tool_run"]["sandbox"] == "container_ro_netnone"
    calls = [c for c in json.loads(seen.read_text(encoding="utf-8")) if c[0] == "run"]
    assert calls and all("--network=none" in c and "--read-only" in c and "--cap-drop=ALL" in c for c in calls)
    mounts = [m for m in json.loads((tmp_path / "docker_mounts.json").read_text(encoding="utf-8")) if m]
    assert mounts and all(m["/in"]["ro"] and not m["/out"]["ro"] for m in mounts)     # the version run has none
    assert events(case, artifact)


# --- the paths a person names, and the isolation an approval signs ------------------------------------------------

@pytest.mark.parametrize("program", ["7z", "readpst", "capa"])
def test_a_new_program_is_held_to_the_same_path_rules(program, tmp_path, monkeypatch):
    setting = f"CASESTRATA_TOOL_{program.upper()}"
    if os.name == "nt":
        junction(tmp_path / "bin", Path(sys.executable).parent)          # as C:\dev is on this PC: followed
        monkeypatch.setenv(setting, str(tmp_path / "bin" / Path(sys.executable).name))
        assert tools.executable(program) == Path(os.path.realpath(sys.executable))
        monkeypatch.setenv(setting, str(tmp_path / "bin"))                # the junction itself: refused
        with pytest.raises(CaseStrataError) as caught:
            tools.executable(program)
        assert caught.value.detail["reason"] == local_path.LINKED
        monkeypatch.setattr(local_path, "_drive_type", lambda root: local_path.DRIVE_REMOTE)
        monkeypatch.setenv(setting, sys.executable)
        with pytest.raises(CaseStrataError) as caught:
            tools.executable(program)
        assert caught.value.detail["reason"] == local_path.NETWORK
    monkeypatch.setenv(setting, "\\\\server\\share\\tool.exe")
    with pytest.raises(CaseStrataError) as caught:
        tools.executable(program)
    assert caught.value.detail["reason"] == local_path.NETWORK


def _propose(case, tool: str, name: str) -> str:
    with closing(Server(case)) as server:
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "propose_tool_run", "arguments": {"tool": tool, "stream_uid": cite_of(case, name), "reason": "목록"}}})
    return json.loads(reply["result"]["content"][0]["text"])["job_uid"]


def _approve(case, job_uid: str) -> control.Job:
    with closing(connect.open_control(case)) as ctl, closing(connect.open_evidence(case, "viewer")) as ev, \
            closing(connect.open_analysis(case, "viewer")) as an:
        key = seal.open_key(an, PASSPHRASE)
        found = control.get(ctl, job_uid)
        view = digest.review(ev, an, decide.job_kind(found), found.job_uid, "authorize",
                             proposal=decide.job_proposal(found))["view_digest"]
        return decide.grant_job(ctl, ev, an, key, found.job_uid, "authorize", view)


def test_an_ai_run_of_a_new_adapter_waits_for_a_person_and_keeps_the_isolation_signed(case, evidence, seven):
    job_uid = _propose(case, "7z", "box.7z")
    assert job(case, job_uid).state == "awaiting_human"
    run(case)
    assert query(case, "SELECT count(*) FROM external_tool_runs") == [(0,)]       # not before a person approves
    assert _approve(case, job_uid).params["sandbox"] == "process_only"
    run(case)
    assert job(case, job_uid).state == "finished"
    (args,), = query(case, "SELECT args_json FROM external_tool_runs")
    assert tools.isolation_of(args) == "process_only"


def test_an_ai_run_of_a_new_adapter_with_no_isolation_signed_is_not_run(case, evidence, readpst):
    job_uid = _propose(case, "readpst", "mail.pst")
    with closing(connect.open_control(case)) as ctl:          # let in as an approval from before patch 7-1 was
        control.authorize(ctl, job_uid, "apr_old")
    run(case)
    done = job(case, job_uid)
    assert done.state == "failed" and done.error_code == "E_INVALID_PARAMS"
    assert query(case, "SELECT count(*) FROM external_tool_runs") == [(0,)]
