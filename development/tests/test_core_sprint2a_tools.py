"""tshark as an external tool, and the choice to run a tool in a Docker container (Sprint 2A, decision record 006).

What the stand-in tshark prints is a stream under the PCAP it was run on, of a tool's origin; the run is written down
with how it was kept apart. Docker is never looked for: a run asked to be in a container without Docker set is an
error, not a run as a process."""
from __future__ import annotations

import json
import os
import sys
from contextlib import closing
from pathlib import Path

import pytest

import net_build as nb
from casestrata.core import cli, connect, control, docx, report
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import tools
from casestrata.core.ingest.engine import Engine
from test_core_engine import case, query  # noqa: F401  (case is a fixture)

HERE = Path(__file__).parent
FAKE_TSHARK = HERE / "fake_tshark.py"
FAKE_DOCKER = HERE / "fake_docker.py"


def run(case) -> bool:
    return Engine(case, workers=2).run(once=True)


@pytest.fixture
def capture(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "c.pcap").write_bytes(nb.pcap(nb.session()))
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "register_root", {"path": str(folder), "label": "net", "source_class": "collection"},
                        requested_by="human", approval_uid="apr_1")
    assert run(case)
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
    assert run(case)
    (stream_id, lineage), = query(case, "SELECT stream_id, lineage FROM streams WHERE parser = 'pcap'")
    return stream_id, lineage, folder


@pytest.fixture
def tshark(tmp_path, monkeypatch):
    seen = tmp_path / "tshark_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_TSHARK", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_TSHARK_ARGS", json.dumps(["-I", str(FAKE_TSHARK), str(seen), "{input}"]))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    return seen


def ask(case, lineage, capsys, *more) -> control.Job:
    assert cli.main(["tool", str(case), "tshark", lineage, *more]) == 0
    job_uid = capsys.readouterr().out.strip().splitlines()[-1]
    run(case)
    with closing(connect.open_control(case)) as conn:
        return control.get(conn, job_uid)


def test_what_tshark_prints_is_a_stream_under_the_capture_of_a_tools_origin(case, capture, tshark, capsys):
    stream_id, lineage, folder = capture
    before = (folder / "c.pcap").read_bytes()
    done = ask(case, lineage, capsys)
    assert done.state == "finished", done.error_detail
    assert done.result["tool_run"]["sandbox"] == "process_only"
    (out_id, parent, origin, parser, state), = query(
        case, "SELECT stream_id, parent_stream_id, origin, parser, state FROM streams WHERE lineage LIKE '%!tool/%'")
    assert (parent, origin, parser, state) == (stream_id, "tool_output", "tshark_csv", "completed")
    assert set(query(case, "SELECT u.coverage_basis FROM unit_streams s JOIN log_units u ON u.unit_id = s.unit_id "
                           "WHERE s.stream_id = ?", out_id)) == {("none",)}
    kinds = dict(query(case, "SELECT event_code, event_type FROM events WHERE stream_id = ?", out_id))
    assert kinds == {"dns": "dns_query", "http": "http_request", "tls": "tls_handshake", "smb": "smb_file_access",
                     "tcp": "network_connect", "dns_response": "name_resolved", "http_response": "http_response",
                     "tls_server": "tls_certificate_seen"}
    # a reply is the server's, and a client hello with no server name is not a second conversation
    assert query(case, "SELECT src_ip FROM events WHERE stream_id = ? AND event_code = 'http_response'", out_id) \
        == [("198.51.100.10",)]
    assert query(case, "SELECT count(*) FROM events WHERE stream_id = ? AND event_type = 'network_connect'",
                 out_id) == [(1,)]
    assert query(case, "SELECT count(*) FROM events WHERE stream_id = ? AND event_type = 'tls_handshake'",
                 out_id) == [(2,)]
    (args, version, code), = query(case, "SELECT args_json, tool_version, exit_code FROM external_tool_runs")
    assert json.loads(args)["sandbox"] == "process_only" and code == 0 and version.startswith("Python")
    saw = json.loads(tshark.read_text(encoding="utf-8"))
    assert Path(saw["input"]).parent.parent == case / "spool"      # a copy in the run's folder, never the original
    assert not any(name.upper().startswith("CASESTRATA") for name in saw["env_names"])
    assert (folder / "c.pcap").read_bytes() == before
    # the report says the run and how it was kept apart, with the streams by their keys
    with closing(connect.open_evidence(case, "viewer")) as conn:
        runs = report.tool_runs(conn)
    assert [(r["tool"], r["sandbox"], r["exit_code"]) for r in runs] == [("tshark", "process_only", 0)]
    assert runs[0]["input"].startswith("st:") and runs[0]["output"].startswith("st:")
    assert docx.tool_run_rows({"tool_runs": runs})[0][2] == "프로세스(메모리 제한)"


def test_the_tshark_adapter_asks_for_fields_without_name_lookups():
    found = tools.adapter("tshark")
    (program, arguments), = found.steps
    assert program == "tshark" and found.stdout and found.takes == frozenset({"pcap"})
    assert arguments[:3] == ("-r", "{input}", "-n")
    fields = [arguments[i + 1] for i, a in enumerate(arguments) if a == "-e"]
    assert {"dns.qry.name", "http.host", "tls.handshake.extensions_server_name", "smb2.filename", "tcp.stream"} <= set(fields)
    assert "header=y" in arguments and "-Y" in arguments


# --- docker -------------------------------------------------------------------------------------------------

def test_the_docker_arguments_keep_the_container_from_the_network_and_the_copy_from_being_written(tmp_path):
    argv = tools.docker_argv(Path("C:/docker.exe"), "wireshark:4.2", "tshark", ["-r", "/in/input.pcap"],
                             tmp_path / "in", tmp_path / "out", "casestrata-tool-1-0")
    assert argv[:2] == [str(Path("C:/docker.exe")), "run"]
    for flag in ("--rm", "--network=none", "--read-only", "--cap-drop=ALL", "--pids-limit=256", "--memory=2g",
                 "--security-opt=no-new-privileges"):
        assert flag in argv
    assert argv[argv.index("--tmpfs") + 1].split(":", 1)[0] == "/tmp"
    volumes = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    assert volumes == [f"{tmp_path / 'in'}:/in:ro", f"{tmp_path / 'out'}:/out"]
    assert argv[argv.index("--entrypoint") + 1:] == ["tshark", "wireshark:4.2", "-r", "/in/input.pcap"]
    assert "--privileged" not in argv and not any(a.startswith("--network=host") for a in argv)


def test_docker_is_never_looked_for_and_an_unset_one_is_an_error():
    found = tools.adapter("tshark")
    with pytest.raises(CaseStrataError) as caught:
        tools.check(found, "docker", environ={})
    assert caught.value.code == "E_NOT_FOUND" and caught.value.detail["setting"] == "CASESTRATA_TOOL_DOCKER"
    with pytest.raises(CaseStrataError) as caught:
        tools.check(found, "docker", environ={"CASESTRATA_TOOL_DOCKER": "docker"})    # a name, not a whole path
    assert caught.value.code == "E_INVALID_PARAMS"
    with pytest.raises(CaseStrataError) as caught:
        tools.check(found, "docker", environ={"CASESTRATA_TOOL_DOCKER": sys.executable})
    assert caught.value.detail["setting"] == "CASESTRATA_TOOL_TSHARK_IMAGE"
    with pytest.raises(CaseStrataError):
        tools.image_of(found, {"CASESTRATA_TOOL_TSHARK_IMAGE": "--privileged"})


def test_the_isolation_setting_is_one_of_two_and_a_misspelt_one_is_no_default():
    assert tools.default_sandbox({}) == "process_only"
    assert tools.default_sandbox({"CASESTRATA_TOOL_SANDBOX": "Docker"}) == "docker"
    with pytest.raises(CaseStrataError):
        tools.default_sandbox({"CASESTRATA_TOOL_SANDBOX": "dokcer"})
    assert tools.default_sandbox({"CASESTRATA_TOOL_SANDBOX": "dokcer"}, strict=False) == "invalid"
    with pytest.raises(CaseStrataError):
        tools.sandbox_mode("container")
    assert tools.isolation_of('[["-f", "{input}"]]') == "process_only"           # a row from before
    assert tools.isolation_of('{"sandbox": "container_ro_netnone", "steps": []}') == "container_ro_netnone"


def test_a_run_asked_for_in_a_container_without_docker_fails_and_nothing_runs(case, capture, tshark, capsys,
                                                                              monkeypatch):
    monkeypatch.delenv("CASESTRATA_TOOL_DOCKER", raising=False)
    _, lineage, _ = capture
    done = ask(case, lineage, capsys, "--sandbox", "docker")
    assert done.state == "failed" and "CASESTRATA_TOOL_DOCKER" in json.dumps(done.error_detail, ensure_ascii=False)
    assert query(case, "SELECT count(*) FROM external_tool_runs") == [(0,)]
    assert not tshark.exists()                                     # not run as a process instead


@pytest.fixture
def docker(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("the stand-in Docker client is a .cmd file")
    seen = tmp_path / "docker_seen.json"
    client = tmp_path / "docker.cmd"
    client.write_text(f'@"{sys.executable}" -I "{FAKE_DOCKER}" "{seen}" "{FAKE_TSHARK}" %*\r\n', encoding="ascii")
    monkeypatch.setenv("CASESTRATA_TOOL_DOCKER", str(client))
    monkeypatch.setenv("CASESTRATA_TOOL_TSHARK_IMAGE", "wireshark:4.2")
    monkeypatch.setenv("CASESTRATA_TOOL_SANDBOX", "docker")
    monkeypatch.delenv("CASESTRATA_TOOL_TSHARK", raising=False)
    monkeypatch.setenv("CASESTRATA_TOOL_TSHARK_ARGS", json.dumps(["{input}"]))
    return seen


def test_a_run_in_a_container_is_written_down_as_such(case, capture, docker, capsys):
    stream_id, lineage, _ = capture
    done = ask(case, lineage, capsys)
    assert done.state == "finished", done.error_detail
    assert done.result["tool_run"]["sandbox"] == "container_ro_netnone"
    (args, sha, version), = query(case, "SELECT args_json, tool_sha256, tool_version FROM external_tool_runs")
    record = json.loads(args)
    assert record["sandbox"] == "container_ro_netnone" and record["image"] == "wireshark:4.2@sha256:" + "ab" * 32
    assert bytes(sha) == bytes.fromhex("ab" * 32) and version.startswith("TShark")
    calls = json.loads(docker.read_text(encoding="utf-8"))
    ran = [c for c in calls if c[0] == "run" and "--version" not in c]
    assert len(ran) == 1 and "--network=none" in ran[0] and "--read-only" in ran[0]
    asked, = [c for c in calls if c[0] == "run" and "--version" in c]       # the version's container has a name
    assert asked[asked.index("--name") + 1].endswith("-version") and "--network=none" in asked
    assert ran[0][-1] == "/in/input.pcap"                         # the container's path, not the PC's
    (parent, origin, parser), = query(
        case, "SELECT parent_stream_id, origin, parser FROM streams WHERE lineage LIKE '%!tool/%'")
    assert (parent, origin, parser) == (stream_id, "tool_output", "tshark_csv")
    with closing(connect.open_evidence(case, "viewer")) as conn:
        runs = report.tool_runs(conn)
    assert docx.tool_run_rows({"tool_runs": runs})[0][2] == "컨테이너(읽기 전용, 네트워크 없음)"


def test_an_image_docker_does_not_have_fails_the_run_before_it_starts(case, capture, docker, capsys, monkeypatch):
    monkeypatch.setenv("CASESTRATA_TOOL_TSHARK_IMAGE", "missing:latest")
    _, lineage, _ = capture
    done = ask(case, lineage, capsys)
    assert done.state == "failed"
    calls = json.loads(docker.read_text(encoding="utf-8"))
    assert [c[:2] for c in calls] == [["image", "inspect"]]
