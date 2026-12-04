"""Volatility 3 and YARA as external tools (Sprint 2B Pillar 2, decision record 006), and the paths a person gives
for them (core/local_path.py).

vol3 runs on a memory image no parser reads: once per plugin, the plugins that end well kept, the others said. yara
runs on any original stream with the rules a person named; a scan that matches nothing is a run that found nothing.
Neither is looked for on the search path. A path that is itself a junction or a link, a link inside a rules folder
and a network drive are refused; a junction above the path is followed to where it is (patch 7-1)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import cli, connect, control, ids, local_path
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import tools
from casestrata.core.ingest.engine import Engine
from test_core_engine import case, query  # noqa: F401  (case is a fixture)

HERE = Path(__file__).parent
FAKE_VOL3 = HERE / "fake_vol3.py"
FAKE_YARA = HERE / "fake_yara.py"
FAKE_DOCKER = HERE / "fake_docker.py"
MEMORY = os.urandom(2048) + b"evil.exe beacon 198.51.100.9" + os.urandom(2048)
RULE = 'rule Beacon : malware c2 { strings: $a = "198.51.100.9" condition: $a }\n'
QUIET = 'rule Nothing { strings: $a = "no such text anywhere" condition: $a }\n'


def run(case) -> bool:
    return Engine(case, workers=2).run(once=True)


def job(case, job_uid) -> control.Job:
    with closing(connect.open_control(case)) as conn:
        return control.get(conn, job_uid)


def junction(link: Path, target: Path) -> None:
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


@pytest.fixture
def evidence(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "host.mem").write_bytes(MEMORY)
    (folder / "notes.txt").write_text("a note that names 198.51.100.9\n", encoding="utf-8")
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "register_root", {"path": str(folder), "label": "kape", "source_class": "collection"},
                        requested_by="human", approval_uid="apr_1")
    assert run(case)
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
    assert run(case)
    return folder


@pytest.fixture
def vol3(tmp_path, monkeypatch):
    seen = tmp_path / "vol3_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_ARGS",
                       json.dumps(["-I", str(FAKE_VOL3), str(seen), "-q", "-r", "json", "-f", "{input}", "{plugin}"]))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    return seen


def failing(seen: Path, *plugins: str) -> None:
    """The plugins the stand-in vol3 fails (fake_vol3.py)."""
    seen.with_name("vol3_fail.txt").write_text(",".join(plugins), encoding="utf-8")


@pytest.fixture
def rules(tmp_path):
    folder = tmp_path / "rules"
    (folder / "net").mkdir(parents=True)
    (folder / "net" / "beacon.yar").write_text(RULE, encoding="utf-8")
    (folder / "readme.txt").write_text("not a rule file\n", encoding="utf-8")
    return folder


@pytest.fixture
def yara(tmp_path, monkeypatch, rules):
    seen = tmp_path / "yara_seen.json"
    monkeypatch.setenv("CASESTRATA_TOOL_YARA", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_YARA_ARGS",
                       json.dumps(["-I", str(FAKE_YARA), str(seen), "-w", "-m", "-g", "-e", "-s", "{rules}", "{input}"]))
    monkeypatch.setenv("CASESTRATA_YARA_RULES", str(rules))
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    return seen


def stream(case, name: str) -> tuple[int, str, str]:
    (stream_id, uid, lineage), = query(case, "SELECT stream_id, stream_uid, lineage FROM streams WHERE lineage LIKE ? "
                                             "AND origin = 'original'", "%/" + name)
    return stream_id, ids.format_cite("st", bytes(uid)), lineage


def ask(case, tool: str, named: str, capsys) -> control.Job:
    assert cli.main(["tool", str(case), tool, named]) == 0
    job_uid = capsys.readouterr().out.strip().splitlines()[-1]
    run(case)
    return job(case, job_uid)


# --- vol3 ------------------------------------------------------------------------------------------------------

def test_vol3_runs_each_plugin_on_a_memory_image_and_keeps_the_ones_that_ended_well(case, evidence, vol3, capsys):
    mem_id, _, lineage = stream(case, "host.mem")
    assert query(case, "SELECT state, sealed FROM streams WHERE stream_id = ?", mem_id) == [("unsupported", 0)]
    before = (evidence / "host.mem").read_bytes()
    done = ask(case, "vol3", lineage, capsys)
    assert done.state == "finished", done.error_detail
    (out_id, parent, origin, parser, state), = query(
        case, "SELECT stream_id, parent_stream_id, origin, parser, state FROM streams WHERE lineage LIKE '%!tool/vol3/%'")
    assert (parent, origin, parser, state) == (mem_id, "tool_output", "volatility", "completed")
    kinds = dict(query(case, "SELECT event_code, event_type FROM events WHERE stream_id = ? GROUP BY event_code", out_id))
    assert set(kinds) == {"process", "cmdline", "netscan", "malfind", "svcscan"}
    assert kinds["malfind"] == "injected_code_suspected"
    # a tree plugin's children are rows of their own
    assert query(case, "SELECT count(*) FROM events WHERE stream_id = ? AND event_code = 'process'", out_id) == [(2,)]
    (args, code), = query(case, "SELECT args_json, exit_code FROM external_tool_runs")
    record = json.loads(args)
    ended = {e["plugin"]: e for e in record["plugins"]}
    assert code == 0 and ended["windows.pslist"]["rows"] == 2 and ended["windows.dlllist"]["rows"] is None
    calls = json.loads(vol3.read_text(encoding="utf-8"))
    assert [c["plugin"] for c in calls] == list(tools.ADAPTERS["vol3"].plugins)
    assert all(Path(c["input"]).parent.parent == case / "spool" for c in calls)    # a copy, never the original
    assert (evidence / "host.mem").read_bytes() == before


def test_a_plugin_that_fails_is_said_and_the_others_kept(case, evidence, vol3, capsys, monkeypatch):
    failing(vol3, "windows.malfind", "windows.netscan")
    done = ask(case, "vol3", stream(case, "host.mem")[2], capsys)
    assert done.state == "finished", done.error_detail
    (args,), = query(case, "SELECT args_json FROM external_tool_runs")
    ended = {e["plugin"]: e for e in json.loads(args)["plugins"]}
    assert ended["windows.malfind"]["exit_code"] == 1 and ended["windows.malfind"]["rows"] is None
    codes = {code for (code,) in query(case, "SELECT DISTINCT event_code FROM events e JOIN streams s "
                                             "ON s.stream_id = e.stream_id WHERE s.origin = 'tool_output'")}
    assert "malfind" not in codes and "process" in codes


def test_when_every_plugin_fails_the_run_is_written_down_and_nothing_read(case, evidence, vol3, capsys, monkeypatch):
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_PLUGINS", json.dumps(["windows.malfind"]))
    failing(vol3, "windows.malfind")
    done = ask(case, "vol3", stream(case, "host.mem")[2], capsys)
    assert done.state == "finished" and done.result["tool_run"]["output"] is None
    assert query(case, "SELECT exit_code, output_stream_id FROM external_tool_runs") == [(1, None)]


def test_a_plugin_that_prints_no_rows_is_said_and_left_out(case, evidence, vol3, capsys, monkeypatch):
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_PLUGINS", json.dumps(["windows.pslist", "windows.handles"]))
    done = ask(case, "vol3", stream(case, "host.mem")[2], capsys)
    assert done.state == "finished", done.error_detail
    (args, code), = query(case, "SELECT args_json, exit_code FROM external_tool_runs")
    ended = {e["plugin"]: e for e in json.loads(args)["plugins"]}
    assert code == 0 and ended["windows.handles"] == {"plugin": "windows.handles", "exit_code": 0, "rows": 0}


def test_when_no_plugin_prints_rows_the_run_says_why(case, evidence, vol3, capsys, monkeypatch):
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_PLUGINS", json.dumps(["windows.handles"]))
    done = ask(case, "vol3", stream(case, "host.mem")[2], capsys)
    assert done.state == "finished" and done.result["tool_run"]["output"] is None
    assert query(case, "SELECT exit_code, output_stream_id FROM external_tool_runs") == [(1, None)]
    with closing(connect.open_control(case)) as conn:
        said = [e.message for e in control.events(conn, done.job_uid) if e.level == "warning"]
    assert any("windows.handles: no rows" in message for message in said), said


def test_the_plugins_a_person_names_are_names_and_nothing_else(case, evidence, vol3, capsys, monkeypatch):
    for bad in ('["windows.pslist; rm -rf /"]', '["--output-dir=/tmp"]', '[]', '"windows.pslist"',
                json.dumps(["windows.pslist"] * 0 + [f"windows.p{i}" for i in range(21)])):
        monkeypatch.setenv("CASESTRATA_TOOL_VOL3_PLUGINS", bad)
        with pytest.raises(CaseStrataError) as caught:
            tools.plugins_of(tools.ADAPTERS["vol3"])
        assert caught.value.code == "E_INVALID_PARAMS", bad


def test_vol3_is_not_run_on_what_is_no_memory_image(case, evidence, vol3, capsys):
    assert cli.main(["tool", str(case), "vol3", stream(case, "notes.txt")[2]]) != 0
    said = capsys.readouterr()
    assert "not_its_kind" in said.err and not said.out.strip()


# --- yara ------------------------------------------------------------------------------------------------------

def test_a_yara_match_is_a_detection_under_the_stream_it_was_found_in(case, evidence, yara, rules, capsys):
    mem_id, _, lineage = stream(case, "host.mem")
    done = ask(case, "yara", lineage, capsys)
    assert done.state == "finished", done.error_detail
    (out_id, parent, origin, parser), = query(
        case, "SELECT stream_id, parent_stream_id, origin, parser FROM streams WHERE lineage LIKE '%!tool/yara/%'")
    assert (parent, origin, parser) == (mem_id, "tool_output", "yara_output")
    (event_type, attrs), = query(case, "SELECT event_type, attrs FROM events WHERE stream_id = ?", out_id)
    assert event_type == "security_alert" and json.loads(attrs)["rule_name"] == "Beacon"
    (args,), = query(case, "SELECT args_json FROM external_tool_runs")
    record = json.loads(args)
    assert record["rules"]["files"] == 1 and len(record["rules"]["sha256"]) == 64
    saw = json.loads(yara.read_text(encoding="utf-8"))
    assert saw["rules"] == [str(rules / "net" / "beacon.yar")]     # the .yar files only, by their whole path


def test_a_yara_scan_that_matches_nothing_is_a_run_that_found_nothing(case, evidence, yara, rules, capsys):
    (rules / "net" / "beacon.yar").write_text(QUIET, encoding="utf-8")
    done = ask(case, "yara", stream(case, "notes.txt")[2], capsys)
    assert done.state == "finished", done.error_detail
    assert done.result["tool_run"]["output"] == {"stream": None, "state": "no_records", "origin": "tool_output"}
    assert query(case, "SELECT exit_code, output_stream_id FROM external_tool_runs") == [(0, None)]
    assert query(case, "SELECT count(*) FROM streams WHERE origin = 'tool_output'") == [(0,)]
    with closing(connect.open_control(case)) as conn:
        said = [(e.level, e.message) for e in control.events(conn, done.job_uid)]
    assert ("info", "yara ended with 0 and found nothing") in said and all(level != "warning" for level, _ in said)


def test_yara_rules_that_do_not_compile_are_a_failed_run(case, evidence, yara, rules, capsys):
    (rules / "net" / "beacon.yar").write_text("rule Broken { syntax error }\n", encoding="utf-8")
    done = ask(case, "yara", stream(case, "notes.txt")[2], capsys)
    assert done.state == "finished" and done.result["tool_run"]["output"] is None
    assert query(case, "SELECT exit_code, output_stream_id FROM external_tool_runs") == [(1, None)]


def test_yara_without_rules_is_not_run(case, evidence, yara, capsys, monkeypatch):
    monkeypatch.delenv("CASESTRATA_YARA_RULES")
    done = ask(case, "yara", stream(case, "notes.txt")[2], capsys)
    assert done.state == "failed" and done.error_code == "E_NOT_FOUND"
    assert not yara.exists() and query(case, "SELECT count(*) FROM external_tool_runs") == [(0,)]


@pytest.mark.skipif(os.name != "nt", reason="the 32,767 characters of a command line are Windows'")
def test_rules_too_many_for_one_command_line_are_refused_before_a_run(case, evidence, yara, rules, capsys,
                                                                       monkeypatch):
    for n in range(260):                      # under RULES_MAX, over what one command line of Windows holds
        (rules / "net" / (f"{n:04d}_" + "r" * 140 + ".yar")).write_text(QUIET, encoding="utf-8")
    for sandbox in (tools.PROCESS_ONLY, tools.DOCKER):
        monkeypatch.setenv("CASESTRATA_TOOL_DOCKER", sys.executable)
        monkeypatch.setenv("CASESTRATA_TOOL_YARA_IMAGE", "yara:4")
        with pytest.raises(CaseStrataError) as caught:
            tools.check(tools.ADAPTERS["yara"], sandbox)
        assert caught.value.code == "E_INVALID_PARAMS" and caught.value.detail["reason"] == "command_line_too_long"
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    done = ask(case, "yara", stream(case, "notes.txt")[2], capsys)     # as rules not set: the run says it
    assert done.state == "failed" and done.error_code == "E_INVALID_PARAMS"
    assert "261개" in done.error_detail and "Windows 한도" in done.error_detail     # why, not WinError 206
    assert not yara.exists() and query(case, "SELECT count(*) FROM external_tool_runs") == [(0,)]


@pytest.mark.skipif(os.name != "nt", reason="the 32,767 characters of a command line are Windows'")
def test_a_command_line_over_the_windows_limit_is_refused_by_its_reason(tmp_path):
    with pytest.raises(CaseStrataError) as caught:
        tools._step([sys.executable, "x" * 40_000], tmp_path, dict(os.environ), timeout=5, tick=lambda: None,
                    memory=tools.MEMORY, stdout_to=tmp_path / "out.txt")
    assert caught.value.detail["reason"] == "command_line_too_long"
    assert not list(tmp_path.iterdir())        # nothing was started, and no output file was made


def test_the_yara_parser_keeps_every_byte_in_one_record():
    import io
    from contextlib import contextmanager

    from casestrata.core.parsers.tool_output import YaraOutputParser
    data = (b'default:Beacon [malware,c2] [author="x",note="a ] in a value"] /in/input\n'
            b'0x1a2b:$a: 198.51.100.9\n0x2000:$a: 198.51.100.9\n'
            b'default:Other [] [] /in/input\n'
            b'not a line yara writes\n')

    class Source:
        @contextmanager
        def open(self):
            yield io.BytesIO(data)
    parser = YaraOutputParser()
    assert parser.sniff(data, "yara.txt") == 0.9 and parser.sniff(data, "notes.txt") == 0.0
    out = list(parser.parse(Source(), None))
    records = [r for r in out if hasattr(r, "raw")]
    assert b"".join(r.raw for r in records) == data
    assert [r.fields.get("rule") for r in records] == ["Beacon", "Other", None]
    assert records[0].fields["string_count"] == 2 and records[0].fields["meta"] == 'author="x",note="a ] in a value"'
    assert [i.reason for i in out if not hasattr(i, "raw")] == ["unparsed_line"]
    assert parser.fields_of(records[0].raw, None) == records[0].fields


# --- the paths a person gives (section 5: junction, link, network drive) ----------------------------------------

@pytest.mark.skipif(os.name != "nt", reason="a junction is Windows'")
def test_rules_that_are_a_junction_are_refused(tmp_path, rules, monkeypatch):
    link = tmp_path / "rules_link"
    junction(link, rules)
    monkeypatch.setenv("CASESTRATA_YARA_RULES", str(link))
    with pytest.raises(CaseStrataError) as caught:
        tools.rules_of()
    assert caught.value.detail["reason"] == local_path.LINKED
    # a folder above the file is one: followed to where it is (patch 7-1), the file itself is no link
    monkeypatch.setenv("CASESTRATA_YARA_RULES", str(link / "net" / "beacon.yar"))
    assert tools.rules_of().root == Path(os.path.realpath(rules / "net" / "beacon.yar"))


@pytest.mark.skipif(os.name != "nt", reason="a junction is Windows'")
def test_a_junction_inside_the_rules_folder_is_refused(tmp_path, rules, monkeypatch):
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "more.yar").write_text(RULE, encoding="utf-8")
    junction(rules / "linked", other)
    monkeypatch.setenv("CASESTRATA_YARA_RULES", str(rules))
    with pytest.raises(CaseStrataError) as caught:
        tools.rules_of()
    assert caught.value.detail["reason"] == local_path.LINKED


def test_a_symbolic_link_to_rules_is_refused(tmp_path, rules, monkeypatch):
    link = tmp_path / "rule_link.yar"
    try:
        os.symlink(rules / "net" / "beacon.yar", link)
    except OSError:
        pytest.skip("this account may not make symbolic links")
    monkeypatch.setenv("CASESTRATA_YARA_RULES", str(link))
    with pytest.raises(CaseStrataError) as caught:
        tools.rules_of()
    assert caught.value.detail["reason"] == local_path.LINKED


@pytest.mark.skipif(os.name != "nt", reason="a junction is Windows'")
def test_a_program_named_by_a_junction_is_refused(tmp_path, monkeypatch):
    real = Path(sys.executable).parent
    link = tmp_path / "bin_link"
    junction(link, real)
    monkeypatch.setenv("CASESTRATA_TOOL_YARA", str(link))          # the junction itself, not a file under it
    with pytest.raises(CaseStrataError) as caught:
        tools.executable("yara")
    assert caught.value.detail["reason"] == local_path.LINKED


@pytest.mark.parametrize(("text", "reason"), [
    ("rules.yar", local_path.NOT_WHOLE),
    ("\\\\server\\share\\rules.yar", local_path.NETWORK),
    ("//server/share/rules.yar", local_path.NETWORK),
    ("\\\\?\\C:\\rules.yar", local_path.NETWORK),
    ("\\\\.\\PhysicalDrive0", local_path.NETWORK),
    ("C:\\rules\\..\\Windows\\a.yar", local_path.DOTS),
])
def test_paths_that_lead_elsewhere_are_refused_by_their_text(text, reason, monkeypatch):
    if os.name != "nt" and text.startswith("C:"):
        pytest.skip("a drive letter is Windows'")
    monkeypatch.setenv("CASESTRATA_YARA_RULES", text)
    with pytest.raises(CaseStrataError) as caught:
        tools.rules_of()
    assert caught.value.code == "E_INVALID_PARAMS" and caught.value.detail["reason"] == reason
    monkeypatch.setenv("CASESTRATA_TOOL_YARA", text)
    with pytest.raises(CaseStrataError) as caught:
        tools.executable("yara")
    assert caught.value.detail["reason"] == reason


@pytest.mark.skipif(os.name != "nt", reason="GetDriveTypeW is Windows'")
def test_a_network_drive_letter_is_refused(rules, monkeypatch):
    monkeypatch.setattr(local_path, "_drive_type", lambda root: local_path.DRIVE_REMOTE)
    monkeypatch.setenv("CASESTRATA_YARA_RULES", str(rules))
    with pytest.raises(CaseStrataError) as caught:
        tools.rules_of()
    assert caught.value.detail["reason"] == local_path.NETWORK
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3", sys.executable)
    with pytest.raises(CaseStrataError) as caught:
        tools.executable("vol3")
    assert caught.value.detail["reason"] == local_path.NETWORK


def test_a_path_with_a_nul_or_no_text_is_refused():
    for text in ("C:\\rules\x00.yar", "", "   ", None, 7, "C:\\" + "a" * 4001):
        with pytest.raises(CaseStrataError) as caught:
            local_path.checked(text, setting="X")
        assert caught.value.detail == {"setting": "X", "reason": local_path.NOT_WHOLE}


def test_a_refusal_does_not_say_the_path(monkeypatch):
    secret = "\\\\fileserver\\hr-private\\rules.yar"
    monkeypatch.setenv("CASESTRATA_YARA_RULES", secret)
    with pytest.raises(CaseStrataError) as caught:
        tools.rules_of()
    assert "hr-private" not in json.dumps(caught.value.detail) and "hr-private" not in str(caught.value)


# --- in a container --------------------------------------------------------------------------------------------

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


def test_yara_in_a_container_reads_the_rules_mounted_read_only(case, evidence, rules, docker, tmp_path, monkeypatch,
                                                               capsys):
    seen = docker(FAKE_YARA)
    monkeypatch.setenv("CASESTRATA_YARA_RULES", str(rules))
    monkeypatch.setenv("CASESTRATA_TOOL_YARA_IMAGE", "yara:4.5")
    monkeypatch.delenv("CASESTRATA_TOOL_YARA", raising=False)
    monkeypatch.setenv("CASESTRATA_TOOL_YARA_ARGS", json.dumps(["-w", "-m", "-g", "-e", "-s", "{rules}", "{input}"]))
    done = ask(case, "yara", stream(case, "host.mem")[2], capsys)
    assert done.state == "finished", done.error_detail
    assert done.result["tool_run"]["sandbox"] == "container_ro_netnone"
    mounts = json.loads((tmp_path / "docker_mounts.json").read_text(encoding="utf-8"))
    run_mounts = [m for m in mounts if "/rules" in m]
    assert run_mounts and all(m["/rules"] == {"host": str(rules), "ro": True} and m["/in"]["ro"] for m in run_mounts)
    calls = json.loads(seen.read_text(encoding="utf-8"))
    run_call = next(c for c in calls if c[0] == "run" and "-s" in c)
    assert "/rules/net/beacon.yar" in run_call and "--network=none" in run_call
    assert query(case, "SELECT count(*) FROM events WHERE event_type = 'security_alert'") == [(1,)]


def test_vol3_in_a_container_runs_vol(case, evidence, docker, tmp_path, monkeypatch, capsys):
    seen = docker(FAKE_VOL3)
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_IMAGE", "volatility3:2.7")
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_PLUGINS", json.dumps(["windows.pslist", "windows.malfind"]))
    monkeypatch.delenv("CASESTRATA_TOOL_VOL3", raising=False)
    monkeypatch.delenv("CASESTRATA_TOOL_VOL3_ARGS", raising=False)
    done = ask(case, "vol3", stream(case, "host.mem")[2], capsys)
    assert done.state == "finished", done.error_detail
    calls = [c for c in json.loads(seen.read_text(encoding="utf-8")) if c[0] == "run"]
    assert all(c[c.index("--entrypoint") + 1] == "vol" for c in calls)
    assert [c[-1] for c in calls if "-f" in c] == ["windows.pslist", "windows.malfind"]
    assert {code for (code,) in query(case, "SELECT DISTINCT event_code FROM events")} >= {"process", "malfind"}
