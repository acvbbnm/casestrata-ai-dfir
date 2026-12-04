"""External tools run by the engine when a person asks for it (core/ingest/tools.py, decision record
006; hardening Phase 3-2, track B).

No tool of another project is shipped or was on the machine: a stand-in is run, the interpreter of
the tests with a script that writes what MFTECmd writes. What is held here is what the engine does
around a tool, whichever it is: a copy goes in and never the original, no shell is between, the run
is written down with its hashes, and what comes out is a stream of the stream that went in, a
tool's output and never an original.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

import mft_build
from casestrata.core import cli, connect, control, ids, seal
from casestrata.core.accessor import discover, roots
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import tools
from casestrata.core.ingest.engine import TOOL_INTERRUPTED, TOOL_UNRECOGNISED, Engine
from casestrata.core.store import casedir

PASSPHRASE = "correct horse battery"

# What stands in for MFTECmd: <where to write what it saw> <mode> <the file to read> <the file to write>
# (where to write is an argument: a tool gets little of the engine's environment, tools.environment)
STAND_IN = r'''
import csv, json, os, sys, time
seen, mode, source, out = sys.argv[1:5]
with open(seen, "w", encoding="utf-8") as f:
    json.dump({"argv": sys.argv[2:], "cwd": os.getcwd(), "stdin": sys.stdin.read(),
               "size": os.path.getsize(source)}, f)
if mode == "fail":
    sys.stderr.write("cannot read the file\n")
    sys.exit(3)
if mode == "silent":
    sys.exit(0)
if mode == "slow":
    time.sleep(30)
head = ["a", "b"] if mode == "odd" else ["EntryNumber", "SequenceNumber", "ParentPath", "FileName", "Created0x10",
                                         "LastModified0x10"]
rows = [["1", "2"]] if mode == "odd" else [
    ["42", "1", ".\\Users\\kim", "payload.exe", "2026-11-21 09:00:00.0000000", "2026-11-21 09:00:01.0000000"],
    ["43", "1", ".\\Users\\kim", "notes.txt", "2026-11-21 09:05:00.0000000", "2026-11-21 09:05:01.0000000"]]
with open(out, "w", newline="", encoding="utf-8") as f:
    csv.writer(f).writerows([head, *rows])
'''


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    with closing(connect.open_analysis(folder, "viewer")) as analysis, connect.immediate(analysis):
        seal.create_key(analysis, PASSPHRASE, params={"n": 2 ** 14, "r": 8, "p": 1})
    return folder


@pytest.fixture
def evidence(tmp_path) -> Path:
    folder = tmp_path / "evidence"
    (folder / "logs").mkdir(parents=True)
    (folder / "$MFT").write_bytes(mft_build.volume({42: mft_build.entry(42, "payload.exe")}))
    (folder / "logs" / "auth.log").write_bytes(b"Nov 21 09:00:00 srv sshd[1]: Accepted password for kim from 10.0.0.9\n")
    with zipfile.ZipFile(folder / "copy.zip", "w") as made:
        made.writestr("C/$MFT", mft_build.volume({42: mft_build.entry(42, "other.exe")}))
    return folder


@pytest.fixture
def stand_in(tmp_path, monkeypatch):
    """Make the stand-in the program a person named for MFTECmd; ``set(mode)`` picks what it does."""
    script = tmp_path / "stand_in.py"
    script.write_text(STAND_IN, encoding="utf-8")
    saw = tmp_path / "saw.json"
    monkeypatch.setenv("CASESTRATA_TOOL_MFTECMD", sys.executable)

    def set_mode(mode: str = "ok") -> Path:
        monkeypatch.setenv("CASESTRATA_TOOL_MFTECMD_ARGS",
                           json.dumps(["-I", str(script), str(saw), mode, "{input}", "{output}"]))
        return saw
    set_mode()
    return set_mode


def run(case) -> bool:
    return Engine(case, workers=2).run(once=True)


def query(case, sql: str, *args) -> list[tuple]:
    with closing(connect.open_evidence(case, "viewer")) as conn:
        return conn.execute(sql, args).fetchall()


def job(case, job_uid) -> control.Job:
    with closing(connect.open_control(case)) as conn:
        return control.get(conn, job_uid)


def ingested(case, evidence) -> None:
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "register_root", {"path": str(evidence), "label": "kape", "source_class": "collection"},
                        requested_by="human", approval_uid="apr_1")
    assert run(case)
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
    assert run(case)


def mft_stream(case) -> tuple[int, str, str, bytes]:
    """The $MFT under the root: its row, its key, its lineage and its hash."""
    (stream_id, uid, lineage, sha256), = query(
        case, "select stream_id, stream_uid, lineage, sha256 from streams where parser = 'mft' and parent_stream_id is null")
    return stream_id, ids.format_cite("st", bytes(uid)), lineage, bytes(sha256)


def ask(case, stream: str, tool: str = "mftecmd", capsys=None) -> control.Job:
    """Ask as a person does, at the command line, and let the engine do it."""
    assert cli.main(["tool", str(case), tool, stream]) == 0
    job_uid = capsys.readouterr().out.strip().splitlines()[-1]
    assert run(case)
    return job(case, job_uid)


def outputs(case) -> list[tuple]:
    return query(case, "select stream_id, parent_stream_id, origin, parser, state, sealed, lineage, sha256, duplicate_of "
                       "from streams where lineage like '%!tool/%' order by stream_id")


# --- a run ---------------------------------------------------------------------------------------

def test_what_a_tool_wrote_is_a_stream_of_the_stream_it_read_and_the_run_is_written_down(case, evidence, stand_in, capsys):
    ingested(case, evidence)
    stream_id, cite, lineage, sha256 = mft_stream(case)
    original = (evidence / "$MFT").read_bytes()
    before = (evidence / "$MFT").stat().st_mtime_ns

    done = ask(case, lineage, capsys=capsys)                 # by its lineage; the key works as well (below)
    assert done.state == "finished", done.error_detail
    ran = done.result["tool_run"]
    assert (ran["tool"], ran["exit_code"], ran["input"]) == ("mftecmd", 0, cite)
    assert ran["output"]["origin"] == "tool_output" and ran["output"]["state"] == "completed"

    (out_id, parent, origin, parser, state, sealed, out_lineage, out_sha, twin), = outputs(case)
    assert (parent, origin, parser, state, sealed, twin) == (stream_id, "tool_output", "ezt_csv", "completed", 1, None)
    assert out_lineage == lineage + "!tool/mftecmd/1/mftecmd.csv"
    # two rows, each with the time it was made and the time it was last written
    assert query(case, "select records_ok from streams where stream_id = ?", out_id) == [(2,)]
    assert query(case, "select count(*) from events where stream_id = ?", out_id) == [(4,)]
    # its log unit is a tool's: no ground for "not there" (the triggers of unit_streams)
    assert set(query(case, "select u.scope, u.coverage_basis from unit_streams s join log_units u on u.unit_id = s.unit_id "
                           "where s.stream_id = ?", out_id)) == {("tool", "none")}

    (tool, version, tool_sha, args, in_id, in_sha, run_out, run_out_sha, code, uid), = query(
        case, "select tool, tool_version, tool_sha256, args_json, input_stream_id, input_sha256, output_stream_id, "
              "output_sha256, exit_code, job_uid from external_tool_runs")
    assert (tool, in_id, run_out, code, uid) == ("mftecmd", stream_id, out_id, 0, done.job_uid)
    assert version.startswith("Python ")
    assert bytes(tool_sha) == hashlib.sha256(Path(sys.executable).read_bytes()).digest()
    assert bytes(in_sha) == sha256 == hashlib.sha256(original).digest() and bytes(run_out_sha) == bytes(out_sha)
    # the arguments as the adapter has them: the paths of this run are not what is kept; and how it was kept apart
    assert json.loads(args)["steps"][0][-2:] == ["{input}", "{output}"]
    assert json.loads(args)["sandbox"] == "process_only" and ran["sandbox"] == "process_only"

    # the program read a copy in the case's spool, never the file of the evidence, and nothing was typed to it
    saw = json.loads(stand_in().read_text(encoding="utf-8"))
    given = Path(saw["argv"][1])
    assert given.name == "input" and given.parent.name == f"tool-{done.job_uid}" and given.parent.parent == case / "spool"
    assert Path(saw["cwd"]) == given.parent and saw["stdin"] == "" and saw["size"] == len(original)
    assert (evidence / "$MFT").read_bytes() == original and (evidence / "$MFT").stat().st_mtime_ns == before
    assert not [child for child in (case / "spool").iterdir() if child.name.startswith("tool-")]   # and the copy is gone


def test_a_second_run_is_a_second_row_and_the_same_output_is_not_counted_twice(case, evidence, stand_in, capsys):
    ingested(case, evidence)
    _, cite, lineage, _ = mft_stream(case)
    assert ask(case, cite, capsys=capsys).state == "finished"
    events = query(case, "select count(*) from events")[0][0]
    again = ask(case, cite, capsys=capsys)
    assert again.state == "finished"
    first, second = outputs(case)
    assert second[6] == lineage + "!tool/mftecmd/2/mftecmd.csv" and second[8] == first[0] and second[2] == "tool_output"
    assert query(case, "select count(*) from events")[0][0] == events
    assert query(case, "select count(*), count(distinct output_stream_id) from external_tool_runs") == [(2, 2)]


@pytest.mark.parametrize("mode, code", [("fail", 3), ("silent", 0)])
def test_a_run_that_leaves_nothing_is_written_down_and_gives_no_stream(case, evidence, stand_in, capsys, mode, code):
    ingested(case, evidence)
    stand_in(mode)
    stream_id, _, lineage, sha256 = mft_stream(case)
    done = ask(case, lineage, capsys=capsys)
    assert done.state == "finished" and done.result["tool_run"]["exit_code"] == code
    assert done.result["tool_run"]["output"] is None and outputs(case) == []
    assert query(case, "select input_stream_id, input_sha256, output_stream_id, output_sha256, exit_code "
                       "from external_tool_runs") == [(stream_id, sha256, None, None, code)]
    with closing(connect.open_control(case)) as conn:
        said = [event.message for event in control.events(conn, done.job_uid) if event.level == "warning"]
    assert len(said) == 1 and f"ended with {code}" in said[0] and ("cannot read the file" in said[0]) == (mode == "fail")


def test_output_the_parser_does_not_know_is_still_a_tools_output_and_is_said(case, evidence, stand_in, capsys):
    ingested(case, evidence)
    stand_in("odd")       # two columns no tool of Eric Zimmerman writes: by its bytes it is a plain CSV, an original
    done = ask(case, mft_stream(case)[2], capsys=capsys)
    assert done.state == "finished"
    (out_id, _, origin, parser, state, sealed, *_), = outputs(case)
    assert (origin, parser, sealed) == ("tool_output", "ezt_csv", 1)
    assert (TOOL_UNRECOGNISED, "degraded") in query(case, "select reason, severity from ingest_warnings where stream_id = ?",
                                                    out_id)
    assert query(case, "select count(*) from streams where origin = 'original' and lineage like '%!tool/%'") == [(0,)]


# --- what is refused -----------------------------------------------------------------------------

def test_no_program_is_run_unless_a_person_named_where_it_is(case, evidence, stand_in, capsys, monkeypatch, tmp_path):
    ingested(case, evidence)
    lineage = mft_stream(case)[2]
    monkeypatch.delenv("CASESTRATA_TOOL_MFTECMD")
    assert ask(case, lineage, capsys=capsys).error_code == "E_NOT_FOUND"
    monkeypatch.setenv("CASESTRATA_TOOL_MFTECMD", "python")            # a name to look up on the search path
    assert ask(case, lineage, capsys=capsys).error_code == "E_INVALID_PARAMS"
    monkeypatch.setenv("CASESTRATA_TOOL_MFTECMD", str(tmp_path))       # a folder
    assert ask(case, lineage, capsys=capsys).error_code == "E_INVALID_PARAMS"
    assert query(case, "select count(*) from external_tool_runs") == [(0,)] and outputs(case) == []
    assert not stand_in().exists()                                     # nothing ran


def refused_at_once(case, stream: str, capsys, tool: str = "mftecmd") -> None:
    """Sprint 2B: the command line refuses a stream the tool is not run on (tools.fits) before any job is made."""
    assert cli.main(["tool", str(case), tool, stream]) != 0
    said = capsys.readouterr()
    assert "E_INVALID_PARAMS" in said.err and not said.out.strip(), said


def test_a_tool_is_run_only_on_an_original_of_the_kind_it_reads_under_the_root(case, evidence, stand_in, capsys):
    ingested(case, evidence)
    _, cite, lineage, _ = mft_stream(case)
    (log,), = query(case, "select lineage from streams where lineage like '%auth.log'")
    refused_at_once(case, log, capsys)                                                # no $MFT
    (member,), = query(case, "select stream_uid from streams where parent_stream_id is not null and parser = 'mft'")
    refused_at_once(case, ids.format_cite("st", bytes(member)), capsys)              # in an archive
    # the engine looks again when it runs: a job put in the queue by other means is refused there all the same
    (log_uid,), = query(case, "select stream_uid from streams where lineage like '%auth.log'")
    with closing(connect.open_control(case)) as conn:
        queued = control.request(conn, "ingest", {"root_id": 1, "tool": "mftecmd",
                                                  "stream": ids.format_cite("st", bytes(log_uid))}, requested_by="human")
    assert run(case) and job(case, queued.job_uid).error_code == "E_INVALID_PARAMS"
    assert not stand_in().exists()
    assert ask(case, cite, capsys=capsys).state == "finished"
    (made,), = query(case, "select stream_uid from streams where origin = 'tool_output'")
    refused_at_once(case, ids.format_cite("st", bytes(made)), capsys)                # a tool's output
    # a stream of another root than the request says
    with closing(connect.open_control(case)) as conn:
        other = control.request(conn, "ingest", {"root_id": 2, "tool": "mftecmd", "stream": cite}, requested_by="human")
    assert run(case) and job(case, other.job_uid).error_code == "E_ROOT_NOT_REGISTERED"
    assert query(case, "select count(*) from external_tool_runs") == [(1,)]
    with pytest.raises(CaseStrataError) as caught:
        tools.adapter("powershell")
    assert caught.value.code == "E_INVALID_PARAMS"
    assert cli.main(["tool", str(case), "powershell", lineage]) != 0 and cli.main(["tool", str(case), "mftecmd", "root:kape/none"]) != 0


def test_the_request_of_an_ai_waits_for_a_person(case, evidence, stand_in):
    ingested(case, evidence)
    with closing(connect.open_control(case)) as conn:
        asked = control.request(conn, "ingest", {"root_id": 1, "tool": "mftecmd", "stream": mft_stream(case)[1]},
                                requested_by="ai")
    assert asked.state == "awaiting_human" and run(case)
    assert job(case, asked.job_uid).state == "awaiting_human" and not stand_in().exists()
    assert query(case, "select count(*) from external_tool_runs") == [(0,)]


def test_a_file_changed_since_it_was_ingested_is_not_given_to_a_tool(case, evidence, stand_in, capsys):
    ingested(case, evidence)
    lineage = mft_stream(case)[2]
    (evidence / "$MFT").write_bytes(mft_build.volume({42: mft_build.entry(42, "swapped.exe")}))
    done = ask(case, lineage, capsys=capsys)
    assert done.error_code == "E_INVALID_PARAMS" and not stand_in().exists()
    assert query(case, "select count(*) from external_tool_runs") == [(0,)]


# --- how a program is started --------------------------------------------------------------------

def test_a_program_is_started_without_a_shell_from_its_whole_path(tmp_path, stand_in, monkeypatch):
    calls = []
    real = subprocess.Popen

    def spy(argv, **options):
        calls.append((argv, options))
        return real(argv, **options)
    monkeypatch.setattr(tools.subprocess, "Popen", spy)
    monkeypatch.setattr(tools.subprocess, "run", lambda *a, **k: pytest.fail("a program is started in one way only"))
    work = tmp_path / "work"
    work.mkdir()
    copy = work / "input"
    copy.write_bytes(b"x" * 10)
    ran = tools.run(tools.adapter("mftecmd"), copy, work)
    assert ran.exit_code == 0 and ran.output == work / "mftecmd.csv" and ran.version.startswith("Python ")
    assert len(calls) == 2                                   # what it says its version is, then the run
    for argv, options in calls:
        # the program where it really is: a junction above it (C:\dev on this PC) is followed (patch 7-1)
        assert isinstance(argv, list) and argv[0] == os.path.realpath(sys.executable) and Path(argv[0]).is_absolute()
        assert options["shell"] is False and options["stdin"] is subprocess.DEVNULL
        assert options["cwd"] == str(work)                   # also the question for its version: nowhere else
        assert not [name for name in options["env"] if name.upper().startswith("CASESTRATA_")]
    assert calls[1][0][-2:] == [str(copy), str(work / "mftecmd.csv")]
    assert ran.args[0][-2:] == ("{input}", "{output}")


def test_a_program_that_does_not_end_is_stopped(tmp_path, stand_in):
    stand_in("slow")
    work = tmp_path / "work"
    work.mkdir()
    (work / "input").write_bytes(b"x")
    ran = tools.run(tools.adapter("mftecmd"), work / "input", work, timeout=2)
    assert ran.exit_code == -1 and ran.output is None and "no end after 2 seconds" in ran.said


@pytest.mark.parametrize("setting", ['["{output}"]', '["{input}"]', "[]", "not json", '["{input}", 3, "{output}"]', '"{input} {output}"'])
def test_arguments_of_a_persons_own_must_name_what_goes_in_and_what_comes_out(tmp_path, stand_in, monkeypatch, setting):
    monkeypatch.setenv("CASESTRATA_TOOL_MFTECMD_ARGS", setting)
    with pytest.raises(CaseStrataError) as caught:
        tools.run(tools.adapter("mftecmd"), tmp_path / "input", tmp_path)
    assert caught.value.code == "E_INVALID_PARAMS"


def test_the_adapters_read_what_a_tools_output_parser_reads():
    from casestrata.core.parsers import registry
    for found in tools.ADAPTERS.values():
        parser = registry.get(found.parser)
        assert parser is not None and parser.origin == "tool_output", found.name
        assert all(any(place in " ".join(arguments) for place in ("{input}", "{work}")) for _, arguments in found.steps)
    monkeypatch_free = tools.adapter("plaso")
    assert monkeypatch_free.programs == ("log2timeline", "psort") and monkeypatch_free.takes is None


# --- an engine that died -------------------------------------------------------------------------

def test_what_a_dead_engine_left_of_a_run_is_closed_and_its_copy_removed(case, evidence, stand_in):
    ingested(case, evidence)
    stream_id, _, lineage, sha256 = mft_stream(case)
    with closing(connect.open_evidence(case, "engine")) as conn:
        root = roots.get_root(conn, 1)
        name = ids.member_lineage(lineage, "tool/mftecmd/1/mftecmd.csv")
        with connect.immediate(conn):
            left = discover.record(conn, root, [discover.StreamEntry(name, "", 10)], parent_stream_id=stream_id,
                                   origin="tool_output")[0].stream_id
            conn.execute("insert into external_tool_runs (job_uid, tool, tool_sha256, args_json, input_stream_id, "
                         "input_sha256, output_stream_id, output_sha256, exit_code, started_at) values "
                         "('dead', 'mftecmd', ?, '[]', ?, ?, ?, ?, 0, '2026-12-01T00:00:00Z')",
                         (sha256, stream_id, sha256, left, sha256))
    assert query(case, "select origin, state from streams where stream_id = ?", left) == [("tool_output", "pending")]
    work = case / "spool" / "tool-dead"
    work.mkdir()
    (work / "input").write_bytes(b"a copy of evidence")
    assert run(case)                                          # the next engine: nothing to do but put this in order
    assert query(case, "select origin, state, state_reason from streams where stream_id = ?", left) == [
        ("tool_output", "blocked", TOOL_INTERRUPTED)]
    assert not work.exists()


def test_the_stream_a_tool_read_is_evidence_as_it_was_before(case, evidence, stand_in, capsys):
    """The tool's output hangs under the stream it read, as a member hangs under its archive. The
    stream is no archive for that: it counts in what the case has read, as before the tool ran."""
    from casestrata.core import scope

    def held():
        with closing(connect.open_evidence(case, "viewer")) as conn:
            found = scope.measure(conn)
        return {(host.host, item.id): item.status for host in found.hosts for item in host.items}

    ingested(case, evidence)
    before = held()
    mft = {key: status for key, status in before.items() if key[1] == "mft"}
    assert mft and set(mft.values()) == {"interpreted"}
    assert ask(case, mft_stream(case)[2], capsys=capsys).state == "finished"
    after = held()
    assert {key: status for key, status in after.items() if key[1] == "mft"} == mft
    assert set(before) <= set(after)                       # nothing the case had read is gone from the list
    assert any(key[1] == "tool_output" for key in after)   # and what the tool wrote is in it as a tool's output
