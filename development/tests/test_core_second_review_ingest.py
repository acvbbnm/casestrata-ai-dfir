"""Defects an independent review found in what the engine does around evidence (2026-12-01): each is
made to happen here first, then closed.

- an external tool was started with the engine's whole environment (the MCP token among it), what it
  printed was kept whole in memory, it had no memory limit, and while it ran the engine gave no sign
  of life and could not be asked to stop
- output of a tool that could not be read back ended the engine
- the pass that reads a tar's companion files ahead walked a tar of any number of members, and left
  its copies in the spool when the job was stopped
- the same bytes under two roots were read once, also for files whose records do not say which
  machine they are from (a shortcut, a prefetch file, $MFT, $J): the second collection had no events
- a Velociraptor results file that is one JSON array was not recognised, and any file without a line
  break under ``results/`` was
"""
from __future__ import annotations

import io
import json
import os
import sys
import tarfile
import threading
import time
import tracemalloc
from contextlib import closing
from pathlib import Path

import pytest

import lnk_build
from casestrata.core import connect, control
from casestrata.core.accessor import archive
from casestrata.core.accessor import spool as spool_mod
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.accessor.spool import Blocked, Spool
from casestrata.core.ingest import tools
from casestrata.core.ingest.engine import Engine
from casestrata.core.parsers import registry
from casestrata.core.store import casedir
from test_core_engine import case, ingest, job, query, run  # noqa: F401  (``case`` is a fixture)
from test_core_external_tools import ask, evidence, ingested, mft_stream, stand_in  # noqa: F401  (fixtures)

# What stands in for a tool here: <mode> <the file to read> <the file to write>
PROGRAM = r'''
import json, os, sys, time
mode, source, out = sys.argv[1:4]
note = os.path.join(os.path.dirname(out), "..", "note-" + mode + ".json")
if mode == "env":
    with open(out, "w", encoding="utf-8") as f:
        json.dump(dict(os.environ), f)
elif mode == "loud":
    block = "x" * 65536
    for _ in range(512):                      # 32 MiB on each of the two
        sys.stdout.write(block)
        sys.stderr.write(block)
    sys.stdout.write("the last words")
    with open(out, "w") as f:
        f.write("done")
elif mode == "slow":
    with open(os.environ["TEMP" if os.name == "nt" else "TMPDIR"] + "/pid", "w") as f:
        f.write(str(os.getpid()))
    time.sleep(120)
elif mode == "hog":
    held = bytearray(1 << 30)
    with open(out, "w") as f:
        f.write("done")
'''


@pytest.fixture
def program(tmp_path, monkeypatch):
    script = tmp_path / "program.py"
    script.write_text(PROGRAM, encoding="utf-8")
    monkeypatch.setenv("CASESTRATA_TOOL_MFTECMD", sys.executable)

    def set_mode(mode: str) -> tuple[Path, Path]:
        monkeypatch.setenv("CASESTRATA_TOOL_MFTECMD_ARGS", json.dumps(["-I", str(script), mode, "{input}", "{output}"]))
        work = tmp_path / f"work-{mode}"
        work.mkdir()
        (work / "input").write_bytes(b"a copy")
        return work / "input", work
    return set_mode


def alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)      # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = ctypes.c_ulong()
        ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(handle)
        return code.value == 259                                             # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


# --- an external tool -----------------------------------------------------------------------------

def test_a_tool_is_not_given_what_the_engine_was_started_with(program, monkeypatch):
    monkeypatch.setenv("CASESTRATA_MCP_TOKEN", "a-token-of-the-mcp-server")
    monkeypatch.setenv("CASESTRATA_RULES", "C:\\rules")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "a-key-of-the-person")
    monkeypatch.setenv("GITHUB_TOKEN", "another")
    copy, work = program("env")
    ran = tools.run(tools.adapter("mftecmd"), copy, work)
    assert ran.exit_code == 0 and ran.output is not None
    seen = json.loads(ran.output.read_text(encoding="utf-8"))
    names = {name.upper() for name in seen}
    assert not [name for name in names if name.startswith("CASESTRATA_")]
    assert not names & {"AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"}
    assert "a-token-of-the-mcp-server" not in json.dumps(seen)
    assert "PATH" in names                                       # what a program needs to run at all is there
    if os.name == "nt":
        assert "SYSTEMROOT" in names
    temp = seen.get("TEMP") or seen.get("TMPDIR")
    assert temp and os.path.samefile(temp, work)                 # what it leaves in "the temporary folder" goes with the run


def test_what_a_tool_prints_is_not_kept_whole(program):
    copy, work = program("loud")
    tracemalloc.start()
    try:
        ran = tools.run(tools.adapter("mftecmd"), copy, work)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert ran.exit_code == 0 and ran.output is not None
    assert len(ran.said) <= tools.OUTPUT_TAIL and "the last words" in ran.said
    assert peak < 16 * 2**20, f"{peak} bytes were held for 64 MiB of output"


def test_the_engine_is_heard_while_a_tool_runs_and_a_stop_ends_the_tool(program, tmp_path):
    copy, work = program("slow")
    ticks = []

    def tick():
        ticks.append(time.monotonic())
        if (work / "pid").exists() and len(ticks) >= 3:
            raise KeyboardInterrupt("stop")                      # what the engine's own tick raises is its own
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        tools.run(tools.adapter("mftecmd"), copy, work, tick=tick)
    assert time.monotonic() - started < 60
    assert len(ticks) >= 3
    pid = int((work / "pid").read_text())
    deadline = time.monotonic() + 10
    while alive(pid) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not alive(pid)


def test_a_tool_that_takes_more_memory_than_it_may_is_ended(program):
    copy, work = program("hog")
    ran = tools.run(tools.adapter("mftecmd"), copy, work, memory=256 * 2**20)
    assert ran.exit_code != 0 and ran.output is None


def test_output_of_a_tool_that_cannot_be_read_back_does_not_end_the_engine(case, evidence, stand_in, capsys, monkeypatch):  # noqa: F811
    ingested(case, evidence)
    _, key, _, _ = mft_stream(case)
    real = Spool.stream
    calls = []

    def unreadable(self, chunks, **options):
        calls.append(options)
        if len(calls) == 1:                                      # the copy of the original, for the program to read
            return real(self, chunks, **options)
        raise Blocked("av_or_acl", "the file is held by another program")
    monkeypatch.setattr(Spool, "stream", unreadable)
    done = ask(case, key, capsys=capsys)                         # the engine ran the job and came back
    monkeypatch.setattr(Spool, "stream", real)
    assert len(calls) == 2
    assert done.state == "finished", (done.state, done.error_code, done.error_detail)
    assert done.result["tool_run"]["exit_code"] == 0 and done.result["tool_run"]["output"] is None
    assert query(case, "select exit_code, output_stream_id, output_sha256 from external_tool_runs") == [(0, None, None)]
    with closing(connect.open_control(case)) as conn:
        said = [event.message for event in control.events(conn, done.job_uid)]
    assert any("av_or_acl" in line for line in said)
    assert not list((case / "spool").glob("tool-*"))


def test_output_of_a_tool_larger_than_a_member_may_be_is_not_taken(case, evidence, stand_in, capsys):  # noqa: F811
    ingested(case, evidence)
    _, key, _, _ = mft_stream(case)
    from casestrata.core import cli
    assert cli.main(["tool", str(case), "mftecmd", key]) == 0
    job_uid = capsys.readouterr().out.strip().splitlines()[-1]
    assert Engine(case, workers=2, archive_limits={"member_bytes": 64}).run(once=True)
    done = job(case, job_uid)
    assert done.state == "finished" and done.result["tool_run"]["output"] is None
    assert query(case, "select count(*) from streams where origin = 'tool_output'") == [(0,)]


def test_a_stop_asked_while_a_tool_runs_ends_the_job_as_cancelled(case, evidence, stand_in, capsys, tmp_path):  # noqa: F811
    ingested(case, evidence)
    _, key, _, _ = mft_stream(case)
    saw = stand_in("slow")                                       # thirty seconds: far longer than the test waits
    from casestrata.core import cli
    assert cli.main(["tool", str(case), "mftecmd", key]) == 0
    job_uid = capsys.readouterr().out.strip().splitlines()[-1]
    engine = threading.Thread(target=lambda: Engine(case, workers=2).run(once=True), daemon=True)
    started = time.monotonic()
    engine.start()
    while not saw.exists() and time.monotonic() - started < 30:
        time.sleep(0.05)
    assert saw.exists(), "the program was started"
    with closing(connect.open_control(case)) as conn:
        before = control.engine_state(conn).heartbeat_at
        control.cancel(conn, job_uid)
    engine.join(20)
    assert not engine.is_alive(), "the engine came back long before the program would have ended"
    assert time.monotonic() - started < 25
    assert job(case, job_uid).state == "cancelled"
    assert query(case, "select count(*) from streams where origin = 'tool_output'") == [(0,)]
    assert not list((case / "spool").glob("tool-*"))
    with closing(connect.open_control(case)) as conn:
        assert control.engine_state(conn).heartbeat_at >= before


# --- a tar's files read ahead ---------------------------------------------------------------------

def tar_of(members: list[tuple[str, bytes]]) -> SpooledSource:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as made:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            made.addfile(info, io.BytesIO(data))
    data = buffer.getvalue()
    import hashlib
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


@pytest.fixture
def a_spool(tmp_path):
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return Spool(folder)


def test_the_pass_ahead_of_a_tar_stops_where_the_import_stops_listing(a_spool):
    source = tar_of([(f"logs/{n}.log", b"x") for n in range(60)] + [("etc/hostname", b"web01\n")])
    asked = []

    def wanted(lineage: str) -> bool:
        asked.append(lineage)
        return lineage.endswith("hostname")
    whole = archive.tar_along(source, "root:kape/c.tar", wanted, a_spool)
    assert whole.whole and list(whole.found) == ["root:kape/c.tar!etc/hostname"] and len(asked) == 61
    for copy in whole.found.values():
        copy.discard()
    asked.clear()
    cut = archive.tar_along(source, "root:kape/c.tar", wanted, a_spool, members=10)
    assert not cut.found and cut.whole is False        # not seen to its end: a stream that wanted a file says it went without
    assert len(asked) == 10


def test_a_stop_during_the_pass_ahead_leaves_nothing_in_the_spool(a_spool, monkeypatch):
    monkeypatch.setattr(spool_mod, "MEMORY_MAX", 8)              # so that a copy is a file
    source = tar_of([("etc/hostname", b"web01.example.org\n"), ("var/db/app.db-wal", b"w" * 64)]
                    + [(f"logs/{n}.log", b"x") for n in range(600)])

    class Stop(Exception):
        pass

    def tick():
        raise Stop
    with pytest.raises(Stop):
        archive.tar_along(source, "root:kape/c.tar", lambda lineage: not lineage.endswith(".log"), a_spool, tick)
    assert os.listdir(a_spool.folder) == []


# --- the same bytes in two collections ------------------------------------------------------------

def shortcut_under(folder: Path, *names: str) -> None:
    data = lnk_build.lnk(machine=None)          # as one made on neither machine: it names none
    for name in names:
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def test_a_file_whose_records_name_no_machine_is_read_in_each_collection_it_is_in(case, tmp_path):  # noqa: F811
    """Two machines, each with the shortcut the intruder dropped, byte for byte the same: closed as a
    copy, the second machine had no event of it."""
    first, second = tmp_path / "ws01", tmp_path / "ws02"
    shortcut_under(first, "Users/kim/Desktop/tool.lnk", "Users/kim/Recent/tool.lnk")
    shortcut_under(second, "Users/lee/Desktop/tool.lnk")
    ingest(case, first, "ws01")
    ingest(case, second, "ws02")
    rows = query(case, "select r.label, s.parser, s.duplicate_of is not null, s.events_emitted > 0 from streams s "
                       "join evidence_roots r on r.root_id = s.root_id where s.lineage like '%.lnk' order by s.stream_id")
    assert rows == [("ws01", "lnk", 0, 1), ("ws01", "lnk", 1, 0),     # twice in one collection: read once
                    ("ws02", "lnk", 0, 1)]                            # in another collection: that collection's own
    per_root = query(case, "select r.label, count(*) from events e join streams s on s.stream_id = e.stream_id "
                           "join evidence_roots r on r.root_id = s.root_id where e.artifact = 'lnk' group by r.label")
    assert [label for label, _ in per_root] == ["ws01", "ws02"] and per_root[0][1] == per_root[1][1] > 0


def test_a_log_that_names_its_machine_is_still_read_once_for_two_collections(case, tmp_path):  # noqa: F811
    line = b"plain line of a log\nand another\n"
    for name in ("first", "second"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "app.txt").write_bytes(line)
    ingest(case, tmp_path / "first", "first")
    ingest(case, tmp_path / "second", "second")
    assert query(case, "select duplicate_of is not null from streams where lineage like '%app.txt' "
                       "order by stream_id") == [(0,), (1,)]


def test_the_parsers_whose_records_name_no_machine_say_so():
    marked = sorted(p.name for p in registry.PARSERS if getattr(p, "root_bound", False))
    assert marked == ["lnk", "mft", "prefetch", "usn"]


# --- Velociraptor ---------------------------------------------------------------------------------

@pytest.mark.parametrize(("head", "taken"), [
    (b'{"Name":"a.exe"}\n{"Name":"b.exe"}\n', True),
    (b'[{"Name":"a.exe"},{"Name":"b.exe"}]', True),              # an older collector: one array
    (b'[\r\n  {"Name":"a.exe"}\r\n]\r\n', True),
    (b"\xef\xbb\xbf[]", True),
    (b"", True),                                                 # a source that gave no rows
    (b"   \n", True),
    (b"MZ\x90\x00\x03\x00\x00\x00\x04", False),                   # no line break, and no JSON
    (b"x" * 5000, False),
    (b"plain text without an end of line", False),
    (b"[1, 2, 3]", False),                                       # an array, but not of rows
    (b'"a text"', False),
])
def test_a_results_file_is_taken_for_what_it_holds(head, taken):
    parser = registry.get("velociraptor")
    assert (parser.sniff_path(head[:4096], "root:kape/c/results/Windows.System.Pslist.json") > 0) is taken
    assert parser.sniff_path(head[:4096], "root:kape/c/other/Windows.System.Pslist.json") == 0.0


def test_a_results_file_that_is_one_array_is_read(tmp_path):
    import hashlib

    from casestrata.core.parsers import ParseContext, RawRecord
    data = b'[{"Name":"a.exe","Pid":4},{"Name":"b.exe","Pid":8}]'
    lineage = "root:kape/c/results/Windows.System.Pslist.json"
    choice = registry.choose(data[:4096], "Windows.System.Pslist.json", registry.PARSERS, lineage)
    assert choice.parser is not None and choice.parser.name == "velociraptor"
    records = [r for r in choice.parser.parse(SpooledSource(hashlib.sha256(data).digest(), len(data), data),
                                              ParseContext(lineage, "Windows.System.Pslist.json")) if isinstance(r, RawRecord)]
    assert len(records) == 2


# --- a person asks a job to stop ------------------------------------------------------------------

def test_a_person_can_ask_a_job_to_stop_at_the_command_line(case, evidence, stand_in, capsys):  # noqa: F811
    """The engine heeds a stop that was asked for (its workers, an external tool, the rules process),
    and nothing a person has could ask: the manual sent them to a screen that is not there."""
    from casestrata.core import cli

    ingested(case, evidence)
    _, key, _, _ = mft_stream(case)
    saw = stand_in("slow")
    assert cli.main(["tool", str(case), "mftecmd", key]) == 0
    job_uid = capsys.readouterr().out.strip().splitlines()[-1]
    engine = threading.Thread(target=lambda: Engine(case, workers=2).run(once=True), daemon=True)
    started = time.monotonic()
    engine.start()
    while not saw.exists() and time.monotonic() - started < 30:
        time.sleep(0.05)
    assert saw.exists(), "the program was started"
    assert cli.main(["jobs", str(case), job_uid, "--cancel"]) == 0
    shown = capsys.readouterr().out
    assert '"state": "running"' in shown and "cancel requested" in shown        # asked: the engine does the stopping
    engine.join(20)
    assert not engine.is_alive() and job(case, job_uid).state == "cancelled"

    # one that waits is cancelled at once, one that has ended stays as it ended, and a job must be named
    assert cli.main(["tool", str(case), "mftecmd", key]) == 0
    waiting = capsys.readouterr().out.strip().splitlines()[-1]
    assert cli.main(["jobs", str(case), waiting, "--cancel"]) == 0
    assert '"state": "cancelled"' in capsys.readouterr().out and job(case, waiting).state == "cancelled"
    assert cli.main(["jobs", str(case), job_uid, "--cancel"]) == 0              # late: not an error
    capsys.readouterr()
    assert cli.main(["jobs", str(case), "--cancel"]) != 0
    assert "E_INVALID_PARAMS" in capsys.readouterr().err
