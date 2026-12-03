"""The first alpha test with a real case (2026-12-01), what an external tool leaves as its output: the
engine opened the file at the place of the output whatever it was. A program (or what the evidence
made it do) that left a link there had the engine read another file of the PC into the case as
evidence: a symbolic link to it, or a second name of it (a hard link), which is a regular file to
every check but the count of its names.

What is taken is a regular file with one name, in the run's own work folder, and the file that was
looked at is the file that is opened. Anything else is said in the job's log and gives no stream.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

import mft_build
from casestrata.core import cli, connect, control
from casestrata.core.ingest import tools
from casestrata.core.ingest.engine import Engine
from casestrata.core.store import casedir

HEAD = "EntryNumber,SequenceNumber,ParentPath,FileName,Created0x10,LastModified0x10\n"
ROW = "7,1,.\\Users\\kim,of-the-pc.txt,2026-11-21 09:00:00.0000000,2026-11-21 09:00:01.0000000\n"

# What stands in for MFTECmd: <mode> <a file of the PC> <the file to read> <the file to write>
STAND_IN = r'''
import os, sys
mode, other, source, out = sys.argv[1:5]
if mode == "own":
    with open(out, "w", encoding="utf-8") as f:
        f.write(open(other, encoding="utf-8").read())
elif mode == "hard":
    os.link(other, out)
elif mode == "symbolic":
    os.symlink(other, out)
'''


def junction(link: Path, target: Path) -> None:
    if os.name != "nt":
        link.symlink_to(target, target_is_directory=True)
        return
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


def symbolic(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except OSError:
        pytest.skip("this account may not make symbolic links")


@pytest.fixture
def work(tmp_path) -> Path:
    folder = tmp_path / "work"
    folder.mkdir()
    return folder


@pytest.fixture
def of_the_pc(tmp_path) -> Path:
    """A file of the PC that is no output of any program: one that parses, so that it would be ingested."""
    path = tmp_path / "of-the-pc.csv"
    path.write_text(HEAD + ROW, encoding="utf-8")
    return path


def refused(path: Path, work: Path) -> str:
    with pytest.raises(tools.Refused) as caught:
        tools.open_output(path, work).close()
    return caught.value.reason


# --- the file at the place of the output -----------------------------------------------------------

def test_a_file_the_program_wrote_is_opened(work):
    (work / "out.csv").write_bytes((HEAD + ROW).encode())
    with tools.open_output(work / "out.csv", work) as handle:
        assert handle.read() == (HEAD + ROW).encode()


def test_what_the_system_says_is_a_link_is_not_opened(work, monkeypatch):
    """Where this account may make no symbolic link: the answer of the system for one."""
    import stat as stat_module

    (work / "out.csv").write_bytes((HEAD + ROW).encode())
    real = os.lstat

    class AsLink:
        def __init__(self, found):
            self._found = found
            self.st_mode = stat_module.S_IFLNK | 0o777

        def __getattr__(self, name):
            return getattr(self._found, name)
    monkeypatch.setattr(tools.os, "lstat", lambda path, *a, **k: AsLink(real(path, *a, **k)))
    monkeypatch.setattr(tools.os, "open", lambda *a, **k: pytest.fail("a link is not opened"))
    assert refused(work / "out.csv", work) == tools.LINK


def test_a_second_name_of_another_file_is_not_taken(work, of_the_pc):
    os.link(of_the_pc, work / "out.csv")
    assert (work / "out.csv").is_file() and (work / "out.csv").read_text(encoding="utf-8") == HEAD + ROW   # as before
    assert refused(work / "out.csv", work) == tools.HARD_LINK


def test_a_symbolic_link_is_not_followed(work, of_the_pc):
    symbolic(work / "out.csv", of_the_pc)
    assert refused(work / "out.csv", work) == tools.LINK


def test_a_path_that_leads_out_of_the_work_folder_is_not_taken(work, tmp_path, of_the_pc):
    junction(work / "sub", tmp_path)
    assert (work / "sub" / "of-the-pc.csv").is_file()
    assert refused(work / "sub" / "of-the-pc.csv", work) == tools.OUTSIDE


def test_a_folder_or_nothing_at_the_place_is_no_output(work):
    (work / "out.csv").mkdir()
    assert refused(work / "out.csv", work) == tools.SPECIAL
    with pytest.raises(OSError):
        tools.open_output(work / "none.csv", work)


def test_the_file_that_was_looked_at_is_the_file_that_is_opened(work, of_the_pc, monkeypatch):
    """Between the look and the open another file is put there: what is opened is not what was looked at."""
    (work / "out.csv").write_text(HEAD, encoding="utf-8")
    real = os.open

    def swapped(path, flags, *a, **k):
        os.remove(work / "out.csv")
        (work / "out.csv").write_text(HEAD + ROW, encoding="utf-8")
        (work / "keep").write_text("so that the number of the removed file is not given again", encoding="utf-8")
        return real(path, flags, *a, **k)
    (work / "first").write_text("x", encoding="utf-8")
    monkeypatch.setattr(tools.os, "open", swapped)
    with pytest.raises(tools.Refused) as caught:
        tools.open_output(work / "out.csv", work).close()
    assert caught.value.reason in (tools.CHANGED, tools.HARD_LINK)


# --- a run ----------------------------------------------------------------------------------------

@pytest.fixture
def stand_in(tmp_path, monkeypatch, of_the_pc):
    script = tmp_path / "stand_in.py"
    script.write_text(STAND_IN, encoding="utf-8")
    monkeypatch.setenv("CASESTRATA_TOOL_MFTECMD", sys.executable)

    def set_mode(mode: str) -> None:
        monkeypatch.setenv("CASESTRATA_TOOL_MFTECMD_ARGS",
                           json.dumps(["-I", str(script), mode, str(of_the_pc), "{input}", "{output}"]))
    return set_mode


@pytest.mark.parametrize("mode, reason", [("hard", "tool_output_hard_link"), ("symbolic", "tool_output_link")])
def test_a_run_whose_output_is_a_link_gives_no_output_and_says_why(work, stand_in, mode, reason, tmp_path):
    if mode == "symbolic":
        symbolic(tmp_path / "probe", tmp_path / "of-the-pc.csv")
    stand_in(mode)
    (work / "input").write_bytes(b"x")
    ran = tools.run(tools.adapter("mftecmd"), work / "input", work)
    assert (ran.exit_code, ran.output, ran.refused) == (0, None, reason)


def test_a_run_that_wrote_its_own_file_has_it(work, stand_in):
    stand_in("own")
    (work / "input").write_bytes(b"x")
    ran = tools.run(tools.adapter("mftecmd"), work / "input", work)
    assert (ran.exit_code, ran.output, ran.refused) == (0, work / "mftecmd.csv", None)


# --- through the engine ---------------------------------------------------------------------------

@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "$MFT").write_bytes(mft_build.volume({42: mft_build.entry(42, "payload.exe")}))
    with closing(connect.open_control(folder)) as conn:
        control.request(conn, "register_root", {"path": str(evidence), "label": "kape", "source_class": "collection"},
                        requested_by="human", approval_uid="apr_1")
    assert Engine(folder, workers=2).run(once=True)
    with closing(connect.open_control(folder)) as conn:
        control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
    assert Engine(folder, workers=2).run(once=True)
    return folder


def asked(case, capsys) -> tuple[control.Job, list[str]]:
    with closing(connect.open_evidence(case, "viewer")) as conn:
        (lineage,), = conn.execute("SELECT lineage FROM streams WHERE parser = 'mft'").fetchall()
    assert cli.main(["tool", str(case), "mftecmd", lineage]) == 0
    job_uid = capsys.readouterr().out.strip().splitlines()[-1]
    assert Engine(case, workers=2).run(once=True)
    with closing(connect.open_control(case)) as conn:
        return control.get(conn, job_uid), [e.message for e in control.events(conn, job_uid) if e.level == "warning"]


def tool_streams(case) -> list[tuple]:
    with closing(connect.open_evidence(case, "viewer")) as conn:
        return conn.execute("SELECT state, origin FROM streams WHERE lineage LIKE '%!tool/%'").fetchall()


def test_a_file_of_the_pc_does_not_become_evidence_through_a_hard_link(case, stand_in, capsys):
    stand_in("hard")
    done, said = asked(case, capsys)
    assert done.state == "finished" and done.result["tool_run"]["output"] is None
    assert tool_streams(case) == []
    assert len(said) == 1 and "tool_output_hard_link" in said[0]
    with closing(connect.open_evidence(case, "viewer")) as conn:
        assert conn.execute("SELECT output_stream_id, output_sha256, exit_code FROM external_tool_runs").fetchall() == \
            [(None, None, 0)]
        assert conn.execute("SELECT count(*) FROM streams WHERE origin = 'tool_output'").fetchone()[0] == 0
    assert not [child for child in (case / "spool").iterdir() if child.name.startswith("tool-")]


def test_the_same_file_written_by_the_program_is_evidence_of_a_tool(case, stand_in, capsys):
    stand_in("own")
    done, said = asked(case, capsys)
    assert done.state == "finished" and done.result["tool_run"]["output"]["state"] == "completed"
    assert tool_streams(case) == [("completed", "tool_output")] and said == []
