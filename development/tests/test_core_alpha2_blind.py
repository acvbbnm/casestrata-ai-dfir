"""The second alpha test (2026-12-02): two things that were in the evidence and that nothing said.

A memory dump under a name of its own (``ransomcare5.dmp``, 344 MB) matched no entry of the artifact table,
which knew ``memory.dmp`` alone: no request to analyze it was made. And ``ntds.dit`` was read to its end by
the ESE parser with no record of it interpreted (``completed``, ``records_ok = 0``): the ledger said the file
was done, and no screen said that nothing had come of it.

    a ``*.dmp`` anywhere is a memory image, unless it is where crash dumps are kept
    ``*.vmem``, ``*.mem``, ``*.lime`` and ``*.aff4`` are memory images
    an ESE database read to no record is asked about (``read_no_records``), by host, with its path
"""
from __future__ import annotations

from contextlib import closing

import pytest

from casestrata.core import connect, expect, frames
from casestrata.core.normalize import artifacts
from query_case import Case, rec, reader
from test_core_engine import case, ingest  # noqa: F401

__all__ = ["case"]


def held(path: str) -> set[str]:
    return {entry.id for entry in artifacts.table().entries_for(artifacts.path_of(path), None)}


@pytest.mark.parametrize("path", [
    "root:mem/ransomcare5.dmp", "root:mem/unpacked/RansomCare5.DMP", "root:kape/c/Windows/MEMORY.DMP",
    "root:mem/win10.vmem", "root:mem/host.mem", "root:mem/web01.lime", "root:mem/dc01.aff4", "root:mem/dump.raw"])
def test_a_memory_image_is_one_under_any_name(path):
    assert "memory_images" in held(path), path


@pytest.mark.parametrize("path", [
    "root:kape/c/Windows/Minidump/091920-8203-01.dmp", "root:kape/c/Windows/LiveKernelReports/WATCHDOG/w.dmp",
    "root:kape/c/Users/kim/AppData/Local/CrashDumps/chrome.exe.4412.dmp", "root:kape/c/ProgramData/x/app.mdmp",
    # where a browser and Windows Error Reporting keep the dumps of a program that stopped
    "root:kape/c/Users/kim/AppData/Local/Google/Chrome/User Data/Crashpad/reports/1f2e.dmp",
    "root:kape/c/ProgramData/Microsoft/Windows/WER/ReportQueue/AppCrash_x/triagedump.dmp",
    "root:kape/c/Users/kim/AppData/Local/Microsoft/Windows/WER/ReportArchive/AppCrash_y/minidump.dmp",
    "root:kape/c/Users/kim/AppData/Roaming/Mozilla/Firefox/Crash Reports/pending/a.dmp"])
def test_a_crash_dump_is_no_memory_image(path):
    found = held(path)
    assert "crash_dumps" in found and "memory_images" not in found, path


def codes(conn) -> dict[str, list]:
    out: dict[str, list] = {}
    for item in expect.collection_requests(conn).items:
        out.setdefault(item.code, []).append(item)
    return out


def test_a_memory_dump_of_any_name_is_asked_to_be_analyzed(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "ransomcare5.dmp").write_bytes(b"PAGEDU64" + bytes(8192))
    assert ingest(case, folder).state == "finished"
    with closing(connect.open_evidence(case, "viewer")) as ev:
        found = codes(ev)
    assert len(found.get("memory_not_analyzed", [])) == 1
    assert found["memory_not_analyzed"][0].artifact == "memory_images"


def test_a_crash_dump_alone_asks_for_no_memory_analysis(case, tmp_path):
    folder = tmp_path / "evidence" / "Windows" / "Minidump"
    folder.mkdir(parents=True)
    (folder / "091920-8203-01.dmp").write_bytes(b"PAGEDU64" + bytes(8192))
    assert ingest(case, tmp_path / "evidence").state == "finished"
    with closing(connect.open_evidence(case, "viewer")) as ev:
        assert "memory_not_analyzed" not in codes(ev)


# --- a database read to no record ---------------------------------------------------------------------

def test_a_database_read_to_its_end_with_no_record_is_asked_about(tmp_path):
    case = Case(tmp_path)
    case.stream([rec("a", attrs={"record_id": 1})])
    case.stream([], artifact="ese", name="dc01/Windows/NTDS/ntds.dit")
    with reader(case) as ev:
        found = codes(ev)
    (line,) = found["read_no_records"]
    assert line.action == "tool" and line.artifact == "ese"
    assert line.paths == ("root:kape/dc01/Windows/NTDS/ntds.dit",) and line.refs and line.refs[0].startswith("st:")
    assert "0건" in line.request and "없다" in line.request


def test_the_databases_of_one_host_are_one_line(tmp_path):
    case = Case(tmp_path)
    case.stream([], artifact="ese", name="Windows/NTDS/ntds.dit")
    case.stream([], artifact="ese", name="Users/kim/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat")
    with reader(case) as ev:
        (line,) = codes(ev)["read_no_records"]
    assert len(line.paths) == 2


def test_a_database_that_gave_records_and_an_empty_log_are_not_asked_about(tmp_path):
    case = Case(tmp_path)
    case.stream([rec("a", artifact="ese", channel="srum")], artifact="ese", name="Windows/System32/sru/SRUDB.dat")
    case.stream([], artifact="evtx", name="HardwareEvents.evtx")          # a log nothing was written to
    with reader(case) as ev:
        assert "read_no_records" not in codes(ev)


def test_a_database_that_was_cut_short_with_no_record_is_asked_about_too(tmp_path):
    case = Case(tmp_path)
    out = case.open("ese", name="Windows/NTDS/ntds.dit")
    out.add(frames.ParseIssue("bad_page", lost=3))
    out.seal(frames.End(0, 3))
    with reader(case) as ev:
        assert len(codes(ev)["read_no_records"]) == 1
