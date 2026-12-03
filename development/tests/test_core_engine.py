"""The engine loop and the Phase A gates (docs/spec/05_DESIGN_SPEC.md 5, 7.4, 16):
no partial rows visible after a worker, the engine or the disk fails; a poison file does not stop
the others; the evidence folder is left as it was; the same input gives the same IDs."""
from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
import textwrap
import threading
import time
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import CORE_VERSION, connect, control, ids, normalize, seal, worker
from casestrata.core.accessor import discover, roots, spool
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import engine, lock, supervisor, writer
from casestrata.core.ingest.engine import Engine
from casestrata.core.parsers import registry
from casestrata.core.store import casedir

REPO = Path(__file__).resolve().parent.parent
ENTRY = worker.command()
LAST = "raise SystemExit(worker._entry())\n"
VISIBLE = "stream_id not in (select stream_id from streams where sealed = 0)"
BINARY = bytes(range(256))  # no text by any reading: no parser takes it


def parsing_lines(body: str) -> str:
    return ("import os, sys, time\nfrom casestrata.core.parsers import text, RawRecord, ParseIssue\n"
            "def parse(self, src, ctx):\n" + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
            + "\n    yield from ()\ntext.TextParser.parse = parse\n")


def parsing(body: str):
    """The command of a worker whose text parser is ``body``."""
    lines = parsing_lines(body)
    return lambda: [*ENTRY[:3], worker.BOOT.removesuffix(LAST) + lines + LAST, ENTRY[4]]


# A parser that reads lines like the real one and fails on a file that says so.
MOODY = """
    data = src.open().read()
    if data.startswith(b'POISON'):
        raise RuntimeError('this file kills its parser')
    at = 0
    for line in data.splitlines(keepends=True):
        if data.startswith(b'SLOW'):
            time.sleep(0.05)
        yield RawRecord(f'off:{at}', {'text': line.decode().strip()}, line)
        at += len(line)
"""


PASSPHRASE = "correct horse battery"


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
    (folder / "logs" / "auth.log").write_bytes(b"sshd accepted\nsshd failed\n")
    (folder / "notes.txt").write_bytes("메모 한 줄\n".encode())
    (folder / "disk.bin").write_bytes(BINARY)
    return folder


def ask_root(case, path, label="kape", source_class="collection") -> str:
    with closing(connect.open_control(case)) as conn:
        return control.request(conn, "register_root", {"path": str(path), "label": label, "source_class": source_class},
                               requested_by="human", approval_uid="apr_1").job_uid


def ask_ingest(case, root_id=1) -> str:
    with closing(connect.open_control(case)) as conn:
        return control.request(conn, "ingest", {"root_id": root_id}, requested_by="human").job_uid


def run(case, **options) -> bool:
    options.setdefault("workers", 2)
    return Engine(case, **options).run(once=True)


def ingest(case, path, label="kape", **options) -> control.Job:
    """Register ``path`` and ingest it; the ingest job as it ended."""
    ask_root(case, path, label)
    assert run(case, **options)
    with closing(connect.open_evidence(case, "viewer")) as conn:
        root_id = [root.root_id for root in roots.list_roots(conn) if root.label == label][0]
    job_uid = ask_ingest(case, root_id)
    assert run(case, **options)
    return job(case, job_uid)


def job(case, job_uid) -> control.Job:
    with closing(connect.open_control(case)) as conn:
        return control.get(conn, job_uid)


def query(case, sql: str, *args) -> list[tuple]:
    with closing(connect.open_evidence(case, "viewer")) as conn:
        return conn.execute(sql, args).fetchall()


def ledger(case) -> dict[str, tuple]:
    return {lineage: tuple(rest) for lineage, *rest in query(
        case, "select lineage, state, state_reason, sealed, records_ok, attempts from streams order by stream_id")}


def states(case) -> dict[str, str]:
    return {lineage: row[0] for lineage, row in ledger(case).items()}


def visible_events(case) -> int:
    return query(case, f"select count(*) from events where {VISIBLE}")[0][0]


def warnings(case) -> list[tuple]:
    return query(case, "select s.lineage, w.kind, w.severity, w.reason, w.count from ingest_warnings w "
                       "join streams s using (stream_id) order by s.stream_id, w.kind, w.reason")


def snapshot(folder: Path) -> dict[str, tuple]:
    return {str(path.relative_to(folder)): (path.stat().st_size, path.stat().st_mtime_ns,
                                           hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None)
            for path in sorted(folder.rglob("*"))}


def spooled(case) -> list[str]:
    return os.listdir(case / "spool")


# --- jobs ----------------------------------------------------------------------------------------

def test_a_root_is_registered_by_the_engine_for_a_human_with_an_approval(case, evidence):
    with closing(connect.open_control(case)) as conn:  # what the files are is not said: a collection
        job_uid = control.request(conn, "register_root", {"path": str(evidence), "label": "kape"},
                                  requested_by="human", approval_uid="apr_1").job_uid
    assert run(case)
    done = job(case, job_uid)
    assert (done.state, done.result) == ("finished", {"root_id": 1, "label": "kape"})
    assert query(case, "select label, registered_path, approval_uid, source_class from evidence_roots") == [
        ("kape", str(evidence), "apr_1", "collection")]


def test_a_root_is_not_registered_without_an_approval(case, evidence):
    """Phase E (E7): an AI may propose a root and a person's signed approval lets it in; with no approval
    nothing is registered. The engine does not open the analysis database, so a made-up approval ID is
    for ``verify-seals`` to find (``unapproved``), as for every other request."""
    with closing(connect.open_control(case)) as conn:
        params = {"path": str(evidence), "label": "kape"}
        bare = control.request(conn, "register_root", params, requested_by="human").job_uid
        asked = control.request(conn, "register_root", params, requested_by="ai").job_uid
        with pytest.raises(CaseStrataError) as forged:   # an AI cannot bring an approval ID of its own
            control.request(conn, "register_root", params, requested_by="ai", approval_uid="apr_made_up")
        assert forged.value.code == "E_HUMAN_ONLY"
        with pytest.raises(sqlite3.IntegrityError):      # nor write a waiting-free AI job past the queue
            conn.execute("INSERT INTO jobs(job_uid, type, params_json, requested_by, state, created_at) "
                         "VALUES ('job_x', 'register_root', '{}', 'ai', 'queued', '2026-11-28T00:00:00Z')")
        assert {j.job_uid for j in control.list_jobs(conn)} == {bare, asked}
    assert job(case, asked).state == "awaiting_human"
    assert run(case)
    done = job(case, bare)
    assert (done.state, done.error_code) == ("failed", "E_HUMAN_ONLY")
    assert job(case, asked).state == "awaiting_human"   # nobody signed: it does not run
    assert query(case, "select count(*) from evidence_roots") == [(0,)]


def test_a_job_that_cannot_be_done_fails_and_the_next_one_runs(case, evidence, tmp_path):
    inside = ask_root(case, case / "exports", "inside")       # overlaps the case folder
    missing = ask_ingest(case, 7)                             # no such root
    with closing(connect.open_control(case)) as conn:
        other = control.request(conn, "export", {}, requested_by="human").job_uid  # not this engine's yet
    good = ask_root(case, evidence)
    assert run(case)
    assert [(job(case, uid).state, job(case, uid).error_code) for uid in (inside, missing, other, good)] == [
        ("failed", "E_OUTPUT_UNDER_INPUT"), ("failed", "E_ROOT_NOT_REGISTERED"), ("failed", "E_INVALID_PARAMS"),
        ("finished", None)]


def test_the_second_engine_of_a_case_does_nothing(case, evidence):
    job_uid = ask_root(case, evidence)
    with lock.acquire(case):
        assert run(case) is False
        assert job(case, job_uid).state == "queued"
        with closing(connect.open_control(case)) as conn:
            assert control.engine_state(conn) is None
    assert run(case) is True
    assert job(case, job_uid).state == "finished"


def test_the_engine_writes_down_who_it_is(case):
    assert run(case)
    with closing(connect.open_control(case)) as conn:
        state = control.engine_state(conn)
    assert (state.pid, state.engine_version) == (os.getpid(), CORE_VERSION)
    assert len(state.boot_token) == 32


# --- an ingest -----------------------------------------------------------------------------------

def test_a_folder_is_ingested(case, evidence):
    before = snapshot(evidence)
    done = ingest(case, evidence)
    assert done.state == "finished" and done.stage == "evidence"
    assert done.result == {"import_id": 1, "root_id": 1, "memory_limited": True,
                           "streams": {"completed": 2, "unsupported": 1},
                           "graph": {"derive_id": 1, "scanned": 3, "nodes": 0, "edges": 0}}
    assert ledger(case) == {
        "root:kape/disk.bin": ("unsupported", None, 0, 0, 0),
        "root:kape/notes.txt": ("completed", None, 1, 1, 1),
        "root:kape/logs/auth.log": ("completed", None, 1, 2, 1),
    }
    assert visible_events(case) == 3
    assert query(case, "select parser, parser_version, fidelity, artifact_guess, origin from streams where sealed = 1 "
                       "group by 1, 2, 3, 4, 5") == [("text", "1", "raw_only", "text", "original")]
    unsupported = query(case, "select sha256, byte_size, stream_uid is not null from streams where state = 'unsupported'")
    assert unsupported == [(hashlib.sha256(BINARY).digest(), 256, 1)]
    assert warnings(case) == [("root:kape/disk.bin", "coverage", "info", "unsupported", 1),
                              ("root:kape/notes.txt", "extraction", "info", "raw_only", 1),
                              ("root:kape/logs/auth.log", "extraction", "info", "raw_only", 1)]
    assert query(case, "select root_id, job_uid, engine_version, state, finished_at is not null from imports") == [
        (1, done.job_uid, CORE_VERSION, "finished", 1)]
    assert query(case, "select norm_hash from imports") == [(normalize.default().norm_hash,)]
    assert query(case, "select stream_id, outcome from import_streams order by stream_id") == [
        (1, "processed"), (2, "processed"), (3, "processed")]
    assert spooled(case) == []
    assert snapshot(evidence) == before  # nothing was written, renamed or touched there
    with closing(connect.open_control(case)) as conn:
        assert control.list_inflight(conn) == []


def test_an_ingest_says_when_its_workers_ran_without_a_memory_limit(case, evidence, monkeypatch):
    monkeypatch.setattr(supervisor, "_confine", lambda process, memory: (False, None))
    done = ingest(case, evidence)
    assert done.state == "finished" and done.result["memory_limited"] is False


def test_the_stages_of_an_ingest(case, evidence, monkeypatch):
    seen = []
    real = control.set_stage
    monkeypatch.setattr(control, "set_stage", lambda conn, job_uid, stage: seen.append(stage) or real(conn, job_uid, stage))
    ingest(case, evidence)
    assert seen == ["discover", "leads", "evidence"]


@pytest.mark.parametrize("name, rank", [
    ("Security.evtx", 0), ("SYSTEM.EVTX", 0), ("SYSTEM", 1), ("system", 1),
    ("Microsoft-Windows-Sysmon%254Operational.evtx", 2), ("Microsoft-Windows-Windows Defender%254Operational.evtx", 2),
    ("CMD.EXE-0BD30981.pf", 3), ("Application.evtx", 9), ("SYSTEM.LOG1", 9), ("auth.log", 9), ("dumpf", 9),
])
def test_what_is_read_first(name, rank):
    assert engine.priority(f"root:kape/C/Windows/{name}") == rank
    assert engine.priority(f"root:kape/bundle.zip!C/Windows/{name}") == rank
    assert engine.REST == 9


def test_leads_are_read_before_the_rest(case, tmp_path, monkeypatch):
    folder = tmp_path / "evidence"
    folder.mkdir()
    for name in ("a.log", "b.log", "zz.pf", "SYSTEM", "Security.evtx", "y.log"):
        (folder / name).write_bytes(name.encode() + b" line\n")
    done_at, real = {}, control.set_stage

    def set_stage(conn, job_uid, stage):
        done_at[stage] = sorted(lineage.rpartition("/")[2] for lineage, state in states(case).items() if state == "completed")
        real(conn, job_uid, stage)

    monkeypatch.setattr(control, "set_stage", set_stage)
    ingest(case, folder, workers=1)
    order = [row[0] for row in query(case, "select s.lineage from events e join streams s using (stream_id) "
                                           "order by e.event_id")]
    assert order == [f"root:kape/{name}" for name in ("Security.evtx", "SYSTEM", "zz.pf", "a.log", "b.log", "y.log")]
    # the stage changes when the last lead has ended, before anything else has
    assert done_at == {"discover": [], "leads": [], "evidence": ["SYSTEM", "Security.evtx", "zz.pf"]}


def test_a_second_ingest_reads_only_what_is_new(case, evidence):
    ingest(case, evidence)
    first = (ledger(case), visible_events(case), query(case, "select value from meta where key = 'generation'"))
    again = ask_ingest(case)
    assert run(case)
    assert job(case, again).state == "finished"
    assert job(case, again).result["memory_limited"] is True  # no worker ran: none ran without a limit
    assert (ledger(case), visible_events(case), query(case, "select value from meta where key = 'generation'")) == first
    (evidence / "late.log").write_bytes(b"came later\n")
    ask_ingest(case)
    assert run(case)
    assert ledger(case)["root:kape/late.log"] == ("completed", None, 1, 1, 1)
    assert visible_events(case) == first[1] + 1
    assert query(case, "select import_id, count(*) from import_streams group by 1") == [(1, 3), (3, 1)]


def identities(case) -> tuple[list, list]:
    return (query(case, "select lineage, stream_uid, sha256, state, duplicate_of from streams order by lineage"),
            query(case, "select event_uid, record_ref from events order by event_uid"))


@pytest.mark.parametrize("workers", [1, 4])
def test_the_same_input_gives_the_same_ids_wherever_and_however_it_is_read(tmp_path, workers):
    """Gate: two cases with the same case_uid read copies of one collection in two places."""
    results = []
    packed = io.BytesIO()  # one archive, copied: a ZIP that is made again holds the time it was made at
    with zipfile.ZipFile(packed, "w") as bundle:
        bundle.writestr("in/x.log", "zip line\n")
        bundle.writestr("in/same.log", "line a\nline b\n")
    for place, count in (("first", 2), ("second/deeper", workers)):
        folder = tmp_path / place / "evidence"
        (folder / "logs").mkdir(parents=True)
        for n in range(6):
            (folder / "logs" / f"{n}.log").write_bytes(b"line a\nline b\n" if n % 2 else b"only %d\n" % n)
        (folder / "bundle.zip").write_bytes(packed.getvalue())
        case = tmp_path / place / "case"
        casedir.create(case, "case-0001")
        assert ingest(case, folder, workers=count).state == "finished"
        results.append(identities(case))
    assert results[0] == results[1]
    streams, events = results[0]
    assert len(streams) == 9 and len(events) == 3 + 2 + 1
    assert [row[4] is not None for row in streams if row[0].endswith(("3.log", "5.log", "same.log"))] == [True] * 3


def test_an_sqlite_file_among_the_evidence_is_left_as_it_was(case, tmp_path):
    """Gate: the engine never opens evidence with sqlite3, so no -wal or -journal appears beside it."""
    folder = tmp_path / "evidence"
    folder.mkdir()
    with closing(sqlite3.connect(folder / "History")) as browser:
        browser.execute("pragma journal_mode=wal")
        browser.execute("create table urls(url text)")
        browser.execute("insert into urls values('https://example.test/')")
        browser.commit()
    (folder / "places.sqlite").write_bytes((folder / "History").read_bytes())
    before = snapshot(folder)
    assert ingest(case, folder).state == "finished"
    assert snapshot(folder) == before
    assert set(states(case).values()) <= {"unsupported", "completed"}
    assert query(case, "select count(*) from streams where sha256 is null") == [(0,)]


def test_a_query_export_root_is_counted_apart_from_originals(case, evidence, tmp_path):
    exported = tmp_path / "siem"
    exported.mkdir()
    (exported / "auth.log").write_bytes(b"sshd accepted\nsshd failed\n")  # the same bytes as the original
    ingest(case, evidence)
    ask_root(case, exported, "siem", "query_export")
    assert run(case)
    job_uid = ask_ingest(case, 2)
    assert run(case)
    done = job(case, job_uid)
    assert (done.result["root_id"], done.result["streams"]) == (2, {"completed": 1})  # of this root, not of the case
    assert query(case, "select origin, state, duplicate_of, records_ok from streams where lineage = 'root:siem/auth.log'") == [
        ("query_export", "completed", None, 2)]
    assert query(case, "select scope, coverage_basis, event_count from log_units order by unit_id") == [
        ("live", "observed", 3), ("export", "none", 2)]


# --- the same content in several places ----------------------------------------------------------

@pytest.mark.parametrize("workers", [1, 4])
def test_the_same_content_is_parsed_once_and_it_is_the_first_one(case, tmp_path, monkeypatch, workers):
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(6):
        (folder / f"copy{n}.log").write_bytes(b"SLOW\n" + b"same line\n" * 5)
    read, real = [], spool.Spool.file

    def file(self, root, os_path):
        read.append(os_path)
        return real(self, root, os_path)

    monkeypatch.setattr(spool.Spool, "file", file)
    ingest(case, folder, workers=workers, command=parsing(MOODY))
    assert len(read) == 6  # one that waited for its twin is not read a second time to be called a duplicate
    rows = query(case, "select stream_id, state, sealed, duplicate_of, records_ok from streams order by stream_id")
    assert rows == [(1, "completed", 1, None, 6)] + [(n, "completed", 1, 1, 0) for n in range(2, 7)]
    assert visible_events(case) == 6
    assert query(case, "select outcome, count(*) from import_streams group by 1 order by 1") == [
        ("processed", 1), ("skipped_same_content", 5)]
    assert spooled(case) == []


def test_when_the_first_of_the_same_content_fails_the_next_is_parsed_in_its_place(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(3):
        (folder / f"copy{n}.log").write_bytes(b"POISON and the same in all three\n")
    (folder / "good.log").write_bytes(b"fine\n")
    done = ingest(case, folder, workers=2, command=parsing(MOODY))
    assert done.result["streams"] == {"completed": 1, "failed": 3}
    assert query(case, "select state, state_reason, attempts, duplicate_of from streams where lineage like '%copy%'") == [
        ("failed", "parser_error", 2, None)] * 3


# A parser that fails on the file named copy0.log and reads any other, slowly.
FIRST_FAILS = """
    if ctx.name == 'copy0.log':
        raise RuntimeError('only the first one')
    at = 0
    for line in src.open().read().splitlines(keepends=True):
        time.sleep(0.05)
        yield RawRecord(f'off:{at}', {'text': line.decode().strip()}, line)
        at += len(line)
"""


def test_those_that_waited_for_one_that_failed_come_up_next_in_the_order_they_were_found(case, tmp_path, monkeypatch):
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(4):
        (folder / f"copy{n}.log").write_bytes(b"the same\nin all four\n")
    (folder / "long.log").write_bytes(b"".join(b"line %d\n" % n for n in range(100)))  # keeps the other worker for seconds
    (folder / "more.log").write_bytes(b"something else\n")
    begun, real = [], supervisor.Supervisor.start

    def start(self, task):
        begun.append(task.stream.lineage.rpartition("/")[2])
        real(self, task)

    monkeypatch.setattr(supervisor.Supervisor, "start", start)
    ingest(case, folder, workers=2, command=parsing(FIRST_FAILS))
    assert query(case, "select stream_id, state, attempts, duplicate_of, records_ok from streams "
                       "where lineage like '%copy%' order by stream_id") == [
        (1, "failed", 2, None, 0), (2, "completed", 1, None, 2), (3, "completed", 0, 2, 0), (4, "completed", 0, 2, 0)]
    # not behind what was found after them: the worker that copy0 gives up goes to copy1, not to more.log
    assert begun == ["copy0.log", "long.log", "copy1.log", "more.log"]
    assert visible_events(case) == 2 + 100 + 1


def tar_of(members: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as pack:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            pack.addfile(info, io.BytesIO(data))
    return out.getvalue()


def count_parked(monkeypatch) -> list[str]:
    parked, real = [], engine._Import._park

    def park(self, item, key, source):
        parked.append(item.lineage)
        real(self, item, key, source)

    monkeypatch.setattr(engine._Import, "_park", park)
    return parked


@pytest.mark.parametrize("held_max, waited", [(None, 3), (0, 1)])
def test_members_of_a_tar_wait_for_their_twin_with_their_copy(case, tmp_path, monkeypatch, held_max, waited):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "pack.tar").write_bytes(tar_of({f"logs/{n}.log": b"SLOW\n" + b"same line\n" * 3 for n in range(4)}))
    assert engine.HELD_MAX == 64 * 2**20
    if held_max is not None:
        monkeypatch.setattr(engine, "HELD_MAX", held_max)
    parked = count_parked(monkeypatch)
    ingest(case, folder, workers=3, command=parsing(MOODY))
    assert query(case, "select state, sealed, duplicate_of, records_ok from streams order by stream_id") == [
        ("completed", 1, None, 0), ("completed", 1, None, 4), ("completed", 1, 2, 0), ("completed", 1, 2, 0),
        ("completed", 1, 2, 0)]
    # The tar is not read on while more than HELD_MAX bytes of its members wait: with room for
    # none, the third member is read when the first is sealed, and is its duplicate at once.
    assert len(parked) == waited
    assert spooled(case) == []


@pytest.mark.parametrize("held_max", [None, 0])
def test_a_member_of_a_tar_that_waited_is_parsed_from_its_copy_when_its_twin_failed(case, tmp_path, monkeypatch, held_max):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "pack.tar").write_bytes(tar_of({f"{n}.log": b"POISON and the same in all three\n" for n in range(3)}))
    if held_max is not None:
        monkeypatch.setattr(engine, "HELD_MAX", held_max)
    done = ingest(case, folder, workers=2, command=parsing(MOODY))
    assert done.state == "finished"
    assert query(case, "select state, state_reason, attempts, duplicate_of from streams where lineage like '%.log'") == [
        ("failed", "parser_error", 2, None)] * 3
    assert ledger(case)["root:kape/pack.tar"][:3] == ("completed", None, 1)
    assert spooled(case) == []


def test_a_tar_inside_a_tar_is_read_to_its_end_before_the_outer_one_is_read_on(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    inner = tar_of({"x.log": b"x\n", "y.log": b"y\n"})
    (folder / "outer.tar").write_bytes(tar_of({"inner.tar": inner, "b.log": b"b\n"}))
    ingest(case, folder, workers=1)
    assert [row[0] for row in query(case, "select lineage from streams order by stream_id")] == [
        "root:kape/outer.tar", "root:kape/outer.tar!inner.tar", "root:kape/outer.tar!inner.tar!x.log",
        "root:kape/outer.tar!inner.tar!y.log", "root:kape/outer.tar!b.log"]
    assert set(states(case).values()) == {"completed"}


def begun_before(case, folder: Path, name: str, left: str, data: bytes | None = None) -> None:
    """Make the stream of a file what an engine that died (``running``) or a job that was cancelled
    leaves: begun once, without rows. ``data`` is what it was read as then, when not what is there now."""
    with closing(connect.open_evidence(case, "engine")) as conn:
        root = roots.get_root(conn, 1)
        found = {one.entry.lineage: one for one in discover.discover(conn, root)}[f"root:kape/{name}"]
        source = spool.Spool(case).file(root, found.entry.os_path)
        if data is not None:
            source = SpooledSource(hashlib.sha256(data).digest(), len(data), data)
        writer.open_stream(conn, found.stream_id, source, parser="text", parser_version="1", fidelity="raw_only",
                           artifact="text")
        if left == "cancelled":
            writer.abandon(conn, found.stream_id, "cancelled", "job_cancelled")


@pytest.mark.parametrize("workers", [1, 2])
@pytest.mark.parametrize("left", ["running", "cancelled"])
def test_a_stream_that_was_begun_before_is_not_parsed_beside_its_twin(case, tmp_path, workers, left):
    folder = tmp_path / "evidence"
    folder.mkdir()
    for name in ("a.log", "z.log"):
        (folder / name).write_bytes(b"SLOW\n" + b"same line\n" * 5)
    ask_root(case, folder)
    assert run(case)
    begun_before(case, folder, "z.log", left)
    job_uid = ask_ingest(case)
    assert run(case, workers=workers, command=parsing(MOODY))
    assert job(case, job_uid).state == "finished"
    assert query(case, "select lineage, state, state_reason, sealed, duplicate_of, records_ok, attempts from streams "
                       "order by stream_id") == [("root:kape/a.log", "completed", None, 1, None, 6, 1),
                                                 ("root:kape/z.log", "completed", None, 1, 1, 0, 1)]
    assert visible_events(case) == 6 == query(case, "select count(*) from events")[0][0]
    assert query(case, "select outcome, count(*) from import_streams group by 1 order by 1") == [
        ("processed", 1), ("skipped_same_content", 1)]
    assert spooled(case) == []


@pytest.mark.parametrize("workers", [1, 2])
@pytest.mark.parametrize("left", ["running", "cancelled"])
def test_a_stream_that_was_begun_as_other_content_is_not_made_a_duplicate(case, tmp_path, workers, left):
    ends = ("blocked", "source_changed")  # for either: it is not taken up again by the next ingest
    folder = tmp_path / "evidence"
    folder.mkdir()
    for name in ("a.log", "z.log"):
        (folder / name).write_bytes(b"SLOW\n" + b"same line\n" * 5)
    (folder / "blob.bin").write_bytes(BINARY)  # and this one is nothing a parser takes now
    ask_root(case, folder)
    assert run(case)
    for name in ("blob.bin", "z.log"):
        begun_before(case, folder, name, left, data=b"what it held when it was begun")
    job_uid = ask_ingest(case)
    assert run(case, workers=workers, command=parsing(MOODY))
    assert job(case, job_uid).state == "finished"
    assert query(case, "select lineage, state, state_reason, sealed, duplicate_of, attempts from streams "
                       "order by stream_id") == [("root:kape/a.log", "completed", None, 1, None, 1),
                                                 ("root:kape/blob.bin", *ends, 0, None, 1),
                                                 ("root:kape/z.log", *ends, 0, None, 1)]
    assert warnings(case) == [("root:kape/a.log", "extraction", "info", "raw_only", 1),
                              ("root:kape/blob.bin", "source_changed", "blocking", "source_changed", 1),
                              ("root:kape/z.log", "source_changed", "blocking", "source_changed", 1)]
    assert query(case, "select stream_id, outcome from import_streams where import_id = 1 order by stream_id") == [
        (1, "processed"), (2, "processed"), (3, "processed")]  # each of them was looked at by this import
    assert visible_events(case) == 6
    assert spooled(case) == []
    again = ask_ingest(case)
    assert run(case, workers=workers, command=parsing(MOODY))
    assert job(case, again).state == "finished"
    assert query(case, "select count(*) from import_streams where import_id = 2") == [(0,)]  # nothing to take up again
    assert len(warnings(case)) == 3


# --- archives ------------------------------------------------------------------------------------

def bundle(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as out:
        for name, data in members.items():
            out.writestr(name, data)


def test_an_archive_is_sealed_when_its_members_have_ended(case, tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "BATCH", 2)  # the members of the ZIP get their rows in more than one step
    folder = tmp_path / "evidence"
    folder.mkdir()
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as nested:
        nested.writestr("deep.log", "deep line\n")
    bundle(folder / "bundle.zip", {"logs/a.log": b"a line\n", "logs/blob.bin": b"\x00" * 50, "inner.zip": inner.getvalue()})
    done = ingest(case, folder)
    assert done.result["streams"] == {"completed": 4, "unsupported": 1}
    assert query(case, "select lineage, state, sealed, parser, artifact_guess, records_ok, parent_stream_id "
                       "from streams order by stream_id") == [
        ("root:kape/bundle.zip", "completed", 1, "zip", "archive", 0, None),
        ("root:kape/bundle.zip!logs/a.log", "completed", 1, "text", "text", 1, 1),
        ("root:kape/bundle.zip!logs/blob.bin", "unsupported", 0, None, None, 0, 1),
        ("root:kape/bundle.zip!inner.zip", "completed", 1, "zip", "archive", 0, 1),
        ("root:kape/bundle.zip!inner.zip!deep.log", "completed", 1, "text", "text", 1, 4),
    ]
    # the archives were sealed after their members: their generation step comes last
    sealed_order = [row[0] for row in query(case, "select lineage from streams where sealed = 1 order by finished_at")]
    assert sealed_order.index("root:kape/bundle.zip!inner.zip") > sealed_order.index("root:kape/bundle.zip!inner.zip!deep.log")
    assert sealed_order[-1] == "root:kape/bundle.zip"
    assert query(case, "select artifact, event_count from log_units order by artifact") == [("archive", 0), ("text", 2)]
    assert spooled(case) == []


def test_what_an_archive_says_about_itself_and_its_members_becomes_warnings(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    with zipfile.ZipFile(folder / "a_twice.zip", "w") as out, pytest.warns(UserWarning):
        out.writestr("a.log", "the first of the name\n")
        out.writestr("a.log", "the second of the name\n")
    bundle(folder / "dense.zip", {"zeros.log": b"0" * 200_000 + b"\n"})  # unpacks to far more than 200 times its size
    bundle(folder / "many.zip", {f"{n}.log": b"line %d\n" % n for n in range(3)})
    bundle(folder / "none.zip", {})
    done = ingest(case, folder, workers=1, archive_limits={"members": 5})
    assert done.state == "finished"
    assert query(case, "select lineage, state, state_reason from streams order by stream_id") == [
        ("root:kape/a_twice.zip", "completed", None), ("root:kape/dense.zip", "completed", None),
        ("root:kape/many.zip", "partial", None),      # the listing stopped at the limit: members were lost
        ("root:kape/none.zip", "completed", None),    # nothing in it, and that is all there is to say
        ("root:kape/a_twice.zip!a.log", "completed", None), ("root:kape/a_twice.zip!a.log", "blocked", "lineage_collision"),
        ("root:kape/dense.zip!zeros.log", "completed", None),
        ("root:kape/many.zip!0.log", "completed", None), ("root:kape/many.zip!1.log", "completed", None)]
    assert [row for row in warnings(case) if row[3] != "raw_only"] == [
        ("root:kape/dense.zip", "archive_budget", "info", "high_ratio", 1),
        ("root:kape/many.zip", "archive_budget", "blocking", "member_limit", 1),
        ("root:kape/a_twice.zip!a.log", "blocked", "blocking", "lineage_collision", 1)]
    assert query(case, "select distinct parser, parser_version, fidelity, artifact_guess, records_ok from streams "
                       "where lineage like '%.zip'") == [("zip", "1", "structured", "archive", 0)]


@pytest.mark.parametrize("left", ["running", "cancelled"])
@pytest.mark.parametrize("member", ["pending", "running", "cancelled"])
def test_members_of_an_archive_that_changed_are_blocked_with_it(case, tmp_path, left, member):
    folder = tmp_path / "evidence"
    folder.mkdir()
    bundle(folder / "bundle.zip", {"a.log": b"a line\n"})
    ask_root(case, folder)
    assert run(case)
    begun_before(case, folder, "bundle.zip", left, data=b"what the archive was when it was begun")
    with closing(connect.open_evidence(case, "engine")) as conn:  # and a member of it was found then
        then = discover.record(conn, roots.get_root(conn, 1), [
            discover.StreamEntry("root:kape/bundle.zip!then.log", "x", 1)], parent_stream_id=1)[0].stream_id
        if member != "pending":  # and begun, and left as the archive was
            data = b"then\n"
            stream = writer.open_stream(conn, then, SpooledSource(hashlib.sha256(data).digest(), len(data), data),
                                        parser="text", parser_version="1", fidelity="raw_only", artifact="text")
            out = writer.StreamWriter(conn, stream)
            out.add(writer.RawRecord("off:0", {"text": "then"}, data))
            with connect.immediate(conn):
                out._write()
            if member == "cancelled":
                writer.abandon(conn, then, "cancelled", "job_cancelled")
    job_uid = ask_ingest(case)
    assert run(case)
    assert job(case, job_uid).state == "finished"
    assert query(case, "select lineage, state, state_reason from streams order by stream_id") == [
        ("root:kape/bundle.zip", "blocked", "source_changed"), ("root:kape/bundle.zip!then.log", "blocked", "container_failed")]
    assert warnings(case) == [("root:kape/bundle.zip", "source_changed", "blocking", "source_changed", 1),
                              ("root:kape/bundle.zip!then.log", "blocked", "blocking", "container_failed", 1)]
    assert query(case, "select count(*) from events") == [(0,)]
    again = ask_ingest(case)  # and they stay as they are
    assert run(case)
    assert query(case, "select count(*) from import_streams where import_id = (select import_id from imports "
                       "where job_uid = ?)", again) == [(0,)]


def test_a_zip_is_listed_first_so_that_its_leads_are_read_first(case, tmp_path, monkeypatch):
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(5):
        (folder / f"a{n}.log").write_bytes(b"line %d\n" % n)
    (folder / "a5.dump").write_bytes(b"a dump that is no ZIP\n")
    bundle(folder / "kape.zip", {"C/Windows/System32/winevt/Logs/Security.evtx": b"logon\n", "z.log": b"z\n"})
    done_at, real = {}, control.set_stage

    def set_stage(conn, job_uid, stage):
        done_at[stage] = sorted(lineage.rpartition("/")[2] for lineage, state in states(case).items() if state == "completed")
        real(conn, job_uid, stage)

    monkeypatch.setattr(control, "set_stage", set_stage)
    ingest(case, folder, workers=1)
    order = [row[0].rpartition("/")[2] for row in query(case, "select s.lineage from events e join streams s "
                                                              "using (stream_id) order by e.event_id")]
    assert order == ["Security.evtx", "a0.log", "a1.log", "a2.log", "a3.log", "a4.log", "a5.dump", "kape.zip!z.log"]
    assert done_at["evidence"] == ["Security.evtx"]  # the lead stage ends when the lead inside the ZIP has


def test_a_member_left_running_that_cannot_be_read_now_is_blocked_and_the_rest_goes_on(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    large = b"x" * 5000 + b"\n"
    bundle(folder / "bundle.zip", {"small.log": b"ok\n", "large.log": large})
    ask_root(case, folder)
    assert run(case)
    begun_before(case, folder, "bundle.zip", "running")  # the engine died while it read the archive ...
    with closing(connect.open_evidence(case, "engine")) as conn:
        member = discover.record(conn, roots.get_root(conn, 1), [  # ... and parsed one of its members
            discover.StreamEntry("root:kape/bundle.zip!large.log", "x", len(large))], parent_stream_id=1)[0].stream_id
        writer.open_stream(conn, member, SpooledSource(hashlib.sha256(large).digest(), len(large), large),
                           parser="text", parser_version="1", fidelity="raw_only", artifact="text")
    job_uid = ask_ingest(case)
    assert run(case, archive_limits={"member_bytes": 1000})  # now there is less room for members
    assert job(case, job_uid).state == "finished"
    assert states(case) == {"root:kape/bundle.zip": "completed", "root:kape/bundle.zip!large.log": "blocked",
                            "root:kape/bundle.zip!small.log": "completed"}
    assert ledger(case)["root:kape/bundle.zip!large.log"] == ("blocked", "archive_budget", 0, 0, 1)
    assert ("root:kape/bundle.zip!large.log", "archive_budget", "blocking", "archive_budget", 1) in warnings(case)


@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_an_archive_is_marked_as_being_read_while_the_engine_itself_reads_it(case, tmp_path, monkeypatch, kind):
    folder = tmp_path / "evidence"
    folder.mkdir()
    members = {"a.log": b"a line\n", "b.log": b"b line\n"}
    if kind == "zip":
        bundle(folder / "pack.zip", members)
    else:
        (folder / "pack.tar").write_bytes(tar_of(members))
    seen, real = [], engine.archive.members

    def listing(*args, **kwargs):
        for found in real(*args, **kwargs):
            with closing(connect.open_control(case)) as conn:
                seen.append({(mark.lineage, mark.worker_pid) for mark in control.list_inflight(conn)})
            yield found

    monkeypatch.setattr(engine.archive, "members", listing)
    ingest(case, folder, workers=1)
    # as a stream with a worker is marked, so that the next engine knows what this one died on
    assert len(seen) >= 2 and all((f"root:kape/pack.{kind}", os.getpid()) in marks for marks in seen)
    with closing(connect.open_control(case)) as conn:
        assert control.list_inflight(conn) == []
    assert set(states(case).values()) == {"completed"}


def test_limits_of_archives_block_members_and_the_rest_goes_on(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as nested:
        nested.writestr("deep.log", "deep line\n")
    bundle(folder / "bundle.zip", {"small.log": b"ok\n", "large.log": b"x" * 5000 + b"\n", "inner.zip": inner.getvalue()})
    done = ingest(case, folder, archive_limits={"member_bytes": 1000, "depth": 1})
    assert done.state == "finished"
    assert states(case) == {
        "root:kape/bundle.zip": "completed", "root:kape/bundle.zip!small.log": "completed",
        "root:kape/bundle.zip!large.log": "blocked", "root:kape/bundle.zip!inner.zip": "blocked"}
    assert [row for row in warnings(case) if row[2] == "blocking"] == [
        ("root:kape/bundle.zip!large.log", "archive_budget", "blocking", "archive_budget", 1),
        ("root:kape/bundle.zip!inner.zip", "archive_budget", "blocking", "archive_budget", 1)]


def test_a_tar_that_was_cut_short_is_partial_and_keeps_what_came_before(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    whole = io.BytesIO()
    with tarfile.open(fileobj=whole, mode="w") as pack:
        for name in ("a.log", "b.log"):
            data = name.encode() + b" line\n"
            info = tarfile.TarInfo(name)
            info.size = len(data)
            pack.addfile(info, io.BytesIO(data))
    (folder / "cut.tar").write_bytes(whole.getvalue()[:1536 + 512])  # both members, no end marker
    ingest(case, folder)
    assert ledger(case)["root:kape/cut.tar"][:3] == ("partial", None, 1)
    assert states(case)["root:kape/cut.tar!a.log"] == states(case)["root:kape/cut.tar!b.log"] == "completed"
    assert ("root:kape/cut.tar", "extraction", "degraded", "truncated", 1) in warnings(case)


# --- what goes wrong -----------------------------------------------------------------------------

def test_a_poison_file_is_set_aside_and_the_others_are_ingested(case, evidence):
    """Gate: the file that kills its parser fails alone."""
    (evidence / "bad.log").write_bytes(b"POISON\n")
    done = ingest(case, evidence, command=parsing(MOODY))
    assert done.state == "finished"
    assert done.result["streams"] == {"completed": 2, "failed": 1, "unsupported": 1}
    assert ledger(case)["root:kape/bad.log"] == ("failed", "parser_error", 0, 0, 2)
    assert ("root:kape/bad.log", "poison", "blocking", "parser_error", 1) in warnings(case)
    assert visible_events(case) == 3 == query(case, "select count(*) from events")[0][0]
    with closing(connect.open_control(case)) as conn:
        lines = [event.message for event in control.events(conn, done.job_uid) if event.level == "warning"]
    assert len(lines) == 1 and lines[0].startswith("root:kape/bad.log: parser_error after 2 starts")
    assert "this file kills its parser" in lines[0]


def test_a_parser_whose_sniff_fails_is_reported_on_the_stream(case, evidence):
    class Broken:
        name, version, artifacts, origin, fidelity = "evtx", "1", ("evtx",), "original", "structured"

        def sniff(self, head, name):
            raise RuntimeError("cannot even look")

    ingest(case, evidence, parsers=(Broken(), *registry.PARSERS))
    assert ("root:kape/notes.txt", "extraction", "degraded", "sniff_failed:evtx", 1) in warnings(case)
    assert ("root:kape/disk.bin", "extraction", "degraded", "sniff_failed:evtx", 1) in warnings(case)
    assert states(case)["root:kape/notes.txt"] == "completed"


def test_a_file_that_cannot_be_read_is_blocked_and_says_why(case, evidence, monkeypatch):
    real = spool.Spool.file

    def file(self, root, os_path):
        if os_path.endswith("notes.txt"):
            raise spool.Blocked("av_or_acl", "access denied")
        return real(self, root, os_path)

    monkeypatch.setattr(spool.Spool, "file", file)
    done = ingest(case, evidence)
    assert done.result["streams"] == {"blocked": 1, "completed": 1, "unsupported": 1}
    assert ledger(case)["root:kape/notes.txt"] == ("blocked", "av_or_acl", 0, 0, 0)
    assert ("root:kape/notes.txt", "blocked", "blocking", "av_or_acl", 1) in warnings(case)


def test_what_discovery_could_not_read_gets_a_warning_once(case, evidence, monkeypatch):
    real = discover.walk

    def walk(root):
        yield from real(root)
        yield discover.StreamEntry("root:kape/link", "nowhere", None, "blocked", "link_not_followed")

    monkeypatch.setattr(discover, "walk", walk)
    ingest(case, evidence)
    ask_ingest(case)
    assert run(case)
    assert [row for row in warnings(case) if row[0] == "root:kape/link"] == [
        ("root:kape/link", "blocked", "blocking", "link_not_followed", 1)]


@pytest.mark.parametrize("left", ["pending", "running", "cancelled"])
def test_a_file_that_is_gone_at_the_next_import_does_not_wait_for_ever(case, evidence, tmp_path, left):
    job_uid = ask_root(case, evidence)
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "later.log").write_bytes(b"of a root that is not ingested now\n")
    ask_root(case, tmp_path / "elsewhere", "other")
    assert run(case)
    with closing(connect.open_evidence(case, "engine")) as conn:
        for root_id in (1, 2):
            discover.discover(conn, roots.get_root(conn, root_id))  # as an import that was stopped after discovery
    if left != "pending":
        begun_before(case, evidence, "notes.txt", left)  # or after it had begun the file
    kept = (evidence / "notes.txt").read_bytes()
    (evidence / "notes.txt").unlink()
    gone = ask_ingest(case)
    assert run(case)
    assert job(case, job_uid).state == job(case, gone).state == "finished"
    assert ledger(case)["root:other/later.log"] == ("pending", None, 0, 0, 0)  # what waits under another root goes on waiting
    with closing(connect.open_control(case)) as conn:
        said = [event.message for event in control.events(conn, gone) if event.level == "warning"]
    if left == "pending":  # never read: closed, and the lineage gets a fresh row when it is found again
        assert ledger(case)["root:kape/notes.txt"] == ("blocked", "not_found", 0, 0, 0)
        assert [row for row in warnings(case) if row[2] == "blocking"] == [
            ("root:kape/notes.txt", "blocked", "blocking", "not_found", 1)]
        assert said == []
    else:  # begun: it keeps its identity and stays one an import takes up
        reason = "not_found" if left == "running" else "job_cancelled"
        assert ledger(case)["root:kape/notes.txt"] == ("cancelled", reason, 0, 0, 1)
        assert [row for row in warnings(case) if row[2] == "blocking"] == []
        assert said == ["1 streams begun by an earlier import were not found; they stay cancelled "
                        "and are read when they are there again"]
    # It was not found, not found to be something else: when it is there again, it is read.
    (evidence / "notes.txt").write_bytes(kept)
    ask_ingest(case)
    assert run(case)
    expected = [("blocked", "not_found", 0), ("completed", None, 1)] if left == "pending" else [("completed", None, 2)]
    assert query(case, "select state, state_reason, attempts from streams where lineage = 'root:kape/notes.txt' "
                       "order by stream_id") == expected
    assert [row for row in warnings(case) if row[0] == "root:kape/notes.txt" and row[2] != "info"] == (
        [("root:kape/notes.txt", "blocked", "blocking", "not_found", 1)] if left == "pending" else [])
    assert visible_events(case) == 3


def test_a_folder_that_could_not_be_read_for_a_while_is_read_when_it_can_be(case, evidence, monkeypatch):
    ask_root(case, evidence)
    assert run(case)
    with closing(connect.open_evidence(case, "engine")) as conn:
        discover.discover(conn, roots.get_root(conn, 1))  # an import that was stopped after discovery
    real = discover.walk

    def walk(root):  # the folder of the logs is closed to the engine for a while (an antivirus, an ACL)
        for entry in real(root):
            if "/logs/" in entry.lineage:
                continue
            yield entry
        yield discover.StreamEntry("root:kape/logs", "nowhere", None, "blocked", "av_or_acl")

    with monkeypatch.context() as patch:
        patch.setattr(discover, "walk", walk)
        ask_ingest(case)
        assert run(case)
    assert states(case)["root:kape/logs/auth.log"] == "blocked"
    ask_ingest(case)
    assert run(case)
    assert query(case, "select state, state_reason from streams where lineage = 'root:kape/logs/auth.log' "
                       "order by stream_id") == [("blocked", "not_found"), ("completed", None)]


@pytest.mark.parametrize("left", ["running", "cancelled"])
def test_a_file_that_was_begun_before_and_cannot_be_read_now_is_blocked_for_that(case, evidence, monkeypatch, left):
    ask_root(case, evidence)
    assert run(case)
    begun_before(case, evidence, "notes.txt", left)
    real = spool.Spool.file

    def file(self, root, os_path):
        if os_path.endswith("notes.txt"):
            raise spool.Blocked("av_or_acl", "access denied")
        return real(self, root, os_path)

    monkeypatch.setattr(spool.Spool, "file", file)
    job_uid = ask_ingest(case)
    assert run(case)
    assert job(case, job_uid).state == "finished"
    assert ledger(case)["root:kape/notes.txt"] == ("blocked", "av_or_acl", 0, 0, 1)
    assert ("root:kape/notes.txt", "blocked", "blocking", "av_or_acl", 1) in warnings(case)


@pytest.mark.parametrize("what", ["database", "spool"])
def test_when_the_disk_is_full_the_engine_stops_and_nothing_partial_is_visible(case, tmp_path, monkeypatch, what):
    """Gate: no partial rows after the disk fills up, and the next engine carries on."""
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(4):
        (folder / f"{n}.log").write_bytes(b"".join(b"line %d of %d\n" % (i, n) for i in range(30)))
    ask_root(case, folder)
    assert run(case)
    job_uid = ask_ingest(case)
    with monkeypatch.context() as patch:
        if what == "database":
            patch.setattr(writer, "BATCH", 10)
            real, calls = writer.StreamWriter.add, []

            def add(self, frame):
                calls.append(1)
                if len(calls) > 45:
                    raise sqlite3.OperationalError("database or disk is full")
                real(self, frame)

            patch.setattr(writer.StreamWriter, "add", add)
            expected = sqlite3.OperationalError
        else:
            real_file, calls = spool.Spool.file, []

            def file(self, root, os_path):
                calls.append(1)
                if len(calls) > 2:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return real_file(self, root, os_path)

            patch.setattr(spool.Spool, "file", file)
            expected = OSError
        with pytest.raises(expected):
            run(case, workers=1)
    failed = job(case, job_uid)
    assert (failed.state, failed.error_code) == ("failed", "E_STORAGE")
    assert "full" in failed.error_detail or "No space" in failed.error_detail
    with closing(connect.open_control(case)) as conn:
        assert control.list_inflight(conn) == []  # it was no stream that stopped the engine
    counted = query(case, "select coalesce(sum(records_ok), 0) from streams where sealed = 1")[0][0]
    assert visible_events(case) == counted  # whatever is visible belongs to a stream that was sealed whole
    if what == "database":
        assert query(case, "select count(*) from events")[0][0] > counted  # there were rows of an unsealed stream

    again = ask_ingest(case)
    assert run(case)
    assert job(case, again).state == "finished"
    assert set(states(case).values()) == {"completed"}
    assert visible_events(case) == 120 == query(case, "select count(*) from events")[0][0]
    assert query(case, "select state from imports order by import_id") == [("crashed",), ("finished",)]
    assert [row for row in warnings(case) if row[1] == "poison"] == []


def test_an_engine_that_is_stopped_by_hand_blames_no_stream(case, tmp_path, monkeypatch):
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(4):
        (folder / f"{n}.log").write_bytes(b"".join(b"line %d of %d\n" % (i, n) for i in range(30)))
    ask_root(case, folder)
    assert run(case)
    job_uid = ask_ingest(case)
    with monkeypatch.context() as patch:
        patch.setattr(writer, "BATCH", 10)
        real, calls = writer.StreamWriter.add, []

        def add(self, frame):
            calls.append(1)
            if len(calls) == 46:  # in the second stream, with a worker on it
                with closing(connect.open_control(case)) as conn:
                    assert [mark.lineage for mark in control.list_inflight(conn)] == ["root:kape/1.log"]
                raise KeyboardInterrupt
            real(self, frame)

        patch.setattr(writer.StreamWriter, "add", add)
        with pytest.raises(KeyboardInterrupt):
            run(case, workers=1)
    assert job(case, job_uid).state == "queued"  # for the next engine to go on with (test_core_alpha1_stop)
    with closing(connect.open_control(case)) as conn:
        assert control.list_inflight(conn) == []
    assert visible_events(case) == 30 == query(case, "select count(*) from events")[0][0]

    assert run(case)
    assert job(case, job_uid).state == "finished"
    assert visible_events(case) == 120 == query(case, "select count(*) from events")[0][0]
    assert sorted(row[4] for row in ledger(case).values()) == [1, 1, 1, 2]
    assert [row for row in warnings(case) if row[1] == "poison"] == []  # Ctrl+C is not a stream's fault


# --- stopping and starting -----------------------------------------------------------------------

def wait_for(condition, seconds: float = 30.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "the condition did not come true in time"
        time.sleep(0.05)


def slow_folder(tmp_path: Path, files: int = 6, lines: int = 400) -> Path:
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(files):
        (folder / f"{n}.log").write_bytes(b"SLOW %d\n" % n + b"".join(b"line %d of %d\n" % (i, n) for i in range(lines)))
    return folder


def test_cancelling_a_running_ingest_stops_it_and_a_later_ingest_finishes_it(case, tmp_path, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 20)
    folder = slow_folder(tmp_path)
    (folder / "z.log").write_bytes(b"begun by an engine that died\n")
    ask_root(case, folder)
    assert run(case)
    begun_before(case, folder, "z.log", "running")
    job_uid = ask_ingest(case)
    runner = threading.Thread(target=run, args=(case,), kwargs={"command": parsing(MOODY)})
    runner.start()
    wait_for(lambda: query(case, "select count(*) from events")[0][0] >= 40)
    with closing(connect.open_control(case)) as conn:
        control.cancel(conn, job_uid)
    runner.join(60)
    assert not runner.is_alive()
    assert job(case, job_uid).state == "cancelled"
    found = ledger(case)
    assert sorted({row[0] for row in found.values()}) == ["cancelled", "pending"]
    # the two that were with a worker, and the one that was left running and not begun again
    assert [row[1] for row in found.values() if row[0] == "cancelled"] == ["job_cancelled"] * 3
    assert found["root:kape/z.log"] == ("cancelled", "job_cancelled", 0, 0, 1)
    assert query(case, "select count(*) from events") == [(0,)]
    assert query(case, "select state from imports") == [("cancelled",)]
    assert (spooled(case), warnings(case)) == ([], [])
    with closing(connect.open_control(case)) as conn:
        assert control.list_inflight(conn) == []

    # The ingest is asked for again and cancelled again. Of the streams that were cancelled, two are
    # with workers now and z.log, the last in the queue, has not been begun: it stays as it is.
    second = ask_ingest(case)
    runner = threading.Thread(target=run, args=(case,), kwargs={"command": parsing(MOODY)})
    runner.start()
    wait_for(lambda: query(case, "select count(*) from events")[0][0] >= 40)
    with closing(connect.open_control(case)) as conn:
        control.cancel(conn, second)
    runner.join(60)
    assert not runner.is_alive()
    assert job(case, second).state == "cancelled"
    assert ledger(case)["root:kape/z.log"] == ("cancelled", "job_cancelled", 0, 0, 1)
    assert query(case, "select count(*) from events") == [(0,)]

    again = ask_ingest(case)
    assert run(case)
    assert job(case, again).state == "finished"
    found = ledger(case)
    assert {row[0] for row in found.values()} == {"completed"}
    assert sorted(row[4] for row in found.values()) == [1, 1, 1, 1, 2, 3, 3]  # one start for every time it was taken up
    assert visible_events(case) == 6 * 401 + 1


def test_cancelling_while_an_archive_is_read_leaves_it_for_a_later_ingest(case, tmp_path, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 20)
    folder = tmp_path / "evidence"
    folder.mkdir()
    bundle(folder / "bundle.zip", {f"{n}.log": b"SLOW %d\n" % n + b"".join(b"line %d of %d\n" % (i, n) for i in range(400))
                                   for n in range(4)})
    ask_root(case, folder)
    assert run(case)
    job_uid = ask_ingest(case)
    runner = threading.Thread(target=run, args=(case,), kwargs={"command": parsing(MOODY)})
    runner.start()
    wait_for(lambda: visible_events(case) >= 401, 90)  # one member has ended; two more are with workers
    with closing(connect.open_control(case)) as conn:
        control.cancel(conn, job_uid)
    runner.join(60)
    assert not runner.is_alive()
    assert job(case, job_uid).state == "cancelled"
    found = ledger(case)
    assert found["root:kape/bundle.zip"] == ("cancelled", "job_cancelled", 0, 0, 1)
    members = sorted(row[0] for lineage, row in found.items() if "!" in lineage)
    assert {"completed", "cancelled"} <= set(members) <= {"completed", "cancelled", "pending"}
    ended = members.count("completed")
    assert visible_events(case) == ended * 401 == query(case, "select count(*) from events")[0][0]
    assert spooled(case) == [] and [row for row in warnings(case) if row[3] != "raw_only"] == []

    again = ask_ingest(case)
    assert run(case)
    assert job(case, again).state == "finished"
    found = ledger(case)
    assert {row[0] for row in found.values()} == {"completed"}
    assert found["root:kape/bundle.zip"] == ("completed", None, 1, 0, 2)
    # the members that had ended were left alone, those that were cancelled began a second time
    assert sorted(row[4] for lineage, row in found.items() if "!" in lineage).count(1) >= ended
    assert visible_events(case) == 4 * 401 == query(case, "select count(*) from events")[0][0]


def alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.OpenProcess.restype = ctypes.c_void_p
        handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            return False
        running = kernel32.WaitForSingleObject(ctypes.c_void_p(handle), 0) == 0x102  # WAIT_TIMEOUT
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return running
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def test_a_cancel_is_seen_while_the_engine_works_on_streams_that_need_no_worker(case, tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "HEARTBEAT", 0.2)
    assert engine.LOOK == 0.25
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(300):  # nothing a parser reads: not one of them goes to a worker
        (folder / f"{n:03}.bin").write_bytes(BINARY)
    ask_root(case, folder)
    assert run(case)
    job_uid = ask_ingest(case)
    real, beats = spool.Spool.file, []

    def slow(self, root, os_path):
        time.sleep(0.02)
        return real(self, root, os_path)

    real_beat, real_get, looks = control.heartbeat, control.get, []
    monkeypatch.setattr(spool.Spool, "file", slow)
    monkeypatch.setattr(control, "heartbeat", lambda conn: beats.append(time.monotonic()) or real_beat(conn))
    monkeypatch.setattr(control, "get", lambda conn, uid: looks.append(1) or real_get(conn, uid))
    runner = threading.Thread(target=run, args=(case,))
    began = time.monotonic()
    runner.start()
    wait_for(lambda: query(case, "select count(*) from streams where state = 'unsupported'")[0][0] >= 20)
    with closing(connect.open_control(case)) as conn:
        control.cancel(conn, job_uid)
    runner.join(60)
    assert not runner.is_alive()
    assert job(case, job_uid).state == "cancelled"
    counted = dict(query(case, "select state, count(*) from streams group by state"))
    assert counted["pending"] > 100  # it stopped soon after it was asked to
    spent = time.monotonic() - began
    assert spent / 0.2 - 3 <= len(beats) <= spent / 0.2 + 3  # it said it was alive meanwhile, and not at every file
    assert len(looks) <= spent / 0.25 + 10  # nor did it ask the queue at every file


def test_a_cancel_is_seen_while_the_engine_lists_a_large_zip(case, tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "BATCH", 2)
    monkeypatch.setattr(engine, "LOOK", 0.0)
    folder = tmp_path / "evidence"
    folder.mkdir()
    bundle(folder / "bundle.zip", {f"{n}.log": b"line\n" for n in range(10)})
    ask_root(case, folder)
    assert run(case)
    job_uid = ask_ingest(case)
    real, marks = engine._Import._record, []

    def record(self, container, members):
        with closing(connect.open_control(case)) as conn:
            marks.append([mark.lineage for mark in control.list_inflight(conn)])
            control.cancel(conn, job_uid)  # asked while the first members get their rows
        real(self, container, members)

    monkeypatch.setattr(engine._Import, "_record", record)
    assert run(case)
    assert job(case, job_uid).state == "cancelled"
    assert marks[0] == ["root:kape/bundle.zip"] and len(marks) == 1  # the listing went no further
    assert ledger(case)["root:kape/bundle.zip"] == ("cancelled", "job_cancelled", 0, 0, 1)
    with closing(connect.open_control(case)) as conn:
        assert control.list_inflight(conn) == []  # a stop that was asked for is no death of the engine
    assert spooled(case) == []


@pytest.mark.parametrize("workers", [0, -1, True, 1.5])
def test_an_engine_needs_one_worker_at_least(case, workers):
    with pytest.raises(CaseStrataError) as excinfo:
        Engine(case, workers=workers)
    assert (excinfo.value.code, excinfo.value.detail) == ("E_INVALID_PARAMS", {"workers": workers})


def test_a_job_that_fails_in_the_middle_leaves_nothing_visible_and_the_engine_goes_on(case, tmp_path, monkeypatch):
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(4):  # slow to parse: the worker has more to do when the job fails
        (folder / f"{n}.log").write_bytes(b"SLOW\n" + b"".join(b"line %d of %d\n" % (i, n) for i in range(29)))
    ask_root(case, folder)
    assert run(case)
    first, second = ask_ingest(case), ask_ingest(case)
    monkeypatch.setattr(writer, "BATCH", 10)
    real, calls, rows_then, workers, worker_then = writer.StreamWriter.add, [], [], [], []

    def add(self, frame):
        calls.append(1)
        if len(calls) == 46:  # in the second stream, with a batch of it written
            rows_then.append(query(case, "select count(*) from events")[0][0])
            with closing(connect.open_control(case)) as conn:
                workers.extend(mark.worker_pid for mark in control.list_inflight(conn))
            assert all(alive(pid) for pid in workers)
            raise CaseStrataError("E_BUSY_RETRY")
        real(self, frame)

    real_fail = control.fail

    def fail(conn, job_uid, code, message):
        worker_then.extend(alive(pid) for pid in workers)
        real_fail(conn, job_uid, code, message)

    monkeypatch.setattr(writer.StreamWriter, "add", add)
    monkeypatch.setattr(control, "fail", fail)
    assert run(case, workers=1, command=parsing(MOODY))  # the engine did not stop: the second job ran
    failed = job(case, first)
    assert (failed.state, failed.error_code) == ("failed", "E_BUSY_RETRY")
    assert len(workers) == 1 and worker_then == [False]  # the worker was ended before the job was called failed
    assert rows_then[0] > 30  # rows of the stream that was being written were there
    assert job(case, second).state == "finished"
    found = ledger(case)
    assert {row[0] for row in found.values()} == {"completed"}
    assert sorted(row[4] for row in found.values()) == [1, 1, 1, 2]
    assert visible_events(case) == 120 == query(case, "select count(*) from events")[0][0]
    assert query(case, "select state, finished_at is not null from imports order by import_id") == [
        ("crashed", 1), ("finished", 1)]
    assert spooled(case) == []
    with closing(connect.open_control(case)) as conn:
        assert control.list_inflight(conn) == []


DRIVER = """
import sys
sys.path[:0] = {paths!r}
from casestrata.core import worker
from casestrata.core.ingest import engine
ENTRY = [{python!r}, *worker.command()[1:]]
LAST = "raise SystemExit(worker._entry())\\n"
LINES = open(sys.argv[2], encoding="utf-8").read()
command = [*ENTRY[:3], worker.BOOT.removesuffix(LAST) + LINES + LAST, ENTRY[4]]
engine.Engine(sys.argv[1], workers=2, command=lambda: command).run(once=True)
"""


def start_engine_process(case: Path, tmp_path: Path, body: str) -> subprocess.Popen:
    """An engine in a process of its own, so it can be killed. The interpreter itself, not the
    launcher a virtual environment puts in front of it: what is killed is then the engine."""
    python = getattr(sys, "_base_executable", None) or sys.executable
    driver, lines = tmp_path / "driver.py", tmp_path / "lines.py"
    driver.write_text(DRIVER.format(paths=[str(REPO), *sys.path], python=sys.executable), encoding="utf-8")
    lines.write_text(parsing_lines(body), encoding="utf-8")
    return subprocess.Popen([python, str(driver), str(case), str(lines)], cwd=tmp_path)


def test_an_engine_that_is_killed_leaves_nothing_visible_and_the_next_one_finishes(case, tmp_path, monkeypatch):
    """Gate: kill the engine in the middle of streams; no partial rows show, the rerun completes."""
    folder = slow_folder(tmp_path, files=4, lines=6000)
    ask_root(case, folder)
    assert run(case)
    job_uid = ask_ingest(case)
    process = start_engine_process(case, tmp_path, MOODY.replace("time.sleep(0.05)", "time.sleep(0.0005)"))
    try:
        wait_for(lambda: query(case, "select count(*) from events")[0][0] >= 5000, 60)  # a first batch is in
    finally:
        process.kill()
        process.wait()
    assert job(case, job_uid).state == "running"  # nobody was there to say otherwise
    assert query(case, "select count(*) from events")[0][0] >= 5000
    assert visible_events(case) == 0
    with closing(connect.open_control(case)) as conn:
        left = control.list_inflight(conn)
    assert len(left) == 2

    import_at, real = {}, control.set_stage

    def set_stage(conn, job, stage):
        import_at[stage] = query(case, "select state, finished_at is null from imports")
        real(conn, job, stage)

    monkeypatch.setattr(control, "set_stage", set_stage)
    assert run(case)  # the next engine: cleans up, takes the job again
    assert job(case, job_uid).state == "finished"
    # the import the dead engine left is the job's own: it is taken up again, not ended a second time
    assert import_at == {"discover": [("discovering", 1)], "leads": [("running", 1)], "evidence": [("running", 1)]}
    found = ledger(case)
    assert {row[0] for row in found.values()} == {"completed"}
    assert sorted(row[4] for row in found.values()) == [1, 1, 2, 2]
    assert visible_events(case) == 4 * 6001 == query(case, "select count(*) from events")[0][0]
    assert query(case, "select count(*), count(distinct event_uid) from events") == [(24004, 24004)]
    assert query(case, "select state from imports") == [("finished",)]
    assert spooled(case) == []
    with closing(connect.open_control(case)) as conn:
        assert control.list_inflight(conn) == []
        messages = [event.message for event in control.events(conn, job_uid)]
    assert any("queued again" in message for message in messages)
    # the two streams that were with a worker say that an engine died on them, and nothing more
    assert sorted(row[1:] for row in warnings(case) if row[1] == "poison") == [("poison", "info", "engine_interrupted", 1)] * 2


def running_stream(conn, root, name: str, starts: int = 1, records: int = 3, deaths: int = 0) -> int:
    """A stream as a dead engine leaves it: running, with rows, started ``starts`` times. Engines
    died ``deaths`` times before while it was being read."""
    data = name.encode()
    lineage = ids.canonical_lineage(root.label, name)
    stream_id = discover.record(conn, root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    source = SpooledSource(hashlib.sha256(data).digest(), len(data), data)
    for _ in range(starts):
        stream = writer.open_stream(conn, stream_id, source, parser="text", parser_version="1", fidelity="raw_only",
                                    artifact="text")
    out = writer.StreamWriter(conn, stream)
    for at in range(records):
        out.add(writer.RawRecord(f"off:{at}", {"text": "x"}, b"x"))
    with connect.immediate(conn):
        out._write()
    for _ in range(deaths):
        assert writer.interrupted(conn, stream_id, 99) is False
    return stream_id


def test_an_engine_that_starts_puts_in_order_what_the_last_one_left(case, evidence, tmp_path):
    ask_root(case, evidence)
    (tmp_path / "elsewhere").mkdir()
    ask_root(case, tmp_path / "elsewhere", "other")
    assert run(case)
    (case / "spool" / "leftover").write_bytes(b"of a stream nobody has any more")
    with closing(connect.open_evidence(case, "engine")) as conn, closing(connect.open_control(case)) as queue:
        root = roots.get_root(conn, 1)
        assert engine.INTERRUPTIONS == 5
        once = running_stream(conn, root, "once.log")
        often = running_stream(conn, root, "often.log", starts=5, deaths=4)
        nearly = running_stream(conn, root, "nearly.log", starts=4, deaths=3)
        inside = discover.record(conn, root, [discover.StreamEntry("root:kape/often.log!inside.log", "x", 1)],
                                 parent_stream_id=often)[0].stream_id
        # Of a root nobody cancelled. Begun by many engines, as an archive that is read for days is,
        # and nothing was reading it when the last one died.
        apart = running_stream(conn, roots.get_root(conn, 2), "apart.log", starts=9, deaths=4)
        unread = discover.record(conn, roots.get_root(conn, 2), [  # what waits in it waits on: it will be read
            discover.StreamEntry("root:other/apart.log!inside.log", "x", 1)], parent_stream_id=apart)[0].stream_id
        going = control.request(queue, "export", {}, requested_by="human")
        stopped = control.request(queue, "ingest", {"root_id": 1}, requested_by="human")
        for _ in range(2):
            claimed = control.claim_next(queue)
            if claimed.job_uid == stopped.job_uid:
                control.cancel(queue, claimed.job_uid)
        for name in ("once.log", "often.log", "nearly.log"):  # these were being read when the engine died
            control.set_inflight(queue, going.job_uid, f"root:kape/{name}", attempt=1, worker_pid=1)
        conn.execute("insert into imports (root_id, job_uid, engine_version, norm_hash, state, started_at) values "
                     "(1, ?, 'x', x'00', 'running', 'then'), (1, ?, 'x', x'00', 'discovering', 'then'), "
                     "(1, 'done', 'x', x'00', 'finished', 'then')", (going.job_uid, stopped.job_uid))
    assert query(case, "select count(*) from events") == [(12,)]

    with closing(connect.open_evidence(case, "engine")) as conn, closing(connect.open_control(case)) as queue:
        made = Engine(case)
        made.evidence, made.control, made.spool = conn, queue, spool.Spool(case)
        made._recover()
        assert control.list_inflight(queue) == []
        assert (control.get(queue, going.job_uid).state, control.get(queue, stopped.job_uid).state) == (
            "queued", "cancelled")
    assert spooled(case) == []
    assert query(case, "select count(*) from events") == [(0,)]
    rows = {row[0]: row[1:] for row in query(case, "select stream_id, state, state_reason, attempts from streams")}
    assert rows[often] == ("failed", "engine_interrupted", 5)   # the fifth engine that died on it
    # the job these belonged to was cancelled while the engine was down: nothing would take them up again
    assert rows[once] == ("cancelled", "job_cancelled", 1)
    assert rows[nearly] == ("cancelled", "job_cancelled", 4)
    assert rows[apart] == ("running", None, 9)                   # its rows are gone, and an import will take it up
    assert rows[inside] == ("blocked", "container_failed", 0)    # nothing will read what it is in
    assert rows[unread] == ("pending", None, 0)
    deaths = [row for row in warnings(case) if row[3] == "engine_interrupted"]
    assert deaths == [("root:kape/once.log", "poison", "info", "engine_interrupted", 1),
                      ("root:kape/often.log", "poison", "blocking", "engine_interrupted", 5),
                      ("root:kape/nearly.log", "poison", "info", "engine_interrupted", 4),
                      ("root:other/apart.log", "poison", "info", "engine_interrupted", 4)]
    assert query(case, "select job_uid, state, finished_at is not null from imports order by import_id") == [
        (going.job_uid, "crashed", 1), (stopped.job_uid, "cancelled", 1), ("done", "finished", 0)]


def test_streams_left_running_are_parsed_again_by_the_job_that_is_queued_again(case, evidence):
    ask_root(case, evidence)
    assert run(case)
    with closing(connect.open_evidence(case, "engine")) as conn, closing(connect.open_control(case)) as queue:
        root = roots.get_root(conn, 1)
        found = {one.entry.lineage: one for one in discover.discover(conn, root)}["root:kape/notes.txt"]
        stream_id = found.stream_id
        source = spool.Spool(case).file(root, found.entry.os_path)
        writer.open_stream(conn, stream_id, source, parser="text", parser_version="1", fidelity="raw_only",
                           artifact="text")
        job_uid = control.request(queue, "ingest", {"root_id": 1}, requested_by="human").job_uid
        control.claim_next(queue)  # and here its engine died
    assert run(case)
    assert job(case, job_uid).state == "finished"
    assert ledger(case)["root:kape/notes.txt"] == ("completed", None, 1, 1, 2)
    assert visible_events(case) == 3


def test_members_of_an_archive_that_will_not_be_read_do_not_wait_for_ever(case, evidence):
    ask_root(case, evidence)
    assert run(case)
    with closing(connect.open_evidence(case, "engine")) as conn:
        root = roots.get_root(conn, 1)
        outer = running_stream(conn, root, "bundle.zip", records=0)
        inner = discover.record(conn, root, [discover.StreamEntry("root:kape/bundle.zip!inner.zip", "x", 1)],
                                parent_stream_id=outer)[0].stream_id
        deep = discover.record(conn, root, [discover.StreamEntry("root:kape/bundle.zip!inner.zip!a.log", "x", 1)],
                               parent_stream_id=inner)[0].stream_id
        other = discover.record(conn, root, [discover.StreamEntry("root:kape/free.log", "x", 1)])[0].stream_id
        writer.abandon(conn, outer, "failed", "engine_interrupted")
        assert engine.sweep_members(conn) == 2
        assert engine.sweep_members(conn) == 0
    rows = {row[0]: row[1:] for row in query(case, "select stream_id, state, state_reason from streams")}
    assert rows[inner] == rows[deep] == ("blocked", "container_failed")
    assert rows[other] == ("pending", None)
    assert ("root:kape/bundle.zip!inner.zip!a.log", "blocked", "blocking", "container_failed", 1) in warnings(case)


def test_the_engine_shows_that_it_is_alive_while_it_ingests(case, tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "HEARTBEAT", 0.0)
    beats = []
    real = control.heartbeat
    monkeypatch.setattr(control, "heartbeat", lambda conn: beats.append(1) or real(conn))
    ingest(case, slow_folder(tmp_path, files=2, lines=10), command=parsing(MOODY))
    assert len(beats) >= 2
    monkeypatch.setattr(engine, "HEARTBEAT", 3600.0)
    beats.clear()
    (tmp_path / "evidence" / "new.log").write_bytes(b"SLOW\n" + b"line\n" * 10)
    ask_ingest(case)
    assert run(case, command=parsing(MOODY))
    assert states(case)["root:kape/new.log"] == "completed"  # it went round its loop many times
    assert beats == []


def test_an_engine_that_stays_takes_jobs_as_they_come_and_shows_that_it_is_alive(case, evidence, monkeypatch):
    naps, beats, asked = [], [], []
    real = control.heartbeat
    monkeypatch.setattr(control, "heartbeat", lambda conn: beats.append(len(naps)) or real(conn))

    class Clock:
        monotonic = staticmethod(time.monotonic)

        @staticmethod
        def sleep(seconds):
            naps.append(seconds)
            if len(naps) == 2:
                asked.append(ask_root(case, evidence))  # while the engine has nothing to do
            if len(naps) == 4:
                raise KeyboardInterrupt  # the process is stopped

    monkeypatch.setattr(engine, "time", Clock)
    with pytest.raises(KeyboardInterrupt):
        Engine(case).run(idle=0.25)
    assert naps == [0.25] * 4
    assert beats == [1, 2, 3]  # after every nap
    assert job(case, asked[0]).state == "finished"
    assert run(case) is True  # and it let go of the case


# --- the command line ----------------------------------------------------------------------------

def cli(*args: str, passphrase: str = PASSPHRASE) -> subprocess.CompletedProcess:
    """The command line, with the passphrase on standard input (from a pipe it is the first line). Its
    messages are Korean: the pipe is read in UTF-8, so the child is told to write it."""
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([sys.executable, "-m", "casestrata.core.cli", *args], cwd=REPO, capture_output=True,
                          text=True, encoding="utf-8", timeout=120, input=passphrase + "\n", env=env)


def test_a_case_from_the_first_command_to_the_ingested_root(tmp_path, evidence):
    case = tmp_path / "new case"
    made = cli("init", str(case), "--case-uid", "case-cli")
    assert (made.returncode, made.stdout.strip(), made.stderr) == (0, "case-cli", "")
    asked = cli("root", "add", str(case), str(evidence), "--label", "kape")
    assert asked.returncode == 0 and len(asked.stdout.strip()) == 32
    assert cli("root", "add", str(case), str(case / "exports"), "--label", "inside").returncode == 0  # asked; it will fail
    assert cli("engine", str(case), "--once", "--workers", "2").returncode == 0
    early = cli("ingest", str(case), "nope")
    assert early.returncode == 1 and early.stderr.startswith("E_ROOT_NOT_REGISTERED: ") and early.stdout == ""
    by_label, by_number = cli("ingest", str(case), "kape"), cli("ingest", str(case), "1")
    assert by_label.returncode == by_number.returncode == 0
    ran = cli("engine", str(case), "--once")
    assert (ran.returncode, ran.stdout, ran.stderr) == (0, "", "")
    assert states(case) == {"root:kape/disk.bin": "unsupported", "root:kape/notes.txt": "completed",
                            "root:kape/logs/auth.log": "completed"}
    assert query(case, "select approval_uid like 'apr_%', source_class from evidence_roots") == [(1, "collection")]
    with closing(connect.open_analysis(case, "viewer")) as analysis:
        signed = analysis.execute("SELECT target_kind, target_id, decision FROM approvals ORDER BY seq").fetchall()
    assert signed == [("evidence_root", "kape", "authorize"), ("evidence_root", "inside", "authorize")]
    checked = cli("verify-seals", str(case))
    assert checked.returncode == 0 and checked.stdout.count("\tvalid\t") == 2
    head = cli("seal-head", str(case)).stdout.split()
    assert head[0] == "2" and checked.stdout.rstrip().endswith(head[1])
    wrong = cli("root", "add", str(case), str(evidence), "--label", "again", passphrase="not the passphrase")
    assert wrong.returncode == 1 and wrong.stderr.startswith("E_UNLOCK_INVALID")

    listing = [line.split("\t") for line in cli("jobs", str(case)).stdout.splitlines()]
    assert [row[1:] for row in listing] == [
        ["register_root", "finished", "-", "-"], ["register_root", "failed", "-", "E_OUTPUT_UNDER_INPUT"],
        ["ingest", "finished", "evidence", "-"], ["ingest", "finished", "evidence", "-"]]
    assert listing[2][0] == by_label.stdout.strip()
    newest = [line.split("\t") for line in cli("jobs", str(case), "--limit", "1").stdout.splitlines()]
    assert [row[0] for row in newest] == [by_number.stdout.strip()]
    with closing(connect.open_control(case)) as conn:
        control.add_event(conn, by_label.stdout.strip(), "info", "seen by the test")
    one = cli("jobs", str(case), by_label.stdout.strip())
    assert '"state": "finished"' in one.stdout and '"completed": 2' in one.stdout
    assert one.stdout.rstrip().endswith("\tinfo\tseen by the test")  # the log of the job comes after it


def test_the_command_line_says_when_the_case_has_its_engine(case):
    with lock.acquire(case):
        ran = cli("engine", str(case), "--once")
    assert (ran.returncode, ran.stdout) == (0, "")
    assert ran.stderr.strip() == "another engine is running this case"


@pytest.mark.parametrize("error", [OSError(errno.ENOSPC, "No space left on device"),
                                   sqlite3.OperationalError("database or disk is full")])
def test_the_command_line_says_in_one_line_that_the_engine_stopped_for_want_of_disk(case, monkeypatch, capsys, error):
    from casestrata.core import cli as command_line

    def stop(self, **options):
        raise error

    monkeypatch.setattr(Engine, "run", stop)
    assert command_line.main(["engine", str(case), "--once"]) == 1
    said = capsys.readouterr()
    assert said.out == "" and said.err.count("\n") == 1
    assert said.err.startswith("E_STORAGE: 사건 폴더에 쓸 수 없습니다")
    assert ("No space left" in said.err) or ("disk is full" in said.err)


@pytest.mark.parametrize("name", ["Doğan", "café", "mañana ü", "\U0001f600 로그"])
def test_what_the_command_line_writes_to_a_file_does_not_fail_on_a_name_the_locale_cannot_show(tmp_path, case, name):
    folder = tmp_path / name  # not all in cp949, the encoding of a pipe on a Korean Windows
    folder.mkdir()
    env = {**os.environ, "PYTHONIOENCODING": "cp949"}
    asked = subprocess.run([sys.executable, "-m", "casestrata.core.cli", "root", "add", str(case), str(folder),
                            "--label", "kape"], cwd=REPO, capture_output=True, env=env, timeout=120,
                           input=PASSPHRASE.encode() + b"\n")
    assert asked.returncode == 0
    shown = subprocess.run([sys.executable, "-m", "casestrata.core.cli", "jobs", str(case), asked.stdout.decode().strip()],
                           cwd=REPO, capture_output=True, env=env, timeout=120)
    assert (shown.returncode, shown.stderr) == (0, b"")
    text = shown.stdout.decode("cp949")
    body = json.loads(text[:text.index("\n}") + 2])  # the JSON of the job, before its log
    assert body["params"]["path"] == str(folder)  # the same name, whatever the encoding could not hold
    assert "로그" not in name or "로그" in text  # what cp949 can hold is written as it is
    zero = subprocess.run([sys.executable, "-m", "casestrata.core.cli", "engine", str(case), "--once", "--workers", "0"],
                          cwd=REPO, capture_output=True, env=env, timeout=120)
    assert zero.returncode == 2 and zero.stderr.startswith(b"E_INVALID_PARAMS: ") and zero.stderr.count(b"\n") == 1


def test_what_cannot_be_encoded_is_written_as_json_escapes_it():
    from casestrata.core import cli as command_line
    assert "é \U0001f600 ok \udc80".encode("ascii", "casestrata.json") == b"\\u00e9 \\ud83d\\ude00 ok \\udc80"
    assert json.loads('"' + "é\U0001f600".encode("ascii", "casestrata.json").decode() + '"') == "é\U0001f600"
    with pytest.raises(UnicodeDecodeError):
        b"\xff".decode("utf-8", "casestrata.json")  # only for writing
    assert command_line._json_escape


def test_errors_of_the_command_line_are_one_line_and_an_exit_code(tmp_path, case):
    missing = cli("jobs", str(tmp_path / "no such case"))
    assert missing.returncode == 1 and missing.stderr.startswith("E_NOT_FOUND: ") and missing.stderr.count("\n") == 1
    twice = cli("init", str(case))
    assert twice.returncode == 2 and twice.stderr.startswith("E_INVALID_PARAMS: ")
    assert cli("frobnicate").returncode == 2
    unnamed = cli("root", "add", str(case), str(tmp_path))  # a root has a label, and a human gives it
    assert unnamed.returncode == 2 and "--label" in unnamed.stderr
    export = cli("root", "add", str(case), str(tmp_path), "--label", "siem", "--query-export")
    relative = cli("root", "add", str(case), "tests", "--label", "rel")  # as typed in the folder the command ran in
    assert export.returncode == relative.returncode == 0
    with closing(connect.open_control(case)) as conn:
        assert control.get(conn, export.stdout.strip()).params == {
            "path": str(tmp_path), "label": "siem", "source_class": "query_export"}
        assert control.get(conn, relative.stdout.strip()).params == {
            "path": str(REPO / "tests"), "label": "rel", "source_class": "collection"}
        assert [job.type for job in control.list_jobs(conn)] == ["register_root"] * 2  # the one without a label asked nothing


def test_stopping_the_engine_by_hand_is_not_an_error_of_the_command(case, monkeypatch, capsys):
    from casestrata.core import cli as command_line

    def stop(self, **options):
        raise KeyboardInterrupt

    monkeypatch.setattr(Engine, "run", stop)
    assert command_line.main(["engine", str(case)]) == 0
    said = capsys.readouterr()
    assert (said.out, said.err) == ("", "the engine was stopped\n")


@pytest.mark.parametrize("args, workers, once, rules", [
    (["--once", "--workers", "3"], 3, True, None), ([], None, False, None),
    (["--rules", "sigma/rules", "--rules", "team"], None, False, ["sigma/rules", "team"])])   # folders of rules, as given
def test_the_engine_command_runs_the_engine_as_asked(case, monkeypatch, args, workers, once, rules):
    from casestrata.core import cli as command_line
    made = []

    class Fake:
        def __init__(self, case_dir, **options):
            made.append((case_dir, options))

        def run(self, **options):
            made.append(options)
            return True

    monkeypatch.setattr(command_line.engine, "Engine", Fake)
    assert command_line.main(["engine", str(case), *args]) == 0
    assert made == [(str(case), {"workers": workers, "rules_dirs": rules}), {"once": once}]


def test_gzip_files_are_read_inside_a_tar_and_on_their_own(case, tmp_path):
    # a CloudTrail log as S3 keeps it, inside a tar; a rotated syslog on its own
    import gzip as gz
    folder = tmp_path / "evidence"
    (folder / "var" / "log").mkdir(parents=True)
    trail = b'{"Records": [{"eventVersion": "1.08", "eventTime": "2026-11-21T09:00:00Z", "eventSource": "s3.amazonaws.com", ' \
            b'"eventName": "ListBuckets", "awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.7", ' \
            b'"userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::123456789012:user/alex", "accountId": "123456789012"}}]}'
    (folder / "cloud.tar").write_bytes(tar_of({"trail/ct.json.gz": gz.compress(trail)}))
    (folder / "var" / "log" / "auth.log.2.gz").write_bytes(
        gz.compress(b"Nov 21 09:00:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n"))
    done = ingest(case, folder)
    assert done.state == "finished"
    found = states(case)
    assert found["root:kape/cloud.tar!trail/ct.json.gz!ct.json"] == "completed"
    assert found["root:kape/var/log/auth.log.2.gz!auth.log.2"] == "completed"
    with closing(connect.open_evidence(case, "viewer")) as ev:
        artifacts = dict(ev.execute("SELECT artifact, count(*) FROM events GROUP BY artifact").fetchall())
    assert artifacts.get("cloudtrail") == 1 and artifacts.get("syslog") == 1


def test_a_rotated_syslog_in_gzip_takes_its_year_from_the_time_gzip_kept(case, tmp_path):
    # logrotate's gzip keeps the compressed file's last write: 1 June 2024. "Nov 21" cannot be after it,
    # so it is November 2023, the year said as a guess once a zone is given (timeliner.year_for)
    import gzip as gz
    from datetime import datetime, timezone
    folder = tmp_path / "evidence"
    (folder / "var" / "log").mkdir(parents=True)
    written = datetime(2024, 6, 1, tzinfo=timezone.utc).timestamp()
    (folder / "var" / "log" / "auth.log.2.gz").write_bytes(gz.compress(
        b"Nov 21 09:00:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n", mtime=int(written)))
    assert ingest(case, folder).state == "finished"
    with closing(connect.open_evidence(case, "viewer")) as ev:
        naive, basis = ev.execute("SELECT ts_naive_us, tz_basis FROM events WHERE artifact = 'syslog'").fetchone()
    assert basis == "unknown" and datetime.fromtimestamp(naive / 1e6, timezone.utc).replace(tzinfo=None) == datetime(2023, 11, 21, 9)
