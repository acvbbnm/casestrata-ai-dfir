"""The supervisor: workers, their limits, poison retry, inflight rows
(docs/spec/05_DESIGN_SPEC.md 5.4, 5.5)."""
from __future__ import annotations

import hashlib
import os
import signal
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core.store import rawstore
from casestrata.core import connect, control, frames, ids, worker
from casestrata.core.accessor import discover, roots
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.ingest import supervisor, writer
from casestrata.core.ingest.supervisor import Done, Limits, Supervisor, Task
from casestrata.core.parsers import ParseIssue, RawRecord
from casestrata.core.store import casedir

ENTRY = worker.command()
LAST = "raise SystemExit(worker._entry())\n"
START = frames.encode(frames.Start("text", "1"))
END = frames.encode(frames.End(0, 0))
RECORD = frames.encode(RawRecord("off:0", {"text": "x"}, b"x\n"))


def patched(lines: str):
    """The command of a worker that runs ``lines`` after loading the package and before serving."""
    assert worker.BOOT.endswith(LAST)
    return lambda: [*ENTRY[:3], worker.BOOT.removesuffix(LAST) + lines + LAST, ENTRY[4]]


def parsing(body: str):
    """A worker whose text parser is ``body`` (the body of a generator over ``src`` and ``ctx``)."""
    return patched("import os, sys, time\nfrom casestrata.core.parsers import text, RawRecord, ParseIssue\n"
                   "def parse(self, src, ctx):\n" + textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
                   + "\n    yield from ()\ntext.TextParser.parse = parse\n")


def saying(data: bytes, then: str = "os._exit(0)"):
    """A worker that takes its request, writes ``data`` where frames go, and then does ``then``."""
    return patched(f"import os, sys, time\nsys.stdin.buffer.read()\nos.write(1, {data!r})\n{then}\n")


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


class Bench:
    def __init__(self, tmp_path: Path) -> None:
        self.case = tmp_path / "case"
        casedir.create(self.case, "case-0001")
        (tmp_path / "evidence").mkdir()
        self.evidence = connect.open_evidence(self.case, "engine")
        self.control = connect.open_control(self.case)
        self.root = roots.register_root(self.evidence, self.case, tmp_path / "evidence", "kape",
                                        source_class="collection", approval_uid="apr_1")
        control.request(self.control, "ingest", {}, requested_by="human")
        self.job_uid = control.claim_next(self.control).job_uid
        self.made: list[Supervisor] = []

    def task(self, name: str = "a.log", data: bytes = b"one\ntwo\nthree\n", *, version: str = "1",
             source: SpooledSource | None = None) -> Task:
        lineage = ids.canonical_lineage("kape", name)
        stream_id = discover.record(self.evidence, self.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
        source = source or SpooledSource(hashlib.sha256(data).digest(), len(data), data)
        stream = writer.open_stream(self.evidence, stream_id, source, parser="text", parser_version="1",
                                    fidelity="raw_only", artifact="text")
        return Task(stream, source, "text", version)

    def sup(self, command=worker.command, **options) -> Supervisor:
        options.setdefault("workers", 2)
        made = Supervisor(self.case, self.evidence, self.control, self.job_uid, command=command, **options)
        self.made.append(made)
        return made

    def run(self, sup: Supervisor, tasks: list[Task], seconds: float = 60) -> list[Done]:
        tasks, out, deadline = list(tasks), [], time.monotonic() + seconds
        while tasks or sup.busy:
            assert time.monotonic() < deadline, "the supervisor did not finish in time"
            while tasks and sup.free:
                sup.start(tasks.pop(0))
            out += sup.poll(0.05)
        return out

    def ledger(self) -> list[tuple]:
        return self.evidence.execute("select state, state_reason, sealed, attempts, records_ok from streams "
                                     "order by stream_id").fetchall()

    def rows(self) -> tuple[int, int]:
        return tuple(self.evidence.execute(f"select count(*) from {table}").fetchone()[0]
                     for table in ("events", "records_raw"))

    def warnings(self) -> list[tuple]:
        return self.evidence.execute("select stream_id, kind, severity, reason, count from ingest_warnings "
                                     "order by warning_id").fetchall()

    def close(self) -> None:
        for made in self.made:
            made.close()
        self.evidence.close()
        self.control.close()


@pytest.fixture
def bench(tmp_path):
    made = Bench(tmp_path)
    yield made
    made.close()


def outcome(done: list[Done]) -> list[tuple]:
    return [(item.task.stream.lineage.rsplit("/", 1)[-1], item.state, item.reason, item.attempts) for item in done]


# --- streams that parse --------------------------------------------------------------------------

def test_a_stream_is_parsed_by_a_worker_and_sealed(bench):
    sup = bench.sup()
    assert (sup.free, sup.busy, sup.confined) == (2, False, None)
    task = bench.task()
    done = bench.run(sup, [task])
    assert done == [Done(task, "completed", None, 1, "")]
    assert bench.ledger() == [("completed", None, 1, 1, 3)]
    assert bench.evidence.execute("select record_ref from events order by event_id").fetchall() == [
        ("off:0",), ("off:4",), ("off:8",)]
    assert (sup.free, sup.busy) == (2, False)
    assert control.list_inflight(bench.control) == []
    assert sup.confined is (os.name == "nt" or hasattr(__import__("resource"), "prlimit"))


def test_no_more_workers_run_than_there_are_places(bench):
    sup = bench.sup(parsing("time.sleep(0.4)\nyield RawRecord('off:0', {'text': ctx.name}, b'x')"), workers=2)
    tasks = [bench.task(f"{n}.log", b"%d\n" % n) for n in range(5)]
    sup.start(tasks[0])
    assert (sup.free, sup.busy) == (1, True)
    sup.start(tasks[1])
    assert sup.free == 0
    with pytest.raises(RuntimeError):
        sup.start(tasks[2])
    assert len(control.list_inflight(bench.control)) == 2
    done = bench.run(sup, tasks[2:])
    assert sorted(outcome(done)) == [(f"{n}.log", "completed", None, 1) for n in range(5)]
    assert bench.rows() == (5, 5)


def test_lost_records_make_the_stream_partial(bench):
    sup = bench.sup(parsing("""
        yield RawRecord('off:0', {'text': 'kept'}, b'kept')
        yield ParseIssue('bad_line', 'off:4', lost=2, sample='??')
    """))
    done = bench.run(sup, [bench.task()])
    assert outcome(done) == [("a.log", "partial", None, 1)]
    assert bench.ledger() == [("partial", None, 1, 1, 1)]
    assert bench.warnings() == [(1, "extraction", "degraded", "bad_line", 1)]


def test_a_stream_spooled_to_disk_is_named_by_its_path(bench, tmp_path):
    data = b"from disk\n" * 3
    path = tmp_path / "spooled"
    path.write_bytes(data)
    source = SpooledSource(hashlib.sha256(data).digest(), len(data), None, str(path))
    done = bench.run(bench.sup(), [bench.task(data=data, source=source)])
    assert outcome(done) == [("a.log", "completed", None, 1)]
    assert bench.rows() == (3, 3)


def test_a_stream_of_some_megabytes_passes_through_standard_input(bench):
    data = b"".join(b"line %07d\n" % n for n in range(400_000))  # 4.8 MB
    done = bench.run(bench.sup(), [bench.task(data=data)])
    assert outcome(done) == [("a.log", "completed", None, 1)]
    assert bench.ledger() == [("completed", None, 1, 1, 400_000)]


def test_frames_wait_when_the_writer_is_behind(bench, monkeypatch):
    monkeypatch.setattr(supervisor, "QUEUE_BYTES", 2000)
    sup = bench.sup(parsing("""
        for n in range(300):
            yield RawRecord(f'off:{n}', {'text': 'x'}, b'x' * 500)
    """))
    done = bench.run(sup, [bench.task("a.log"), bench.task("b.log", b"b\n")])
    assert sorted(outcome(done)) == [("a.log", "completed", None, 1), ("b.log", "completed", None, 1)]
    assert bench.rows() == (600, 600)


def test_the_worker_is_told_the_parser_and_the_lineage(bench):
    sup = bench.sup(parsing("yield RawRecord('off:0', {}, '|'.join([ctx.lineage, ctx.name, os.getcwd()]).encode())"))
    assert outcome(bench.run(sup, [bench.task("logs/a.log")])) == [("a.log", "completed", None, 1)]
    lineage, name, folder = rawstore.payload(bench.evidence, bench.evidence.execute("select raw_id from records_raw").fetchone()[0]).decode().split("|")
    assert (lineage, name) == ("root:kape/logs/a.log", "a.log")
    assert os.path.samefile(folder, bench.case)  # the worker runs in the case folder, not where the engine was


def test_how_a_worker_is_started(bench, monkeypatch):
    seen = {}
    real = subprocess.Popen

    def popen(command, **options):
        seen.update(options, command=command)
        return real(command, **options)

    monkeypatch.setattr(subprocess, "Popen", popen)
    bench.run(bench.sup(), [bench.task()])
    assert seen["command"] == worker.command()
    assert seen["cwd"] == str(bench.case)  # the one folder known to be outside every evidence root
    assert (seen["stdin"], seen["stdout"], seen["stderr"]) == (subprocess.PIPE,) * 3
    if os.name == "nt":  # 0x4: made suspended, so that it is in its job before it runs
        assert seen["creationflags"] == subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW | 0x4
        assert supervisor.CREATE_SUSPENDED == 0x4
    else:
        assert seen["start_new_session"] is True


@pytest.mark.skipif(os.name != "nt", reason="the job of a worker is a Windows matter")
def test_the_interpreter_behind_a_launcher_is_in_the_job_too(bench, tmp_path):
    """In a virtual environment the process that is started is a launcher. When the engine is busy
    and the launcher runs before it is put in the job, the interpreter is started outside."""
    import ctypes
    from ctypes import wintypes

    def in_job(pid: int, job) -> bool:
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.OpenProcess.restype = ctypes.c_void_p
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        assert handle
        found = wintypes.BOOL()
        assert kernel32.IsProcessInJob(ctypes.c_void_p(handle), ctypes.c_void_p(job), ctypes.byref(found))
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return bool(found.value)

    busy = threading.Event()

    def spin():
        while not busy.is_set():
            sum(range(1000))

    spinners = [threading.Thread(target=spin, daemon=True) for _ in range(4)]
    for thread in spinners:
        thread.start()
    try:
        note = tmp_path / "parser.pid"
        sup = bench.sup(parsing(f"""
            open({str(note)!r}, 'w').write(f'{{os.getpid()}} .')
            time.sleep(120)
        """), workers=3)
        for name in ("a.log", "b.log", "c.log"):
            note.unlink(missing_ok=True)
            sup.start(bench.task(name))
            run = sup._runs[-1]
            while not note.exists() or not note.read_text().endswith("."):
                sup.poll(0.05)
            parser = int(note.read_text().split()[0])
            assert in_job(run.process.pid, run.job) and in_job(parser, run.job)
    finally:
        busy.set()
    assert sup.confined is True
    assert len(sup.cancel()) == 3


def test_the_ledger_of_who_works_on_what(bench):
    sup = bench.sup(parsing("time.sleep(0.8)"))
    task = bench.task("slow.log")
    sup.start(task)
    (row,) = control.list_inflight(bench.control)
    assert (row.job_uid, row.lineage, row.attempt) == (bench.job_uid, "root:kape/slow.log", 1)
    assert row.worker_pid > 0 and alive(row.worker_pid)
    assert outcome(bench.run(sup, [])) == [("slow.log", "completed", None, 1)]
    assert control.list_inflight(bench.control) == []
    assert not alive(row.worker_pid)


def test_the_row_is_written_before_the_worker_exists(bench, monkeypatch):
    seen = []

    def popen(command, **options):
        seen.append([(row.lineage, row.worker_pid, row.attempt) for row in control.list_inflight(bench.control)])
        raise OSError("no such program")

    monkeypatch.setattr(subprocess, "Popen", popen)
    with pytest.raises(OSError):
        bench.sup().start(bench.task())
    assert seen == [[("root:kape/a.log", 0, 1)]]


def test_what_a_worker_prints_to_standard_error_does_not_stop_it(bench):
    sup = bench.sup(parsing("""
        sys.stderr.write('x' * 2_000_000)
        yield RawRecord('off:0', {'text': 'after'}, b'x')
    """))
    assert outcome(bench.run(sup, [bench.task()])) == [("a.log", "completed", None, 1)]


# --- streams that do not -------------------------------------------------------------------------

def test_a_parser_that_raises_is_tried_twice_and_the_next_stream_goes_on(bench):
    sup = bench.sup(parsing("""
        if ctx.name == 'poison.log':
            yield RawRecord('off:0', {'text': 'before'}, b'x')
            sys.stderr.write('y' * 10_000)
            raise RuntimeError('boom at the end')
        yield RawRecord('off:0', {'text': 'fine'}, b'x')
    """), workers=1)
    done = bench.run(sup, [bench.task("poison.log"), bench.task("good.log", b"g\n")])
    assert outcome(done) == [("poison.log", "failed", "parser_error", 2), ("good.log", "completed", None, 1)]
    assert done[0].note.rstrip().endswith("RuntimeError: boom at the end")
    assert len(done[0].note) == supervisor.STDERR_TAIL == 4096
    assert bench.ledger() == [("failed", "parser_error", 0, 2, 0), ("completed", None, 1, 1, 1)]
    assert bench.rows() == (1, 1)
    assert bench.warnings() == [(1, "poison", "blocking", "parser_error", 1)]
    assert control.list_inflight(bench.control) == []
    assert supervisor.ATTEMPTS == 2


def test_a_worker_that_dies_once_gets_its_second_attempt(bench, tmp_path):
    marker = tmp_path / "first-attempt-done"
    sup = bench.sup(parsing(f"""
        yield RawRecord('off:0', {{'text': 'one'}}, b'1')
        yield RawRecord('off:1', {{'text': 'two'}}, b'2')
        if not os.path.exists({str(marker)!r}):
            open({str(marker)!r}, 'w').close()
            sys.stdout.flush()
            os._exit(9)
    """))
    task = bench.task()
    seen = []
    sup.start(task)
    while sup.busy:
        seen += [(row.attempt, row.worker_pid > 0) for row in control.list_inflight(bench.control)]
        done = sup.poll(0.02)
    assert outcome(done) == [("a.log", "completed", None, 2)]
    assert done[0].task.stream == writer.Stream(task.stream.stream_id, task.stream.stream_uid, task.stream.lineage,
                                                "original", "text", 2)
    assert bench.ledger() == [("completed", None, 1, 2, 2)]
    assert bench.rows() == (2, 2)
    assert bench.warnings() == []
    assert {(1, True), (2, True)} <= set(seen)


def test_starts_before_this_supervisor_do_not_count_against_the_stream(bench):
    task = bench.task()
    again = writer.open_stream(bench.evidence, task.stream.stream_id, task.source, parser="text", parser_version="1",
                               fidelity="raw_only", artifact="text")  # as after an engine that died twice
    again = writer.open_stream(bench.evidence, task.stream.stream_id, task.source, parser="text", parser_version="1",
                               fidelity="raw_only", artifact="text")
    assert again.attempts == 3
    sup = bench.sup(parsing("raise RuntimeError('boom')"))
    done = bench.run(sup, [Task(again, task.source, "text", "1")])
    assert outcome(done) == [("a.log", "failed", "parser_error", 4)]  # two workers here, as for any stream
    assert bench.ledger() == [("failed", "parser_error", 0, 4, 0)]


def test_the_notes_of_the_engine_are_sealed_with_the_stream_once(bench, tmp_path):
    marker = tmp_path / "first-attempt-done"
    sup = bench.sup(parsing(f"""
        yield ParseIssue('long_line', 'off:0', severity='info')
        if not os.path.exists({str(marker)!r}):
            open({str(marker)!r}, 'w').close()
            raise RuntimeError('once')
    """))
    task = bench.task()
    notes = (ParseIssue("raw_only", severity="info"), ParseIssue("sniff_failed:evtx", severity="degraded"))
    done = bench.run(sup, [Task(task.stream, task.source, "text", "1", notes)])
    assert outcome(done) == [("a.log", "completed", None, 2)]
    assert done[0].task.notes == notes
    assert bench.warnings() == [(1, "extraction", "info", "raw_only", 1), (1, "extraction", "degraded", "sniff_failed:evtx", 1),
                                (1, "extraction", "info", "long_line", 1)]


def test_a_note_of_the_engine_does_not_count_lost_records(bench):
    task = bench.task()
    sup = bench.sup()
    with pytest.raises(ValueError):
        sup.start(Task(task.stream, task.source, "text", "1", (ParseIssue("made_up", lost=1),)))
    assert (sup.busy, control.list_inflight(bench.control)) == (False, [])


def test_a_refused_request_is_the_engines_mistake_and_is_not_tried_again(bench):
    wrong = SpooledSource(hashlib.sha256(b"what the ledger says").digest(), 5, b"other")
    done = bench.run(bench.sup(), [bench.task(source=wrong)])
    assert outcome(done) == [("a.log", "failed", "worker_refused", 1)]
    assert "not what the request names" in done[0].note
    assert bench.ledger() == [("failed", "worker_refused", 0, 1, 0)]


@pytest.mark.parametrize("code, reason", [(3, "parser_error"), (2, "worker_refused"), (4, "worker_died"),
                                          (1, "worker_died"), (77, "worker_died")])
def test_the_exit_code_says_how_a_worker_ended(bench, code, reason):
    done = bench.run(bench.sup(saying(START + END, f"os._exit({code})")), [bench.task()])
    assert outcome(done) == [("a.log", "failed", reason, 1 if reason == "worker_refused" else 2)]
    assert bench.ledger()[0][:3] == ("failed", reason, 0)  # an end frame does not make up for the exit code


@pytest.mark.parametrize("said, reason", [
    (START, "no_end_frame"),
    (b"", "no_end_frame"),
    (START + RECORD, "no_end_frame"),
    (b"\x00\x00\x00\x05Zjunk", "bad_frame"),
    (START + END[:-2], "bad_frame"),
    (b"\xff\xff\xff\xff", "bad_frame"),
    (END, "bad_frame"),
    (RECORD + END, "bad_frame"),
    (START + START + END, "bad_frame"),
    (START + END + RECORD, "bad_frame"),
    (START + END + END, "bad_frame"),
    (START + frames.encode(frames.Request("text", "root:a/b", bytes(32), 0)) + END, "bad_frame"),
    (frames.encode(frames.Start("text", "2")) + END, "bad_frame"),
    (frames.encode(frames.Start("csv", "1")) + END, "bad_frame"),
    (START + RECORD + RECORD + frames.encode(frames.End(2, 0)), "duplicate_record_ref"),
    (START + RECORD + frames.encode(frames.End(2, 0)), "count_mismatch"),
    (START + RECORD + frames.encode(frames.End(1, 1)), "count_mismatch"),
])
def test_output_that_is_not_the_protocol_fails_the_stream(bench, said, reason):
    done = bench.run(bench.sup(saying(said)), [bench.task()])
    assert outcome(done) == [("a.log", "failed", reason, 2)]
    assert bench.ledger() == [("failed", reason, 0, 2, 0)]
    assert bench.rows() == (0, 0)
    assert bench.warnings() == [(1, "poison", "blocking", reason, 1)]


def test_the_protocol_as_it_should_be_seals(bench):
    done = bench.run(bench.sup(saying(START + RECORD + frames.encode(frames.End(1, 0)))), [bench.task()])
    assert outcome(done) == [("a.log", "completed", None, 1)]


def test_a_worker_that_breaks_the_protocol_is_not_waited_for(bench):
    began = time.monotonic()
    done = bench.run(bench.sup(saying(END, "time.sleep(120)")), [bench.task()])
    assert outcome(done) == [("a.log", "failed", "bad_frame", 2)]
    assert time.monotonic() - began < 30


def test_a_worker_whose_batch_the_writer_rejects_is_not_waited_for(bench, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 2)  # the second record fills a batch, and it is the first one again
    began = time.monotonic()
    done = bench.run(bench.sup(saying(START + RECORD + RECORD, "time.sleep(120)")), [bench.task()])
    assert outcome(done) == [("a.log", "failed", "duplicate_record_ref", 2)]
    assert time.monotonic() - began < 30


@pytest.mark.parametrize("then", [END + END, b"\xff\xff\xff\xff"])
def test_what_a_worker_sent_after_its_stream_failed_does_not_change_why(bench, monkeypatch, then):
    monkeypatch.setattr(writer, "BATCH", 2)
    said = START + RECORD + RECORD + then  # a batch that is rejected; then frames out of order, or no frames at all
    done = bench.run(bench.sup(saying(said)), [bench.task()])
    assert outcome(done) == [("a.log", "failed", "duplicate_record_ref", 2)]
    assert bench.warnings() == [(1, "poison", "blocking", "duplicate_record_ref", 1)]


def test_a_stream_that_failed_is_not_also_held_to_be_over_its_time(bench):
    late = patched(f"import os, sys, time\nsys.stdin.buffer.read()\ntime.sleep(1.5)\nos.write(1, {END!r})\nos._exit(0)\n")
    sup = bench.sup(late, limits=Limits(seconds=0.5, seconds_per_100mb=0))
    sup.start(bench.task())
    done, deadline = [], time.monotonic() + 60
    while sup.busy:  # the engine was busy elsewhere: it looks only when something has arrived
        assert time.monotonic() < deadline
        done += sup.poll(30)
    assert outcome(done) == [("a.log", "failed", "bad_frame", 2)]


def test_the_parser_version_in_the_start_frame_is_the_one_in_the_ledger(bench):
    done = bench.run(bench.sup(), [bench.task(version="0")])
    assert outcome(done) == [("a.log", "failed", "bad_frame", 2)]


@pytest.mark.parametrize("confined", [True, False])
def test_a_worker_that_closes_its_output_and_stays_is_ended(bench, monkeypatch, confined):
    monkeypatch.setattr(supervisor, "EXIT_WAIT", 0.3)
    if not confined:
        monkeypatch.setattr(supervisor, "_confine", lambda process, memory: (False, None))
    began = time.monotonic()
    # The interpreter itself: behind the launcher of a virtual environment (Windows) the output
    # does not end before the process does.
    python = getattr(sys, "_base_executable", None) or sys.executable
    stays = lambda: [python, "-c", "import os, time\nos.close(1)\ntime.sleep(120)\n"]  # noqa: E731
    started, real = [], subprocess.Popen

    def popen(command, **options):
        process = real(command, **options)
        if command[0] == python:
            started.append(process)
        return process

    monkeypatch.setattr(subprocess, "Popen", popen)
    done = bench.run(bench.sup(stays), [bench.task()])
    assert outcome(done) == [("a.log", "failed", "worker_died", 2)]
    assert time.monotonic() - began < 30
    deadline = time.monotonic() + 10
    while any(process.poll() is None for process in started) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert len(started) == 2 and all(process.poll() is not None for process in started)  # with a job or without


def test_a_worker_that_has_ended_is_let_go_of(bench, monkeypatch):
    closed, real = [], supervisor._kernel32

    class Recording:
        def __init__(self):
            self._real = real()

        def __getattr__(self, name):
            return getattr(self._real, name)

        def CloseHandle(self, handle):
            closed.append(handle)
            return self._real.CloseHandle(handle)

    if os.name == "nt":
        monkeypatch.setattr(supervisor, "_kernel32", Recording)
    sup = bench.sup()
    sup.start(bench.task())
    run = sup._runs[0]
    assert outcome(bench.run(sup, [])) == [("a.log", "completed", None, 1)]
    assert all(pipe.closed for pipe in (run.process.stdin, run.process.stdout, run.process.stderr))
    assert not any(thread.is_alive() for thread in run.threads)
    if os.name == "nt":
        assert run.job and closed == [run.job]  # a job that stays open is a handle lost for every stream


@pytest.mark.skipif(os.name != "nt", reason="made suspended on Windows only")
def test_a_worker_that_cannot_be_let_run_is_an_error_and_not_a_stream_that_waits():
    python = getattr(sys, "_base_executable", None) or sys.executable
    gone = subprocess.Popen([python, "-c", "pass"])
    gone.wait()
    with pytest.raises(OSError, match="could not be started"):
        supervisor._resume(gone)


@pytest.mark.skipif(os.name != "nt", reason="made suspended on Windows only")
@pytest.mark.parametrize("when", ["first", "again"])
def test_a_worker_that_cannot_be_let_run_leaves_the_supervisor_as_it_was(bench, monkeypatch, when):
    real, made = supervisor._resume, []

    def resume(process):
        made.append(process)
        if when == "first" or len(made) == 2:
            process.kill()  # as the failing branch of _resume does
            raise OSError("the worker could not be started: NtResumeProcess returned 0xc0000001")
        real(process)

    monkeypatch.setattr(supervisor, "_resume", resume)
    jobs, closed, real_kernel32 = [], [], supervisor._kernel32
    real_confine = supervisor._confine

    def confine(process, memory):
        limited, job = real_confine(process, memory)
        jobs.append(job)
        return limited, job

    class Recording:
        def __init__(self):
            self._real = real_kernel32()

        def __getattr__(self, name):
            return getattr(self._real, name)

        def CloseHandle(self, handle):
            closed.append(handle)
            return self._real.CloseHandle(handle)

    monkeypatch.setattr(supervisor, "_confine", confine)
    monkeypatch.setattr(supervisor, "_kernel32", Recording)
    sup = bench.sup(parsing("raise RuntimeError('so that it is tried again')"))
    with pytest.raises(OSError, match="could not be started"):
        if when == "first":
            sup.start(bench.task())
        else:
            bench.run(sup, [bench.task()])
    assert (sup.busy, sup.free) == (False, 2)
    assert sup.poll(0) == [] and sup.cancel() == []  # neither waits for a worker that is not there
    sup.close()
    assert all(process.poll() is not None for process in made)
    assert all(pipe.closed for pipe in (made[-1].stdin, made[-1].stdout, made[-1].stderr))
    assert sup.confined is (None if when == "first" else True)  # a worker that never ran ran with no limit
    assert all(jobs) and sorted(closed) == sorted(jobs)  # the job of the one that never ran is let go of too


@pytest.mark.parametrize("what", ["its row", "a thread"])
def test_a_worker_that_does_not_get_going_leaves_the_supervisor_as_it_was(bench, monkeypatch, what):
    made, real_popen = [], subprocess.Popen

    def popen(command, **options):
        made.append(real_popen(command, **options))
        return made[-1]

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "Popen", popen)
        if what == "its row":
            real = control.set_inflight

            def set_inflight(conn, job_uid, lineage, *, attempt, worker_pid=0):
                if worker_pid:
                    raise sqlite3.OperationalError("database is locked")
                real(conn, job_uid, lineage, attempt=attempt, worker_pid=worker_pid)

            patch.setattr(control, "set_inflight", set_inflight)
            expected = sqlite3.OperationalError
        else:
            class Flaky(threading.Thread):  # the reader starts, the one for standard error does not
                def start(self):
                    if self._target.__name__ == "_drain":
                        raise RuntimeError("can't start new thread")
                    super().start()

            patch.setattr(supervisor.threading, "Thread", Flaky)
            expected = RuntimeError
        sup = bench.sup()
        with pytest.raises(expected):
            sup.start(bench.task())
    assert (sup.busy, sup.free) == (False, 2)
    assert sup.cancel() == []
    assert made[0].poll() is not None
    # What the reader of the one that did not get going left in the queue belongs to no stream.
    assert outcome(bench.run(sup, [bench.task("b.log")])) == [("b.log", "completed", None, 1)]
    sup.close()


@pytest.mark.skipif(os.name != "nt", reason="the job of a worker is a Windows matter")
def test_ending_a_worker_ends_what_is_in_its_job_at_once(bench, tmp_path):
    note = tmp_path / "pids"
    python = getattr(sys, "_base_executable", None) or sys.executable
    sup = bench.sup(parsing(f"""
        import subprocess
        below = subprocess.Popen([{python!r}, '-c', 'import time; time.sleep(120)'])
        open({str(note)!r}, 'w').write(f'{{os.getpid()}} {{below.pid}} .')
        time.sleep(120)
    """))
    sup.start(bench.task())
    run = sup._runs[0]
    deadline = time.monotonic() + 30
    while not note.exists() or not note.read_text().endswith("."):
        assert time.monotonic() < deadline
        time.sleep(0.05)
    started = [int(pid) for pid in note.read_text().split()[:2]]  # the parser, and what the parser started
    assert all(alive(pid) for pid in started)
    supervisor._kill(run)
    deadline = time.monotonic() + 5
    while any(alive(pid) for pid in started) and time.monotonic() < deadline:  # nothing else is done meanwhile
        time.sleep(0.05)
    assert not any(alive(pid) for pid in started)
    assert outcome(sup.cancel()) == [("a.log", "cancelled", "job_cancelled", 1)]


def test_a_worker_without_a_job_is_ended_with_everything_below_it(bench, monkeypatch, tmp_path):
    monkeypatch.setattr(supervisor, "_confine", lambda process, memory: (False, None))
    note = tmp_path / "parser.pid"
    python = getattr(sys, "_base_executable", None) or sys.executable
    # The parser starts a process of its own, as one that calls a tool would. Ending the worker
    # alone leaves that one: in a virtual environment on Windows the worker is a launcher, the
    # interpreter goes with it, and what the interpreter started stays.
    sup = bench.sup(parsing(f"""
        import subprocess
        below = subprocess.Popen([{python!r}, '-c', 'import time; time.sleep(120)'])
        open({str(note)!r}, 'w').write(f'{{os.getpid()}} {{below.pid}} .')
        time.sleep(120)
    """), limits=Limits(silence=1.5))
    sup.start(bench.task())
    while not note.exists() or not note.read_text().endswith("."):
        sup.poll(0.05)
    started = [int(pid) for pid in note.read_text().split()[:2]]  # the parser, and what the parser started
    assert all(alive(pid) for pid in started)
    done = bench.run(sup, [])
    assert outcome(done) == [("a.log", "failed", "no_response", 2)]
    started += [int(pid) for pid in note.read_text().split()[:2]]  # and those of the second attempt
    deadline = time.monotonic() + 10
    while any(alive(pid) for pid in started) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not any(alive(pid) for pid in started)
    assert sup.confined is False


# --- limits --------------------------------------------------------------------------------------

def test_the_limits_of_a_worker():
    limits = Limits()
    assert (limits.memory, limits.seconds, limits.seconds_per_100mb, limits.silence) == (2 * 2**30, 60.0, 60.0, 120.0)
    assert [limits.seconds_for(size) for size in (0, 100_000_000, 250_000_000)] == [60.0, 120.0, 210.0]
    assert Limits(seconds=5, seconds_per_100mb=0).seconds_for(10**12) == 5
    assert (supervisor.QUEUE_BYTES, supervisor.EXIT_WAIT) == (32 * 2**20, 10.0)


@pytest.mark.parametrize("cpus, workers", [(None, 1), (1, 1), (2, 1), (3, 2), (5, 4), (8, 7), (9, 8), (64, 8)])
def test_how_many_workers_run_by_default(monkeypatch, bench, cpus, workers):
    monkeypatch.setattr(os, "cpu_count", lambda: cpus)
    assert supervisor.default_workers() == workers
    assert Supervisor(bench.case, bench.evidence, bench.control, bench.job_uid).free == workers


def test_a_worker_that_says_nothing_for_too_long_is_ended(bench):
    began = time.monotonic()
    sup = bench.sup(parsing("time.sleep(120)"), limits=Limits(silence=0.5))
    done = bench.run(sup, [bench.task()])
    assert outcome(done) == [("a.log", "failed", "no_response", 2)]
    assert time.monotonic() - began < 30
    assert bench.ledger() == [("failed", "no_response", 0, 2, 0)]


def test_silence_is_one_wait_and_not_their_sum(bench):
    # Frames leave the worker about once a second; 3.6 seconds of waiting in all, never 2.5 at a time.
    sup = bench.sup(parsing("""
        for n in range(12):
            time.sleep(0.3)
            yield RawRecord(f'off:{n}', {'text': 'x'}, b'x')
    """), limits=Limits(silence=2.5))
    began = time.monotonic()
    assert outcome(bench.run(sup, [bench.task()])) == [("a.log", "completed", None, 1)]
    assert time.monotonic() - began > 3.0


def test_a_worker_that_takes_longer_than_its_stream_allows_is_ended(bench):
    began = time.monotonic()
    sup = bench.sup(parsing("""
        n = 0
        while True:
            time.sleep(0.05)
            n += 1
            yield RawRecord(f'off:{n}', {'text': 'x'}, b'x')
    """), limits=Limits(seconds=1.5, seconds_per_100mb=0, silence=60))
    done = bench.run(sup, [bench.task()])
    assert outcome(done) == [("a.log", "failed", "time_limit", 2)]
    assert 2.5 < time.monotonic() - began < 30
    assert bench.rows() == (0, 0)


def test_a_larger_stream_is_allowed_more_time(bench):
    slow = parsing("""
        time.sleep(1.2)
        yield RawRecord('off:0', {'text': 'x'}, b'x')
    """)
    limits = Limits(seconds=0.2, seconds_per_100mb=100.0, silence=60)  # one second for each megabyte
    small, large = bench.task("small.log", b"x" * 10), bench.task("large.log", b"x\n" * 1_500_000)
    done = bench.run(bench.sup(slow, limits=limits), [small, large])
    assert sorted(outcome(done)) == [("large.log", "completed", None, 1), ("small.log", "failed", "time_limit", 2)]


def test_time_the_writer_takes_is_not_the_workers(bench, monkeypatch):
    real = writer.StreamWriter.add

    def slow(self, frame):
        time.sleep(0.02)
        real(self, frame)

    monkeypatch.setattr(writer.StreamWriter, "add", slow)
    sup = bench.sup(parsing("""
        for n in range(150):
            yield RawRecord(f'off:{n}', {'text': 'x'}, b'x')
    """), limits=Limits(seconds=1.5, seconds_per_100mb=0, silence=1.5))
    began = time.monotonic()
    assert outcome(bench.run(sup, [bench.task()])) == [("a.log", "completed", None, 1)]
    assert time.monotonic() - began > 3.0  # twice what a worker may take, and it was not the worker


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def test_waiting_is_counted_while_a_read_is_out():
    clock = Clock()
    run = supervisor._Run(None, None, clock)
    clock.now = 105.0
    assert run.waits() == (5.0, 5.0)  # the first wait began when the worker was started
    run.wait_begins()                 # ... and the first read does not start it again
    clock.now = 107.0
    assert run.waits() == (7.0, 7.0)
    run.wait_ends()
    clock.now = 110.0
    assert run.waits() == (7.0, 0.0)  # the engine is busy: nobody waits for the worker
    run.wait_begins()
    clock.now = 112.0
    assert run.waits() == (9.0, 2.0)
    run.wait_ends()
    run.wait_begins()
    clock.now = 113.0
    assert run.waits() == (10.0, 1.0)


def test_reads_of_the_workers_output_are_timed():
    clock = Clock()
    run = supervisor._Run(None, None, clock)
    run.wait_ends()

    class Slow:
        def read(self, size):
            assert run.waits()[1] == 0.0  # the wait began just now
            clock.now += 4.0
            if size == 0:
                raise OSError("gone")
            return b"x" * size

    waited = supervisor._Waited(Slow(), run)
    assert waited.read(3) == b"xxx"
    assert run.waits() == (4.0, 0.0)
    with pytest.raises(OSError):
        waited.read(0)
    assert run.waits() == (8.0, 0.0)


@pytest.mark.skipif(os.name != "nt" and not hasattr(__import__("resource"), "prlimit"), reason="no memory limit here")
def test_a_worker_cannot_take_more_memory_than_its_limit(bench):
    hungry = parsing("""
        block = bytearray(600 * 2**20)
        yield RawRecord('off:0', {'text': str(len(block))}, b'x')
    """)
    assert outcome(bench.run(bench.sup(hungry), [bench.task("fits.log")])) == [("fits.log", "completed", None, 1)]
    sup = bench.sup(hungry, limits=Limits(memory=300 * 2**20))
    done = bench.run(sup, [bench.task("over.log", b"o\n")])
    assert outcome(done) == [("over.log", "failed", "parser_error", 2)]
    assert "MemoryError" in done[0].note
    assert sup.confined is True


def test_a_worker_that_could_not_be_limited_still_runs_and_it_shows(bench, monkeypatch):
    answers = iter([(True, None), (False, None), (True, None)])
    monkeypatch.setattr(supervisor, "_confine", lambda process, memory: next(answers))
    sup = bench.sup(workers=1)
    seen = []
    for n in range(3):
        assert outcome(bench.run(sup, [bench.task(f"{n}.log", b"%d\n" % n)])) == [(f"{n}.log", "completed", None, 1)]
        seen.append(sup.confined)
    assert seen == [True, False, False]


def test_the_memory_limit_is_what_the_worker_is_confined_to(bench, monkeypatch):
    seen = []
    real = supervisor._confine
    monkeypatch.setattr(supervisor, "_confine", lambda process, memory: seen.append(memory) or real(process, memory))
    bench.run(bench.sup(limits=Limits(memory=700 * 2**20)), [bench.task()])
    assert seen == [700 * 2**20]


def test_what_a_worker_started_ends_with_it(bench, tmp_path):
    note = tmp_path / "child.pid"
    sup = bench.sup(parsing(f"""
        import subprocess
        child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])
        open({str(note)!r}, 'w').write(str(child.pid))
        time.sleep(120)
    """), limits=Limits(silence=1.5))
    sup.start(bench.task())
    while not note.exists() or not note.read_text():
        sup.poll(0.05)
    child = int(note.read_text())
    assert alive(child)
    done = bench.run(sup, [])
    assert outcome(done) == [("a.log", "failed", "no_response", 2)]
    deadline = time.monotonic() + 10
    while alive(child) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not alive(child)


@pytest.mark.parametrize("confined", [True, False])
def test_what_a_worker_started_and_left_behind_does_not_hold_the_engine_up(bench, tmp_path, monkeypatch, confined):
    """The parser starts a process that lives on and then ends as it should. That process has the
    worker's standard error: nobody waits for it to let go."""
    # With a job the worker's end is the end of what it left, at once. Without one that process is
    # not ours to find, and is waited for no longer than EXIT_WAIT.
    monkeypatch.setattr(supervisor, "EXIT_WAIT", 60.0 if confined and os.name == "nt" else 1.0)
    if not confined:
        monkeypatch.setattr(supervisor, "_confine", lambda process, memory: (False, None))
    note = tmp_path / "child.pid"
    python = getattr(sys, "_base_executable", None) or sys.executable
    sup = bench.sup(parsing(f"""
        import subprocess
        child = subprocess.Popen([{python!r}, '-c', 'import time; time.sleep(60)'])
        open({str(note)!r}, 'w').write(f'{{child.pid}} .')
        yield RawRecord('off:0', {{'text': 'x'}}, b'x')
    """))
    began = time.monotonic()
    done = bench.run(sup, [bench.task()], seconds=40)
    assert outcome(done) == [("a.log", "completed", None, 1)]
    assert time.monotonic() - began < 30
    child = int(note.read_text().split()[0])
    try:
        if confined and os.name == "nt":  # the job is ended with the worker, and what was in it
            deadline = time.monotonic() + 10
            while alive(child) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not alive(child)
    finally:
        if alive(child):
            os.kill(child, signal.SIGTERM)


# --- cancelling and giving up --------------------------------------------------------------------

def test_cancelling_right_after_a_worker_went_over_a_limit_does_not_start_it_again(bench):
    sup = bench.sup(parsing("time.sleep(120)"), limits=Limits(silence=1.0))
    sup.start(bench.task())
    deadline = time.monotonic() + 30
    while sup._runs[0].verdict is None:  # until it is given up for saying nothing; it has not ended yet
        assert time.monotonic() < deadline
        sup.poll(0.05)
    assert sup._runs[0].verdict == "no_response"
    began = time.monotonic()
    done = sup.cancel()
    assert time.monotonic() - began < 20
    assert outcome(done) == [("a.log", "cancelled", "job_cancelled", 1)]
    assert bench.ledger() == [("cancelled", "job_cancelled", 0, 1, 0)]
    assert bench.warnings() == []


def test_a_poll_comes_back_when_a_stream_has_ended(bench, monkeypatch):
    monkeypatch.setattr(supervisor, "BURST", 60.0)  # it is not the time that brings it back here
    sup = bench.sup(saying(START + RECORD + frames.encode(frames.End(1, 0))))
    sup.start(bench.task("a.log"))
    sup.start(bench.task("b.log"))
    deadline = time.monotonic() + 30
    while sup._queue.qsize() < 8:  # both have said all they have (three frames and the end); nothing was taken
        assert time.monotonic() < deadline
        time.sleep(0.05)
    first = sup.poll(0)
    assert len(first) == 1 and sup.busy  # one has ended: the caller may have a stream for the free worker
    rest = bench.run(sup, [])
    assert sorted(outcome(first + rest)) == [("a.log", "completed", None, 1), ("b.log", "completed", None, 1)]


def test_a_poll_comes_back_when_its_time_is_up(bench, monkeypatch):
    assert supervisor.BURST == 0.25
    monkeypatch.setattr(supervisor, "BURST", 0.0)
    records = b"".join(frames.encode(RawRecord(f"off:{n}", {"text": "x"}, b"x\n")) for n in range(20))
    sup = bench.sup(saying(START + records + frames.encode(frames.End(20, 0))))
    sup.start(bench.task())
    deadline = time.monotonic() + 30
    while sup._queue.qsize() < 23:  # the start, twenty records, the end, and that the output ended
        assert time.monotonic() < deadline
        time.sleep(0.05)
    polls = []
    while sup.busy:
        assert time.monotonic() < deadline
        polls.append(sup.poll(0))
    # With no time for more, a poll takes one thing off the queue and lets its caller look round.
    assert [len(done) for done in polls] == [0] * 22 + [1]
    assert outcome(polls[-1]) == [("a.log", "completed", None, 1)]


def test_what_a_worker_says_on_standard_error_is_read_as_the_utf8_it_is(bench):
    done = bench.run(bench.sup(parsing("raise RuntimeError('한글 경로 C:/증거/a.log')")), [bench.task()])
    assert outcome(done) == [("a.log", "failed", "parser_error", 2)]
    assert "RuntimeError: 한글 경로 C:/증거/a.log" in done[0].note

def test_cancelling_ends_the_workers_and_their_streams(bench):
    sup = bench.sup(parsing("""
        yield RawRecord('off:0', {'text': 'x'}, b'x')
        time.sleep(120)
    """))
    tasks = [bench.task("a.log"), bench.task("b.log", b"b\n")]
    for task in tasks:
        sup.start(task)
    pids = [row.worker_pid for row in control.list_inflight(bench.control)]
    sup.poll(0.3)
    began = time.monotonic()
    done = sup.cancel()
    assert time.monotonic() - began < 30
    assert sorted(outcome(done)) == [("a.log", "cancelled", "job_cancelled", 1), ("b.log", "cancelled", "job_cancelled", 1)]
    assert bench.ledger() == [("cancelled", "job_cancelled", 0, 1, 0)] * 2
    assert bench.rows() == (0, 0)
    assert bench.warnings() == []
    assert control.list_inflight(bench.control) == []
    assert (sup.busy, sup.free) == (False, 2)
    assert not any(alive(pid) for pid in pids)
    assert sup.cancel() == []


def test_closing_ends_the_workers_and_leaves_the_ledger_alone(bench):
    sup = bench.sup(parsing("""
        for n in range(3):
            yield RawRecord(f'off:{n}', {'text': 'x'}, b'x')
        time.sleep(120)
    """))
    sup.start(bench.task())
    (row,) = control.list_inflight(bench.control)
    sup.poll(0.3)
    began = time.monotonic()
    sup.close()
    assert time.monotonic() - began < 30
    assert not alive(row.worker_pid)
    assert (sup.busy, sup.free) == (False, 2)
    assert bench.ledger() == [("running", None, 0, 1, 0)]
    assert writer.cleanup_unsealed(bench.evidence) == [(1, 1)]  # the next engine's work
    sup.close()


@pytest.mark.skipif(os.name != "nt", reason="it is Windows that refuses to end what a job is already ending")
def test_a_worker_whose_job_was_ended_is_waited_for_until_it_is_gone():
    python = getattr(sys, "_base_executable", None) or sys.executable
    for _ in range(5):
        process = subprocess.Popen([python, "-c", "import time; time.sleep(120)"],
                                   creationflags=subprocess.CREATE_NO_WINDOW | supervisor.CREATE_SUSPENDED)
        limited, job = supervisor._confine(process, 2**31)
        supervisor._resume(process)
        try:
            assert limited and job
            supervisor._kernel32().TerminateJobObject(job, 1)
            try:
                process.kill()  # refused: the job is ending it
            except OSError:
                pass
            # Popen now holds it to have ended, and its own wait comes back at once while the
            # process is still going away.
            assert supervisor._gone(process, 10) == 1
            assert not alive(process.pid)
        finally:
            supervisor._kernel32().CloseHandle(job)  # ends it too, should a line above have failed
            process.wait()


def test_a_worker_that_is_still_there_when_the_wait_is_over_is_said_to_be():
    python = getattr(sys, "_base_executable", None) or sys.executable
    process = subprocess.Popen([python, "-c", "import time; time.sleep(120)"])
    try:
        began = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            supervisor._gone(process, 0.3)
        assert 0.2 < time.monotonic() - began < 10
        assert alive(process.pid)
    finally:
        process.kill()
        assert supervisor._gone(process, 10) != 0 and not alive(process.pid)


def test_closing_frees_readers_that_wait_for_the_writer(bench, monkeypatch):
    monkeypatch.setattr(supervisor, "QUEUE_BYTES", 100)
    sup = bench.sup(parsing("""
        for n in range(50):
            yield RawRecord(f'off:{n}', {'text': 'x'}, b'x' * 400)
    """))
    sup.start(bench.task())
    time.sleep(1.0)  # the reader now waits at the gate: nothing takes frames off the queue
    threads = threading.active_count()
    sup.close()
    assert threading.active_count() <= threads - 2


def test_an_error_of_the_database_goes_to_the_caller(bench, monkeypatch):
    def full(self, frame):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(writer.StreamWriter, "add", full)
    sup = bench.sup()
    sup.start(bench.task())
    with pytest.raises(sqlite3.OperationalError, match="disk is full"):
        for _ in range(200):
            sup.poll(0.05)
    sup.close()
    assert bench.ledger() == [("running", None, 0, 1, 0)]


# --- the gate ------------------------------------------------------------------------------------

def test_one_frame_always_passes_the_gate_and_the_next_waits_for_room():
    gate = supervisor._Gate(10)
    gate.enter(50)  # larger than the limit, and still let in: nothing else is waiting to be written
    passed = []
    second = threading.Thread(target=lambda: (gate.enter(1), passed.append("second")), daemon=True)
    second.start()
    second.join(0.3)
    assert passed == []
    gate.leave(50)
    second.join(5)
    assert passed == ["second"]
    gate.enter(9)   # 1 + 9 is the limit, not over it
    third = threading.Thread(target=lambda: (gate.enter(1), passed.append("third")), daemon=True)
    third.start()
    third.join(0.3)
    assert passed == ["second"]
    gate.leave(1)
    third.join(5)
    assert passed == ["second", "third"]


def test_an_open_gate_holds_nobody():
    gate = supervisor._Gate(10)
    gate.enter(10)
    passed = []
    waiting = threading.Thread(target=lambda: (gate.enter(5), passed.append(1)), daemon=True)
    waiting.start()
    waiting.join(0.3)
    assert passed == []
    gate.open()
    waiting.join(5)
    assert passed == [1]
    gate.enter(1000)
