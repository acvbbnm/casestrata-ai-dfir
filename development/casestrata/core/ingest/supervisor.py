"""Supervisor: starts workers, keeps them within their limits and hands what they send to the
writer (docs/spec/05_DESIGN_SPEC.md 5.4, 5.5).

One thread uses the databases: the one that calls ``start()`` and ``poll()``. Each worker has a
thread that feeds its standard input and reads frames off its standard output into one queue, and a
thread that empties its standard error. ``poll()`` takes frames off the queue, gives records and
issues to the stream's ``StreamWriter``, and ends workers that went over a limit.

What ends an attempt, and the reason it leaves in the ledger when it was the last one:

    the end frame and exit code 0         sealed: completed or partial
    exit code 3                           parser_error
    exit code 2                           worker_refused (the engine's mistake: not tried again)
    any other exit, or none in time       worker_died
    exit code 0 without an end frame      no_end_frame
    bytes that are not a frame, frames    bad_frame
    in an order the protocol has not
    what the writer rejects               duplicate_record_ref, count_mismatch
    waited longer than the stream's size  time_limit
    allows
    one wait longer than ``silence``      no_response

A supervisor starts a worker on a stream ``ATTEMPTS`` times at most. Then the stream is ``failed``
(poison) and the next one goes on. Starts that ended because the engine died are not counted here:
they are the engine's to bound (``engine.INTERRUPTIONS``).

Time is counted while the engine waits for the worker, not by the clock on the wall: a worker that
is held up because the writer is busy with other streams is not the one being slow.

Memory is limited by the operating system: a Job Object on Windows, which also ends the worker when
the engine dies, and ``prlimit`` on Linux. ``Supervisor.confined`` says whether that worked.
"""
from __future__ import annotations

import contextlib
import dataclasses
import os
import queue
import signal
import sqlite3
import subprocess
import threading
import time
from collections.abc import Mapping, Callable
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from casestrata.core import control, frames, worker
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.ingest import writer
from casestrata.core.parsers import ParseIssue, RawRecord

ATTEMPTS = 2                # times parsing one stream is started before it is poison
QUEUE_BYTES = 32 * 2**20    # frames read from workers and not yet written
EXIT_WAIT = 10.0            # seconds a worker gets to exit after it closed its output
BURST = 0.25                # seconds one poll() goes on taking frames before its caller gets to look at other things
STDERR_TAIL = 4096          # bytes of a worker's standard error that are kept
CREATE_SUSPENDED = 0x4      # Windows: the process is made and does not run yet
MB100 = 100 * 10**6

PARSER_ERROR = "parser_error"
REFUSED = "worker_refused"
DIED = "worker_died"
NO_END = "no_end_frame"
BAD_FRAME = "bad_frame"
TIME_LIMIT = "time_limit"
NO_RESPONSE = "no_response"
CANCELLED = "job_cancelled"
STOPPED = "engine_stopped"     # the engine was stopped by hand while the stream was read: the next import reads it


def default_workers() -> int:
    """One processor is left to the engine; no more than eight workers. (Four until the first run on real
    images, 2026-12-02: two system disks read as triage collections are 2,600 small files, a worker each,
    and took 5.9 minutes with four workers and 4.4 with eight.)"""
    return min(8, max(1, (os.cpu_count() or 2) - 1))


@dataclass(frozen=True)
class Limits:
    """What one worker may use (design spec 5.4)."""
    memory: int = 2 * 2**30          # bytes
    seconds: float = 60.0            # of waiting for it, plus ...
    seconds_per_100mb: float = 60.0  # ... this for every 100 MB of the stream
    silence: float = 120.0           # seconds of one wait
    # Parsers whose records are many for their bytes (a registry hive, an ESE database): a real SYSTEM hive
    # of 12 MB had 67 seconds by the rule above and was ended in the middle (the alpha test of 2026-12-01).
    dense: tuple[str, ...] = ("registry", "ese")
    dense_seconds: float = 300.0
    dense_per_100mb: float = 600.0

    def seconds_for(self, size: int, parser: str | None = None) -> float:
        if parser in self.dense:
            return self.dense_seconds + self.dense_per_100mb * size / MB100
        return self.seconds + self.seconds_per_100mb * size / MB100


@dataclass(frozen=True)
class Task:
    """A stream ``writer.open_stream()`` made running, its spooled copy and the parser chosen for it.

    ``notes`` is what the engine has to say about the stream (that it is kept as raw lines only,
    that a parser failed to look at it). They are sealed with the stream as warnings; none of them
    counts a lost record.
    """
    stream: writer.Stream
    source: SpooledSource
    parser: str
    parser_version: str
    notes: tuple[ParseIssue, ...] = ()
    norm_hash: str = ""                       # the rule set the worker applies (hex); empty: none (Phase A)
    zones: Mapping[str, tuple[str, str]] = field(default_factory=dict)  # host -> (IANA zone, basis)
    year_hint: str | None = None              # the latest date the stream can hold (ISO)
    companions: tuple[tuple[str, SpooledSource], ...] = ()  # read along with it: (the parser's name, copy)
    rules_hash: str = ""                      # the detection rules the worker evaluates (hex); empty: none
    rules_dirs: tuple[str, ...] = ()          # the rule folders a person named, for the worker to read as well
    rule_ids: Mapping[str, int] = field(default_factory=dict)  # rule uid -> rule_id, for the writer


@dataclass(frozen=True)
class Done:
    """How a stream ended. ``state`` is its ledger state; ``note`` is the end of the last worker's
    standard error when it failed, for the job log."""
    task: Task
    state: str
    reason: str | None = None
    attempts: int = 1
    note: str = ""


class _Gate:
    """Holds readers back while more than ``limit`` bytes of frames wait to be written. One frame
    always passes, whatever its size."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._held = 0
        self._open = False
        self._changed = threading.Condition()

    def enter(self, size: int) -> None:
        with self._changed:
            while self._held and self._held + size > self._limit and not self._open:
                self._changed.wait()
            self._held += size

    def leave(self, size: int) -> None:
        with self._changed:
            self._held -= size
            self._changed.notify_all()

    def open(self) -> None:
        """Let everyone through from now on: the frames are no longer wanted."""
        with self._changed:
            self._open = True
            self._changed.notify_all()


class _Waited:
    """The worker's output, timing how long each read waits for it."""

    def __init__(self, stream: BinaryIO, run: _Run) -> None:
        self._stream = stream
        self._run = run
        self.count = 0  # bytes read so far

    def read(self, size: int) -> bytes:
        self._run.wait_begins()
        try:
            data = self._stream.read(size)
        finally:
            self._run.wait_ends()
        self.count += len(data)
        return data


class _Run:
    """One worker process on one stream."""

    def __init__(self, task: Task, process: subprocess.Popen, clock: Callable[[], float], tries: int = 1) -> None:
        self.task = task
        self.process = process
        self.tries = tries             # workers started on this stream by this supervisor, this one included
        self.job: Any = None           # the Windows Job Object the process is in
        self.out = None                # the StreamWriter of this attempt
        self.started = False           # the start frame came
        self.end: frames.End | None = None
        self.verdict: str | None = None  # why the supervisor gave this attempt up
        self.error: str | None = None    # why the reader stopped before the output ended
        self.stderr = b""
        self.threads: list[threading.Thread] = []
        self._clock = clock
        self._lock = threading.Lock()
        self._since: float | None = clock()  # the wait that is going on began here
        self._waited = 0.0                   # the waits that are over

    def wait_begins(self) -> None:
        with self._lock:
            if self._since is None:  # the first wait began when the worker was started
                self._since = self._clock()

    def wait_ends(self) -> None:
        with self._lock:
            self._waited += self._clock() - self._since
            self._since = None

    def waits(self) -> tuple[float, float]:
        """(seconds waited for this worker in all, seconds of the wait going on now)."""
        with self._lock:
            now = 0.0 if self._since is None else self._clock() - self._since
            return self._waited + now, now


def _kernel32() -> Any:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
    kernel32.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    kernel32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    kernel32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    return kernel32


def _confine_windows(process: subprocess.Popen, memory: int) -> Any:
    """Put the process in a Job Object of its own; the handle, or None when Windows refused.

    The job limits the memory the process may commit, and ends it when the handle closes, which is
    also what happens when the engine dies.
    """
    import ctypes
    from ctypes import wintypes

    class IoCounters(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in ("a", "b", "c", "d", "e", "f")]

    class BasicLimits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    kernel32 = _kernel32()
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    limits = ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = 0x100 | 0x2000  # PROCESS_MEMORY | KILL_ON_JOB_CLOSE
    limits.ProcessMemoryLimit = memory
    extended_limit_information = 9
    if (kernel32.SetInformationJobObject(job, extended_limit_information, ctypes.byref(limits), ctypes.sizeof(limits))
            and kernel32.AssignProcessToJobObject(job, int(process._handle))):  # type: ignore[attr-defined]
        return job
    kernel32.CloseHandle(job)
    return None


def _resume(process: subprocess.Popen) -> None:
    """Let a worker that was made suspended run (Windows). Raises OSError when it cannot be: it
    would never say a word, and a stream would wait for its time to run out."""
    import ctypes
    from ctypes import wintypes

    resume = ctypes.WinDLL("ntdll").NtResumeProcess
    resume.argtypes = (wintypes.HANDLE,)
    status = resume(int(process._handle))  # type: ignore[attr-defined]
    if status != 0:
        process.kill()
        raise OSError(f"the worker could not be started: NtResumeProcess returned {status:#x}")


def _confine(process: subprocess.Popen, memory: int) -> tuple[bool, Any]:
    """Limit the memory of a worker that was just made and has not been given its request yet.
    Returns (whether a limit is in place, the Windows job handle or None).

    On Windows the worker is suspended while this is done. In a virtual environment the process is
    a launcher that starts the interpreter as its first act: one that is already running when the
    job is made would leave the interpreter, and the parser in it, outside the job."""
    if os.name == "nt":
        job = _confine_windows(process, memory)
        return job is not None, job
    try:
        import resource
        resource.prlimit(process.pid, resource.RLIMIT_AS, (memory, memory))  # Linux
    except (ImportError, AttributeError, OSError, ValueError):
        return False, None
    return True, None


def _kill(run: _Run) -> None:
    """End the worker and whatever it started. Safe to call on one that is gone."""
    if run.job is not None:
        _kernel32().TerminateJobObject(run.job, 1)
    elif os.name == "nt":
        # No job to end, so the tree is ended: ending the process alone would leave whatever the
        # parser started. (In a virtual environment the process is a launcher. The interpreter
        # goes with it, what the interpreter started does not.) The full path: the engine may
        # have been started in a folder where someone left a taskkill.exe.
        taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        with contextlib.suppress(OSError):
            subprocess.run([taskkill, "/F", "/T", "/PID", str(run.process.pid)], capture_output=True, check=False,
                           creationflags=subprocess.CREATE_NO_WINDOW)
    else:
        with contextlib.suppress(OSError):
            os.killpg(run.process.pid, signal.SIGKILL)  # the worker leads a session of its own
    with contextlib.suppress(OSError):
        run.process.kill()


def _gone(process: subprocess.Popen, seconds: float | None = None) -> int:
    """The exit code of a worker, once it is gone. ``subprocess.TimeoutExpired`` when it is still
    there after ``seconds``.

    Not ``Popen.wait`` alone. Windows refuses to end a process that its job is already ending, and
    ``Popen.kill`` then reads the exit code that is already set and holds the worker to have ended
    while it is still going away (measured: gone 2 to 21 ms later). A wait after that comes back at
    once, and whoever looks next may still find the worker and what it holds open."""
    if os.name == "nt":
        wait_timeout, infinite = 0x102, 0xFFFFFFFF
        within = infinite if seconds is None else min(max(0, int(seconds * 1000)), infinite - 1)
        handle = int(process._handle)  # type: ignore[attr-defined]
        if _kernel32().WaitForSingleObject(handle, within) == wait_timeout:
            raise subprocess.TimeoutExpired(process.args, seconds)  # type: ignore[arg-type]
        # It ended, or Windows could not say: what Popen knows is what is left to go by.
    return process.wait(seconds)


class Supervisor:
    """Runs up to ``workers`` workers for the streams of one job."""

    def __init__(self, case_dir: str | os.PathLike[str], evidence: sqlite3.Connection, control_conn: sqlite3.Connection,
                 job_uid: str, *, workers: int | None = None, limits: Limits = Limits(),
                 command: Callable[[], list[str]] = worker.command,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._case_dir = os.fspath(case_dir)
        self._evidence = evidence
        self._control = control_conn
        self._job_uid = job_uid
        self._workers = workers if workers is not None else default_workers()
        self._limits = limits
        self._command = command
        self._clock = clock
        self._queue: queue.Queue = queue.Queue()
        self._gate = _Gate(QUEUE_BYTES)
        self._runs: list[_Run] = []
        self.confined: bool | None = None  # False once a worker ran without a memory limit

    @property
    def free(self) -> int:
        """How many more streams can be started now."""
        return self._workers - len(self._runs)

    @property
    def busy(self) -> bool:
        return bool(self._runs)

    def start(self, task: Task) -> None:
        """Start a worker on the stream. There must be a free place."""
        if self.free <= 0:
            raise RuntimeError("every worker is taken")
        if any(note.lost for note in task.notes):
            raise ValueError("a note of the engine does not count lost records")
        self._spawn(task)

    def _spawn(self, task: Task, tries: int = 1) -> None:
        stream = task.stream
        # Before the worker exists: an engine that dies in between leaves a row, not an unknown process.
        control.set_inflight(self._control, self._job_uid, stream.lineage, attempt=stream.attempts)
        options: dict[str, Any] = {}
        if os.name == "nt":
            # A group of its own: Ctrl+C in the engine's console is the engine's to handle.
            # Suspended: it runs once it is in its job.
            options["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
                                        | CREATE_SUSPENDED)
        else:
            options["start_new_session"] = True
        # The case folder is the one place known not to be inside an evidence root.
        process = subprocess.Popen(self._command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, cwd=self._case_dir, **options)
        job: Any = None
        started: list[threading.Thread] = []
        try:
            limited, job = _confine(process, self._limits.memory)
            if os.name == "nt":
                _resume(process)
            run = _Run(task, process, self._clock, tries)
            run.job = job
            run.out = writer.StreamWriter(self._evidence, stream, task.rule_ids)
            for note in task.notes:
                run.out.add(note)
            control.set_inflight(self._control, self._job_uid, stream.lineage, attempt=stream.attempts,
                                 worker_pid=process.pid)
            run.threads = [threading.Thread(target=self._pump, args=(run,), daemon=True),
                           threading.Thread(target=self._drain, args=(run,), daemon=True)]
            for thread in run.threads:
                thread.start()
                started.append(thread)
        except BaseException:
            # The worker did not get going (it could not be let run, the database refused its row,
            # no thread could be started): nothing of it is kept, and the supervisor is as it was.
            self._discard(process, job, started)
            raise
        # Only now: a run in this list is one whose threads will say when its output ended.
        self._runs.append(run)
        self.confined = limited if self.confined is None else self.confined and limited

    @staticmethod
    def _discard(process: subprocess.Popen, job: Any, started: list[threading.Thread]) -> None:
        """End a worker that did not get going, and let go of what it had."""
        if job is not None:
            _kernel32().TerminateJobObject(job, 1)
        with contextlib.suppress(OSError):
            process.kill()
        _gone(process)
        for thread in started:  # its output ends with the process; what it queued is no stream's (poll)
            thread.join(EXIT_WAIT)
        if not any(thread.is_alive() for thread in started):
            for pipe in (process.stdin, process.stdout, process.stderr):
                with contextlib.suppress(OSError, ValueError):
                    pipe.close()
        if job is not None:
            _kernel32().CloseHandle(job)

    def _pump(self, run: _Run) -> None:
        """Worker thread: the request in, the frames out. Always ends by queueing ``None``."""
        task, process = run.task, run.process
        try:
            source = task.source
            request = frames.Request(task.parser, task.stream.lineage, source.sha256, source.size, source.path,
                                     task.stream.origin, task.stream.artifact or "", task.zones, task.year_hint,
                                     task.norm_hash,
                                     tuple(frames.Companion(name, c.sha256, c.size, c.path)
                                           for name, c in task.companions), task.rules_hash, task.rules_dirs)
            with contextlib.suppress(OSError, ValueError):  # the worker may be gone already; its exit tells
                process.stdin.write(frames.encode(request))
                for content in (source, *(c for _, c in task.companions)):
                    if content.path is None:
                        process.stdin.write(content.data)
                process.stdin.close()
            output = _Waited(process.stdout, run)
            passed = 0
            for frame in frames.read(output):
                size, passed = output.count - passed, output.count  # the bytes of this frame, fields included
                self._gate.enter(size)
                self._queue.put((run, frame, size))
        except frames.FrameError:
            run.error = BAD_FRAME
        except (OSError, ValueError):
            run.error = DIED
        finally:
            self._queue.put((run, None, 0))

    @staticmethod
    def _drain(run: _Run) -> None:
        """Worker thread: empty standard error so the worker never waits on it; keep the end."""
        with contextlib.suppress(OSError, ValueError):
            for chunk in iter(lambda: run.process.stderr.read(4096), b""):
                run.stderr = (run.stderr + chunk)[-STDERR_TAIL:]

    def poll(self, timeout: float = 0.25) -> list[Done]:
        """Write what the workers sent, end those over a limit; the streams that ended meanwhile.

        Waits up to ``timeout`` seconds for something to arrive when nothing has. Comes back when a
        stream has ended, and after ``BURST`` seconds of frames at the latest: a worker that keeps
        sending does not keep the caller from a cancel, a free worker or the limits of the others.
        """
        done: list[Done] = []
        try:
            item = self._queue.get(timeout=timeout) if self._runs else None
        except queue.Empty:
            item = None
        until = time.monotonic() + BURST
        while item is not None:
            run, frame, size = item
            self._gate.leave(size)
            if all(other is not run for other in self._runs):
                pass  # of a worker that did not get going (_spawn): it is no stream's
            elif frame is None:
                ended = self._finish(run)
                if ended is not None:
                    done.append(ended)
            elif run.verdict is None:
                self._take(run, frame)
            if done or time.monotonic() >= until:
                break
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                item = None
        for run in self._runs:
            if run.verdict is None:
                waited, now = run.waits()
                if now > self._limits.silence:
                    self._give_up(run, NO_RESPONSE)
                elif waited > self._limits.seconds_for(run.task.source.size, run.task.parser):
                    self._give_up(run, TIME_LIMIT)
        return done

    def _give_up(self, run: _Run, reason: str) -> None:
        run.verdict = reason
        _kill(run)

    def _take(self, run: _Run, frame: frames.Frame) -> None:
        task = run.task
        if not run.started:
            if frame != frames.Start(task.parser, task.parser_version):
                return self._give_up(run, BAD_FRAME)
            run.started = True
        elif run.end is not None or not isinstance(frame, (RawRecord, ParseIssue, frames.End)):
            self._give_up(run, BAD_FRAME)
        elif isinstance(frame, frames.End):
            run.end = frame
        else:
            try:
                run.out.add(frame)
            except writer.Rejected as exc:
                self._give_up(run, exc.reason)

    def _exit_code(self, run: _Run) -> int | None:
        try:
            return _gone(run.process, EXIT_WAIT)
        except subprocess.TimeoutExpired:  # it closed its output and stays
            _kill(run)
            _gone(run.process)
            return None

    def _finish(self, run: _Run) -> Done | None:
        """The output of a worker ended. Seal the stream, try it again or give it up."""
        code = self._exit_code(run)
        if run.job is not None:
            # Whatever the worker started and left behind ends with it: it holds the worker's pipes.
            _kernel32().TerminateJobObject(run.job, 1)
        self._release(run)
        self._runs.remove(run)
        task, stream = run.task, run.task.stream

        reason = run.verdict or run.error
        if reason is None and code != worker.EXIT_OK:
            reason = {worker.EXIT_PARSER: PARSER_ERROR, worker.EXIT_REQUEST: REFUSED}.get(code, DIED)
        if reason is None and run.end is None:
            reason = NO_END
        state = None
        if reason is None:
            try:
                state = run.out.seal(run.end)
            except writer.Rejected as exc:
                reason = exc.reason
        if state is not None:
            control.end_inflight(self._control, self._job_uid, stream.lineage)
            return Done(task, state, None, stream.attempts)
        if reason != CANCELLED and reason != REFUSED and run.tries < ATTEMPTS:
            again = writer.retry(self._evidence, stream)
            # The same task with its new stream row: everything else it carries (the rule sets, the zones,
            # the year, the companions) is the same for the next try.
            self._spawn(dataclasses.replace(task, stream=again), run.tries + 1)
            return None
        state = "cancelled" if reason == CANCELLED else "failed"
        writer.abandon(self._evidence, stream.stream_id, state, reason)
        control.end_inflight(self._control, self._job_uid, stream.lineage)
        return Done(task, state, reason, stream.attempts, run.stderr.decode("utf-8", "replace"))

    @staticmethod
    def _release(run: _Run) -> None:
        """Let go of a worker that has ended: its threads, its pipes, its job."""
        for thread in run.threads:
            # Not for ever: where there is no job, something the worker started may live on and hold
            # standard error open.
            thread.join(EXIT_WAIT)
        pump, drain = run.threads
        for pipe, reader in ((run.process.stdin, pump), (run.process.stdout, pump), (run.process.stderr, drain)):
            if not reader.is_alive():  # closing a pipe a thread still reads from would wait for that read
                with contextlib.suppress(OSError, ValueError):
                    pipe.close()
        if run.job is not None:
            _kernel32().CloseHandle(run.job)

    def cancel(self) -> list[Done]:
        """End every worker; their streams become ``cancelled`` and their rows are removed."""
        for run in self._runs:
            # Also one that was given up for another reason a moment ago and has not ended yet:
            # it would be tried again.
            self._give_up(run, CANCELLED)
        done: list[Done] = []
        while self._runs:
            done += self.poll()
        return done

    def close(self) -> None:
        """End every worker without touching a database. For when the engine itself gives up: the
        streams stay ``running`` and the next engine removes their rows."""
        self._gate.open()
        for run in self._runs:
            _kill(run)
        for run in self._runs:
            with contextlib.suppress(subprocess.TimeoutExpired):
                _gone(run.process, EXIT_WAIT)
            self._release(run)
        self._runs = []
