"""External tools, run on a copy of the evidence when a person asks for it (decision record 006; hardening
Phase 3-2, track B).

CaseStrata reads evidence itself and ships no other project's program. Where a person has such a
program (Hayabusa, Eric Zimmerman's tools, Plaso) and names where it is, an adapter here runs it on
a copy of one stream and what it writes is ingested as a stream of its own:

    * the program is the one a person named: ``CASESTRATA_TOOL_<NAME>`` holds its path. No path comes
      from a job, from the AI or from the evidence, and none is searched for
    * it is started without a shell, with the arguments of its adapter and nothing from the evidence
      in them but two paths this module made
    * it reads a copy in a work folder of the case, never the original, and writes there
    * its output is a stream whose parent is the stream it read and whose origin is ``tool_output``:
      it gives leads and "present", and never "absent" (the triggers of ``unit_streams``)
    * every run is a row of ``external_tool_runs``: the program's hash and what it says its version
      is, the arguments, the hashes of what went in and what came out, the exit code
    * it is given little of the engine's environment (``environment``): what a program needs to start,
      and none of what the engine was told in confidence (the MCP token, a person's cloud keys)
    * it runs under a memory limit, as a worker does; what it prints is read as it comes and only
      the end of it is kept; and while it runs the engine is heard from and can be asked to stop
      (``tick``), which ends the program and whatever it started
    * what is taken as its output is a regular file with one name in the run's work folder
      (``open_output``): a link there, or a second name of another file (a hard link), would have
      the engine read a file of the PC into the case as evidence

The argument lists are those the tools' own documentation gives for one file in, one file out. A
tool of another version may want others: ``CASESTRATA_TOOL_<NAME>_ARGS`` (a JSON list with the same
placeholders) replaces the list of a one-step adapter. None of the tools was run when this was
written (none is shipped, and none was on the machine): the tests run a stand-in.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import supervisor

ENV = "CASESTRATA_TOOL_"
TIMEOUT_S = 3600.0
OUTPUT_TAIL = 2000          # characters of what the program printed that are kept for the job's log
PLACEHOLDERS = ("{input}", "{output}", "{outdir}", "{work}")
MEMORY = 4 * 2**30          # bytes one process of a tool may take (twice a worker's: these read whole files)
POLL = 0.25                 # seconds between two looks at a running program (and two calls of ``tick``)
VERSION_SECONDS = 30.0
EXIT_WAIT = 10.0
# Why what is at the place of the output is not taken (``Refused.reason``, said in the job's log)
LINK = "tool_output_link"              # a symbolic link, a junction, another reparse point
HARD_LINK = "tool_output_hard_link"    # the file has another name: it need not be one the program wrote
OUTSIDE = "tool_output_outside"        # the path leads out of the run's work folder
SPECIAL = "tool_output_special"        # no regular file
CHANGED = "tool_output_changed"        # another file was there when it was opened
# What a program is given of the engine's environment, by name (in any case): where the system and
# the person's own folders are, and what a .NET or Python program reads to find its runtime. Nothing
# else: not what CaseStrata itself was told (CASESTRATA_*), and not a key that happens to be set.
PASSED = frozenset({
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
    "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
    "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432", "ALLUSERSPROFILE", "PUBLIC",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "OS", "USERNAME", "USERDOMAIN",
    "COMPUTERNAME", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TZ", "LD_LIBRARY_PATH",
    "DOTNET_ROOT", "DOTNET_ROOT(X86)"})


@dataclass(frozen=True)
class Adapter:
    name: str
    takes: frozenset[str] | None          # the parsers of the streams it reads; None: any original stream
    steps: tuple[tuple[str, tuple[str, ...]], ...]   # (program, its arguments), one after the other
    output: str                           # the file the last step leaves in the work folder
    parser: str                           # the parser that reads it: one whose origin is tool_output
    version: tuple[str, ...] = ("--version",)

    @property
    def programs(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(program for program, _ in self.steps))


ADAPTERS: dict[str, Adapter] = {a.name: a for a in (
    # Hayabusa: csv-timeline of one .evtx file, UTC, no wizard (its README, "csv-timeline")
    Adapter("hayabusa", frozenset({"evtx"}),
            (("hayabusa", ("csv-timeline", "-f", "{input}", "-o", "{output}", "-w", "-q", "-U")),),
            "hayabusa.csv", "hayabusa_csv"),
    # Eric Zimmerman's tools: one file in, a CSV of a given name in a given folder
    Adapter("evtxecmd", frozenset({"evtx"}),
            (("evtxecmd", ("-f", "{input}", "--csv", "{outdir}", "--csvf", "evtxecmd.csv")),),
            "evtxecmd.csv", "ezt_csv"),
    Adapter("mftecmd", frozenset({"mft"}),
            (("mftecmd", ("-f", "{input}", "--csv", "{outdir}", "--csvf", "mftecmd.csv")),),
            "mftecmd.csv", "ezt_csv"),
    # Plaso: a storage file of the one source, then its events a line each
    Adapter("plaso", None,
            (("log2timeline", ("--storage-file", "{work}/timeline.plaso", "{input}")),
             ("psort", ("-o", "json_line", "-w", "{output}", "{work}/timeline.plaso"))),
            "plaso.jsonl", "plaso_json"),
)}


@dataclass(frozen=True)
class Ran:
    """One run of an adapter."""
    tool: str
    version: str | None
    tool_sha256: bytes
    args: tuple[tuple[str, ...], ...]     # per step, with the paths as their placeholders
    exit_code: int
    output: Path | None                   # None when the run failed or left no output
    said: str                             # the end of what the last program printed
    started_at: str
    finished_at: str
    refused: str | None = None            # why what it left at the place of the output is not taken


class Refused(Exception):
    """What a program left as its output is not taken. ``reason`` is one of the reasons above."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _invalid(message: str, **detail: object) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def adapter(name: object) -> Adapter:
    found = ADAPTERS.get(name) if isinstance(name, str) else None
    if found is None:
        raise _invalid("그런 외부 도구 어댑터가 없습니다", tool=str(name)[:40], known=sorted(ADAPTERS))
    return found


def executable(program: str, environ: Mapping[str, str] | None = None) -> Path:
    """The program a person named for ``program`` (``CASESTRATA_TOOL_<PROGRAM>``). It must be a file
    that is there, given by its whole path: nothing is looked up on the search path."""
    environ = os.environ if environ is None else environ
    text = environ.get(ENV + program.upper(), "").strip()
    if not text:
        raise CaseStrataError("E_NOT_FOUND", "외부 도구의 경로가 설정되지 않았습니다",
                              {"program": program, "setting": ENV + program.upper()})
    path = Path(text)
    if not path.is_absolute() or not path.is_file():
        raise _invalid("외부 도구의 경로는 있는 파일의 전체 경로입니다", program=program, setting=ENV + program.upper())
    return path


def _arguments(found: Adapter, environ: Mapping[str, str]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """The steps of the adapter, with a person's own argument list in place of a one-step adapter's."""
    text = environ.get(ENV + found.name.upper() + "_ARGS", "").strip()
    if not text:
        return found.steps
    if len(found.steps) != 1:
        raise _invalid("여러 단계를 도는 어댑터의 인자는 바꿀 수 없습니다", tool=found.name)
    try:
        own = json.loads(text)
    except ValueError:
        own = None
    if not isinstance(own, list) or not own or not all(isinstance(a, str) and "\x00" not in a for a in own):
        raise _invalid("인자 설정은 문자열의 JSON 목록입니다", setting=ENV + found.name.upper() + "_ARGS")
    if not any("{input}" in a for a in own) or not any("{output}" in a or "{outdir}" in a for a in own):
        raise _invalid("인자 설정에는 {input}과 {output}(또는 {outdir})이 있어야 합니다",
                       setting=ENV + found.name.upper() + "_ARGS")
    return ((found.steps[0][0], tuple(own)),)


def sha256_of(path: Path) -> bytes:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.digest()


def _real(path: str | os.PathLike[str]) -> str:
    return os.path.normcase(os.path.realpath(path))


def _why_not(found: os.stat_result, path: Path, work: Path) -> str | None:
    """Why what ``os.lstat`` found at ``path`` is not an output of a run in ``work``; None when it is."""
    if stat.S_ISLNK(found.st_mode) or getattr(found, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return LINK
    if not stat.S_ISREG(found.st_mode):
        return SPECIAL
    if found.st_nlink != 1:
        return HARD_LINK
    try:
        top = _real(work)
        inside = os.path.commonpath([_real(path), top]) == top
    except ValueError:                    # on another drive
        inside = False
    return None if inside else OUTSIDE


def open_output(path: Path, work: Path) -> BinaryIO:
    """Open what a program left at ``path`` for reading. It is taken when it is a regular file with
    one name in ``work`` (the run's own folder), and the file that is opened is the one that was
    looked at. Raises ``Refused`` with the reason otherwise, and ``OSError`` when nothing is there
    or it cannot be opened."""
    before = os.lstat(path)
    why = _why_not(before, path, work)
    if why is not None:
        raise Refused(why)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode):
            raise Refused(SPECIAL)
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise Refused(CHANGED)
        if after.st_nlink != 1:
            raise Refused(HARD_LINK)
        return open(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def environment(work: Path, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """What a program is started with: the names in ``PASSED`` and the locale (``LC_*``), with the
    run's own folder for its temporary files, so that what it leaves there goes with the run."""
    environ = os.environ if environ is None else environ
    kept = {name: value for name, value in environ.items()
            if name.upper() in PASSED or name.upper().startswith("LC_")}
    for name in ("TEMP", "TMP", "TMPDIR"):
        kept[name] = str(work)
    return kept


class _Tail(threading.Thread):
    """Reads what a program prints as it comes, so that the program never waits on a full pipe,
    and keeps the end of it: a program that prints without end takes no memory of the engine's."""

    def __init__(self, pipe: BinaryIO, keep: int) -> None:
        super().__init__(daemon=True)
        self._pipe = pipe
        self._keep = keep
        self.data = b""

    def run(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            for chunk in iter(lambda: self._pipe.read(65536), b""):
                self.data = (self.data + chunk)[-self._keep:]

    def text(self) -> str:
        return self.data.decode("utf-8", "replace")


def _step(argv: Sequence[str], work: Path, env: Mapping[str, str], *, timeout: float, tick: Callable[[], None],
          memory: int) -> tuple[int | None, str]:
    """Run one program to its end: (its exit code, the end of what it printed). The code is None when
    it did not end within ``timeout`` and was ended. ``tick`` is called every ``POLL`` seconds while
    it runs; when it raises, the program and whatever it started are ended and the exception goes up.
    Raises ``OSError`` when the program cannot be started."""
    options: dict[str, Any] = {}
    if os.name == "nt":
        # A group of its own, no window, and suspended until it is in its job: as a worker (supervisor.py).
        options["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
                                    | supervisor.CREATE_SUSPENDED)
    else:
        options["start_new_session"] = True
    # no shell, and nothing of the evidence in the arguments but the two paths made by ``run``
    process = subprocess.Popen(list(argv), shell=False, cwd=str(work), env=dict(env),   # noqa: S603
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **options)
    held = type("Run", (), {"job": None, "process": process})     # as ``supervisor._kill`` reads a run
    tail = _Tail(process.stdout, OUTPUT_TAIL * 4)                 # type: ignore[arg-type]
    code: int | None = None
    try:
        _, held.job = supervisor._confine(process, memory)
        if os.name == "nt":
            supervisor._resume(process)
        tail.start()
        deadline = time.monotonic() + timeout
        while True:
            try:
                code = process.wait(POLL)
                break
            except subprocess.TimeoutExpired:
                pass
            if time.monotonic() >= deadline:
                supervisor._kill(held)
                break
            tick()
    except BaseException:
        supervisor._kill(held)           # a stop that was asked for, or the engine going down: not left running
        raise
    finally:
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            supervisor._gone(process, EXIT_WAIT)
        if held.job is not None:
            # what the program started and left behind holds its pipe: it ends with the run
            supervisor._kernel32().TerminateJobObject(held.job, 1)
        if tail.is_alive():
            tail.join(EXIT_WAIT)
        if not tail.is_alive():
            with contextlib.suppress(OSError, ValueError):
                process.stdout.close()   # type: ignore[union-attr]
        if held.job is not None:
            supervisor._kernel32().CloseHandle(held.job)
    return code, tail.text()


def _version(program: Path, arguments: Sequence[str], work: Path, env: Mapping[str, str], memory: int) -> str | None:
    try:
        _, said = _step([str(program), *arguments], work, env, timeout=VERSION_SECONDS, tick=lambda: None,
                        memory=memory)
    except (OSError, subprocess.SubprocessError):
        return None
    text = said.strip()
    return text.splitlines()[0][:200] if text else None


def run(found: Adapter, copy: Path, work: Path, *, environ: Mapping[str, str] | None = None,
        timeout: float = TIMEOUT_S, tick: Callable[[], None] = lambda: None, memory: int = MEMORY) -> Ran:
    """Run the adapter's programs on ``copy`` (a file in ``work``, which is this run's own folder).
    Raises ``CaseStrataError`` when a program is not set or cannot be started; a program that ran
    and failed is a ``Ran`` with its exit code and no output. ``tick`` is the engine's between two
    looks at the program: a sign of life, and a stop that was asked for (it raises, and that goes up
    once the program is ended)."""
    environ = os.environ if environ is None else environ
    steps = _arguments(found, environ)
    programs = {name: executable(name, environ) for name in found.programs}
    env = environment(work, environ)
    output = work / found.output
    places = {"{input}": str(copy), "{output}": str(output), "{outdir}": str(work), "{work}": str(work)}
    names = {"{input}": "{input}", "{output}": "{output}", "{outdir}": "{outdir}", "{work}": "{work}"}

    def filled(arguments: Sequence[str], with_what: Mapping[str, str]) -> list[str]:
        made = []
        for argument in arguments:
            for place, value in with_what.items():
                argument = argument.replace(place, value)
            made.append(argument)
        return made

    first = programs[steps[0][0]]
    version = _version(first, found.version, work, env, memory)
    digest = hashlib.sha256(b"".join(sha256_of(programs[name]) for name in found.programs)).digest() \
        if len(programs) > 1 else sha256_of(first)
    started = _now()
    code, said = 0, ""
    for program, arguments in steps:
        try:
            ended, printed = _step([str(programs[program]), *filled(arguments, places)], work, env, timeout=timeout,
                                   tick=tick, memory=memory)
        except OSError as exc:
            raise _invalid("외부 도구를 시작할 수 없습니다", program=program, error=type(exc).__name__) from None
        if ended is None:
            code, said = -1, f"{program}: no end after {int(timeout)} seconds"
            break
        code, said = ended, printed[-OUTPUT_TAIL:]
        if code != 0:
            break
    whole, refused = False, None
    if code == 0:
        try:
            left = os.lstat(output)
        except OSError:
            left = None                   # it left nothing
        if left is not None:
            refused = _why_not(left, output, work)
            whole = refused is None and left.st_size > 0
    return Ran(found.name, version, digest, tuple(tuple(filled(a, names)) for _, a in steps), code,
               output if whole else None, said, started, _now(), refused)
