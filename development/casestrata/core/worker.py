"""Worker: parses one stream in a process of its own (docs/spec/05_DESIGN_SPEC.md 5.5).

Evidence is input an attacker may have written. The code that reads it runs here, apart from the
engine: when a parser crashes, hangs or eats memory, the engine ends this process and only this
stream fails. A worker opens no database and never the original; it gets the spooled copy and
answers with frames (``core/frames.py``) on standard output.

``command()`` gives the command line: Python with ``-I`` and a few lines that load this package
from its own folder.

Standard input carries one request frame. A stream that was spooled to disk is named by its path; a
stream that stayed in memory (up to 64 MiB) follows the request as bytes, and the worker checks that
their SHA-256 is the one in the request, so what is parsed is what the ledger's hash names.

When the request names a rule set (``norm_hash``), each record is normalized and its times are read
here, next to the parser (design spec 6.2, 6.4): the engine's writer stores what arrives and checks it,
it does not parse. The worker refuses a rule set that is not its own.

How it ends:

    0  the end frame was sent
    2  the request cannot be served as asked: not a request, an unknown parser, content that is not
       what was announced. The engine's mistake, not the evidence's.
    3  the parser raised. The traceback is on standard error.
    4  nobody reads the frames any more (the engine is gone)

Anything else (killed for a limit, a crash below Python) is for the engine to read as a dead worker.
"""
from __future__ import annotations

import dataclasses
import hashlib
import os
import sys
import time
import traceback
from collections.abc import Mapping, Sequence
from datetime import date
from typing import Any, BinaryIO

from casestrata.core import frames, normalize, timeliner
from casestrata.core import rules as rule_engine
from casestrata.core.accessor.source import MEMORY_MAX, SpooledSource
from casestrata.core.frames import EventTime, Norm, Record
from casestrata.core.parsers import ParseContext, ParseIssue, Parser, RawRecord, registry

EXIT_OK = 0
EXIT_REQUEST = 2
EXIT_PARSER = 3
EXIT_PIPE = 4

FLUSH_BYTES = 64 * 1024  # frames are held back until this many bytes wait ...
FLUSH_SECONDS = 1.0      # ... or this long has passed, so a slow stream still shows it is alive
FS_ARTIFACTS = frozenset({"mft", "usn"})  # records that are file-system rows; the same as ingest/fsrows.KINDS


class Refused(Exception):
    """The request cannot be served as asked."""


class Gone(Exception):
    """The frames could not be written."""


_PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the casestrata folder this module is in
# Loads the package from the folder it is given and from nowhere else, then runs the worker.
BOOT = (
    "import importlib.util, sys\n"
    "spec = importlib.util.spec_from_file_location(\n"
    "    'casestrata', sys.argv[1] + '/__init__.py', submodule_search_locations=[sys.argv[1]])\n"
    "package = importlib.util.module_from_spec(spec)\n"
    "sys.modules['casestrata'] = package\n"
    "spec.loader.exec_module(package)\n"
    "from casestrata.core import worker\n"
    "raise SystemExit(worker._entry())\n"
)


def command() -> list[str]:
    """The command line that starts a worker.

    ``-I`` keeps the current folder, the user's site folder and the PYTHON* variables out of the
    import path: an engine started inside an evidence folder must not import a ``json.py`` from it.
    The worker is told where the package is and loads the one the engine itself runs. So it starts
    whether or not the package is installed, and never runs another copy that happens to be.
    """
    return [sys.executable, "-I", "-c", BOOT, _PACKAGE]


class _Sender:
    """Collects frames and writes them in batches. ``out`` writes all it is given (a buffered file)."""

    def __init__(self, out: BinaryIO) -> None:
        self._out = out
        self._parts: list[bytes] = []
        self._size = 0
        self._last = time.monotonic()

    def send(self, data: bytes) -> None:
        self._parts.append(data)
        self._size += len(data)
        if self._size >= FLUSH_BYTES or time.monotonic() - self._last >= FLUSH_SECONDS:
            self.flush()

    def flush(self) -> None:
        try:
            self._out.write(b"".join(self._parts))
            self._out.flush()
        except (OSError, ValueError) as exc:  # ValueError: the file was closed
            raise Gone(str(exc)) from exc
        self._parts = []
        self._size = 0
        self._last = time.monotonic()


def _unsent(record: RawRecord, why: frames.FrameError) -> ParseIssue:
    """The issue that stands in for a record no frame can carry. It says where the record was,
    unless the place is what no frame can carry (not text, too long, a lone surrogate)."""
    issue = ParseIssue(f"record_{why.reason}", "", "extraction", "degraded", lost=1)
    try:
        placed = dataclasses.replace(issue, record_ref=record.record_ref)
        frames.encode(placed)
    except frames.FrameError:
        return issue
    return placed


def _cut(value: Any, most: int = frames.VALUE_MAX) -> Any:
    return value[:most] if isinstance(value, str) and len(value) > most else value


def _raw_text(raw: Any) -> str:
    return _cut(raw if isinstance(raw, str) else repr(raw), frames.TS_RAW_MAX)


class _Normalizing:
    """Turns the records of one stream into records with their normalized form."""

    def __init__(self, request: frames.Request, parser: Parser, rules: normalize.Normalizer) -> None:
        self._request = request
        self._rules = rules
        self._artifact = request.artifact or (parser.artifacts[0] if len(parser.artifacts) == 1 else "")
        self.artifact = self._artifact
        # File-system rows are no events and no rule is matched against them: a folder of thousands
        # of rules is not read for a $MFT.
        self.ruleset = _ruleset(request, rules) if self.artifact not in FS_ARTIFACTS else None
        # A rule reads a field as the record had it only where a rescan can read it so again.
        self._original = getattr(parser, "fields_of", None) is not None
        try:
            self._year = date.fromisoformat(request.year_hint) if request.year_hint else None
        except ValueError:
            raise Refused(f"year_hint {request.year_hint!r} is not a date") from None

    def __call__(self, record: RawRecord) -> Record:
        n = self._rules.apply(record.fields, self._artifact or "unknown")
        issues = [("normalization", reason) for reason in n.issues]
        host = n.host
        if host is not None and len(host) > frames.HOST_MAX:
            host = None
            issues.append(("normalization", "host_too_long"))
        zone = self._request.zones.get(host) if host else None
        if zone is not None and self._request.origin != "original":
            # A host's zone is not a derived stream's (6.4): only a zone given to the stream itself is,
            # and that is not what ``zones`` carries.
            zone = None
        context = timeliner.TimeContext(self._request.origin, zone[0] if zone else None,
                                        zone[1] if zone else None, self._year)
        times = []
        for source in n.times[:frames.TIMES_MAX]:
            try:
                value = timeliner.resolve(source.raw, context, source.format)
            except timeliner.TimeError:
                value = timeliner.TimeValue(None, None, 0, "unknown", "ambiguous", None)
                issues.append(("timelining", f"bad_time:{source.field}"))
            raw = _raw_text(source.raw)
            times.append(EventTime(source.field, source.kind, value.ts_us, value.ts_naive_us, value.ts_unc_us,
                                   raw, value.tz_basis, value.tz_conf))
        if len(n.times) > frames.TIMES_MAX:
            issues.append(("normalization", "too_many_times"))
        if not times:
            times.append(EventTime(frames.NO_TIME, "other", None, None, 0, None, "unknown", "ambiguous"))
        kept = []
        for kind, reason in issues:
            pair = (kind, _cut(reason, frames.REASON_MAX))
            if pair not in kept and len(kept) < frames.ISSUES_MAX:
                kept.append(pair)
        matched: tuple = ()
        rested: tuple = ()
        if self.ruleset is not None:  # on the normalized form, and the record's own values where a rule names them (6.5)
            found = self.ruleset.explain(rule_engine.view_of(
                n.artifact, n.channel, n.event_code, n.lane, n.columns, n.attrs, host,
                record.fields if self._original else None))[:frames.RULES_MAX]
            matched = tuple(uid for uid, _ in found)
            # the fields each match rests on, for the person who reads the detection (their names only)
            rested = tuple(tuple(f[:frames.NAME_MAX] for f in fields[:frames.MATCHED_MAX]) for _, fields in found)
        norm = Norm(n.artifact, host, _cut(n.channel, frames.HOST_MAX), n.lane,
                    {k: _cut(v) for k, v in n.columns.items()}, {k: _cut(v) for k, v in n.attrs.items()},
                    _cut(n.summary), tuple(times), tuple(kept), tuple(matched),
                    n.fqdn if host is not None and n.fqdn and len(n.fqdn) <= frames.HOST_MAX else None, rested)
        return Record(record.record_ref, record.fields, record.raw, norm)


def _ruleset(request: frames.Request, normalizer: normalize.Normalizer) -> rule_engine.Ruleset | None:
    """The detection rules the request names (by their hash), or None when it names none."""
    if not request.rules_hash:
        return None
    try:
        found = rule_engine.builtin(normalizer, request.rules_dirs)
    except rule_engine.RuleError as exc:
        raise Refused(f"the detection rules do not load: {exc}") from None
    if found.sha256.hex() != request.rules_hash:
        raise Refused("the request names other detection rules than this worker has")
    return found


def _rules(request: frames.Request) -> normalize.Normalizer | None:
    if not request.norm_hash:
        return None
    try:
        rules = normalize.default()
    except normalize.MappingError as exc:
        raise Refused(f"the rule set does not compile: {exc}") from None
    if rules.norm_hash.hex() != request.norm_hash:
        raise Refused("the request names another rule set than this worker has")
    return rules


def serve(request: frames.Request, source: SpooledSource, out: BinaryIO,
          parsers: Sequence[Parser] = registry.PARSERS,
          companions: Mapping[str, SpooledSource] | None = None) -> None:
    """Parse ``source`` with the parser the request names and write the frames to ``out``.

    A record that cannot be sent (too large for a frame, a field that is not JSON) is counted as
    lost and reported; the stream goes on. Raises ``Refused``, ``Gone``, and whatever the parser raises.
    """
    parser = registry.get(request.parser, parsers)
    if parser is None:
        raise Refused(f"no parser is called {request.parser!r}")
    rules = _rules(request)
    normalizing = _Normalizing(request, parser, rules) if rules is not None else None
    if normalizing is not None and normalizing.artifact in FS_ARTIFACTS:
        normalizing = None  # file-system rows, not events: the writer makes them (core/ingest/fsrows.py)
    sender = _Sender(out)
    sender.send(frames.encode(frames.Start(parser.name, parser.version)))
    sender.flush()  # the engine sees that the worker is up before the parser has said anything
    context = ParseContext(request.lineage, registry.stream_name(request.lineage), dict(companions or {}))
    records = lost = 0
    for item in parser.parse(source, context):
        if isinstance(item, RawRecord):
            if normalizing is not None:
                item = normalizing(item)
            try:
                data = frames.encode(item)
            except frames.FrameError as exc:
                item = _unsent(item, exc)
                data = frames.encode(item)
        elif isinstance(item, ParseIssue):
            data = frames.encode(item)
        else:
            raise TypeError(f"parser {parser.name} handed out a {type(item).__name__}")
        if isinstance(item, RawRecord):
            records += 1
        else:
            lost += item.lost
        sender.send(data)
    sender.send(frames.encode(frames.End(records, lost)))
    sender.flush()


def _request(stdin: BinaryIO) -> frames.Request:
    first = next(frames.read(stdin), None)
    if not isinstance(first, frames.Request):
        raise Refused("standard input does not start with a request")
    return first


def _source(request: frames.Request | frames.Companion, stdin: BinaryIO) -> SpooledSource:
    if request.path is not None:
        found = os.stat(request.path).st_size
        if found != request.size:
            raise Refused(f"the spool file has {found} bytes, the request says {request.size}")
        return SpooledSource(request.sha256, request.size, None, request.path)
    if request.size > MEMORY_MAX:
        raise Refused(f"{request.size} bytes are more than a stream in memory has")
    data = frames.take(stdin, request.size)
    if hashlib.sha256(data).digest() != request.sha256:  # also when standard input ended early
        raise Refused("the content after the request is not what the request names")
    return SpooledSource(request.sha256, request.size, data)


def _companions(request: frames.Request, stdin: BinaryIO) -> dict[str, SpooledSource]:
    """The files to read along with the stream; their content follows the stream's, in order."""
    return {c.name: _source(c, stdin) for c in request.companions}


def main(stdin: BinaryIO, stdout: BinaryIO) -> int:
    """Serve the request on ``stdin``; the exit code."""
    try:
        request = _request(stdin)
        source = _source(request, stdin)
        along = _companions(request, stdin)
    except (Refused, frames.FrameError, OSError) as exc:
        print(f"worker: {exc}", file=sys.stderr)
        return EXIT_REQUEST
    try:
        serve(request, source, stdout, companions=along)
    except Refused as exc:
        print(f"worker: {exc}", file=sys.stderr)
        return EXIT_REQUEST
    except Gone:
        return EXIT_PIPE
    except Exception:
        traceback.print_exc()
        return EXIT_PARSER
    return EXIT_OK


def _claim_stdout() -> BinaryIO:
    """Keep the frame pipe to ourselves. The frames get a private copy of descriptor 1, and
    descriptor 1 then leads to standard error: a ``print`` in a parser or in a library it uses
    (``sys.stdout`` writes to descriptor 1) cannot land between two frames."""
    private = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)
    return private


def _speak_utf8() -> None:
    """What the worker and its parser say (a traceback, a ``print``) ends up in the job log, and
    the engine reads it as UTF-8. ``-I`` leaves the encoding to the locale of the PC, which is
    cp949 on a Korean Windows: a path in a traceback would come out as question marks."""
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="backslashreplace")


def _entry() -> int:
    """What ``BOOT`` calls in the worker process."""
    _speak_utf8()
    return main(sys.stdin.buffer, _claim_stdout())
