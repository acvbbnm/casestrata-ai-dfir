"""The worker process (docs/spec/05_DESIGN_SPEC.md 5.5)."""
from __future__ import annotations

import hashlib
import io
import os
import subprocess
import sys

import pytest

from casestrata.core import frames, worker
from casestrata.core.accessor import spool
from casestrata.core.accessor.source import MEMORY_MAX, SpooledSource
from casestrata.core.frames import End, Request, Start
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.store import casedir

LINEAGE = "root:a/logs.zip!var/auth.log"
ENTRY = worker.command()
LAST = "raise SystemExit(worker._entry())\n"


def patched(lines: str) -> list[str]:
    """The command of a worker that runs ``lines`` after loading the package and before serving."""
    assert worker.BOOT.endswith(LAST)
    return [*ENTRY[:3], worker.BOOT.removesuffix(LAST) + lines + LAST, ENTRY[4]]


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def request(data: bytes, parser: str = "text", path: str | None = None) -> Request:
    return Request(parser, LINEAGE, sha(data), len(data), path)


def inline(data: bytes, parser: str = "text") -> bytes:
    return frames.encode(request(data, parser)) + data


def decoded(data: bytes) -> list:
    return list(frames.read(io.BytesIO(data)))


class Fake:
    name = "fake"
    version = "7"
    artifacts = ("thing",)
    origin = "original"
    fidelity = "structured"

    def __init__(self, items=()):
        self.items = items
        self.seen = None

    def sniff(self, head, name):
        return 1.0

    def parse(self, src, ctx):
        self.seen = (src, ctx)
        for item in self.items:
            if isinstance(item, Exception):
                raise item
            yield item


def serve(items, data: bytes = b"content") -> tuple[list, Fake]:
    fake = Fake(items)
    out = io.BytesIO()
    worker.serve(request(data, "fake"), SpooledSource(sha(data), len(data), data), out, [fake])
    return decoded(out.getvalue()), fake


class Recorder(io.BytesIO):
    """Remembers how much each write carried."""

    def __init__(self):
        super().__init__()
        self.writes = []

    def write(self, data):
        self.writes.append(len(data))
        return super().write(data)


class Clock:
    def __init__(self):
        self.now = 100.0

    def monotonic(self):
        return self.now


# --- what a worker sends ---------------------------------------------------------------------------

def test_start_then_the_items_in_order_then_the_end():
    items = [RawRecord("off:0", {"text": "a"}, b"a\n"), ParseIssue("odd", "off:2", severity="info"),
             RawRecord("off:2", {"n": 1}, b"\x00\xff"), ParseIssue("chunk_lost", "off:4", lost=3),
             ParseIssue("chunk_lost", "off:9", "recovery", lost=2)]
    found, _ = serve(items)
    assert found == [Start("fake", "7"), *items, End(2, 5)]


def test_a_stream_without_records_still_starts_and_ends():
    assert serve([])[0] == [Start("fake", "7"), End(0, 0)]


def test_the_parser_is_given_the_spooled_copy_and_where_it_came_from():
    _, fake = serve([], b"the bytes")
    src, ctx = fake.seen
    assert src == SpooledSource(sha(b"the bytes"), 9, b"the bytes") and src.data == b"the bytes"
    assert ctx == ParseContext(LINEAGE, "auth.log")


def test_the_parser_is_the_one_the_request_names():
    one, other = Fake([RawRecord("off:0", {}, b"1")]), Fake([RawRecord("off:0", {}, b"2")])
    other.name = "other"
    out = io.BytesIO()
    worker.serve(request(b"", "other"), SpooledSource(sha(b""), 0, b""), out, [one, other])
    assert decoded(out.getvalue()) == [Start("other", "7"), RawRecord("off:0", {}, b"2"), End(1, 0)]
    assert one.seen is None


def test_an_unknown_parser_is_refused_before_anything_is_sent():
    out = io.BytesIO()
    with pytest.raises(worker.Refused, match="'nobody'"):
        worker.serve(request(b"", "nobody"), SpooledSource(sha(b""), 0, b""), out, [Fake()])
    assert out.getvalue() == b""
    with pytest.raises(worker.Refused):
        worker.serve(request(b"", "fake"), SpooledSource(sha(b""), 0, b""), out)  # not in the real registry


# --- records no frame can carry --------------------------------------------------------------------

def test_a_record_too_large_for_a_frame_is_counted_as_lost_and_the_stream_goes_on(monkeypatch):
    monkeypatch.setattr(frames, "FRAME_MAX", 200)
    items = [RawRecord("off:0", {}, b"small"), RawRecord("off:5", {}, b"x" * 500), RawRecord("off:505", {}, b"tail")]
    found, _ = serve(items)
    assert found == [Start("fake", "7"), items[0],
                     ParseIssue("record_too_large", "off:5", "extraction", "degraded", 1),
                     items[2], End(2, 1)]


@pytest.mark.parametrize("record, reason, ref", [
    (RawRecord("off:1", {"when": b"bytes"}, b""), "record_unserializable", "off:1"),
    (RawRecord("off:1", {"text": "\udc80"}, b""), "record_unserializable", "off:1"),
    (RawRecord("off:1", {}, "not bytes"), "record_invalid", "off:1"),
    (RawRecord("off:1", None, b""), "record_invalid", "off:1"),
    (RawRecord("", {}, b""), "record_invalid", ""),
    (RawRecord("x" * 513, {}, b""), "record_invalid", ""),
    (RawRecord("key:\udc80", {"a": 1}, b"x"), "record_unserializable", ""),
    (RawRecord("key:\udc80", {"a": b"bytes"}, b"x"), "record_unserializable", ""),
    (RawRecord("x" * 512, {"a": b"bytes"}, b"x"), "record_unserializable", "x" * 512),
    (RawRecord(12, {}, b""), "record_invalid", ""),
    (RawRecord(None, {}, b""), "record_invalid", ""),
])
def test_a_record_that_cannot_be_sent_is_reported_where_it_was(record, reason, ref):
    good = RawRecord("off:9", {}, b"good")
    found, _ = serve([record, good, ParseIssue("other", lost=2)])
    assert found == [Start("fake", "7"), ParseIssue(reason, ref, "extraction", "degraded", 1), good,
                     ParseIssue("other", lost=2), End(1, 3)]


@pytest.mark.parametrize("item", ["a string", None, ("off:0", {}, b""), 5, Start("fake", "7"), End(0, 0)])
def test_a_parser_that_hands_out_something_else_is_broken(item):
    with pytest.raises(TypeError, match="fake"):
        serve([RawRecord("off:0", {}, b""), item])


@pytest.mark.parametrize("issue", [ParseIssue(""), ParseIssue("why", kind="poison"), ParseIssue("why", lost=-1),
                                   ParseIssue("why", severity="info", lost=1)])
def test_an_issue_that_is_none_is_the_parsers_fault_and_not_passed_over(issue):
    with pytest.raises(frames.FrameError) as caught:
        serve([issue])
    assert caught.value.reason == "invalid"


def test_what_the_parser_raises_comes_out_and_no_end_is_sent():
    fake = Fake([RawRecord("off:0", {}, b"a"), KeyError("deep inside")])
    out = io.BytesIO()
    with pytest.raises(KeyError):
        worker.serve(request(b"", "fake"), SpooledSource(sha(b""), 0, b""), out, [fake])
    assert not any(isinstance(frame, End) for frame in decoded(out.getvalue()))


# --- when frames are written -----------------------------------------------------------------------

def test_small_frames_are_written_together():
    assert (worker.FLUSH_BYTES, worker.FLUSH_SECONDS) == (64 * 1024, 1.0)
    out = Recorder()
    items = [RawRecord(f"off:{n}", {}, b"x") for n in range(1000)]
    worker.serve(request(b"", "fake"), SpooledSource(sha(b""), 0, b""), out, [Fake(items)])
    start = len(frames.encode(Start("fake", "7")))
    assert out.writes == [start, len(out.getvalue()) - start]
    assert decoded(out.getvalue()) == [Start("fake", "7"), *items, End(1000, 0)]


def test_the_start_frame_is_written_before_the_parser_says_anything():
    out = Recorder()

    class Silent(Fake):
        def parse(self, src, ctx):
            assert decoded(out.getvalue()) == [Start("fake", "7")]
            return iter(())

    worker.serve(request(b"", "fake"), SpooledSource(sha(b""), 0, b""), out, [Silent()])
    assert decoded(out.getvalue()) == [Start("fake", "7"), End(0, 0)]


def test_frames_are_written_when_enough_wait(monkeypatch):
    size = len(frames.encode(RawRecord("off:0", {}, b"x" * 20)))
    monkeypatch.setattr(worker, "FLUSH_BYTES", 2 * size)  # reached exactly by the second record
    out = Recorder()
    items = [RawRecord("off:0", {}, b"x" * 20)] * 5
    worker.serve(request(b"", "fake"), SpooledSource(sha(b""), 0, b""), out, [Fake(items)])
    start, end = len(frames.encode(Start("fake", "7"))), len(frames.encode(End(5, 0)))
    assert out.writes == [start, 2 * size, 2 * size, size + end]


def test_frames_are_written_when_they_have_waited_a_second(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(worker, "time", clock)
    out = Recorder()

    class Slow(Fake):
        def parse(self, src, ctx):
            assert len(out.writes) == 1  # the start frame
            clock.now += 0.25
            yield RawRecord("off:0", {}, b"a")
            assert len(out.writes) == 1
            clock.now += 0.5
            yield RawRecord("off:1", {}, b"b")
            assert len(out.writes) == 1
            clock.now += 0.25
            yield RawRecord("off:2", {}, b"c")
            assert len(out.writes) == 2  # a second after the start frame went
            clock.now += 0.5
            yield RawRecord("off:3", {}, b"d")
            assert len(out.writes) == 2  # the second is counted from the last write
            clock.now += 0.5
            yield RawRecord("off:4", {}, b"e")
            assert len(out.writes) == 3

    worker.serve(request(b"", "fake"), SpooledSource(sha(b""), 0, b""), out, [Slow()])
    assert len(out.writes) == 4 and len(decoded(out.getvalue())) == 7


class Broken(io.BytesIO):
    def __init__(self, error):
        super().__init__()
        self.error = error

    def write(self, data):
        raise self.error


@pytest.mark.parametrize("error", [BrokenPipeError(32, "Broken pipe"), OSError(22, "Invalid argument"),
                                   ValueError("write to closed file")])
def test_frames_nobody_takes_end_the_worker(error):
    data = b"a\nb\n"
    with pytest.raises(worker.Gone):
        worker.serve(request(data), SpooledSource(sha(data), len(data), data), Broken(error))
    assert worker.main(io.BytesIO(inline(data)), Broken(error)) == worker.EXIT_PIPE == 4


def test_a_flush_that_fails_ends_the_worker_too():
    class Clogged(io.BytesIO):
        def flush(self):
            raise BrokenPipeError(32, "Broken pipe")

    assert worker.main(io.BytesIO(inline(b"a\n")), Clogged()) == worker.EXIT_PIPE


# --- main: the request -----------------------------------------------------------------------------

def run(stdin: bytes) -> tuple[int, list]:
    out = io.BytesIO()
    code = worker.main(io.BytesIO(stdin), out)
    return code, decoded(out.getvalue())


def test_a_stream_that_follows_the_request_is_parsed():
    data = b"first\r\n\r\n\xb0\xa1 second\nlast"
    code, found = run(inline(data))
    assert (code, worker.EXIT_OK) == (0, 0)
    assert found == [
        Start("text", "1"),
        RawRecord("off:0", {"text": "first"}, b"first\r\n"),
        ParseIssue("decoded_as:cp949", "off:9", severity="info"),
        RawRecord("off:9", {"text": "가 second"}, b"\xb0\xa1 second\n"),
        RawRecord("off:19", {"text": "last"}, b"last"),
        End(3, 0),
    ]


def test_an_empty_stream_is_served():
    assert run(inline(b"")) == (0, [Start("text", "1"), End(0, 0)])


def test_bytes_after_the_content_are_not_read():
    stdin = io.BytesIO(inline(b"a\n") + b"left alone")
    assert worker.main(stdin, io.BytesIO()) == 0
    assert stdin.read() == b"left alone"


def test_a_stream_in_the_spool_is_parsed_from_its_file(tmp_path):
    data = b"one\ntwo\n"
    path = tmp_path / "spooled"
    path.write_bytes(data)
    code, found = run(frames.encode(request(data, path=str(path))) + b"never read")
    assert code == 0
    assert found == [Start("text", "1"), RawRecord("off:0", {"text": "one"}, b"one\n"),
                     RawRecord("off:4", {"text": "two"}, b"two\n"), End(2, 0)]


@pytest.mark.parametrize("stdin", [
    b"",
    b"not a frame at all",
    b"\x00\x00",
    frames.encode(Start("text", "1")),
    frames.encode(End(0, 0)),
    inline(b"a\n", "nobody"),
    frames.encode(request(b"abc")) + b"ab",          # ends before the content does
    frames.encode(request(b"abc")),
    frames.encode(request(b"abc")) + b"abd",         # not the bytes the hash names
    frames.encode(Request("text", LINEAGE, sha(b"abc"), 2)) + b"abc",
    frames.encode(Request("text", LINEAGE, sha(b""), MEMORY_MAX + 1)),
])
def test_a_request_that_cannot_be_served_is_refused_with_its_own_exit_code(stdin, capsys):
    assert run(stdin) == (worker.EXIT_REQUEST, []) and worker.EXIT_REQUEST == 2
    assert capsys.readouterr().err.startswith("worker: ")


def test_a_stream_in_memory_has_a_largest_size():
    assert worker.MEMORY_MAX == spool.MEMORY_MAX == MEMORY_MAX == 64 * 2**20

    class Counting(io.BytesIO):
        taken = 0

        def read(self, size=-1):
            data = super().read(size)
            self.taken += len(data)
            return data

    head = frames.encode(Request("text", LINEAGE, sha(b""), MEMORY_MAX + 1))
    stdin = Counting(head + b"x" * 1000)
    assert worker.main(stdin, io.BytesIO()) == worker.EXIT_REQUEST
    assert stdin.taken == len(head)


def test_a_stream_of_exactly_the_largest_size_is_served(monkeypatch):
    monkeypatch.setattr(worker, "MEMORY_MAX", 4)
    assert run(inline(b"abc\n")) == (0, [Start("text", "1"), RawRecord("off:0", {"text": "abc"}, b"abc\n"), End(1, 0)])
    assert run(inline(b"abcd\n")) == (worker.EXIT_REQUEST, [])


def test_the_parser_gets_the_stream_as_the_request_names_it(monkeypatch, tmp_path):
    seen = []

    def watch(self, src, ctx):
        seen.append((src, src.data, ctx))
        return iter(())

    monkeypatch.setattr(worker.registry.PARSERS[-1].__class__, "parse", watch)
    data = b"in memory\n"
    assert run(inline(data))[0] == 0
    path = tmp_path / "spooled"
    path.write_bytes(b"on disk\n")
    assert run(frames.encode(request(b"on disk\n", path=str(path))))[0] == 0
    context = ParseContext(LINEAGE, "auth.log")
    assert seen == [(SpooledSource(sha(data), len(data), data), data, context),
                    (SpooledSource(sha(b"on disk\n"), 8, None, str(path)), None, context)]


def test_a_spool_file_that_is_not_what_was_announced_is_refused(tmp_path, capsys):
    path = tmp_path / "spooled"
    path.write_bytes(b"one\ntwo\n")
    wrong_size = Request("text", LINEAGE, sha(b"one\ntwo\n"), 7, str(path))
    assert run(frames.encode(wrong_size)) == (worker.EXIT_REQUEST, [])
    assert "8 bytes" in capsys.readouterr().err
    missing = request(b"one\ntwo\n", path=str(tmp_path / "gone"))
    assert run(frames.encode(missing)) == (worker.EXIT_REQUEST, [])
    assert capsys.readouterr().err.startswith("worker: ")


def test_a_parser_that_raises_ends_the_worker_with_its_own_exit_code(monkeypatch, capsys):
    def boom(self, src, ctx):
        yield RawRecord("off:0", {}, b"a")
        raise RuntimeError("deep inside the parser")

    monkeypatch.setattr(worker.registry.PARSERS[-1].__class__, "parse", boom)
    code, found = run(inline(b"a\n"))
    assert code == worker.EXIT_PARSER == 3
    assert not any(isinstance(frame, End) for frame in found)
    assert "RuntimeError: deep inside the parser" in capsys.readouterr().err


# --- the real process ------------------------------------------------------------------------------

def spawn(stdin: bytes, argv=None, **options) -> subprocess.CompletedProcess:
    return subprocess.run(argv or ENTRY, input=stdin, capture_output=True, timeout=60, **options)


def test_the_command_starts_python_apart_from_its_surroundings():
    package = os.path.dirname(os.path.dirname(os.path.abspath(worker.__file__)))
    assert worker.command() == [sys.executable, "-I", "-c", worker.BOOT, package]
    assert os.path.isfile(os.path.join(package, "core", "worker.py"))


def test_a_worker_runs_the_package_it_is_pointed_at_and_no_other(tmp_path):
    # The package of the tests is importable here (installed, or on the path). The worker still
    # takes the folder it is given.
    core = tmp_path / "elsewhere" / "casestrata" / "core"
    core.mkdir(parents=True)
    (core.parent / "__init__.py").write_text("", encoding="utf-8")
    (core / "__init__.py").write_text("", encoding="utf-8")
    (core / "worker.py").write_text("def _entry():\n    return 7\n", encoding="utf-8")
    done = spawn(b"", [*ENTRY[:4], str(core.parent)])
    assert (done.returncode, done.stdout, done.stderr) == (7, b"", b"")
    probe = spawn(b"", patched("print(worker.__file__, flush=True)\n"))
    assert os.path.samefile(probe.stdout.decode().strip(), worker.__file__)


def test_a_worker_process_parses_a_stream_given_on_standard_input():
    data = bytes(range(1, 256)) * 3 + b"\r\nline two \x1a after ctrl-z\nthree\n"
    done = spawn(inline(data))
    assert (done.returncode, done.stderr) == (0, b"")
    found = decoded(done.stdout)
    assert found == run(inline(data))[1]  # the same frames as without a process in between
    assert found[0] == Start("text", "1") and found[-1] == End(6, 0)
    rebuilt = b"".join(frame.raw for frame in found if isinstance(frame, RawRecord))
    assert rebuilt == data  # no byte of a line ending or a control character was changed on the way
    assert {frame.reason for frame in found if isinstance(frame, ParseIssue)} == {"undecodable_bytes"}


def test_a_worker_process_parses_a_stream_from_the_spool(tmp_path, monkeypatch):
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    monkeypatch.setattr(spool, "MEMORY_MAX", 10)
    data = b"spooled to disk\nsecond line\n"
    source = spool.Spool(case).stream([data])
    assert source.path is not None and source.data is None
    done = spawn(frames.encode(Request("text", LINEAGE, source.sha256, source.size, source.path)))
    assert (done.returncode, done.stderr) == (0, b"")
    assert decoded(done.stdout) == [
        Start("text", "1"), RawRecord("off:0", {"text": "spooled to disk"}, b"spooled to disk\n"),
        RawRecord("off:16", {"text": "second line"}, b"second line\n"), End(2, 0)]
    source.discard()  # the worker left the file closed
    assert not os.path.exists(source.path)


def test_the_command_runs_a_worker_and_imports_nothing_from_where_it_is_started(tmp_path):
    for name in ("orjson.py", "hashlib.py", "struct.py", "codecs.py"):
        (tmp_path / name).write_text("raise SystemExit('imported from the current folder')\n", encoding="utf-8")
    planted = tmp_path / "planted"
    (planted / "casestrata").mkdir(parents=True)
    (planted / "casestrata" / "__init__.py").write_text("raise SystemExit('imported from PYTHONPATH')\n",
                                                        encoding="utf-8")
    environment = {**os.environ, "PYTHONPATH": str(planted)}
    done = spawn(inline(b"a\nb\n"), worker.command(), cwd=tmp_path, env=environment)
    assert (done.returncode, done.stderr) == (0, b"")
    assert decoded(done.stdout) == [Start("text", "1"), RawRecord("off:0", {"text": "a"}, b"a\n"),
                                    RawRecord("off:2", {"text": "b"}, b"b\n"), End(2, 0)]


def test_a_refused_request_ends_the_process_with_2_and_no_frames():
    done = spawn(b"garbage")
    assert (done.returncode, done.stdout) == (2, b"")
    assert done.stderr.startswith(b"worker: ")


def test_a_parser_that_raises_ends_the_process_with_3_and_a_traceback():
    done = spawn(inline(b"a\n"), patched("from casestrata.core.parsers import text\n"
                                         "def boom(self, src, ctx):\n"
                                         "    raise RuntimeError('deep inside the parser')\n"
                                         "    yield\n"
                                         "text.TextParser.parse = boom\n"))
    assert done.returncode == 3
    assert b"RuntimeError: deep inside the parser" in done.stderr
    assert not any(isinstance(frame, End) for frame in decoded(done.stdout))


def test_what_the_worker_says_is_utf8_whatever_the_locale_of_the_pc():
    done = spawn(inline(b"a\n"), patched("from casestrata.core.parsers import text\n"
                                         "def boom(self, src, ctx):\n"
                                         "    print('출력 한 줄 \\udc80')\n"
                                         "    raise RuntimeError('한글 경로 C:/증거/a.log')\n"
                                         "    yield\n"
                                         "text.TextParser.parse = boom\n"))
    assert done.returncode == 3
    said = done.stderr.decode("utf-8")  # not what the locale would have made of it (cp949 on a Korean Windows)
    assert "RuntimeError: 한글 경로 C:/증거/a.log" in said
    assert "출력 한 줄 \\udc80" in said  # and what is no text at all is spelled out, not an error of its own


def test_what_a_parser_prints_does_not_land_between_the_frames():
    done = spawn(inline(b"a\n"), patched("import os\n"
                                         "from casestrata.core.parsers import text\n"
                                         "real = text.TextParser.parse\n"
                                         "def noisy(self, src, ctx):\n"
                                         "    print('printed by a library')\n"
                                         "    sys.stdout.flush()\n"
                                         "    os.write(1, b'written to descriptor 1')\n"
                                         "    yield from real(self, src, ctx)\n"
                                         "text.TextParser.parse = noisy\n"))
    assert done.returncode == 0
    assert decoded(done.stdout) == [Start("text", "1"), RawRecord("off:0", {"text": "a"}, b"a\n"), End(1, 0)]
    assert b"printed by a library" in done.stderr and b"written to descriptor 1" in done.stderr


def test_a_worker_whose_frames_nobody_reads_ends_by_itself():
    data = b"a line of the log that is long enough to fill a pipe soon\n" * 200_000
    process = subprocess.Popen(ENTRY, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        process.stdin.write(inline(data))
        process.stdin.close()
        assert process.stdout.read(4) != b""  # it is sending
        process.stdout.close()
        assert process.wait(timeout=60) == worker.EXIT_PIPE
        assert process.stderr.read() == b""
    finally:
        process.kill()
        process.stderr.close()


# --- normalizing in the worker (design spec 6.2, 6.4) ----------------------------------------------

from casestrata.core import normalize  # noqa: E402
from casestrata.core.frames import Norm, Record  # noqa: E402

RULES = normalize.default().norm_hash.hex()


def evtx_record(ref, system, data=None):
    return RawRecord(ref, {"Event": {"System": system, "EventData": data or {}}}, b"raw")


def normalized(items, **fields):
    fake = Fake(items)
    fake.artifacts = ("evtx",)
    out = io.BytesIO()
    data = b"content"
    req = Request("fake", LINEAGE, sha(data), len(data), None, norm_hash=RULES, **fields)
    worker.serve(req, SpooledSource(sha(data), len(data), data), out, [fake])
    return decoded(out.getvalue())


def test_a_normalizing_worker_sends_each_record_with_its_normalized_form():
    found = normalized([evtx_record("off:1", {"EventID": 4624, "Channel": "Security", "Computer": "WS01",
                                              "TimeCreated": {"SystemTime": "2026-11-21T09:00:01Z"}},
                                    {"TargetUserName": "alice", "TargetDomainName": "CORP", "LogonType": "3"})])
    record = found[1]
    assert type(record) is Record and record.raw == b"raw"
    norm = record.norm
    assert (norm.artifact, norm.host, norm.channel, norm.lane) == ("evtx", "ws01", "Security", "auth")
    assert norm.columns["target_account"] == r"corp\alice"
    (time,) = norm.times
    assert (time.ts_field, time.tz_basis, time.tz_conf, time.ts_raw) == (
        "Event.System.TimeCreated.SystemTime", "utc_by_format", "exact", "2026-11-21T09:00:01Z")
    assert found[-1] == End(1, 0)


def test_a_time_that_cannot_be_read_keeps_its_event_and_says_so():
    (_, record, _) = normalized([evtx_record("off:1", {"EventID": 1, "Channel": "X", "Computer": "a",
                                                       "TimeCreated": {"SystemTime": "not a time"}})])
    (time,) = record.norm.times
    assert (time.ts_us, time.ts_naive_us, time.tz_basis, time.ts_raw) == (None, None, "unknown", "not a time")
    assert ("timelining", "bad_time:Event.System.TimeCreated.SystemTime") in record.norm.issues
    assert ("normalization", "no_mapping:1") in record.norm.issues


def test_a_record_without_a_time_field_makes_one_event_without_a_time():
    (_, record, _) = normalized([evtx_record("off:1", {"EventID": 1, "Channel": "X"})])
    assert record.norm.times == (frames.EventTime(frames.NO_TIME, "other", None, None, 0, None, "unknown", "ambiguous"),)


def test_a_derived_stream_gets_no_exact_time():
    (_, record, _) = normalized([evtx_record("off:1", {"EventID": 1, "Channel": "X", "Computer": "a",
                                                       "TimeCreated": {"SystemTime": "2026-11-21T09:00:01Z"}})],
                                origin="query_export")
    assert (record.norm.times[0].tz_basis, record.norm.times[0].tz_conf) == ("external_tool", "assumed")


def test_the_zone_of_the_record_host_is_used():
    fake = Fake([RawRecord("off:0", {"text": "x"}, b"x")])
    fake.artifacts = ("demo",)
    zones = {"ws01": ("Asia/Seoul", "host_config")}
    class Rules:  # the package has no wall-clock artifact yet: a rule set of one time field
        norm_hash = bytes(32)

        def apply(self, fields, artifact):
            return normalize.Normalized(artifact, fields.get("h"), "", None, "other", None, {}, {}, None,
                                        (normalize.TimeSource("t", "event", "2026-11-21 18:00:01"),), None, ())
    request_ = Request("fake", LINEAGE, sha(b""), 0, zones=zones, year_hint="2026-11-28", norm_hash="00" * 32)
    turn = worker._Normalizing(request_, fake, Rules())
    seoul = turn(RawRecord("off:0", {"h": "ws01"}, b"x")).norm.times[0]
    elsewhere = turn(RawRecord("off:1", {"h": "ws02"}, b"x")).norm.times[0]
    # 2026-11-21 18:00:01 in Seoul is 09:00:01 UTC, 1795251601 s after the epoch
    assert (seoul.tz_basis, seoul.tz_conf, seoul.ts_us) == ("host_config", "derived", 1795251601000000)
    assert (elsewhere.tz_basis, elsewhere.ts_us, elsewhere.ts_naive_us) == ("unknown", None, 1795284001000000)


def test_long_values_are_cut_to_what_a_frame_carries():
    (_, record, _) = normalized([evtx_record("off:1", {"EventID": 4624, "Channel": "Security", "Computer": "a" * 300},
                                             {"TargetUserName": "u" * 40000})])
    assert record.norm.host is None and ("normalization", "host_too_long") in record.norm.issues
    assert len(record.norm.columns["target_account"]) == frames.VALUE_MAX


def test_a_worker_refuses_a_rule_set_that_is_not_its_own():
    fake = Fake([])
    with pytest.raises(worker.Refused):
        worker.serve(Request("fake", LINEAGE, sha(b""), 0, norm_hash="00" * 32), SpooledSource(sha(b""), 0, b""),
                     io.BytesIO(), [fake])
    with pytest.raises(worker.Refused):
        worker.serve(Request("fake", LINEAGE, sha(b""), 0, norm_hash=RULES, year_hint="2026-02-30"),
                     SpooledSource(sha(b""), 0, b""), io.BytesIO(), [fake])


def test_a_real_worker_normalizes_the_text_parser_records():
    data = b"one\ntwo\n"
    req = Request("text", LINEAGE, sha(data), len(data), None, artifact="text", norm_hash=RULES)
    done = subprocess.run(ENTRY, input=frames.encode(req) + data, capture_output=True, timeout=60)
    assert done.returncode == worker.EXIT_OK, done.stderr
    found = decoded(done.stdout)
    assert [type(f) for f in found] == [Start, Record, Record, End]
    assert found[1].norm == Norm("text", None, "", "other", {}, {}, None,
                                 (frames.EventTime("-", "other", None, None, 0, None, "unknown", "ambiguous"),), ())
