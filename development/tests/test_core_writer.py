"""The writer: batches, seal, removal of unsealed rows, aggregated warnings
(docs/spec/05_DESIGN_SPEC.md 5.6-5.8)."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, frames, ids
from casestrata.core.accessor import discover, roots
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import writer
from casestrata.core.ingest.writer import Rejected, StreamWriter
from casestrata.core.parsers import ParseIssue, RawRecord
from casestrata.core.store import casedir

STAMP_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z")
CONTENT = b"one\ntwo\n"


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return folder


@pytest.fixture
def conn(case):
    with closing(connect.open_evidence(case, "engine")) as opened:
        yield opened


@pytest.fixture
def root(conn, case, tmp_path) -> roots.Root:
    return register(conn, case, tmp_path, "kape")


def register(conn, case, tmp_path, label, source_class="collection") -> roots.Root:
    folder = tmp_path / f"evidence-{label}"
    folder.mkdir()
    return roots.register_root(conn, case, folder, label, source_class=source_class, approval_uid="apr_1")


def pending(conn, root, name="a.log", size=3) -> int:
    lineage = ids.canonical_lineage(root.label, name)
    return discover.record(conn, root, [discover.StreamEntry(lineage, "unused", size)])[0].stream_id


def source(data: bytes = CONTENT) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def started(conn, stream_id, data: bytes = CONTENT, artifact="text", **options) -> writer.Stream:
    return writer.open_stream(conn, stream_id, source(data), parser="text", parser_version="1",
                              fidelity="raw_only", artifact=artifact, **options)


def running(conn, root, name="a.log", data: bytes = CONTENT) -> writer.Stream:
    return started(conn, pending(conn, root, name), data)


def rec(at: int, text: str = "hello") -> RawRecord:
    return RawRecord(f"off:{at}", {"text": text}, text.encode() + b"\n")


def one(conn, sql: str, *args):
    return conn.execute(sql, args).fetchone()


def count(conn, table: str, where: str = "1") -> int:
    return conn.execute(f"select count(*) from {table} where {where}").fetchone()[0]


def ledger(conn, stream_id: int) -> dict:
    cursor = conn.execute("select * from streams where stream_id = ?", (stream_id,))
    return dict(zip([column[0] for column in cursor.description], cursor.fetchone()))


def warnings(conn, stream_id: int) -> list[tuple]:
    return conn.execute("select kind, severity, reason, count, first_ref, last_ref, sample_json from ingest_warnings "
                        "where stream_id = ? order by warning_id", (stream_id,)).fetchall()


def generation(conn) -> str:
    return one(conn, "select value from meta where key = 'generation'")[0]


def matches(conn, word: str) -> list[int]:
    return [row[0] for row in conn.execute("select rowid from raw_fts where raw_fts match ? order by rowid", (word,))]


def invalid(excinfo) -> dict:
    assert excinfo.value.code == "E_INVALID_PARAMS"
    return excinfo.value.detail


# --- open_stream ---------------------------------------------------------------------------------

def test_opening_a_pending_stream_writes_its_identity_and_its_parser(conn, root):
    stream_id = pending(conn, root, "logs/a.log", size=999)
    stream = started(conn, stream_id)
    digest = hashlib.sha256(CONTENT).digest()
    uid = ids.stream_uid("case-0001", "root:kape/logs/a.log", digest)
    assert stream == writer.Stream(stream_id, uid, "root:kape/logs/a.log", "original", "text", 1)
    row = ledger(conn, stream_id)
    assert (row["state"], row["sealed"], row["attempts"], row["state_reason"]) == ("running", 0, 1, None)
    assert (row["stream_uid"], row["sha256"]) == (uid, digest)
    assert row["byte_size"] == len(CONTENT)  # what was read, not what the folder listing said
    assert (row["parser"], row["parser_version"], row["fidelity"], row["artifact_guess"]) == (
        "text", "1", "raw_only", "text")
    assert row["finished_at"] is None


def test_opening_a_running_stream_again_counts_an_attempt_and_keeps_the_identity(conn, root):
    stream_id = pending(conn, root)
    first = started(conn, stream_id)
    again = writer.open_stream(conn, stream_id, source(), parser="csv", parser_version="2", fidelity="structured",
                               artifact="csv")
    assert again == writer.Stream(stream_id, first.stream_uid, first.lineage, "original", "csv", 2)
    row = ledger(conn, stream_id)
    assert (row["state"], row["attempts"], row["stream_uid"]) == ("running", 2, first.stream_uid)
    assert (row["parser"], row["parser_version"], row["fidelity"], row["artifact_guess"]) == (
        "csv", "2", "structured", "csv")


def test_a_cancelled_stream_is_opened_again_when_the_ingest_is_asked_for_again(conn, root):
    assert writer.REOPENED == ("pending", "running", "cancelled")
    stream_id = pending(conn, root)
    first = started(conn, stream_id)
    writer.abandon(conn, stream_id, "cancelled", "job_cancelled")
    row = ledger(conn, stream_id)
    assert (row["state"], row["state_reason"]) == ("cancelled", "job_cancelled") and row["finished_at"]
    again = started(conn, stream_id)
    assert again == writer.Stream(stream_id, first.stream_uid, first.lineage, "original", "text", 2)
    row = ledger(conn, stream_id)
    assert (row["state"], row["state_reason"], row["finished_at"], row["attempts"]) == ("running", None, None, 2)
    with pytest.raises(Rejected):  # its identity is the one of the first attempt
        writer.abandon(conn, stream_id, "cancelled", "job_cancelled")
        started(conn, stream_id, b"other content")


def test_content_that_changed_between_attempts_is_rejected_and_nothing_is_written(conn, root):
    stream_id = pending(conn, root)
    started(conn, stream_id)
    before = ledger(conn, stream_id)
    with pytest.raises(Rejected) as excinfo:
        started(conn, stream_id, b"something else")
    assert excinfo.value.reason == "source_changed" == writer.CHANGED
    assert ledger(conn, stream_id) == before
    assert not conn.in_transaction


@pytest.mark.parametrize("end", ["sealed", "failed", "unsupported"])
def test_a_stream_that_ended_cannot_be_opened(conn, root, end):
    stream_id = pending(conn, root)
    if end == "unsupported":
        writer.close_unread(conn, stream_id, "unsupported")
    else:
        stream = started(conn, stream_id)
        if end == "sealed":
            StreamWriter(conn, stream).seal(frames.End(0, 0))
        else:
            writer.abandon(conn, stream_id, "failed", "worker_died")
    before = ledger(conn, stream_id)
    with pytest.raises(CaseStrataError) as excinfo:
        started(conn, stream_id)
    assert invalid(excinfo) == {"stream_id": stream_id, "state": before["state"]}
    assert ledger(conn, stream_id) == before


def test_a_stream_that_does_not_exist_is_not_found(conn, root):
    for call in (lambda: started(conn, 77), lambda: writer.close_unread(conn, 77, "unsupported")):
        with pytest.raises(CaseStrataError) as excinfo:
            call()
        assert (excinfo.value.code, excinfo.value.detail) == ("E_NOT_FOUND", {"stream_id": 77})
        assert not conn.in_transaction


def origin_of(conn, stream_id: int) -> str:
    return ledger(conn, stream_id)["origin"]


def test_the_stream_is_of_the_origin_its_parser_reads(conn, root):
    stream_id = pending(conn, root)
    assert started(conn, stream_id).origin == "original" == origin_of(conn, stream_id)
    assert started(conn, stream_id, origin="tool_output").origin == "tool_output" == origin_of(conn, stream_id)
    # another parser on the next attempt: what it reads counts
    assert started(conn, stream_id, origin="original").origin == "original" == origin_of(conn, stream_id)


@pytest.mark.parametrize("reads", ["original", "tool_output"])
def test_under_a_query_export_root_every_stream_is_a_query_export(conn, case, tmp_path, reads):
    stream_id = pending(conn, register(conn, case, tmp_path, "siem", "query_export"))
    assert started(conn, stream_id, origin=reads).origin == "query_export" == origin_of(conn, stream_id)


@pytest.mark.parametrize("reads", ["query_export", "", None, "ORIGINAL"])
def test_a_parser_reads_originals_or_the_output_of_a_tool(conn, root, reads):
    stream_id = pending(conn, root)
    with pytest.raises(ValueError):
        started(conn, stream_id, origin=reads)
    assert ledger(conn, stream_id)["state"] == "pending"


# --- close_unread --------------------------------------------------------------------------------

def test_an_unsupported_stream_keeps_its_hash(conn, root):
    stream_id = pending(conn, root, "disk.e01")
    writer.close_unread(conn, stream_id, "unsupported", source=source(b"\x00\x01"))
    digest = hashlib.sha256(b"\x00\x01").digest()
    row = ledger(conn, stream_id)
    assert (row["state"], row["state_reason"], row["sealed"]) == ("unsupported", None, 0)
    assert (row["sha256"], row["byte_size"]) == (digest, 2)
    assert row["stream_uid"] == ids.stream_uid("case-0001", "root:kape/disk.e01", digest)
    assert (row["artifact_guess"], row["attempts"]) == (None, 0)
    assert STAMP_RE.fullmatch(row["finished_at"])


def test_a_stream_blocked_before_it_was_read_has_a_reason_and_no_hash(conn, root):
    stream_id = pending(conn, root)
    writer.close_unread(conn, stream_id, "blocked", "archive_budget", artifact="evtx")
    row = ledger(conn, stream_id)
    assert (row["state"], row["state_reason"], row["artifact_guess"]) == ("blocked", "archive_budget", "evtx")
    assert (row["stream_uid"], row["sha256"], row["byte_size"]) == (None, None, 3)


def test_parser_missing_is_a_way_an_unread_stream_ends_and_others_are_not(conn, root):
    assert writer.UNREAD_STATES == ("unsupported", "parser_missing", "blocked")
    stream_id = pending(conn, root)
    for state in ("completed", "failed", "pending", "running"):
        with pytest.raises(ValueError):
            writer.close_unread(conn, stream_id, state)
    assert ledger(conn, stream_id)["state"] == "pending"
    writer.close_unread(conn, stream_id, "parser_missing", "evtx")
    assert ledger(conn, stream_id)["state"] == "parser_missing"


@pytest.mark.parametrize("state", ["running", "completed", "failed", "unsupported"])
def test_only_a_pending_or_cancelled_stream_is_closed_unread(conn, root, state):
    stream_id = pending(conn, root)
    if state == "unsupported":
        writer.close_unread(conn, stream_id, "unsupported")
    else:
        stream = started(conn, stream_id)
        if state == "completed":
            StreamWriter(conn, stream).seal(frames.End(0, 0))
        elif state == "failed":
            writer.abandon(conn, stream_id, "failed", "parser_error")
    before = ledger(conn, stream_id)
    with pytest.raises(CaseStrataError) as excinfo:
        writer.close_unread(conn, stream_id, "blocked", "av_or_acl")
    assert invalid(excinfo) == {"stream_id": stream_id, "state": state}
    assert ledger(conn, stream_id) == before
    assert not conn.in_transaction


def test_a_cancelled_stream_that_cannot_be_read_now_is_blocked_and_keeps_who_it_is(conn, root):
    stream = running(conn, root)
    writer.abandon(conn, stream.stream_id, "cancelled", "job_cancelled")
    writer.close_unread(conn, stream.stream_id, "blocked", "av_or_acl")
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["state_reason"], row["sealed"], row["attempts"]) == ("blocked", "av_or_acl", 0, 1)
    assert (row["stream_uid"], row["sha256"]) == (stream.stream_uid, hashlib.sha256(CONTENT).digest())
    assert STAMP_RE.fullmatch(row["finished_at"])


def test_a_cancelled_stream_is_closed_unread_only_as_the_content_it_was_begun_as(conn, root):
    stream = running(conn, root)
    writer.abandon(conn, stream.stream_id, "cancelled", "job_cancelled")
    before = ledger(conn, stream.stream_id)
    with pytest.raises(Rejected) as excinfo:
        writer.close_unread(conn, stream.stream_id, "unsupported", source=source(b"what is there now"))
    assert excinfo.value.reason == "source_changed"
    assert ledger(conn, stream.stream_id) == before and not conn.in_transaction
    writer.close_unread(conn, stream.stream_id, "unsupported", source=source())  # the same content: as it was
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["stream_uid"]) == ("unsupported", stream.stream_uid)


# --- records -------------------------------------------------------------------------------------

def test_a_record_becomes_its_raw_bytes_its_indexed_values_and_one_event(conn, root):
    stream = running(conn, root)
    out = StreamWriter(conn, stream)
    out.add(RawRecord("off:0", {"text": "sshd accepted", "n": 7}, b"sshd accepted\r\n"))
    out.add(RawRecord("off:15", {"text": "sudo failed"}, b"\xff\x00raw"))
    assert out.seal(frames.End(2, 0)) == "completed"

    assert conn.execute("select raw_id, codec, dict_id, payload from records_raw order by raw_id").fetchall() == [
        (1, 0, None, b"sshd accepted\r\n"), (2, 0, None, b"\xff\x00raw")]
    assert (matches(conn, "accepted"), matches(conn, "sudo"), matches(conn, "7")) == ([1], [2], [1])
    assert matches(conn, "text") == []  # the names of the fields are not indexed
    cursor = conn.execute("select * from events order by event_id")
    names = [column[0] for column in cursor.description]
    first, second = (dict(zip(names, row)) for row in cursor.fetchall())
    unit = one(conn, "select unit_id from log_units")[0]
    expected = {name: None for name in names}
    expected.update(event_id=first["event_id"], event_uid=ids.event_uid(stream.stream_uid, "off:0", "-"),
                    stream_id=stream.stream_id, unit_id=unit, raw_id=1, record_ref="off:0", ts_field="-",
                    ts_unc_us=0, time_kind="other", tz_basis="unknown", tz_conf="ambiguous", interp_rev=0,
                    artifact="text", lane="other")
    assert first == expected
    assert (second["event_uid"], second["raw_id"], second["record_ref"]) == (
        ids.event_uid(stream.stream_uid, "off:15", "-"), 2, "off:15")


def test_the_time_field_of_a_record_without_one_is_fixed():
    # Part of every event_uid made here: another value would cut every citation made so far.
    assert writer.NO_TIME == "-"
    assert ids.event_uid(bytes(32), "off:0", writer.NO_TIME).hex() == "5cc02b116ddc5b05bdbd89f6b578f694"


def test_records_wait_for_a_full_batch_or_the_seal(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 3)
    out = StreamWriter(conn, running(conn, root))
    seen = []
    for at in range(7):
        out.add(rec(at, f"line{at}"))
        assert not conn.in_transaction
        seen.append(count(conn, "events"))
    assert seen == [0, 0, 3, 3, 3, 6, 6]
    assert (count(conn, "records_raw"), count(conn, "raw_fts")) == (6, 6)
    assert out.records == 7
    out.seal(frames.End(7, 0))
    assert [row[0] for row in conn.execute("select record_ref from events order by raw_id")] == [
        f"off:{at}" for at in range(7)]
    assert conn.execute("select raw_id from records_raw order by raw_id").fetchall() == [(n,) for n in range(1, 8)]
    assert matches(conn, "line6") == [7]


def test_a_batch_also_ends_at_its_size_in_bytes(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH_BYTES", 10)
    out = StreamWriter(conn, running(conn, root))
    seen = []
    for at, size in enumerate([5, 5, 9, 1, 3, 3, 3, 3]):
        out.add(RawRecord(f"off:{at}", {}, b"x" * size))
        seen.append(count(conn, "events"))
    # 5 + 5 reaches the size; the count starts again after each batch
    assert seen == [0, 2, 2, 4, 4, 4, 4, 8]


def test_the_values_of_the_fields_count_towards_the_size_of_a_batch(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH_BYTES", 10)
    out = StreamWriter(conn, running(conn, root))
    seen = []
    for at, fields in enumerate([{"a": "12345"}, {"a": "1234"}, {"a": "1"}, {"a": ["12", {"b": "345"}], "c": "6789"}]):
        out.add(RawRecord(f"off:{at}", fields, b""))
        seen.append(count(conn, "events"))
    assert seen == [0, 0, 3, 4]  # 5 + 4 + 1, then "12 345 6789" on its own


def failing(monkeypatch, times: int = 1) -> list:
    """Make the next ``times`` write transactions of the writer fail the way a full disk does."""
    left = [None] * times
    from contextlib import contextmanager

    @contextmanager
    def immediate(conn):
        with connect.immediate(conn):
            yield conn
            if left:
                left.pop()
                raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(writer, "immediate", immediate)
    return left


def test_a_batch_that_could_not_be_written_is_written_by_the_next_one(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 2)
    stream = running(conn, root)
    out = StreamWriter(conn, stream)
    failing(monkeypatch)
    out.add(rec(0))
    with pytest.raises(sqlite3.OperationalError):
        out.add(rec(1))
    assert (count(conn, "events"), count(conn, "records_raw"), count(conn, "log_units")) == (0, 0, 0)
    assert not conn.in_transaction
    out.add(rec(2))
    assert count(conn, "events") == 3
    out.add(rec(3))
    assert out.seal(frames.End(4, 0)) == "completed"
    assert [row[0] for row in conn.execute("select record_ref from events order by event_id")] == [
        "off:0", "off:1", "off:2", "off:3"]
    assert (ledger(conn, stream.stream_id)["records_ok"], count(conn, "records_raw"), count(conn, "raw_fts")) == (4, 4, 4)


def test_a_seal_that_failed_sealed_nothing_and_can_be_done_again(conn, root, monkeypatch):
    other = StreamWriter(conn, started(conn, pending(conn, root, "other.log"), b"other"))
    other.add(rec(0))
    other.seal(frames.End(1, 0))
    stream = running(conn, root)
    out = StreamWriter(conn, stream)
    for at in range(3):
        out.add(rec(at))
    out.add(ParseIssue("odd", "off:1", severity="info"))
    failing(monkeypatch)
    with pytest.raises(sqlite3.OperationalError):
        out.seal(frames.End(3, 0))
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["sealed"], row["records_ok"]) == ("running", 0, 0)
    assert (count(conn, "events"), count(conn, "unit_streams"), generation(conn)) == (1, 1, "1")
    assert warnings(conn, stream.stream_id) == []

    assert out.seal(frames.End(3, 0)) == "completed"
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["sealed"], row["records_ok"], row["events_emitted"]) == ("completed", 1, 3, 3)
    assert count(conn, "events", f"stream_id = {stream.stream_id}") == 3  # what the ledger counts is there
    assert conn.execute("select event_count from log_units").fetchall() == [(4,)]
    assert [row[3] for row in warnings(conn, stream.stream_id)] == [1]
    assert generation(conn) == "2"


def test_a_unit_made_in_a_transaction_that_failed_is_not_remembered(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 1)
    out = StreamWriter(conn, running(conn, root))
    failing(monkeypatch)
    with pytest.raises(sqlite3.OperationalError):
        out.add(rec(0))  # the text unit was number 1 until this was rolled back
    other = StreamWriter(conn, started(conn, pending(conn, root, "b.csv"), b"csv", "csv"))
    other.add(rec(0))    # ... and now the csv unit is
    out.seal(frames.End(1, 0))
    other.seal(frames.End(1, 0))
    assert conn.execute("select u.artifact, e.artifact from events e join log_units u using (unit_id) "
                        "order by e.event_id").fetchall() == [("csv", "csv"), ("text", "text")]


def test_the_limits_of_a_batch():
    assert (writer.BATCH, writer.BATCH_BYTES) == (5000, 32 * 2**20)


def test_what_is_not_a_record_or_an_issue_is_refused(conn, root):
    out = StreamWriter(conn, running(conn, root))
    for frame in (frames.End(0, 0), frames.Start("text", "1"), "text", None):
        with pytest.raises(TypeError):
            out.add(frame)
    assert (out.records, out.lost) == (0, 0)


@pytest.mark.parametrize("fields, text", [
    ({"a": "x", "b": {"c": "y", "d": ["z", {"e": "w"}]}, "f": "v"}, "x y z w v"),
    ({"a": True, "b": False, "c": None, "d": 0, "e": 1.5, "f": -3}, "true false 0 1.5 -3"),
    ({"a": [], "b": {}, "c": ""}, ""),
    ({"a": "nul\x00inside"}, "nul inside"),
    ({}, ""),
])
def test_the_indexed_text_is_every_value_in_order_without_the_keys(fields, text):
    assert writer._values(fields) == text


def test_deeply_nested_fields_are_walked_without_recursion():
    fields: dict = {"leaf": "bottom"}
    for _ in range(20000):
        fields = {"k": [fields]}
    assert writer._values(fields) == "bottom"


# --- seal ----------------------------------------------------------------------------------------

def test_sealing_makes_the_stream_complete_and_raises_the_generation(conn, root):
    stream = running(conn, root)
    out = StreamWriter(conn, stream)
    for at in range(3):
        out.add(rec(at))
    assert generation(conn) == "0"
    assert out.seal(frames.End(3, 0)) == "completed"
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["sealed"], row["state_reason"]) == ("completed", 1, None)
    assert (row["records_ok"], row["records_failed"], row["events_emitted"]) == (3, 0, 3)
    assert STAMP_RE.fullmatch(row["finished_at"])
    assert generation(conn) == "1"
    assert not conn.in_transaction
    assert warnings(conn, stream.stream_id) == []


def test_a_sealed_stream_is_in_its_log_unit(conn, root):
    first = running(conn, root, "a.log")
    out = StreamWriter(conn, first)
    for at in range(3):
        out.add(rec(at))
    out.seal(frames.End(3, 0))
    assert conn.execute("select host_id, artifact, channel, scope, coverage_basis, event_count, first_us, last_us "
                        "from log_units").fetchall() == [(0, "text", "", "live", "observed", 3, None, None)]
    unit = one(conn, "select unit_id from log_units")[0]
    assert conn.execute("select * from unit_streams").fetchall() == [(unit, first.stream_id, None, None, 3, None)]

    second = running(conn, root, "b.log", b"other")
    out = StreamWriter(conn, second)
    out.add(rec(0))
    out.seal(frames.End(1, 0))
    assert conn.execute("select unit_id, event_count from log_units").fetchall() == [(unit, 4)]
    assert conn.execute("select stream_id, records from unit_streams order by stream_id").fetchall() == [
        (first.stream_id, 3), (second.stream_id, 1)]
    assert generation(conn) == "2"


def test_another_artifact_is_another_unit(conn, root):
    for name, artifact in (("a.log", "text"), ("b.csv", "csv")):
        out = StreamWriter(conn, started(conn, pending(conn, root, name), name.encode(), artifact))
        out.add(rec(0))
        out.seal(frames.End(1, 0))
    assert conn.execute("select artifact, event_count from log_units order by unit_id").fetchall() == [
        ("text", 1), ("csv", 1)]
    assert conn.execute("select distinct artifact from events order by event_id").fetchall() == [("text",), ("csv",)]


def test_a_stream_without_records_is_completed_and_still_joins_its_unit(conn, root):
    stream = running(conn, root, data=b"")
    assert StreamWriter(conn, stream).seal(frames.End(0, 0)) == "completed"
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["sealed"], row["records_ok"], row["events_emitted"]) == ("completed", 1, 0, 0)
    assert conn.execute("select artifact, event_count from log_units").fetchall() == [("text", 0)]
    assert conn.execute("select stream_id, records from unit_streams").fetchall() == [(stream.stream_id, 0)]


@pytest.mark.parametrize("origin, scope", [("query_export", "export"), ("tool_output", "tool")])
def test_a_derived_stream_joins_a_unit_that_is_no_coverage(conn, case, root, tmp_path, origin, scope):
    assert writer.UNITS == {"original": ("live", "observed"), "tool_output": ("tool", "none"),
                            "query_export": ("export", "none")}
    plain = StreamWriter(conn, running(conn, root))
    plain.add(rec(0))
    plain.seal(frames.End(1, 0))
    if origin == "query_export":
        stream = started(conn, pending(conn, register(conn, case, tmp_path, "siem", "query_export")), b"derived")
    else:
        stream = started(conn, pending(conn, root, "hayabusa.csv"), b"derived", origin="tool_output")
    stream_id = stream.stream_id
    assert stream.origin == origin
    out = StreamWriter(conn, stream)
    out.add(rec(0))
    out.seal(frames.End(1, 0))
    assert conn.execute("select scope, coverage_basis, event_count from log_units order by unit_id").fetchall() == [
        ("live", "observed", 1), (scope, "none", 1)]
    assert one(conn, "select u.scope from unit_streams s join log_units u using (unit_id) where s.stream_id = ?",
               stream_id) == (scope,)


@pytest.mark.parametrize("end", [frames.End(2, 0), frames.End(4, 0), frames.End(3, 1), frames.End(0, 0)])
def test_an_end_frame_that_does_not_count_what_arrived_seals_nothing(conn, root, end, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 2)
    stream = running(conn, root)
    out = StreamWriter(conn, stream)
    for at in range(3):
        out.add(rec(at))
    with pytest.raises(Rejected) as excinfo:
        out.seal(end)
    assert excinfo.value.reason == "count_mismatch" == writer.MISMATCH
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["sealed"], row["finished_at"]) == ("running", 0, None)
    assert (count(conn, "events"), count(conn, "unit_streams"), generation(conn)) == (2, 0, "0")
    assert not conn.in_transaction


def test_the_lost_count_of_the_end_frame_is_checked_too(conn, root):
    out = StreamWriter(conn, running(conn, root))
    out.add(ParseIssue("bad_line", "off:3", lost=2))
    with pytest.raises(Rejected) as excinfo:
        out.seal(frames.End(0, 1))
    assert excinfo.value.reason == "count_mismatch"
    assert out.seal(frames.End(0, 2)) == "partial"


@pytest.mark.parametrize("batch", [2, 100])
def test_the_same_place_twice_in_a_stream_is_rejected(conn, root, monkeypatch, batch):
    monkeypatch.setattr(writer, "BATCH", batch)
    stream = running(conn, root)
    out = StreamWriter(conn, stream)
    with pytest.raises(Rejected) as excinfo:
        for at in (0, 1, 2, 0):
            out.add(rec(at))  # with batches of two, the second batch is where it shows
        out.seal(frames.End(4, 0))
    assert excinfo.value.reason == "duplicate_record_ref" == writer.DUPLICATE
    assert out.records == 4
    assert not conn.in_transaction
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["sealed"]) == ("running", 0)
    assert count(conn, "events") == (2 if batch == 2 else 0)  # the batch with the second one was rolled back whole
    assert (count(conn, "records_raw"), count(conn, "unit_streams"), generation(conn)) == (count(conn, "events"), 0, "0")
    writer.abandon(conn, stream.stream_id, "failed", excinfo.value.reason)
    assert (count(conn, "events"), count(conn, "records_raw"), count(conn, "raw_fts")) == (0, 0, 0)


def test_the_same_place_twice_is_found_when_a_batch_fills(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 2)
    out = StreamWriter(conn, running(conn, root))
    out.add(rec(0))
    with pytest.raises(Rejected) as excinfo:
        out.add(rec(0))
    assert excinfo.value.reason == "duplicate_record_ref"
    assert (count(conn, "events"), count(conn, "records_raw"), count(conn, "raw_fts")) == (0, 0, 0)
    assert not conn.in_transaction


def test_the_same_place_in_two_streams_is_two_events(conn, root):
    uids = []
    for name in ("a.log", "b.log"):
        stream = running(conn, root, name, name.encode())
        out = StreamWriter(conn, stream)
        out.add(rec(0))
        out.seal(frames.End(1, 0))
        uids.append(stream.stream_uid)
    assert conn.execute("select event_uid from events order by event_id").fetchall() == [
        (ids.event_uid(uid, "off:0", "-"),) for uid in uids]


def test_another_broken_constraint_is_not_taken_for_a_repeated_place(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "_INSERT_EVENT", writer._INSERT_EVENT.replace("'ambiguous'", "'exact'"))
    out = StreamWriter(conn, running(conn, root))
    out.add(rec(0))
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        out.seal(frames.End(1, 0))
    assert not conn.in_transaction
    assert count(conn, "records_raw") == 0


def test_a_stream_that_is_no_longer_running_is_not_sealed(conn, root):
    stream = running(conn, root)
    out = StreamWriter(conn, stream)
    out.add(rec(0))
    writer.abandon(conn, stream.stream_id, "cancelled", "job_cancelled")
    with pytest.raises(CaseStrataError) as excinfo:
        out.seal(frames.End(1, 0))
    assert invalid(excinfo) == {"stream_id": stream.stream_id}
    assert ledger(conn, stream.stream_id)["state"] == "cancelled"
    assert (count(conn, "events"), count(conn, "unit_streams"), count(conn, "log_units"), generation(conn)) == (
        0, 0, 0, "0")


def test_sealed_rows_are_what_another_connection_sees(conn, case, root):
    out = StreamWriter(conn, running(conn, root))
    out.add(rec(0))
    out.seal(frames.End(1, 0))
    visible = "select count(*) from events where stream_id not in (select stream_id from streams where sealed = 0)"
    with closing(connect.open_evidence(case, "viewer")) as viewer:
        assert viewer.execute(visible).fetchone() == (1,)


# --- issues and warnings -------------------------------------------------------------------------

def test_issues_become_one_warning_per_kind_and_reason(conn, root):
    stream = running(conn, root)
    out = StreamWriter(conn, stream)
    out.add(rec(0))
    out.add(ParseIssue("decoded_as:cp949", "off:10", severity="info", sample="s1"))
    out.add(ParseIssue("bad_line", "off:20", lost=1, sample="b1"))
    out.add(ParseIssue("decoded_as:cp949", "", severity="info"))
    out.add(ParseIssue("decoded_as:cp949", "off:30", severity="info", sample="s2"))
    out.add(ParseIssue("bad_line", "off:40", kind="recovery", lost=3))
    assert (out.records, out.lost) == (1, 4)
    assert count(conn, "ingest_warnings") == 0  # with the seal, not before
    assert out.seal(frames.End(1, 4)) == "partial"
    assert warnings(conn, stream.stream_id) == [
        ("extraction", "info", "decoded_as:cp949", 3, "off:10", "off:30", '["s1", "s2"]'),
        ("extraction", "degraded", "bad_line", 1, "off:20", "off:20", '["b1"]'),
        ("recovery", "degraded", "bad_line", 1, "off:40", "off:40", "[]"),
    ]
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["sealed"], row["records_ok"], row["records_failed"], row["events_emitted"]) == (
        "partial", 1, 1, 4, 1)


def test_issues_that_lost_nothing_leave_the_stream_completed(conn, root):
    out = StreamWriter(conn, running(conn, root))
    out.add(ParseIssue("long_line", "off:0", severity="info"))
    out.add(ParseIssue("dirty_hive", severity="degraded"))
    assert out.seal(frames.End(0, 0)) == "completed"
    assert [row[:3] for row in warnings(conn, 1)] == [("extraction", "info", "long_line"),
                                                      ("extraction", "degraded", "dirty_hive")]
    assert warnings(conn, 1)[1][4:6] == (None, None)


def test_a_warning_keeps_five_different_samples_and_the_higher_severity(conn, root):
    assert writer.SAMPLES == 5
    out = StreamWriter(conn, running(conn, root))
    for at, sample in enumerate(["a", "a", "b", "", "c", "d", "e", "f", "g"]):
        out.add(ParseIssue("odd", f"off:{at}", severity="degraded" if at == 2 else "info", sample=sample))
    out.seal(frames.End(0, 0))
    assert warnings(conn, 1) == [("extraction", "degraded", "odd", 9, "off:0", "off:8", '["a", "b", "c", "d", "e"]')]


def test_reasons_beyond_the_limit_are_added_up_in_one_warning_per_kind(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "REASONS_MAX", 2)
    out = StreamWriter(conn, running(conn, root))
    for at, (reason, kind, severity) in enumerate([
            ("r1", "extraction", "info"), ("r2", "recovery", "info"), ("r3", "extraction", "info"),
            ("r1", "extraction", "info"), ("r4", "extraction", "degraded"), ("r5", "recovery", "info"),
            ("r3", "extraction", "info")]):
        out.add(ParseIssue(reason, f"off:{at}", kind, severity, sample="ignored"))
    out.seal(frames.End(0, 0))
    assert warnings(conn, 1) == [
        ("extraction", "info", "r1", 2, "off:0", "off:3", '["ignored"]'),
        ("recovery", "info", "r2", 1, "off:1", "off:1", '["ignored"]'),
        ("extraction", "degraded", "other_reasons", 3, "off:2", "off:6", '["r3", "r4"]'),
        ("recovery", "info", "other_reasons", 1, "off:5", "off:5", '["r5"]'),
    ]
    assert writer.OVERFLOW == "other_reasons"


def test_as_many_reasons_as_the_limit_each_have_their_row(conn, root):
    assert writer.REASONS_MAX == 32
    out = StreamWriter(conn, running(conn, root))
    for n in range(32):
        out.add(ParseIssue(f"reason{n}", severity="info"))
    out.add(ParseIssue("reason0", severity="info"))
    out.seal(frames.End(0, 0))
    assert [row[2] for row in warnings(conn, 1)] == [f"reason{n}" for n in range(32)]
    assert warnings(conn, 1)[0][3] == 2


def test_warn_adds_to_the_row_of_the_same_stream_kind_and_reason(conn, root):
    stream_id = pending(conn, root)
    writer.warn(conn, stream_id, "archive_budget", "info", "high_ratio")
    assert warnings(conn, stream_id) == [("archive_budget", "info", "high_ratio", 1, None, None, "[]")]
    writer.warn(conn, stream_id, "extraction", "degraded", "bad_member_name", count=3, ref="m:1", sample="x")
    writer.warn(conn, stream_id, "extraction", "info", "bad_member_name", ref="m:9", sample="y")
    writer.warn(conn, stream_id, "extraction", "blocking", "bad_member_name")
    writer.warn(conn, stream_id, "extraction", "info", "bad_member_name", count=2)
    assert warnings(conn, stream_id)[1] == ("extraction", "blocking", "bad_member_name", 7, "m:1", "m:9", '["x", "y"]')
    assert count(conn, "ingest_warnings") == 2
    other = pending(conn, root, "b.log")
    writer.warn(conn, other, "extraction", "info", "bad_member_name")
    assert warnings(conn, other) == [("extraction", "info", "bad_member_name", 1, None, None, "[]")]
    assert not conn.in_transaction


def test_the_first_place_of_a_warning_is_the_first_one_that_was_given(conn, root):
    stream_id = pending(conn, root)
    writer.warn(conn, stream_id, "extraction", "info", "odd")
    writer.warn(conn, stream_id, "extraction", "info", "odd", ref="m:2")
    writer.warn(conn, stream_id, "extraction", "info", "odd", ref="m:3")
    writer.warn(conn, stream_id, "extraction", "info", "odd")
    assert warnings(conn, stream_id) == [("extraction", "info", "odd", 4, "m:2", "m:3", "[]")]


def test_the_samples_of_a_warning_row_are_different_ones(conn, root):
    stream = running(conn, root)
    for sample in ("same", "same", "other", "same"):
        writer.warn(conn, stream.stream_id, "extraction", "info", "odd", sample=sample)
    out = StreamWriter(conn, stream)
    for sample in ("other", "third"):
        out.add(ParseIssue("odd", severity="info", sample=sample))
    out.seal(frames.End(0, 0))
    assert warnings(conn, stream.stream_id) == [("extraction", "info", "odd", 6, None, None, '["same", "other", "third"]')]


def test_a_warning_row_never_holds_more_than_five_samples(conn, root):
    stream_id = pending(conn, root)
    for n in range(8):
        writer.warn(conn, stream_id, "extraction", "info", "odd", sample=f"s{n}")
    assert json.loads(warnings(conn, stream_id)[0][6]) == ["s0", "s1", "s2", "s3", "s4"]


def test_a_sample_that_is_not_plain_ascii_is_stored_as_json(conn, root):
    stream_id = pending(conn, root)
    writer.warn(conn, stream_id, "extraction", "info", "odd", sample="한글 \udc80")
    assert json.loads(warnings(conn, stream_id)[0][6]) == ["한글 \udc80"]


def test_warn_refuses_a_severity_it_does_not_know(conn, root):
    assert writer.SEVERITIES == ("info", "degraded", "blocking")
    stream_id = pending(conn, root)
    with pytest.raises(ValueError):
        writer.warn(conn, stream_id, "extraction", "fatal", "odd")
    assert count(conn, "ingest_warnings") == 0


def test_the_issues_of_a_stream_join_a_warning_the_engine_already_wrote(conn, root):
    stream = running(conn, root)
    writer.warn(conn, stream.stream_id, "extraction", "info", "raw_only", ref="first")
    out = StreamWriter(conn, stream)
    out.add(ParseIssue("raw_only", "off:5", severity="info", sample="s"))
    out.seal(frames.End(0, 0))
    assert warnings(conn, stream.stream_id) == [("extraction", "info", "raw_only", 2, "first", "off:5", '["s"]')]


# --- removal -------------------------------------------------------------------------------------

def filled(conn, root, name: str, records: int, data: bytes | None = None) -> tuple[writer.Stream, StreamWriter]:
    stream = running(conn, root, name, data if data is not None else name.encode())
    out = StreamWriter(conn, stream)
    for at in range(records):
        out.add(rec(at, f"{name.split('.')[0]}word{at}"))
    return stream, out


def test_clearing_removes_the_rows_of_one_unsealed_stream_in_batches(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 2)
    sealed, out = filled(conn, root, "s.log", 3)
    out.seal(frames.End(3, 0))
    gone, _ = filled(conn, root, "g.log", 5)
    kept, _ = filled(conn, root, "k.log", 4)
    assert (count(conn, "events"), count(conn, "records_raw")) == (3 + 4 + 4, 11)

    commits = []
    conn.set_trace_callback(lambda sql: commits.append(sql) if sql == "COMMIT" else None)
    assert writer.clear(conn, gone.stream_id) == 4
    conn.set_trace_callback(None)
    assert len(commits) == 3  # 2, 2 and the empty rest

    assert count(conn, "events", f"stream_id = {gone.stream_id}") == 0
    assert (count(conn, "events", f"stream_id = {sealed.stream_id}"),
            count(conn, "events", f"stream_id = {kept.stream_id}")) == (3, 4)
    assert (count(conn, "records_raw"), count(conn, "raw_fts")) == (7, 7)
    assert (matches(conn, "gword0"), len(matches(conn, "sword0")), len(matches(conn, "kword3"))) == ([], 1, 1)
    assert count(conn, "events e", "not exists (select 1 from records_raw r where r.raw_id = e.raw_id)") == 0
    assert count(conn, "log_units") == 1
    assert ledger(conn, gone.stream_id)["state"] == "running"  # clearing changes no state
    assert writer.clear(conn, gone.stream_id) == 0


def test_clearing_takes_a_unit_only_this_stream_had_made(conn, root):
    lone, out = filled(conn, root, "l.log", 2)
    with connect.immediate(conn):
        out._write()  # a batch, without waiting for 5,000 records
    assert count(conn, "log_units") == 1
    writer.clear(conn, lone.stream_id)
    assert (count(conn, "log_units"), count(conn, "events")) == (0, 0)


def test_clearing_keeps_a_unit_another_unsealed_stream_writes_to(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 2)
    first, _ = filled(conn, root, "a.log", 2)
    second, _ = filled(conn, root, "b.log", 2)
    writer.clear(conn, first.stream_id)
    assert (count(conn, "log_units"), count(conn, "events")) == (1, 2)
    writer.clear(conn, second.stream_id)
    assert (count(conn, "log_units"), count(conn, "events")) == (0, 0)


def test_clearing_keeps_a_unit_that_has_a_stream_but_no_events(conn, root):
    empty = running(conn, root, "e.log", b"")
    StreamWriter(conn, empty).seal(frames.End(0, 0))
    other, _ = filled(conn, root, "o.log", 0)
    writer.clear(conn, other.stream_id)
    assert conn.execute("select event_count from log_units").fetchall() == [(0,)]


def test_a_record_shared_by_two_events_goes_with_the_last_of_them(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 1)
    stream, _ = filled(conn, root, "a.log", 1)
    monkeypatch.setattr(writer, "BATCH", 5000)
    unit = one(conn, "select unit_id from log_units")[0]
    with connect.immediate(conn):  # what a record with two time fields will be (Phase B)
        conn.execute(writer._INSERT_EVENT, (ids.event_uid(stream.stream_uid, "off:0", "modified"), stream.stream_id,
                                            unit, 1, "off:0", "modified", "text", "other"))
    monkeypatch.setattr(writer, "BATCH", 1)
    assert writer.clear(conn, stream.stream_id) == 2
    assert (count(conn, "events"), count(conn, "records_raw"), count(conn, "raw_fts")) == (0, 0, 0)
    assert matches(conn, "aword0") == []


def test_the_rows_of_a_sealed_stream_cannot_be_cleared(conn, root):
    stream, out = filled(conn, root, "a.log", 2)
    out.seal(frames.End(2, 0))
    with pytest.raises(sqlite3.IntegrityError, match="E_IMMUTABLE"):
        writer.clear(conn, stream.stream_id)
    assert not conn.in_transaction
    assert (count(conn, "events"), count(conn, "records_raw"), len(matches(conn, "aword1"))) == (2, 2, 1)


def test_retrying_removes_the_rows_and_counts_the_attempt(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 2)
    stream, _ = filled(conn, root, "a.log", 3)
    assert count(conn, "events") == 2
    again = writer.retry(conn, stream)
    assert again == writer.Stream(stream.stream_id, stream.stream_uid, stream.lineage, "original", "text", 2)
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["attempts"], row["sealed"]) == ("running", 2, 0)
    assert (count(conn, "events"), count(conn, "records_raw"), count(conn, "raw_fts")) == (0, 0, 0)

    out = StreamWriter(conn, again)  # the second attempt writes the same events
    for at in range(3):
        out.add(rec(at))
    out.seal(frames.End(3, 0))
    assert [row[0] for row in conn.execute("select event_uid from events order by event_id")] == [
        ids.event_uid(stream.stream_uid, f"off:{at}", "-") for at in range(3)]


def test_only_a_running_stream_is_retried(conn, root):
    stream, out = filled(conn, root, "a.log", 0)
    out.seal(frames.End(0, 0))
    with pytest.raises(CaseStrataError) as excinfo:
        writer.retry(conn, stream)
    assert invalid(excinfo) == {"stream_id": stream.stream_id}
    assert ledger(conn, stream.stream_id)["attempts"] == 1
    assert not conn.in_transaction


@pytest.mark.parametrize("state, kind", [("failed", "poison"), ("blocked", "blocked"), ("cancelled", None)])
def test_abandoning_removes_the_rows_and_says_why(conn, root, monkeypatch, state, kind):
    monkeypatch.setattr(writer, "BATCH", 2)
    stream, out = filled(conn, root, "a.log", 3)
    out.add(ParseIssue("bad_line", "off:1", lost=1))
    writer.abandon(conn, stream.stream_id, state, "the_reason")
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["state_reason"], row["sealed"]) == (state, "the_reason", 0)
    assert STAMP_RE.fullmatch(row["finished_at"])
    assert (row["records_ok"], row["records_failed"], row["events_emitted"]) == (0, 0, 0)
    assert (count(conn, "events"), count(conn, "records_raw"), count(conn, "raw_fts"), count(conn, "log_units")) == (
        0, 0, 0, 0)
    expected = [(kind, "blocking", "the_reason", 1, None, None, "[]")] if kind else []
    assert warnings(conn, stream.stream_id) == expected  # the issues of the lost attempt are not kept
    assert generation(conn) == "0"
    assert not conn.in_transaction


def test_the_warning_of_an_abandoned_stream_can_be_of_another_kind_and_severity(conn, root):
    stream = running(conn, root)
    writer.abandon(conn, stream.stream_id, "blocked", "source_changed", kind="source_changed", severity="degraded")
    assert warnings(conn, stream.stream_id) == [("source_changed", "degraded", "source_changed", 1, None, None, "[]")]


def test_how_an_unfinished_stream_ends(conn, root):
    assert writer.ABANDON_STATES == ("failed", "cancelled", "blocked")
    stream, _ = filled(conn, root, "a.log", 1)
    for state in ("completed", "partial", "pending", "unsupported"):
        with pytest.raises(ValueError):
            writer.abandon(conn, stream.stream_id, state, "x")
    assert ledger(conn, stream.stream_id)["state"] == "running"


@pytest.mark.parametrize("how", ["pending", "sealed", "failed"])
def test_only_a_running_stream_is_abandoned(conn, root, how):
    stream_id = pending(conn, root)
    if how != "pending":
        out = StreamWriter(conn, started(conn, stream_id))
        out.seal(frames.End(0, 0)) if how == "sealed" else writer.abandon(conn, stream_id, "failed", "first")
    before = ledger(conn, stream_id)
    with pytest.raises(CaseStrataError) as excinfo:
        writer.abandon(conn, stream_id, "failed", "second")
    assert invalid(excinfo) == {"stream_id": stream_id}
    assert ledger(conn, stream_id) == before
    assert count(conn, "ingest_warnings", "reason = 'second'") == 0
    assert not conn.in_transaction


def test_a_sealed_stream_with_rows_is_refused_before_a_row_is_touched(conn, root):
    stream, out = filled(conn, root, "a.log", 2)
    out.seal(frames.End(2, 0))
    before = ledger(conn, stream.stream_id)
    for call in (lambda: writer.abandon(conn, stream.stream_id, "failed", "late"), lambda: writer.retry(conn, stream)):
        with pytest.raises(CaseStrataError) as excinfo:
            call()
        assert invalid(excinfo) == {"stream_id": stream.stream_id}
    assert ledger(conn, stream.stream_id) == before
    assert (count(conn, "events"), count(conn, "ingest_warnings")) == (2, 0)


def test_a_stream_that_does_not_exist_is_neither_abandoned_nor_retried(conn, root):
    ghost = writer.Stream(77, bytes(32), "root:kape/ghost", "original", "text", 1)
    for call in (lambda: writer.abandon(conn, 77, "failed", "x"), lambda: writer.retry(conn, ghost)):
        with pytest.raises(CaseStrataError) as excinfo:
            call()
        assert invalid(excinfo) == {"stream_id": 77}


def test_abandoning_with_a_severity_that_does_not_exist_touches_nothing(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 1)
    stream, _ = filled(conn, root, "a.log", 2)
    with pytest.raises(ValueError):
        writer.abandon(conn, stream.stream_id, "failed", "x", severity="fatal")
    assert (ledger(conn, stream.stream_id)["state"], count(conn, "events")) == ("running", 2)


def test_an_engine_that_starts_removes_what_a_dead_one_left(conn, case, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 2)
    sealed, out = filled(conn, root, "s.log", 2)
    out.seal(frames.End(2, 0))
    waiting = pending(conn, root, "p.log")
    first, _ = filled(conn, root, "a.log", 5)
    second, _ = filled(conn, root, "b.log", 3)
    second = writer.retry(conn, second)
    out = StreamWriter(conn, second)
    out.add(rec(0))
    out.add(rec(1))
    conn.close()  # the engine dies here

    with closing(connect.open_evidence(case, "engine")) as fresh:
        assert count(fresh, "events") == 2 + 4 + 2
        assert writer.cleanup_unsealed(fresh) == [(first.stream_id, 1), (second.stream_id, 2)]
        assert count(fresh, "events") == 2 == count(fresh, "records_raw") == count(fresh, "raw_fts")
        assert [ledger(fresh, n)["state"] for n in (sealed.stream_id, waiting, first.stream_id, second.stream_id)] == [
            "completed", "pending", "running", "running"]
        assert ledger(fresh, first.stream_id)["attempts"] == 1
        assert writer.cleanup_unsealed(fresh) == [(first.stream_id, 1), (second.stream_id, 2)]

        again = writer.open_stream(fresh, first.stream_id, source(b"a.log"), parser="text", parser_version="1",
                                   fidelity="raw_only", artifact="text")
        assert (again.attempts, again.stream_uid) == (2, first.stream_uid)
        writer.abandon(fresh, second.stream_id, "failed", "engine_interrupted")
        assert writer.cleanup_unsealed(fresh) == [(first.stream_id, 2)]


def test_nothing_running_means_nothing_to_remove(conn, root):
    pending(conn, root)
    assert writer.cleanup_unsealed(conn) == []


def test_deaths_of_the_engine_on_a_stream_are_counted_as_its_warning(conn, root):
    assert writer.INTERRUPTED == "engine_interrupted"
    stream = running(conn, root)
    other = running(conn, root, "b.log")
    StreamWriter(conn, other).add(rec(0))
    writer.warn(conn, other.stream_id, "extraction", "info", "engine_interrupted", count=7)  # a name is not the count
    named = ("extraction", "info", "engine_interrupted", 7, None, None, "[]")
    assert [writer.interrupted(conn, stream.stream_id, 4) for _ in range(3)] == [False, False, False]
    assert writer.interrupted(conn, other.stream_id, 2) is False  # each stream has its own count
    assert warnings(conn, stream.stream_id) == [("poison", "info", "engine_interrupted", 3, None, None, "[]")]
    assert warnings(conn, other.stream_id) == [named, ("poison", "info", "engine_interrupted", 1, None, None, "[]")]
    assert ledger(conn, stream.stream_id)["state"] == "running" and not conn.in_transaction
    # the stream is parsed after all: the count stays, as what happened to it
    StreamWriter(conn, stream).seal(frames.End(0, 0))
    assert warnings(conn, stream.stream_id) == [("poison", "info", "engine_interrupted", 3, None, None, "[]")]
    # the other one reaches the limit and is given up: the same row, now with what it means for the stream
    assert writer.interrupted(conn, other.stream_id, 2) is True
    row = ledger(conn, other.stream_id)
    assert (row["state"], row["state_reason"], row["sealed"]) == ("failed", "engine_interrupted", 0)
    assert warnings(conn, other.stream_id) == [named, ("poison", "blocking", "engine_interrupted", 2, None, None, "[]")]
    assert not conn.in_transaction


def test_a_stream_is_given_up_at_the_first_death_when_one_is_the_limit(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 1)
    stream = running(conn, root)
    out = StreamWriter(conn, stream)
    out.add(rec(0))
    out.add(rec(1))
    assert count(conn, "events") >= 1
    assert writer.interrupted(conn, stream.stream_id, 1) is True
    assert count(conn, "events") == 0  # the rows of the attempt went with it
    assert warnings(conn, stream.stream_id) == [("poison", "blocking", "engine_interrupted", 1, None, None, "[]")]
    with pytest.raises(ValueError):
        writer.interrupted(conn, running(conn, root, "b.log").stream_id, 0)
    assert count(conn, "ingest_warnings") == 1


@pytest.mark.parametrize("state", ["pending", "completed", "cancelled", "missing"])
def test_only_a_running_stream_is_one_the_engine_died_on(conn, root, state):
    stream_id = pending(conn, root)
    if state == "completed":
        StreamWriter(conn, started(conn, stream_id)).seal(frames.End(0, 0))
    elif state == "cancelled":
        started(conn, stream_id)
        writer.abandon(conn, stream_id, "cancelled", "job_cancelled")
    elif state == "missing":
        stream_id = 999
    with pytest.raises(CaseStrataError) as excinfo:
        writer.interrupted(conn, stream_id, 5)
    assert invalid(excinfo) == {"stream_id": stream_id}
    assert count(conn, "ingest_warnings") == 0


# --- the same content in two places ----------------------------------------------------------------

def sealed(conn, root, name: str, data: bytes = CONTENT, records: int = 2, lost: int = 0, **options) -> writer.Stream:
    stream = started(conn, pending(conn, root, name), data, **options)
    out = StreamWriter(conn, stream)
    for at in range(records):
        out.add(rec(at))
    if lost:
        out.add(ParseIssue("bad_line", lost=lost))
    out.seal(frames.End(records, lost))
    return stream


def twin(conn, data: bytes = CONTENT, parser="text", parser_version="1", origin="original"):
    return writer.find_twin(conn, hashlib.sha256(data).digest(), parser=parser, parser_version=parser_version,
                            origin=origin)


def test_the_twin_of_a_content_is_the_first_sealed_stream_that_parsed_it(conn, root):
    assert twin(conn) is None
    first = sealed(conn, root, "a.log")
    sealed(conn, root, "other.log", b"other")
    assert twin(conn) == first.stream_id
    assert twin(conn, b"other") == first.stream_id + 1
    assert twin(conn, b"nowhere") is None
    assert twin(conn, parser="csv") is None            # another parser reads other records out of it
    assert twin(conn, parser_version="2") is None
    assert twin(conn, origin="tool_output") is None    # and another origin is counted apart
    second = pending(conn, root, "copy.log")
    writer.close_duplicate(conn, second, source(), first.stream_id)
    assert twin(conn) == first.stream_id               # not the copy: it has no events of its own
    sealed(conn, root, "parsed all the same.log")      # the engine does not do this; the answer does not depend on it
    assert twin(conn) == first.stream_id


def test_a_duplicate_is_nobodys_twin_even_when_it_was_found_first(conn, root):
    copy = pending(conn, root, "found first.log")
    first = sealed(conn, root, "a.log")
    writer.close_duplicate(conn, copy, source(), first.stream_id)
    assert copy < first.stream_id
    assert twin(conn) == first.stream_id  # the one that holds the events


def test_a_stream_that_is_not_sealed_is_nobodys_twin(conn, root):
    stream = running(conn, root)
    assert twin(conn) is None
    StreamWriter(conn, stream).seal(frames.End(0, 0))
    assert twin(conn) == stream.stream_id


def test_a_duplicate_is_sealed_with_its_own_identity_and_no_events(conn, root):
    first = sealed(conn, root, "a.log", records=2)
    stream_id = pending(conn, root, "sub/copy of a.log", size=999)
    before = (count(conn, "events"), count(conn, "unit_streams"), generation(conn))
    assert writer.close_duplicate(conn, stream_id, source(), first.stream_id) == "completed"
    row = ledger(conn, stream_id)
    digest = hashlib.sha256(CONTENT).digest()
    assert (row["state"], row["sealed"], row["duplicate_of"]) == ("completed", 1, first.stream_id)
    assert (row["sha256"], row["byte_size"]) == (digest, len(CONTENT))
    assert row["stream_uid"] == ids.stream_uid("case-0001", "root:kape/sub/copy of a.log", digest) != first.stream_uid
    assert (row["parser"], row["parser_version"], row["fidelity"], row["artifact_guess"], row["origin"]) == (
        "text", "1", "raw_only", "text", "original")
    assert (row["attempts"], row["records_ok"], row["events_emitted"]) == (0, 0, 0)
    assert STAMP_RE.fullmatch(row["finished_at"])
    assert (count(conn, "events"), count(conn, "unit_streams")) == before[:2]
    assert generation(conn) == str(int(before[2]) + 1)
    assert not conn.in_transaction


def test_a_duplicate_ends_as_its_twin_did(conn, root):
    first = sealed(conn, root, "a.log", lost=1, origin="tool_output")
    stream_id = pending(conn, root, "copy.log")
    assert writer.close_duplicate(conn, stream_id, source(), first.stream_id) == "partial"
    row = ledger(conn, stream_id)
    assert (row["state"], row["sealed"], row["origin"]) == ("partial", 1, "tool_output")


@pytest.mark.parametrize("why", ["other content", "not sealed", "itself a duplicate", "missing", "other origin"])
def test_a_duplicate_needs_a_twin_that_holds_the_events_of_the_same_content(conn, case, root, tmp_path, why):
    first = sealed(conn, root, "a.log")
    stream_id, data, twin_id = pending(conn, root, "copy.log"), CONTENT, first.stream_id
    if why == "other content":
        data = b"something else"
    elif why == "not sealed":
        twin_id = running(conn, root, "b.log").stream_id
    elif why == "itself a duplicate":
        twin_id = pending(conn, root, "c.log")
        writer.close_duplicate(conn, twin_id, source(), first.stream_id)
    elif why == "missing":
        twin_id = 999
    else:
        stream_id = pending(conn, register(conn, case, tmp_path, "siem", "query_export"), "copy.log")
    before = (ledger(conn, stream_id), generation(conn))
    with pytest.raises(CaseStrataError) as excinfo:
        writer.close_duplicate(conn, stream_id, source(data), twin_id)
    assert invalid(excinfo) == {"stream_id": stream_id, "twin": twin_id}
    assert (ledger(conn, stream_id), generation(conn)) == before
    assert not conn.in_transaction


def test_a_query_export_is_the_duplicate_of_a_query_export(conn, case, tmp_path):
    export = register(conn, case, tmp_path, "siem", "query_export")
    first = sealed(conn, export, "a.json")
    assert twin(conn, origin="query_export") == first.stream_id
    assert twin(conn) is None
    stream_id = pending(conn, export, "b.json")
    writer.close_duplicate(conn, stream_id, source(), first.stream_id)
    assert (ledger(conn, stream_id)["origin"], ledger(conn, stream_id)["duplicate_of"]) == ("query_export", first.stream_id)


@pytest.mark.parametrize("left", ["running", "cancelled"])
def test_a_stream_that_was_begun_before_is_a_duplicate_when_its_content_was_sealed_meanwhile(conn, root, left):
    stream = running(conn, root, "b.log")  # begun, and then its engine died or its job was cancelled
    if left == "cancelled":
        writer.abandon(conn, stream.stream_id, "cancelled", "job_cancelled")
        conn.execute("update streams set finished_at = 'then' where stream_id = ?", (stream.stream_id,))
    first = sealed(conn, root, "a.log")
    assert writer.close_duplicate(conn, stream.stream_id, source(), first.stream_id) == "completed"
    row = ledger(conn, stream.stream_id)
    assert (row["state"], row["state_reason"], row["sealed"], row["duplicate_of"]) == (
        "completed", None, 1, first.stream_id)
    assert (row["stream_uid"], row["attempts"]) == (stream.stream_uid, 1)  # who it is and how often it was begun stay
    assert STAMP_RE.fullmatch(row["finished_at"])
    assert count(conn, "events", f"stream_id = {stream.stream_id}") == 0


@pytest.mark.parametrize("left", ["running", "cancelled"])
def test_a_stream_that_was_begun_as_other_content_is_not_a_duplicate(conn, root, left):
    stream = running(conn, root, "b.log", b"what it was then")
    if left == "cancelled":
        writer.abandon(conn, stream.stream_id, "cancelled", "job_cancelled")
    first = sealed(conn, root, "a.log")
    before = (ledger(conn, stream.stream_id), generation(conn))
    with pytest.raises(Rejected) as excinfo:
        writer.close_duplicate(conn, stream.stream_id, source(), first.stream_id)
    assert excinfo.value.reason == "source_changed"
    assert (ledger(conn, stream.stream_id), generation(conn)) == before
    assert not conn.in_transaction


def test_a_stream_that_still_has_rows_is_not_closed_as_a_duplicate(conn, root, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 1)
    first = sealed(conn, root, "a.log")
    stream = running(conn, root, "b.log")
    out = StreamWriter(conn, stream)
    out.add(rec(0))
    out.add(rec(1))
    assert count(conn, "events", f"stream_id = {stream.stream_id}") >= 1  # a batch of the attempt is in
    before = (ledger(conn, stream.stream_id), generation(conn))
    with pytest.raises(CaseStrataError) as excinfo:  # sealing it would show those rows
        writer.close_duplicate(conn, stream.stream_id, source(), first.stream_id)
    assert invalid(excinfo) == {"stream_id": stream.stream_id, "rows": True}
    assert (ledger(conn, stream.stream_id), generation(conn)) == before
    writer.clear(conn, stream.stream_id)
    assert writer.close_duplicate(conn, stream.stream_id, source(), first.stream_id) == "completed"


@pytest.mark.parametrize("ended", ["completed", "failed", "unsupported"])
def test_a_stream_that_has_ended_is_not_closed_as_a_duplicate(conn, root, ended):
    first = sealed(conn, root, "a.log")
    if ended == "completed":
        stream_id = sealed(conn, root, "b.log", b"other").stream_id
    elif ended == "failed":
        stream_id = running(conn, root, "b.log").stream_id
        writer.abandon(conn, stream_id, "failed", "parser_error")
    else:
        stream_id = pending(conn, root, "b.log")
        writer.close_unread(conn, stream_id, "unsupported", source=source())
    before = ledger(conn, stream_id)
    with pytest.raises(CaseStrataError) as excinfo:
        writer.close_duplicate(conn, stream_id, source(), first.stream_id)
    assert invalid(excinfo) == {"stream_id": stream_id, "state": ended}
    assert ledger(conn, stream_id) == before


# --- normalized records (Phase B) -----------------------------------------------------------------

from frames_norm import EVTX_TIME, nrec  # noqa: E402  (tests/frames_norm.py)


def test_a_normalized_record_makes_an_event_per_time_with_its_columns(conn, root):
    stream = started(conn, pending(conn, root, "Security.evtx"), artifact="evtx")
    out = StreamWriter(conn, stream)
    out.add(nrec(0, host="ws01", times=(EVTX_TIME, frames.EventTime("created", "created", 5, None, 0, "5",
                                                                   "utc_by_format", "exact"))))
    out.add(nrec(1, host="ws01", columns={"event_code": "4625", "outcome": "failure", "logon_type": 3}))
    out.add(nrec(2, host=None, channel="System", columns={"event_code": "7045"},
                 issues=(("normalization", "no_mapping:7045"), ("timelining", "bad_time:x"))))
    assert out.seal(frames.End(3, 0)) == "completed"
    rows = conn.execute("select record_ref, ts_field, ts_us, tz_basis, host_id, artifact, lane, event_code, outcome, "
                        "logon_type, attrs, summary from events order by event_id").fetchall()
    host = one(conn, "select host_id from hosts where name = 'ws01'")[0]
    assert rows[0] == ("off:0", EVTX_TIME.ts_field, EVTX_TIME.ts_us, "utc_by_format", host, "evtx", "auth", "4624",
                       "success", None, '{"record_id": 7}', "로그온")
    assert rows[1][:3] == ("off:0", "created", 5)
    assert rows[2][7:10] == ("4625", "failure", 3)
    assert rows[3][4] is None and rows[3][7] == "7045"
    uid = one(conn, "select event_uid from events where record_ref = 'off:0' and ts_field = 'created'")[0]
    assert uid == ids.event_uid(stream.stream_uid, "off:0", "created")
    assert count(conn, "records_raw") == 3 and count(conn, "raw_fts") == 3
    led = ledger(conn, stream.stream_id)
    assert (led["records_ok"], led["events_emitted"], led["host_id"], led["host_basis"]) == (3, 4, host, "records")
    units = conn.execute("select host_id, artifact, channel, scope, coverage_basis, first_us, last_us, event_count "
                         "from log_units where artifact = 'evtx' order by unit_id").fetchall()
    assert units == [(host, "evtx", "Security", "live", "observed", 5, EVTX_TIME.ts_us, 3),
                     (0, "evtx", "System", "live", "observed", EVTX_TIME.ts_us, EVTX_TIME.ts_us, 1)]
    assert count(conn, "unit_streams", f"stream_id = {stream.stream_id}") == 2
    assert [w[:4] for w in warnings(conn, stream.stream_id)] == [
        ("normalization", "info", "no_mapping:7045", 1), ("timelining", "degraded", "bad_time:x", 1)]


def test_a_stream_of_records_from_two_hosts_has_no_host_of_its_own(conn, root):
    stream = started(conn, pending(conn, root, "Security.evtx"), artifact="evtx")
    out = StreamWriter(conn, stream)
    out.add(nrec(0, host="ws01"))
    out.add(nrec(1, host="ws02"))
    out.seal(frames.End(2, 0))
    assert ledger(conn, stream.stream_id)["host_id"] == 0
    assert count(conn, "hosts", "name in ('ws01', 'ws02')") == 2


def test_units_and_hosts_of_a_batch_that_was_rolled_back_are_made_again(conn, root, monkeypatch):
    stream = started(conn, pending(conn, root, "Security.evtx"), artifact="evtx")
    out = StreamWriter(conn, stream)
    monkeypatch.setattr(writer, "BATCH", 1)
    real = out._write
    calls = []

    def failing():
        calls.append(1)
        result = real()
        if len(calls) == 1:
            raise sqlite3.OperationalError("disk I/O error")
        return result
    monkeypatch.setattr(out, "_write", failing)
    with pytest.raises(sqlite3.OperationalError):
        out.add(nrec(0, host="ws09"))
    assert count(conn, "hosts", "name = 'ws09'") == 0 and count(conn, "log_units", "artifact = 'evtx'") == 0
    monkeypatch.setattr(writer, "BATCH", 5000)
    out.seal(frames.End(1, 0))
    assert count(conn, "events", f"stream_id = {stream.stream_id}") == 1
    assert one(conn, "select event_count from log_units where artifact = 'evtx'")[0] == 1


@pytest.mark.parametrize(("changes", "what"), [
    ({"artifact": "text"}, "artifact"),
    ({"lane": "sideways"}, "lane"),
    ({"columns": {"nothing": 1}}, "column"),
    ({"columns": {"logon_type": "3"}}, "wrong type"),
    ({"columns": {"src_ip": 5}}, "wrong type"),
    ({"columns": {"outcome": "maybe"}}, "outcome"),
    ({"attrs": {"src_ip": "1.2.3.4"}}, "attribute"),
    ({"attrs": {"made_up": 1}}, "attribute"),
    ({"times": (frames.EventTime("t", "event", 1, None, 0, "1", "external_tool", "assumed"),)}, "external_tool"),
])
def test_a_normalized_form_that_cannot_be_this_streams_is_rejected(conn, root, changes, what):
    stream = started(conn, pending(conn, root, "Security.evtx"), artifact="evtx")
    with pytest.raises(Rejected) as caught:
        StreamWriter(conn, stream).add(nrec(0, **changes))
    assert caught.value.reason == writer.NOT_NORMAL and what in str(caught.value)


def test_a_derived_stream_takes_only_the_bases_a_derived_source_can_have(conn, case, tmp_path):
    exports = register(conn, case, tmp_path, "siem", source_class="query_export")
    stream = started(conn, pending(conn, exports, "export.jsonl"), artifact="evtx")
    out = StreamWriter(conn, stream)
    with pytest.raises(Rejected):
        out.add(nrec(0))  # utc_by_format: exact, from a derived stream
    out.add(nrec(1, times=(frames.EventTime("t", "event", 1, None, 0, "1", "external_tool", "assumed"),)))
    out.seal(frames.End(1, 0))
    assert one(conn, "select scope, coverage_basis from log_units where artifact = 'evtx'") == ("export", "none")


def test_raw_records_are_deflated_with_one_dictionary_per_stream_and_read_back_whole(conn, root, case, monkeypatch):
    # what a log of one kind repeats (keys, values) is in the dictionary: the records shrink, and come
    # back byte for byte through the one module that unpacks them. A stream's first batch makes its
    # dictionary, the later batches use it; a copy of a stream makes no second row
    from casestrata.core.ingest import writer
    from casestrata.core.store import rawstore
    monkeypatch.setattr(writer, "BATCH", 100)

    def lines(name: bytes) -> list[bytes]:
        return [(b'{"eventVersion": "1.08", "eventSource": "s3.amazonaws.com", "eventName": "%s", '
                 b'"awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.%d", "userAgent": "aws-cli/2", '
                 b'"requestParameters": {"bucketName": "logs", "key": "f%d"}}\n' % (name, i % 250, i))
                for i in range(300)]
    kept = {"a.json": lines(b"GetObject"), "b.json": lines(b"PutObject"), "c.json": lines(b"GetObject")}
    for name, records in kept.items():
        stream = started(conn, pending(conn, root, name), artifact="cloudtrail")
        out = StreamWriter(conn, stream)
        for i, line in enumerate(records):
            out.add(RawRecord(f"off:{i}", {"text": line.decode()}, line))
        assert out.seal(frames.End(len(records), 0)) == "completed"
    assert count(conn, "codec_dicts") == 2   # a and b; c is a's bytes again
    rows = conn.execute("select raw_id, codec, dict_id, length(payload) from records_raw order by raw_id").fetchall()
    assert [{(codec, d) for _, codec, d, _ in rows[k:k + 300]} for k in (0, 300, 600)] == [{(2, 1)}, {(2, 2)}, {(2, 1)}]
    every = [line for records in kept.values() for line in records]
    assert sum(r[3] for r in rows) < 0.35 * sum(map(len, every))
    assert [rawstore.payload(conn, r[0]) for r in rows] == every


def test_without_zstandard_the_records_are_deflated_and_read_back(conn, root, case, monkeypatch):
    # zstandard is a required dependency; a writer that cannot import it still compresses (zlib, codec 1)
    from casestrata.core.ingest import writer
    from casestrata.core.store import rawstore
    monkeypatch.setattr(writer, "zstandard", None)
    lines = [b'{"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "key": "f%d"}\n' % i for i in range(300)]
    stream = started(conn, pending(conn, root, "a.json"), artifact="cloudtrail")
    out = StreamWriter(conn, stream)
    for i, line in enumerate(lines):
        out.add(RawRecord(f"off:{i}", {"text": line.decode()}, line))
    assert out.seal(frames.End(len(lines), 0)) == "completed"
    rows = conn.execute("select raw_id, codec, dict_id from records_raw order by raw_id").fetchall()
    assert {(codec, d) for _, codec, d in rows} == {(1, 1)}
    assert one(conn, "select codec from codec_dicts") == (1,)
    assert [rawstore.payload(conn, r[0]) for r in rows] == lines


def test_a_dictionary_cannot_be_changed_once_written(conn):
    # the compressed raw records unpack with it alone: changed, a sealed record could not be read
    conn.execute("insert into codec_dicts (codec, artifact, sha256, dict, created_at) values (2, 'x', zeroblob(32), x'00', 't')")
    with pytest.raises(sqlite3.DatabaseError, match="E_IMMUTABLE"):
        conn.execute("update codec_dicts set dict = x'01'")



def test_a_dictionary_that_begins_like_a_trained_zstd_one_still_reads_back():
    # a stream's dictionary is the tail of its records, so its first bytes are whatever a record holds
    # there, the zstd dictionary magic too: both sides must take it as raw content
    from casestrata.core.ingest import writer
    from casestrata.core.store import rawstore
    book = (7, bytes.fromhex("37a430ec") + b'{"eventName": "GetObject", "key": "a"}' * 20)
    raw = b'{"eventName": "GetObject", "key": "b"}'
    codec, dict_id, out = writer.packer(book)(raw)
    assert (codec, dict_id) == (2, 7)
    assert rawstore.decode(codec, out, book[1]) == raw
