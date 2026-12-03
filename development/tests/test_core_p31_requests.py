"""Patch 3-1, the collection requests on a case of size (``expect.collection_requests``).

    every reference and every file of a line was looked up in a list of all that line had so far: a host
      with twenty thousand files that were not read froze the screen (and the lists themselves had no end)
    a stretch of time was put to the first line of its key it met, one line after another: stretches that
      meet only through a third stayed two lines, and thousands of them were compared pair by pair
    the reasons of every ``unverifiable`` expectation were asked for again, one statement each
    the copy log of a collection tool was compared with every stream of the case, sealed or not

    a line lists twenty references and twenty files at most, and says how many there are
    the stretches of a key are put in order and joined in one pass
    the latest result of every expectation comes with its reasons, in one statement
"""
from __future__ import annotations

import json
import time
from contextlib import closing

import pytest

from casestrata.core import connect, expect, frames, ids
from casestrata.core.accessor import discover
from casestrata.core.ingest import writer
from query_case import SECOND, T0, Case, reader, rec

HOUR = 3600 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("a", at=T0)])
    yield made
    made.close()


def unverifiable(case, reasons_of: dict[str, list[dict]]) -> None:
    """Expectations whose latest result is ``unverifiable`` for the reasons given, as a check leaves them."""
    with closing(connect.open_analysis(case.dir, "viewer")) as conn, connect.immediate(conn):
        conn.execute("INSERT INTO inv_hypotheses (hypothesis_uid, title, statement, status, origin, created_at, "
                     "updated_at) VALUES ('hyp1', 't', 's', 'open', 'ai', 'now', 'now')")
        for uid, reasons in reasons_of.items():
            expectation = conn.execute(
                "INSERT INTO inv_expectations (expectation_uid, hypothesis_id, description, polarity, template_id, "
                "params_json, predicate_json, origin, created_at) VALUES (?, 1, 'd', 'expect_absent', NULL, '{}', "
                "'{\"hosts\": [\"ws01\"]}', 'ai', 'now')", (uid,)).lastrowid
            conn.execute(
                "INSERT INTO inv_expectation_runs (expectation_id, result, reasons_json, hits_total, scan_complete, "
                "coverage_basis, coverage_json, policy_hash, policy_origin, generation, checked_at) "
                "VALUES (?, 'unverifiable', ?, 0, 1, 'observed', '{}', x'00', 'builtin', 1, 'now')",
                (expectation, json.dumps(reasons)))


def lost(case, count: int) -> list:
    """``count`` files of the root that were opened and not read to an end, as the ledger keeps them."""
    made = discover.record(case.conn, case.root, [
        discover.StreamEntry(ids.canonical_lineage(case.root.label, f"lost/f{n:05}.evtx"), "x", 1) for n in range(count)])
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE streams SET state = 'failed', state_reason = 'worker_died', stream_uid = randomblob(32) "
                          "WHERE stream_id >= ?", (made[0].stream_id,))
    return made


def gap(low: int | None, high: int | None, **more) -> dict:
    return {"code": "log_gap", "host": "ws01", "artifact": "evtx", "channel": "Application", "from_us": low,
            "to_us": high, **more}


def requests(case, code: str):
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        found = expect.collection_requests(ev, an)
    return [line for line in found.items if line.code == code]


# --- the reasons come with the latest results ----------------------------------------------------------

def test_the_reasons_of_every_unverifiable_expectation_come_in_one_statement(case):
    unverifiable(case, {f"exp{n}": [gap(T0 + n * HOUR, T0 + n * HOUR + SECOND)] for n in range(12)})
    asked: list[str] = []
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        an.set_trace_callback(asked.append)
        found = expect.collection_requests(ev, an)
        an.set_trace_callback(None)
    assert len([line for line in found.items if line.code == "log_gap"]) == 12
    assert len([sql for sql in asked if "inv_expectation_runs" in sql]) == 1, asked     # it was one and twelve more


# --- stretches of one key are joined in one pass -------------------------------------------------------

def test_stretches_that_meet_only_through_a_third_are_one_line(case):
    """[0, 1h] and [5h, 6h] do not meet, and [1h, 5h] meets both: as it was the third went to the first
    line and the second stayed a line of its own, inside the first."""
    unverifiable(case, {"first": [gap(T0, T0 + HOUR)], "second": [gap(T0 + 5 * HOUR, T0 + 6 * HOUR)],
                        "third": [gap(T0 + HOUR, T0 + 5 * HOUR)]})
    (line,) = requests(case, "log_gap")
    assert (line.from_us, line.to_us) == (T0, T0 + 6 * HOUR)
    assert line.expectations == ("first", "second", "third") and line.hypotheses == ("hyp1",)


def test_lines_come_in_the_order_their_first_stretch_came_and_an_open_end_stays_open(case):
    unverifiable(case, {"late": [gap(T0 + 9 * HOUR, T0 + 10 * HOUR)], "early": [gap(T0, T0 + HOUR)],
                        "open": [gap(None, T0 + 30 * 60 * SECOND)], "later": [gap(T0 + 10 * HOUR, None)],
                        "apart": [gap(T0 + 3 * HOUR, T0 + 4 * HOUR)]})
    lines = requests(case, "log_gap")
    assert [(line.from_us, line.to_us, line.expectations) for line in lines] == [
        (T0 + 9 * HOUR, None, ("late", "later")), (None, T0 + HOUR, ("early", "open")),
        (T0 + 3 * HOUR, T0 + 4 * HOUR, ("apart",))]


def test_a_stretch_without_bounds_takes_every_line_of_its_key_and_no_other(case):
    unverifiable(case, {"a": [gap(T0, T0 + HOUR)], "b": [gap(T0 + 5 * HOUR, T0 + 6 * HOUR)],
                        "other": [{**gap(T0, T0 + HOUR), "channel": "System"}], "all": [gap(None, None)]})
    lines = requests(case, "log_gap")
    assert [(line.channel, line.from_us, line.to_us, line.expectations) for line in lines] == [
        ("Application", None, None, ("a", "b", "all")), ("System", T0, T0 + HOUR, ("other",))]


def test_thousands_of_stretches_of_one_key_are_not_compared_pair_by_pair(case):
    """12,000 stretches that do not meet, of one unit (the jumps of a busy log, as reasons of one result):
    each was compared with every line before it, 72 million times."""
    count = 12_000
    unverifiable(case, {"exp": [gap(T0 + n * HOUR, T0 + n * HOUR + SECOND, ref=f"ev:{n:032x}") for n in range(count)]})
    started = time.perf_counter()
    lines = requests(case, "log_gap")
    spent = time.perf_counter() - started
    assert len(lines) == count and lines[0].from_us == T0 and lines[-1].from_us == T0 + (count - 1) * HOUR
    assert spent < 4.0, spent


# --- a line lists so many, and says how many there are -------------------------------------------------

def test_a_line_lists_twenty_files_and_says_how_many_there_are(case):
    """20,000 files of one machine that were not read: one line. Each was looked up in the list of all
    before it (200 million steps for the files, and again for their references), and the line carried
    all of them to the screen and the answer of the tool. (The CSV for whoever collects next has them all.)"""
    count = 20_000
    lost(case, count)
    started = time.perf_counter()
    (line,) = requests(case, "incomplete_ingest")
    spent = time.perf_counter() - started
    assert (line.paths_total, line.refs_total) == (count, count)
    assert line.paths == tuple(f"root:kape/lost/f{n:05}.evtx" for n in range(expect.LISTED))        # the first, in their order
    assert len(line.refs) == expect.LISTED and all(ref.startswith("st:") for ref in line.refs)
    assert spent < 5.0, spent


def test_a_file_named_twice_counts_once_wherever_it_is_named(case):
    """What is listed and what is counted are the distinct ones: a file both a result and the ledger name."""
    made = lost(case, 30)
    # the last of them is named by a result too, with the host the ledger has for it (none: the root's)
    with reader(case) as ev:
        host, guess = ev.execute("SELECT h.name, coalesce(s.artifact_guess, '') FROM streams s JOIN hosts h "
                                 "ON h.host_id = s.host_id WHERE s.stream_id = ?", (made[-1].stream_id,)).fetchone()
    unverifiable(case, {"exp": [{"code": "incomplete_ingest", "host": host, "artifact": guess,
                                 "lineage": "root:kape/lost/f00029.evtx"}]})
    (line,) = requests(case, "incomplete_ingest")
    assert line.paths_total == 30 and len(line.paths) == expect.LISTED and line.expectations == ("exp",)
    assert set(line.sources) == {"expectation", "stream"}


# --- a collection tool's copy log ----------------------------------------------------------------------

def copied(n: int, path: str):
    return rec(f"c{n}", artifact="kape_log", channel="CopyLog", lane="file",      # the helper's stream is of its parser's name
               columns={"event_type": "file_collected", "file_path": path}, attrs={"file_size": 8})


def test_a_copy_log_is_compared_once_it_is_read_to_its_end_and_with_its_own_collection(case, monkeypatch):
    """The rows of a stream that is still being read are not seen by anything else (5.7): a copy log half
    read was compared as it stood. And the files it is compared with are those of its own root, not every
    stream of the case."""
    case.stream([rec("x")], name="C/Windows/held.evtx")
    monkeypatch.setattr(writer, "BATCH", 2)                       # the two rows are written before the stream is sealed
    out = case.stream([copied(1, "C:\\Windows\\held.evtx"), copied(2, "C:\\Windows\\gone.evtx")], artifact="kape_log",
                      name="2026-11-22T101010_CopyLog.csv", seal=False)
    with reader(case) as ev:
        assert ev.execute("SELECT count(*) FROM events WHERE event_type = 'file_collected'").fetchone()[0] == 2
    assert requests(case, "collected_file_missing") == []
    out.seal(frames.End(2, 0))
    asked: list[str] = []
    with reader(case) as ev:
        ev.set_trace_callback(asked.append)
        found = [line for line in expect.collection_requests(ev).items if line.code == "collected_file_missing"]
        ev.set_trace_callback(None)
    (line,) = found
    assert line.paths == ("root:kape/2026-11-22T101010_CopyLog.csv",) and line.refs_total == 1
    (ledger,) = [sql for sql in asked if "FROM streams WHERE origin = 'original'" in sql]
    assert "root_id IN (" in ledger, ledger


def test_a_short_line_says_as_many_as_it_lists(case):
    lost(case, 3)
    (line,) = requests(case, "incomplete_ingest")
    assert (len(line.paths), line.paths_total, len(line.refs), line.refs_total) == (3, 3, 3, 3)


def test_the_jumps_a_check_counts_as_one_reason_stay_the_gaps_they_are(tmp_path):
    """A check says of the jumps of a log "three, from the first to the last" in one reason. That stretch
    is of the reason, not a gap: put among the requests as one it joined three gaps of a minute, hours
    apart, into one line of five hours (and every other gap of the unit in between with them)."""
    from test_core_expect import checked, expectation

    case = Case(tmp_path)
    at = [(1, 0), (5, 60), (6, 3 * 3600), (9, 3 * 3600 + 60), (10, 5 * 3600), (14, 5 * 3600 + 60), (15, 6 * 3600)]
    case.stream([rec(f"l{n}", at=T0 + s * SECOND, attrs={"record_id": n},
                     columns={"event_code": "4624", "outcome": "success", "target_account": "alice"}) for n, s in at])

    def gaps():
        with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
            return [line for line in expect.collection_requests(ev, an).items if line.code == "log_gap"]
    before = [(line.from_us, line.to_us) for line in gaps()]
    assert before == [(T0, T0 + 60 * SECOND), (T0 + 3 * HOUR, T0 + 3 * HOUR + 60 * SECOND),
                      (T0 + 5 * HOUR, T0 + 5 * HOUR + 60 * SECOND)]
    uid = expectation(case, params={"host": "ws01", "from_us": T0, "to_us": T0 + 6 * HOUR, "account": "mallory"})
    checked(case, uid)
    after = gaps()
    case.close()
    assert [(line.from_us, line.to_us) for line in after] == before                # it was one line of five hours
    assert all(line.expectations == (uid,) and set(line.sources) == {"expectation", "gap"} for line in after)


def test_a_jump_between_two_records_of_one_instant_is_waited_on_too(tmp_path):
    """The last of the jumps a check counted lies between two records of the same instant: it begins and
    ends where the reason's stretch ends. It is one of the gaps the check met."""
    from test_core_expect import checked, expectation

    case = Case(tmp_path)
    at = [(1, 0), (5, 60), (6, 3 * 3600), (9, 3 * 3600 + 60), (10, 5 * 3600), (14, 5 * 3600), (15, 6 * 3600)]
    case.stream([rec(f"l{n}", at=T0 + s * SECOND, attrs={"record_id": n},
                     columns={"event_code": "4624", "outcome": "success", "target_account": "alice"}) for n, s in at])
    uid = expectation(case, params={"host": "ws01", "from_us": T0, "to_us": T0 + 6 * HOUR, "account": "mallory"})
    checked(case, uid)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        found = [line for line in expect.collection_requests(ev, an).items if line.code == "log_gap"]
    case.close()
    assert [(line.from_us, line.to_us) for line in found] == [
        (T0, T0 + 60 * SECOND), (T0 + 3 * HOUR, T0 + 3 * HOUR + 60 * SECOND), (T0 + 5 * HOUR, T0 + 5 * HOUR)]
    assert all(line.expectations == (uid,) for line in found)          # the last had none


def test_everything_a_line_has_can_be_had(case):
    """A line lists twenty of its references. The files a copy log names and the collection lacks are in
    no ledger: asked for whole (as the CSV for whoever collects next is), every one of them is given."""
    case.stream([rec("x")], name="C/Windows/held.evtx")
    rows = [copied(0, "C:\\Windows\\held.evtx")] + [copied(n, f"C:\\Windows\\gone{n:02}.evtx") for n in range(1, 26)]
    case.stream(rows, artifact="kape_log", name="2026-11-22T101010_CopyLog.csv")
    with reader(case) as ev:
        (short,) = [line for line in expect.collection_requests(ev).items if line.code == "collected_file_missing"]
        (whole,) = [line for line in expect.collection_requests(ev, listed=None).items
                    if line.code == "collected_file_missing"]
    assert (len(short.refs), short.refs_total) == (20, 25)
    assert (len(whole.refs), whole.refs_total) == (25, 25) and whole.refs[:20] == short.refs


def test_the_csv_of_the_requests_names_every_file(case, tmp_path):
    """What is handed to whoever collects next: every reference of a line, not its first twenty."""
    import csv
    import io

    from casestrata.core import viewer

    case.stream([rec("x")], name="C/Windows/held.evtx")
    rows = [copied(0, "C:\\Windows\\held.evtx")] + [copied(n, f"C:\\Windows\\gone{n:02}.evtx") for n in range(1, 26)]
    case.stream(rows, artifact="kape_log", name="2026-11-22T101010_CopyLog.csv")
    app = viewer.App(case.dir)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        made = app.export_requests(None, None, ev, an)
    table = list(csv.DictReader(io.StringIO(made.data.decode("utf-8-sig"))))
    (line,) = [row for row in table if row["code"] == "collected_file_missing"]
    assert line["refs_total"] == "25" and len(line["refs"].split(";")) == 25
