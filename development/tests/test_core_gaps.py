"""Gaps of a log unit, written when a stream is sealed (design spec 9.1)."""
import json
from contextlib import closing

import pytest

from casestrata.core import connect, frames, ids
from casestrata.core.accessor import discover, roots
from casestrata.core.ingest import writer
from casestrata.core.parsers import ParseIssue
from casestrata.core.store import casedir
from frames_norm import nrec
from test_core_writer import source

S = 1_000_000


@pytest.fixture
def conn(tmp_path):
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    (tmp_path / "ev").mkdir()
    with closing(connect.open_evidence(case, "engine")) as opened:
        root = roots.register_root(opened, case, tmp_path / "ev", "kape", source_class="collection",
                                   approval_uid="apr_1")
        opened.root = root
        yield opened


def sealed(conn, records, lost=0, name="Security.evtx", artifact="evtx"):
    lineage = ids.canonical_lineage(conn.root.label, name)
    stream_id = discover.record(conn, conn.root, [discover.StreamEntry(lineage, "x", 3)])[0].stream_id
    stream = writer.open_stream(conn, stream_id, source(name.encode()), parser="evtx", parser_version="1",
                                fidelity="structured", artifact=artifact)
    out = writer.StreamWriter(conn, stream)
    for r in records:
        out.add(r)
    if lost:
        out.add(ParseIssue("record_unreadable", lost=lost))
    out.seal(frames.End(len(records), lost))
    return stream_id


def ev(at, rid, code="4624", channel="Security", ts=None, artifact="evtx"):
    time = frames.EventTime("t", "event", (ts if ts is not None else rid) * S, None, 0, "x", "utc_by_format", "exact")
    return nrec(at, channel=channel, artifact=artifact, columns={"event_code": code}, attrs={"record_id": rid},
                times=(time,))


def gaps(conn):
    return [(kind, start, end, json.loads(detail)) for kind, start, end, detail in conn.execute(
        "SELECT kind, start_us, end_us, detail FROM unit_gaps ORDER BY gap_id")]


def test_record_ids_that_do_not_follow_each_other_are_a_gap(conn):
    sealed(conn, [ev(0, 10), ev(1, 11), ev(2, 15), ev(3, 16), ev(4, 30)])
    assert gaps(conn) == [("record_id_jump", 11 * S, 15 * S, {"after": 11, "before": 15, "missing": 3}),
                          ("record_id_jump", 16 * S, 30 * S, {"after": 16, "before": 30, "missing": 13})]


def test_ids_are_compared_within_one_log_unit_and_in_id_order(conn):
    sealed(conn, [ev(0, 3), ev(1, 1), ev(2, 2), ev(3, 1, channel="System"), ev(4, 2, channel="System"),
                  ev(5, 2, ts=99)])  # the same ID again (a recovered record) is not a gap either
    assert gaps(conn) == []


def test_clearing_and_stopping_the_log_are_gaps_that_point_at_their_event(conn):
    sealed(conn, [ev(0, 1), ev(1, 2, code="1102"), ev(2, 3, code="4719"), ev(3, 4, ts=50),
                  ev(4, 1, code="104", channel="System"), ev(5, 2, code="1102", channel="Application")])
    found = gaps(conn)
    # The 4719 here does not say what changed: the event after it ends nothing (the log goes on
    # recording everything else), so the gap has no end (tests/test_core_absence_hardening.py).
    assert found == [("log_cleared", None, 2 * S, {"event_code": "1102"}),
                     ("logging_stopped", 3 * S, None, {"event_code": "4719", "subcategory": None, "says": "unknown"}),
                     ("log_cleared", None, 1 * S, {"event_code": "104"})]
    evidence = conn.execute("SELECT e.event_code FROM unit_gaps g JOIN events e ON e.event_id = g.evidence_event_id "
                            "ORDER BY g.gap_id").fetchall()
    assert evidence == [("1102",), ("4719",), ("104",)]


def test_logging_that_stopped_at_the_end_has_no_end(conn):
    sealed(conn, [ev(0, 1), ev(1, 2, code="1100")])
    assert gaps(conn) == [("logging_stopped", 2 * S, None, {"event_code": "1100"})]


def test_lost_records_are_a_gap_of_unknown_place(conn):
    stream_id = sealed(conn, [ev(0, 1)], lost=2)
    assert gaps(conn) == [("chunk_lost", None, None, {"stream_id": stream_id, "lost": 2})]


def test_other_artifacts_have_no_record_id_gaps(conn):
    sealed(conn, [ev(0, 1, artifact="text"), ev(1, 9, artifact="text")], name="a.log", artifact="text")
    assert gaps(conn) == []
