"""Patch 4, part 2-1: the indexes of migration 0009 and how the query layer reads with them.

    ev_artifact_ts   the rows of an artifact in time order: a page of an artifact alone
    ev_untimed       the rows without a UTC time by their ids: the second segment of every listing
    ev_session_ts    a session of a machine in time order
    unit_gaps_cover  the gaps of a unit by kind, answered from the index alone

The plans are those of the statements the functions really ran (the connection's trace) on the schema as
a new case has it and as a case of version 8 has it after its migration.
"""
from __future__ import annotations

import re
import time
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import attack_areas, connect
from casestrata.core.ingest import writer
from casestrata.core.store import migrate, schema
from casestrata.core.store import query as q
from query_case import SECOND, T0, Case, reader, rec

NEW = {"ev_artifact_ts": ("events", ["artifact", "ts_us"], None),
       "ev_session_ts": ("events", ["session_id", "host_id", "ts_us"], "session_id IS NOT NULL"),
       "ev_untimed": ("events", ["event_id"], "ts_us IS NULL"),
       "unit_gaps_cover": ("unit_gaps", ["unit_id", "kind", "start_us", "end_us"], None)}
HOSTS = ("ws01", "ws02", "srv01", "dc01")
LANES = ("auth", "process", "network", "file")


def records(n: int, *, artifact: str = "evtx", prefix: str = "r", untimed_every: int = 7) -> list:
    out = []
    for i in range(n):
        out.append(rec(f"{prefix}{i:05d}", at=None if untimed_every and i % untimed_every == 0 else T0 + i * SECOND,
                       host=HOSTS[i % len(HOSTS)], artifact=artifact, lane=LANES[i % len(LANES)],
                       columns={"event_code": str(4600 + i % 5), "event_type": ("logon", "process_create")[i % 2],
                                "session_id": f"0x{i % 9:x}", "process_name": f"p{i % 11}.exe"}))
    return out


def statements(conn, run) -> list[str]:
    """Every statement ``run`` executed, with its values."""
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    try:
        run()
    finally:
        conn.set_trace_callback(None)
    return seen


def of_events(seen: list[str]) -> list[str]:
    """The statements that read ``events`` for rows or counts: not the look for a reboot beside a gap that
    measuring the coverage does (``SELECT g. ...``)."""
    return [s for s in seen if re.search(r"\bFROM events e\b", s) and not s.startswith("SELECT g.unit_id")]


def plan(conn, statement: str) -> list[str]:
    return [row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + statement)]


def indexes(conn) -> dict[str, tuple]:
    out = {}
    for name, table, sql in conn.execute("SELECT name, tbl_name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL"):
        columns = [row[2] for row in conn.execute(f"PRAGMA index_info({name})")]
        where = sql.split(" WHERE ", 1)[1].strip() if " WHERE " in sql else None
        out[name] = (table, columns, where)
    return out


@pytest.fixture(scope="module")
def filled(tmp_path_factory):
    case = Case(tmp_path_factory.mktemp("p4store"))
    case.rules(("r1", "rule one", "high"))
    case.stream(records(900), name="a.evtx")
    case.stream(records(300, artifact="prefetch", prefix="p"), artifact="prefetch", name="b.pf")
    case.pending("later.evtx")                     # a file nobody read yet: it holds no row
    yield case
    case.close()


# --- the migration --------------------------------------------------------------------------------

def test_a_new_case_has_the_four_indexes(filled):
    with reader(filled) as conn:
        found = indexes(conn)
    for name, shape in NEW.items():
        assert found.get(name) == shape, name


def test_a_case_of_version_8_gets_them_and_keeps_its_rows(tmp_path, monkeypatch):
    """A case made before this patch (the schema without the four indexes, version 8) and migrated has
    them, every row it had, and answers as a new case does."""
    current = schema.ddl

    def before(name: str) -> str:
        text = current(name)
        if name != "evidence":
            return text
        kept = [line for line in text.splitlines() if not any(f"INDEX {index} " in line for index in NEW)]
        assert len(kept) == len(text.splitlines()) - len(NEW)       # the four are in the schema of today
        return "\n".join(kept) + "\n"

    with monkeypatch.context() as patch:
        patch.setattr(schema, "SCHEMA_VERSION", 8)
        patch.setattr(schema, "ddl", before)
        case = Case(tmp_path)
        case.stream(records(120), name="old.evtx")
        with reader(case) as conn:
            assert not set(NEW) & set(indexes(conn))
            rows_before = conn.execute("SELECT event_id, event_uid, ts_us, artifact, session_id FROM events ORDER BY 1").fetchall()
        case.close()
    assert set(migrate.versions(case.dir).values()) == {8}
    done = migrate.migrate(case.dir)
    assert {(step.database, step.from_version, step.to_version) for step in done} == {
        (name, 8, schema.SCHEMA_VERSION) for name in migrate.ORDER}
    with closing(connect.open_evidence(case.dir, "viewer")) as conn:
        found = indexes(conn)
        for name, shape in NEW.items():
            assert found.get(name) == shape, name
        assert conn.execute("SELECT event_id, event_uid, ts_us, artifact, session_id FROM events ORDER BY 1").fetchall() == rows_before
        page = q.select_events(conn, {"artifacts": ["evtx"]}, limit=10)
        assert page.total == 120 and len(page.rows) == 10
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


# --- the plans -------------------------------------------------------------------------------------

def page_plans(case: Case, flt: dict, limit: int = 5) -> list[tuple[str, list[str]]]:
    with reader(case) as conn:
        seen = of_events(statements(conn, lambda: q.run(conn, q.Filter.of(flt), q.conditions(q.Filter.of(flt)), "k", None,
                                                       limit, 5.0, untimed=q.conditions(q.Filter.of(flt), with_time=False),
                                                       count=False, cover=False)))
        assert seen, "the page read no events"
        return [(s, plan(conn, s)) for s in seen if "e.event_id IN (" not in s]     # not the rows fetched by id


def test_a_page_of_an_artifact_is_read_in_time_order_through_its_index(filled):
    """An artifact alone: its rows in time order from ``ev_artifact_ts``, the page's few and no more. No sort,
    and not the whole case walked in time order past the rows of other artifacts."""
    found = page_plans(filled, {"artifacts": ["prefetch"]})
    timed = [lines for s, lines in found if "e.ts_us IS NOT NULL" in s]
    assert timed
    for lines in timed:
        assert any("ev_artifact_ts (artifact=? AND ts_us>?)" in line or "ev_artifact_ts (artifact=?" in line
                   for line in lines), lines
        assert not any("TEMP B-TREE" in line for line in lines), lines
        assert not any(re.match(r"SCAN e\b", line) for line in lines), lines


def test_the_rows_without_a_time_are_paged_by_their_own_index(filled):
    """The second segment of a listing: the rows without a UTC time, by id. From ``ev_untimed`` when nothing
    narrows: not every row of the case read to pick them, and not sorted. A lane has them in its own index
    (the rows of the lane whose time is NULL come by id there): either way no row is sorted and the table
    is not walked."""
    found = page_plans(filled, {}, limit=2000)                       # more than the timed rows: the page goes on
    untimed = [(s, lines) for s, lines in found if "e.ts_us IS NULL" in s]
    assert untimed
    for _, lines in untimed:
        assert any("ev_untimed" in line for line in lines), lines
        assert not any("TEMP B-TREE" in line for line in lines), lines
    found = page_plans(filled, {"lanes": ["auth"]}, limit=400)
    untimed = [(s, lines) for s, lines in found if "e.ts_us IS NULL" in s]
    assert untimed
    for _, lines in untimed:
        assert any("ev_lane (lane=? AND ts_us=?)" in line or "ev_untimed" in line for line in lines), lines
        assert not any("TEMP B-TREE" in line for line in lines), lines
        assert not any(re.match(r"SCAN e$", line) for line in lines), lines


def test_whether_a_case_has_rows_without_a_time_is_asked_of_that_index(filled):
    with reader(filled) as conn:
        seen = statements(conn, lambda: q._any_untimed(conn))
        assert len(seen) == 1 and "ev_untimed" in " ".join(plan(conn, seen[0]))


def test_a_session_of_a_machine_is_read_through_the_index_of_sessions_in_time(filled):
    found = page_plans(filled, {"sessions": ["0x3"], "hosts": ["ws02"]})
    timed = [lines for s, lines in found if "e.ts_us IS NOT NULL" in s]
    assert timed
    for lines in timed:
        assert any(re.match(r"SEARCH e USING (COVERING )?INDEX ev_session_ts \(session_id=\? AND host_id=\?", line)
                   for line in lines), lines
        assert not any(re.match(r"SCAN e\b", line) for line in lines), lines


# --- no stream is unsealed: the visible rows are all the rows ------------------------------------------

def test_whether_a_row_is_out_of_sight_is_asked_of_the_streams_that_hold_rows(filled):
    """A file nobody read is unsealed and holds no row: it hides nothing. The answer is a step through the
    index of ``events`` by stream for each stream that holds rows, not a look at every row."""
    with reader(filled) as conn:
        assert conn.execute("SELECT count(*) FROM streams WHERE sealed = 0").fetchone()[0] == 1
        seen = statements(conn, lambda: q._hidden(conn))
        assert q._hidden(conn) is False and q.seen(conn) == "1"
        assert len(seen) == 2
        lines = plan(conn, seen[1])
        assert any("ev_stream" in line for line in lines), lines
        assert not any(re.match(r"SCAN (events|e)$", line) for line in lines), lines


def test_counts_by_lane_come_from_the_index_alone_when_every_row_is_visible(filled):
    """Nothing is being written and no unread file holds a row: the test of visibility is left out, no
    table is joined that the question does not name, and the count is the index of the lanes read once."""
    with reader(filled) as conn:
        seen = of_events(statements(conn, lambda: q.group_counts(conn, None, ["lane"])))
        assert len(seen) == 1
        assert "streams" not in seen[0] and "log_units" not in seen[0] and "hosts" not in seen[0], seen[0]
        lines = plan(conn, seen[0])
        assert any("USING COVERING INDEX ev_lane" in line for line in lines), lines
        found = q.group_counts(conn, None, ["lane"])
    assert sorted((item.key[0], item.count) for item in found.items) == [("auth", 300), ("file", 300), ("network", 300),
                                                                         ("process", 300)]


def test_counts_join_only_what_they_name(filled):
    with reader(filled) as conn:
        by_host = of_events(statements(conn, lambda: q.group_counts(conn, None, ["host"])))[0]
        assert "JOIN hosts" in by_host and "log_units" not in by_host and "JOIN streams" not in by_host
        by_channel = of_events(statements(conn, lambda: q.group_counts(conn, None, ["channel", "origin"])))[0]
        assert "JOIN log_units" in by_channel and "JOIN streams" in by_channel and "hosts" not in by_channel
        hosts = q.group_counts(conn, None, ["host"])
    assert sorted((item.key[0], item.count) for item in hosts.items) == [(h, 300) for h in sorted(HOSTS)]


def test_counts_of_too_many_values_are_cut_and_say_so(filled):
    with reader(filled) as conn:
        whole = q.group_counts(conn, None, ["process_name"])
        cut = q.group_counts(conn, None, ["process_name"], limit=4)
    assert len(whole.items) == 11 and not [n for n in whole.notes if n.get("code") == "groups_cut"]
    assert [item.count for item in cut.items] == sorted((item.count for item in whole.items), reverse=True)[:4]
    note = [n for n in cut.notes if n.get("code") == "groups_cut"]
    assert note and note[0]["listed"] == 4 and note[0]["groups"] == 11
    assert cut.scan.rows_considered == 1200            # every row was counted: the cut is of the list


def test_the_signs_of_the_attack_areas_are_counted_from_the_index_of_types(filled):
    with reader(filled) as conn:
        seen = [s for s in statements(conn, lambda: attack_areas._signs(conn)) if "event_type" in s and "FROM events" in s]
        assert seen
        for statement in seen:
            assert "sealed = 0" not in statement
            assert any("USING COVERING INDEX ev_type" in line for line in plan(conn, statement)), plan(conn, statement)


def test_the_overview_counts_events_from_the_ledger_of_streams(filled):
    with reader(filled) as conn:
        seen = statements(conn, lambda: q.overview(conn))
        assert not [s for s in seen if re.search(r"\bFROM events\b", s)], seen
        assert q.overview(conn)["events"] == 1200


def test_rows_being_written_stay_out_of_sight(tmp_path, monkeypatch):
    """A stream that is being written holds rows nobody may see yet: every reading leaves them out, as
    before, and says the same as when they are not there."""
    case = Case(tmp_path)
    case.stream(records(40), name="a.evtx")
    monkeypatch.setattr(writer, "BATCH", 5)                      # the rows are committed before the seal
    case.stream(records(30, prefix="w"), name="writing.evtx", seal=False)
    with reader(case) as conn:
        assert conn.execute("SELECT count(*) FROM events").fetchone()[0] > 40          # they are in the table
        assert q.overview(conn)["events"] == 40
        assert sum(item.count for item in q.group_counts(conn, None, ["lane"]).items) == 40
        assert q.count_events(conn, {}).total == 40
        assert q.select_events(conn, {"artifacts": ["evtx"]}, limit=500).total == 40
        assert len(q.scan(conn, {}).rows) == 40
        seen = of_events(statements(conn, lambda: q.group_counts(conn, None, ["lane"])))
        assert "sealed = 0" in seen[0]                           # the test of visibility is there again
    case.close()


# --- a scan is one reading --------------------------------------------------------------------------

def scan_statements(case: Case, flt: dict, **options) -> tuple[q.Scanned, list[str]]:
    with reader(case) as conn:
        out = []
        seen = statements(conn, lambda: out.append(q.scan(conn, flt, **options)))
        return out[0], seen


@pytest.fixture(scope="module")
def large(tmp_path_factory):
    case = Case(tmp_path_factory.mktemp("p4scan"))
    case.rules(("r1", "rule one", "high"))
    data = records(4200, untimed_every=0)
    for i in range(0, 4200, 60):
        data[i] = rec(f"d{i:05d}", at=T0 + i * SECOND, host=HOSTS[i % len(HOSTS)], rules=("r1",),
                      columns={"event_code": "1", "event_type": "process_create"})
    case.stream(data, name="big.evtx")
    yield case
    case.close()


def test_a_scan_reads_its_rows_in_one_statement_however_many_they_are(large):
    """As it was a scan was a page of a thousand asked for again and again, each from the top of its
    transaction: four thousand rows were five statements that select, sixteen thousand seventeen."""
    half, some = scan_statements(large, {"event_types": ["logon"]})            # 2,100 rows less the detections
    whole, more = scan_statements(large, {})                                   # 4,200 rows
    assert len(whole.rows) == 4200 and whole.scan.complete and whole.scan.rows_total == 4200
    assert len(half.rows) > 2000 and half.scan.complete
    selecting = lambda seen: [s for s in of_events(seen) if "ORDER BY" in s]
    assert len(selecting(more)) == len(selecting(some)) <= 2, (len(selecting(more)), len(selecting(some)))
    assert [row["ts_us"] for row in whole.rows] == sorted(row["ts_us"] for row in whole.rows)


def test_a_scan_does_not_ask_for_the_rules_of_each_row_unless_told_to(large):
    plain, seen = scan_statements(large, {"event_types": ["process_create"]})
    assert not [s for s in seen if "detections" in s], [s[:160] for s in seen if "detections" in s]
    assert all("rules" not in row for row in plain.rows)
    told, seen = scan_statements(large, {"detected": True}, include_rules=True)
    assert len(told.rows) == 70 and all(row["rules"] == ["r1"] for row in told.rows)


def test_a_scan_stops_at_its_rows_and_at_its_time_and_says_which(large, monkeypatch):
    cut, _ = scan_statements(large, {}, rows=1500)
    assert len(cut.rows) == 1500 and not cut.scan.complete and cut.scan.stopped_by == "row_budget"
    assert cut.scan.rows_total == 4200                           # what there is was still counted
    clock = [time.monotonic()]

    def later() -> float:
        clock[0] += 0.4
        return clock[0]
    monkeypatch.setattr(q.time, "monotonic", later)
    late, _ = scan_statements(large, {}, budget=2.0)
    assert not late.scan.complete and late.scan.stopped_by == "time_budget" and len(late.rows) < 4200


def test_a_scan_gives_what_the_pages_gave(filled):
    """The rows of a scan and their order are those of the listing page by page: the timed in time order,
    then those without a time by id."""
    with reader(filled) as conn:
        for flt in ({}, {"artifacts": ["prefetch"]}, {"lanes": ["auth", "file"], "hosts": ["ws01", "dc01"]},
                    {"contains": "logon"}, {"from_us": T0 + 100 * SECOND, "to_us": T0 + 500 * SECOND}):
            paged, cursor = [], None
            while True:
                page = q.select_events(conn, flt, cursor=cursor, limit=170)
                paged += [row["cite"] for row in page.rows]
                cursor = page.next_cursor
                if not page.has_more or cursor is None:
                    break
            scanned = q.scan(conn, flt)
            assert [row["cite"] for row in scanned.rows] == paged, flt
            assert scanned.scan.complete and scanned.scan.rows_total == len(paged), flt
