"""Patch 4, part 2-1: the listing of $MFT rows (``store/query.py`` ``select_files``).

- A filter an index answers (a name, the files whose times disagree) is one statement through that
  index. As it was, every listing walked the table in ranges of 50,000 ids, and the test of the source
  (``fs_source_id IN (...)``) had SQLite read the rows of a source again for every range.
- A filter no index answers still goes by ranges of ids, read by the primary key.
- A statement stops at the time budget of its page (``_deadline``).
- The files whose times disagree can be asked for the newest first: the first ten thousand by id were
  those of the first machine, and the others' were never looked at.
"""
from __future__ import annotations

import hashlib
import re

import pytest

from casestrata.core import connect, frames, ids
from casestrata.core.accessor import discover
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.analysis import contradictions
from casestrata.core.ingest import writer
from casestrata.core.parsers import ParseContext
from casestrata.core.parsers.mft import MftParser
from casestrata.core.store import query as q
from query_case import SECOND, T0, Case, reader, rec

import mft_build as mb

DAY = 86_400


def _four(times) -> tuple[int, ...]:
    """The four FILETIMEs of an attribute: of one time in seconds, or as they are given (0: none)."""
    return tuple(times) if isinstance(times, tuple) else (mb.filetime(times),) * 4


def disk(case: Case, host: str, entries: list[tuple], *, seal: bool = True) -> None:
    """The $MFT of ``host``'s disk: (name, $SI created, $FN created) in seconds for each file, or the
    four FILETIMEs of either in place of its seconds."""
    load(case, host, mb.volume({64 + n: mb.entry(64 + n, name, 5, si=_four(si), fn=_four(fn))
                                for n, (name, si, fn) in enumerate(entries)}), seal=seal)


def load(case: Case, host: str, data: bytes, *, seal: bool = True) -> None:
    """``data`` read as the $MFT of ``host``'s disk."""
    lineage = ids.canonical_lineage(case.root.label, f"{host}/C/$MFT")
    stream_id = discover.record(case.conn, case.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    source = SpooledSource(hashlib.sha256(data).digest(), len(data), data)
    opened = writer.open_stream(case.conn, stream_id, source, parser="mft", parser_version="1", fidelity="structured",
                                artifact="mft")
    out = writer.StreamWriter(case.conn, opened)
    found = list(MftParser().parse(source, ParseContext(lineage, "$MFT")))
    for item in found:
        out.add(item)
    if seal:
        out.seal(frames.End(sum(1 for f in found if not isinstance(f, frames.ParseIssue)), 0))
    case.stream([rec(f"{host}-boot", at=T0, host=host)], name=f"{host}.evtx")         # the machine is known
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE fs_sources SET host_id = (SELECT host_id FROM hosts WHERE name = ?) "
                          "WHERE stream_id = ?", (host, stream_id))


def plain(n: int, start: int = 1_700_000_000) -> list[tuple[str, int, int]]:
    return [(f"file{i:04}.txt", start + i, start + i) for i in range(n)]


def stomped(n: int, start: int, prefix: str = "setup") -> list[tuple[str, int, int]]:
    """Files whose $SI creation is ``start`` (and a second apart each), before their $FN one."""
    return [(f"{prefix}{i:04}.dll", start + i, 1_795_000_000) for i in range(n)]


def traced(conn, run) -> list[str]:
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    try:
        run()
    finally:
        conn.set_trace_callback(None)
    return [s for s in seen if re.search(r"\bFROM fs_rows f\b", s)]


def plan(conn, statement: str) -> list[str]:
    return [row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + statement)]


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


@pytest.fixture
def three(case):
    """Three machines. The first has many files whose times disagree, all of them old; the others a few,
    of the last days."""
    disk(case, "ws01", plain(60) + stomped(40, 1_600_000_000))
    disk(case, "ws02", plain(30) + stomped(3, 1_794_000_000, "tool"))
    disk(case, "srv01", plain(30) + stomped(2, 1_794_500_000, "drop"))
    return case


def test_a_name_is_looked_up_once_through_its_index_whatever_the_size_of_the_table(three, monkeypatch):
    monkeypatch.setattr(q, "FS_CHUNK", 10)                     # the table is 17 ranges of ids
    with reader(three) as conn:
        out = []
        seen = traced(conn, lambda: out.append(q.select_files(conn, {"names": ["TOOL0001.dll"]})))
        page = out[0]
        assert [row["name"] for row in page.rows] == ["tool0001.dll"] and (page.total, page.total_kind) == (1, "exact")
        assert len(seen) <= 2, len(seen)                       # the rows and their count: it was a pair for every range
        for statement in seen:
            assert any("fs_name" in line for line in plan(conn, statement)), plan(conn, statement)


def test_the_files_whose_times_disagree_are_read_from_their_index(three, monkeypatch):
    monkeypatch.setattr(q, "FS_CHUNK", 10)
    with reader(three) as conn:
        out = []
        seen = traced(conn, lambda: out.append(q.select_files(conn, {"stomped": True}, limit=500)))
        page = out[0]
        assert len(page.rows) == 45 and (page.total, page.scan_complete) == (45, True)
        assert len(seen) <= 2, len(seen)
        for statement in seen:
            lines = plan(conn, statement)
            assert any("fs_stomp" in line for line in lines), lines
            assert not any(re.match(r"SCAN f$", line) for line in lines), lines


def test_a_listing_no_index_answers_walks_the_ids_by_the_primary_key(three, monkeypatch):
    """The ranges are read by the primary key, each row once: not the rows of a source again for every range."""
    monkeypatch.setattr(q, "FS_CHUNK", 50)
    with reader(three) as conn:
        out = []
        seen = traced(conn, lambda: out.append(q.select_files(conn, {"path_contains": "file00", "hosts": ["ws02", "srv01"]},
                                                                limit=500)))
        page = out[0]
        assert len(page.rows) == 60 and page.total == 60 and {row["host"] for row in page.rows} == {"ws02", "srv01"}
        ranged = [s for s in seen if "f.fs_id >" in s]
        assert ranged
        for statement in ranged:
            lines = [line for line in plan(conn, statement) if re.match(r"(SCAN|SEARCH) f\b", line)]
            assert lines and all("INTEGER PRIMARY KEY (rowid>? AND rowid<?)" in line for line in lines), plan(conn, statement)


def test_rows_of_a_disk_still_being_read_stay_out_of_sight(case, monkeypatch):
    disk(case, "ws01", plain(5) + stomped(2, 1_600_000_000))
    monkeypatch.setattr(writer, "BATCH", 3)                     # the rows are committed before the seal
    disk(case, "ws02", plain(5) + stomped(4, 1_600_000_000), seal=False)
    with reader(case) as conn:
        first = conn.execute("SELECT count(*) FROM fs_rows WHERE fs_source_id = (SELECT min(fs_source_id) FROM fs_sources)"
                             ).fetchone()[0]
        assert conn.execute("SELECT count(*) FROM fs_rows").fetchone()[0] > first >= 7
        assert q.select_files(conn, {}).total == first                    # the files of the first disk and its own entries
        assert q.select_files(conn, {"stomped": True}).total == 2
        assert q.select_files(conn, {"stomped": True}, order="newest").total == 2
        assert q.select_files(conn, {"names": ["setup0000.dll"]}).total == 1


def test_the_newest_of_the_files_whose_times_disagree_come_first_and_page_to_the_end(three):
    with reader(three) as conn:
        by_id = q.select_files(conn, {"stomped": True}, limit=10)
        assert {row["host"] for row in by_id.rows} == {"ws01"}            # by id: the first machine's, and only those
        seen, cursor, hosts_first = [], None, None
        while True:
            page = q.select_files(conn, {"stomped": True}, order="newest", cursor=cursor, limit=10)
            if hosts_first is None:
                hosts_first = {row["host"] for row in page.rows}
            seen += page.rows
            cursor = page.next_cursor
            if not page.has_more or cursor is None:
                break
        assert hosts_first == {"ws01", "ws02", "srv01"}                   # the five of the last days lead
        assert [row["name"][:4] for row in seen[:5]] == ["drop", "drop", "tool", "tool", "tool"]
        stamps = [row["si_created_us"] for row in seen]
        assert stamps == sorted(stamps, reverse=True) and len(seen) == 45 and len({row["cite"] for row in seen}) == 45
        assert (page.total, page.total_kind) == (45, "exact")
        with pytest.raises(Exception):                                    # a cursor of one order is not one of the other
            q.select_files(conn, {"stomped": True}, cursor=by_id.next_cursor, order="newest", limit=10)


def ordered(statements: list[str]) -> list[str]:
    return [s for s in statements if "ORDER BY" in s]


@pytest.mark.parametrize("flt", [{"stomped": True}, {"stomped": True, "hosts": ["ws01", "srv01"]},
                                 {"stomped": True, "usec_zero": True}])
def test_the_newest_are_read_from_the_end_of_the_index_and_nothing_is_sorted_for_a_page(three, flt):
    """On a disk image most files have times that disagree (196 thousand of 237 thousand on one case). One
    statement over every disk sorted all of them at each page, 0.4 s a page and ten pages a brief. A page is
    read from the end of each disk's part of the index: no statement of it sorts, at the start or further on."""
    with reader(three) as conn:
        out = []
        first = traced(conn, lambda: out.append(q.select_files(conn, flt, order="newest", limit=10)))
        deeper = traced(conn, lambda: out.append(q.select_files(conn, flt, order="newest", limit=10,
                                                                 cursor=out[0].next_cursor)))
        assert len(out[0].rows) == 10 and out[1].rows
        disks = conn.execute("SELECT count(*) FROM fs_sources").fetchone()[0]
        for statements in (ordered(first), ordered(deeper)):
            assert 0 < len(statements) <= 2 * disks, len(statements)       # the disks are a handful
            for statement in statements:
                lines = plan(conn, statement)
                assert any("fs_stomp" in line for line in lines), lines
                assert not any("TEMP B-TREE" in line for line in lines), lines


def newest_by_the_table(conn) -> list[str]:
    """The files whose times disagree as one sort of the table gives them: the latest $SI creation first
    (a later row first among those of one moment), then those without one."""
    return [ids.format_cite("fs", uid) for (uid,) in conn.execute(
        "SELECT fs_uid FROM fs_rows WHERE si_lt_fn = 1 ORDER BY si_created_us IS NULL, si_created_us DESC, fs_id DESC")]


@pytest.mark.parametrize("size", [1, 2, 3, 5, 500])
def test_files_of_one_moment_on_several_machines_are_each_listed_once_whatever_the_page(case, size):
    """Three machines with files made at the same second, and files whose $SI creation was wiped (a
    FILETIME of 0) while their $SI modification is before the $FN one: those have no place by time and come
    last. Read a page at a time, every one comes once and in one order, wherever the pages end."""
    late, wiped = mb.filetime(1_795_000_000), (0, mb.filetime(1_600_000_000), 0, 0)
    disk(case, "ws01", stomped(4, 1_700_000_000, "a") + stomped(2, 1_700_000_002, "x")
         + [("wiped1.dll", wiped, (late,) * 4), ("wiped2.dll", wiped, (late,) * 4)])
    disk(case, "ws02", stomped(4, 1_700_000_000, "b") + [("wiped3.dll", wiped, (late,) * 4)])
    disk(case, "ws03", stomped(3, 1_700_000_001, "c"))
    with reader(case) as conn:
        want = newest_by_the_table(conn)
        assert len(want) == 16 and conn.execute(
            "SELECT count(*) FROM fs_rows WHERE si_lt_fn = 1 AND si_created_us IS NULL").fetchone()[0] == 3
        seen, cursor = [], None
        for _ in range(40):
            page = q.select_files(conn, {"stomped": True}, order="newest", cursor=cursor, limit=size)
            assert len(page.rows) <= size
            seen += [row["cite"] for row in page.rows]
            cursor = page.next_cursor
            if not page.has_more or cursor is None:
                break
        assert seen == want
        assert (page.total, page.total_kind) == (16, "exact")
        only = q.select_files(conn, {"stomped": True, "hosts": ["ws02"]}, order="newest", limit=3)
        assert [row["name"] for row in only.rows] == ["b0003.dll", "b0002.dll", "b0001.dll"]
        rest = q.select_files(conn, {"stomped": True, "hosts": ["ws02"]}, order="newest", limit=3, cursor=only.next_cursor)
        assert [row["name"] for row in rest.rows] == ["b0000.dll", "wiped3.dll"] and not rest.has_more


def test_the_order_of_a_listing_is_one_of_two(three):
    with reader(three) as conn:
        with pytest.raises(Exception) as caught:
            q.select_files(conn, {"stomped": True}, order="oldest")
        assert getattr(caught.value, "code", "") == "E_INVALID_PARAMS"


def test_a_statement_of_a_listing_stops_at_the_time_of_its_page(three, monkeypatch):
    """Every statement of a listing runs under the page's deadline, and one that is stopped by it leaves a
    page that says so and can be gone on from."""
    real, used = q._deadline, []

    def watched(conn, at):
        used.append(at)
        return real(conn, at)
    monkeypatch.setattr(q, "_deadline", watched)
    with reader(three) as conn:
        q.select_files(conn, {"stomped": True})
        q.select_files(conn, {"path_contains": "file"})
    assert len(used) >= 4                                        # the rows and the count of both

    from contextlib import contextmanager

    @contextmanager
    def out_of_time(conn, at):
        raise q._Stopped()
        yield
    monkeypatch.setattr(q, "_deadline", out_of_time)
    with reader(three) as conn:
        page = q.select_files(conn, {"stomped": True})
        assert page.rows == () and page.has_more and page.next_cursor and not page.scan_complete
        assert page.total is None and page.total_kind == "unknown"
    monkeypatch.setattr(q, "_deadline", real)
    with reader(three) as conn:
        again = q.select_files(conn, {"stomped": True}, cursor=page.next_cursor, limit=500)
        assert len(again.rows) == 45 and again.total == 45


def test_the_candidates_of_time_stomping_are_of_every_machine(three, monkeypatch):
    """Ten thousand are listed at most. By id those were the first machine's: the newest of all of them are."""
    monkeypatch.setattr(contradictions, "STOMPS_LISTED", 20)
    with reader(three) as conn:
        found = contradictions.detect(conn)
    stamps = [c for c in found.items if c.kind == "timestomp"]
    assert len(stamps) == 20 and {c.host for c in stamps} == {"ws01", "ws02", "srv01"}
    cut = [n for n in found.notes if n.get("code") == "timestomp_cut"]
    assert cut and cut[0]["listed"] == 20 and cut[0]["total"] == 45
