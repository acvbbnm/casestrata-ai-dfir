"""The brief of a real case took three seconds to come (the alpha case after its files had their hosts,
2026-12-02): the same answers were worked out again for every page of a listing.

- The files whose times disagree are listed a thousand a page, and every page counted the whole file
  table again though the first had counted it to its end: ten pages, ten counts of 237,136 rows.
- ``scan`` pages through everything a filter selects and keeps the coverage of its first page only;
  every later page measured the coverage again.

One count and one measure for one listing, while the evidence is the same (the generation the cursor
carries). What a page says is what it said before.
"""
from __future__ import annotations

import pytest

from casestrata.core import coverage
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec
from test_core_analysis import mft

import mft_build as mb


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def timestomped(case, files: int) -> None:
    early, late = mb.filetime(1_700_000_000), mb.filetime(1_795_000_000)
    mft(case, mb.volume({64 + n: mb.entry(64 + n, f"setup{n:03}.dll", 5, si=(early,) * 4, fn=(late,) * 4)
                         for n in range(files)}))


def pages(conn, limit: int):
    cursor, out = None, []
    while True:
        page = store_query.select_files(conn, {"stomped": True}, cursor=cursor, limit=limit)
        out.append(page)
        cursor = page.next_cursor
        if not page.has_more or cursor is None:
            return out


def test_the_files_are_counted_once_for_all_the_pages_of_a_listing(case):
    timestomped(case, 25)
    counts: list[str] = []
    with reader(case) as conn:
        conn.set_trace_callback(lambda sql: counts.append(sql) if sql.startswith("SELECT count(*) FROM fs_rows") else None)
        found = pages(conn, 10)
        conn.set_trace_callback(None)
    assert [len(page.rows) for page in found] == [10, 10, 5]
    assert [(page.total, page.total_kind, page.scan_complete) for page in found] == [(25, "exact", True)] * 3
    assert len(counts) == 1                              # it was 3: one for every page
    assert len({row["cite"] for page in found for row in page.rows}) == 25


def test_a_count_is_not_carried_over_a_change_of_the_evidence(case):
    timestomped(case, 12)
    with reader(case) as conn:
        first = store_query.select_files(conn, {"stomped": True}, limit=5)
    case.stream([rec("later", at=T0)], name="later.evtx")                # the generation goes up
    with reader(case) as conn:
        again = store_query.select_files(conn, {"stomped": True}, cursor=first.next_cursor, limit=5)
    assert again.generation_changed and (again.total, again.scan_complete) == (12, True)   # counted anew


def test_a_scan_measures_the_coverage_once(case, monkeypatch):
    case.stream([rec(f"e{n}", at=T0 + n * SECOND) for n in range(25)])
    real, calls = coverage.measure, []

    def measure(conn, flt=None):
        calls.append(flt)
        return real(conn, flt)
    monkeypatch.setattr(store_query, "SCAN_PAGE", 10)
    with reader(case) as conn:
        before = store_query.scan(conn, {})              # as it was: what a scan says must not change
        monkeypatch.setattr(coverage, "measure", measure)
        found = store_query.scan(conn, {})
    assert len(found.rows) == 25 and found.scan.complete and found.scan.rows_total == 25
    assert (found.completeness, found.coverage, found.generation) == (before.completeness, before.coverage, before.generation)
    assert [row["cite"] for row in found.rows] == [row["cite"] for row in before.rows]
    assert len(calls) == 1                               # it was 3: one for every page


def test_a_page_asked_for_by_itself_still_says_its_coverage(case):
    case.stream([rec(f"e{n}", at=T0 + n * SECOND) for n in range(25)])
    with reader(case) as conn:
        first = store_query.select_events(conn, {}, limit=10)
        second = store_query.select_events(conn, {}, cursor=first.next_cursor, limit=10)
    assert second.coverage == first.coverage and second.coverage and second.completeness == first.completeness


# --- an answer the browser waits 19 seconds for ---------------------------------------------------

def test_the_viewer_does_not_close_the_connection_behind_an_answer(tmp_path):
    """Measured on the alpha case over HTTP (2026-12-02): the answer was worked out in 0.2 s and written
    in 0.03 s, and the client had it after 19.2 s, cut short. The viewer answered as HTTP/1.0 and closed
    the connection right behind every answer; on that machine the end of an answer over 64 KB was then
    lost on the loopback now and then (half of the times for the 6 MB of the candidates), and the client
    waited for the retransmissions to give up. Python's own ``http.server`` did the same there with a
    file. An answer that leaves the connection open has no close behind it: it is the client that closes."""
    import http.client

    from casestrata.core import viewer

    made = Case(tmp_path)
    made.stream([rec(f"e{n}", at=T0 + n * SECOND) for n in range(3)])
    server = viewer.serve(made.dir)
    port = server.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        socks = []
        for path, status in (("/api/overview", 200), ("/api/overview", 200), ("/api/no-such", 404), ("/api/overview", 200)):
            conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
            reply = conn.getresponse()
            body = reply.read()
            assert reply.status == status and int(reply.getheader("Content-Length")) == len(body)
            assert reply.version == 11 and not reply.will_close
            socks.append(conn.sock)
        assert socks[0] is not None and all(sock is socks[0] for sock in socks)   # one connection for all four
        conn.request("GET", "/api/overview", headers={"Host": f"127.0.0.1:{port}", "Connection": "close"})
        reply = conn.getresponse()
        assert reply.read() and reply.will_close                 # a client that asks for the close gets it
    finally:
        conn.close()
        server.shutdown()
        server.server_close()
        made.close()
