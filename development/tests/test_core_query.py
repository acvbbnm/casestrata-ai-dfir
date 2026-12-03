"""The query layer: envelopes, filters, cursors, budgets, search, the raw view and completeness
(docs/spec/05_DESIGN_SPEC.md 8)."""
import zlib
from contextlib import contextmanager

import pytest

from casestrata.core import coverage, raw_view
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import writer
from casestrata.core.query import Filter, Position, decode_cursor, encode_cursor, search as search_mod
from casestrata.core.query.search import parse, search
from casestrata.core.store import query as store_query
from casestrata.core.store import rawstore
from query_case import SECOND, T0, Case, reader, rec


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def every(conn, fn, **kw):
    """All rows over all pages, and the last page."""
    rows, cursor = [], None
    for _ in range(200):
        page = fn(conn, cursor=cursor, **kw)
        rows += page.rows
        if page.next_cursor is None:
            return rows, page
        cursor = page.next_cursor
    raise AssertionError("paging did not end")


# --- filters and cursors --------------------------------------------------------------------------

def test_a_filter_refuses_what_it_does_not_know_and_hashes_the_same_question_alike():
    with pytest.raises(CaseStrataError) as found:
        Filter.of({"host": "ws01"})  # misspelt: would narrow nothing
    assert found.value.code == "E_INVALID_PARAMS"
    for bad in ({"hosts": [""]}, {"hosts": [True]}, {"from_us": 5, "to_us": 5}, {"attrs": {"a.b": "1"}},
                {"origins": ["mine"]}, {"contains": ""}):
        with pytest.raises(CaseStrataError):
            Filter.of(bad)
    assert Filter.of({"hosts": ["b", "a"]}).sha256() == Filter.of({"hosts": ["a", "b", "a"]}).sha256()
    assert Filter.of({"hosts": ["a"]}).sha256() != Filter.of({"hosts": ["a"], "lanes": ["auth"]}).sha256()


def test_a_cursor_is_bound_to_its_question():
    key = Filter.of({"hosts": ["a"]}).sha256()
    cursor = encode_cursor(key, Position("timed", (5, 9), 3))
    assert decode_cursor(cursor, key) == Position("timed", (5, 9), 3)
    for bad, filter_key in ((cursor, Filter().sha256()), ("not-a-cursor", key), (cursor[:-4], key),
                            (encode_cursor(key, Position("untimed", (1, 2), 3)), key)):
        with pytest.raises(CaseStrataError) as found:
            decode_cursor(bad, filter_key)
        assert found.value.code == "E_CURSOR_INVALID"
        assert not any("a" <= c <= "z" for c in found.value.message)   # said in Korean, as the rest


def test_an_unknown_filter_field_is_refused_with_the_fields_there_are():
    with pytest.raises(CaseStrataError) as found:
        Filter.of({"host": ["a"]})
    assert found.value.detail["fields"] == ["host"] and "hosts" in found.value.detail["allowed"]


# --- paging ---------------------------------------------------------------------------------------

def test_rows_come_in_time_order_then_the_untimed_and_every_page_joins_up(case):
    case.stream([rec("3", at=T0 + 3 * SECOND), rec("1", at=T0 + SECOND), rec("u", at=None),
                 rec("2", at=T0 + 2 * SECOND), rec("2b", at=T0 + 2 * SECOND)])
    with reader(case) as conn:
        rows, last = every(conn, store_query.select_events, limit=2)
        whole = store_query.select_events(conn)
    assert [r["summary"] for r in rows] == ["logon"] * 5
    assert [r["ts_us"] for r in rows] == [T0 + SECOND, T0 + 2 * SECOND, T0 + 2 * SECOND, T0 + 3 * SECOND, None]
    assert len({r["cite"] for r in rows}) == 5 and rows[-1]["ts_naive_us"] == T0
    assert (whole.total, whole.total_kind, whole.scan_complete, whole.has_more) == (5, "exact", True, False)
    assert last.next_cursor is None and not last.has_more


def test_a_window_leaves_the_untimed_out_and_says_how_many(case):
    case.stream([rec("1", at=T0), rec("2", at=T0 + 10 * SECOND), rec("u", at=None)])
    with reader(case) as conn:
        page = store_query.select_events(conn, {"from_us": T0, "to_us": T0 + SECOND})
    assert (page.total, page.total_kind, page.excluded) == (1, "exact", {"no_time": 1})


def test_rows_of_an_unsealed_stream_are_not_seen(case):
    case.stream([rec("1")])
    case.stream([rec("2", at=T0 + SECOND)], seal=False)
    with reader(case) as conn:
        page = store_query.select_events(conn)
    assert page.total == 1 and len(page.rows) == 1


def test_filters_narrow_by_host_channel_account_ip_hash_and_origin(case):
    case.stream([rec("a", columns={"event_code": "4624", "target_account": "alice", "src_ip": "10.0.0.5",
                                   "file_hash": "ABCDEF"}),
                 rec("b", host="WS02", columns={"event_code": "4625", "actor_account": "alice"}),
                 rec("c", channel="System", columns={"event_code": "7045"})])
    with reader(case) as conn:
        def n(**f):
            return store_query.select_events(conn, f).total
        assert n(hosts=["ws02"]) == 1 and n(channels=["System"]) == 1 and n(accounts=["alice"]) == 2
        assert n(ips=["10.0.0.5"]) == 1 and n(hashes=["abcdef"]) == 1 and n(event_codes=["4624", "7045"]) == 2
        assert n(origins=["query_export"]) == 0 and n(targets=["alice"], hosts=["ws02"]) == 0


def test_an_attribute_predicate_scans_and_stops_at_its_budget_without_losing_a_row(case, monkeypatch):
    case.stream([rec(str(i), at=T0 + i * SECOND, attrs={"logon_kind": "3" if i % 2 else "2"}) for i in range(12)])
    clock = [0.0]

    def tick():
        clock[0] += 1.0
        return clock[0]

    @contextmanager
    def never(conn, at):
        yield

    monkeypatch.setattr(store_query.time, "monotonic", tick)
    monkeypatch.setattr(store_query, "_deadline", never)
    monkeypatch.setattr(store_query, "COUNT_CHUNK", 1)
    with reader(case) as conn:
        first = store_query.select_events(conn, {"attrs": {"logon_kind": "3"}}, budget=4.0)
        assert first.has_more and not first.scan_complete and first.total_kind in ("lower_bound", "unknown")
        rows, last = every(conn, store_query.select_events, flt={"attrs": {"logon_kind": "3"}}, budget=4.0)
    assert sorted(int(r["attrs"]["logon_kind"]) for r in rows) == [3] * 6
    assert len({r["cite"] for r in rows}) == 6
    assert (last.total, last.total_kind, last.scan_complete) == (6, "exact", True)


def test_says_none_only_when_the_count_is_exact_the_scan_whole_and_the_units_complete(case):
    case.stream([rec("1")])
    with reader(case) as conn:
        assert store_query.select_events(conn, {"event_codes": ["9999"]}).says_none
    case.pending()
    with reader(case) as conn:
        page = store_query.select_events(conn, {"event_codes": ["9999"]})
    assert page.total == 0 and page.completeness == "unknown" and not page.says_none


def test_a_cursor_from_before_new_evidence_still_works_and_says_so(case):
    case.stream([rec(str(i), at=T0 + i * SECOND) for i in range(3)])
    with reader(case) as conn:
        first = store_query.select_events(conn, limit=2)
    case.stream([rec("x", at=T0 + 9 * SECOND)])
    with reader(case) as conn:
        second = store_query.select_events(conn, limit=2, cursor=first.next_cursor)
    assert second.generation_changed and [r["ts_us"] for r in second.rows] == [T0 + 2 * SECOND, T0 + 9 * SECOND]


def test_one_event_by_its_citation(case):
    case.stream([rec("1", columns={"event_code": "4624", "pid": 4})])
    with reader(case) as conn:
        (row,) = store_query.select_events(conn).rows
        assert store_query.get_event(conn, row["cite"])["pid"] == 4
        assert store_query.get_event(conn, "ev:" + "0" * 32) is None
        with pytest.raises(CaseStrataError):
            store_query.get_event(conn, "fs:" + "0" * 32)
        assert store_query.count_events(conn).total == 1


# --- search ---------------------------------------------------------------------------------------

def searched(case, text, mode="word", **kw):
    with reader(case) as conn:
        rows, last = every(conn, lambda c, cursor=None: search(c, text, mode, cursor=cursor, **kw))
    return sorted(r["cite"] for r in rows), last


def cites_of(case, refs):
    with reader(case) as conn:
        rows = store_query.select_events(conn).rows
    by_ref = {}
    for row in rows:
        by_ref.setdefault(row["ts_us"], row["cite"])
    return sorted(by_ref[T0 + int(r) * SECOND] for r in refs)


def test_words_are_anded_and_or_and_not_and_prefixes_work(case):
    case.stream([rec("1", at=T0 + SECOND, fields={"m": "alpha beta"}),
                 rec("2", at=T0 + 2 * SECOND, fields={"m": "alpha gamma"}),
                 rec("3", at=T0 + 3 * SECOND, fields={"m": "betamax"})])
    assert searched(case, "alpha beta")[0] == cites_of(case, "1")
    assert searched(case, "beta OR gamma")[0] == cites_of(case, "12")
    assert searched(case, "alpha NOT gamma")[0] == cites_of(case, "1")
    assert searched(case, "beta*")[0] == cites_of(case, "13")
    rows, last = searched(case, "ALPHA")
    assert rows == cites_of(case, "12") and (last.total, last.total_kind) == (2, "exact")


def test_a_korean_word_finds_the_word_with_its_particle(case):
    case.stream([rec("1", at=T0 + SECOND, fields={"m": "관리자가 로그인했다"})])
    assert searched(case, "관리자")[0] == cites_of(case, "1")


def test_search_text_is_never_read_as_index_syntax():
    expression, phrases = parse('a" AND "b NEAR(x) col:y ^z')
    assert "NEAR(" not in expression and ":" not in expression and "^" not in expression
    for bad in ("OR alpha", "alpha AND", "", "   ", "x" * 1001, '"a b" OR c'):
        with pytest.raises(CaseStrataError):
            parse(bad)


def test_a_phrase_needs_its_words_side_by_side(case):
    case.stream([rec("1", at=T0 + SECOND, fields={"m": "net user admin /add"}),
                 rec("2", at=T0 + 2 * SECOND, fields={"m": "user net admin"})])
    rows, last = searched(case, '"net user"')
    assert rows == cites_of(case, "1") and (last.total, last.total_kind) == (1, "exact")
    assert searched(case, "net user", mode="phrase")[0] == cites_of(case, "1")


def test_a_phrase_past_its_candidate_budget_stops_and_says_so(case, monkeypatch):
    case.stream([rec(str(i), at=T0 + i * SECOND, fields={"m": "net user x"}) for i in range(1, 4)])
    monkeypatch.setattr(search_mod, "PHRASE_CANDIDATES", 1)
    with reader(case) as conn:
        page = search(conn, '"net user"')
    assert len(page.rows) == 1 and page.has_more and not page.scan_complete and page.total_kind != "exact"


def test_part_of_a_word_is_found_by_a_substring_search(case):
    case.stream([rec("1", at=T0 + SECOND, columns={"event_code": "1", "command_line": "C:\\t\\Mimikatz.exe x"}),
                 rec("2", at=T0 + 2 * SECOND)])
    assert searched(case, "katz")[0] == []
    rows, last = searched(case, "KATZ", mode="substring")
    assert rows == cites_of(case, "1") and last.total == 1


# --- the raw view ---------------------------------------------------------------------------------

def test_a_raw_record_is_one_at_a_time_marked_as_evidence_and_cut_out_loud(case, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 1)  # the unsealed stream's row is written before its seal
    case.stream([rec("1", fields={"m": "x" * 100})])
    case.stream([rec("2", at=T0 + SECOND)], seal=False)
    with reader(case) as conn:
        (row,) = store_query.select_events(conn).rows
        whole = raw_view.raw(conn, row["cite"])
        cut = raw_view.raw(conn, row["cite"], limit=10)
        hidden = conn.execute("SELECT event_uid FROM events WHERE stream_id = 2").fetchone()[0]
        with pytest.raises(CaseStrataError) as found:
            raw_view.raw(conn, "ev:" + hidden.hex())
    assert whole.untrusted_evidence and not whole.clipped and '"m"' in whole.text
    assert cut.clipped and len(cut.text) == 10 and cut.size == whole.size
    assert found.value.code == "E_NOT_FOUND"


def test_raw_records_unpack_from_every_codec():
    data = b"the same bytes " * 20
    shared = b"the same bytes "
    deflater = zlib.compressobj(zdict=shared)
    assert rawstore.decode(1, deflater.compress(data) + deflater.flush(), shared) == data
    assert rawstore.decode(1, zlib.compress(data)) == data
    zstandard = pytest.importorskip("zstandard")
    assert rawstore.decode(2, zstandard.ZstdCompressor().compress(data)) == data
    with pytest.raises(CaseStrataError):
        rawstore.decode(7, b"")


# --- completeness ---------------------------------------------------------------------------------

def measured(case, **f):
    with reader(case) as conn:
        return coverage.measure(conn, Filter.of(f))


def test_a_whole_unit_is_complete(case):
    case.stream([rec("1")])
    found = measured(case)
    assert found.completeness == "complete" and found.units[0].streams == {"completed": 1}


def test_a_lost_chunk_or_a_partial_stream_makes_it_incomplete(case):
    case.stream([rec("1")], lost=2)
    found = measured(case)
    assert found.completeness == "incomplete"
    assert "partial_stream" in found.reasons and "gap:chunk_lost" in found.reasons


def test_a_gap_counts_only_where_it_meets_the_window(case):
    case.stream([rec("1", at=T0, attrs={"record_id": 1}), rec("2", at=T0 + 10 * SECOND, attrs={"record_id": 5})])
    assert measured(case).completeness == "incomplete"
    assert measured(case, from_us=T0 + 20 * SECOND).completeness == "complete"
    assert measured(case, from_us=T0 + 5 * SECOND, to_us=T0 + 6 * SECOND).reasons == ("gap:record_id_jump",)


def test_what_is_not_read_yet_makes_it_unknown_and_a_known_loss_wins(case):
    case.stream([rec("1")])
    case.pending()
    assert measured(case).completeness == "unknown"
    out = case.open()
    writer.abandon(case.conn, out._stream.stream_id, "failed", "worker_died")
    case.conn.execute("UPDATE streams SET host_id = (SELECT host_id FROM hosts WHERE name = 'ws01') "
                      "WHERE state = 'failed'")
    found = measured(case)
    assert found.completeness == "incomplete" and "lost:failed" in found.reasons


def test_a_failure_on_no_known_host_is_a_doubt_and_another_kind_is_none(case):
    case.stream([rec("1")])
    out = case.open("auditd")
    writer.abandon(case.conn, out._stream.stream_id, "failed", "worker_died")
    # an auditd failure says nothing of the EVTX unit; of the whole case it is a loss (docs/PATCHES.md, patch 3)
    assert measured(case, artifacts=["evtx"]).completeness == "complete"
    whole = measured(case)
    assert whole.completeness == "incomplete" and "lost:failed" in whole.reasons
    out = case.open("evtx")
    writer.abandon(case.conn, out._stream.stream_id, "failed", "worker_died")
    found = measured(case, artifacts=["evtx"])
    assert found.completeness == "unknown" and "maybe_lost:failed" in found.reasons


def test_only_derived_units_never_make_a_query_complete(case):
    case.stream([rec("1", derived=True)], root=case.export_root)  # every stream of an export root is an export
    found = measured(case)
    assert found.completeness == "unknown" and found.reasons == ("no_observed_unit",)
    assert found.units[0].coverage_basis in ("declared", "none")
    case.stream([rec("2")])
    assert measured(case).completeness == "complete"


def test_a_stream_nobody_can_classify_is_counted_not_held_against_completeness(case):
    case.stream([rec("1")])
    stream_id = case.pending("blob.bin")
    writer.close_unread(case.conn, stream_id, "unsupported")
    found = measured(case)
    assert found.completeness == "complete" and found.unclassified == 1
