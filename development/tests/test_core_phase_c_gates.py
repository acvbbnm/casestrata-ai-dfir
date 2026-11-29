"""Phase C exit gates (docs/spec/05_DESIGN_SPEC.md 16): the accuracy bench's engine layer, the absence
counterexamples, and queries that never cut silently. The gates of the converted analysis modules
(homonyms, shared addresses) are with those modules' tests."""
from contextlib import contextmanager

from casestrata.core import accuracy, expect
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec


def test_the_engine_layer_says_no_wrong_absent_and_finds_every_right_one(tmp_path):
    report = accuracy.run(tmp_path)
    failed = [o for o in report.outcomes if o.got != o.expected or o.missing_codes]
    assert failed == []
    assert report.passed and report.wrong_absent == 0 and report.absent_recall == 1.0
    assert report.absent_expected >= 3   # a gate an always-unverifiable engine would fail


def test_the_absence_counterexamples_of_the_gate_are_all_in_the_set():
    names = {case.name: case for case in accuracy.CASES}
    required = {"audit_off": "event_not_logged",          # an event off by default
                "records_missing": "log_gap", "log_cleared": "log_cleared",   # gaps
                "ingest_running": "incomplete_ingest",     # still ingesting
                "export_filtered": "derived_source"}       # a filtered export
    for name, code in required.items():
        assert names[name].result == "unverifiable" and code in names[name].codes


def test_a_free_predicate_is_a_counterexample_too(tmp_path):
    case = Case(tmp_path)
    case.stream([rec("1")])
    with reader(case) as conn:
        verdict = expect.evaluate_free(conn, {"hosts": ["ws01"], "event_codes": ["9999"]},
                                       {"from_us": T0 - SECOND, "to_us": T0 + SECOND})
    case.close()
    assert verdict.result == "unverifiable" and verdict.reasons[0]["code"] == "free_predicate"


# --- no silent cut (the Evidence Atlas counterexamples, on the query layer) --------------------------------

def test_a_scan_that_runs_out_of_time_says_lower_bound_and_carries_on(tmp_path, monkeypatch):
    case = Case(tmp_path)
    case.stream([rec(str(i), at=T0 + i * SECOND, attrs={"logon_kind": "3"}) for i in range(30)])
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
        page = store_query.select_events(conn, {"attrs": {"logon_kind": "3"}}, budget=5.0)
    case.close()
    assert page.total_kind != "exact" and not page.scan_complete and page.has_more and page.next_cursor
    assert not page.says_none


def test_a_page_limit_is_paging_not_a_cut(tmp_path):
    case = Case(tmp_path)
    case.stream([rec(str(i), at=T0 + i * SECOND) for i in range(5)])
    with reader(case) as conn:
        page = store_query.select_events(conn, limit=2)
    case.close()
    assert len(page.rows) == 2 and page.has_more and page.total == 5 and page.total_kind == "exact"
    assert page.scan_complete


def test_zero_rows_while_ingesting_never_reads_as_none(tmp_path):
    case = Case(tmp_path)
    case.stream([rec("1")])
    case.pending()
    with reader(case) as conn:
        page = store_query.select_events(conn, {"event_codes": ["4720"]})
    case.close()
    assert page.total == 0 and page.total_kind == "exact" and page.completeness == "unknown" and not page.says_none
