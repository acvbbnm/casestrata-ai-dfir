"""The second alpha test (2026-12-02): on a case of 1.94 million cloud events the brief took 8.7 to 16.5
seconds, and going to the other tab of the screen and back worked it out again every time.

The viewer keeps the brief it made while what it is made from is the same: the evidence (its generation
and the ledger of its streams), the filter, the pins a person holds and the identities a person mapped.
Anything of these changing makes it anew.
"""
from __future__ import annotations

from contextlib import closing

import pytest

from casestrata.core import board, connect, viewer
from query_case import SECOND, T0, Case, reader, rec
from test_core_viewer import q


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.rules(("r1", "odd logon", "high"))
    made.stream([rec("1", at=T0, rules=("r1",)), rec("2", at=T0 + SECOND)])
    yield made
    made.close()


@pytest.fixture
def counted(monkeypatch):
    calls: list[object] = []
    real = viewer.triage.brief

    def brief(*args, **kwargs):
        calls.append(args[1] if len(args) > 1 else None)
        return real(*args, **kwargs)

    monkeypatch.setattr(viewer.triage, "brief", brief)
    return calls


def brief(app, query: str = ""):
    status, body = app.answer("GET", "/api/triage", query)
    assert status == 200, body
    return body


def test_the_brief_is_made_once_while_the_evidence_is_the_same(case, counted):
    app = viewer.App(case.dir)
    first = brief(app)
    again = brief(app)
    assert len(counted) == 1                                   # it was made again for every look
    assert again == first and [f["kind"] for f in first["items"]].count("detection") == 1


def test_new_evidence_makes_the_brief_anew(case, counted):
    app = viewer.App(case.dir)
    before = brief(app)
    case.stream([rec("3", at=T0 + 2 * SECOND, host="ws02", rules=("r1",))])
    after = brief(app)
    assert len(counted) == 2
    assert after["generation"] > before["generation"]
    assert {f["host"] for f in after["items"] if f["kind"] == "detection"} == {"ws01", "ws02"}


def test_a_file_found_and_not_read_yet_makes_the_brief_anew(case, counted):
    """The ledger changes before the generation does: what is still unread is said in the completeness."""
    app = viewer.App(case.dir)
    assert brief(app)["completeness"] == "complete"
    case.pending("later.evtx")
    assert brief(app)["completeness"] == "unknown" and len(counted) == 2


def test_a_pin_of_a_person_makes_the_brief_anew(case, counted):
    app = viewer.App(case.dir)
    first = brief(app)
    cite = next(f for f in first["items"] if f["kind"] == "detection")["cites"][0]
    with closing(connect.open_analysis(case.dir, "viewer")) as an, reader(case) as ev:
        board.pin(an, ev, cite, "사람이 본 것", origin="human")
    second = brief(app)
    assert len(counted) == 2
    assert next(f for f in second["items"] if f["kind"] == "detection")["tier"] == "analyst_verified"
    brief(app)
    assert len(counted) == 2


def test_each_filter_has_its_own_brief(case, counted):
    app = viewer.App(case.dir)
    whole = brief(app)
    one = brief(app, q(filter={"hosts": ["nobody"]}))
    assert len(counted) == 2 and whole["items"] and not [f for f in one["items"] if f["kind"] == "detection"]
    brief(app, q(filter={"hosts": ["nobody"]}))
    brief(app)
    assert len(counted) == 2


def test_rules_matched_again_make_the_brief_anew(case, counted):
    """Matching the rules again (``rescan_rules``, with a folder of rules added) writes the detections
    anew and moves neither the generation nor the ledger: the brief kept showed the old detections."""
    from casestrata.core import normalize, rules
    from casestrata.core.ingest import detections

    app = viewer.App(case.dir)
    assert [f["kind"] for f in brief(app)["items"]].count("detection") == 1
    shipped = rules.builtin(normalize.default())
    detections.rescan(case.conn, shipped, detections.ensure(case.conn, shipped))     # no rule shipped is for these two
    after = brief(app)
    assert len(counted) == 2
    assert [f["kind"] for f in after["items"]].count("detection") == 0


def test_a_brief_the_time_budget_cut_is_kept_until_a_person_asks_for_it_again(case, monkeypatch):
    """On 1.2 million cloud events one analysis of the brief stops at its time budget at every look
    (flaws-cloudtrail, measured): not kept for that, the brief took its fifteen seconds at every return
    to the tab, which is the fault this cache is for. It is kept as it says it is (cut, by the time),
    and a person who wants it worked out again asks for that (``fresh=1``): what that makes is kept."""
    budgets = [0.0]                                             # the first is cut at once, the next has its time
    real = viewer.triage.brief
    calls = []

    def brief_of(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs, **({"budget": budgets.pop()} if budgets else {}))

    monkeypatch.setattr(viewer.triage, "brief", brief_of)
    app = viewer.App(case.dir)
    cut = brief(app)
    assert not cut["scan"]["complete"] and cut["scan"]["stopped_by"] == "time_budget"
    assert brief(app) == cut and len(calls) == 1                # the other tab and back does not wait again
    whole = brief(app, q(fresh=1))
    assert len(calls) == 2 and whole["scan"]["complete"]
    assert [f["kind"] for f in whole["items"]].count("detection") == 1
    assert brief(app) == whole and len(calls) == 2              # the one made again is the one kept


def test_a_brief_asked_for_again_is_made_again_whatever_is_kept(case, counted):
    app = viewer.App(case.dir)
    first = brief(app)
    assert brief(app, q(fresh=1)) == first and len(counted) == 2
    brief(app)
    assert len(counted) == 2 and len(app._kept["triage"]) == 1


def test_a_brief_cut_by_the_rows_and_by_the_time_says_the_time(case, monkeypatch):
    """On a large case the scan of the detections stops at its row budget and the analyses after it at
    the time budget. The brief said only the first of the two (``row_budget``). The time budget is the
    one said: it is the one that another look can do better, and the screen offers that look for it.
    The brief is kept all the same."""
    from casestrata.core.store import query as store_query

    real_scan = store_query.scan

    def scan(conn, flt=None, *, budget=store_query.SCAN_BUDGET_S, rows=store_query.SCAN_ROWS, **more):
        cut = isinstance(flt, dict) and flt.get("detected")     # the row budget, as on two million events
        return real_scan(conn, flt, budget=budget, rows=1 if cut else rows, **more)

    monkeypatch.setattr(store_query, "scan", scan)
    tri = viewer.triage
    for module, name in ((tri.contradictions, "detect"), (tri.lateral, "lateral_movement"),
                         (tri.lateral, "hybrid_pivot"), (tri.anomaly, "detect")):
        real = getattr(module, name)
        monkeypatch.setattr(module, name, lambda *a, _real=real, **kw: _real(*a, **{**kw, "budget": 0.0}))
    calls = []
    real_brief = tri.brief
    monkeypatch.setattr(tri, "brief", lambda *a, **kw: (calls.append(1), real_brief(*a, **kw))[1])
    case.stream([rec(str(n), at=T0 + n * SECOND, rules=("r1",)) for n in range(3, 7)])
    app = viewer.App(case.dir)
    cut = brief(app)
    assert not cut["scan"]["complete"] and cut["scan"]["stopped_by"] == "time_budget"
    assert {n["stopped_by"] for n in cut["notes"] if n["code"] == "scan_incomplete"} >= {"row_budget", "time_budget"}
    assert brief(app) == cut and len(calls) == 1


def test_the_brief_is_not_made_inside_one_long_read(case, monkeypatch):
    """Ten seconds and more of work in one read transaction keep the WAL from being checkpointed while
    the engine writes (design spec 8.2 rule 9): only the key of the brief is read in one."""
    inside = []
    real = viewer.triage.brief

    def brief_of(ev, *args, **kwargs):
        inside.append(ev.in_transaction)
        return real(ev, *args, **kwargs)

    monkeypatch.setattr(viewer.triage, "brief", brief_of)
    brief(viewer.App(case.dir))
    assert inside == [False]


def test_only_a_few_briefs_are_kept(case, counted):
    app = viewer.App(case.dir)
    for n in range(viewer.KEPT + 3):
        brief(app, q(filter={"hosts": [f"h{n}"]}))
    assert len(app._kept["triage"]) == viewer.KEPT
    brief(app, q(filter={"hosts": ["h0"]}))                    # the oldest was let go
    assert len(counted) == viewer.KEPT + 4
