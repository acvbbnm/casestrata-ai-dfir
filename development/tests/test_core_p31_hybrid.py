"""Patch 3-1, the links between the premises and the cloud (``lateral.hybrid_pivot``) on a case of size.

Three faults, each seen or reproduced on real evidence:

    a case of cloud audit records alone (1.2 million of them) was read twice over: the cloud's side, then
      "everything", every row of which was the cloud's and was thrown away in Python. Fifteen seconds of
      every first brief
    every cloud record of a write or a read (``GetObject`` is one) walked every record of the premises to
      look for a staging tool: 200,000 by 200,000 steps of Python
    a link was kept for each pair of records: an address or an account both sides share (a NAT, a service
      account) made one for every pair, and nothing bounded how far apart two homonyms could be

    with nothing of the premises in the case it answers at once, and says so (``no_onprem_evidence``)
    the premises' side is asked of the database without the cloud's artifacts
    the records of a key are kept by machine in time order: a cloud record looks at the nearest of them
      and counts the rest (``Pivot.count``), and a link is one line for (bridge, value, machine, cloud actor)
    two records that share only a name link when they are within two days' worth of windows; a credential
      (an access key, an ARN) links whenever
    the pairing stops at the budget like the scans do, and says so
"""
from __future__ import annotations

import time
from collections import Counter

import pytest

from casestrata.core.analysis import lateral
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

MINUTE = 60 * SECOND
DAY = 24 * 60 * MINUTE
NAT = "93.184.216.34"       # a public address (documentation ranges are not global, and link nothing)
KEY = "AKIAIOSFODNN7EXAMPLE"
HOSTS = ("ws01", "ws02", "srv03")


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def trail(n: int, *, at: int, code: str = "GetObject", actor: str = "arn:aws:iam::123456789012:user/svc",
          address: str | None = NAT, **more):
    columns = {"event_code": code, "actor_account": actor, **({"src_ip": address} if address else {}), **more}
    return rec(f"t{n}", host="123456789012", at=at, artifact="cloudtrail", channel="us-east-1", lane="cloud", columns=columns)


def started(n: int, host: str, *, at: int, process: str = "svchost.exe", account: str = "CORP\\kim", **more):
    return rec(f"p{n}", host=host, at=at, lane="process", columns={
        "event_code": "4688", "event_type": "process_start", "process_name": process, "actor_account": account, **more})


def statements(conn, run):
    """What ``run`` asked of the database, statement by statement."""
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    try:
        out = run()
    finally:
        conn.set_trace_callback(None)
    return out, seen


# --- a case of the cloud alone -------------------------------------------------------------------------

def test_a_case_with_nothing_of_the_premises_answers_at_once_and_says_so(case):
    case.stream([trail(n, at=T0 + n * SECOND) for n in range(200)], artifact="cloudtrail")
    with reader(case) as conn:
        found, asked = statements(conn, lambda: lateral.hybrid_pivot(conn))
        now = store_query.generation(conn)
    assert found.items == () and [n["code"] for n in found.notes] == ["no_onprem_evidence"]
    # no row of the events was read to say so (the measure of the units looks a restart up beside a gap
    # where a log stopped: that statement names the table and reads nothing here)
    assert not [sql for sql in asked if "FROM events" in sql and "FROM unit_gaps" not in sql], asked
    assert found.scan.complete and found.scan.rows_considered == 0
    # and it is still an answer about this evidence: its generation and how whole it was read
    assert found.generation == now and found.completeness == "complete"
    assert {u.artifact for u in found.coverage} == {"cloudtrail"}


def test_a_case_with_no_cloud_audit_still_says_that(case):
    case.stream([started(n, "ws01", at=T0 + n * SECOND) for n in range(5)])
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    assert found.items == () and [n["code"] for n in found.notes] == ["no_cloud_audit"]


# --- the premises' side is asked without the cloud's artifacts -----------------------------------------

def test_the_premises_side_is_read_without_the_cloud_s_records(case):
    case.stream([trail(n, at=T0 + n * SECOND) for n in range(50)], artifact="cloudtrail")
    case.stream([started(n, "ws01", at=T0 + n * SECOND) for n in range(3)])
    with reader(case) as conn:
        found, asked = statements(conn, lambda: lateral.hybrid_pivot(conn))
    # fifty of the cloud and three of the premises: the cloud's fifty are not read a second time
    assert found.scan.rows_considered == 53 and found.scan.complete
    pages = [sql for sql in asked if sql.lstrip().startswith("SELECT e.event_id, e.ts_us")]
    assert pages and all("e.artifact IN (" in sql for sql in pages)
    assert sum("'cloudtrail'" in sql for sql in pages) == sum("'evtx'" not in sql for sql in pages)


def test_a_filter_that_names_cloud_artifacts_alone_reads_nothing_of_the_premises(case):
    case.stream([trail(n, at=T0 + n * SECOND) for n in range(10)], artifact="cloudtrail")
    case.stream([started(n, "ws01", at=T0 + n * SECOND, command_line=f"aws configure set {KEY}") for n in range(3)])
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn, {"artifacts": ["cloudtrail"]})
    assert found.items == () and found.scan.rows_considered == 10


# --- staging: a cloud action does not walk every record of the premises --------------------------------

class Counted(dict):
    """A row that counts how often it is asked for a value."""
    asked = Counter()

    def get(self, key, default=None):
        Counted.asked["get"] += 1
        return dict.get(self, key, default)


def counted_scans(monkeypatch):
    real = store_query.scan

    def scan(conn, flt=None, **options):
        found = real(conn, flt, **options)
        return store_query.Scanned(tuple(Counted(row) for row in found.rows), found.scan, found.completeness,
                                   found.coverage, found.generation)
    Counted.asked.clear()
    monkeypatch.setattr(lateral.q, "scan", scan)


def test_staging_before_a_cloud_action_is_found_without_walking_the_premises_for_each(case, monkeypatch):
    """4,000 reads of a bucket and 4,000 processes on three machines, three of them rclone: as it was, each
    read walked all 4,000 (16 million steps)."""
    rows = 4000
    case.stream([trail(n, at=T0 + 10 * MINUTE + n * SECOND, address=None) for n in range(rows)], artifact="cloudtrail")
    procs = [started(n, HOSTS[n % 3], at=T0 + n * SECOND) for n in range(rows)]
    for n, host in enumerate(HOSTS):                             # one rclone on each machine, in the first minutes
        procs[n] = started(n, host, at=T0 + n * MINUTE, process="rclone.exe")
    case.stream(procs)
    counted_scans(monkeypatch)
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    staged = [p for p in found.items if p.bridge == "cloud_staging_sequence"]
    assert sorted(p.onprem.host for p in staged) == sorted(HOSTS)          # one line a machine, not one a pair
    assert all(p.value == "rclone.exe->GetObject" and p.confidence == "medium" and p.count > 1 for p in staged)
    # each line stands for the reads within the window after that machine's rclone
    assert sum(p.count for p in staged) == sum(
        sum(1 for n in range(rows) if 0 <= (10 * MINUTE + n * SECOND) - at <= 30 * MINUTE) for at in (0, MINUTE, 2 * MINUTE))
    # the nearest pair stands for the line: the first read after the tool ran
    assert min(p.delta_s for p in staged) == 8 * 60.0
    assert Counted.asked["get"] < 60 * 2 * rows, Counted.asked


# --- a link is one line for a machine and an actor, and counts its pairs -------------------------------

def test_an_address_and_an_account_both_sides_share_make_a_line_a_machine_not_a_line_a_pair(case, monkeypatch):
    """A NAT address and a service account: 300 records on three machines, 300 of the cloud, all within
    minutes. As it was: 180,000 links, one for each pair on each of two bridges."""
    case.stream([rec(f"v{n}", host=HOSTS[n % 3], at=T0 + n * SECOND, artifact="csv", channel="vpn.csv", lane="auth",
                     columns={"event_code": "login", "target_account": "svc", "src_ip": NAT}) for n in range(300)], artifact="csv")
    case.stream([trail(n, at=T0 + 150 * SECOND + n * SECOND, actor="svc") for n in range(300)], artifact="cloudtrail")
    counted_scans(monkeypatch)
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    lines = Counter((p.bridge, p.value, p.onprem.host, p.cloud.who) for p in found.items)
    assert lines == Counter({(bridge, value, host, "svc"): 1 for bridge, value in (("shared_ip", NAT), ("shared_identity", "svc"))
                             for host in HOSTS})
    assert all(p.count == 100 * 300 for p in found.items)        # every pair is counted, none is a line of its own
    assert all(p.delta_s is not None and p.delta_s <= 2.0 for p in found.items)      # the nearest pair stands for it
    assert all(not p.corroborated_identity and p.confidence == "medium" for p in found.items)
    assert Counted.asked["get"] < 400 * 600, Counted.asked       # not 90,000 pairs looked at one by one


def test_one_pair_is_a_line_that_counts_one(case):
    case.stream([rec("v", host="vpn01", at=T0, artifact="csv", channel="vpn.csv", lane="auth",
                     columns={"event_code": "login", "target_account": "bob", "src_ip": NAT})], artifact="csv")
    case.stream([trail(1, at=T0 + 100 * SECOND, code="ConsoleLogin", actor="arn:aws:iam::123456789012:user/carol")],
                artifact="cloudtrail")
    with reader(case) as conn:
        (pivot,) = lateral.hybrid_pivot(conn).items
    assert (pivot.bridge, pivot.count, pivot.delta_s) == ("shared_ip", 1, 100.0)


# --- how far apart two records may be ------------------------------------------------------------------

def test_a_name_both_sides_share_links_only_within_two_days_of_windows(case):
    case.stream([rec("v", host="vpn01", at=T0, artifact="csv", channel="vpn.csv", lane="auth",
                     columns={"event_code": "login", "target_account": "alex"})], artifact="csv")
    case.stream([trail(1, at=T0 + 3 * DAY, code="ConsoleLogin", actor="alex", address=None),
                 trail(2, at=T0 + 6 * 60 * MINUTE, code="ConsoleLogin", actor="alex", address=None)], artifact="cloudtrail")
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    (pivot,) = found.items                                       # the one six hours on; three days on is no link
    assert (pivot.bridge, pivot.confidence, pivot.count, pivot.delta_s) == ("shared_identity", "low", 1, 6 * 3600.0)


def test_a_credential_both_sides_name_links_however_far_apart(case):
    """Within what is read of the premises (the span of the cloud's records and a day each side), a key
    typed on a workstation and used twenty days later is the same key: no window is asked of it."""
    case.stream([started(1, "ws01", at=T0, command_line=f"aws configure set aws_access_key_id {KEY}")])
    case.stream([trail(0, at=T0 + MINUTE, code="DescribeRegions", actor="someone", address=None),
                 trail(1, at=T0 + 20 * DAY, code="ListBuckets", actor=f"arn:aws:iam::123456789012:user/backup ({KEY})",
                       address=None)], artifact="cloudtrail")
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    (pivot,) = [p for p in found.items if p.value == KEY.lower()]
    assert pivot.corroborated_identity and pivot.confidence == "high" and pivot.count == 1


def test_a_session_both_sides_carry_links_only_within_two_days_of_windows(case):
    case.stream([rec("s1", host="ws01", at=T0, columns={"event_code": "4624", "event_type": "logon", "session_id": "sess-77"})])
    case.stream([trail(0, at=T0 + MINUTE, code="DescribeRegions", actor="someone", address=None),
                 trail(1, at=T0 + 3 * DAY, session_id="sess-77", actor="x", address=None)], artifact="cloudtrail")
    with reader(case) as conn:
        assert not [p for p in lateral.hybrid_pivot(conn).items if p.bridge == "shared_session"]


# --- the pairing stops at the budget -------------------------------------------------------------------

def test_the_pairing_stops_at_the_budget_and_says_so(case, monkeypatch):
    case.stream([rec(f"v{n}", host="vpn01", at=T0 + n * SECOND, artifact="csv", channel="vpn.csv", lane="auth",
                     columns={"event_code": "login", "target_account": "svc", "src_ip": NAT}) for n in range(50)], artifact="csv")
    case.stream([trail(n, at=T0 + n * SECOND, actor="svc") for n in range(2000)], artifact="cloudtrail")
    real_scan, clock = store_query.scan, {"step": 0.0, "late": 0.0}

    def scan(conn, flt=None, **options):
        found = real_scan(conn, flt, **{**options, "budget": 30.0})      # the scans themselves get to their end
        if flt and "cloudtrail" not in (flt.get("artifacts") or ()):
            clock["step"] = 2.0                         # ... and from then on every look at the clock is two seconds on
        return found

    def slow_clock():
        clock["late"] += clock["step"]
        return real_clock() + clock["late"]
    real_clock = time.monotonic
    monkeypatch.setattr(lateral.q, "scan", scan)
    monkeypatch.setattr(time, "monotonic", slow_clock)
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn, budget=5.0)
    monkeypatch.undo()
    # the pairing has what the scans left of the budget (a quarter of it at least): it began, and stopped
    assert found.scan.complete is False and found.scan.stopped_by == "time_budget"
    assert any(n["code"] == "scan_incomplete" and n["stopped_by"] == "time_budget" for n in found.notes)
    assert found.scan.rows_considered == 2050           # all of both sides was read: it is the pairing that stopped
    assert 0 < sum(p.count for p in found.items) < 50 * 2000
