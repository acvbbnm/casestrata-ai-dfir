"""Patch 4, part 2-2: what the analyses leave to the database.

- The brief has one time budget, shared by what it is made of.
- The summary of a class of evidence is counted by the database, over every row.
- Movement between machines reads the logons and the connections that can be a hop, and no other.
- What is rare is counted over every row, not over the rows a scan handed out.
- A cross reference of a hash looks where a hash of that length is kept, and an attribute or a name is
  found through the full-text index.
"""
from __future__ import annotations

import re

import pytest

from casestrata.core.analysis import anomaly, crossref, lateral, triage
from casestrata.core.store import query as q
from query_case import SECOND, T0, Case, reader, rec

MINUTE = 60 * SECOND
HOSTS = ("ws01", "ws02", "srv01", "dc01")


def traced(conn, run) -> list[str]:
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    try:
        run()
    finally:
        conn.set_trace_callback(None)
    return seen


def fetched(seen: list[str]) -> int:
    """The rows of events the statements looked up by id (a scan fetches its rows that way)."""
    return sum(s.count(",") + 1 for s in (re.search(r"e\.event_id IN \(([^)]*)\)", s) for s in seen) for s in [s and s.group(1)]
               if s)


# --- the brief shares its time --------------------------------------------------------------------

def test_the_parts_of_a_brief_share_its_budget(tmp_path, monkeypatch):
    """Six readings and ten seconds: no part is given more than what is left, and together they are given
    no more than the brief has. (Each was given the whole ten.)"""
    case = Case(tmp_path)
    case.stream([rec("a", at=T0, host="ws01")])
    given: list[float] = []
    real = {"contradictions": triage.contradictions.detect, "lateral": triage.lateral.lateral_movement,
            "pivot": triage.lateral.hybrid_pivot, "anomaly": triage.anomaly.detect}
    monkeypatch.setattr(triage.contradictions, "detect", lambda conn, flt=None, *, budget: (given.append(budget), real["contradictions"](conn, flt, budget=budget))[1])
    monkeypatch.setattr(triage.lateral, "lateral_movement", lambda conn, flt=None, *, budget: (given.append(budget), real["lateral"](conn, flt, budget=budget))[1])
    monkeypatch.setattr(triage.lateral, "hybrid_pivot", lambda conn, flt=None, *, budget, **more: (given.append(budget), real["pivot"](conn, flt, budget=budget, **more))[1])
    monkeypatch.setattr(triage.anomaly, "detect", lambda conn, flt=None, *, budget: (given.append(budget), real["anomaly"](conn, flt, budget=budget))[1])
    with reader(case) as conn:
        triage.brief(conn, budget=6.0)
    case.close()
    assert len(given) == 4 and all(0 < share < 6.0 for share in given)
    # the second of six readings has a fifth of what the first left, the fifth half of what four left:
    # each its share of the time that is left, which is why none can take the brief past its end
    assert given[0] <= 6.0 / 5 + 0.01 and given[3] <= 6.0 / 2 + 0.01 and given == sorted(given)


def test_a_brief_out_of_time_gives_no_part_any_more(tmp_path, monkeypatch):
    """When the time is up the readings still to come are given none, and the brief says it was cut."""
    case = Case(tmp_path)
    case.stream([rec(f"a{i}", at=T0 + i * SECOND, host="ws01") for i in range(20)])
    clock = [1000.0]
    monkeypatch.setattr(triage.time, "monotonic", lambda: clock[0])
    given: list[float] = []
    real = triage.anomaly.detect

    def late(conn, flt=None, *, budget):
        given.append(budget)
        return real(conn, flt, budget=budget)
    monkeypatch.setattr(triage.anomaly, "detect", late)
    real_moves = triage.lateral.lateral_movement

    def slow(conn, flt=None, *, budget):
        clock[0] += 60.0                                 # this part takes a minute of the clock
        return real_moves(conn, flt, budget=budget)
    monkeypatch.setattr(triage.lateral, "lateral_movement", slow)
    with reader(case) as conn:
        found = triage.brief(conn, budget=5.0)
    case.close()
    assert given == [0.0]
    assert not found.scan.complete and found.scan.stopped_by == "time_budget"


# --- the summary of a class is counted by the database --------------------------------------------

def test_a_summary_counts_every_row_of_its_class_whatever_a_scan_may_read(tmp_path, monkeypatch):
    """Three machines, more rows of execution evidence than a scan reads: the counts are of all of them,
    the names seen most lead, and no row was handed out to be counted."""
    monkeypatch.setattr(q, "SCAN_ROWS", 50)
    case = Case(tmp_path)
    for host, n in (("ws01", 300), ("ws02", 120), ("srv01", 40)):
        case.stream([rec(f"{host}-{i}", at=T0 + i * SECOND, host=host, artifact="prefetch", lane="process",
                         columns={"event_type": "process_executed", "process_name": ("a.exe", "b.exe", "b.exe", "c.exe")[i % 4]})
                     for i in range(n)], artifact="prefetch", name=f"{host}.pf")
    with reader(case) as conn:
        seen = traced(conn, lambda: triage._class_summary(conn, {}, 5.0))
        found, report = triage._class_summary(conn, {}, 5.0)
    case.close()
    execution = {f.host: f for f in found if f.kind == "summary:execution"}
    assert {host: f.detail["count"] for host, f in execution.items()} == {"ws01": 300, "ws02": 120, "srv01": 40}
    assert execution["ws01"].detail["top"] == [{"name": "b.exe", "count": 150}, {"name": "a.exe", "count": 75},
                                               {"name": "c.exe", "count": 75}]
    assert (execution["ws01"].first_us, execution["ws01"].last_us) == (T0, T0 + 299 * SECOND)
    assert len(execution["ws01"].cites) == 3 and report.scan.complete and report.scan.rows_considered == 460
    assert fetched(seen) <= 20, fetched(seen)             # the records it cites, not the rows it counts


def test_machines_named_two_ways_are_summed_as_one(tmp_path):
    case = Case(tmp_path)
    for host in ("WS01", "ws01.corp.local"):
        case.stream([rec(f"{host}-{i}", at=T0 + i * SECOND, host=host, artifact="prefetch", lane="process",
                         columns={"event_type": "process_executed", "process_name": "a.exe"}) for i in range(10)],
                    artifact="prefetch", name=f"{host}.pf")
    with reader(case) as conn:
        found, _ = triage._class_summary(conn, {}, 5.0)
    case.close()
    assert [(f.host, f.detail["count"], f.detail["top"]) for f in found] == [("ws01", 20, [{"name": "a.exe", "count": 20}])]


# --- movement between machines ----------------------------------------------------------------------

@pytest.fixture
def network(tmp_path):
    """A server whose log is service logons, with two logons over the network among them; flows of a
    sensor, most of them to the web."""
    case = Case(tmp_path)
    logons = [rec(f"svc{i}", at=T0 + i * SECOND, host="srv01", lane="auth",
                  columns={"event_code": "4624", "event_type": "logon", "outcome": "success", "logon_type": 5,
                           "target_account": "SYSTEM"}) for i in range(400)]
    logons += [rec(f"net{i}", at=T0 + (500 + i) * SECOND, host="srv01", lane="auth", attrs={"workstation": "WS01"},
                   columns={"event_code": "4624", "event_type": "logon", "outcome": "success", "logon_type": 3,
                            "target_account": "corp\\alice", "src_ip": "10.0.0.11"}) for i in range(2)]
    case.stream(logons, name="srv01-Security.evtx")
    flows = [rec(f"web{i}", at=T0 + i * SECOND, host="sensor", artifact="zeek", channel="conn", lane="network",
                 columns={"event_type": "network_connect", "src_ip": "10.0.0.11", "dst_ip": "10.0.0.80", "dst_port": 443})
             for i in range(300)]
    flows += [rec("rdp", at=T0 + 900 * SECOND, host="sensor", artifact="zeek", channel="conn", lane="network",
                  columns={"event_type": "network_connect", "src_ip": "10.0.0.11", "dst_ip": "10.0.0.5", "dst_port": 3389})]
    case.stream(flows, artifact="zeek", name="conn.log")
    own = [rec(f"own{i}", at=T0 + i * MINUTE, host=host, lane="network", attrs={"initiated": "true"},
               columns={"event_code": "3", "event_type": "network_connect", "src_ip": address, "dst_ip": "10.0.0.80",
                        "dst_port": 443})
           for i, (host, address) in enumerate((("ws01", "10.0.0.11"), ("ws02", "10.0.0.12"), ("srv01", "10.0.0.5")))]
    case.stream(own, name="sysmon.evtx")
    yield case
    case.close()


def test_the_hops_are_found_without_reading_what_cannot_be_one(network):
    with reader(network) as conn:
        out = []
        seen = traced(conn, lambda: out.append(lateral.lateral_movement(conn)))
    found = out[0]
    hops = {(h.method, h.src, h.dst) for h in found.items}
    assert ("network_logon", "ws01", "srv01") in hops
    assert ("flow:rdp", "ws01", "srv01") in hops          # both ends named by the addresses the machines used as their own
    assert found.scan.complete
    assert fetched(seen) <= 10, fetched(seen)             # it was the four hundred service logons and every flow


def test_the_logons_over_ssh_are_read_through_an_index_and_not_by_a_walk_of_the_case(network):
    """An event code with no artifact beside it has no index: the logons sshd accepted were looked for
    by walking every row of the case in time order, on the one budget the readings after it share."""
    network.stream([rec(f"ssh{i}", at=T0 + (700 + i) * SECOND, host="web01", artifact="syslog", channel="auth", lane="auth",
                        columns={"event_code": "ssh_accepted", "event_type": "logon", "outcome": "success",
                                 "target_account": "deploy", "src_ip": "10.0.0.11"}) for i in range(2)],
                   artifact="syslog", name="auth.log")
    with reader(network) as conn:
        out = []
        seen = traced(conn, lambda: out.append(lateral.lateral_movement(conn)))
        asked = [s for s in seen if "ssh_accepted" in s and s.lstrip().upper().startswith("SELECT")]
        plans = [" | ".join(row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + s)) for s in asked]
    assert ("ssh", "ws01", "web01") in {(h.method, h.src, h.dst) for h in out[0].items}
    assert asked and all("ev_code" in plan and "ev_ts" not in plan for plan in plans), plans


def test_the_logs_asked_for_the_logons_over_ssh_are_those_whose_mappings_write_them():
    import yaml
    from pathlib import Path

    from casestrata.core import normalize
    folder = Path(normalize.__file__).parent / normalize.MAPPINGS
    writing = set()
    for path in folder.glob("*/*.yaml"):
        match = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("match") or {}
        if "ssh_accepted" in (match.get("event_code") or ()):
            writing.add(path.parent.name)
    assert writing == set(lateral.SSH_LOGS) and writing


def test_a_filter_of_the_caller_is_kept_to(network):
    """Asked about one artifact, the logins of the others are not read in its place."""
    with reader(network) as conn:
        found = lateral.lateral_movement(conn, {"artifacts": ["zeek"]})
    assert {h.method for h in found.items} == {"flow:rdp"}


# --- what is rare ------------------------------------------------------------------------------------

def test_a_program_is_rare_over_every_row_not_over_the_rows_a_scan_read(tmp_path, monkeypatch):
    """A program that ran twice among the first rows and a hundred times after them is not rare. One that
    ran twice on one machine alone is, and one that ran once on each of two is not."""
    monkeypatch.setattr(q, "SCAN_ROWS", 40)
    case = Case(tmp_path)
    rows = [rec(f"busy{i}", at=T0 + (i if i < 2 else 1000 + i) * SECOND, host="ws01", lane="process",
                columns={"event_type": "process_start", "process_name":"Busy.exe"}) for i in range(102)]
    rows += [rec(f"fill{i}", at=T0 + (10 + i) * SECOND, host="ws01", lane="process",
                 columns={"event_type": "process_start", "process_name":"svchost.exe"}) for i in range(60)]
    rows += [rec(f"odd{i}", at=T0 + (5000 + i) * SECOND, host="ws02", lane="process",
                 columns={"event_type": "process_start", "process_name":"ODD.exe"}) for i in range(2)]
    rows += [rec(f"two{i}", at=T0 + (6000 + i) * SECOND, host=("ws01", "ws02")[i], lane="process",
                 columns={"event_type": "process_start", "process_name":"two.exe"}) for i in range(2)]
    case.stream(rows)
    with reader(case) as conn:
        found = anomaly.detect(conn)
    case.close()
    rare = {a.value: a for a in found.items if a.kind == "rare_program"}
    assert set(rare) == {"odd.exe"}
    assert rare["odd.exe"].host == "ws02" and rare["odd.exe"].features == {"machines": 1, "times": 2}
    assert len(rare["odd.exe"].cites) == 2 and rare["odd.exe"].first_us == T0 + 5000 * SECOND


def test_a_public_address_one_machine_reached_a_few_times_is_rare(tmp_path):
    case = Case(tmp_path)
    rows = [rec(f"n{i}", at=T0 + i * SECOND, host=host, lane="network",
                columns={"event_type": "network_connect", "dst_ip": dst})
            for i, (host, dst) in enumerate([("ws01", "8.8.8.8")] * 40 + [("ws01", "93.184.216.34")] * 2
                                            + [("ws01", "1.1.1.1"), ("ws02", "1.1.1.1")] + [("ws02", "10.9.9.9")])]
    case.stream(rows)
    with reader(case) as conn:
        found = anomaly.detect(conn)
    case.close()
    rare = {(a.value, a.host, a.features["times"]) for a in found.items if a.kind == "rare_destination"}
    assert rare == {("93.184.216.34", "ws01", 2)}         # not the address two machines reached, nor a private one


# --- a cross reference -------------------------------------------------------------------------------

@pytest.fixture
def hashed(tmp_path):
    case = Case(tmp_path)
    sha1, md5, sha256 = "a" * 40, "b" * 32, "c" * 64
    rows = [rec(f"f{i}", at=T0 + i * SECOND, host="ws01", summary=f"file {i}") for i in range(300)]
    # the raw record of each holds its hash as a value of its own, as the records of a real case do
    rows += [rec("am", at=T0 + 400 * SECOND, host="ws01", attrs={"sha1": sha1}, fields={"ref": "am", "FileId": sha1}),
             rec("m5", at=T0 + 401 * SECOND, host="ws02", attrs={"md5": md5}, fields={"ref": "m5", "Hashes": f"MD5={md5}"}),
             rec("s2", at=T0 + 402 * SECOND, host="srv01", columns={"file_hash": sha256}, fields={"ref": "s2", "SHA256": sha256})]
    case.stream(rows)
    yield case, sha1, md5, sha256
    case.close()


def test_a_hash_is_looked_for_where_one_of_its_length_is_kept(hashed):
    case, sha1, md5, sha256 = hashed
    with reader(case) as conn:
        for value, field_name in ((sha1, "sha1"), (md5, "md5"), (sha256, "file_hash")):
            out = []
            seen = traced(conn, lambda: out.append(crossref.cross_reference(conn, "hash", value)))
            hits = [h for h in out[0].items if h.strength == "exact"]
            assert [f["field"] for h in hits for f in h.fields] == [field_name], value
            asked = [s for s in seen if "FROM events e WHERE" in s and "ORDER BY" in s]
            if field_name == "file_hash":
                assert not [s for s in asked if "$.sha1" in s or "$.md5" in s]
            else:
                assert not [s for s in asked if "e.file_hash IN" in s]
                other = "$.md5" if field_name == "sha1" else "$.sha1"
                assert not [s for s in asked if other in s]
                # the attribute is compared on the records the index found: not on every event of the case
                mine = [s for s in asked if f"$.{field_name}" in s]
                assert mine and all("raw_fts MATCH" in s for s in mine)


def test_an_account_in_another_form_is_found_through_the_index_and_graded_as_before(tmp_path):
    case = Case(tmp_path)
    rows = [rec(f"x{i}", at=T0 + i * SECOND, host="ws01", lane="auth", fields={"ref": f"x{i}", "User": f"corp\\user{i}"},
                columns={"event_type": "logon", "target_account": f"corp\\user{i}"}) for i in range(200)]
    rows += [rec("full", at=T0 + 500 * SECOND, host="ws01", lane="auth", fields={"ref": "full", "User": "CORP\\alice"},
                 columns={"event_type": "logon", "target_account": "corp\\alice"}),
             rec("upn", at=T0 + 501 * SECOND, host="ws02", lane="auth", fields={"ref": "upn", "User": "alice@corp.com"},
                 columns={"event_type": "logon", "target_account": "alice@corp.com"})]
    case.stream(rows)
    with reader(case) as conn:
        out = []
        seen = traced(conn, lambda: out.append(crossref.cross_reference(conn, "account", "corp\\alice")))
    case.close()
    found = {(h.host, h.strength) for h in out[0].items}
    assert ("ws01", "exact") in found and ("ws02", "name_only") in found
    assert fetched(seen) <= 10, fetched(seen)             # it was the two hundred other logons of the auth lane as well
