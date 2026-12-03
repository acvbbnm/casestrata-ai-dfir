"""Cross reference and movement between machines on records as the normalizer really writes them
(hardening Phase 2, 2-2).

The records here go through ``normalize.default()``: a test that writes its own columns can agree
with the analysis about a form the normalizer never produces (a SID in upper case), and prove nothing.
"""
from __future__ import annotations

from contextlib import closing

import pytest

from casestrata.core import connect, normalize
from casestrata.core.analysis import crossref, lateral
from casestrata.core.store import query as q
from query_case import SECOND, T0, Case, reader, rec

MINUTE = 60 * SECOND
SID = "S-1-5-21-1004336348-1177238915-682003330-1105"
WHEN = "2026-11-21T09:00:00.000000Z"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def real(ref, fields, artifact, at=T0, **kw):
    """A record as the worker writes it: the columns and attributes are the normalizer's."""
    n = normalize.default().apply(fields, artifact)
    assert not [i for i in n.issues if i.startswith("no_artifact")], n.issues
    return rec(ref, at=at, host=kw.pop("host", n.host), channel=n.channel, artifact=n.artifact, lane=n.lane,
               columns=dict(n.columns), attrs=dict(n.attrs), summary=n.summary, fields=fields, **kw)


def evtx(code, data, computer="WS01.corp.local", channel="Security"):
    return {"Event": {"System": {"Channel": channel, "EventID": code, "Computer": computer,
                                 "Provider": {"Name": "Microsoft-Windows-Security-Auditing"},
                                 "TimeCreated": {"SystemTime": WHEN}, "EventRecordID": 7},
                      "EventData": data}}


def logon_4624(user="alice", sid=SID, **data):
    return evtx("4624", {"TargetUserName": user, "TargetDomainName": "CORP", "TargetUserSid": sid, "LogonType": "3",
                         "SubjectUserSid": "S-1-0-0", "SubjectUserName": "-", "SubjectDomainName": "-",
                         "IpAddress": "10.0.0.11", "WorkstationName": "-", **data})


def process_4688(user, sid, image="C:\\Windows\\System32\\whoami.exe"):
    return evtx("4688", {"SubjectUserSid": sid, "SubjectUserName": user, "SubjectDomainName": "CORP",
                         "SubjectLogonId": "0x3e7", "NewProcessName": image, "NewProcessId": "0x1a2c",
                         "ProcessId": "0x4", "CommandLine": "whoami /all", "TargetUserName": "-",
                         "TargetDomainName": "-"})


# --- cross reference: the SID that joins two names of one account ---------------------------------

def test_the_normalizer_keeps_a_sid_in_lower_case(case):
    """What the analysis has to agree with (fields.yaml: a keyword is kept in lower case)."""
    n = normalize.default().apply(logon_4624(), "evtx")
    assert n.attrs["target_sid"] == SID.lower() and n.columns["target_account"] == "corp\\alice"


def test_a_record_under_another_name_is_joined_by_the_sid_a_logon_gives(case):
    """The account was renamed: the process creation names ``corp\\backup_svc`` with alice's SID. Only
    the SID joins it to alice, and the logon that names both is the basis."""
    case.stream([real("l1", logon_4624(), "evtx"),
                 real("p1", process_4688("backup_svc", SID), "evtx", at=T0 + MINUTE),
                 real("p2", process_4688("mallory", SID[:-4] + "2222"), "evtx", at=T0 + 2 * MINUTE)])
    with reader(case) as conn:
        found = crossref.cross_reference(conn, "account", "CORP\\alice")
    by_ref = {h.fields[0]["value"]: h for h in found.items}
    assert "corp\\backup_svc" in by_ref, sorted(by_ref)
    mapped = by_ref["corp\\backup_svc"]
    assert mapped.strength == "mapped"
    logon_cite = next(h.cite for h in found.items if h.strength == "exact")
    assert mapped.fields[0]["mapping_record"] == logon_cite
    assert "corp\\mallory" not in by_ref            # another SID joins nothing
    assert sum(1 for h in found.items if h.strength == "mapped") > 0


def test_a_well_known_sid_joins_nothing(case):
    case.stream([real("l1", logon_4624("SYSTEM", "S-1-5-18", TargetDomainName="NT AUTHORITY"), "evtx"),
                 real("p1", process_4688("WS01$", "S-1-5-18"), "evtx", at=T0 + MINUTE)])
    with reader(case) as conn:
        found = crossref.cross_reference(conn, "account", "NT AUTHORITY\\SYSTEM")
    assert not any(h.strength == "mapped" for h in found.items)


# --- movement between machines: Linux records, not only Windows ones ------------------------------

def audit_login(kind="USER_LOGIN", addr="10.0.0.11", outcome="success", account="root", node="web01"):
    """The fields the audit log parser gives (it writes res=failed as the outcome ``failure``)."""
    return {"type": kind, "node": node, "log": "audit.log", "ts": "1795251600.123", "event": "1795251600.123:42",
            "account": account, "addr": addr, "outcome": outcome, "data": {"pid": "812"}}


def test_a_login_the_linux_audit_log_records_from_another_address_is_a_hop(case):
    case.stream([real("a1", audit_login(), "auditd"),
                 real("a2", audit_login(addr="10.0.0.12", outcome="failure"), "auditd", at=T0 + SECOND),
                 real("a3", audit_login(addr="?"), "auditd", at=T0 + 2 * SECOND)], artifact="auditd")
    with reader(case) as conn:
        found = lateral.lateral_movement(conn)
    hops = {(h.method, h.src, h.dst, h.account) for h in found.items}
    assert ("remote_login", "10.0.0.11", "web01", "root") in hops
    assert not any(h.src == "10.0.0.12" for h in found.items)    # a login that failed reached nothing
    assert len(found.items) == 1


def test_a_windows_logon_is_told_by_its_logon_type_whatever_log_it_is_in(case):
    """A Windows XP or 2003 log (EVT 540, network logon) and an EDR's export say the same as a 4624."""
    old = rec("o1", host="xp01", at=T0, artifact="evt", channel="Security", lane="auth",
              columns={"event_code": "540", "event_type": "logon", "outcome": "success", "logon_type": 3,
                       "target_account": "corp\\alice", "src_ip": "10.0.0.11"})
    local = rec("o2", host="xp01", at=T0 + SECOND, artifact="evt", channel="Security", lane="auth",
                columns={"event_code": "528", "event_type": "logon", "outcome": "success", "logon_type": 2,
                         "target_account": "corp\\alice", "src_ip": "10.0.0.11"})
    case.stream([old, local], artifact="evt")
    with reader(case) as conn:
        found = lateral.lateral_movement(conn)
    assert {(h.method, h.src, h.dst) for h in found.items} == {("network_logon", "10.0.0.11", "xp01")}


def test_a_cloud_sign_in_is_not_a_hop_to_a_machine(case):
    case.stream([rec("c1", host="123456789012", at=T0, artifact="cloudtrail", channel="us-east-1", lane="auth",
                     columns={"event_code": "ConsoleLogin", "event_type": "logon", "outcome": "success",
                              "target_account": "alex", "src_ip": "203.0.113.9"})], artifact="cloudtrail")
    with reader(case) as conn:
        assert lateral.lateral_movement(conn).items == ()


# --- the premises and the cloud: every cloud audit log, not only CloudTrail -----------------------

VPN_IP = "8.8.4.4"


def test_an_azure_activity_log_is_a_cloud_side_too(case):
    case.stream([rec("v1", host="vpn01", at=T0, artifact="csv", channel="vpn.csv", lane="auth",
                     columns={"event_code": "login", "target_account": "alex", "src_ip": VPN_IP})], artifact="csv")
    azure = {"cs_subscription": "sub-0001", "cs_category": "Administrative", "cs_time": WHEN,
             "cs_operation": "Microsoft.Storage/storageAccounts/listKeys/action", "cs_caller": "alex@corp.com",
             "cs_ip": VPN_IP, "cs_outcome": "success"}
    case.stream([real("z1", azure, "azure", at=T0 + 200 * SECOND)], artifact="azure")
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    assert not any(n["code"] == "no_cloud_audit" for n in found.notes)
    assert any(p.bridge == "shared_ip" and p.cloud.artifact == "azure" and p.onprem.host == "vpn01"
               for p in found.items)


def session_pair(case, cloud_at):
    case.stream([rec("s1", host="ws01", at=T0, columns={"event_code": "4624", "event_type": "logon",
                                                         "session_id": "sess-77", "target_account": "alex"})])
    case.stream([rec("t1", host="123456789012", at=cloud_at, naive_at=T0, artifact="cloudtrail", channel="us-east-1",
                     lane="cloud", columns={"event_code": "GetObject", "session_id": "sess-77",
                                            "actor_account": "alex"})], artifact="cloudtrail")


def test_a_shared_session_whose_time_is_not_known_is_not_said_to_be_close(case):
    """The cloud record has no UTC time: whether it was within the window is not known, and what is
    not known is not ``high``."""
    session_pair(case, None)
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    pivots = [p for p in found.items if p.bridge == "shared_session"]
    assert pivots and all(p.delta_s is None and p.confidence == "medium" for p in pivots)


def test_a_shared_session_within_the_window_is_high_and_far_apart_is_not(case, tmp_path):
    session_pair(case, T0 + 5 * MINUTE)
    with reader(case) as conn:
        near = [p for p in lateral.hybrid_pivot(conn).items if p.bridge == "shared_session"]
    assert near and all(p.confidence == "high" for p in near)
    other = Case(tmp_path / "far")
    session_pair(other, T0 + 5 * 60 * MINUTE)
    with reader(other) as conn:
        far = [p for p in lateral.hybrid_pivot(conn).items if p.bridge == "shared_session"]
    other.close()
    assert far and all(p.confidence == "medium" for p in far)


# --- what is cut is said --------------------------------------------------------------------------

def fan(n):
    """One start and ``n`` machines it reached: ``n`` chains of one hop."""
    return [lateral.Hop("rdp", "ws00", "host", f"srv{i:02d}", "host", "a", T0 + i, T0 + i, 1, [f"ev:{i:032x}"])
            for i in range(n)]


def test_chains_cut_at_the_limit_say_so():
    kept = lateral.chains_within(fan(25), limit=20)
    assert len(kept.items) == 20 and kept.truncated and kept.limit == 20
    whole = lateral.chains_within(fan(20), limit=20)
    assert len(whole.items) == 20 and not whole.truncated
    assert lateral.chains(fan(25)) == kept.items            # the plain form stays what it was


def test_the_lines_at_a_point_of_the_graph_cut_at_the_limit_say_so(case):
    case.stream([rec("g", at=T0)])
    with closing(connect.open_admin(case.dir, "evidence")) as admin:
        admin.execute("INSERT INTO nodes (node_id, kind, key, display) VALUES (1, 'host', 'ws01', 'ws01')")
        for i in range(2, 9):
            admin.execute("INSERT INTO nodes (node_id, kind, key, display) VALUES (?, 'ip', ?, ?)",
                          (i, f"10.0.0.{i}", f"10.0.0.{i}"))
            admin.execute("INSERT INTO edges (src, dst, type, basis, event_count) VALUES (1, ?, 'connects', 'direct_reference', ?)",
                          (i, i))
        admin.commit()
    with reader(case) as conn:
        cut = q.graph_near(conn, "host", "WS01", limit=3)
        whole = q.graph_near(conn, "host", "WS01", limit=50)
        none = q.graph_near(conn, "host", "nowhere")
    assert (len(cut["lines"]), cut["total"], cut["truncated"]) == (3, 7, True)
    assert (len(whole["lines"]), whole["total"], whole["truncated"]) == (7, 7, False)
    assert (none["lines"], none["total"], none["truncated"]) == ([], 0, False)
