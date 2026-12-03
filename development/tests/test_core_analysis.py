"""The analyses on the query layer (core/analysis): lateral movement, the premises-to-cloud pivot and
its homonym gate (FR-03), the triage tiers, cross-reference grades, contradictions, corroboration,
anomalies and timeline lanes."""
import hashlib

import pytest

from casestrata.core import frames, ids
from casestrata.core.accessor import discover
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.analysis import (anomaly, contradictions, corroboration, crossref, lateral, timeline,
                                      triage)
from casestrata.core.ingest import writer
from casestrata.core.parsers import ParseContext
from casestrata.core.parsers.mft import MftParser
from query_case import SECOND, T0, Case, reader, rec
import mft_build as mb

MINUTE = 60 * SECOND
VPN_IP = "93.184.216.34"   # a public address (documentation ranges are not global)
ARN = "arn:aws:iam::123456789012:user/alex"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def logon(ref, host, at, *, src_ip=None, logon_type=3, account="CORP\\alice", workstation=None, sid=None,
          **kw):
    attrs = {k: v for k, v in (("workstation", workstation), ("target_sid", sid)) if v}
    # the event type is the normalizer's (evtx/security_4624.yaml): the analysis reads logons by it
    columns = {"event_code": "4624", "event_type": "logon", "outcome": "success", "target_account": account,
               "logon_type": logon_type}
    if src_ip:
        columns["src_ip"] = src_ip
    # the raw record holds the account and its SID, as a Security record does: the cross reference finds a
    # record by the words of its raw text before it compares the value (patch 4)
    kw.setdefault("fields", {"ref": ref, "TargetUserName": account, **({"TargetUserSid": sid} if sid else {})})
    return rec(ref, host=host, at=at, columns=columns, attrs=attrs, **kw)


def connect_from(ref, host, at, src, dst, port=443, initiated="true"):
    return rec(ref, host=host, at=at, channel="Microsoft-Windows-Sysmon/Operational", lane="network",
               columns={"event_code": "3", "event_type": "network_connect", "src_ip": src, "dst_ip": dst,
                        "dst_port": port}, attrs={"initiated": initiated})


# --- lateral movement -----------------------------------------------------------------------------

def test_remote_logons_become_hops_named_by_workstation_or_by_the_address_a_machine_owns(case):
    case.stream([connect_from("c1", "ws01", T0, "10.0.0.11", "10.0.0.20", 445),
                 logon("l1", "srv02", T0 + MINUTE, src_ip="10.0.0.11"),
                 logon("l2", "srv03", T0 + 2 * MINUTE, src_ip="10.0.0.99", workstation="SRV02", logon_type=10),
                 logon("l3", "srv04", T0 + 3 * MINUTE, src_ip="10.0.0.77"),
                 logon("l4", "srv04", T0 + 4 * MINUTE, src_ip="127.0.0.1", logon_type=3)])
    with reader(case) as conn:
        found = lateral.lateral_movement(conn)
    hops = {(h.method, h.src, h.dst, h.basis) for h in found.items}
    assert ("network_logon", "ws01", "srv02", "address_of_host") in hops
    assert ("rdp", "srv02", "srv03", "workstation") in hops
    assert ("network_logon", "10.0.0.77", "srv04", "address") in hops
    assert ("flow:smb", "ws01", "10.0.0.20", "address_of_host") in hops
    assert not any(h.src == "127.0.0.1" for h in found.items)
    assert any(n["code"] == "source_unnamed" for n in found.notes) and found.scan.complete



def test_a_workstation_field_holding_an_address_names_no_machine_and_a_machine_account_is_its_machine(case):
    # an RDP client may give another interface's address as its workstation: the source address speaks
    case.stream([logon("r", "ws01", T0, src_ip="172.18.39.2", workstation="10.0.1.4", logon_type=10),
                 rec("x", host="ws01", at=T0 + MINUTE,
                     columns={"event_code": "4648", "event_type": "explicit_credentials", "domain": "WS01$",
                              "target_account": "corp\\ws01$"})])
    with reader(case) as conn:
        found = lateral.lateral_movement(conn)
    hops = {(h.method, h.src, h.dst, h.basis) for h in found.items}
    assert hops == {("rdp", "172.18.39.2", "ws01", "address")}   # and no hop from ws01 to itself

def test_hops_are_put_end_to_end_in_time_from_a_machine_nothing_reached_first(case):
    case.stream([logon("a", "ws02", T0 + MINUTE, workstation="WS01"),
                 logon("b", "srv01", T0 + 2 * MINUTE, workstation="WS02"),
                 logon("c", "ws01", T0 - MINUTE, workstation="SRV01")])   # back to ws01 before it moved on: not a start
    with reader(case) as conn:
        hops = lateral.lateral_movement(conn).items
    found = lateral.chains(hops)
    # ws01 was reached (from srv01, a minute before) before it moved on: srv01 is where it starts
    assert found[0].hosts == ("srv01", "ws01", "ws02")
    assert all(a.first_us <= b.first_us for chain in found for a, b in zip(chain.hops, chain.hops[1:]))


# --- the premises and the cloud (FR-03) -----------------------------------------------------------

def cloud_case(case, *, cloud_actor=ARN, onprem_account="alex", onprem_text=None):
    case.stream([rec("v1", host="vpn01", at=T0, artifact="csv", channel="vpn.csv", lane="auth",
                     columns={"event_code": "login", "target_account": onprem_account, "src_ip": VPN_IP,
                              **({"command_line": onprem_text} if onprem_text else {})})], artifact="csv")
    case.stream([rec("t1", host="123456789012", at=T0 + 200 * SECOND, artifact="cloudtrail", channel="us-east-1",
                     lane="cloud", columns={"event_code": "ConsoleLogin", "actor_account": cloud_actor,
                                            "target_account": "alex", "src_ip": VPN_IP})], artifact="cloudtrail")


def test_the_same_account_name_on_the_vpn_and_in_iam_is_a_homonym_not_the_same_person(case):
    cloud_case(case)
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    assert found.items and not any(p.confidence == "high" or p.corroborated_identity for p in found.items)
    assert any("homonym_unverified" in p.basis for p in found.items)
    assert any(n["code"] == "homonym_unverified" for n in found.notes)


def test_an_approved_mapping_or_a_shared_credential_makes_it_the_same_actor(case):
    cloud_case(case)
    with reader(case) as conn:
        mapped = lateral.hybrid_pivot(conn, identity_mappings=[("alex", ARN)])
    assert any(p.confidence == "high" and p.corroborated_identity and "identity_mapping" in p.basis
               for p in mapped.items)


def test_a_credential_both_sides_name_is_the_same_actor(tmp_path):
    case = Case(tmp_path)
    cloud_case(case, onprem_account="jdoe", onprem_text=f"aws sts get-caller-identity --profile {ARN}")
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    case.close()
    assert any(p.corroborated_identity and p.basis.endswith(f"credential:{ARN.lower()}") and p.confidence == "high"
               for p in found.items)


def test_the_triage_brief_never_raises_a_homonym_and_does_raise_a_mapped_identity(case):
    cloud_case(case)
    with reader(case) as conn:
        plain = triage.brief(conn)
        mapped = triage.brief(conn, identity_mappings=[("alex", ARN)])
    assert not any(f.kind == "hybrid_pivot" and f.tier != "signal" for f in plain.items)
    assert any(f.kind == "hybrid_pivot" and f.tier == "corroborated" for f in mapped.items)


# --- triage tiers ---------------------------------------------------------------------------------

def test_detections_of_two_original_families_on_one_machine_are_corroborated_and_a_copy_is_not(case):
    case.rules(("r-4688", "suspicious process", "high"), ("r-pf", "suspicious prefetch", "medium"),
               ("r-hay", "hayabusa copy", "high"))
    case.stream([rec("p", host="ws01", at=T0, lane="process", columns={"event_code": "4688", "process_name": "x.exe"},
                     rules=("r-4688",))])
    case.stream([rec("f", host="ws01", at=T0 + 5 * MINUTE, artifact="prefetch", channel="", lane="process",
                     columns={"process_name": "X.EXE"}, rules=("r-pf",))], artifact="prefetch")
    case.stream([rec("h", host="ws02", at=T0, lane="process", columns={"event_code": "4688"}, derived=True,
                     rules=("r-hay",))], root=case.export_root)
    with reader(case) as conn:
        found = {f.title: f for f in triage.brief(conn).items if f.kind == "detection"}
    assert found["suspicious process"].tier == "corroborated" and found["suspicious process"].families == ["evtx",
                                                                                                           "prefetch"]
    assert found["hayabusa copy"].tier == "signal" and found["hayabusa copy"].basis == "derived_only"


def test_a_pinned_record_puts_its_finding_first_as_analyst_verified(case):
    case.rules(("r1", "one rule", "low"))
    case.stream([rec("p", at=T0, rules=("r1",))])
    with reader(case) as conn:
        cite = triage.brief(conn).items[0].cites[0]
        found = triage.brief(conn, pins=[cite]).items[0]
    assert (found.tier, found.basis) == ("analyst_verified", "analyst_pin")


# --- cross-reference ------------------------------------------------------------------------------

def test_an_account_is_exact_in_its_form_mapped_by_its_sid_and_name_only_otherwise(case):
    sid = "S-1-5-21-1-2-3-1104"
    case.stream([logon("a", "ws01", T0, account="CORP\\alice", sid=sid),
                 logon("b", "ws02", T0 + MINUTE, account="alice@corp.example", sid=sid),
                 logon("c", "ws03", T0 + 2 * MINUTE, account="OTHER\\alice")])
    with reader(case) as conn:
        found = crossref.cross_reference(conn, "account", "CORP\\alice")
    grades = {h.host: h.strength for h in found.items if h.strength != "mention"}
    assert grades == {"ws01": "exact", "ws02": "mapped", "ws03": "name_only"}
    assert any(n["code"] == "account_mapping_missing" for n in found.notes)


def test_a_windows_logon_id_on_two_machines_is_not_one_session(case):
    case.stream([rec("a", host="ws01", at=T0, columns={"event_code": "4624", "session_id": "0x3e7a"}),
                 rec("b", host="ws02", at=T0 + MINUTE, columns={"event_code": "4624", "session_id": "0x3e7a"})])
    with reader(case) as conn:
        found = crossref.cross_reference(conn, "session", "0x3e7a")
    assert {n["code"] for n in found.notes} >= {"session_scope_ambiguous"}


def test_an_address_in_a_field_is_exact_and_in_text_a_mention(case):
    case.stream([rec("a", at=T0, columns={"event_code": "4624", "src_ip": "10.1.2.3"}),
                 rec("b", at=T0 + MINUTE, fields={"msg": "connection from 10.1.2.3 refused"})])
    with reader(case) as conn:
        found = crossref.cross_reference(conn, "ip", "10.1.2.3")
    assert sorted(h.strength for h in found.items) == ["exact", "mention"]


# --- contradictions -------------------------------------------------------------------------------

def mft(case, volume_bytes):
    data = volume_bytes
    lineage = ids.canonical_lineage(case.root.label, "C/$MFT")
    stream_id = discover.record(case.conn, case.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    opened = writer.open_stream(case.conn, stream_id, SpooledSource(hashlib.sha256(data).digest(), len(data), data),
                                parser="mft", parser_version="1", fidelity="structured", artifact="mft")
    out = writer.StreamWriter(case.conn, opened)
    found = list(MftParser().parse(SpooledSource(hashlib.sha256(data).digest(), len(data), data),
                                   ParseContext(lineage, "$MFT")))
    for item in found:
        out.add(item)
    out.seal(frames.End(sum(1 for f in found if not isinstance(f, frames.ParseIssue)), 0))


def test_a_file_created_before_its_name_was_is_a_timestomp_candidate(case):
    early, late = mb.filetime(1_700_000_000), mb.filetime(1_795_000_000)
    mft(case, mb.volume({64: mb.entry(64, "evil.dll", 5, si=(early,) * 4, fn=(late,) * 4),
                         65: mb.entry(65, "fine.txt", 5, si=(late,) * 4, fn=(late,) * 4)}))
    with reader(case) as conn:
        found = [c for c in contradictions.detect(conn).items if c.kind == "timestomp"]
    assert [c.detail["name"] for c in found] == ["evil.dll"] and found[0].cites[0].startswith("fs:")


def test_a_program_that_ran_while_process_creation_was_logged_without_a_record_is_a_contradiction(case):
    case.stream([rec(f"s{i}", at=T0 + i * 10 * MINUTE, attrs={"record_id": i + 1}, lane="process",
                     columns={"event_code": "4688", "process_name": "cmd.exe"}) for i in range(13)])
    case.stream([rec("pf1", at=T0 + 60 * MINUTE, artifact="prefetch", channel="", lane="process",
                     columns={"process_name": "EVIL.EXE"}),
                 rec("pf2", at=T0 + 70 * MINUTE, artifact="prefetch", channel="", lane="process",
                     columns={"process_name": "CMD.EXE"})], artifact="prefetch")
    with reader(case) as conn:
        found = [c for c in contradictions.detect(conn).items if c.kind == "ran_unlogged"]
    assert [c.detail["process_name"] for c in found] == ["EVIL.EXE"]   # CMD.EXE is cmd.exe in another case


def test_a_cleared_log_is_listed_as_a_gap(case):
    case.stream([rec("c", at=T0, columns={"event_code": "1102"}, attrs={"record_id": 1})])
    with reader(case) as conn:
        found = [c for c in contradictions.detect(conn).items if c.kind == "log_gap"]
    assert found and found[0].detail["gap"] == "log_cleared" and found[0].cites[0].startswith("ev:")


# --- corroboration --------------------------------------------------------------------------------

def test_another_artifact_is_independent_and_an_export_of_the_same_record_is_a_copy(case):
    case.stream([rec("p", at=T0, lane="process", attrs={"record_id": 7},
                     columns={"event_code": "4688", "process_name": "evil.exe"})])
    case.stream([rec("f", at=T0 + MINUTE, artifact="prefetch", channel="", lane="process",
                     columns={"process_name": "EVIL.EXE"})], artifact="prefetch")
    case.stream([rec("x", at=T0, lane="process", attrs={"record_id": 7}, derived=True,
                     columns={"event_code": "4688", "process_name": "evil.exe"})], root=case.export_root)
    with reader(case) as conn:
        cite = next(r["cite"] for r in __import__("casestrata.core.store.query", fromlist=["x"]).select_events(
            conn, {"artifacts": ["evtx"], "origins": ["original"]}).rows)
        found = corroboration.corroborate(conn, cite)
    grades = {(s.artifact, s.grade) for s in found.items}
    assert ("prefetch", "independent") in grades and ("evtx", "copy") in grades
    assert corroboration.independent_families(found.items) == {"prefetch"}


# --- anomalies and lanes --------------------------------------------------------------------------

def test_an_encoded_command_and_a_regular_beacon_stand_out(case):
    case.stream([rec("e", at=T0, lane="process", columns={
        "event_code": "4688", "event_type": "process_start", "process_name": "powershell.exe",
        "command_line": "powershell -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAAp"}),
        *[connect_from(f"b{i}", "ws01", T0 + i * 60 * SECOND, "10.0.0.5", "93.184.216.35") for i in range(8)]])
    with reader(case) as conn:
        found = {a.kind for a in anomaly.detect(conn).items}
    assert {"obfuscated_command", "beaconing"} <= found



def test_an_anomaly_carries_the_time_of_its_records_into_the_brief_and_its_notes_say_where_they_came_from(case):
    case.stream([rec("e", at=T0, lane="process", columns={
        "event_code": "4688", "event_type": "process_start", "process_name": "powershell.exe",
        "command_line": "powershell -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAAp"})])
    with reader(case) as conn:
        (odd,) = [a for a in anomaly.detect(conn).items if a.kind == "obfuscated_command"]
        brief = triage.brief(conn)
    assert (odd.first_us, odd.last_us) == (T0, T0)
    (item,) = [f for f in brief.items if f.kind == "anomaly" and f.title.startswith("obfuscated_command")]
    assert (item.first_us, item.last_us) == (T0, T0)
    # anomaly's own note is said as anomaly's: its counts are not the brief's
    assert {"code": "ranking_only", "detail": "점수는 사람이 볼 순서이지 탐지가 아니다", "from": "anomaly"} in brief.notes


def test_a_cross_reference_says_how_many_hits_the_text_index_found_beside_the_scan(case):
    case.stream([rec("a", at=T0, columns={"event_code": "4624", "src_ip": "10.1.2.3"}),
                 rec("b", at=T0 + MINUTE, fields={"msg": "connection from 10.1.2.3 refused"})])
    with reader(case) as conn:
        found = crossref.cross_reference(conn, "ip", "10.1.2.3")
    assert found.scan.rows_considered == 1 and len(found.items) == 2
    assert {"code": "text_mentions", "records": 1,
            "detail": "본문 언급은 색인 검색으로 찾았다: scan의 건수에 들지 않는다"} in found.notes


def test_the_event_log_stopping_at_a_restart_is_a_gap_said_as_a_restart(case):
    from casestrata.core import coverage
    case.stream([rec("s", at=T0, columns={"event_code": "1100"}, attrs={"record_id": 1}),
                 rec("u", at=T0 + MINUTE, columns={"event_code": "4608"}, attrs={"record_id": 2}),
                 rec("t", at=T0 + 3 * MINUTE, columns={"event_code": "1100"}, attrs={"record_id": 3}),
                 rec("v", at=T0 + 4 * MINUTE, columns={"event_code": "4624"}, attrs={"record_id": 4})])
    with reader(case) as conn:
        (unit,) = coverage.measure(conn).units
        gaps = coverage.gaps(conn)
    assert unit.gaps == ("logging_stopped:restart", "logging_stopped") and unit.completeness == "incomplete"
    assert [("restart" in (g.detail or {})) for g in gaps] == [True, False]
    assert gaps[0].detail["restart"].startswith("ev:")

def test_the_lanes_count_events_per_hour(case):
    case.stream([rec("1", at=T0), rec("2", at=T0 + MINUTE), rec("3", at=T0 + 2 * 3600 * SECOND, lane="process"),
                 rec("4", at=None)])
    with reader(case) as conn:
        found = timeline.lanes(conn)
    counts = {(g.key[0], g.key[1]): g.count for g in found.items}
    assert T0 % (3600 * SECOND) == 0   # T0 is on the hour
    assert counts == {("auth", T0): 2, ("process", T0 + 2 * 3600 * SECOND): 1}
    assert found.scan.complete
