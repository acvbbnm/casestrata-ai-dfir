"""The Phase B gates (design spec 18, Phase B row) on one mixed collection: every kind of evidence
Phase B reads, in one root and in a ZIP inside it, ingested with no external program on the PATH.

    golden mappings all pass          tests/test_core_golden_mappings.py (every mapping file has one)
    no naive time in ts_us            no event has a time without a basis
    no exact time from a derived source
    no derived stream in an observed unit
    mixed collection end to end, no external CLI
    identities unchanged after renormalize
The bench of 17.2 (one million events and fs_rows) is scripts/bench_core.py.
"""
import io
import os
import zipfile

import pytest

from casestrata.core.store import casedir
import b7_samples as s7
import b9_samples as s9
import b10_samples as s10
import lnk_build as lb
import mft_build as mb
import net_build as nb
import pf_build as pb
import reg_build as rb
from test_core_fs import sample_j, sample_mft
from test_core_windows import T, logged_pair


def collection(root):
    """A KAPE-like folder of a Windows host, a Linux host's logs, network and cloud logs, tool output,
    exports, and a ZIP of more."""
    config = root / "C" / "Windows" / "System32" / "config"
    config.mkdir(parents=True)
    hive, log = logged_pair()
    (config / "SYSTEM").write_bytes(hive)
    (config / "SYSTEM.LOG1").write_bytes(log)
    (config / "SOFTWARE").write_bytes(rb.hive(rb.key("ROOT", [rb.key("Microsoft", [rb.key("Windows")])]),
                                              name="\\REGISTRY\\MACHINE\\SOFTWARE"))
    (root / "C" / "Windows" / "Prefetch").mkdir()
    (root / "C" / "Windows" / "Prefetch" / "CMD.EXE-0BD30981.pf").write_bytes(pb.mam(pb.scca(30, runs=[T])))
    (root / "C" / "$Extend").mkdir()
    (root / "C" / "$MFT").write_bytes(sample_mft())
    (root / "C" / "$Extend" / "$J").write_bytes(sample_j())
    (root / "C" / "Users").mkdir()
    (root / "C" / "Users" / "x.lnk").write_bytes(lb.lnk(times=(T, T, T)))
    (root / "C" / "Users" / "tool.exe").write_bytes(nb.pe())
    linux = root / "linux"
    (linux / "var" / "log" / "audit").mkdir(parents=True)
    (linux / "etc").mkdir()
    (linux / "var" / "log" / "auth.log").write_bytes(s7.SSH_INVALID + s7.SSH_FAILED + s7.SSH_ACCEPTED + s7.SUDO)
    (linux / "var" / "log" / "audit" / "audit.log").write_bytes(s7.AUDIT_LOGIN + s7.AUDIT_SYSCALL)
    (linux / "etc" / "timezone").write_bytes(b"Asia/Seoul\n")
    (linux / "etc" / "hostname").write_bytes(b"web-01\n")
    (root / "net").mkdir()
    (root / "net" / "capture.pcap").write_bytes(nb.pcap(nb.session()))
    (root / "net" / "eve.json").write_bytes(s7.EVE_ALERT + s7.EVE_DNS)
    (root / "net" / "conn.log").write_bytes(s7.ZEEK_CONN)
    (root / "cloud").mkdir()
    (root / "cloud" / "trail.json").write_bytes(s7.CT_LOGIN_FAIL)
    (root / "tools").mkdir()
    (root / "tools" / "hayabusa.csv").write_bytes(s9.HAYABUSA_CSV)
    (root / "tools" / "EvtxECmd_Output.csv").write_bytes(s9.EVTXECMD)
    (root / "tools" / "plaso.jsonl").write_bytes(s9.PLASO_JSON)
    (root / "exports").mkdir()
    (root / "exports" / "winlogbeat.ndjson").write_bytes(s10.ECS_LOGON + s10.ECS_FLAT)
    (root / "exports" / "hunting.csv").write_bytes(s10.MDE_PROCESS)
    (root / "notes.txt").write_bytes("한글 메모\n".encode())
    (root / "users.csv").write_bytes(s9.PLAIN_CSV)
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as z:
        z.writestr("more/secure", s7.SSH_FAILED)
        z.writestr("more/dns.log", s7.ZEEK_DNS)
        z.writestr("more/journal.json", s7.JOURNAL_SSH)
    (root / "more.zip").write_bytes(packed.getvalue())


@pytest.fixture(scope="module")
def mixed(tmp_path_factory):
    from test_core_engine import ingest
    base = tmp_path_factory.mktemp("gate")
    case = base / "case"
    casedir.create(case, "case-0001")
    collection(base / "ev")
    path = os.environ.get("PATH")
    os.environ["PATH"] = ""  # no external program can be found: none is needed
    try:
        job = ingest(case, base / "ev")
    finally:
        os.environ["PATH"] = path or ""
    assert job.state == "finished", job.error
    return case


def q(case, sql):
    from test_core_engine import query
    return query(case, sql)


def test_every_stream_of_the_mixed_collection_is_read_and_none_failed(mixed):
    states = dict(q(mixed, "SELECT state, count(*) FROM streams GROUP BY state"))
    assert set(states) <= {"completed", "partial"}, states
    parsers = {p for (p,) in q(mixed, "SELECT DISTINCT parser FROM streams WHERE parser IS NOT NULL")}
    assert parsers >= {"registry", "prefetch", "mft", "usn", "lnk", "pe", "syslog", "auditd", "etc_timezone",
                       "pcap", "suricata", "zeek", "cloudtrail", "hayabusa_csv", "ezt_csv", "plaso_json",
                       "export:ecs_winlog", "export:mde_process", "text", "csv", "journald", "zip"}
    assert q(mixed, "SELECT count(*) FROM streams WHERE lineage LIKE '%!more/%' AND state = 'completed'") == [(3,)]


def test_no_naive_time_is_in_ts_us(mixed):
    assert q(mixed, "SELECT count(*) FROM events WHERE ts_us IS NOT NULL AND (tz_basis = 'unknown' "
                    "OR ts_naive_us IS NOT NULL)") == [(0,)]


def test_no_time_of_a_derived_source_is_exact(mixed):
    assert q(mixed, "SELECT count(*) FROM events e JOIN streams s USING (stream_id) "
                    "WHERE s.origin <> 'original' AND e.tz_conf = 'exact'") == [(0,)]
    assert q(mixed, "SELECT count(*) FROM events e JOIN streams s USING (stream_id) "
                    "WHERE s.origin <> 'original' AND e.tz_conf = 'assumed'")[0][0] > 0


def test_no_derived_stream_is_in_an_observed_unit(mixed):
    assert q(mixed, "SELECT count(*) FROM unit_streams us JOIN streams s USING (stream_id) "
                    "JOIN log_units u USING (unit_id) WHERE (s.origin <> 'original') "
                    "<> (u.coverage_basis <> 'observed')") == [(0,)]
    assert q(mixed, "SELECT count(DISTINCT u.unit_id) FROM log_units u JOIN unit_streams USING (unit_id) "
                    "WHERE u.coverage_basis <> 'observed'")[0][0] >= 4


def test_the_hosts_got_their_zones_from_their_own_evidence_and_the_syslog_its_year(mixed):
    assert q(mixed, "SELECT name, tz_name, tz_basis FROM hosts WHERE tz_name IS NOT NULL ORDER BY name") == [
        ("web-01", "Asia/Seoul", "host_config"), ("win-lab01", "Asia/Tokyo", "host_config")]
    assert q(mixed, "SELECT DISTINCT e.tz_basis FROM events e JOIN streams s USING (stream_id) "
                    "WHERE s.parser = 'syslog' AND s.lineage NOT LIKE '%!%'") == [("year_assumed",)]


def test_the_rules_ran_on_what_was_read(mixed):
    hits = {uid for (uid,) in q(mixed, "SELECT DISTINCT r.rule_uid FROM detections JOIN rules r USING (rule_id)")}
    assert {"cs-0006-ssh-logon-failed"} <= hits


def test_identities_are_the_same_after_renormalize(mixed):
    from test_core_engine import job, run
    from test_core_rules import jobs
    sql = "SELECT event_uid, stream_id, raw_id, record_ref, ts_field FROM events ORDER BY event_id"
    before = q(mixed, sql)
    job_uid = jobs(mixed, "reinterpret", {"kind": "renormalize"})
    assert run(mixed)
    done = job(mixed, job_uid)
    assert done.state == "finished", done.error
    assert q(mixed, sql) == before
    assert done.result["unsupported_streams"] >= 1  # the CSV rows: their header is not in the raw record
    assert mb and rb  # the builders the collection was made with
