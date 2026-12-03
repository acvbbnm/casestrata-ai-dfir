"""Linux, cloud and network logs (design spec 6.1, Phase B bundle B7): syslog, auditd, journald,
/etc/timezone, CloudTrail, Zeek and Suricata, the gaps auditd and CloudTrail mark, and the year a
syslog time without one is given."""
import hashlib
import io
import os
import time

import pytest

from casestrata.core import frames, normalize, worker
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.frames import Request
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, companions, registry
from casestrata.core.parsers.cloud import CloudTrailParser
from casestrata.core.parsers.lines import base_name
from casestrata.core.parsers.linux import AuditParser, EtcTimezoneParser, JournalParser, SyslogParser, classify
from casestrata.core.parsers.network_logs import SuricataParser, ZeekParser
from casestrata.core.store import casedir
import b7_samples as s


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def parsed(parser, data: bytes, name: str, along: dict | None = None) -> list:
    return list(parser.parse(src(data), ParseContext(f"root:x/{name}", name, along or {})))


def records(found: list) -> list[RawRecord]:
    return [f for f in found if isinstance(f, RawRecord)]


def issues(found: list) -> list[tuple]:
    return [(i.reason, i.severity, i.lost) for i in found if isinstance(i, ParseIssue)]


def chosen(data: bytes, name: str) -> str | None:
    parser = registry.choose(data[:4096], name).parser
    return parser.name if parser else None


@pytest.mark.parametrize(("data", "name", "parser"), [
    (s.SSH_FAILED + s.SUDO, "auth.log", "syslog"),
    (s.SYSLOG_ISO, "messages", "syslog"),
    (s.AUDIT_LOGIN + s.AUDIT_SYSCALL, "audit.log", "auditd"),
    (s.JOURNAL_SSH, "journal.json", "journald"),
    (s.ZEEK_CONN, "conn.log", "zeek"),
    (s.ZEEK_DNS, "dns.log", "zeek"),
    (s.EVE_ALERT + s.EVE_DNS, "eve.json", "suricata"),
    (s.CT_LOGIN_FAIL, "123_CloudTrail_us-east-1_x.json", "cloudtrail"),
    (s.CT_LOGIN_FAIL.split(b"[", 1)[1].rsplit(b"]", 1)[0] + b"\n", "export.jsonl", "cloudtrail"),
    (b"Asia/Seoul\n", "timezone", "etc_timezone"),
    (b"Asia/Seoul\n", "zone.txt", "text"),
    (b"just some words\nand more words\n", "notes.txt", "text"),
])
def test_each_log_is_claimed_by_its_parser(data, name, parser):
    assert chosen(data, name) == parser


# --- syslog ---------------------------------------------------------------------------------------

def test_a_syslog_line_is_split_and_what_its_message_means_is_read_beside_it():
    found = parsed(SyslogParser(), s.SSH_ACCEPTED + s.SUDO + b"\n   \n" + b"garbage without a tag\n", "auth.log.1")
    first, second, third = records(found)
    assert first.fields == {"ts": "Nov 21 09:00:05", "host": "web-01", "program": "sshd", "pid": 101,
                            "message": "Accepted publickey for alice from 203.0.113.7 port 51023 ssh2: ED25519 SHA256:abc",
                            "log": "auth.log", "event": "ssh_accepted", "user": "alice", "src_ip": "203.0.113.7",
                            "src_port": "51023", "auth_method": "publickey"}
    assert first.record_ref == "off:0" and first.raw == s.SSH_ACCEPTED
    assert (second.fields["event"], second.fields["run_as"], second.fields["command"]) == (
        "sudo_command", "root", "/bin/cat /etc/shadow")
    assert third.fields == {"text": "garbage without a tag"}  # kept, and said
    assert issues(found) == [("unparsed_line", "degraded", 0)]
    assert b"".join(r.raw for r in records(found)) == s.SSH_ACCEPTED + s.SUDO + b"garbage without a tag\n"


@pytest.mark.parametrize(("program", "message", "event"), [
    ("sshd", "Connection closed by 203.0.113.7 port 51022", "ssh_disconnected"),   # F14
    ("SSHD", "Failed publickey for root from 2001:db8::1 port 22 ssh2", "ssh_failed"),
    ("sudo", "pam_unix(sudo:session): session opened", "sudo"),
    (None, "x", None),
])
def test_what_classify_reads(program, message, event):
    assert classify(program, message)["event"] == event


@pytest.mark.parametrize(("program", "message", "user", "ip", "remote"), [
    # the module in the tag, as older syslogs wrote it; an address, then a host name the resolver gave
    ("sshd(pam_unix)", "authentication failure; logname= uid=0 euid=0 tty=NONE ruser= rhost=218.188.2.4 ",
     None, "218.188.2.4", None),
    ("sshd(pam_unix)", "authentication failure; logname= uid=0 euid=0 tty=NONE ruser= "
     "rhost=220-135-151-1.hinet-ip.hinet.net  user=root", "root", None, "220-135-151-1.hinet-ip.hinet.net"),
    # the module in the message
    ("sshd", "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=2001:db8::7  "
     "user=admin", "admin", "2001:db8::7", None),
])
def test_a_pam_authentication_failure_says_who_and_from_where(program, message, user, ip, remote):
    got = classify(program, message)
    assert (got["event"], got["user"], got["src_ip"], got["remote_host"], got["service"]) == (
        "pam_auth_failure", user, ip, remote, "sshd")


@pytest.mark.parametrize(("program", "message"), [
    ("sshd(pam_unix)", "check pass; user unknown"),
    ("cron(pam_unix)", "session opened for user root by (uid=0)"),
    ("su", "authentication failure; logname= uid=0"),   # not pam_unix's: neither the tag nor the message says so
])
def test_other_pam_lines_are_not_failures(program, message):
    assert classify(program, message)["event"] != "pam_auth_failure"


@pytest.mark.parametrize(("name", "base"), [("auth.log", "auth.log"), ("auth.log.1", "auth.log"),
                                            ("syslog.2.gz", "syslog"), ("messages-20261121", "messages-20261121")])
def test_the_rotation_of_a_log_is_not_its_name(name, base):
    assert base_name(name) == base


def served(data: bytes, name: str, year_hint: str | None = None, along: dict | None = None) -> list[frames.Record]:
    parser = registry.choose(data[:4096], name).parser
    out = io.BytesIO()
    worker.serve(Request(parser.name, f"root:x/{name}", hashlib.sha256(data).digest(), len(data), None,
                         artifact=parser.artifacts[0], norm_hash=normalize.default().norm_hash.hex(),
                         year_hint=year_hint), src(data), out, companions=along)
    return [f for f in frames.read(io.BytesIO(out.getvalue())) if isinstance(f, RawRecord)]


def test_a_syslog_time_without_a_year_takes_the_year_of_the_hint_and_waits_for_a_zone():
    (record,) = served(s.SSH_FAILED, "auth.log", "2026-12-01")
    (t,) = record.norm.times
    assert (t.ts_us, t.tz_basis, t.ts_raw) == (None, "unknown", "Nov 21 09:00:01")
    assert t.ts_naive_us == 1_795_251_601_000_000  # 2026-11-21 09:00:01 on the wall
    (record,) = served(s.SSH_FAILED, "auth.log", "2027-01-10")  # a log that ran over the new year
    assert record.norm.times[0].ts_naive_us == 1_795_251_601_000_000
    (record,) = served(s.SSH_FAILED, "auth.log")
    assert record.norm.times[0].ts_naive_us is None  # no hint: no wall clock either
    (record,) = served(s.SYSLOG_ISO, "messages")
    t = record.norm.times[0]
    assert (t.ts_us, t.tz_basis, t.tz_conf) == (1_795_219_201_123_456, "explicit_offset", "exact")


# --- auditd, journald, /etc/timezone -----------------------------------------------------------------

def test_an_audit_line_gives_its_pairs_and_the_hex_it_hides():
    (record,) = records(parsed(AuditParser(), s.AUDIT_CMD, "audit.log"))
    f = record.fields
    assert (f["type"], f["ts"], f["serial"], f["event"], f["node"]) == ("USER_CMD", "1795251660.000", 470,
                                                                          "1795251660.000:470", None)
    assert f["data"]["cmd"] == "636174202F6574632F736861646F77" and f["command"] == "cat /etc/shadow"
    assert (f["outcome"], f["data"]["cwd"], f["exe"]) == ("success", "/home/alice", "/usr/bin/sudo")
    (record,) = records(parsed(AuditParser(), s.AUDIT_PROCTITLE, "audit.log"))
    assert record.fields["command"] == "/bin/bash -c id"
    (record,) = records(parsed(AuditParser(), s.AUDIT_DAEMON_END, "audit.log"))
    assert record.fields["node"] == "web-01"


def test_a_journal_entry_is_kept_whole_and_what_its_message_means_is_beside_it():
    (record,) = records(parsed(JournalParser(), s.JOURNAL_SUDO, "j.json"))
    f = record.fields
    assert f["MESSAGE"].startswith("   bob") and f["cs_event"] == "sudo_command" and f["cs_run_as"] == "root"
    (record,) = served(s.JOURNAL_SSH, "j.json")
    assert record.norm.times[0].ts_us == 1_795_251_605_000_001 and record.norm.columns["outcome"] == "success"


def test_etc_timezone_names_the_zone_and_takes_the_host_from_hostname_next_to_it():
    parser = EtcTimezoneParser()
    assert parser.sniff(b"Asia/Seoul\n", "timezone") == 0.8
    assert parser.sniff(b"Asia/Seoul\n", "localtime") == 0.0
    assert parser.sniff(b"TZif2" + b"\x00" * 40, "timezone") == 0.0
    assert companions(parser, "timezone") == {"hostname": "hostname"}
    (record,) = records(parsed(parser, b"Asia/Seoul\n", "timezone", {"hostname": src(b"web-01\n")}))
    assert record.fields == {"time_zone": "Asia/Seoul", "kind": "time_zone", "host": "web-01"}
    (record,) = records(parsed(parser, b"UTC\n", "timezone"))
    assert "host" not in record.fields


# --- Zeek, Suricata, CloudTrail --------------------------------------------------------------------

def test_a_zeek_tsv_log_is_read_by_its_header_and_the_header_makes_no_record():
    found = parsed(ZeekParser(), s.ZEEK_CONN, "conn.log")
    assert issues(found) == []
    (record,) = records(found)
    f = record.fields
    assert (f["_path"], f["ts"], f["id.orig_h"], f["id.resp_p"], f["resp_bytes"], f["service"]) == (
        "conn", "1795251601.123456", "10.0.0.5", "443", None, "ssl")
    (event,) = served(s.ZEEK_CONN, "conn.log")
    assert event.norm.times[0].ts_us == 1_795_251_601_123_456 and event.norm.attrs["flow_uid"] == "Cx1"


def test_a_zeek_line_that_does_not_fit_its_header_is_kept_unread():
    data = s.ZEEK_CONN.replace(b"\tSF\n", b"\n")
    found = parsed(ZeekParser(), data, "conn.log")
    assert [r.fields for r in records(found)] == [{"text": data.split(b"\n")[8].decode()}]
    assert issues(found) == [("unparsed_line", "degraded", 0)]
    tsv = b"1795251601.1\tCx9\n"  # no header at all
    assert records(parsed(ZeekParser(), tsv, "conn.log"))[0].fields == {"text": "1795251601.1\tCx9"}


def test_a_zeek_json_log_takes_its_path_from_the_file_when_it_does_not_say():
    (record,) = records(parsed(ZeekParser(), s.ZEEK_DNS, "dns.04:00:00-05:00:00.log"))
    assert record.fields["_path"] == "dns" and record.fields["id.orig_h"] == "10.0.0.5"
    (record,) = records(parsed(ZeekParser(), s.ZEEK_FILES, "x.log"))
    assert record.fields["_path"] == "files"


def test_suricata_eve_lines_keep_their_offset_times():
    (event,) = served(s.EVE_ALERT, "eve.json")
    t = event.norm.times[0]
    assert (t.ts_us, t.tz_basis) == (1_795_251_601_123_456, "explicit_offset")
    assert event.norm.attrs["rule_name"] == "ET MALWARE Test"
    assert records(parsed(SuricataParser(), b"[1, 2]\n", "eve.json"))[0].fields == {"text": "[1, 2]"}


def test_a_cloudtrail_document_is_a_record_per_event():
    data = s._trail({"eventTime": "2026-11-21T09:00:00Z", "eventName": "A", "eventSource": "x"},
                    {"eventTime": "2026-11-21T09:00:01Z", "eventName": "B", "eventSource": "x"})
    found = parsed(CloudTrailParser(), data, "ct.json")
    assert [(r.record_ref, r.fields["eventName"]) for r in records(found)] == [("rec:0", "A"), ("rec:1", "B")]
    assert frames.encode(records(found)[0])


@pytest.mark.parametrize(("data", "found"), [
    (b'{"Records": [1, {"eventName": "A"}]}', [("not_an_event", "degraded", 1)]),
    (b'{"Records": [{"eventName": "A"}', [("not_cloudtrail", "degraded", 1)]),
    (b'{"Records": {"eventName": "A"}}', [("not_cloudtrail", "degraded", 1)]),
    (b'{"eventName": "A", "eventSource": "x"}\nnot json\n\n{"eventName": "B"}\n', [("unparsed_line", "degraded", 0)]),
])
def test_what_is_not_a_cloudtrail_event_is_lost_and_said(data, found):
    assert issues(parsed(CloudTrailParser(), data, "ct.json")) == found


def test_cloudtrail_events_from_an_aws_service_have_no_source_address():
    (event,) = served(s.CT_DESCRIBE, "ct.json")
    assert "src_ip" not in event.norm.columns and event.norm.issues == ()
    assert event.norm.columns["event_type"] == "cloud_recon"           # F14: a List and Describe call is a lookup


# --- the engine -----------------------------------------------------------------------------------

def test_a_linux_collection_with_cloud_and_network_logs_is_ingested(tmp_path):
    from test_core_engine import ingest, query
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    ev = tmp_path / "ev"
    (ev / "var" / "log" / "audit").mkdir(parents=True)
    (ev / "etc").mkdir()
    (ev / "net").mkdir()
    (ev / "cloud").mkdir()
    (ev / "var" / "log" / "auth.log").write_bytes(s.SSH_INVALID + s.SSH_FAILED + s.SSH_ACCEPTED + s.SUDO)
    (ev / "var" / "log" / "audit" / "audit.log").write_bytes(s.AUDIT_LOGIN + s.AUDIT_DAEMON_END.replace(b"node=web-01 ", b"")
                                                             + s.AUDIT_CWD.replace(b"1795251602.000:457",
                                                                                   b"1795251800.000:1000"))
    (ev / "etc" / "timezone").write_bytes(b"Asia/Seoul\n")
    (ev / "etc" / "hostname").write_bytes(b"web-01\n")
    (ev / "net" / "conn.log").write_bytes(s.ZEEK_CONN)
    (ev / "net" / "eve.json").write_bytes(s.EVE_ALERT + s.EVE_DNS)
    (ev / "cloud" / "trail.json").write_bytes(s._trail(
        {"eventTime": "2026-11-21T09:00:00Z", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets"},
        {"eventTime": "2026-11-21T09:05:00Z", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging"},
        {"eventTime": "2026-11-21T10:00:00Z", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets"}))
    stamp = time.mktime((2026, 12, 1, 12, 0, 0, 0, 0, -1))
    os.utime(ev / "var" / "log" / "auth.log", (stamp, stamp))
    assert ingest(case, ev).state == "finished"
    rows = dict(query(case, "SELECT lineage, parser || ':' || state FROM streams"))
    assert rows == {"root:kape/cloud/trail.json": "cloudtrail:completed", "root:kape/etc/hostname": "linux_config:completed",
                    "root:kape/etc/timezone": "etc_timezone:completed", "root:kape/net/conn.log": "zeek:completed",
                    "root:kape/net/eve.json": "suricata:completed", "root:kape/var/log/audit/audit.log": "auditd:completed",
                    "root:kape/var/log/auth.log": "syslog:completed"}
    assert query(case, "SELECT name, tz_name, tz_basis FROM hosts WHERE name = 'web-01'") == [
        ("web-01", "Asia/Seoul", "host_config")]
    # The auth.log times had no year and no zone; the year came from the file, the zone from /etc/timezone.
    times = query(case, "SELECT e.ts_us, e.tz_basis, e.tz_conf FROM events e JOIN streams s USING (stream_id) "
                        "WHERE s.parser = 'syslog' ORDER BY e.event_id")
    assert times[0] == (1_795_219_200_000_000, "year_assumed", "assumed")  # 2026-11-21 09:00:00 KST
    assert all(basis == "year_assumed" for _, basis, _ in times)
    gaps = query(case, "SELECT u.artifact, g.kind, g.start_us, g.end_us FROM unit_gaps g JOIN log_units u "
                       "USING (unit_id) ORDER BY u.artifact")
    assert gaps == [("auditd", "logging_stopped", 1_795_251_700_000_000, 1_795_251_800_000_000),
                    ("cloudtrail", "logging_stopped", 1_795_251_900_000_000, 1_795_255_200_000_000)]


def test_a_cloudtrail_document_larger_than_a_read_is_taken_event_by_event(monkeypatch):
    # flaws.cloud's merged logs are 200 MB a file: read a piece at a time, events across the pieces' edges
    from casestrata.core.parsers import cloud
    monkeypatch.setattr(cloud, "READ", 4096)
    events = [{"eventTime": "2026-11-21T09:00:00Z", "eventSource": "s3", "eventName": f"E{i}", "n": i,
               "requestParameters": {"bucketName": "b" * (i % 300)}} for i in range(2000)]
    data = s._trail(*events)
    assert len(data) > 50 * cloud.READ
    found = parsed(CloudTrailParser(), data, "ct.json")
    assert [r.fields["n"] for r in records(found)] == list(range(2000)) and issues(found) == []
    assert records(found)[1999].record_ref == "rec:1999"


def test_one_odd_event_is_lost_alone_and_the_events_around_it_are_kept():
    # an integer past 64 bits is read as a float, as a document read whole with orjson had it; a lone
    # surrogate escape cannot be written back: that event alone is lost
    data = (b'{"Records": [{"eventName": "A", "n": 123456789012345678901234567890},'
            b' {"eventName": "B", "bad": "\\ud800x"}, {"eventName": "C"}]}')
    found = parsed(CloudTrailParser(), data, "ct.json")
    assert [(r.record_ref, r.fields["eventName"]) for r in records(found)] == [("rec:0", "A"), ("rec:2", "C")]
    assert records(found)[0].fields["n"] == 1.2345678901234568e29
    assert issues(found) == [("not_an_event", "degraded", 1)]


def test_a_broken_event_stops_the_reading_within_its_ceiling_and_keeps_what_came_before(monkeypatch):
    from casestrata.core.parsers import cloud
    monkeypatch.setattr(cloud, "READ", 1024)
    monkeypatch.setattr(cloud, "EVENT_MAX", 8192)
    reads = []

    class Counted(io.BytesIO):
        def read(self, size=-1):
            reads.append(size)
            return super().read(size)

    data = b'{"Records": [{"eventName": "A"}, {"eventName": bad}, ' + b'{"eventName": "C"}, ' * 20000 + b'{}]}'
    found = list(cloud._records(Counted(data)))
    assert [r.fields["eventName"] for r in found if isinstance(r, RawRecord)] == ["A"]
    assert [i.reason for i in found if isinstance(i, ParseIssue)] == ["not_cloudtrail"]
    assert sum(reads) < 16 * 1024 < len(data)   # not the whole file


def test_nesting_past_what_can_be_followed_is_said_not_a_crash():
    found = parsed(CloudTrailParser(), b'{"Records": [{"eventName": "A"}, ' + b"[" * 200000, "ct.json")
    assert [r.fields["eventName"] for r in records(found)] == ["A"] and issues(found) == [("not_cloudtrail", "degraded", 1)]


def test_a_document_is_known_past_leading_space_and_a_line_has_a_ceiling(monkeypatch):
    from casestrata.core.parsers import cloud
    data = b" " * 100 + b'{"Records": [{"eventName": "A"}]}'
    assert [r.fields["eventName"] for r in records(parsed(CloudTrailParser(), data, "ct.json"))] == ["A"]
    monkeypatch.setattr(cloud, "EVENT_MAX", 64)
    lines = b'{"eventName": "A", "eventSource": "x"}\n' + b"x" * 500 + b"\n" + b'{"eventName": "B", "eventSource": "x"}\n'
    found = parsed(CloudTrailParser(), lines, "ct.json")
    assert [r.fields["eventName"] for r in records(found)] == ["A", "B"]
    assert issues(found) == [("not_an_event", "degraded", 1)]


def test_a_number_cut_at_the_edge_of_a_read_is_read_whole_and_the_next_event_kept(monkeypatch):
    from casestrata.core.parsers import cloud
    head = b'{"Records": [{"eventName": "A"}, 1.'
    monkeypatch.setattr(cloud, "READ", len(head))   # the first piece ends right after "1."
    found = parsed(CloudTrailParser(), head + b'5, {"eventName": "B"}]}', "ct.json")
    assert [r.fields["eventName"] for r in records(found)] == ["A", "B"]
    assert issues(found) == [("not_an_event", "degraded", 1)]


def test_lines_ended_by_a_carriage_return_alone_are_lines():
    data = b'{"eventName": "A", "eventSource": "x"}\r{"eventName": "B", "eventSource": "x"}\r'
    found = parsed(CloudTrailParser(), data, "ct.json")
    assert [r.fields["eventName"] for r in records(found)] == ["A", "B"] and issues(found) == []


def test_an_integer_of_thousands_of_digits_is_not_a_stop():
    data = b'{"Records": [{"eventName": "A", "n": ' + b"9" * 5000 + b'}, {"eventName": "B"}]}'
    found = parsed(CloudTrailParser(), data, "ct.json")
    assert [r.fields["eventName"] for r in records(found)] == ["A", "B"]

