"""What the Phase B review found, each kept from coming back (the Phase B review)."""
import hashlib
import shutil
import struct
from contextlib import closing
from pathlib import Path

import pytest
import yaml

from casestrata.core import connect, frames, normalize, rules
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.ingest import writer
from casestrata.core.ingest.engine import _Import, _Item
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.cloud import CloudTrailParser
from casestrata.core.parsers.csvfile import CsvParser
from casestrata.core.parsers.mft import MftParser
from casestrata.core.parsers.prefetch import PrefetchParser
from casestrata.core.parsers.usn import UsnParser
from casestrata.core.store import casedir
import b7_samples as s7
import mft_build as mb
from frames_norm import nrec


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def parsed(parser, data: bytes, name: str) -> list:
    return list(parser.parse(src(data), ParseContext(f"root:x/{name}", name)))


def records(found):
    return [f for f in found if isinstance(f, RawRecord)]


def issues(found):
    return [(i.reason, i.severity, i.lost) for i in found if isinstance(i, ParseIssue)]


# --- parsers --------------------------------------------------------------------------------------

def test_an_mft_attribute_whose_content_points_outside_its_record_loses_that_attribute_only():
    folder = bytearray(mb.entry(40, "dir", 5, is_dir=True))
    at = folder.index(b"\x30\x00\x00\x00", 0x38)        # the $FILE_NAME attribute
    struct.pack_into("<H", folder, at + 0x14, 0xFFF0)    # its value offset
    found = parsed(MftParser(), mb.volume({40: bytes(folder), 41: mb.entry(41, "a.txt", 40)}), "$MFT")
    assert ("attribute_unreadable", "degraded", 0) in issues(found)
    assert any(r.fields["name"] == "a.txt" for r in records(found))


def test_an_mft_resident_file_has_the_size_of_its_content():
    data_attr = (0x80, b"0123456789")
    base = mb.entry(41, "a.txt", 5)
    attrs = [(0x10, mb.standard_information(*(mb.filetime(1_795_000_000),) * 4)),
             (0x30, mb.file_name("a.txt", 5, 5, (mb.filetime(1_795_000_000),) * 4, size=999, flags=0x20)), data_attr]
    found = parsed(MftParser(), mb.volume({41: mb.record(41, 1, attrs)}), "$MFT")
    assert [r.fields["size"] for r in records(found) if r.fields["name"] == "a.txt"] == [10]
    assert base


def test_a_usn_record_with_a_wild_number_loses_only_the_record_after_it():
    records_ = [mb.usn_v2(1000 + 100 * i, 50 + i, 1, 5, 5, mb.filetime(1_795_000_000 + i), mb.USN_CLOSE, f"f{i}")
                for i in range(6)]
    wild = bytearray(records_[2])
    struct.pack_into("<Q", wild, 24, 0x4000_0000_0000_0000)  # USN of a V2 record: after length, versions, two refs
    data = b"".join([records_[0], records_[1], bytes(wild), *records_[3:]])
    found = parsed(UsnParser(), data, "$J")
    assert [i for i in issues(found) if i[0] == "usn_out_of_order"] == [("usn_out_of_order", "degraded", 1)]
    assert len(records(found)) == 5


def test_a_cloudtrail_document_cut_short_keeps_the_events_before_the_cut():
    data = s7._trail(*({"eventTime": "2026-11-21T09:00:0%dZ" % i, "eventSource": "s3", "eventName": f"E{i}"}
                       for i in range(5)))
    found = parsed(CloudTrailParser(), data[:-10], "ct.json")
    assert [r.fields["eventName"] for r in records(found)] == ["E0", "E1", "E2", "E3"]
    assert issues(found) == [("not_cloudtrail", "degraded", 1)]


def test_a_prefetch_file_too_short_for_its_sections_is_said_not_raised():
    data = struct.pack("<I", 17) + b"SCCA" + b"\x00" * 78
    found = parsed(PrefetchParser(), data, "X.pf")
    assert issues(found) == [("bad_section", "degraded", 0)] and records(found)[0].fields["run_count"] is None


def test_a_csv_header_name_given_twice_keeps_both_columns_and_a_runaway_quote_is_cut(monkeypatch):
    found = parsed(CsvParser(), b"a,a,b\n1,2,3\n", "x.csv")
    assert records(found)[0].fields == {"a": "1", "a_2": "2", "b": "3"}
    from casestrata.core.parsers import csvfile
    monkeypatch.setattr(csvfile, "ROW_LINES_MAX", 3)
    found = parsed(CsvParser(), b'a,b\n1,"open\nx\ny\nz\nw\n', "x.csv")
    assert [i[0] for i in issues(found)][:1] == ["bad_row"]


# --- the ingest path ------------------------------------------------------------------------------

def test_the_year_hint_is_never_before_the_local_date(tmp_path):
    path = tmp_path / "auth.log"
    path.write_bytes(b"x\n")
    import os
    from datetime import datetime, timezone
    stamp = datetime(2024, 12, 31, 22, 59, tzinfo=timezone.utc).timestamp()  # 07:59 on 1 January in Seoul
    os.utime(path, (stamp, stamp))
    assert _Import._year_hint(_Item(1, "root:x/auth.log", "pending", os_path=str(path))) == "2025-01-01"


@pytest.fixture
def conn(tmp_path):
    from casestrata.core.accessor import roots
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    (tmp_path / "ev").mkdir()
    with closing(connect.open_evidence(case, "engine")) as opened:
        opened.root = roots.register_root(opened, case, tmp_path / "ev", "kape", source_class="collection",
                                          approval_uid="apr_1")
        yield opened


def test_a_text_column_takes_no_bool_or_float(conn):
    from test_core_fs import stream
    out = stream(conn, b"x", "a.evtx", "evtx")
    for bad in ({"event_code": "4624", "src_ip": True}, {"event_code": False}, {"event_code": "1", "domain": 1.5}):
        with pytest.raises(writer.Rejected):
            out.add(nrec(1, columns=bad))


def test_a_file_system_stream_keeps_its_unit_when_another_stream_is_given_up(conn, monkeypatch):
    from test_core_fs import records as fs_records, sample_mft, stream
    monkeypatch.setattr(writer, "BATCH", 2)
    out = stream(conn, sample_mft(), "C/$MFT", "mft")
    found = list(MftParser().parse(src(sample_mft()), ParseContext("x", "$MFT")))
    for item in found:
        out.add(item)
    other = stream(conn, b"y", "b.evtx", "evtx")
    writer.abandon(conn, other._stream.stream_id, "failed", "worker_died")
    assert out.seal(frames.End(len(fs_records(found)), 0)) == "completed"


def tz_root(base: Path, hosts: dict[str, str]) -> Path:
    for host, zone in hosts.items():
        (base / host / "etc").mkdir(parents=True)
        (base / host / "etc" / "timezone").write_bytes(zone.encode() + b"\n")
        (base / host / "etc" / "hostname").write_bytes(host.encode() + b"\n")
    return base


def test_two_hosts_with_the_same_zone_file_both_get_their_zone(tmp_path):
    from test_core_engine import ingest, query
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    assert ingest(case, tz_root(tmp_path / "ev", {"web01": "Asia/Seoul", "web02": "Asia/Seoul"})).state == "finished"
    assert query(case, "SELECT name, tz_name, tz_basis FROM hosts WHERE host_id <> 0 ORDER BY name") == [
        ("web01", "Asia/Seoul", "host_config"), ("web02", "Asia/Seoul", "host_config")]


def test_an_exported_zone_file_names_no_host_zone(tmp_path):
    from test_core_engine import ask_ingest, query, run
    from test_core_exports import ask
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    ask(case, {"path": str(tz_root(tmp_path / "ev", {"web01": "Asia/Seoul"})), "label": "siem",
               "source_class": "query_export"})
    run(case)
    ask_ingest(case, 1)
    run(case)
    assert query(case, "SELECT count(*) FROM hosts WHERE tz_name IS NOT NULL") == [(0,)]


# --- normalization and rules ----------------------------------------------------------------------

NORM = normalize.default()
STANDARD = frozenset(NORM.fields) | rules.CONTEXT


def compiled(text: str) -> rules.Rule:
    return rules.compile_rule(yaml.safe_load(text), NORM.sigma, STANDARD, "t")


def test_a_windows_category_rule_does_not_match_a_zeek_connection():
    rule = compiled("id: r\ntitle: t\nlogsource: {product: windows, category: network_connection}\n"
                    "detection: {sel: {DestinationPort: 4444}, condition: sel}\n")
    zeek = rules.view_of("zeek", "conn", "conn", "network", {"event_type": "network_connect", "dst_port": 4444}, {})
    sysmon = rules.view_of("evtx", "Microsoft-Windows-Sysmon/Operational", "3", "network",
                           {"event_type": "network_connect", "dst_port": 4444}, {})
    assert not rule.matches(zeek) and rule.matches(sysmon)


def test_a_system_call_that_starts_no_program_is_no_process_start():
    from test_core_linux_cloud_net import served
    (connect_call,) = served(s7.AUDIT_CONNECT, "audit.log")
    (execve,) = served(s7.AUDIT_SYSCALL, "audit.log")
    assert connect_call.norm.columns.get("event_type") == "network_connect"   # F14: a connection, not a program
    assert execve.norm.columns["event_type"] == "process_start"


def test_them_leaves_out_underscore_selections_and_a_nested_value_is_skipped():
    rule = compiled("id: r\ntitle: t\nlogsource: {product: windows, service: security}\n"
                    "detection: {sel: {EventID: 9999}, _x: {EventID: 4624}, condition: 1 of them}\n")
    assert not rule.matches(rules.view_of("evtx", "Security", "4624", "auth", {}, {}))
    nested = compiled("id: r\ntitle: t\nlogsource: {product: windows, service: security}\n"
                      "detection: {sel: {EventID: {a: 1}}, condition: sel}\n")
    assert nested.skip_reason == "unsupported:value_object"


def test_the_norm_hash_does_not_depend_on_line_endings(tmp_path):
    folder = tmp_path / "crlf"
    shutil.copytree(Path(normalize.__file__).parent, folder, ignore=shutil.ignore_patterns("__pycache__", "*.py"))
    for path in folder.rglob("*.yaml"):
        path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert normalize.compile(folder).norm_hash == NORM.norm_hash


def test_a_dotted_host_name_is_kept_as_the_hosts_fqdn(tmp_path):
    from test_core_engine import ingest, query
    import b10_samples as s10
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "x.ndjson").write_bytes(s10.ECS_LOGON)
    assert ingest(case, tmp_path / "ev").state == "finished"
    assert query(case, "SELECT name, fqdn FROM hosts WHERE host_id <> 0") == [("ws01", "ws01.corp.example")]


def test_an_unknown_audit_account_is_no_account():
    from test_core_linux_cloud_net import served
    line = s7.AUDIT_AUTH_FAIL.replace(b'acct="admin"', b'acct="(unknown)"')
    (event,) = served(line, "audit.log")
    assert "target_account" not in event.norm.columns
