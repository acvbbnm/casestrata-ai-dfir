"""Exports through profiles, declarations and the coverage basis of derived log units (design spec 5.10,
Phase B bundle B10, decision item 11: ECS winlog and Defender XDR advanced hunting as the baseline
profiles)."""
import hashlib
import io
from contextlib import closing

import pytest

from casestrata.core import connect, control, frames, normalize, worker
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.errors import CaseStrataError
from casestrata.core.frames import Request
from casestrata.core.ingest import coverage
from casestrata.core.parsers import ParseContext, RawRecord, export, registry
from casestrata.core.store import casedir
import b10_samples as s


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def served(data: bytes, name: str) -> list[RawRecord]:
    parser = registry.choose(data[:4096], name).parser
    out = io.BytesIO()
    worker.serve(Request(parser.name, f"root:x/{name}", hashlib.sha256(data).digest(), len(data), None,
                         origin=parser.origin, artifact=parser.artifacts[0],
                         norm_hash=normalize.default().norm_hash.hex()), src(data), out)
    return [f for f in frames.read(io.BytesIO(out.getvalue())) if isinstance(f, RawRecord)]


# --- profiles -------------------------------------------------------------------------------------

@pytest.mark.parametrize(("data", "name", "parser", "artifact"), [
    (s.ECS_LOGON, "winlogbeat.ndjson", "export:ecs_winlog", "evtx"),
    (s.ECS_FLAT, "export.json", "export:ecs_winlog", "evtx"),
    (s.NXLOG_SYSMON, "apt29_day1.json", "export:nxlog_winlog", "evtx"),
    (s.MDE_PROCESS, "hunting.csv", "export:mde_process", "mde"),
    (s.MDE_LOGON, "hunting.csv", "export:mde_logon", "mde"),
    (s.MDE_NETWORK, "hunting.csv", "export:mde_network", "mde"),
])
def test_each_export_is_told_by_its_profile(data, name, parser, artifact):
    found = registry.choose(data[:4096], name).parser
    assert (found.name, found.artifacts, found.origin) == (parser, (artifact,), "tool_output")
    assert len(found.version) == 16  # the profile's content hash: a changed profile is a changed parser


def test_an_ecs_record_is_unwrapped_into_the_record_the_evtx_mappings_read():
    (event,) = served(s.ECS_LOGON, "winlogbeat.ndjson")
    system = event.fields["Event"]["System"]
    assert (system["Channel"], system["EventID"], system["EventRecordID"], system["Computer"]) == (
        "Security", "4624", 1201, "WS01.corp.example")
    n = event.norm
    assert (n.artifact, n.channel, n.host) == ("evtx", "Security", "ws01")
    assert n.columns["event_type"] == "logon" and n.columns["target_account"] == "corp\\alice"
    assert n.columns["src_ip"] == "203.0.113.7" and n.columns["logon_type"] == 3
    (t,) = n.times
    assert (t.ts_us, t.tz_basis, t.tz_conf) == (1_795_251_601_123_000, "external_tool", "assumed")
    assert event.raw == s.ECS_LOGON  # the export's line as it was


def test_flat_dotted_keys_are_unwrapped_as_nested_ones():
    (event,) = served(s.ECS_FLAT, "export.json")
    assert event.norm.columns["event_type"] == "service_installed"
    assert event.norm.attrs["service_name"] == "PSEXESVC"


def test_an_nxlog_record_puts_its_own_fields_under_event_data_and_takes_the_utc_time():
    (event,) = served(s.NXLOG_SYSMON, "apt29_day1.json")
    record = event.fields["Event"]
    assert record["System"]["Computer"] == "WS01.corp.example" and record["System"]["EventRecordID"] == 4401
    data = record["EventData"]
    assert data["CommandLine"] == "powershell.exe -enc SQBFAFgA" and data["ProcessId"] == "4242"
    # the envelope stays out of the event's fields
    assert not {"EventTime", "Hostname", "Severity", "Message", "AccountName", "tags", "host", "port"} & set(data)
    n = event.norm
    assert (n.host, n.channel, n.columns["event_type"], n.columns["process_name"]) == (
        "ws01", "Microsoft-Windows-Sysmon/Operational", "process_start", "powershell.exe")
    (t,) = n.times
    # Sysmon's UtcTime, not the host's wall clock (EventTime) nor the collector's (@timestamp)
    assert (t.ts_us, t.tz_basis, t.tz_conf) == (1_795_251_601_250_000, "external_tool", "assumed")


def test_a_security_record_forwarded_in_lower_case_is_the_security_channel_at_the_events_time():
    (event,) = served(s.NXLOG_LOGON, "apt29_day1.json")
    n = event.norm
    assert n.channel == "Security" and n.columns["event_type"] == "logon"
    assert n.columns["target_account"] == "corp\\alice" and n.columns["src_ip"] == "203.0.113.7"
    # patch 9-2: EventTime 05:00:01 on the host's clock, put in UTC with the offset the record gives
    # (EventReceivedTime 05:00:40 there, @timestamp 09:00:40.5Z): 09:00:01, not the collector's 09:00:40.5
    (t,) = n.times
    assert (t.ts_us, t.tz_basis, t.tz_conf) == (1_795_251_601_000_000, "external_tool", "assumed")
    assert t.ts_raw == "2026-11-21 05:00:01-04:00"   # the record's own time, and the offset found for it


def test_without_the_collectors_wall_clock_the_collectors_utc_time_stands_in():
    (event,) = served(s.NXLOG_NO_RECEIVED, "apt29_day1.json")
    (t,) = event.norm.times
    assert t.ts_us == 1_795_251_640_500_000   # @timestamp: no offset to take
    # told from the event's own time by what ts_raw holds: the collector's UTC time, not a wall clock with an offset
    assert t.ts_raw == "2026-11-21T09:00:40.500Z"


@pytest.mark.parametrize(("fields", "expected"), [
    # the record's own wall clock with the offset of its two readings of the collector's clock
    ({"EventTime": "2026-11-21 05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
      "@timestamp": "2026-11-21T09:00:43Z"}, "2026-11-21 05:00:01-04:00"),
    ({"EventTime": "2026-11-21 14:30:01.25", "EventReceivedTime": "2026-11-21 14:34:00",
      "@timestamp": "2026-11-21T09:04:02+00:00"}, "2026-11-21 14:30:01.25+05:30"),
    ({"EventTime": "2026-11-21 23:59:59", "EventReceivedTime": "2026-11-22 00:00:05",
      "@timestamp": "2026-11-22T05:00:06Z"}, "2026-11-21 23:59:59-05:00"),               # over midnight
    ({"EventTime": "2026-11-21 05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
      "@timestamp": "2026-11-21T05:00:40Z"}, "2026-11-21 05:00:01+00:00"),
    # the two readings too far from an offset of a zone to be one moment: no time from them
    ({"EventTime": "2026-11-21 05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
      "@timestamp": "2026-11-21T09:07:40Z"}, None),
    ({"EventTime": "2026-11-21 05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
      "@timestamp": "2026-11-21T09:10:46Z"}, None),     # 606 seconds late: not -04:15, there is no such zone
    ({"EventTime": "2026-11-21 05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
      "@timestamp": "2026-11-21T09:15:40Z"}, None),     # 15 minutes late
    ({"EventTime": "2026-11-21 05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
      "@timestamp": "2026-11-21T08:59:00Z"}, None),     # the UTC reading 100 seconds before the wall clock's
    ({"EventTime": "2026-11-21 05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
      "@timestamp": "2026-11-21 09:00:40"}, None),                                       # no offset in it
    ({"EventTime": "05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
      "@timestamp": "2026-11-21T09:00:40Z"}, None),
    ({"EventTime": "2026-11-21 05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
      "@timestamp": "2026-11-26T09:00:40Z"}, None),                                      # past UTC+14
])
def test_a_wall_clock_is_put_in_utc_with_the_offset_its_record_gives(fields, expected):
    assert export.LocalTime("EventTime", "EventReceivedTime", "@timestamp").value(fields) == expected


def test_a_defender_row_keeps_its_columns_and_gets_its_table():
    (event,) = served(s.MDE_LOGON, "logon.csv")
    assert event.fields["_table"] == "DeviceLogonEvents" and event.fields["LogonType"] == "Network"
    assert event.norm.columns["outcome"] == "failure" and event.norm.times[0].tz_basis == "external_tool"


@pytest.mark.parametrize(("text", "problem"), [
    ("schema: 2\n", "schema 1"),
    ("schema: 1\nname: other\n", "name must be"),
    ("schema: 1\nname: p\nsource: x\nartifact: evtx\n", "detect"),
    ("schema: 1\nname: p\nsource: x\nartifact: evtx\ndetect: {format: xml, keys: [a]}\n", "detect"),
    ("schema: 1\nname: p\nsource: ' '\nartifact: evtx\ndetect: {format: csv, keys: [a]}\n", "source"),
    ("schema: 1\nname: p\nsource: x\nartifact: evtx\ndetect: {format: csv, keys: [a]}\nrecord: {a: {map: b}}\n",
     "give from or const"),
    ("schema: 1\nname: p\nsource: x\nartifact: evtx\ndetect: {format: csv, keys: [a]}\nextra: 1\n", "unknown key"),
    ("schema: 1\nname: p\nsource: x\nartifact: evtx\ndetect: {format: csv, keys: [a]}\nrest: {into: a}\n", "rest is"),
    ("schema: 1\nname: p\nsource: x\nartifact: evtx\ndetect: {format: csv, keys: [a]}\nrest: {into: a, except: [1]}\n",
     "rest is"),
    ("schema: 1\nname: p\nsource: x\nartifact: evtx\ndetect: {format: csv, keys: [a]}\n"
     "record: {a: {from: [{local: b}]}}\n", "a local time in from"),
    ("schema: 1\nname: p\nsource: x\nartifact: evtx\ndetect: {format: csv, keys: [a]}\n"
     "record: {a: {from: [{local: b, offset_of: [c]}]}}\n", "a local time in from"),
    ("schema: 1\nname: p\nsource: x\nartifact: evtx\ndetect: {format: csv, keys: [a]}\n"
     "record: {a: {from: []}}\n", "from is"),
])
def test_a_profile_that_cannot_be_used_is_refused(tmp_path, text, problem):
    path = tmp_path / "p.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(export.ProfileError, match=problem):
        export.load(path)


def test_every_shipped_profile_loads_and_names_a_compiled_artifact():
    artifacts = set(normalize.default().artifacts)
    shipped = export.profiles()
    assert {p.name for p in shipped} == {"ecs_winlog", "mde_logon", "mde_network", "mde_process", "nxlog_winlog",
                                         "mde_file", "mde_registry", "mde_imageload", "mde_events", "mde_alert_info",
                                         "mde_alert_evidence", "crowdstrike_fdr", "sentinelone_dv", "sentinelone_dv_csv",
                                         "carbonblack_edr", "elastic_endpoint"}
    assert all(p.artifact in artifacts for p in shipped)


# --- declarations and the coverage basis ------------------------------------------------------------

def ask(case, params: dict) -> str:
    with closing(connect.open_control(case)) as conn:
        return control.request(conn, "register_root", params, requested_by="human", approval_uid="apr_1").job_uid


@pytest.fixture
def case(tmp_path):
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    return folder


def exported(tmp_path):
    folder = tmp_path / "siem"
    (folder / "sec").mkdir(parents=True)
    (folder / "sec" / "logons.ndjson").write_bytes(s.ECS_LOGON + s.ECS_LOGON_2)
    (folder / "mde").mkdir()
    (folder / "mde" / "process.csv").write_bytes(s.MDE_PROCESS)
    return folder


def units(case) -> list[tuple]:
    from test_core_engine import query
    return query(case, "SELECT artifact, channel, scope, coverage_basis FROM log_units "
                       "WHERE EXISTS (SELECT 1 FROM unit_streams us WHERE us.unit_id = log_units.unit_id) "
                       "ORDER BY artifact")


WINDOW = {"window_from_us": 1_795_248_000_000_000, "window_to_us": 1_795_255_200_000_000}


def test_an_export_root_with_a_declaration_of_no_filter_has_declared_units(case, tmp_path):
    from test_core_engine import ask_ingest, job, query, run
    params = {"path": str(exported(tmp_path)), "label": "siem", "source_class": "query_export",
              "manifest": {"product": "Elastic 8.15", "filter_kind": "none", "hosts": ["*"],
                           "query_text": "event.code:*", "rel_path": "sec", **WINDOW}}
    job_uid = ask(case, params)
    assert run(case) and job(case, job_uid).state == "finished"
    assert job(case, ask_ingest(case, 1)) and run(case)
    assert dict(query(case, "SELECT lineage, origin FROM streams")) == {
        "root:siem/sec/logons.ndjson": "query_export", "root:siem/mde/process.csv": "query_export"}
    assert units(case) == [("evtx", "Security", "export", "declared"), ("mde", "DeviceProcessEvents", "export", "none")]
    # The jump from record 1201 to 1250 is what a query returns, not a gap (9.5).
    assert query(case, "SELECT count(*) FROM unit_gaps") == [(0,)]
    assert query(case, "SELECT DISTINCT tz_basis FROM events") == [("external_tool",)]


def test_a_later_declaration_for_the_whole_root_changes_what_it_covers(case, tmp_path):
    from test_core_engine import ask_ingest, query, run
    ask(case, {"path": str(exported(tmp_path)), "label": "siem", "source_class": "query_export"})
    run(case)
    ask_ingest(case, 1)
    run(case)
    assert [u[3] for u in units(case)] == ["none", "none"]
    before = query(case, "SELECT value FROM meta WHERE key = 'generation'")[0][0]
    with closing(connect.open_evidence(case, "engine")) as conn:
        first = coverage.declare(conn, 1, approval_uid="apr_2", product="Defender XDR", filter_kind="none",
                                 hosts=["ws01"], **WINDOW)
        assert [u[3] for u in units(case)] == ["declared", "declared"]
        second = coverage.declare(conn, 1, approval_uid="apr_3", product="Defender XDR", filter_kind="filtered",
                                  hosts=["ws01"], rel_path="mde")
        assert second > first
    assert [u[3] for u in units(case)] == ["declared", "none"]  # the more specific declaration wins
    assert int(query(case, "SELECT value FROM meta WHERE key = 'generation'")[0][0]) == int(before) + 2


@pytest.mark.parametrize(("manifest", "problem"), [
    ({"product": "x", "filter_kind": "none", "hosts": ["*"]}, "기간"),
    ({"product": "x", "filter_kind": "maybe", "hosts": ["*"]}, "filter_kind"),
    ({"product": "", "filter_kind": "unknown", "hosts": ["*"]}, "product"),
    ({"product": "x", "filter_kind": "unknown", "hosts": []}, "hosts"),
    ({"product": "x", "filter_kind": "unknown", "hosts": ["*"], "rel_path": "../up"}, "rel_path"),
    ({"product": "x", "filter_kind": "unknown", "hosts": ["*"], "colour": "red"}, "모르는 키"),
    ({"product": "x", "filter_kind": "none", "hosts": ["*"], "window_from_us": 5, "window_to_us": 1}, "기간"),
    ("not an object", "객체"),
])
def test_a_declaration_that_cannot_be_is_refused(manifest, problem):
    with pytest.raises(CaseStrataError) as caught:
        coverage.validate(manifest)
    assert caught.value.code == "E_INVALID_PARAMS" and problem in str(caught.value)


def test_a_refused_declaration_registers_no_root(case, tmp_path):
    from test_core_engine import job, query, run
    job_uid = ask(case, {"path": str(exported(tmp_path)), "label": "siem", "source_class": "query_export",
                         "manifest": {"product": "x", "filter_kind": "none", "hosts": ["*"]}})
    run(case)
    assert job(case, job_uid).state == "failed"
    assert query(case, "SELECT count(*) FROM evidence_roots") == [(0,)]


def test_an_export_in_a_collection_is_tool_output_and_its_logon_does_not_join_the_observed_unit(case, tmp_path):
    from test_core_engine import ingest, query
    folder = tmp_path / "kape"
    folder.mkdir()
    (folder / "hunting.csv").write_bytes(s.MDE_LOGON)
    assert ingest(case, folder).state == "finished"
    assert query(case, "SELECT origin FROM streams") == [("tool_output",)]
    assert units(case) == [("mde", "DeviceLogonEvents", "tool", "none")]
