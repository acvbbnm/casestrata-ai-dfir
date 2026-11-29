"""Microsoft cloud audit logs, memory tool outputs, Velociraptor results and the EZ Tools CSVs read in
F7 (design spec 6.1.1, decisions 23 and 24): what each export holds becomes an event of its evidence
class; a memory image or a locked archive becomes a collection request instead of a silent gap."""
import hashlib

import orjson
import pytest

from casestrata.core import connect, expect, normalize
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, registry
from casestrata.core.parsers.cloud_more import (AzureActivityParser, EntraParser, M365UalCsvParser, M365UalParser,
                                                address)
from casestrata.core.parsers.memory_tools import MemProcFsParser, VolatilityParser
from casestrata.core.parsers.tool_output import EzToolsCsvParser
from casestrata.core.parsers.velociraptor import VelociraptorParser
from query_case import Case, reader, rec

NORM = normalize.default()


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def parsed(parser, data: bytes, lineage: str):
    name = lineage.replace("!", "/").rsplit("/", 1)[-1]
    return list(parser.parse(src(data), ParseContext(lineage, name, {})))


def records(found):
    return [r for r in found if isinstance(r, RawRecord)]


def chosen(data: bytes, lineage: str) -> str | None:
    pick = registry.choose(data[:4096], lineage.replace("!", "/").rsplit("/", 1)[-1], lineage=lineage).parser
    return pick.name if pick else None


def norm(record, artifact):
    got = NORM.apply(record.fields, artifact)
    return got, NORM.evidence_of(got.event_type)


# --- Microsoft 365, Entra, Azure ----------------------------------------------------------------------

UAL = [{"CreationTime": "2022-10-22T10:11:12", "Id": "a1", "Operation": "UserLoggedIn", "OrganizationId": "org1",
        "RecordType": 15, "UserId": "bob@contoso.com", "Workload": "AzureActiveDirectory", "ClientIP": "203.0.113.9:51514"},
       {"CreationTime": "2022-10-22T10:12:00", "Id": "a2", "Operation": "New-InboxRule", "OrganizationId": "org1",
        "UserId": "bob@contoso.com", "Workload": "Exchange", "ClientIP": "[2001:db8::9]:443", "ObjectId": "fwd-all"},
       {"CreationTime": "2022-10-22T10:13:00", "Id": "a3", "Operation": "Consent to application.",
        "OrganizationId": "org1", "UserId": "bob@contoso.com", "Workload": "AzureActiveDirectory", "ObjectId": "EvilApp"}]


@pytest.mark.parametrize("data", [b"\n".join(orjson.dumps(r) for r in UAL), orjson.dumps(UAL),
                                  orjson.dumps({"value": UAL})])
def test_the_unified_audit_log_in_each_json_shape(data):
    assert chosen(data, "root:c/m365/audit.json") == "m365_ual"
    logon, rule, consent = records(parsed(M365UalParser(), data, "root:c/m365/audit.json"))
    got, kind = norm(logon, "m365")
    assert (got.event_type, kind, got.columns["outcome"], got.columns["src_ip"], got.host) == (
        "logon", "logon", "success", "203.0.113.9", "org1")
    assert [(t.raw, t.format) for t in got.times] == [("2022-10-22T10:11:12", "utc")]
    got, kind = norm(rule, "m365")
    assert (got.event_type, kind, got.columns["src_ip"]) == ("mail_rule_changed", "configuration", "2001:db8::9")
    assert norm(consent, "m365")[0].event_type == "app_consented"


def test_the_purview_csv_export_reads_its_audit_data_and_falls_back_on_its_columns():
    row = orjson.dumps(UAL[0]).decode().replace('"', '""')
    data = (f'CreationDate,UserIds,Operations,AuditData\n2022-10-22T10:11:12.0000000Z,bob@contoso.com,UserLoggedIn,"{row}"\n'
            '2022-10-22T10:11:13.0000000Z,eve@contoso.com,UserLoginFailed,not json\n').encode()
    assert chosen(data, "root:c/AuditLog.csv") == "m365_ual_csv"
    good, bad = records(parsed(M365UalCsvParser(), data, "root:c/AuditLog.csv"))
    assert good.fields["Workload"] == "AzureActiveDirectory" and good.fields["cs_ip"] == "203.0.113.9"
    got, _ = norm(bad, "m365")
    assert (bad.fields["cs_audit_data_unread"], got.event_type, got.columns["outcome"]) == (True, "logon", "failure")


SIGNIN = {"id": "s1", "createdDateTime": "2022-10-22T10:11:12Z", "userPrincipalName": "bob@contoso.com",
          "ipAddress": "203.0.113.9", "appDisplayName": "Office 365 Exchange Online", "clientAppUsed": "Browser",
          "status": {"errorCode": 50126, "failureReason": "Invalid username or password."}}
AUDIT = {"id": "d1", "activityDateTime": "2022-10-22T10:20:00Z", "activityDisplayName": "Add member to role",
         "category": "RoleManagement", "result": "success",
         "initiatedBy": {"user": {"userPrincipalName": "bob@contoso.com", "ipAddress": "203.0.113.9"}},
         "targetResources": [{"userPrincipalName": "eve@contoso.com"}]}


def test_entra_sign_ins_and_audit_records_including_a_log_analytics_export():
    data = orjson.dumps({"value": [SIGNIN, AUDIT]})
    assert chosen(data, "root:c/entra.json") == "entra"
    sign_in, audit = records(parsed(EntraParser(), data, "root:c/entra.json"))
    got, kind = norm(sign_in, "entra")
    assert (got.event_type, kind, got.columns["outcome"], got.columns["target_account"]) == (
        "logon", "logon", "failure", "bob@contoso.com")
    assert got.attrs["failure_reason"] == "Invalid username or password."
    got, kind = norm(audit, "entra")
    assert (got.event_type, kind, got.columns["actor_account"], got.attrs["object_name"]) == (
        "directory_changed", "account", "bob@contoso.com", "eve@contoso.com")
    analytics = orjson.dumps([{"TimeGenerated": "2022-10-22T10:11:12Z", "Category": "SignInLogs",
                               "OperationName": "Sign-in activity", "properties": {**SIGNIN, "status": {"errorCode": 0}}}])
    assert chosen(analytics, "root:c/law.json") == "entra"
    (one,) = records(parsed(EntraParser(), analytics, "root:c/law.json"))
    assert norm(one, "entra")[0].columns["outcome"] == "success"
    other = orjson.dumps([{"TimeGenerated": "x", "Category": "StorageRead", "properties": {}}])
    assert chosen(other, "root:c/storage.json") != "entra"


def test_the_azure_activity_log_as_the_portal_and_diagnostic_settings_write_it():
    portal = orjson.dumps([{"eventTimestamp": "2022-10-22T10:30:00.1234567Z", "caller": "bob@contoso.com",
                            "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
                            "status": {"value": "Succeeded"}, "resourceId": "/subscriptions/s1/x",
                            "subscriptionId": "s1", "category": {"value": "Administrative"},
                            "httpRequest": {"clientIpAddress": "203.0.113.9"}}])
    assert chosen(portal, "root:c/activity.json") == "azure_activity"
    (role,) = records(parsed(AzureActivityParser(), portal, "root:c/activity.json"))
    got, kind = norm(role, "azure")
    assert (got.event_type, kind, got.columns["outcome"], got.columns["src_ip"], got.host) == (
        "account_changed", "account", "success", "203.0.113.9", "s1")
    monitor = orjson.dumps({"records": [{"time": "2022-10-22T10:31:00Z", "resourceId": "/subscriptions/s1/y",
                                         "operationName": "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
                                         "category": "Administrative", "resultType": "Success",
                                         "callerIpAddress": "203.0.113.9"}]})
    (diag,) = records(parsed(AzureActivityParser(), monitor, "root:c/PT1H.json"))
    assert norm(diag, "azure")[0].event_type == "audit_policy_changed"


@pytest.mark.parametrize(("text", "ip"), [("203.0.113.9", "203.0.113.9"), ("203.0.113.9:443", "203.0.113.9"),
                                          ("[2001:db8::9]:443", "2001:db8::9"), ("2001:db8::9", "2001:db8::9"),
                                          ("not an address", None), ("", None)])
def test_an_address_is_given_without_its_port(text, ip):
    assert address(text) == ip


# --- memory tools ----------------------------------------------------------------------------------------

PSTREE = [{"PID": 4, "PPID": 0, "ImageFileName": "System", "CreateTime": "2022-10-22T09:00:00+00:00",
           "__children": [{"PID": 4242, "PPID": 4, "ImageFileName": "evil.exe", "CreateTime": "2022-10-22T10:11:12+00:00",
                           "__children": []}]}]


def test_volatility_json_trees_jsonl_and_csv_are_the_same_rows():
    json_tree = orjson.dumps(PSTREE)
    assert chosen(json_tree, "root:m/windows.pstree.json") == "volatility"
    rows = records(parsed(VolatilityParser(), json_tree, "root:m/windows.pstree.json"))
    assert [(r.fields["cs_pid"], r.fields["TreeDepth"], r.fields["plugin"]) for r in rows] == [(4, 0, "process"),
                                                                                               (4242, 1, "process")]
    got, kind = norm(rows[1], "memory")
    assert (got.event_type, kind, got.columns["process_name"], got.columns["parent_pid"]) == (
        "process_listed", "collection_state", "evil.exe", 4)
    assert [(t.kind, t.raw) for t in got.times] == [("created", "2022-10-22T10:11:12+00:00")]
    lines = b'{"PID": 4242, "Process": "evil.exe", "Args": "evil.exe -c 203.0.113.9"}\n'
    (cmd,) = records(parsed(VolatilityParser(), lines, "root:m/cmdline.jsonl"))
    assert norm(cmd, "memory")[0].columns["command_line"] == "evil.exe -c 203.0.113.9"
    csv_data = (b"TreeDepth,Offset,Proto,LocalAddr,LocalPort,ForeignAddr,ForeignPort,State,PID,Owner,Created\n"
                b"0,0x1,TCPv4,10.0.0.5,49712,203.0.113.9,443,ESTABLISHED,4242,evil.exe,2022-10-22 10:11:12.000000 UTC\n")
    assert chosen(csv_data, "root:m/out.csv") == "volatility"
    (net,) = records(parsed(VolatilityParser(), csv_data, "root:m/out.csv"))
    got, kind = norm(net, "memory")
    assert (got.event_type, got.columns["dst_ip"], got.columns["dst_port"], got.times[0].raw) == (
        "connection_listed", "203.0.113.9", 443, "2022-10-22T10:11:12.000000+00:00")


def test_volatility_text_tables_of_version_3_and_2():
    quick = (b"Volatility 3 Framework 2.5.0\nProgress:  100.00\t\tPDB scanning finished\n\n"
             b"PID\tProcess\tStart VPN\tEnd VPN\tTag\tProtection\tCommitCharge\tPrivateMemory\tFile output\tHexdump\tDisasm\n"
             b"4242\tevil.exe\t0x1c0000\t0x1cffff\tVadS\tPAGE_EXECUTE_READWRITE\t16\t1\tDisabled\t4d 5a\tdec ebp\n")
    assert chosen(quick, "root:m/malfind.txt") == "volatility"
    (hit,) = records(parsed(VolatilityParser(), quick, "root:m/malfind.txt"))
    got, kind = norm(hit, "memory")
    assert (got.event_type, kind, got.attrs["memory_protection"]) == ("injected_code_suspected", "detection",
                                                                      "page_execute_readwrite")
    vol2 = (b"Volatility Foundation Volatility Framework 2.6\n"
            b"Offset(P)          Proto    Local Address                  Foreign Address      State            Pid      Owner          Created\n"
            b"------------------ -------- ------------------------------ -------------------- ---------------- -------- -------------- -------\n"
            b"0x7d6123b0         TCPv4    10.0.0.5:49712                 203.0.113.9:443      ESTABLISHED      4242     evil.exe       2022-10-22 10:11:12 UTC+0000\n")
    (conn,) = records(parsed(VolatilityParser(), vol2, "root:m/netscan.txt"))
    assert (conn.fields["cs_remote_ip"], conn.fields["cs_remote_port"], conn.fields["cs_created"]) == (
        "203.0.113.9", 443, "2022-10-22T10:11:12+00:00")


def test_a_csv_with_a_pid_column_is_not_taken_for_a_memory_tools_output():
    other = b"Name,PID,PPID,Start,Owner\nx,1,0,2022-10-22,bob\n"
    assert chosen(other, "root:m/inventory.csv") not in ("volatility", "memprocfs")


def test_memprocfs_forensic_csvs():
    data = b"PID,PPID,State,ShortName,Name,User,CreateTime,ExitTime\n4242,4,0,evil.exe,\\Device\\evil.exe,bob,2022-10-22 10:11:12 UTC,\n"
    assert chosen(data, "root:m/forensic/csv/process.csv") == "memprocfs"
    (row,) = records(parsed(MemProcFsParser(), data, "root:m/forensic/csv/process.csv"))
    got, _ = norm(row, "memory")
    assert (got.channel, got.event_type, got.columns["pid"]) == ("memprocfs", "process_listed", 4242)


# --- Velociraptor ------------------------------------------------------------------------------------

def test_velociraptor_results_rows_by_their_artifact():
    pslist = (b'{"Pid": 4242, "Ppid": 4, "Name": "evil.exe", "CommandLine": "evil.exe -c x", "Exe": "C:\\\\x\\\\evil.exe",'
              b' "Username": "CORP\\\\bob", "CreateTime": "2022-10-22T10:11:12Z"}\n')
    path = "root:v/col.zip!results/Windows.System.Pslist.json"
    assert chosen(pslist, path) == "velociraptor"
    (proc,) = records(parsed(VelociraptorParser(), pslist, path))
    got, kind = norm(proc, "velociraptor")
    assert (got.channel, got.event_type, kind, got.columns["actor_account"]) == (
        "Windows.System.Pslist", "process_listed", "collection_state", "corp\\bob")
    netstat = (b'{"Pid": 4242, "Name": "evil.exe", "Laddr": {"IP": "10.0.0.5", "Port": 49712},'
               b' "Raddr": {"IP": "203.0.113.9", "Port": 443}, "Status": "ESTAB", "Timestamp": "2022-10-22T10:11:12Z"}\n')
    (conn,) = records(parsed(VelociraptorParser(), netstat, "root:v/col.zip!results/Windows.Network.Netstat.json"))
    assert norm(conn, "velociraptor")[0].columns["dst_ip"] == "203.0.113.9"
    unknown = orjson.dumps([{"A": 1}])
    (row,) = records(parsed(VelociraptorParser(), unknown, "root:v/col.zip!results/Custom.Thing%2FSource.json"))
    assert (row.fields["vr_artifact"], row.fields["vr_kind"]) == ("Custom.Thing/Source", "row")
    assert norm(row, "velociraptor")[0].event_type is None


# --- EZ Tools CSVs of F7 ----------------------------------------------------------------------------

@pytest.mark.parametrize(("header", "row", "name", "event_type", "kind"), [
    ("ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed,Duplicate,SourceFile",
     "1,0,C:\\x\\evil.exe,2022-10-22 10:11:12,NA,False,SYSTEM", "AppCompatCache.csv", "file_listed_in_shimcache", "presence"),
    ("ProgramId,FileKeyLastWriteTimestamp,SHA1,IsOsComponent,FullPath,Name",
     "0000,2022-10-22 10:11:12,abc,False,c:\\x\\evil.exe,evil.exe", "Amcache_UnassociatedFileEntries.csv", "file_seen", "presence"),
    ("SourceName,FileType,FileName,FileSize,DeletedOn", "$IABC.zip,File,C:\\loot.zip,4096,2022-10-22 10:11:12",
     "RBCmd.csv", "file_deleted", "deletion"),
    ("BagPath,Slot,NodeSlot,MRUPosition,AbsolutePath,ShellType,LastWriteTime",
     "BagMRU\\0,0,1,0,E:\\loot,Directory,2022-10-22 10:11:12", "UsrClass.csv", "folder_opened", "access"),
])
def test_the_ez_tools_csvs_that_read_what_f2_to_f4_read(header, row, name, event_type, kind):
    data = f"{header}\n{row}\n".encode()
    assert chosen(data, f"root:k/out/{name}") == "ezt_csv"
    (one,) = records(parsed(EzToolsCsvParser(), data, f"root:k/out/{name}"))
    got, got_kind = norm(one, "ezt")
    assert (got.event_type, got_kind) == (event_type, kind)


def test_a_sqlecmd_csv_is_told_by_its_name():
    data = b"ID,URL,Title,VisitTime\n1,https://x.example/,X,2022-10-22 10:11:12\n"
    name = "20221022101112_ChromiumBrowser_HistoryVisits_History.csv"
    assert chosen(data, f"root:k/out/{name}") == "ezt_csv"
    (one,) = records(parsed(EzToolsCsvParser(), data, f"root:k/out/{name}"))
    assert (one.fields["tool"], one.fields["sqlecmd_map"]) == ("SQLECmd", "ChromiumBrowser_HistoryVisits")


# --- collection requests: memory images and locked archives (decisions 23, 24) ---------------------

@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def _codes(case):
    with reader(case) as conn:
        return {(i.code, i.artifact, i.refs) for i in expect.collection_requests(conn).items}


def test_a_memory_image_without_tool_results_asks_for_them_and_then_for_the_plugins_missing(case):
    case.stream([rec("x", artifact="evtx")])        # the host
    case.pending("memory/ws01.raw")
    assert ("memory_not_analyzed", "memory_images", ()) in _codes(case)
    out = case.stream([rec("p", artifact="memory", channel="volatility", lane="process",
                           columns={"event_code": "process", "event_type": "process_listed"})], artifact="memory",
                      name="memory/pslist.json")
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE streams SET parser = 'volatility' WHERE stream_id = ?", (out._stream.stream_id,))
    codes = _codes(case)
    assert not any(c[0] == "memory_not_analyzed" for c in codes)
    # one line for the host, the plugins it lacks named in it
    (missing,) = [c for c in codes if c[0] == "memory_plugin_missing"]
    assert set(missing[2]) == {"cmdline", "dlllist", "malfind", "netscan", "svcscan"}


def test_a_locked_archive_asks_a_person_to_open_it(case):
    case.stream([rec("x", artifact="evtx")])
    case.pending("evidence/loot.7z")
    member = case.pending("evidence/col.zip!secret.evtx")
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE streams SET state = 'blocked', state_reason = 'encrypted' WHERE stream_id = ?", (member,))
    with reader(case) as conn:
        lines = [i for i in expect.collection_requests(conn).items if i.code == "locked_archive"]
    assert lines and all(i.action == "collect" for i in lines)
    assert any("secret.evtx" in p for i in lines for p in i.paths)
