"""The Windows formats of Phase F11 (design spec 6.1.1; decision 25): firewall, DHCP and DNS server
logs, SQL Server's ERRORLOG, .NET usage logs, Exchange message tracking, AnyDesk and TeamViewer, the
hosts file, XP's .job and .evt files, $Boot, Defender's detection history, browser cookies, logins
and form values, Safari history and the Windows notification database."""
import sqlite3
import struct
from contextlib import closing

import orjson
import pytest

from casestrata.core import normalize
from casestrata.core.parsers import registry
from casestrata.core.parsers import browsers_more as bm
from casestrata.core.parsers import windows_binary as wb
from casestrata.core.parsers import windows_logs as wl
from test_core_browsers import parse, records as db_records, src
from test_core_windows import issues, parsed, records

NORM = normalize.default()


def typed(fields, artifact):
    got = NORM.apply(fields, artifact)
    return got, NORM.evidence_of(got.event_type)


def chosen(data: bytes, lineage: str) -> str:
    name = lineage.rsplit("/", 1)[-1]
    return registry.choose(data[:4096], name, lineage=lineage).parser.name


# --- text logs ----------------------------------------------------------------------------------------

def test_the_firewall_log_is_connections_in_local_time():
    data = (b"#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Time Format: Local\n"
            b"#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid\n"
            b"2022-10-22 10:11:12 ALLOW TCP 10.0.0.5 203.0.113.9 49712 443 0 - - - - - - - SEND 4242\n")
    assert chosen(data, "root:k/C/Windows/System32/LogFiles/Firewall/pfirewall.log") == "windows_firewall"
    (row,) = records(parsed(wl.FirewallLogParser(), data, "pfirewall.log"))
    got, kind = typed(row.fields, "windows_firewall")
    assert (got.event_type, kind, got.columns["outcome"], got.columns["dst_port"]) == ("network_connect", "network", "success", 443)
    assert got.times[0].raw == "2022-10-22T10:11:12"            # local time: no zone


def test_dhcp_and_dns_server_logs():
    dhcp = (b"\t\tMicrosoft DHCP Service Activity Log\n\nEvent ID  Meaning\n00\tThe log was started.\n"
            b"ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name, TransactionID, QResult\n"
            b"10,10/22/22,10:11:12,Assign,10.0.0.50,EVIL-LAPTOP.corp.example,001122334455,,12345,0\n")
    assert chosen(dhcp, "root:k/C/Windows/System32/dhcp/DhcpSrvLog-Sat.log") == "dhcp_server"
    lease = [r for r in records(parsed(wl.DhcpServerLogParser(), dhcp, "DhcpSrvLog-Sat.log")) if r.fields["kind"] == "lease"][0]
    got, kind = typed(lease.fields, "dhcp_server")
    assert (got.event_type, kind, got.attrs["interface_ip"], got.times[0].raw) == ("dhcp_lease", "network", "10.0.0.50",
                                                                                  "2022-10-22T10:11:12")
    dns = (b"10/22/2022 10:11:12 AM 0E3C PACKET  000001F5AB2C1D20 UDP Rcv 10.0.0.5        4a2b   Q [0001   D   NOERROR] A      "
           b"(4)evil(7)example(3)net(0)\n")
    (query,) = records(parsed(wl.DnsServerLogParser(), dns, "dns.log"))
    got, _ = typed(query.fields, "dns_server")
    assert (got.event_type, got.columns["domain"], got.columns["src_ip"]) == ("dns_query", "evil.example.net", "10.0.0.5")


def test_sql_server_logons_dotnet_usage_and_exchange_tracking():
    errorlog = (b"2022-10-22 10:11:12.34 Logon       Login failed for user 'sa'. Reason: Password did not match. [CLIENT: 203.0.113.9]\n"
                b"2022-10-22 10:11:13.00 spid51      Using 'xpstar.dll' version '2019.150.2000' to execute extended stored procedure\n")
    login, line = records(parsed(wl.MssqlErrorlogParser(), errorlog, "ERRORLOG"))
    got, kind = typed(login.fields, "mssql_errorlog")
    assert (got.event_type, got.columns["outcome"], got.columns["target_account"], got.columns["src_ip"]) == (
        "logon", "failure", "sa", "203.0.113.9")
    usage = b'1,"System, Version=4.0.0.0",C:\\Windows\\assembly\\System.ni.dll,0\n'
    path = "root:k/C/Users/bob/AppData/Local/Microsoft/CLR_v4.0/UsageLogs/SharpHound.exe.log"
    assert chosen(usage, path) == "dotnet_usage"
    (program,) = records(parsed_at(wl.DotnetUsageParser(), usage, path))
    got, kind = typed(program.fields, "dotnet_usage")
    assert (got.event_type, kind, got.columns["process_name"], got.columns["actor_account"]) == (
        "process_executed", "execution", "SharpHound.exe", "bob")
    tracking = (b"#Software: Microsoft Exchange Server\n#Version: 15.02.0986.005\n"
                b"#Fields: date-time,client-ip,client-hostname,server-ip,server-hostname,source-context,connector-id,source,event-id,"
                b"internal-message-id,message-id,network-message-id,recipient-address,recipient-status,total-bytes,recipient-count,"
                b"related-recipient-address,reference,message-subject,sender-address\n"
                b"2022-10-22T10:11:12.345Z,10.0.0.5,ws01,,ex01,,,SMTP,SEND,1,<a@b>,x,eve@evil.example,250,4096,1,,,Invoice,bob@corp.example\n")
    (mail,) = records(parsed(wl.ExchangeTrackingParser(), tracking, "MSGTRK2022102210-1.LOG"))
    got, kind = typed(mail.fields, "exchange_tracking")
    assert (got.event_type, got.attrs["recipient"], got.attrs["subject"]) == ("mail_tracked", "eve@evil.example", "Invoice")


def parsed_at(parser, data, lineage):
    from casestrata.core.parsers import ParseContext
    return list(parser.parse(src(data), ParseContext(lineage, lineage.rsplit("/", 1)[-1], {})))


def test_remote_control_tools_and_the_hosts_file():
    trace = (b"   info 2022-10-22 10:11:12.345       gsvc   4242   5555                   anynet.relay_conn - Logged in from 203.0.113.9:49812 on relay x.\n"
             b"Incoming    2022-10-22, 10:11    User                          123456789    987654321\n")
    remote, conn = records(parsed(wl.AnyDeskParser(), trace, "ad.trace"))
    got, kind = typed(remote.fields, "anydesk")
    assert (got.event_type, kind, got.columns["src_ip"]) == ("remote_tool_session", "logon", "203.0.113.9")
    assert typed(conn.fields, "anydesk")[0].attrs["remote_tool_id"] == "123456789"
    tv = "123456789\tEVIL-PC\t22-10-2022 10:11:12\t22-10-2022 10:40:00\tbob\tRemoteControl\t{guid}\n".encode()
    (session,) = records(parsed(wl.TeamViewerParser(), tv, "Connections_incoming.txt"))
    got, _ = typed(session.fields, "teamviewer")
    assert (got.event_type, got.columns["target_account"], got.times[0].raw) == ("remote_tool_session", "bob", "2022-10-22T10:11:12")
    hosts = b"# comment\n127.0.0.1 localhost\n203.0.113.9 update.microsoft.com windowsupdate.com\n"
    path = "root:k/C/Windows/System32/drivers/etc/hosts"
    assert chosen(hosts, path) == "hosts_file"
    entries = [r for r in records(parsed_at(wl.HostsFileParser(), hosts, path)) if r.fields["kind"] == "entry"]
    got, kind = typed(entries[1].fields, "hosts_file")
    assert (got.event_type, kind, got.columns["domain"], got.columns["dst_ip"]) == ("hosts_entry", "configuration",
                                                                                   "update.microsoft.com", "203.0.113.9")


# --- binary ------------------------------------------------------------------------------------------

def job_file() -> bytes:
    fixed = struct.pack("<HH16sHHHHHHIIIII", 0x0501, 1, b"\x11" * 16, 68, 0, 0, 0, 0, 0, 0x20, 0, 0, 0x41300, 0)
    fixed += struct.pack("<8H", 2022, 10, 6, 22, 10, 11, 12, 0)

    def text(value: str) -> bytes:
        body = (value + "\x00").encode("utf-16-le") if value else b""
        return struct.pack("<H", len(body) // 2) + body
    variable = struct.pack("<H", 0) + text("C:\\x\\evil.exe") + text("-d") + text("C:\\x") + text("CORP\\bob") + text("update")
    variable += struct.pack("<H", 0) + struct.pack("<H", 0)
    trigger = struct.pack("<HH3H3HHHIIII3HHHH", 48, 0, 2022, 10, 22, 0, 0, 0, 10, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0)
    return fixed + variable + struct.pack("<H", 1) + trigger


def test_an_xp_job_file_is_a_registered_task():
    data = job_file()
    assert chosen(data, "root:k/C/Windows/Tasks/At1.job") == "job"
    (job,) = records(parsed(wb.JobParser(), data, "At1.job"))
    assert (job.fields["app"], job.fields["parameters"], job.fields["author"], job.fields["last_run"]) == (
        "C:\\x\\evil.exe", "-d", "CORP\\bob", "2022-10-22T10:11:12.000")
    assert job.fields["triggers"].startswith("daily 2022-10-22")
    got, kind = typed(job.fields, "job")
    assert (got.event_type, kind, got.columns["command_line"]) == ("task_registered", "configuration", "C:\\x\\evil.exe -d")


def evt_record(number: int, event_id: int, strings: list[str], when: int = 1666430000) -> bytes:
    names = "Security\x00WS01\x00".encode("utf-16-le")
    texts = "".join(s + "\x00" for s in strings).encode("utf-16-le")
    string_at = 0x38 + len(names)
    length = string_at + len(texts) + 4
    head = struct.pack("<I4sIIIIHHHHIIIIII", length, b"LfLe", number, when, when, event_id, 8, len(strings), 0, 0, 0,
                       string_at, 0, 0, 0, string_at + len(texts))
    return head + names + texts + struct.pack("<I", length)


def test_an_xp_event_log_reads_its_records_with_their_insertion_strings():
    header = struct.pack("<I4sIIIIIIIIII", 0x30, b"LfLe", 1, 1, 0x30, 0, 3, 1, 0x80000, 0, 0, 0x30)
    logon = ["eve", "CORP", "(0x0,0x3E7)", "10", "User32", "Negotiate", "WS01", "-", "-", "-", "-", "-", "-", "203.0.113.9", "51514"]
    data = header + evt_record(1, 528, logon) + evt_record(2, 592, ["4242", "C:\\x\\evil.exe", "1000", "eve", "CORP", "(0x0,0x3E7)"])
    assert chosen(data, "root:k/C/WINDOWS/system32/config/SecEvent.Evt") == "evt"
    first, second = records(parsed(wb.EvtParser(), data, "SecEvent.Evt"))
    got, kind = typed(first.fields, "evt")
    assert (got.channel, got.event_type, got.columns["target_account"], got.columns["src_ip"], got.host) == (
        "Security", "logon", "corp\\eve", "203.0.113.9", "ws01")
    assert typed(second.fields, "evt")[0].columns["process_name"] == "evil.exe"


def test_boot_gives_the_volume_serial_a_shortcut_names():
    sector = bytearray(512)
    sector[3:11] = b"NTFS    "
    struct.pack_into("<HB", sector, 11, 512, 8)
    struct.pack_into("<Q", sector, 72, 0x1122334455667788)
    (boot,) = records(parsed(wb.BootParser(), bytes(sector), "$Boot"))
    assert (boot.fields["volume_serial"], boot.fields["cluster_size"]) == ("5566-7788", 4096)
    assert typed(boot.fields, "ntfs_boot")[0].event_type == "volume_info"


def test_a_detection_history_file_is_carved_for_its_threat():
    text = "Trojan:Win32/Evil!ml".encode("utf-16-le") + bytes(8) + "file:_C:\\x\\evil.exe".encode("utf-16-le") + bytes(8) + \
        "S-1-5-21-1-2-3-1001".encode("utf-16-le")
    path = "root:k/C/ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory/02/7A2C5B5C"
    assert chosen(b"\x08" + text, path) == "defender_history"
    found = parsed_at(wb.DefenderHistoryParser(), b"\x08\x00" + text, path)
    (hit,) = records(found)
    assert (hit.fields["threat"], hit.fields["resource"], hit.fields["sid"]) == ("Trojan:Win32/Evil!ml", "C:\\x\\evil.exe",
                                                                                 "S-1-5-21-1-2-3-1001")
    assert ("partial_interpretation", "info", 0) in issues(found)
    assert typed(hit.fields, "defender_history")[0].event_type == "malware_detected"


# --- browser credential stores and other databases (decision 25) -------------------------------------

def test_chromium_cookies_logins_and_autofill_with_their_encrypted_values_as_written(tmp_path):
    base = "root:k/C/Users/bob/AppData/Local/Google/Chrome/User Data/Default/"
    cookies = tmp_path / "Cookies"
    with closing(sqlite3.connect(cookies)) as conn:
        conn.executescript("CREATE TABLE cookies (host_key TEXT, name TEXT, path TEXT, creation_utc INTEGER, last_access_utc INTEGER,"
                           " expires_utc INTEGER, value TEXT, encrypted_value BLOB);"
                           "INSERT INTO cookies VALUES ('.evil.example', 'session', '/', 13290000000000000, 13290000009000000, 0, '',"
                           " x'763130deadbeef');")
    (cookie,) = db_records(parse(bm.ChromiumCookiesParser(), cookies.read_bytes(), base + "Network/Cookies"))
    assert cookie.fields["encrypted_value"] == "763130deadbeef"
    got, kind = typed(cookie.fields, "browser")
    assert (got.event_type, kind, got.columns["domain"]) == ("cookie_stored", "access", ".evil.example")
    logins = tmp_path / "Login Data"
    with closing(sqlite3.connect(logins)) as conn:
        conn.executescript("CREATE TABLE logins (origin_url TEXT, action_url TEXT, username_value TEXT, password_value BLOB,"
                           " date_created INTEGER, date_last_used INTEGER, times_used INTEGER);"
                           "INSERT INTO logins VALUES ('https://mail.evil.example/', '', 'bob@evil.example', x'76313001',"
                           " 13290000000000000, 13290000009000000, 3);")
    (login,) = db_records(parse(bm.ChromiumLoginsParser(), logins.read_bytes(), base + "Login Data"))
    got, kind = typed(login.fields, "browser")
    assert (got.event_type, kind, got.columns["target_account"], login.fields["password_value"]) == (
        "browser_credential", "account", "bob@evil.example", "76313001")
    web = tmp_path / "Web Data"
    with closing(sqlite3.connect(web)) as conn:
        conn.executescript("CREATE TABLE autofill (name TEXT, value TEXT, date_created INTEGER, date_last_used INTEGER, count INTEGER);"
                           "INSERT INTO autofill VALUES ('q', 'mimikatz download', 1666430000, 1666430600, 2);")
    (form,) = db_records(parse(bm.ChromiumWebDataParser(), web.read_bytes(), base + "Web Data"))
    got, _ = typed(form.fields, "browser")
    assert (got.event_type, got.attrs["entry"]) == ("form_value_saved", "mimikatz download")


def test_firefox_logins_json_keeps_the_encrypted_user_name_as_written():
    data = orjson.dumps({"logins": [{"hostname": "https://mail.evil.example", "encryptedUsername": "MDIEEPgAAA==",
                                     "encryptedPassword": "MEIEEPgAAA==", "timeCreated": 1666430000000, "timeLastUsed": 1666430600000,
                                     "timesUsed": 2}]})
    (login,) = records(parsed(bm.FirefoxLoginsParser(), data, "logins.json"))
    got, kind = typed(login.fields, "browser")
    assert (got.event_type, kind, login.fields["username_encrypted"]) == ("browser_credential", "account", "MDIEEPgAAA==")
    assert "target_account" not in got.columns and [t.kind for t in got.times] == ["created", "last_seen"]


def test_safari_history_reads_as_visits(tmp_path):
    db = tmp_path / "History.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript("CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER);"
                           "CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);"
                           "INSERT INTO history_items VALUES (1, 'https://evil.example/x', 1);"
                           "INSERT INTO history_visits VALUES (1, 1, 688122800.5, 'X');")
    (visit,) = db_records(parse(bm.SafariHistoryParser(), db.read_bytes(), "root:u/[root]/Users/bob/Library/Safari/History.db"))
    assert visit.fields["visit_date"] == (688122800.5 + bm.COCOA) * 1_000_000
    got, _ = typed(visit.fields, "browser")
    assert (got.event_type, got.columns["domain"]) == ("web_visit", "evil.example")


def test_the_notification_database(tmp_path):
    db = tmp_path / "wpndatabase.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript("CREATE TABLE NotificationHandler (Id INTEGER, PrimaryId TEXT);"
                           "CREATE TABLE Notification (Id INTEGER, HandlerId INTEGER, Type TEXT, Payload BLOB, ArrivalTime INTEGER, ExpiryTime INTEGER);"
                           "INSERT INTO NotificationHandler VALUES (1, 'Microsoft.Office.OUTLOOK.EXE.15');"
                           "INSERT INTO Notification VALUES (5, 1, 'toast', CAST('<toast>Invoice due</toast>' AS BLOB), 133108704000000000, 0);")
    (note,) = db_records(parse(bm.NotificationsParser(), db.read_bytes(),
                               "root:k/C/Users/bob/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db"))
    got, _ = typed(note.fields, "windows_notifications")
    assert (got.event_type, got.attrs["program"], got.attrs["message"]) == ("notification_received", "microsoft.office.outlook.exe.15",
                                                                            "<toast>Invoice due</toast>")


@pytest.mark.parametrize(("name", "parser"), [("Cookies", "chromium_cookies"), ("Login Data", "chromium_logins"),
                                              ("Web Data", "chromium_webdata"), ("cookies.sqlite", "firefox_cookies"),
                                              ("formhistory.sqlite", "firefox_forms"), ("wpndatabase.db", "windows_notifications")])
def test_each_database_is_told_by_its_name(name, parser):
    assert registry.choose(b"SQLite format 3\x00" + bytes(100), name).parser.name == parser
