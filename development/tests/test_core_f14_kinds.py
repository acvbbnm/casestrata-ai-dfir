"""Phase F14: more kinds of events from the parsers there were (auditd, syslog and the journal, CloudTrail,
Zeek, Suricata, Defender XDR exports, pcap, MPLog)."""
import struct

import orjson
import pytest

from casestrata.core import normalize
from casestrata.core.parsers import registry
from casestrata.core.parsers import linux as lx
from casestrata.core.parsers.pcap import PcapParser
from casestrata.core.parsers.windows_more import MpLogParser
import net_build as nb
from test_core_browsers import parse
from test_core_windows import records

NORM = normalize.default()


def typed(fields, artifact):
    got = NORM.apply(fields, artifact)
    return got, NORM.evidence_of(got.event_type)


def one(parser, data: bytes, lineage: str):
    return records(parse(parser, data, lineage))


# --- auditd --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("line, event_type, kind, check", [
    ('type=USER_START msg=audit(1666430400.123:101): pid=4242 uid=0 auid=1000 ses=3 msg=\'op=PAM:session_open acct="bob" '
     'exe="/usr/sbin/sshd" hostname=203.0.113.9 addr=203.0.113.9 terminal=ssh res=success\'',
     "session_started", "logon", {"target_account": "bob", "src_ip": "203.0.113.9", "outcome": "success"}),
    ('type=CRED_ACQ msg=audit(1666430400.123:100): pid=4242 uid=0 msg=\'op=PAM:setcred acct="bob" exe="/usr/sbin/sshd" '
     'addr=203.0.113.9 terminal=ssh res=success\'', "credential_acquired", "logon", {"target_account": "bob"}),
    ('type=ADD_GROUP msg=audit(1666430400.123:102): pid=1 uid=0 auid=1000 msg=\'op=add-group id=1001 exe="/usr/sbin/groupadd" '
     'res=success\'', "group_changed", "account", {"outcome": "success"}),
    ('type=USER_CHAUTHTOK msg=audit(1666430400.123:103): pid=1 uid=0 msg=\'op=PAM:chauthtok acct="bob" exe="/usr/bin/passwd" '
     'res=success\'', "account_changed", "account", {"target_account": "bob"}),
    ('type=KERN_MODULE msg=audit(1666430400.123:104): name="diamorphine"', "kernel_module_loaded", "execution", {}),
    ('type=AVC msg=audit(1666430400.123:105): avc:  denied  { read } for  pid=4242 comm="httpd" name="shadow" dev="sda1" '
     'ino=1 scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0',
     "access_denied", "access", {"process_name": "httpd"}),
    ('type=TTY msg=audit(1666430400.123:106): tty pid=4242 uid=0 auid=1000 ses=3 major=136 minor=0 comm="bash" '
     'data=6964200D', "tty_input", "execution", {"command_line": "id"}),
    ('type=ANOM_PROMISCUOUS msg=audit(1666430400.123:107): dev=eth0 prom=256 old_prom=0 auid=1000 uid=0 gid=0 ses=3',
     "anomaly_reported", "detection", {}),
    ('type=SERVICE_START msg=audit(1666430400.123:108): pid=1 uid=0 msg=\'unit=evil comm="systemd" res=success\'',
     "service_state_changed", "other", {"outcome": "success"}),
])
def test_more_audit_record_types(line, event_type, kind, check):
    (rec,) = one(lx.AuditParser(), line.encode() + b"\n", "root:u/[root]/var/log/audit/audit.log")
    got, got_kind = typed(rec.fields, "auditd")
    assert (got.event_type, got_kind) == (event_type, kind)
    assert {k: got.columns.get(k, got.attrs.get(k)) for k in check} == check


def test_socket_calls_and_the_address_they_used():
    data = (b'type=SYSCALL msg=audit(1666430400.123:200): arch=c000003e syscall=42 success=yes exit=0 a0=3 items=0 pid=4242 '
            b'comm="curl" exe="/usr/bin/curl" key="net"\n'
            b'type=SOCKADDR msg=audit(1666430400.123:200): saddr=02000050CB0071090000000000000000\n')
    call, address = one(lx.AuditParser(), data, "root:u/[root]/var/log/audit/audit.log")
    got, kind = typed(call.fields, "auditd")
    assert (got.event_type, kind, got.columns["process_path"], got.columns["outcome"]) == \
        ("network_connect", "network", "/usr/bin/curl", "success")
    got, kind = typed(address.fields, "auditd")
    assert (got.event_type, kind, got.columns["dst_ip"], got.columns["dst_port"]) == ("socket_address", "network", "203.0.113.9", 80)
    assert got.attrs["audit_event"] == typed(call.fields, "auditd")[0].attrs["audit_event"]    # one audit event


# --- syslog and the journal ----------------------------------------------------------------------------

@pytest.mark.parametrize("line, event_type, kind, check", [
    ("Oct 22 10:11:12 web01 su[4242]: (to root) bob on pts/0", "user_switched", "logon",
     {"actor_account": "bob", "target_account": "root", "outcome": "success"}),
    ("Oct 22 10:11:12 web01 su[4242]: FAILED SU (to root) bob on pts/0", "user_switched", "logon", {"outcome": "failure"}),
    ("Oct 22 10:11:12 web01 sshd[4242]: pam_unix(sshd:session): session opened for user bob(uid=1000) by (uid=0)",
     "session_started", "logon", {"target_account": "bob", "service_name": "sshd"}),
    ("Oct 22 10:11:12 web01 sshd[4242]: pam_unix(sshd:session): session closed for user bob", "logoff", "logon",
     {"target_account": "bob"}),
    ("Oct 22 10:11:12 web01 passwd[4242]: pam_unix(passwd:chauthtok): password changed for bob", "account_changed", "account",
     {"target_account": "bob", "operation_type": "password_changed"}),
    ("Oct 22 10:11:12 web01 usermod[4242]: add 'bob' to group 'sudo'", "group_member_added", "account",
     {"target_account": "bob", "group_name": "sudo"}),
    ("Oct 22 10:11:12 web01 groupadd[4242]: new group: name=evil, GID=1001", "group_changed", "account", {"group_name": "evil"}),
    ("Oct 22 10:11:12 web01 sshd[4242]: Disconnected from user bob 203.0.113.9 port 51514", "logoff", "logon",
     {"src_ip": "203.0.113.9"}),
    ("Oct 22 10:11:12 web01 CRON[4242]: (root) CMD (/tmp/.x/run.sh)", "scheduled_task_run", "execution",
     {"command_line": "/tmp/.x/run.sh", "actor_account": "root"}),
    ("Oct 22 10:11:12 web01 systemd[1]: Started Evil Updater.", "service_state_changed", "other", {"service_name": "Evil Updater"}),
    ("Oct 22 10:11:12 web01 kernel: [ 1234.567890] usb 1-1: New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00",
     "usb_device_connected", "device", {"device_id": "0781:5567"}),
    ("Oct 22 10:11:12 web01 kernel: [ 1234.6] usb 1-1: SerialNumber: 4C530001", "usb_device_connected", "device",
     {"device_serial": "4c530001"}),
    ("Oct 22 10:11:12 web01 kernel: [1234.5] [UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=203.0.113.9 DST=10.0.0.5 LEN=60 TOS=0x00 "
     "PROTO=TCP SPT=51514 DPT=22 WINDOW=1 SYN URGP=0", "network_connect", "network",
     {"src_ip": "203.0.113.9", "dst_port": 22, "outcome": "failure"}),
])
def test_more_syslog_messages(line, event_type, kind, check):
    (rec,) = one(lx.SyslogParser(), line.encode() + b"\n", "root:u/[root]/var/log/auth.log")
    got, got_kind = typed(rec.fields, "syslog")
    assert (got.event_type, got_kind) == (event_type, kind)
    assert {k: got.columns.get(k, got.attrs.get(k)) for k in check} == check


def test_the_journal_reads_the_same_messages_and_sysmon_for_linux():
    cron = orjson.dumps({"__REALTIME_TIMESTAMP": "1666430400000000", "_HOSTNAME": "web01", "_TRANSPORT": "syslog",
                         "SYSLOG_IDENTIFIER": "CRON", "_PID": "4242", "MESSAGE": "(root) CMD (/tmp/.x/run.sh)"})
    import test_core_linux_macos_f12 as f12
    xml = f12.SYSMON.split("sysmon: ", 1)[1]
    sysmon = orjson.dumps({"__REALTIME_TIMESTAMP": "1666430400000000", "_HOSTNAME": "web01", "_TRANSPORT": "syslog",
                           "SYSLOG_IDENTIFIER": "sysmon", "MESSAGE": xml})
    first, second = one(lx.JournalParser(), cron + b"\n" + sysmon + b"\n", "root:u/journal.json")
    got, kind = typed(first.fields, "journald")
    assert (got.event_type, kind, got.columns["command_line"]) == ("scheduled_task_run", "execution", "/tmp/.x/run.sh")
    got, kind = typed(second.fields, "journald")
    assert (got.event_type, kind, got.columns["process_name"], got.times[0].raw) == \
        ("process_start", "execution", "curl", "2022-10-22T10:11:12.345678000Z")


# --- CloudTrail ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, params, event_type, kind", [
    ("AssumeRole", {"roleArn": "arn:aws:iam::111122223333:role/admin", "roleSessionName": "x"}, "cloud_session_issued", "logon"),
    ("GetCallerIdentity", None, "cloud_recon", "access"),
    ("ListBuckets", None, "cloud_recon", "access"),
    ("CreateRole", {"roleName": "backdoor"}, "iam_policy_changed", "account"),
    ("RunInstances", {"instanceType": "p3.16xlarge"}, "cloud_resource_changed", "configuration"),
    ("CreateKeyPair", {"keyName": "k"}, "cloud_credential_created", "account"),
    ("GetSecretValue", {"secretId": "prod/db"}, "cloud_secret_read", "access"),
    ("AuthorizeSecurityGroupIngress", {"groupId": "sg-1"}, "firewall_rule_configured", "configuration"),
    ("PutBucketPolicy", {"bucketName": "data"}, "cloud_storage_policy_changed", "configuration"),
    ("GetObject", {"bucketName": "data", "key": "dump.sql"}, "cloud_object_read", "access"),
    ("DeleteObject", {"bucketName": "data", "key": "dump.sql"}, "cloud_object_deleted", "deletion"),
    ("Decrypt", None, "cloud_key_used", "access"),
    ("ScheduleKeyDeletion", {"keyId": "k1"}, "cloud_key_changed", "change"),
    ("SendCommand", {"documentName": "AWS-RunShellScript"}, "cloud_remote_command", "execution"),
    ("StartSession", {"target": "i-1"}, "cloud_remote_session", "logon"),
    ("UpdateFunctionCode20150331v2", {"functionName": "f"}, "cloud_function_changed", "change"),
    ("DeleteDetector", {"detectorId": "d1"}, "logging_stopped", "log_integrity"),
    ("LeaveOrganization", None, "cloud_resource_changed", "configuration"),
])
def test_more_cloudtrail_calls(name, params, event_type, kind):
    record = {"eventTime": "2022-10-22T10:11:12Z", "eventSource": "x.amazonaws.com", "eventName": name, "awsRegion": "us-east-1",
              "sourceIPAddress": "203.0.113.9", "userIdentity": {"arn": "arn:aws:iam::111122223333:user/eve"},
              "recipientAccountId": "111122223333"}
    if params:
        record["requestParameters"] = params
    got, got_kind = typed(record, "cloudtrail")
    assert (got.event_type, got_kind) == (event_type, kind)
    if params and name in ("GetObject", "DeleteObject"):
        assert (got.attrs["object_name"], got.attrs["entry"]) == ("data", "dump.sql")


# --- Zeek and Suricata -----------------------------------------------------------------------------------------

BASE = {"ts": 1666430400.5, "uid": "C1", "id.orig_h": "10.0.0.5", "id.orig_p": 51514, "id.resp_h": "10.0.0.7", "id.resp_p": 445}


@pytest.mark.parametrize("path, extra, event_type, kind, check", [
    ("ntlm", {"username": "alice", "hostname": "WS01", "domainname": "CORP", "success": True}, "credential_validation", "logon",
     {"target_account": "corp\\alice", "outcome": "success"}),
    ("kerberos", {"request_type": "TGS", "client": "alice/CORP", "service": "cifs/fs01", "success": False, "error_msg": "x"},
     "kerberos_ticket", "logon", {"outcome": "failure"}),
    ("smb_files", {"action": "SMB::FILE_OPEN", "path": "\\\\10.0.0.7\\C$", "name": "Windows\\Temp\\x.exe", "size": 10},
     "smb_file_access", "access", {"share_name": "\\\\10.0.0.7\\c$"}),
    ("smb_mapping", {"path": "\\\\10.0.0.7\\ADMIN$", "share_type": "DISK"}, "share_accessed", "access", {}),
    ("rdp", {"cookie": "alice", "result": "Success", "client_name": "WS01"}, "remote_logon", "logon", {"target_account": "alice"}),
    ("ssh", {"auth_success": "T", "auth_attempts": 1, "client": "SSH-2.0-OpenSSH_8.9"}, "network_ssh_session", "logon",
     {"outcome": "success"}),
    ("files", {"filename": "x.exe", "mime_type": "application/x-dosexec", "total_bytes": 1024, "sha256": "aa" * 32},
     "file_transfer", "network", {"object_name": "x.exe"}),
    ("notice", {"note": "Scan::Port_Scan", "msg": "scan", "src": "10.0.0.5"}, "ids_alert", "detection", {"rule_name": "Scan::Port_Scan"}),
    ("dhcp", {"assigned_addr": "10.0.0.50", "mac": "00:11:22:33:44:55", "host_name": "evil"}, "dhcp_lease", "network",
     {"interface_ip": "10.0.0.50"}),
])
def test_more_zeek_logs(path, extra, event_type, kind, check):
    got, got_kind = typed({**BASE, "_path": path, **extra}, "zeek")
    assert (got.event_type, got_kind) == (event_type, kind)
    assert {k: got.columns.get(k, got.attrs.get(k)) for k in check} == check


@pytest.mark.parametrize("event, body, event_type, kind", [
    ("krb5", {"krb5": {"cname": "alice", "sname": "krbtgt/CORP", "msg_type": "KRB_AS_REQ", "encryption": "rc4-hmac"}},
     "kerberos_ticket", "logon"),
    ("smb", {"smb": {"command": "SMB2_COMMAND_CREATE", "filename": "evil.exe", "share": "\\\\fs01\\C$"}}, "smb_file_access", "access"),
    ("fileinfo", {"fileinfo": {"filename": "/x.exe", "sha256": "bb" * 32, "size": 10}}, "file_transfer", "network"),
    ("anomaly", {"anomaly": {"type": "decode", "event": "ipv4.trunc_pkt"}}, "network_anomaly", "detection"),
    ("flow", {"flow": {"bytes_toserver": 100, "bytes_toclient": 200, "state": "closed"}}, "network_flow", "network"),
])
def test_more_suricata_events(event, body, event_type, kind):
    record = {"timestamp": "2022-10-22T10:11:12.000000+0000", "event_type": event, "src_ip": "10.0.0.5", "src_port": 51514,
              "dest_ip": "10.0.0.7", "dest_port": 88, "proto": "TCP", **body}
    got, got_kind = typed(record, "suricata")
    assert (got.event_type, got_kind) == (event_type, kind)


# --- Defender XDR exports ------------------------------------------------------------------------------------------

DEVICE_EVENTS = ("Timestamp,DeviceId,DeviceName,ActionType,FileName,FolderPath,SHA1,SHA256,MD5,AccountDomain,AccountName,"
                 "RemoteDeviceName,ProcessId,ProcessCommandLine,RegistryKey,RegistryValueName,RemoteIP,RemotePort,LocalIP,LocalPort,"
                 "InitiatingProcessFileName,InitiatingProcessAccountDomain,InitiatingProcessAccountName,AdditionalFields,ReportId\r\n"
                 '2022-10-22T10:11:12.1234567Z,d1,ws01,AntivirusDetection,evil.exe,C:\\x\\evil.exe,,,,,,,,,,,,,,,explorer.exe,corp,bob,'
                 '"{""ThreatName"":""Trojan:Win32/Evil!ml"",""WasRemediated"":true}",1\r\n')
FILE_EVENTS = ("Timestamp,DeviceId,DeviceName,ActionType,FileName,FolderPath,SHA1,SHA256,MD5,FileOriginUrl,PreviousFileName,"
               "InitiatingProcessFileName,InitiatingProcessAccountDomain,InitiatingProcessAccountName,ReportId\r\n"
               "2022-10-22T10:11:12.1234567Z,d1,ws01,FileDeleted,Security.evtx,C:\\Windows\\System32\\winevt\\Logs\\Security.evtx,,,,,,"
               "wevtutil.exe,corp,bob,2\r\n")
IMAGE_EVENTS = ("Timestamp,DeviceId,DeviceName,ActionType,FileName,FolderPath,SHA1,SHA256,MD5,InitiatingProcessFileName,"
                "InitiatingProcessAccountDomain,InitiatingProcessAccountName,ReportId\r\n"
                "2022-10-22T10:11:12.1234567Z,d1,ws01,ImageLoaded,evil.dll,C:\\x\\evil.dll,,,,rundll32.exe,corp,bob,3\r\n")
ALERTS = ("Timestamp,AlertId,Title,Category,Severity,ServiceSource,DetectionSource,AttackTechniques\r\n"
          '2022-10-22T10:11:12Z,da1,Suspicious PowerShell,Execution,High,Microsoft Defender for Endpoint,EDR,"[""T1059.001""]"\r\n')


@pytest.mark.parametrize("data, profile, event_type, kind", [
    (DEVICE_EVENTS, "export:mde_events", "malware_detected", "detection"),
    (FILE_EVENTS, "export:mde_file", "file_deleted", "deletion"),
    (IMAGE_EVENTS, "export:mde_imageload", "image_loaded", "execution"),
    (ALERTS, "export:mde_alert_info", "security_alert", "detection"),
])
def test_more_defender_xdr_tables(data, profile, event_type, kind):
    raw = data.encode()
    choice = registry.choose(raw[:4096], "hunting.csv", lineage="root:x/hunting.csv")
    assert choice.parser.name == profile
    (rec,) = one(choice.parser, raw, "root:x/hunting.csv")
    got, got_kind = typed(rec.fields, "mde")
    assert (got.event_type, got_kind) == (event_type, kind)
    if profile == "export:mde_events":
        assert got.attrs["rule_name"] == "Trojan:Win32/Evil!ml"


# --- pcap -------------------------------------------------------------------------------------------------------

def ntlm_authenticate(user="alice", domain="CORP", workstation="WS01") -> bytes:
    texts = [domain.encode("utf-16-le"), user.encode("utf-16-le"), workstation.encode("utf-16-le")]
    at, fields = 64, b""
    for text in texts:
        fields += struct.pack("<HHI", len(text), len(text), at)
        at += len(text)
    head = b"NTLMSSP\x00" + struct.pack("<I", 3) + struct.pack("<HHI", 0, 0, 64) * 2 + fields + struct.pack("<HHI", 0, 0, 64)
    head += struct.pack("<I", 0x00000001)                     # NTLMSSP_NEGOTIATE_UNICODE
    return head + b"".join(texts)


def smb2_tree_connect(path="\\\\10.0.0.7\\C$") -> bytes:
    name = path.encode("utf-16-le")
    header = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 3, 1, 0, 0, 5, 0, 0, 7) + b"\x00" * 16
    body = struct.pack("<HHHH", 9, 0, 72, len(name)) + name
    message = header + body
    return struct.pack(">I", len(message)) + message


def test_a_capture_says_who_logged_on_over_smb_and_which_share():
    T = nb.T0
    packets = [(T, nb.tcp(nb.A, 49200, "10.0.0.7", 445, data=b"\x00\x00\x00\x10" + b"x" * 16)),
               (T + 0.1, nb.tcp("10.0.0.7", 445, nb.A, 49200, data=b"\x00\x00\x00\x10" + b"y" * 16)),
               (T + 0.2, nb.tcp(nb.A, 49200, "10.0.0.7", 445, data=b"\x00\x00\x01\x00" + b"\xfeSMB" + b"\x00" * 60 + ntlm_authenticate())),
               (T + 0.3, nb.tcp(nb.A, 49200, "10.0.0.7", 445, data=smb2_tree_connect())),
               (T + 1, nb.tcp(nb.A, 49300, "10.0.0.8", 22, data=b"SSH-2.0-OpenSSH_8.9\r\n")),
               (T + 1.1, nb.tcp("10.0.0.8", 22, nb.A, 49300, data=b"SSH-2.0-OpenSSH_7.4\r\n")),
               (T + 2, nb.tcp(nb.A, 49400, "10.0.0.9", 3389,
                              data=b"\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=alice\r\n\x01\x00\x08\x00\x03\x00\x00\x00"))]
    smb, ssh, rdp = one(PcapParser(), nb.pcap(packets), "root:x/c.pcap")
    assert (smb.fields["ntlm_user"], smb.fields["ntlm_domain"], smb.fields["ntlm_workstation"], smb.fields["smb_tree"]) == \
        ("alice", "CORP", "WS01", "\\\\10.0.0.7\\C$")
    got, _ = typed(smb.fields, "pcap")
    assert (got.columns["target_account"], got.attrs["share_name"]) == ("alice", "\\\\10.0.0.7\\c$")
    assert (ssh.fields["ssh_client"], ssh.fields["ssh_server"]) == ("SSH-2.0-OpenSSH_8.9", "SSH-2.0-OpenSSH_7.4")
    assert rdp.fields["rdp_cookie"] == "alice"


# --- MPLog --------------------------------------------------------------------------------------------------------

def test_mplog_lines_are_told_apart():
    data = (b"2022-10-22T10:11:12.345Z DETECTION_ADD Threat Name: Trojan:Win32/Evil!ml file:C:\\x\\evil.exe\n"
            b"2022-10-22T10:11:13.000Z Exclusion added: C:\\x\n"
            b"2022-10-22T10:11:14.000Z Scan Start: Quick Scan\n"
            b"2022-10-22T10:11:15.000Z Engine update applied\n")
    found = one(MpLogParser(), data, "root:k/C/ProgramData/Microsoft/Windows Defender/Support/MPLog-20221022.log")
    assert [typed(r.fields, "mplog")[0].event_type for r in found] == \
        ["malware_detected", "antivirus_changed", "antivirus_scan", None]
