"""Exports for the B10 tests and goldens, written after the public schemas (ECS with Winlogbeat's
winlog fields; the Defender XDR advanced hunting tables)."""
import json


def _ecs(**winlog) -> bytes:
    base = {"@timestamp": "2026-11-21T09:00:01.123Z", "event": {"code": "4624", "kind": "event",
                                                                "ingested": "2026-11-21T09:05:00Z"},
            "host": {"name": "ws01.corp.example"},
            "winlog": {"channel": "Security", "computer_name": "WS01.corp.example", "event_id": "4624",
                       "record_id": 1201, "provider_name": "Microsoft-Windows-Security-Auditing",
                       "event_data": {"TargetUserName": "alice", "TargetDomainName": "CORP", "LogonType": "3",
                                      "IpAddress": "203.0.113.7", "IpPort": "51022"}}}
    base["winlog"].update(winlog)
    return json.dumps(base).encode() + b"\n"


ECS_LOGON = _ecs()
ECS_LOGON_2 = _ecs(record_id=1250).replace(b"09:00:01.123Z", b"09:10:00.000Z")
ECS_FLAT = json.dumps({"@timestamp": "2026-11-21T09:00:02Z", "winlog.channel": "System", "winlog.event_id": 7045,
                       "winlog.computer_name": "WS01", "winlog.record_id": 77,
                       "winlog.event_data": {"ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\PSEXESVC.exe"}}
                      ).encode() + b"\n"

MDE_PROCESS = b"".join([
    b"Timestamp,DeviceId,DeviceName,ActionType,FileName,FolderPath,SHA1,SHA256,MD5,ProcessId,ProcessCommandLine,"
    b"AccountDomain,AccountName,AccountSid,InitiatingProcessFileName,InitiatingProcessCommandLine,ReportId\r\n",
    b"2026-11-21T09:00:01.1234567Z,d1,ws01.corp.example,ProcessCreated,powershell.exe,"
    b"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe,",
    b"aa" * 20, b",", b"bb" * 32, b",", b"cc" * 16,
    b",4242,\"powershell.exe -enc SQBFAFgA\",corp,alice,S-1-5-21-1,cmd.exe,\"cmd.exe /c powershell -enc SQBFAFgA\",11\r\n",
])
MDE_LOGON = (
    b"Timestamp,DeviceId,DeviceName,ActionType,LogonType,AccountDomain,AccountName,AccountSid,Protocol,FailureReason,"
    b"RemoteIP,RemotePort,RemoteDeviceName,ReportId\r\n"
    b"2026-11-21T09:00:01Z,d1,ws01.corp.example,LogonFailed,Network,corp,admin,,NTLM,InvalidUserNameOrPassword,"
    b"203.0.113.7,51022,ws99,12\r\n"
)
MDE_NETWORK = (
    b"Timestamp,DeviceId,DeviceName,ActionType,RemoteIP,RemotePort,RemoteUrl,LocalIP,LocalPort,Protocol,"
    b"InitiatingProcessFileName,ReportId\r\n"
    b"2026-11-21T09:00:03Z,d1,ws01.corp.example,ConnectionSuccess,198.51.100.9,443,c2.example,10.0.0.5,49152,"
    b"Tcp,rclone.exe,13\r\n"
)


def _nxlog(**fields) -> bytes:
    """A record as NXLog's im_msvistalog writes it to JSON (the OTRF Security-Datasets layout): the
    envelope and the event's own fields side by side at the top level."""
    base = {"EventTime": "2026-11-21 05:00:01", "EventReceivedTime": "2026-11-21 05:00:40",
            "@timestamp": "2026-11-21T09:00:40.500Z", "@version": "1", "Hostname": "WS01.corp.example",
            "SourceModuleName": "eventlog", "SourceModuleType": "im_msvistalog", "SourceName": "Microsoft-Windows-Sysmon",
            "Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "RecordNumber": 4401,
            "Severity": "INFO", "SeverityValue": 2, "EventType": "INFO", "UserID": "S-1-5-18", "AccountName": "SYSTEM",
            "Domain": "NT AUTHORITY", "AccountType": "Well Known Group", "Message": "Process Create: ...",
            "UtcTime": "2026-11-21 09:00:01.250", "ProcessGuid": "{1}", "ProcessId": "4242",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -enc SQBFAFgA", "User": r"CORP\alice", "ParentImage": r"C:\Windows\explorer.exe",
            "tags": ["export"], "host": "collector.corp.example", "port": 5514}
    base.update(fields)
    return json.dumps({k: v for k, v in base.items() if v is not None}).encode() + b"\n"


NXLOG_SYSMON = _nxlog()
# Security forwarded by WEF, its channel in lower case and without UtcTime: EventTime with the offset the
# record's two readings of the collector's clock give stands in (patch 9-2)
NXLOG_LOGON = _nxlog(Channel="security", EventID=4624, SourceName="Microsoft-Windows-Security-Auditing", UtcTime=None,
                     Image=None, CommandLine=None, User=None, ParentImage=None, ProcessGuid=None, ProcessId=None,
                     TargetUserName="alice", TargetDomainName="CORP", LogonType="3", IpAddress="203.0.113.7",
                     IpPort="51022", UserID=None)
# ... and one with no EventReceivedTime: the collector's UTC time is all there is
NXLOG_NO_RECEIVED = _nxlog(Channel="security", EventID=4624, SourceName="Microsoft-Windows-Security-Auditing",
                           UtcTime=None, EventReceivedTime=None, Image=None, CommandLine=None, User=None,
                           ParentImage=None, ProcessGuid=None, ProcessId=None, TargetUserName="alice",
                           TargetDomainName="CORP", LogonType="3", UserID=None)
