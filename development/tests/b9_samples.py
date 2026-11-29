"""Tool output and CSV for the B9 tests and goldens, written after each tool's documented columns."""
import json

HAYABUSA_CSV = (
    b'"Timestamp","RuleTitle","Level","Computer","Channel","EventID","RecordID","Details","ExtraFieldInfo"\r\n'
    b'"2026-11-21 18:00:01.123 +09:00","Logon Failure (Wrong Password)","low","WS01.corp.example","Sec","4625",'
    b'"1201","Type: 3 | TgtUser: admin | SrcIP: 203.0.113.7","SubStatus: 0xc000006a"\r\n'
    b'"2026-11-21 18:00:02.000 +09:00","Mimikatz Use","critical","WS01.corp.example","Sysmon","1","88",'
    b'"Cmdline: mimikatz.exe ""sekurlsa::logonpasswords""\nPath: C:\\\\t\\\\m.exe","-"\r\n'
)
HAYABUSA_JSON = json.dumps({"Timestamp": "2026-11-21 09:00:01.123 +00:00", "RuleTitle": "PwSh Scriptblock",
                            "Level": "med", "Computer": "WS01", "Channel": "PwSh", "EventID": 4104, "RecordID": 9,
                            "Details": {"ScriptBlock": "IEX (New-Object Net.WebClient)"}}).encode() + b"\n"
PLASO_CSV = (
    b"datetime,timestamp_desc,source,source_long,message,parser,display_name,tag\n"
    b"2026-11-21T09:00:01.123456+00:00,Last Time Executed,PE,WinPrefetch,Prefetch [CMD.EXE] was executed - "
    b"run count 7,prefetch,OS:/C/Windows/Prefetch/CMD.EXE-0BD30981.pf,-\n"
)
PLASO_JSON = json.dumps({"__container_type__": "event", "timestamp": 1795251601123456, "timestamp_desc": "Creation Time",
                         "data_type": "fs:stat", "parser": "filestat", "message": "OS:/Users/a/x.docx Type: file",
                         "hostname": "WS01", "display_name": "OS:/Users/a/x.docx"}).encode() + b"\n"
EVTXECMD = (
    b"RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,ProcessId,ThreadId,Computer,UserId,"
    b"MapDescription,UserName,RemoteHost,PayloadData1,ExecutableInfo\r\n"
    b"1201,1201,2026-11-21 09:00:01.1234567,4624,LevelAlways,Microsoft-Windows-Security-Auditing,Security,"
    b"700,800,WS01.corp.example,,Successful logon,CORP\\alice,203.0.113.7 (WS99),LogonType 3,\r\n"
)
PECMD = (
    b"SourceFilename,SourceCreated,SourceModified,SourceAccessed,ExecutableName,Hash,Size,Version,RunCount,LastRun,"
    b"PreviousRun0,PreviousRun1,Volume0Name,Volume0Serial,FilesLoaded\r\n"
    b"C:\\Windows\\Prefetch\\CMD.EXE-0BD30981.pf,2026-11-01 00:00:00,2026-11-21 09:00:11,2026-11-21 09:00:11,"
    b"CMD.EXE,0BD30981,1024,Windows 10 or Windows Server 2016,7,2026-11-21 09:00:01.1234567,"
    b"2026-11-20 08:00:00.0000000,,\\VOLUME{01d9},A1B2C3D4,\"\\VOLUME{01d9}\\WINDOWS\\SYSTEM32\\NTDLL.DLL\"\r\n"
)
LECMD = (
    b"SourceFile,SourceCreated,SourceModified,SourceAccessed,TargetCreated,TargetModified,TargetAccessed,FileSize,"
    b"LocalPath,Arguments,WorkingDirectory,MachineID\r\n"
    b"C:\\Users\\a\\Recent\\x.lnk,2026-11-21 09:00:00,2026-11-21 09:00:00,2026-11-21 09:00:00,"
    b"2026-11-20 10:00:00.0000000,2026-11-20 11:00:00.0000000,2026-11-21 09:00:00.0000000,1024,"
    b"C:\\Users\\a\\x.docx,,C:\\Users\\a,ws01\r\n"
)
JLECMD = (
    b"SourceFile,SourceCreated,SourceModified,SourceAccessed,AppId,AppIdDescription,TargetCreated,TargetModified,"
    b"TargetAccessed,LocalPath,MachineID\r\n"
    b"C:\\x.automaticDestinations-ms,2026-11-21 09:00:00,2026-11-21 09:00:00,2026-11-21 09:00:00,"
    b"9b9cdc69c1c24e2b,Notepad,2026-11-20 10:00:00,2026-11-20 11:00:00,,C:\\secrets.txt,ws01\r\n"
)
SRUM = (
    b"Id,Timestamp,ExeInfo,ExeInfoDescription,SidType,Sid,UserName,UserId,AppId,BytesReceived,BytesSent,InterfaceLuid\r\n"
    b"1,2026-11-21 09:00:00,\\device\\harddiskvolume3\\t\\rclone.exe,,LocalUser,S-1-5-21-1,CORP\\alice,1,2,1024,"
    b"987654321,1\r\n"
)
MFTECMD = (
    b"EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,"
    b"FileSize,Created0x10,Created0x30,LastModified0x10,LastModified0x30,LastRecordChange0x10,LastAccess0x10\r\n"
    b"100,2,True,5,5,.\\Users\\a,x.docx,.docx,1024,2026-11-20 10:00:00.1234567,2026-11-20 10:00:00.1234567,"
    b"2026-11-20 11:00:00.0000000,2026-11-20 11:00:00.0000000,2026-11-20 11:00:00.0000000,2026-11-21 09:00:00.0000000\r\n"
)
PLAIN_CSV = b"user,ip,when\nalice,203.0.113.7,yesterday\nbob,\"10.0.0.5\",\"two\nlines\"\n,,\nshort\n"
