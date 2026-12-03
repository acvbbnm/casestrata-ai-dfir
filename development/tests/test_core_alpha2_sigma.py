"""The second alpha test (2026-12-02), the rules of SigmaHQ: 434 of 2,453 Windows rules were skipped, 178 of
them for six fields the dictionary had no name for (``Description``, ``Data``, ``Product``, ``Payload``,
``SourceImage``, ``PipeName``).

A rule of SigmaHQ's reads a field from the record as it was read, where the record has it, and from the
standard field otherwise. So a name is given the standard field that holds the same thing, and the
mappings keep that thing there. ``Data`` is the event's data that has no name (``<Data>text</Data>``): the
parser gives those as ``Data_<n>``, and a rule reads them together.
"""
from __future__ import annotations

import pytest

from casestrata.core import rules
from test_core_sigma_rules import NORM, PS, SYSMON, compiled, evtx, normalized

WINDOWS = "{product: windows, category: %s}"
NAMES = {"Description": "description", "Product": "product", "Company": "company", "Payload": "script_block",
         "SourceImage": "process_path", "PipeName": "object_name", "Data": "message", "ProcessName": "process_path",
         "ShareName": "share_name", "Signed": "signed", "RelativeTargetName": "file_path", "CallTrace": "call_trace",
         "CurrentDirectory": "current_directory", "EventType": "registry_operation", "ContextInfo": "context_info"}


@pytest.mark.parametrize(("name", "field"), sorted(NAMES.items()))
def test_the_names_the_rules_of_sigmahq_use_have_a_standard_field(name, field):
    assert NORM.sigma.get(name) == field and field in NORM.fields


def started(**data):
    base = {"Image": "C:\\Users\\kim\\AppData\\Local\\Temp\\svchost.exe", "CommandLine": "svchost.exe -k netsvcs",
            "User": "CORP\\kim", "ProcessId": "4242", "ParentImage": "C:\\Windows\\explorer.exe", "ParentProcessId": "100",
            "Description": "Host Process for Windows Services", "Product": "Microsoft Windows Operating System",
            "Company": "Microsoft Corporation", "CurrentDirectory": "C:\\Users\\kim\\Downloads\\"}
    return evtx(SYSMON, 1, {**base, **data})


CASES = [
    ("process_creation", "{sel: {Description|contains: 'Host Process'}, f: {Image|startswith: 'C:\\\\Windows\\\\'}, "
                         "condition: sel and not f}", started(), True),
    ("process_creation", "{sel: {Description|contains: 'Host Process'}, f: {Image|startswith: 'C:\\\\Windows\\\\'}, "
                         "condition: sel and not f}", started(Description="7-Zip Console"), False),
    ("process_creation", "{sel: {Product: 'Microsoft Windows Operating System', Company: 'Microsoft Corporation'}, "
                         "condition: sel}", started(), True),
    ("process_creation", "{sel: {Product|contains: 'Sysinternals'}, condition: sel}", started(), False),
    ("process_creation", "{sel: {CurrentDirectory|contains: '\\\\Downloads\\\\'}, condition: sel}", started(), True),
    ("process_access", "{sel: {SourceImage|endswith: '\\\\rundll32.exe', TargetImage|endswith: '\\\\lsass.exe', "
                       "CallTrace|contains: 'UNKNOWN'}, condition: sel}",
     evtx(SYSMON, 10, {"SourceImage": "C:\\Windows\\System32\\rundll32.exe", "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                       "GrantedAccess": "0x1010", "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4|UNKNOWN(00000000)"}), True),
    ("create_remote_thread", "{sel: {SourceImage|endswith: '\\\\powershell.exe'}, condition: sel}",
     evtx(SYSMON, 8, {"SourceImage": "C:\\Windows\\System32\\cmd.exe", "TargetImage": "C:\\Windows\\explorer.exe"}), False),
    ("pipe_created", "{sel: {PipeName|startswith: '\\\\msagent_'}, condition: sel}",
     evtx(SYSMON, 17, {"PipeName": "\\msagent_1a", "Image": "C:\\Windows\\System32\\rundll32.exe"}), True),
    ("pipe_created", "{sel: {PipeName|startswith: '\\\\msagent_'}, condition: sel}",
     evtx(SYSMON, 18, {"PipeName": "\\lsass", "Image": "C:\\Windows\\System32\\svchost.exe"}), False),
    ("ps_module", "{sel: {Payload|contains: 'Invoke-Mimikatz'}, condition: sel}",
     evtx(PS, 4103, {"ContextInfo": "Host Application = powershell.exe\r\nUser = CORP\\kim\r\n",
                     "Payload": "CommandInvocation(Invoke-Mimikatz): \"Invoke-Mimikatz\""}, "Microsoft-Windows-PowerShell"), True),
    ("ps_module", "{sel: {ContextInfo|contains: 'Host Application = powershell.exe'}, condition: sel}",
     evtx(PS, 4103, {"ContextInfo": "Host Application = powershell.exe\r\nUser = CORP\\kim\r\n", "Payload": "x"},
          "Microsoft-Windows-PowerShell"), True),
    ("image_load", "{sel: {Signed: 'false', Description|contains: 'Mimikatz'}, condition: sel}",
     evtx(SYSMON, 7, {"Image": "C:\\Windows\\System32\\rundll32.exe", "ImageLoaded": "C:\\Users\\kim\\m.dll",
                      "Signed": "false", "Description": "Mimikatz for Windows"}), True),
]


@pytest.mark.parametrize(("category", "detection", "fields", "hit"), CASES)
def test_a_rule_that_names_one_of_them_runs_and_finds_what_the_log_says(category, detection, fields, hit):
    assert compiled(detection, WINDOWS % category).matches(normalized(fields)) is hit


def test_the_data_of_an_event_that_has_no_name_is_read_together():
    """``Data`` in a rule of SigmaHQ's is the event's unnamed data: the classic PowerShell log (400) keeps
    its host application in the third item, an application's log keeps its text in the first."""
    classic = "{product: windows, service: powershell-classic}"
    engine = evtx("Windows PowerShell", 400, {"Data_0": "Available", "Data_1": "None",
                                              "Data_2": "\tHostApplication=powershell.exe -nop -w hidden -enc SQBFAFgA\r\n"},
                  "PowerShell")
    assert compiled("{sel: {Data|contains: 'HostApplication=powershell.exe -nop'}, condition: sel}", classic).matches(normalized(engine))
    assert compiled("{sel: {Data|contains|all: ['Available', '-enc ']}, condition: sel}", classic).matches(normalized(engine))
    assert not compiled("{sel: {Data|contains: 'HostVersion=2.'}, condition: sel}", classic).matches(normalized(engine))
    application = "{product: windows, service: application}"
    mssql = evtx("Application", 15457, {"Data_0": "xp_cmdshell", "Data_1": "0", "Data_2": "1"}, "MSSQLSERVER")
    assert compiled("{sel: {EventID: 15457, Data|contains: 'xp_cmdshell'}, condition: sel}", application).matches(normalized(mssql))
    # data under the name Data itself is read as any named data is
    named = evtx("Application", 1000, {"Data": "one text"}, "App")
    assert compiled("{sel: {Data|contains: 'one text'}, condition: sel}", application).matches(normalized(named))
    # and an event that has only named data has no unnamed data to find anything in
    assert not compiled("{sel: {Data|contains: 'alice'}, condition: sel}", application).matches(
        normalized(evtx("Application", 1000, {"TargetUserName": "alice"}, "App")))


def test_the_mappings_keep_what_the_names_stand_for():
    """Where a record's own values cannot be had again (an export), the standard field is what a rule reads."""
    made = NORM.apply(started(), "evtx")
    assert made.attrs["description"] == "Host Process for Windows Services"
    assert made.attrs["product"] == "Microsoft Windows Operating System" and made.attrs["company"] == "Microsoft Corporation"
    assert made.attrs["current_directory"] == "C:\\Users\\kim\\Downloads\\"
    access = NORM.apply(evtx(SYSMON, 10, {"SourceImage": "C:\\a.exe", "TargetImage": "C:\\b.exe", "CallTrace": "ntdll.dll+1|UNKNOWN"}), "evtx")
    assert access.attrs["call_trace"] == "ntdll.dll+1|UNKNOWN"
    loaded = NORM.apply(evtx(SYSMON, 7, {"Image": "C:\\a.exe", "ImageLoaded": "C:\\m.dll", "Description": "d", "Product": "p",
                                         "Company": "c"}), "evtx")
    assert (loaded.attrs["description"], loaded.attrs["product"], loaded.attrs["company"]) == ("d", "p", "c")
    module = NORM.apply(evtx(PS, 4103, {"ContextInfo": "Host Application = powershell.exe\r\n", "Payload": "x"},
                             "Microsoft-Windows-PowerShell"), "evtx")
    assert module.attrs["context_info"].startswith("Host Application")
    for code in (12, 13, 14):
        registry = NORM.apply(evtx(SYSMON, code, {"EventType": "SetValue", "TargetObject": "HKLM\\x", "Image": "C:\\a.exe"}), "evtx")
        assert registry.attrs["registry_operation"] == "setvalue", code      # a keyword is kept in lower case
    alone = rules.view_of(made.artifact, made.channel, made.event_code, made.lane, made.columns, made.attrs, made.host)
    rule = compiled("{sel: {Description|contains: 'Host Process'}, condition: sel}", WINDOWS % "process_creation")
    assert rule.matches(alone) is True
