"""Phase F19: an event log channel is written by many providers, so an event ID alone does not say what an
event is (System 1 is a time change from Kernel-General and a wake from sleep from Power-Troubleshooter). A
mapping may match on the record's provider; Application 1000·1001 and System 1·41 are typed that way."""
import pytest

from casestrata.core import normalize


def evtx(channel: str, code: str, provider: str, data: dict) -> dict:
    return {"Event": {"System": {"Channel": channel, "EventID": code, "Computer": "WS01.corp.local",
                                 "Provider": {"Name": provider, "Guid": "{00000000-0000-0000-0000-000000000000}"},
                                 "TimeCreated": {"SystemTime": "2026-11-21T09:00:00.000000Z"}, "EventRecordID": 7},
                      "EventData": data}}


CRASH = {f"Data_{i}": v for i, v in enumerate(
    ["evil.exe", "1.0.0.0", "65f0a1b2", "ntdll.dll", "10.0.19041.1", "a1b2c3d4", "c0000005", "000000000004f2a1",
     "0x1a2c", "01db3c5e5f6a7b8c", "C:\\Users\\kim\\AppData\\Local\\Temp\\evil.exe", "C:\\Windows\\SYSTEM32\\ntdll.dll",
     "8f4e2c1a-0000-4000-8000-000000000001"])}
WER = {f"Data_{i}": v for i, v in enumerate(
    ["1234567890", "4", "APPCRASH", "Not available", "0", "evil.exe", "1.0.0.0", "65f0a1b2", "ntdll.dll", "", "", "",
     "", "", "", "", "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\AppCrash_evil.exe", "", "",
     "8f4e2c1a-0000-4000-8000-000000000001"])}


@pytest.mark.parametrize(("channel", "code", "provider", "data", "event_type", "evidence"), [
    ("Application", "1000", "Application Error", CRASH, "application_crashed", "execution"),
    ("Application", "1001", "Windows Error Reporting", WER, "error_report", "other"),
    ("System", "1", "Microsoft-Windows-Kernel-General",
     {"NewTime": "2026-11-21T09:00:00.0000000Z", "OldTime": "2026-11-21T10:00:00.0000000Z", "Reason": "2"},
     "system_time_changed", "log_integrity"),
    ("System", "1", "Microsoft-Windows-Power-Troubleshooter",
     {"SleepTime": "2026-11-21T01:00:00.0000000Z", "WakeTime": "2026-11-21T08:59:00.0000000Z", "WakeSourceText": "Unknown"},
     "system_woke", "other"),
    ("System", "41", "Microsoft-Windows-Kernel-Power", {"BugcheckCode": "0", "PowerButtonTimestamp": "0"},
     "unexpected_shutdown", "other"),
])
def test_a_provider_and_its_event_id_give_the_event_type(channel, code, provider, data, event_type, evidence):
    rules = normalize.default()
    found = rules.apply(evtx(channel, code, provider, data), "evtx")
    assert (found.event_type, rules.evidence_of(found.event_type)) == (event_type, evidence)
    assert found.attrs["provider"] == provider
    assert not [i for i in found.issues if i.startswith("no_mapping")]


def test_the_same_event_id_from_another_provider_stays_untyped():
    found = normalize.default().apply(evtx("Application", "1000", "MsiInstaller", {"Data_0": "x"}), "evtx")
    assert found.event_type is None and found.issues == ("no_mapping:1000",)


def test_an_application_crash_names_the_program_and_the_module_that_faulted():
    found = normalize.default().apply(evtx("Application", "1000", "Application Error", CRASH), "evtx")
    assert found.columns["process_name"] == "evil.exe"
    assert found.columns["process_path"].lower().endswith("\\temp\\evil.exe")
    assert found.columns["pid"] == 0x1a2c
    assert (found.attrs["module_name"], found.attrs["exception_code"]) == ("ntdll.dll", "c0000005")
    assert normalize.default().attack_of("evtx", "Application", "1000", "application error") == ("T1203",)
    assert normalize.default().attack_of("evtx", "Application", "1000") == ()   # no provider: no file matches


def test_a_mapping_matches_on_a_provider_only_with_its_channel_and_code(tmp_path):
    from test_core_normalize import COMMON, _mapping, _refused, _tree
    common = COMMON + "attrs:\n  provider: {from: p}\n"
    one = _mapping("event_type: one\nevidence: other\n", '{artifact: demo, channel: Sec, event_code: ["1"], provider: A}')
    rules = normalize.compile(_tree(tmp_path, {
        "demo/_artifact.yaml": common, "demo/a.yaml": one,
        "demo/b.yaml": _mapping("event_type: two\nevidence: other\n",
                                '{artifact: demo, channel: Sec, event_code: ["1"], provider: [B, C]}'),
    }))
    assert rules.apply({"ch": "Sec", "id": 1, "p": "a"}, "demo").event_type == "one"
    assert rules.apply({"ch": "Sec", "id": 1, "p": "C"}, "demo").event_type == "two"
    assert rules.apply({"ch": "Sec", "id": 1, "p": "D"}, "demo").event_type is None
    problem = _refused(tmp_path / "x", {           # a file of any provider would match the same records
        "demo/_artifact.yaml": common, "demo/a.yaml": one,
        "demo/b.yaml": _mapping("event_type: two\nevidence: other\n", '{artifact: demo, channel: Sec, event_code: ["1"]}'),
    })
    assert "matches the same records" in str(problem)
    assert "match.provider" in str(_refused(tmp_path / "y", {
        "demo/_artifact.yaml": common,
        "demo/a.yaml": _mapping("event_type: one\nevidence: other\n", '{artifact: demo, channel: Sec, provider: []}')}))
