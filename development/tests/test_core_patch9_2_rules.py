r"""Patch 9-2, the builtin rules the hold-out run on APT29 Day2 found missing: the triage showed none of
the file time set back (Sysmon 2), the UAC bypass through sdclt, the drive mapped to a OneDrive folder,
the secure delete or the account made. Each rule here is written from the record that case has, and
each is checked against what is ordinary on a machine.
"""
from __future__ import annotations

import pytest

from casestrata.core import normalize, rules

NORM = normalize.default()
RULES = rules.builtin(NORM)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
TIMESTOMP, UAC, WEBDAV, LICENCE, ZEDS, CREATED, NET_ADD = (
    "cs-0012-file-time-changed-by-script", "cs-0013-uac-bypass-shell-open", "cs-0014-webdav-drive-mapped",
    "cs-0015-sdelete-licence", "cs-0016-file-deleted-overwritten-name", "cs-0017-account-created",
    "cs-0018-net-user-add")


def hits(code: str, lane: str, columns: dict, channel: str = SYSMON, attrs: dict | None = None) -> set[str]:
    return set(RULES.match(rules.view_of("evtx", channel, code, lane, columns, attrs or {}, "utica")))


def time_changed(image: str) -> set[str]:
    return hits("2", "file", {"event_type": "file_time_changed", "process_path": image,
                              "file_path": "C:\\Users\\dschrute\\AppData\\Roaming\\Microsoft\\kxwn.lock"})


def registry_set(key: str) -> set[str]:
    return hits("13", "registry", {"event_type": "registry_set", "registry_key": key,
                                   "process_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"})


def started(image: str, command: str, code: str = "1", channel: str = SYSMON) -> set[str]:
    return hits(code, "process", {"event_type": "process_start", "process_path": image, "command_line": command},
                channel=channel)


def deleted(path: str) -> set[str]:
    return hits("23", "file", {"event_type": "file_deleted", "file_path": path,
                               "process_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"})


def test_the_seven_rules_are_there_and_run():
    by_uid = {rule.uid: rule for rule in RULES.rules}
    assert all(by_uid[uid].active for uid in (TIMESTOMP, UAC, WEBDAV, LICENCE, ZEDS, CREATED, NET_ADD))
    assert [rule.uid for rule in RULES.rules if not rule.active] == []


@pytest.mark.parametrize("image", [
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "C:\\windows\\system32\\WindowsPowerShell\\v1.0\\PowerShell.exe",       # the case of the name is not read
    "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "C:\\Windows\\System32\\cmd.exe",
    "C:\\Windows\\System32\\wscript.exe", "C:\\Windows\\System32\\rundll32.exe",
])
def test_a_file_time_a_shell_sets_is_a_lead(image):
    assert time_changed(image) == {TIMESTOMP}


@pytest.mark.parametrize("image", [
    "C:\\WindowsAzure\\Packages\\GuestAgent\\WindowsAzureGuestAgent.exe", "C:\\windows\\system32\\ProvTool.exe",
    "C:\\Windows\\SystemApps\\Microsoft.Windows.Cortana_cw5n1h2txyewy\\SearchUI.exe",
    "C:\\Users\\dschrute\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe",
    "C:\\Tools\\notpowershell.exe.bak",
])
def test_what_sets_file_times_all_day_is_no_lead(image):
    assert time_changed(image) == set()


@pytest.mark.parametrize("key", [
    "HKU\\S-1-5-21-1719095684-3458891352-3955206944-1108_Classes\\Folder\\shell\\open\\command\\(Default)",
    "HKU\\S-1-5-21-1719095684-3458891352-3955206944-1108_Classes\\Folder\\shell\\open\\command\\DelegateExecute",
    "HKCU\\Software\\Classes\\ms-settings\\shell\\open\\command\\(Default)",
    "HKU\\S-1-5-21-1-2-3-1001\\Software\\Classes\\mscfile\\shell\\open\\command\\(Default)",
    "HKCU\\Software\\Classes\\exefile\\shell\\runas\\command\\isolatedCommand",
])
def test_an_open_command_set_in_the_users_classes_is_a_uac_bypass_lead(key):
    assert registry_set(key) == {UAC}


@pytest.mark.parametrize("key", [
    "HKLM\\SOFTWARE\\Classes\\Folder\\shell\\open\\command\\DelegateExecute",       # the machine's own
    # an app the Store registers for the user: the same last words, not one of the four classes
    "HKU\\S-1-5-21-1719095684-3458891352-3955206944-1109_Classes\\AppXr0rz9yckydawgnrx5df1t9s57ne60yhn\\Shell\\open\\command\\DelegateExecute",
    "HKCU\\Software\\Classes\\txtfile\\shell\\open\\command\\(Default)",
])
def test_other_open_commands_are_no_lead(key):
    assert registry_set(key) == set()


def test_the_rule_is_of_a_value_written_not_of_a_key_made():
    assert hits("12", "registry", {"event_type": "registry_key_change",
                                   "registry_key": "HKCU\\Software\\Classes\\Folder\\shell\\open\\command"}) == set()


@pytest.mark.parametrize("image, command", [
    ("C:\\Windows\\System32\\net.exe", '"C:\\windows\\system32\\net.exe" use y: https://d.docs.live.net/E260BEAE58AE0245 /user:a b'),
    ("C:\\Windows\\System32\\net1.exe", "net1 use Z: http://198.51.100.7/share"),
    ("C:\\Windows\\System32\\net.exe", "net use \\\\files.example.com@SSL\\DavWWWRoot\\docs"),
    ("C:\\Windows\\System32\\rundll32.exe",
     "rundll32.exe C:\\windows\\system32\\davclnt.dll,DavSetCookie d.docs.live.net@SSL https://d.docs.live.net/E260BEAE58AE0245"),
])
def test_a_drive_mapped_to_a_web_folder_is_a_lead(image, command):
    assert started(image, command) == {WEBDAV}
    assert WEBDAV in started(image, command, code="4688", channel="Security")


@pytest.mark.parametrize("image, command", [
    ("C:\\Windows\\System32\\net.exe", "net use Z: \\\\fileserver\\share"),       # a share over SMB
    ("C:\\Windows\\System32\\net.exe", "net use"),
    ("C:\\Windows\\System32\\net.exe", "net user https://x.example"),             # not a mapping
    ("C:\\Windows\\System32\\rundll32.exe", "rundll32.exe C:\\windows\\system32\\davclnt.dll,DavSetCookie"),
    ("C:\\Program Files\\curl\\curl.exe", "curl use https://x.example"),
])
def test_other_commands_are_no_webdav_lead(image, command):
    assert WEBDAV not in started(image, command)


def test_the_licence_of_sdelete_is_a_lead_and_that_of_another_tool_is_not():
    sid = "HKU\\S-1-5-21-1719095684-3458891352-3955206944-1108"
    assert registry_set(sid + "\\Software\\Sysinternals\\SDelete\\EulaAccepted") == {LICENCE}
    assert registry_set(sid + "\\Software\\Sysinternals\\Process Explorer\\EulaAccepted") == set()
    assert registry_set(sid + "\\Software\\Sysinternals\\SDelete") == set()


@pytest.mark.parametrize("path", [
    "C:\\Windows\\Temp\\WindowsPZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ.ZZZZ",     # what that case has
    "C:\\Users\\a\\Desktop\\ZZZZZZZZZZZZZZZZZZZZ",
])
def test_a_file_deleted_under_a_name_of_zeds_is_a_lead(path):
    assert deleted(path) == {ZEDS}


@pytest.mark.parametrize("path", [
    "C:\\Users\\a\\AppData\\Local\\Temp\\tmpZZ12.tmp", "C:\\Data\\ZZZZ.txt",
    "C:\\Data\\zzzzzzzzzzzzzzzzzzzzzzzz.log",        # the name SDelete gives is in capitals
    "C:\\Data\\ZZZZZZZZZZZZZZZZZZZZ\\report.docx",   # a folder of that name, not the file deleted
])
def test_other_deleted_files_are_no_lead(path):
    assert deleted(path) == set()


def test_an_account_made_is_a_lead_and_one_changed_is_not():
    created = {"event_type": "account_created", "target_account": "scranton\\toby", "actor_account": "dmevals\\x"}
    assert hits("4720", "auth", created, channel="Security") == {CREATED}
    assert hits("4738", "auth", dict(created, event_type="account_changed"), channel="Security") == set()
    assert hits("4720", "auth", created, channel="Application") == set()


@pytest.mark.parametrize("image, command", [
    ("C:\\Windows\\System32\\net.exe", '"C:\\windows\\system32\\net.exe" user /add toby x'),
    ("C:\\Windows\\System32\\net1.exe", "C:\\windows\\system32\\net1 user /add toby x"),
    ("C:\\Windows\\System32\\net.exe", "net user toby x /ADD /domain"),
])
def test_an_account_added_on_the_command_line_is_a_lead(image, command):
    assert started(image, command) == {NET_ADD}


@pytest.mark.parametrize("image, command", [
    ("C:\\Windows\\System32\\net.exe", "net user toby"),
    ("C:\\Windows\\System32\\net.exe", "net localgroup administrators toby /add"),     # a group, not an account
    ("C:\\Windows\\System32\\cmd.exe", "cmd /c echo user /add"),
])
def test_other_net_commands_are_no_account_lead(image, command):
    assert NET_ADD not in started(image, command)
