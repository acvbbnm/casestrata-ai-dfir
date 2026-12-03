"""The first alpha test with a real case (2026-12-01), the rules shipped: none of the 23 said anything
of the service the attacker installed (System 7045, ``coreupdater.exe`` set to start with the machine)
or of the failed remote logons before it, and the rule for an autorun in a user-writable folder hit
the OneDrive every profile starts (four hits, all of them the stock value).

A rule here says what to look at first and decides nothing: an auto-start service that was installed
is a lead of low weight, one whose binary is in a user-writable folder or that runs through a shell
one of high weight. The engine reads no aggregation (``| count``): each failed remote logon is a hit,
and how many there were from one address is what the count of the hits shows.
"""
from __future__ import annotations

import pytest

from casestrata.core import normalize, rules

NORM = normalize.default()
RULES = rules.builtin(NORM)
SUSPICIOUS, AUTOSTART, FAILED = ("cs-0009-service-installed-suspicious", "cs-0010-service-installed-autostart",
                                 "cs-0011-logon-failed-remote")
AUTORUN = "cs-0101-autorun-user-writable"


def installed(path: str, start: str = "auto start", kind: str = "user mode service", code: str = "7045",
              channel: str = "System"):
    view = rules.view_of("evtx", channel, code, "system", {"event_type": "service_installed"},
                         {"service_name": "coreupdater", "service_path": path, "start_type": start,
                          "service_type": kind}, "citadel-dc01")
    return set(RULES.match(view))


def logon(code: str, kind: int, channel: str = "Security"):
    view = rules.view_of("evtx", channel, code, "auth", {"event_type": "logon", "outcome": "failure", "logon_type": kind,
                                                         "target_account": "administrator", "src_ip": "194.61.24.102"},
                         {}, "citadel-dc01")
    return set(RULES.match(view))


def autorun(command: str):
    got = NORM.apply({"kind": "autorun", "hive": "ntuser", "location": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                      "name": "x", "command": command}, "registry")
    return set(RULES.match(rules.view_of("registry", got.channel, got.event_code, got.lane, got.columns, got.attrs,
                                         got.host)))


def test_the_new_rules_are_there_and_run():
    by_uid = {rule.uid: rule for rule in RULES.rules}
    assert all(by_uid[uid].active for uid in (SUSPICIOUS, AUTOSTART, FAILED, AUTORUN))
    assert [rule.uid for rule in RULES.rules if not rule.active] == []


def test_the_service_of_the_case_is_a_lead():
    """``coreupdater.exe`` in System32, set to start with the machine: nothing wrong with its path."""
    assert installed("C:\\Windows\\System32\\coreupdater.exe") == {AUTOSTART}


@pytest.mark.parametrize("path", [
    "C:\\Users\\Administrator\\Downloads\\coreupdater.exe", "C:\\ProgramData\\svc\\upd.exe",
    "C:\\Windows\\Temp\\a.exe", "%COMSPEC% /c echo x > \\\\.\\pipe\\y", "cmd.exe /c powershell -nop -w hidden",
    "C:\\Windows\\System32\\rundll32.exe C:\\x.dll,Start", "\\\\127.0.0.1\\ADMIN$\\a1b2c3.exe",
])
def test_a_service_from_a_user_writable_folder_or_through_a_shell_weighs_more(path):
    assert SUSPICIOUS in installed(path)


@pytest.mark.parametrize("path, start, kind", [
    ("C:\\Windows\\System32\\drivers\\x.sys", "system start", "kernel mode driver"),       # a driver
    ("C:\\Program Files\\Vendor\\agent.exe", "demand start", "user mode service"),          # started when asked
    ("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe", "demand start", "user mode service"),
])
def test_what_every_machine_installs_is_no_lead(path, start, kind):
    assert installed(path, start, kind) == set()


def test_only_the_event_of_the_service_manager_is_meant():
    assert installed("C:\\Users\\x\\a.exe", code="7036") == set()
    assert AUTOSTART not in installed("C:\\Windows\\System32\\coreupdater.exe", channel="Application")


def test_a_failed_remote_logon_is_a_hit_and_one_at_the_keyboard_is_not():
    assert logon("4625", 3) == {FAILED} and logon("4625", 10) == {FAILED}
    assert FAILED not in logon("4625", 2) and FAILED not in logon("4624", 3)


@pytest.mark.parametrize("command", [
    '"C:\\Users\\rick\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background',
    "C:\\Users\\Administrator\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe /background",
])
def test_the_onedrive_every_profile_starts_is_no_hit(command):
    assert AUTORUN not in autorun(command)


@pytest.mark.parametrize("command", [
    "C:\\Users\\rick\\AppData\\Roaming\\upd.exe", "C:\\Users\\rick\\AppData\\Local\\Microsoft\\OneDrive\\evil.exe",
    "C:\\Users\\rick\\AppData\\Local\\Temp\\OneDrive.exe", '"C:\\ProgramData\\OneDrive.exe" /background',
])
def test_another_program_in_a_user_writable_folder_still_is(command):
    assert AUTORUN in autorun(command)


# --- the exclusions cannot be worn as a disguise (reviewer finding, 2026-12-02) -----------------------
# Both exclusions were "the path contains ...": a command line that only mentioned the excluded path
# (as an argument, in a remark) was excluded with it. They are now the whole command line, from its
# first character to its last, and what runs through a shell is a lead whatever else it names.

ONEDRIVE = "C:\\Users\\rick\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe"
DEFENDER = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2011.6-0\\MsMpEng.exe"


@pytest.mark.parametrize("command", [
    f"C:\\Users\\rick\\AppData\\Roaming\\evil.exe {ONEDRIVE}",                     # the path as an argument
    f'"C:\\Users\\rick\\AppData\\Roaming\\evil.exe" "{ONEDRIVE}" /background',
    f'cmd.exe /c C:\\Users\\Public\\evil.exe & rem "{ONEDRIVE}" /background',       # in a remark
    f'"{ONEDRIVE}" /background & C:\\Users\\Public\\evil.exe',                      # something run after it
    f'"{ONEDRIVE}" C:\\Users\\Public\\evil.dll',                                    # another argument than its own
    "C:\\Users\\..\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe /background",  # not a profile: C:\AppData
    "C:\\Users\\rick\\x\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe",          # deeper than a profile
    f"{ONEDRIVE}.evil.exe",
    f"C:\\Users\\rick\\AppData\\Local\\Temp\\run.exe\n\"{ONEDRIVE}\" /background",   # on a second line
])
def test_naming_onedrive_does_not_hide_another_autorun(command):
    assert AUTORUN in autorun(command)


@pytest.mark.parametrize("command", [
    f'"{ONEDRIVE}" /background', f"{ONEDRIVE} /background", f'"{ONEDRIVE}"', ONEDRIVE.upper() + " /BACKGROUND",
    '"D:\\Users\\beth.smith\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background',
])
def test_the_stock_onedrive_value_is_still_no_hit(command):
    assert AUTORUN not in autorun(command)


@pytest.mark.parametrize("path", [
    f"cmd.exe /c C:\\Users\\Public\\evil.exe & rem {DEFENDER}",                     # a shell, the folder in a remark
    f"C:\\Users\\Public\\evil.exe {DEFENDER}",                                       # the path as an argument
    f'"{DEFENDER}" & C:\\Users\\Public\\evil.exe',
    "C:\\ProgramData\\Microsoft\\Windows Defender\\..\\..\\evil.exe",
    "C:\\ProgramData\\Microsoft\\Windows Defender\\evil.exe",                        # not where its services are
    "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe -x C:\\Users\\Public\\a.dll",
    f"powershell -nop -c \"& '{DEFENDER}'\"",
])
def test_naming_defender_does_not_hide_a_service(path):
    assert SUSPICIOUS in installed(path, "demand start")


@pytest.mark.parametrize("path", [
    DEFENDER, f'"{DEFENDER}"', "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2011.6-0\\NisSrv.exe",
    "\\??\\C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{9A4B7C2D-1E3F-4A5B-8C6D-7E8F9A0B1C2D}\\MpKslDrv.sys",
])
def test_the_services_defender_installs_are_still_no_lead(path):
    assert SUSPICIOUS not in installed(path, "demand start")


def test_the_patterns_of_the_exclusions_end_on_any_text():
    """They are regular expressions now: the check every rule's pattern passes holds for them too, and a
    long command line made to slow them down is answered at once."""
    import time

    by_uid = {rule.uid: rule for rule in RULES.rules}
    assert by_uid[AUTORUN].active and by_uid[SUSPICIOUS].active
    started = time.monotonic()
    autorun('"C:\\Users\\' + "a" * 200_000 + "\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" + " " * 100_000 + "x")
    installed("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\" + "1." * 100_000 + "\\x")
    assert time.monotonic() - started < 2.0
