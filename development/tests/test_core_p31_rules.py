"""Patch 3-1, the rule for an auto-start service that was installed (``cs-0010``): it read the words the
Service Control Manager writes on an English Windows (``auto start``, ``user mode service``). The manager
writes them in the language of the system, and some writers leave the number: on a Korean Windows the
service an attacker installed was no lead at all.

The start type and the service type are read in English, in Korean and as their numbers
(``SERVICE_AUTO_START`` 2, ``SERVICE_BOOT_START`` 0, ``SERVICE_SYSTEM_START`` 1; a service of its own or a
shared process 0x10, 0x20).
"""
from __future__ import annotations

import pytest

from test_core_alpha1_rules import AUTOSTART, SUSPICIOUS, installed

SYSTEM32 = "C:\\Windows\\System32\\coreupdater.exe"


@pytest.mark.parametrize("start, kind", [
    ("자동 시작", "사용자 모드 서비스"),             # a Korean Windows
    ("2", "0x10"), ("2", "16"), ("2", "0x20"), ("2", "32"),      # the numbers, as hexadecimal or decimal
    ("0", "0x10"), ("1", "0x10"),                   # boot and system start: with the machine, before a logon
    ("auto start", "0x10"), ("자동 시작", "user mode service"), ("2", "사용자 모드 서비스"),
])
def test_an_auto_start_service_is_a_lead_in_whatever_words_it_was_written(start, kind):
    assert installed(SYSTEM32, start, kind) == {AUTOSTART}


@pytest.mark.parametrize("start, kind", [
    ("auto start", "user mode service"), ("Auto Start", "User Mode Service"),
])
def test_the_english_words_are_read_as_they_were(start, kind):
    assert installed(SYSTEM32, start.lower(), kind.lower()) == {AUTOSTART}


@pytest.mark.parametrize("start, kind", [
    ("수동 시작", "사용자 모드 서비스"), ("요청 시작", "사용자 모드 서비스"), ("3", "0x10"), ("4", "0x10"),      # when asked; disabled
    ("시스템 시작", "커널 모드 드라이버"), ("자동 시작", "커널 모드 드라이버"), ("2", "0x1"), ("2", "1"), ("2", "0x2"),     # a driver
    ("12", "0x10"), ("20", "0x10"), ("2", "0x100"), ("2", "160"),     # a number is the whole value, not a part of one
    ("", "0x10"), ("2", ""),
])
def test_a_service_started_when_asked_or_a_driver_is_still_no_lead(start, kind):
    assert AUTOSTART not in installed(SYSTEM32, start, kind)


def test_the_rule_for_a_suspicious_service_does_not_wait_for_the_words():
    assert SUSPICIOUS in installed("C:\\Users\\Public\\upd.exe", "자동 시작", "사용자 모드 서비스")
    assert SUSPICIOUS in installed("C:\\Users\\Public\\upd.exe", "3", "0x10")
