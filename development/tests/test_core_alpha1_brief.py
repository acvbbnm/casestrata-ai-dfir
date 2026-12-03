"""The first alpha test with a real case (2026-12-01), the brief a person and an AI start from: the two
images gave ten thousand files whose ``$STANDARD_INFORMATION`` time is before their ``$FILE_NAME`` one
(an installer sets the times of what it unpacks). Each was a finding of "medium" weight, the same as a
rule's hit, and the fifty lines of the brief were all of them: the installed service and the remote
logons were below.

The order of the brief is by what a finding rests on, then by weight: what independent sources agree
on, a rule of high weight, a move between hosts, a rule of less weight, an anomaly, and last the time
mismatches, of which the twenty a person would look at first stand for the rest (the rest is said, and
is in the remaining candidates).
"""
from __future__ import annotations

import pytest

from casestrata.core.analysis import triage
from casestrata.core.analysis.triage import Finding
from query_case import SECOND, T0, Case, reader, rec
from test_core_analysis import mft

import mft_build as mb

MINUTE = 60 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def finding(kind: str, level: str = "medium", tier: str = "signal", at: int = T0) -> Finding:
    return Finding(kind, kind, "ws01", tier, level, at, at, [])


def test_the_order_is_by_what_a_finding_rests_on():
    given = [finding("contradiction:timestomp"), finding("summary:execution", "informational"), finding("anomaly", "low"),
             finding("detection", "medium"), finding("lateral"), finding("detection", "high"),
             finding("contradiction:ran_unlogged", "high"), finding("hybrid_pivot"), finding("detection", "low"),
             finding("detection", "medium", "corroborated"), finding("contradiction:timestomp", tier="analyst_verified"),
             finding("detection", "critical")]
    ordered = [(f.tier, f.kind, f.level) for f in sorted(given, key=triage.order)]
    assert ordered == [
        ("analyst_verified", "contradiction:timestomp", "medium"),       # a person pinned it: first whatever it is
        ("corroborated", "detection", "medium"),
        ("signal", "detection", "critical"), ("signal", "detection", "high"),
        ("signal", "contradiction:ran_unlogged", "high"),
        ("signal", "lateral", "medium"), ("signal", "hybrid_pivot", "medium"),
        ("signal", "detection", "medium"), ("signal", "detection", "low"),
        ("signal", "anomaly", "low"),
        ("signal", "contradiction:timestomp", "medium"),
        ("signal", "summary:execution", "informational"),
    ]


def test_within_one_kind_the_earlier_comes_first():
    given = [finding("lateral", at=T0 + MINUTE), finding("lateral", at=T0), finding("lateral", at=None)]
    assert [f.first_us for f in sorted(given, key=triage.order)] == [T0, T0 + MINUTE, None]


def timestomped(case, files: int) -> None:
    early, late = mb.filetime(1_700_000_000), mb.filetime(1_795_000_000)
    mft(case, mb.volume({64 + n: mb.entry(64 + n, f"setup{n:03}.dll", 5, si=(early,) * 4, fn=(late,) * 4)
                         for n in range(files)}))


def test_time_mismatches_do_not_take_the_brief(case):
    timestomped(case, 60)
    case.rules(("cs-0009", "Service installed from a user-writable folder", "high"))
    case.stream([rec("svc", at=T0, channel="System", lane="system",
                     columns={"event_code": "7045", "event_type": "service_installed"},
                     attrs={"service_name": "coreupdater", "service_path": "C:\\Users\\Public\\coreupdater.exe",
                            "start_type": "auto start", "service_type": "user mode service"}, rules=("cs-0009",))])
    with reader(case) as conn:
        found = triage.brief(conn, limit=50)
    kinds = [f.kind for f in found.items]
    stamps = [f for f in found.items if f.kind == "contradiction:timestomp"]
    assert len(stamps) == triage.TIMESTOMPS_KEPT == 20
    assert kinds.index("detection") < kinds.index("contradiction:timestomp")       # the rule's hit is above them
    (note,) = [n for n in found.notes if n["code"] == "timestomps_top"]
    assert (note["listed"], note["found"]) == (20, 60) and "남은 후보" in note["detail"]
    assert not [n for n in found.notes if n["code"] == "listed_top"]                # nothing else was cut


def test_a_few_time_mismatches_are_all_there_and_nothing_is_said(case):
    timestomped(case, 3)
    with reader(case) as conn:
        found = triage.brief(conn)
    assert len([f for f in found.items if f.kind == "contradiction:timestomp"]) == 3
    assert not [n for n in found.notes if n["code"] == "timestomps_top"]
