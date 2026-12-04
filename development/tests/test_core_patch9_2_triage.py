r"""Patch 9-2, the brief of the hold-out run on APT29 Day2: 27 of its first 50 lines were moves a domain
makes by itself (every machine's WinRM to the event collector, its RPC and SMB to the domain controller,
the logons of the computer accounts ``utica$`` and ``wec$``), and the WinRM hop of the intrusion was
22nd. Those moves stand below the others now, each saying why, and the lateral analysis still lists
every one of them.
"""
from __future__ import annotations

import pytest

from casestrata.core.analysis import lateral, triage
from casestrata.core.analysis.lateral import Hop
from casestrata.core.analysis.triage import Finding
from query_case import SECOND, T0, Case, reader
from test_core_analysis import connect_from, logon

MINUTE = 60 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


@pytest.mark.parametrize("account, machine", [
    ("dmevals.local\\utica$", True), ("dmevals\\wec$", True), ("UTICA$@DMEVALS.LOCAL", True), ("utica$", True),
    ("dmevals.local\\dschrute", False), ("dschrute@dmevals.local", False), ("", False), (None, False),
    ("$", False), ("corp\\pay$roll", False),
])
def test_a_computer_account_is_told_by_the_dollar_its_name_ends_in(account, machine):
    assert triage.computer_account(account) is machine


def hop(method: str, src: str, dst: str, account: str = "") -> Hop:
    return Hop(method, src, "host", dst, "host", account, T0, T0, 1)


def test_a_service_three_machines_reach_is_shared_and_one_only_one_reaches_is_not():
    hops = [hop("flow:winrm", "utica", "10.0.1.10"), hop("flow:winrm", "nashua", "10.0.1.10"),
            hop("flow:winrm", "scranton", "10.0.1.10"),
            hop("flow:winrm", "utica", "newyork"),                    # the hop of the intrusion
            hop("flow:smb", "utica", "newyork"), hop("flow:smb", "scranton", "newyork"),   # two machines: not yet
            hop("network_logon", "utica", "newyork", "dmevals.local\\utica$"),
            hop("network_logon", "utica", "newyork", "dmevals.local\\dschrute")]
    found = triage.routine_moves(hops)
    assert found == {0: {"why": "shared_service", "sources": 3}, 1: {"why": "shared_service", "sources": 3},
                     2: {"why": "shared_service", "sources": 3}, 6: {"why": "computer_account"}}


def test_a_logon_is_never_counted_as_a_shared_service():
    """Every machine logs on to the domain controller: a person's logon there is still a move."""
    hops = [hop("network_logon", src, "newyork", f"dmevals\\{who}")
            for src, who in (("utica", "dschrute"), ("nashua", "mscott"), ("scranton", "kmalone"))]
    assert triage.routine_moves(hops) == {}


def test_a_routine_move_stands_below_the_anomalies_and_the_others_above_the_lighter_rules():
    def lateral_finding(routine=None, level="medium"):
        return Finding("lateral", "x", "newyork", "signal", level, T0, T0, [],
                       detail={"routine": routine} if routine else {})
    given = [lateral_finding({"why": "computer_account"}, "low"), Finding("anomaly", "a", "h", "signal", "low", T0, T0, []),
             Finding("detection", "d", "h", "signal", "medium", T0, T0, []), lateral_finding()]
    ordered = [(f.kind, bool(f.detail.get("routine"))) for f in sorted(given, key=triage.order)]
    assert ordered == [("lateral", False), ("detection", False), ("anomaly", False), ("lateral", True)]


def test_the_brief_puts_the_moves_of_the_domain_below_and_says_so(case):
    # each machine is seen using an address of its own, so a flow is named by the machine it came from
    machines = {"ws01": "10.0.0.11", "ws02": "10.0.0.12", "ws03": "10.0.0.13"}
    records = [connect_from(f"own-{name}", name, T0, address, "10.0.0.10", 5985)        # every machine to the collector
               for name, address in machines.items()]
    records += [connect_from("intrusion", "ws01", T0 + MINUTE, "10.0.0.11", "10.0.0.20", 5985),
                logon("machine", "srv02", T0 + 2 * MINUTE, src_ip="10.0.0.12", account="CORP\\ws02$"),
                logon("person", "srv02", T0 + 3 * MINUTE, src_ip="10.0.0.11", account="CORP\\alice")]
    case.stream(records)
    with reader(case) as conn:
        hops = lateral.lateral_movement(conn).items
        found = triage.brief(conn)
    moves = [f for f in found.items if f.kind == "lateral"]
    assert len(moves) == len(hops) == 6                    # nothing is left out of the brief or of the analysis
    first = [(f.title, f.level) for f in moves if not f.detail.get("routine")]
    assert first == [("flow:winrm ws01 -> 10.0.0.20", "medium"), ("network_logon ws01 -> srv02", "medium")]
    routine = {f.title: (f.level, f.detail["routine"]) for f in moves if f.detail.get("routine")}
    assert routine == {
        "flow:winrm ws01 -> 10.0.0.10": ("low", {"why": "shared_service", "sources": 3}),
        "flow:winrm ws02 -> 10.0.0.10": ("low", {"why": "shared_service", "sources": 3}),
        "flow:winrm ws03 -> 10.0.0.10": ("low", {"why": "shared_service", "sources": 3}),
        "network_logon ws02 -> srv02": ("low", {"why": "computer_account"}),
    }
    titles = [f.title for f in found.items]
    assert max(titles.index(t) for t, _ in first) < min(titles.index(t) for t in routine)
    (note,) = [n for n in found.notes if n["code"] == "routine_moves"]
    assert note["found"] == 4 and "호스트 간 이동 목록에는 모두 있다" in note["detail"]


def test_a_brief_with_no_routine_move_says_nothing_of_them(case):
    case.stream([logon("person", "srv02", T0, src_ip="10.0.0.11", workstation="WS01")])
    with reader(case) as conn:
        found = triage.brief(conn)
    assert [f.detail for f in found.items if f.kind == "lateral"] == [{"account": "corp\\alice", "count": 1}]
    assert not [n for n in found.notes if n["code"] == "routine_moves"]
