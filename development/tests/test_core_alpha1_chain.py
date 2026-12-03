"""The first alpha test with a real case (2026-12-01), two clocks: in Case 001 the packet capture and
the hosts are an hour apart. ``verify_chain`` failed every link from a packet to what it caused on a
host ("the effect is before its cause"), though the order was right and only the clocks differed.

An effect written before its cause is contradicted by the evidence when both records are of one
machine's clock. Of two clocks (two hosts, a capture and a host) it may be the clocks: that warns, and
says by how much they would have to differ. Clocks do not differ by days: beyond what two wrongly set
zones can make, it fails as before.
"""
from __future__ import annotations

from contextlib import closing

import pytest

from casestrata.core import board, chaincheck, connect
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

MINUTE = 60 * SECOND
HOUR = 60 * MINUTE


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def checked(case, links):
    """A chain of the events named in ``links`` ((cause summary, effect summary) each): its time_order answer."""
    with reader(case) as ev:
        cites = {row["summary"]: row["cite"] for row in store_query.select_events(ev).rows}
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        chain = board.chain(ai, "침입")
        uids = {name: board.add_step(ai, ev, chain, cites[name], name) for name in dict.fromkeys(n for pair in links for n in pair)}
        for cause, effect in links:
            board.link(ai, chain, uids[cause], uids[effect], "temporal_hypothesis", "이어진다")
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        (found,) = chaincheck.verify(ev, an, chain)["chains"]
    return next(c for c in found["checks"] if c["check"] == "time_order"), found["result"]


def test_two_clocks_an_hour_apart_warn_and_do_not_fail(case):
    case.stream([rec("p", at=T0 + HOUR, host=None, artifact="pcap", channel="", summary="packet")], name="case001.pcap", artifact="pcap")
    case.stream([rec("s", at=T0, host="citadel-dc01", summary="service")], name="System.evtx")
    answer, result = checked(case, [("packet", "service")])
    (item,) = answer["items"]
    assert (item["result"], item["code"]) == ("warn", "clock_offset_possible")
    assert item["apart_us"] == HOUR and "1시간" in item["detail"] and "citadel-dc01" in item["detail"]
    assert answer["result"] == "warn" and result == "warn"


def test_two_hosts_are_two_clocks(case):
    case.stream([rec("a", at=T0 + 5 * MINUTE, host="desktop-sdn1rpt", summary="logon out")], name="a.evtx")
    case.stream([rec("b", at=T0, host="citadel-dc01", summary="logon in")], name="b.evtx")
    answer, _ = checked(case, [("logon out", "logon in")])
    assert [(i["result"], i["code"]) for i in answer["items"]] == [("warn", "clock_offset_possible")]
    assert "5분" in answer["items"][0]["detail"]


def test_on_one_host_an_effect_before_its_cause_fails_as_before(case):
    case.stream([rec("a", at=T0 + HOUR, host="citadel-dc01", summary="late"),
                 rec("b", at=T0, host="citadel-dc01", summary="early")])
    answer, result = checked(case, [("late", "early")])
    assert [(i["result"], i["code"]) for i in answer["items"]] == [("fail", "effect_before_cause")]
    assert result == "fail"


def test_clocks_do_not_differ_by_days(case):
    case.stream([rec("a", at=T0 + 72 * HOUR, host="desktop-sdn1rpt", summary="three days on")], name="a.evtx")
    case.stream([rec("b", at=T0, host="citadel-dc01", summary="start")], name="b.evtx")
    answer, _ = checked(case, [("three days on", "start")])
    assert [(i["result"], i["code"]) for i in answer["items"]] == [("fail", "effect_before_cause")]
    assert chaincheck.CLOCKS_APART_US == 26 * HOUR


def test_in_order_nothing_is_said_whatever_the_clocks(case):
    case.stream([rec("p", at=T0, host=None, artifact="pcap", channel="", summary="packet")], name="case001.pcap", artifact="pcap")
    case.stream([rec("s", at=T0 + HOUR, host="citadel-dc01", summary="service")], name="System.evtx")
    answer, result = checked(case, [("packet", "service")])
    assert answer["items"] == [] and result == "pass"


# --- records that name no host (reviewer finding, 2026-12-02) -------------------------------------
# Two packets of one capture were written by one clock. With no host on either, each was taken for a
# clock of its own, and an effect an hour before its cause in the same file only warned.

def test_two_records_of_one_capture_are_one_clock(case):
    case.stream([rec("p1", at=T0 + HOUR, host=None, artifact="pcap", channel="", summary="later packet"),
                 rec("p2", at=T0, host=None, artifact="pcap", channel="", summary="earlier packet")],
                name="case001.pcap", artifact="pcap")
    answer, result = checked(case, [("later packet", "earlier packet")])
    (item,) = answer["items"]
    assert (item["result"], item["code"]) == ("fail", "effect_before_cause")
    assert "시계" not in item["detail"]                    # one clock: nothing about clocks is said
    assert result == "fail"


def test_two_captures_are_two_clocks(case):
    case.stream([rec("p1", at=T0 + HOUR, host=None, artifact="pcap", channel="", summary="at the border")],
                name="border.pcap", artifact="pcap")
    case.stream([rec("p2", at=T0, host=None, artifact="pcap", channel="", summary="at the core")],
                name="core.pcap", artifact="pcap")
    answer, _ = checked(case, [("at the border", "at the core")])
    (item,) = answer["items"]
    assert (item["result"], item["code"]) == ("warn", "clock_offset_possible")
    assert item["clocks"] == [None, None] and item["detail"].count("호스트 없는 기록") == 2
