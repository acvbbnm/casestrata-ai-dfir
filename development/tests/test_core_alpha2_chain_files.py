"""The second alpha test (2026-12-02), a kill chain that cites a file: in Case 001 seven links between a
row of the $MFT (``fs:``) and a log's event stayed "the order could not be told", for a file row was
no part of the check of which came first.

A file row has eight times ($SI and $FN: created, modified, changed, accessed), not one: it is there
from the earliest of them and was last touched at the latest. So a link is contradicted only when no
time of the file bears it: the cause is later than every time of the file, or the effect earlier than
every one. A file whose $SI is earlier than its $FN (a time stomp is suspected) is judged by its $FN
times alone, and the check says so.

A step may also cite a row of the change journal (``usn:``, patch 3-1; further down): one instant.
"""
from __future__ import annotations

from contextlib import closing

import pytest

from casestrata.core import board, chaincheck, connect, ids
from casestrata.core.store import query as store_query
import mft_build as mb
from query_case import SECOND, T0, Case, reader, rec
from test_core_analysis import mft

MINUTE = 60 * SECOND
HOUR = 60 * MINUTE
DAY = 24 * HOUR


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def at(us: int) -> int:
    return mb.filetime(us / SECOND)


def files(case, entries, *, host: str | None = "ws01", basis: str | None = None):
    """A $MFT of ``entries`` ((name, $SI times, $FN times) each), of ``host``'s disk."""
    mft(case, mb.volume({64 + n: mb.entry(64 + n, name, 5, si=si, fn=fn) for n, (name, si, fn) in enumerate(entries)}))
    with connect.immediate(case.conn):
        if host is not None:
            case.conn.execute("UPDATE fs_sources SET host_id = (SELECT host_id FROM hosts WHERE name = ?)", (host,))
        if basis is not None:
            case.conn.execute("UPDATE fs_sources SET tz_basis = ?", (basis,))


def cites(case):
    with reader(case) as ev:
        found = {row["summary"]: row["cite"] for row in store_query.select_events(ev).rows}
        found.update({name: ids.format_cite("fs", bytes(uid)) for uid, name in ev.execute("SELECT fs_uid, name FROM fs_rows")})
    return found


def checked(case, links):
    """The time_order answer of a chain of the links ((cause, effect) by summary or file name), and the step uids."""
    found = cites(case)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        chain = board.chain(ai, "침입")
        uids = {name: board.add_step(ai, ev, chain, found[name], name) for name in dict.fromkeys(n for pair in links for n in pair)}
        for cause, effect in links:
            board.link(ai, chain, uids[cause], uids[effect], "temporal_hypothesis", "이어진다")
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        (one,) = chaincheck.verify(ev, an, chain)["chains"]
    return next(c for c in one["checks"] if c["check"] == "time_order"), uids, found


def codes(answer):
    return [(item["result"], item["code"]) for item in answer["items"]]


def same(us: int) -> tuple[int, int, int, int]:
    return (at(us),) * 4


def test_a_file_made_after_the_event_that_brought_it_is_in_order(case):
    case.stream([rec("a", at=T0, summary="download"), rec("b", at=T0 + 5 * MINUTE, summary="run")])
    files(case, [("dropper.exe", same(T0 + MINUTE), same(T0 + MINUTE))])
    answer, _, _ = checked(case, [("download", "dropper.exe"), ("dropper.exe", "run")])
    assert answer["result"] == "pass" and answer["items"] == []


def test_a_cause_later_than_every_time_of_the_file_fails(case):
    case.stream([rec("a", at=T0 + HOUR, summary="download")])
    files(case, [("dropper.exe", same(T0), same(T0))])
    answer, uids, found = checked(case, [("download", "dropper.exe")])
    assert codes(answer) == [("fail", "effect_before_cause")]
    (item,) = answer["items"]
    assert item["steps"] == [uids["download"], uids["dropper.exe"]] and item["cites"] == [found["download"], found["dropper.exe"]]
    assert "$SI" in item["detail"] and "$FN" in item["detail"]


def test_an_effect_earlier_than_every_time_of_the_file_fails(case):
    case.stream([rec("a", at=T0, summary="run")])
    files(case, [("dropper.exe", same(T0 + HOUR), same(T0 + HOUR))])
    answer, _, _ = checked(case, [("dropper.exe", "run")])
    assert codes(answer) == [("fail", "effect_before_cause")]


def test_a_file_that_was_there_long_before_and_changed_after_is_in_order_either_way(case):
    """A file an intruder changed is older than the intrusion by its creation and newer by its change:
    neither link is contradicted by it."""
    case.stream([rec("a", at=T0, summary="logon")])
    created, changed = at(T0 - 30 * DAY), at(T0 + 2 * MINUTE)
    files(case, [("web.config", (created, changed, changed, changed), (created,) * 4)])
    answer, _, _ = checked(case, [("logon", "web.config"), ("web.config", "logon")])
    assert answer["result"] == "pass" and answer["items"] == []


def test_a_file_suspected_of_a_time_stomp_is_judged_by_its_fn_times_and_the_check_says_so(case):
    """$SI says the file is a year old; $FN, which a tool that sets times does not reach, says it was
    made a minute after the event it is said to have caused."""
    case.stream([rec("a", at=T0, summary="run"), rec("b", at=T0 + HOUR, summary="later")])
    files(case, [("coreupdater.exe", same(T0 - 365 * DAY), same(T0 + MINUTE))])
    answer, uids, found = checked(case, [("coreupdater.exe", "run"), ("coreupdater.exe", "later")])
    assert codes(answer) == [("fail", "effect_before_cause"), ("warn", "timestomp_suspected")]
    wrong, doubted = answer["items"]
    assert wrong["steps"] == [uids["coreupdater.exe"], uids["run"]] and "$FN" in wrong["detail"]
    assert doubted["steps"] == [uids["coreupdater.exe"]] and doubted["cites"] == [found["coreupdater.exe"]]
    assert "타임스톰핑" in doubted["detail"] and "$FN" in doubted["detail"]


def test_a_stomped_file_in_order_by_its_fn_times_warns_once_and_does_not_fail(case):
    case.stream([rec("a", at=T0, summary="download"), rec("b", at=T0 + HOUR, summary="run")])
    files(case, [("coreupdater.exe", same(T0 - 365 * DAY), same(T0 + MINUTE))])
    answer, _, _ = checked(case, [("download", "coreupdater.exe"), ("coreupdater.exe", "run")])
    assert codes(answer) == [("warn", "timestomp_suspected")] and answer["result"] == "warn"


def test_a_file_of_another_clock_than_the_event_warns(case):
    case.stream([rec("a", at=T0 + HOUR, host="citadel-dc01", summary="copy")])
    files(case, [("payload.dll", same(T0), same(T0))], host=None)       # a disk no host was told of
    answer, _, _ = checked(case, [("copy", "payload.dll")])
    (item,) = answer["items"]
    assert (item["result"], item["code"], item["apart_us"]) == ("warn", "clock_offset_possible", HOUR)


def test_the_times_of_a_tool_s_listing_are_a_guess_as_to_which_came_first(case):
    """A listing another tool made ($MFT as CSV, a bodyfile) writes its times in a zone nobody stated."""
    case.stream([rec("a", at=T0 + HOUR, summary="download")])
    files(case, [("dropper.exe", same(T0), same(T0))], basis="external_tool")
    answer, _, _ = checked(case, [("download", "dropper.exe")])
    assert codes(answer) == [("warn", "order_unsure")]


def test_two_files_are_compared_by_their_times(case):
    case.stream([rec("a", at=T0, summary="seen")])                       # the host is known by a log
    files(case, [("stage1.exe", same(T0 + HOUR), same(T0 + HOUR)), ("stage2.dll", same(T0), same(T0)),
                 ("stage3.dll", same(T0 + 2 * HOUR), same(T0 + 2 * HOUR))])
    answer, uids, _ = checked(case, [("stage1.exe", "stage2.dll"), ("stage1.exe", "stage3.dll")])
    assert codes(answer) == [("fail", "effect_before_cause")]
    assert answer["items"][0]["steps"] == [uids["stage1.exe"], uids["stage2.dll"]]


def test_the_other_checks_leave_a_file_row_as_they_did(case):
    """A file row is in no log: no gap lies over it, and its values are not compared for a basis."""
    case.stream([rec("a", at=T0, summary="download")])
    files(case, [("dropper.exe", same(T0 + MINUTE), same(T0 + MINUTE))])
    found = cites(case)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        chain = board.chain(ai, "침입")
        one, two = (board.add_step(ai, ev, chain, found[name], name) for name in ("download", "dropper.exe"))
        board.link(ai, chain, one, two, "direct_reference", "내려받은 파일")
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        (verified,) = chaincheck.verify(ev, an, chain)["chains"]
    by = {c["check"]: c for c in verified["checks"]}
    assert (by["citation"]["result"], by["time_order"]["result"], by["basis"]["items"], by["log_gap"]["items"]) == \
        ("pass", "pass", [], [])


# --- a step that cites a row of the change journal (``usn:``; patch 3-1) --------------------------------
# Patch 3 left a ``usn:`` citation out: a link with one stayed "the order could not be told". A journal row
# is one instant (the time the change was written), read as the file rows are: UTC by the journal's format,
# of the host of its disk.

def journal(case, entries, *, host: str | None = "ws01", basis: str | None = None):
    """A $J of ``entries`` ((name, time in microseconds) each), of ``host``'s disk."""
    from casestrata.core import frames
    from casestrata.core.accessor import discover
    from casestrata.core.accessor.source import SpooledSource
    from casestrata.core.ingest import writer
    from casestrata.core.parsers import ParseContext
    from casestrata.core.parsers.usn import UsnParser
    import hashlib

    data = b""
    for n, (name, us) in enumerate(entries):
        data += mb.usn_v2(len(data), 64 + n, 1, 5, 5, at(us), mb.USN_FILE_CREATE, name)
    data += b"\x00" * (-len(data) % 4096)
    lineage = ids.canonical_lineage(case.root.label, "C/$Extend/$J")
    stream_id = discover.record(case.conn, case.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    source = SpooledSource(hashlib.sha256(data).digest(), len(data), data)
    out = writer.StreamWriter(case.conn, writer.open_stream(case.conn, stream_id, source, parser="usn", parser_version="1",
                                                            fidelity="structured", artifact="usn"))
    found = list(UsnParser().parse(source, ParseContext(lineage, "$J")))
    for item in found:
        out.add(item)
    out.seal(frames.End(sum(1 for f in found if not isinstance(f, frames.ParseIssue)), 0))
    with connect.immediate(case.conn):
        if host is not None:
            case.conn.execute("UPDATE fs_sources SET host_id = (SELECT host_id FROM hosts WHERE name = ?)", (host,))
        if basis is not None:
            case.conn.execute("UPDATE fs_sources SET tz_basis = ?", (basis,))


def journal_cites(case):
    found = cites(case)
    with reader(case) as ev:
        found.update({"$J:" + name: ids.format_cite("usn", bytes(uid)) for uid, name in ev.execute("SELECT usn_uid, name FROM usn_rows")})
    return found


def journal_checked(case, links):
    found = journal_cites(case)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "mcp")) as ai:
        chain = board.chain(ai, "침입")
        uids = {name: board.add_step(ai, ev, chain, found[name], name) for name in dict.fromkeys(n for pair in links for n in pair)}
        for cause, effect in links:
            board.link(ai, chain, uids[cause], uids[effect], "temporal_hypothesis", "이어진다")
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        (one,) = chaincheck.verify(ev, an, chain)["chains"]
    return {c["check"]: c for c in one["checks"]}, uids, found


def test_a_journal_row_between_the_events_it_is_linked_to_is_in_order(case):
    case.stream([rec("a", at=T0, summary="download"), rec("b", at=T0 + 5 * MINUTE, summary="run")])
    journal(case, [("dropper.exe", T0 + MINUTE)])
    by, _, _ = journal_checked(case, [("download", "$J:dropper.exe"), ("$J:dropper.exe", "run")])
    assert by["time_order"]["result"] == "pass" and by["time_order"]["items"] == []
    assert by["citation"]["result"] == "pass"


def test_a_cause_later_than_the_journal_row_it_is_said_to_cause_fails(case):
    case.stream([rec("a", at=T0 + HOUR, summary="download")])
    journal(case, [("dropper.exe", T0)])
    by, uids, found = journal_checked(case, [("download", "$J:dropper.exe")])
    assert codes(by["time_order"]) == [("fail", "effect_before_cause")]
    (item,) = by["time_order"]["items"]
    assert item["steps"] == [uids["download"], uids["$J:dropper.exe"]]
    assert item["cites"] == [found["download"], found["$J:dropper.exe"]] and found["$J:dropper.exe"].startswith("usn:")
    assert "$SI" not in item["detail"]                # a journal row has one time, not a file row's eight


def test_a_journal_row_earlier_than_its_cause_by_the_file_row_fails_too(case):
    """The $MFT says the file was made at T0 + 1 h; the journal row said to follow it was written at T0."""
    case.stream([rec("a", at=T0, summary="seen")])
    files(case, [("stage1.exe", same(T0 + HOUR), same(T0 + HOUR))])
    journal(case, [("stage2.dll", T0), ("stage3.dll", T0 + 2 * HOUR)])
    by, uids, _ = journal_checked(case, [("stage1.exe", "$J:stage2.dll"), ("stage1.exe", "$J:stage3.dll")])
    assert codes(by["time_order"]) == [("fail", "effect_before_cause")]
    assert by["time_order"]["items"][0]["steps"] == [uids["stage1.exe"], uids["$J:stage2.dll"]]


def test_a_journal_of_another_clock_than_the_event_warns(case):
    case.stream([rec("a", at=T0 + HOUR, host="citadel-dc01", summary="copy")])
    journal(case, [("payload.dll", T0)], host=None)                      # a disk no host was told of
    by, _, _ = journal_checked(case, [("copy", "$J:payload.dll")])
    (item,) = by["time_order"]["items"]
    assert (item["result"], item["code"], item["apart_us"]) == ("warn", "clock_offset_possible", HOUR)


def test_the_times_of_a_tool_s_listing_of_the_journal_are_a_guess(case):
    case.stream([rec("a", at=T0 + HOUR, summary="download")])
    journal(case, [("dropper.exe", T0)], basis="external_tool")
    by, _, _ = journal_checked(case, [("download", "$J:dropper.exe")])
    assert codes(by["time_order"]) == [("warn", "order_unsure")]


def test_the_other_checks_leave_a_journal_row_as_they_did(case):
    case.stream([rec("a", at=T0, summary="download")])
    journal(case, [("dropper.exe", T0 + MINUTE)])
    by, _, _ = journal_checked(case, [("download", "$J:dropper.exe")])
    assert (by["citation"]["result"], by["basis"]["items"], by["log_gap"]["items"]) == ("pass", [], [])
