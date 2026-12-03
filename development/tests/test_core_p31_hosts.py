"""Patch 3-1, two faults that showed only with more than one machine in a case.

The gaps of a log unit went with the last stream that left it. Streams that name no machine (a log read out
of a disk image whose records say no host) share one unit of the unknown host until each is given its
machine. The first to go left its gaps behind, and the last took every gap that was left: one machine lost
its gaps (an absence check of it then said "not there" across them) and another had gaps it never had.

And what was asked of a memory image, or of a unified log, was asked of the case, not of the machine: once
one machine's memory had been analysed, no other machine's image was asked about.

    the gaps of a stream go with it, each to its own machine
    a memory image is asked about until tool output of its own machine is in; so is a unified log
"""
from __future__ import annotations

import hashlib
import json

import pytest

from casestrata.core import connect, coverage, expect, frames
from casestrata.core.accessor import discover
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.ingest import partition_hosts, writer
from casestrata.core.query import Filter
from query_case import SECOND, T0, Case, reader, rec
from test_core_alpha1_hosts import hive, member

HOSTS = ("dc01", "ws02", "web03")


def base(host: str) -> str:
    return f"root:kape/{host}.E01!p2/"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def log(case, host: str, ids_: list[int], *, cleared: bool = False, lost: int = 0) -> int:
    """A Security log of ``host``'s image whose records name no machine: the record numbers ``ids_`` (a jump
    between two is a gap), with the log's clearing event when asked, and ``lost`` records it could not read."""
    lineage = base(host) + "Windows/System32/winevt/Logs/Security.evtx"
    case._n += 1
    data = f"log {case._n}".encode()
    stream_id = discover.record(case.conn, case.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    out = writer.StreamWriter(case.conn, writer.open_stream(
        case.conn, stream_id, SpooledSource(hashlib.sha256(data).digest(), len(data), data), parser="evtx",
        parser_version="1", fidelity="structured", artifact="evtx", origin="original"), case.rule_ids)
    records = [rec(f"{host}-{n}", host=None, at=T0 + n * SECOND, attrs={"record_id": n}) for n in ids_]
    if cleared:
        records.append(rec(f"{host}-cleared", host=None, at=T0 + 1000 * SECOND, attrs={"record_id": max(ids_) + 1},
                           columns={"event_code": "1102"}))
    for record in records:
        out.add(record)
    if lost:
        out.add(frames.ParseIssue("bad_chunk", lost=lost))
    out.seal(frames.End(len(records), lost))
    return stream_id


def gaps_of(case) -> dict[str, list[tuple]]:
    """host -> its gaps: (kind, the stream of the event that marks it, or the stream a lost chunk names)."""
    out: dict[str, list[tuple]] = {}
    for host, kind, marked, detail in case.conn.execute(
            "SELECT coalesce(h.name, ''), g.kind, e.stream_id, g.detail FROM unit_gaps g JOIN log_units u ON u.unit_id = g.unit_id "
            "LEFT JOIN hosts h ON h.host_id = u.host_id AND h.host_id <> 0 LEFT JOIN events e ON e.event_id = g.evidence_event_id "
            "ORDER BY g.gap_id"):
        out.setdefault(host, []).append((kind, marked if marked is not None else json.loads(detail)["stream_id"]))
    return out


def test_the_gaps_of_each_stream_go_to_its_own_machine(case):
    for host in HOSTS:
        hive(case, base(host), host)
    one = log(case, "dc01", [1, 2, 9, 10, 20])                    # two jumps
    two = log(case, "ws02", [1, 2, 3], cleared=True, lost=4)      # cleared, and a chunk it could not read
    three = log(case, "web03", [5, 6, 30])                        # one jump
    # before: one unit of the unknown host holds them all
    assert sorted(gaps_of(case)) == [""] and len(gaps_of(case)[""]) == 5
    assert partition_hosts.inherit(case.conn)["streams"] == 3
    assert gaps_of(case) == {
        "dc01": [("record_id_jump", one), ("record_id_jump", one)],
        "ws02": [("log_cleared", two), ("chunk_lost", two)],
        "web03": [("record_id_jump", three)]}
    # and as a question of one machine sees them
    for host, kinds in (("dc01", {"record_id_jump"}), ("ws02", {"log_cleared", "chunk_lost"}), ("web03", {"record_id_jump"})):
        assert {gap.kind for gap in coverage.gaps(case.conn, Filter(hosts=(host,)))} == kinds, host
        assert coverage.gaps_recorded(case.conn, Filter(hosts=(host,))) == len(gaps_of(case)[host]), host
    # the emptied unit is gone
    assert not case.conn.execute("SELECT 1 FROM log_units WHERE host_id = 0 AND artifact = 'evtx'").fetchall()


def test_the_gaps_of_a_stream_that_stays_stay_with_it(case):
    """Of four logs of one unit, three are given a machine: the fourth (an image nothing names) keeps its
    own gaps, and takes none of the others'."""
    for host in HOSTS:
        hive(case, base(host), host)
    given = {host: log(case, host, [1, 5]) for host in HOSTS}
    stays = log(case, "nobody", [1, 2, 7], lost=2)
    assert partition_hosts.inherit(case.conn)["streams"] == 3
    found = gaps_of(case)
    assert found.pop("") == [("record_id_jump", stays), ("chunk_lost", stays)]
    assert found == {host: [("record_id_jump", stream)] for host, stream in given.items()}


def test_done_one_machine_at_a_time_the_gaps_still_go_to_their_own(case):
    """The hive of the second machine comes in a later import: the first machine's gaps are not left for it."""
    hive(case, base("dc01"), "dc01")
    one = log(case, "dc01", [1, 9])
    two = log(case, "ws02", [1, 2, 3], cleared=True)
    partition_hosts.inherit(case.conn)
    assert gaps_of(case) == {"dc01": [("record_id_jump", one)], "": [("log_cleared", two)]}
    hive(case, base("ws02"), "ws02")
    partition_hosts.inherit(case.conn)
    assert gaps_of(case) == {"dc01": [("record_id_jump", one)], "ws02": [("log_cleared", two)]}


# --- what is asked of a memory image and of a unified log, by machine -----------------------------------

def codes(case) -> dict[str, list[tuple[str, tuple]]]:
    out: dict[str, list[tuple[str, tuple]]] = {}
    with reader(case) as ev:
        for item in expect.collection_requests(ev).items:
            out.setdefault(item.code, []).append((item.host, item.refs))
    return out


def machines(case) -> None:
    """Three machines, each with its image's SYSTEM hive and a memory dump of its own."""
    for host in HOSTS:
        hive(case, base(host), host)
        member(case, base(host) + "Windows/MEMORY.DMP", [], artifact="memory", parser="x")
    partition_hosts.inherit(case.conn)


def tool_output(case, name: str, host: str | None, plugin: str = "process") -> None:
    out = case.stream([rec(f"{name}", host=host, artifact="memory", channel="volatility", lane="process",
                           columns={"event_code": plugin, "event_type": "process_listed"})], artifact="memory", name=name)
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE streams SET parser = 'volatility' WHERE stream_id = ?", (out._stream.stream_id,))


def test_a_memory_image_is_asked_about_until_its_own_machine_was_analysed(case):
    machines(case)
    assert sorted(host for host, _ in codes(case)["memory_not_analyzed"]) == sorted(HOSTS)
    tool_output(case, "out/dc01/pslist.json", "dc01")
    found = codes(case)
    assert sorted(host for host, _ in found["memory_not_analyzed"]) == ["web03", "ws02"]     # not the whole case
    # the plugins still missing are those of the machine that was analysed, and of no other
    assert [(host, set(refs)) for host, refs in found["memory_plugin_missing"]] == [
        ("dc01", {"cmdline", "dlllist", "malfind", "netscan", "svcscan"})]
    tool_output(case, "out/ws02/netscan.json", "ws02", plugin="netscan")
    found = codes(case)
    assert [host for host, _ in found["memory_not_analyzed"]] == ["web03"]
    assert {host: set(refs) for host, refs in found["memory_plugin_missing"]} == {
        "dc01": {"cmdline", "dlllist", "malfind", "netscan", "svcscan"},
        "ws02": {"cmdline", "dlllist", "malfind", "process", "svcscan"}}


def test_tool_output_that_names_no_machine_does_not_stand_for_three(case):
    """Nobody can say whose memory an output with no machine is of: with more than one image, each is still
    asked about. (With one image in the case it is that one's: test_core_cloud_memory.)"""
    machines(case)
    tool_output(case, "out/pslist.json", None)
    assert sorted(host for host, _ in codes(case)["memory_not_analyzed"]) == sorted(HOSTS)


def test_a_unified_log_is_asked_about_until_its_own_machine_s_was_exported(case):
    for host in ("mac01", "mac02", "mac03"):
        hive(case, base(host), host)                              # what names the machine of the image
        member(case, base(host) + "private/var/db/diagnostics/Persist/0000000000000001.tracev3", [], artifact="x", parser="x")
    partition_hosts.inherit(case.conn)
    assert sorted(host for host, _ in codes(case)["unified_log_not_exported"]) == ["mac01", "mac02", "mac03"]
    out = case.stream([rec("u", host="mac01", artifact="macos_unified_log")], artifact="macos_unified_log",
                      name="out/mac01/log_show.ndjson")
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE streams SET parser = 'macos_unified_log_json' WHERE stream_id = ?", (out._stream.stream_id,))
    assert sorted(host for host, _ in codes(case)["unified_log_not_exported"]) == ["mac02", "mac03"]
