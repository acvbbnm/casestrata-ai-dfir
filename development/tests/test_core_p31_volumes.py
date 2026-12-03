"""Patch 3-1, the partitions of an image that are not read and what they do to completeness.

Patch 3 made every lost stream keep a query from ``complete``. A Windows image always has partitions that
hold no evidence of anyone: the Microsoft Reserved partition (never a file system), a partition of zeros.
With them every such case said ``incomplete`` for ever, and a question about one host was ``unknown``
because of a volume of another host's image.

    a reserved or an empty partition lowers nothing (its row stays in the ledger)
    the EFI system partition is named as one: the case is not whole without it, a narrowed query is
    a volume that holds data (LVM2, encrypted, unknown, unsupported) keeps the case from complete, and of
      a query that names hosts only when the image is theirs, or nobody knows whose it is
"""
from __future__ import annotations

import hashlib
import uuid

import pytest

import disk_build as d
from casestrata.core import coverage, expect, frames, ids
from casestrata.core.accessor import discover, disk
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.ingest import writer
from casestrata.core.query import Filter
from query_case import Case, rec
from test_core_alpha2_linux import linux_boot, listed, lvm_volume

EFI = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
MSR = uuid.UUID("E3C9E316-0B5C-4DB8-817D-F92DF00215AE")


def fat() -> bytes:
    volume = bytearray(8192)
    volume[82:87] = b"FAT32"
    volume[510:512] = b"\x55\xaa"
    return bytes(volume)


# --- what the listing of an image says of them -------------------------------------------------------

def test_the_reserved_and_the_efi_partition_of_a_gpt_disk_are_named_as_what_they_are():
    noise = bytes([7]) * 8192                            # an MSR holds whatever was there: it is never opened
    files, rest = listed(d.gpt(fat(), noise, linux_boot(), kinds=(EFI, MSR)))
    assert [(r.label, r.reason) for r in rest if isinstance(r, disk.Unread)] == [
        ("p1", "efi_partition"), ("p2", "reserved_partition")]
    assert files == ["p3/grub/grub.cfg"]


def test_an_efi_partition_of_an_mbr_disk_is_named_too_and_a_data_partition_keeps_its_reason():
    _, rest = listed(d.mbr(fat(), fat(), lvm_volume(), kinds=(0xEF, 0x0C, 0x8E)))
    assert [(r.label, r.reason) for r in rest if isinstance(r, disk.Unread)] == [
        ("p1", "efi_partition"), ("p2", "unsupported_filesystem"), ("p3", "unsupported_lvm")]


def test_an_efi_partition_of_zeros_is_an_empty_partition():
    _, rest = listed(d.gpt(bytes(8192), linux_boot(), kinds=(EFI,)))
    assert [(r.label, r.reason) for r in rest if isinstance(r, disk.Unread)] == [("p1", "empty_partition")]


# --- completeness --------------------------------------------------------------------------------------

def stream_at(case: Case, image: str, path: str, records) -> None:
    """A stream read whole from a file of a partition of ``image``."""
    lineage = ids.member_lineage(ids.canonical_lineage(case.root.label, image), path)
    data = lineage.encode()
    stream_id = discover.record(case.conn, case.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    source = SpooledSource(hashlib.sha256(data).digest(), len(data), data)
    out = writer.StreamWriter(case.conn, writer.open_stream(
        case.conn, stream_id, source, parser="evtx", parser_version="1", fidelity="structured", artifact="evtx",
        origin="original"), case.rule_ids)
    records = list(records)
    for record in records:
        out.add(record)
    out.seal(frames.End(len(records), 0))


def volume(case: Case, image: str, number: int, reason: str) -> None:
    """A partition of ``image`` that was not read, as the listing of the image writes it."""
    lineage = ids.member_lineage(ids.canonical_lineage(case.root.label, image), f"p{number}")
    discover.record(case.conn, case.root, [discover.StreamEntry(lineage, "x", None, "blocked", reason)])


@pytest.fixture
def two_hosts(tmp_path):
    """Two images, each a host's: of dc.E01 everything was read, web.E01 has partitions that were not."""
    case = Case(tmp_path)
    stream_at(case, "dc.E01", "p3/Windows/System32/winevt/Logs/Security.evtx",
              [rec("a", host="dc01", attrs={"record_id": 1}), rec("b", host="dc01", attrs={"record_id": 2})])
    stream_at(case, "web.E01", "p1/Windows/System32/winevt/Logs/Security.evtx",
              [rec("c", host="web01", attrs={"record_id": 1})])
    assert coverage.measure(case.conn).completeness == "complete"          # the guard: complete without them
    yield case
    case.close()


def test_a_reserved_and_an_empty_partition_lower_nothing_and_stay_in_the_ledger(two_hosts):
    case = two_hosts
    volume(case, "dc.E01", 2, "reserved_partition")
    volume(case, "web.E01", 4, "empty_partition")
    whole = coverage.measure(case.conn)
    assert whole.completeness == "complete" and not [r for r in whole.reasons if "lost" in r]
    assert coverage.measure(case.conn, Filter(hosts=("dc01",))).completeness == "complete"
    assert coverage.measure(case.conn, Filter(artifacts=("evtx",))).completeness == "complete"
    assert case.conn.execute("SELECT state_reason FROM streams WHERE state = 'blocked' ORDER BY stream_id").fetchall() == [
        ("reserved_partition",), ("empty_partition",)]


def test_the_efi_partition_keeps_the_case_from_complete_and_no_narrowed_query(two_hosts):
    case = two_hosts
    volume(case, "dc.E01", 1, "efi_partition")
    whole = coverage.measure(case.conn)
    assert whole.completeness == "incomplete" and "lost:blocked" in whole.reasons
    for flt in (Filter(hosts=("dc01",)), Filter(hosts=("dc01",), artifacts=("evtx",)), Filter(artifacts=("evtx",)),
                Filter(channels=("Security",))):
        some = coverage.measure(case.conn, flt)
        assert some.completeness == "complete" and not some.reasons, flt


@pytest.mark.parametrize("reason", ["unsupported_lvm", "encrypted_volume", "unknown_filesystem", "unsupported_filesystem",
                                    "damaged_filesystem"])
def test_a_volume_that_holds_data_keeps_the_case_and_its_own_host_from_complete(two_hosts, reason):
    case = two_hosts
    volume(case, "web.E01", 2, reason)
    whole = coverage.measure(case.conn)
    assert whole.completeness == "incomplete" and "lost:blocked" in whole.reasons
    its_host = coverage.measure(case.conn, Filter(hosts=("web01",)))
    assert its_host.completeness == "unknown" and "maybe_lost:blocked" in its_host.reasons
    # the image is web01's: what is asked of dc01 is not in it
    other = coverage.measure(case.conn, Filter(hosts=("dc01",), artifacts=("evtx",)))
    assert other.completeness == "complete" and not other.reasons
    assert coverage.measure(case.conn, Filter(hosts=("DC01",))).completeness == "complete"
    # asked of a kind of log on any host, the volume may hold some of it
    kind = coverage.measure(case.conn, Filter(artifacts=("evtx",)))
    assert kind.completeness == "unknown" and "maybe_lost:blocked" in kind.reasons
    # the units themselves were read whole: an absence check of one is not changed by the volume
    assert {u.completeness for u in its_host.units} == {"complete"}


def test_a_volume_of_an_image_nobody_can_place_is_a_doubt_of_every_host(two_hosts):
    case = two_hosts
    volume(case, "third.E01", 1, "unsupported_lvm")        # no stream of this image says whose it is
    for host in ("dc01", "web01"):
        some = coverage.measure(case.conn, Filter(hosts=(host,)))
        assert some.completeness == "unknown" and "maybe_lost:blocked" in some.reasons, host


def test_an_image_of_two_hosts_is_a_doubt_of_both(two_hosts):
    case = two_hosts
    stream_at(case, "web.E01", "p1/Windows/System32/winevt/Logs/System.evtx",
              [rec("d", host="dc01", channel="System", attrs={"record_id": 1})])
    volume(case, "web.E01", 2, "encrypted_volume")
    for host in ("dc01", "web01"):
        assert coverage.measure(case.conn, Filter(hosts=(host,))).completeness == "unknown", host


# --- the collection requests ---------------------------------------------------------------------------

def test_no_one_is_asked_to_collect_a_reserved_or_an_empty_partition_again(two_hosts):
    case = two_hosts
    volume(case, "dc.E01", 2, "reserved_partition")
    volume(case, "dc.E01", 4, "empty_partition")
    asked = expect.collection_requests(case.conn)
    assert asked.completeness == "complete" and not [item for item in asked.items if item.code == "incomplete_ingest"]
    volume(case, "dc.E01", 1, "efi_partition")
    volume(case, "web.E01", 2, "unsupported_lvm")
    asked = expect.collection_requests(case.conn)
    assert asked.completeness == "incomplete"
    assert [(item.code, item.paths) for item in asked.items if item.sources == ("stream",)] == [
        ("incomplete_ingest", ("root:kape/dc.E01!p1",)), ("lvm_not_read", ("root:kape/web.E01!p2",))]
