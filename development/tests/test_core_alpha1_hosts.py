"""The first alpha test with a real case (2026-12-01), the machine of a disk image's files: ``$MFT``,
Prefetch and shortcut files name no machine, so the 109,645 file rows and the execution traces of two
images had none, were left out of a query for a machine, and stood at "place unknown" in the attack
flow.

A partition of a disk image is one machine's disk. Where its SYSTEM hive (or, without one, its
records) names one machine, the streams of the partition that name none are that machine's:
``host_basis = container_partition``.
"""
from __future__ import annotations

import hashlib

import pytest

from casestrata.core import connect, frames, ids
from casestrata.core.accessor import discover
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.ingest import fsrows, partition_hosts, writer
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

DC = "root:kape/dc01.E01!p2/"
PC = "root:kape/desktop.E01!p3/"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def member(case, lineage: str, records, *, artifact: str = "evtx", parser: str | None = None, origin: str = "original"):
    """A sealed stream at ``lineage`` (a member of an image is written as the engine writes it). The
    image a partition is of gets its row first, as it has one in a case: read by ``image``."""
    images = case.__dict__.setdefault("_images", set())
    container = lineage.split("!p")[0]
    if ".E01!p" in lineage and container not in images:
        images.add(container)
        member(case, container, [], artifact="archive", parser="image")
    case._n += 1
    data = f"member {case._n}".encode()
    stream_id = discover.record(case.conn, case.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    opened = writer.open_stream(case.conn, stream_id, SpooledSource(hashlib.sha256(data).digest(), len(data), data),
                                parser=parser or artifact, parser_version="1", fidelity="structured", artifact=artifact,
                                origin=origin)
    out = writer.StreamWriter(case.conn, opened, case.rule_ids)
    records = list(records)
    for record in records:
        out.add(record)
    out.seal(frames.End(len(records), 0))
    return stream_id


def stream_row(case, stream_id):
    return case.conn.execute("SELECT coalesce(h.name, ''), s.host_basis FROM streams s LEFT JOIN hosts h ON h.host_id = "
                             "s.host_id AND h.host_id <> 0 WHERE s.stream_id = ?", (stream_id,)).fetchone()


def hosts_of(case, stream_id) -> set[str]:
    return {name for (name,) in case.conn.execute(
        "SELECT coalesce(h.name, '') FROM events e LEFT JOIN hosts h ON h.host_id = e.host_id WHERE e.stream_id = ?",
        (stream_id,))}


def units(case) -> set[tuple]:
    return set(case.conn.execute("SELECT coalesce(h.name, ''), u.artifact, u.event_count FROM log_units u "
                                 "LEFT JOIN hosts h ON h.host_id = u.host_id AND h.host_id <> 0"))


def hive(case, base: str, host: str) -> int:
    return member(case, base + "Windows/System32/config/SYSTEM", [rec("k1", host=host, artifact="registry", channel="")],
                  artifact="registry")


def prefetch(case, base: str, name: str = "COREUPDATER.EXE-1.pf") -> int:
    return member(case, base + f"Windows/Prefetch/{name}",
                  [rec("run", host=None, artifact="prefetch", channel="", at=T0 + SECOND)], artifact="prefetch")


def test_what_names_no_machine_in_a_partition_is_of_the_machine_its_system_hive_names(case):
    hive(case, DC, "citadel-dc01")
    ran = prefetch(case, DC)
    link = member(case, DC + "Users/Administrator/Desktop/x.lnk", [rec("l", host=None, artifact="lnk", channel="")],
                  artifact="lnk")
    table = member(case, DC + "$MFT", [], artifact="mft")
    with connect.immediate(case.conn):
        source = fsrows.source_id(case.conn, table, "mft", DC + "$MFT", "original")
    other = prefetch(case, PC)                                   # another image, whose machine nothing names
    before = int(case.conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0])
    assert hosts_of(case, ran) == {""}
    with reader(case) as ev:
        assert len(store_query.select_events(ev, {"hosts": ["citadel-dc01"]}).rows) == 1     # the hive's key alone
    done = partition_hosts.inherit(case.conn)
    assert done == {"streams": 3, "events": 2}
    assert stream_row(case, ran) == ("citadel-dc01", "container_partition")
    assert stream_row(case, link) == ("citadel-dc01", "container_partition")
    assert stream_row(case, table) == ("citadel-dc01", "container_partition")
    assert hosts_of(case, ran) == {"citadel-dc01"} and hosts_of(case, link) == {"citadel-dc01"}
    assert case.conn.execute("SELECT h.name FROM fs_sources f JOIN hosts h ON h.host_id = f.host_id WHERE "
                             "f.fs_source_id = ?", (source,)).fetchone() == ("citadel-dc01",)
    assert stream_row(case, other) == ("", None) and hosts_of(case, other) == {""}
    assert int(case.conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0]) == before + 1
    with reader(case) as ev:                                     # a query for the machine now has them
        found = store_query.select_events(ev, {"hosts": ["citadel-dc01"]}).rows
    assert sorted(row["artifact"] for row in found) == ["lnk", "prefetch", "registry"]
    assert ("citadel-dc01", "prefetch", 1) in units(case) and ("citadel-dc01", "lnk", 1) in units(case)
    assert partition_hosts.inherit(case.conn) == {"streams": 0, "events": 0}       # once
    assert int(case.conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0]) == before + 1


def test_the_log_unit_of_a_stream_goes_with_it_and_an_emptied_one_is_gone(case):
    hive(case, DC, "citadel-dc01")
    prefetch(case, DC)
    assert ("", "prefetch", 1) in units(case)
    partition_hosts.inherit(case.conn)
    assert ("citadel-dc01", "prefetch", 1) in units(case) and not [u for u in units(case) if u[:2] == ("", "prefetch")]
    stays = prefetch(case, PC)                                   # a unit that keeps a stream keeps its count
    prefetch(case, DC, "CMD.EXE-2.pf")
    partition_hosts.inherit(case.conn)
    assert ("", "prefetch", 1) in units(case) and ("citadel-dc01", "prefetch", 2) in units(case)
    assert hosts_of(case, stays) == {""}


def test_without_a_system_hive_the_one_machine_the_partitions_records_name_is_it(case):
    member(case, PC + "Windows/System32/winevt/Logs/Security.evtx", [rec("e", host="desktop-sdn1rpt")])
    ran = prefetch(case, PC)
    assert partition_hosts.inherit(case.conn)["streams"] == 1
    assert stream_row(case, ran) == ("desktop-sdn1rpt", "container_partition")


def test_two_machines_named_and_no_system_hive_gives_none(case):
    member(case, PC + "Windows/System32/winevt/Logs/Security.evtx", [rec("e", host="desktop-sdn1rpt")])
    member(case, PC + "Windows/System32/winevt/Logs/Old.evtx", [rec("o", host="win-abc123")])    # before it was renamed
    ran = prefetch(case, PC)
    assert partition_hosts.inherit(case.conn) == {"streams": 0, "events": 0}
    assert stream_row(case, ran) == ("", None)


def test_the_system_hive_is_what_says_it_where_the_logs_name_an_older_name_too(case):
    hive(case, PC, "desktop-sdn1rpt")
    member(case, PC + "Windows/System32/winevt/Logs/Old.evtx", [rec("o", host="win-abc123")])
    ran = prefetch(case, PC)
    partition_hosts.inherit(case.conn)
    assert stream_row(case, ran) == ("desktop-sdn1rpt", "container_partition")


def test_a_stream_whose_records_name_machines_and_the_output_of_a_tool_are_left_as_they_are(case):
    hive(case, DC, "citadel-dc01")
    mixed = member(case, DC + "Windows/System32/winevt/Logs/Forwarded.evtx",
                   [rec("a", host="ws01"), rec("b", host="ws02", at=T0 + SECOND)])
    partition_hosts.inherit(case.conn)
    assert stream_row(case, mixed)[0] == "" and hosts_of(case, mixed) == {"ws01", "ws02"}


def test_the_other_partitions_of_an_image_are_of_the_machine_its_one_system_partition_names(case):
    """The boot and the recovery partition beside the C: drive hold no hive and no log: their ``$MFT``
    named no machine after the first pass (four file tables of the two images of the case). A disk is
    one machine's: where the partitions of an image that name a machine name the same one, the rest
    of the image is that machine's too."""
    image = "root:kape/dc01.E01"
    hive(case, image + "!p2/", "citadel-dc01")
    boot = member(case, image + "!p1/$MFT", [], artifact="mft")
    recovery = member(case, image + "!p4/$MFT", [], artifact="mft")
    other = member(case, "root:kape/desktop.E01!p1/$MFT", [], artifact="mft")       # an image nothing names
    assert partition_hosts.inherit(case.conn)["streams"] == 2
    assert stream_row(case, boot) == stream_row(case, recovery) == ("citadel-dc01", "container_partition")
    assert stream_row(case, other) == ("", None)


def test_an_image_whose_partitions_name_two_machines_gives_its_other_partitions_none(case):
    """Two systems on one disk (a second Windows installed beside the first): which of them the data
    partition is of, nothing says."""
    image = "root:kape/dual.E01"
    hive(case, image + "!p2/", "citadel-dc01")
    hive(case, image + "!p3/", "desktop-sdn1rpt")
    data = member(case, image + "!p4/$MFT", [], artifact="mft")
    ran = prefetch(case, image + "!p3/")
    assert partition_hosts.inherit(case.conn)["streams"] == 1
    assert stream_row(case, ran) == ("desktop-sdn1rpt", "container_partition") and stream_row(case, data) == ("", None)


# --- the same files as a folder ---------------------------------------------------------------------

def test_the_files_of_a_collection_folder_are_of_the_machine_whose_system_hive_is_among_them(case):
    """A triage collection is the same files as a folder (``C/Windows/...``) or in an archive: its
    Prefetch and its ``$MFT`` name no machine either. What lies under the folder that holds the
    system (the one ``Windows/System32/config/SYSTEM`` is in) is that machine's: an image and a
    folder of the same files give the same events."""
    base = "root:kape/ws01/C/"
    hive(case, base, "ws01")
    ran = prefetch(case, base)
    table = member(case, base + "$MFT", [], artifact="mft")
    packed = "root:kape/srv02.zip!C/"
    hive(case, packed, "srv02")
    other = prefetch(case, packed)
    alone = prefetch(case, "root:kape/loose/")                      # under no system: nothing says whose it is
    assert partition_hosts.inherit(case.conn)["streams"] == 3
    assert stream_row(case, ran) == stream_row(case, table) == ("ws01", "system_root")
    assert stream_row(case, other) == ("srv02", "system_root")
    assert stream_row(case, alone) == ("", None)
    assert hosts_of(case, ran) == {"ws01"} and hosts_of(case, other) == {"srv02"}
    assert partition_hosts.inherit(case.conn) == {"streams": 0, "events": 0}


def test_a_folder_named_like_the_path_of_a_hive_is_no_system(case):
    member(case, "root:kape/notes/MyWindows/System32/config/SYSTEM", [rec("k", host="ws09", artifact="registry", channel="")],
           artifact="registry")
    ran = prefetch(case, "root:kape/notes/")
    assert partition_hosts.inherit(case.conn) == {"streams": 0, "events": 0}
    assert stream_row(case, ran) == ("", None)


# --- what is a partition, and a folder of hives (reviewer finding and a real case, 2026-12-02) --------

def reg(case, lineage: str, host: str | None = None) -> int:
    return member(case, lineage, [rec("k", host=host, artifact="registry", channel="")], artifact="registry")


def test_a_folder_named_p1_in_an_archive_is_no_partition(case):
    """``...!p1/`` is a partition only of a disk image. In a ZIP it is a folder that happens to be named so:
    what is in it is not one machine's disk because an event log beside it names a machine."""
    member(case, "root:kape/logs.zip", [], artifact="archive", parser="zip")
    member(case, "root:kape/logs.zip!p1/Security.evtx", [rec("e", host="ws01")])
    ran = member(case, "root:kape/logs.zip!p1/X.pf", [rec("r", host=None, artifact="prefetch", channel="", at=T0 + SECOND)],
                 artifact="prefetch")
    assert partition_hosts.inherit(case.conn) == {"streams": 0, "events": 0}
    assert stream_row(case, ran) == ("", None)


def test_a_folder_named_p1_that_holds_a_system_is_a_collection_like_any_other(case):
    member(case, "root:kape/c.zip", [], artifact="archive", parser="zip")
    hive(case, "root:kape/c.zip!p1/", "ws01")
    ran = prefetch(case, "root:kape/c.zip!p1/")
    assert partition_hosts.inherit(case.conn)["streams"] == 1
    assert stream_row(case, ran) == ("ws01", "system_root")          # by its SYSTEM hive, as a folder: no partition


def test_the_hives_copied_out_of_a_machine_are_of_the_machine_their_system_hive_names(case):
    """What an imager's "protected files" gives: the hives of ``config`` in one folder, the profiles' hives
    under ``Users`` in it. Only ``system`` names the machine; the folder is that machine's."""
    base = "root:kape/desktop/prot/Protected Files/"
    named = reg(case, base + "system", "desktop-sdn1rpt")
    others = [reg(case, base + name) for name in ("SAM", "SECURITY", "software", "default")]
    profile = reg(case, base + "Users/mortysmith/NTUSER.DAT")
    listing = member(case, "root:kape/desktop/autoruns/autoruns.csv", [rec("a", host=None, artifact="csv", channel="")],
                     artifact="csv")
    capture = member(case, "root:kape/network/case001.pcap", [rec("p", host=None, artifact="pcap", channel="")],
                     artifact="pcap")
    assert partition_hosts.inherit(case.conn)["streams"] == 5
    assert {stream_row(case, one) for one in (*others, profile)} == {("desktop-sdn1rpt", "hive_folder")}
    assert hosts_of(case, profile) == {"desktop-sdn1rpt"}
    assert stream_row(case, named) == ("desktop-sdn1rpt", "records")
    assert stream_row(case, listing) == stream_row(case, capture) == ("", None)   # beside the folder: nothing says whose
    assert partition_hosts.inherit(case.conn) == {"streams": 0, "events": 0}


def test_the_profiles_folder_beside_the_folder_of_hives_is_of_that_machine_too(case):
    """Case 001 keeps the domain controller's so: ``Protected/`` with the hives, ``Users/`` beside it."""
    top = "root:kape/dc01/protected/"
    reg(case, top + "Protected/system", "citadel-dc01")
    sam = reg(case, top + "Protected/SAM")
    profile = reg(case, top + "users/Administrator/NTUSER.DAT")       # whatever the case of its name
    elsewhere = reg(case, "root:kape/dc01/other/Users/x/NTUSER.DAT")
    assert partition_hosts.inherit(case.conn)["streams"] == 2
    assert stream_row(case, sam) == stream_row(case, profile) == ("citadel-dc01", "hive_folder")
    assert stream_row(case, elsewhere) == ("", None)


def test_a_system_hive_with_no_other_hive_beside_it_speaks_for_itself_only(case):
    reg(case, "root:kape/misc/system", "ws07")
    ran = prefetch(case, "root:kape/misc/")
    other = reg(case, "root:kape/misc/NTUSER.DAT")
    assert partition_hosts.inherit(case.conn) == {"streams": 0, "events": 0}
    assert stream_row(case, ran) == stream_row(case, other) == ("", None)


def test_two_folders_of_hives_under_one_folder_leave_the_profiles_beside_them_alone(case):
    top = "root:kape/both/"
    reg(case, top + "a/system", "ws01")
    one = reg(case, top + "a/SAM")
    reg(case, top + "b/system", "ws02")
    two = reg(case, top + "b/SAM")
    profile = reg(case, top + "Users/x/NTUSER.DAT")                   # of which of the two, nothing says
    assert partition_hosts.inherit(case.conn)["streams"] == 2
    assert stream_row(case, one) == ("ws01", "hive_folder") and stream_row(case, two) == ("ws02", "hive_folder")
    assert stream_row(case, profile) == ("", None)


def test_a_folder_of_hives_that_names_no_machine_is_a_second_one_all_the_same(case):
    """Found by the second review: the folders of hives were counted by those whose ``system`` names a
    machine. Beside one that names none the profiles went to the machine of the other."""
    top = "root:kape/both/"
    reg(case, top + "a/system", "ws01")
    one = reg(case, top + "a/SAM")
    reg(case, top + "b/system")                                       # a hive that gave no computer name
    two = reg(case, top + "b/SAM")
    profile = reg(case, top + "Users/x/NTUSER.DAT")
    assert partition_hosts.inherit(case.conn)["streams"] == 1
    assert stream_row(case, one) == ("ws01", "hive_folder")
    assert stream_row(case, two) == stream_row(case, profile) == ("", None)


def test_a_folder_of_hives_without_a_system_is_a_second_one_too(case):
    top = "root:kape/both/"
    reg(case, top + "a/system", "ws01")
    reg(case, top + "a/SAM")
    reg(case, top + "b/SECURITY")                                     # the rest of another machine's hives
    profile = reg(case, top + "Users/x/NTUSER.DAT")
    assert partition_hosts.inherit(case.conn)["streams"] == 1
    assert stream_row(case, profile) == ("", None)


def test_a_folder_whose_hives_could_not_be_read_is_a_second_one_too(case):
    top = "root:kape/both/"
    reg(case, top + "a/system", "ws01")
    reg(case, top + "a/SAM")
    for name in ("system", "SAM"):                                    # in the ledger, and not read to an end
        discover.record(case.conn, case.root, [discover.StreamEntry(top + "b/" + name, "x", 10)])
    profile = reg(case, top + "Users/x/NTUSER.DAT")
    assert partition_hosts.inherit(case.conn)["streams"] == 1
    assert stream_row(case, profile) == ("", None)


def test_the_folder_of_a_system_is_a_system_root_as_before(case):
    base = "root:kape/ws01/C/"
    hive(case, base, "ws01")
    sam = reg(case, base + "Windows/System32/config/SAM")
    partition_hosts.inherit(case.conn)
    assert stream_row(case, sam) == ("ws01", "system_root")
