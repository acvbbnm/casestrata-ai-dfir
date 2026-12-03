"""Patch 4, part 2-5: what the next real collections bring, and a check that says what it could not tell.

    a table       its delimiter is the one its header and most of its rows split by. Every row had to have
                  the header's number of fields, so a table some rows of which are a field short (Autoruns
                  writes a row for each place it looked at) was a table only as comma-separated text that
                  begins with ``Time``: ``autorunsc -ct`` (tabs) and a table without ``Time`` were text
    a machine     ``/etc/hostname`` says which machine a Linux disk is of, as the SYSTEM hive says it of a
                  Windows disk: a disk whose logs name the machine by two names (it was renamed) had none,
                  and a collection of a Linux machine (UAC) had nothing to say whose its files are
    a file row    a link is contradicted when no time of the file bears it. Where only the time of a
                  reading, or a time of modification older than the file is on this disk, bears it, the
                  check says so: years of a file's times passed for any order
    a log's gaps  read for the machines of the chain and looked up by time, not all read for every step
    CloudTrail    a copy of an event further behind its first than the IDs remembered is kept, and the
                  file says that its copies were looked for that far only
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import random
from contextlib import closing

import pytest

import test_core_alpha2_chain_files as cf
import test_core_chaincheck as cc
from casestrata.core import chaincheck, connect
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.ingest import partition_hosts
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, cloud, registry
from casestrata.core.parsers.csvfile import CsvParser, dialect, header_of
from query_case import SECOND, T0, Case, reader, rec
from test_core_alpha1_hosts import hive, hosts_of, member, stream_row

MINUTE = 60 * SECOND
HOUR = 60 * MINUTE
DAY = 24 * HOUR


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data=data)


# --- a table some rows of which are short ----------------------------------------------------------------

NAMES = ["Time", "Entry Location", "Entry", "Enabled", "Category", "Profile", "Description", "Signer", "Company",
         "Image Path", "Version", "Launch String"]
SERVICES = "HKLM\\System\\CurrentControlSet\\Services"
RUN_KEY = "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
PLACE = ["9/17/2020 10:56 AM", SERVICES, "", "", "Services", "System-wide", "", "", "", "", ""]        # a field short
ENTRY = ["9/18/2020 7:23 PM", SERVICES, "coreupdater", "enabled", "Services", "System-wide", "coreupdater: Core, update",
         "(Not verified)", "", "c:\\windows\\system32\\coreupdater.exe", "", '"C:\\Windows\\System32\\coreupdater.exe"']
PLACE_2 = ["9/17/2020 5:00 PM", RUN_KEY, "", "", "Logon", "C137\\Administrator", "", "", "", "", ""]
ENTRY_2 = ["9/17/2020 5:00 PM", RUN_KEY, "OneDrive", "enabled", "Logon", "C137\\Administrator", "Microsoft OneDrive",
           "(Verified) Microsoft Corporation", "Microsoft Corporation",
           "c:\\users\\administrator\\appdata\\local\\microsoft\\onedrive\\onedrive.exe", "20.143.716.3", "onedrive.exe /background"]


def table(delimiter: str, timed: bool) -> str:
    """Autoruns' table as ``autorunsc`` writes it: a row for each place, a field short, then what was found there."""
    out = io.StringIO()
    rows = [NAMES, PLACE, ENTRY, PLACE_2, ENTRY_2, ENTRY_2]
    csv.writer(out, delimiter=delimiter, lineterminator="\r\n").writerows(row if timed else row[1:] for row in rows)
    return out.getvalue()


@pytest.mark.parametrize(("delimiter", "timed", "encoding", "name"), [
    ("\t", True, "utf-16", "autorunsc-dc01.csv"),          # autorunsc -ct: tabs, and UTF-16 as it writes
    ("\t", True, "utf-8", "autorunsc-dc01.tsv"),
    ("\t", False, "utf-16", "autorunsc-dc01.csv"),
    (",", False, "utf-16", "autorunsc-dc01.csv"),          # autorunsc -c without -t: no column of the time
    (",", False, "utf-8-sig", "autorunsc-dc01.csv"),
    (",", True, "utf-16", "autorunsc-dc01.csv"),           # the one that was read before
])
def test_a_table_with_rows_a_field_short_is_read_by_the_delimiter_its_rows_split_by(delimiter, timed, encoding, name):
    data = table(delimiter, timed).encode(encoding)
    names = NAMES if timed else NAMES[1:]
    assert header_of(data[:4096]) == (names, delimiter)
    assert registry.choose(data[:4096], name).parser.name == "csv"
    found = list(CsvParser().parse(src(data), ParseContext(f"root:kape/{name}", name)))
    place, entry, *_ = [f for f in found if isinstance(f, RawRecord)]
    assert list(entry.fields) == names and len([f for f in found if isinstance(f, RawRecord)]) == 5
    assert place.fields["Entry Location"] == SERVICES and place.fields["Launch String"] is None
    assert (entry.fields["Entry"], entry.fields["Description"]) == ("coreupdater", "coreupdater: Core, update")
    assert entry.fields["Launch String"] == '"C:\\Windows\\System32\\coreupdater.exe"'
    short = [f for f in found if isinstance(f, ParseIssue) and f.reason == "short_row"]
    assert len(short) == 2 and all(issue.severity == "info" for issue in short)


@pytest.mark.parametrize(("lines", "delimiter"), [
    (["a,b,c", "1,2", "3,4,5", "6,7", "8,9,0"], ","),            # half of the rows a field short
    (["a\tb\tc", "1\t2", "3\t4\t5", "6\t7", "8\t9\t0"], "\t"),
    (["a;b;c", "1;2;3", "x;y", "4;5;6"], ";"),
    (["a|b", "1|2", "3|4|5"], "|"),
    (["a,b|c", "1|2", "3|4"], "|"),                              # the header splits by both; the rows by one
    (["a,b"], ","),                                              # a header and no row yet
    (["Name, value", "plain line", "another line", "a third"], None),      # the rows do not split: no table
    (["a,b", "plain line", "1,2", "more text"], None),           # half of them: not most
    (["one column", "x"], None),
    (["key=value; other", "a,b", "c,d"], None),                  # the first line is no header of the rows
])
def test_the_delimiter_is_the_one_the_header_and_most_rows_split_by(lines, delimiter):
    assert dialect(lines) == delimiter


# --- the machine of a Linux disk ----------------------------------------------------------------------------

DISK = "root:kape/web.E01!p1/"
UAC = "root:kape/uac-web03-linux-20261201.tar.gz!"


def hostname(case, base: str, name: str) -> int:
    """``/etc/hostname`` as the parser of Linux configuration and its mapping give it: a record that names
    no host itself, with the name it holds."""
    return member(case, base + "etc/hostname",
                  [rec("h", host=None, artifact="linux_config", channel="", lane="system",
                       columns={"event_code": "hostname", "event_type": "host_identity"}, attrs={"workstation": name},
                       summary=f"호스트 이름 {name}", fields={"kind": "hostname", "name": name})],
                  artifact="linux_config")


def log(case, lineage: str, *hosts: str) -> int:
    return member(case, lineage, [rec(f"l{n}", host=host, artifact="syslog", channel="auth", at=T0 + n * SECOND)
                                  for n, host in enumerate(hosts)], artifact="syslog")


def history(case, lineage: str) -> int:
    return member(case, lineage, [rec("c", host=None, artifact="shell_history", channel="", at=T0 + MINUTE)],
                  artifact="shell_history")


def test_a_linux_disk_is_of_the_machine_its_hostname_file_names_whatever_names_its_logs_hold(case):
    """The machine was renamed: the rotated log names it as it was called, the log of the day as it is."""
    hostname(case, DISK, "Web03.corp.example")
    old = log(case, DISK + "var/log/auth.log.1", "web01", "web01")
    new = log(case, DISK + "var/log/auth.log", "web03")
    typed = history(case, DISK + "root/.bash_history")
    partition_hosts.inherit(case.conn)
    assert stream_row(case, typed) == ("web03", "container_partition") and hosts_of(case, typed) == {"web03"}
    assert hosts_of(case, old) == {"web01"} and hosts_of(case, new) == {"web03"}       # a log keeps what it says
    assert case.conn.execute("SELECT fqdn FROM hosts WHERE name = 'web03'").fetchone() == ("web03.corp.example",)
    assert partition_hosts.inherit(case.conn) == {"streams": 0, "events": 0}


def test_the_hostname_file_says_more_than_the_one_name_the_logs_hold(case):
    """Only the old log was kept: its name was taken for the disk's, and the files went to a machine
    that is no more."""
    hostname(case, DISK, "web03")
    log(case, DISK + "var/log/auth.log.1", "web01")
    typed = history(case, DISK + "root/.bash_history")
    partition_hosts.inherit(case.conn)
    assert stream_row(case, typed) == ("web03", "container_partition")


def test_a_hostname_file_deeper_in_the_disk_is_a_container_s_and_not_the_disk_s(case):
    hostname(case, DISK, "web03")
    hostname(case, DISK + "var/lib/docker/overlay2/abc/diff/", "c0ffee12")
    typed = history(case, DISK + "home/deploy/.bash_history")
    inside = history(case, DISK + "var/lib/docker/overlay2/abc/diff/root/.bash_history")
    partition_hosts.inherit(case.conn)
    assert stream_row(case, typed) == ("web03", "container_partition")
    assert stream_row(case, inside) == ("web03", "container_partition")
    only = "root:kape/data.E01!p1/"                    # a disk of data that holds a container's files and no system
    hostname(case, only + "docker/overlay2/abc/diff/", "c0ffee12")
    loose = history(case, only + "backup/.bash_history")
    partition_hosts.inherit(case.conn)
    assert stream_row(case, loose) == ("", None)


def test_a_disk_with_a_system_hive_and_a_hostname_file_that_name_two_machines_is_of_neither(case):
    hive(case, DISK, "citadel-dc01")
    hostname(case, DISK, "web03")
    typed = history(case, DISK + "root/.bash_history")
    partition_hosts.inherit(case.conn)
    assert stream_row(case, typed) == ("", None)


def test_a_collection_of_a_linux_machine_is_of_the_machine_its_hostname_file_names(case):
    """UAC keeps the machine's files under ``[root]`` and what it ran beside it (``live_response``,
    ``bodyfile``): all of it is that machine's."""
    hostname(case, UAC + "[root]/", "web03")
    typed = history(case, UAC + "[root]/root/.bash_history")
    listed = member(case, UAC + "live_response/process/ps_auxwww.txt",
                    [rec("p", host=None, artifact="text", channel="", at=T0)], artifact="text")
    kept = log(case, UAC + "[root]/var/log/auth.log.1", "web01")
    other = history(case, "root:kape/uac-db01-linux-20261201.tar.gz![root]/root/.bash_history")   # names nothing
    beside = history(case, "root:kape/notes/.bash_history")
    partition_hosts.inherit(case.conn)
    assert stream_row(case, typed) == ("web03", "system_root") and hosts_of(case, typed) == {"web03"}
    assert stream_row(case, listed) == ("web03", "system_root")
    assert hosts_of(case, kept) == {"web01"}
    assert stream_row(case, other) == ("", None) and stream_row(case, beside) == ("", None)


def test_a_folder_with_a_linux_system_in_it_is_of_the_machine_its_hostname_file_names(case):
    """A collection kept as folders (``<machine>/etc/hostname``): what is under the folder, and no more."""
    hostname(case, "root:kape/web03/", "web03")
    typed = history(case, "root:kape/web03/home/deploy/.bash_history")
    beside = history(case, "root:kape/db01/home/deploy/.bash_history")
    partition_hosts.inherit(case.conn)
    assert stream_row(case, typed) == ("web03", "system_root") and stream_row(case, beside) == ("", None)


# --- a file row of many times ---------------------------------------------------------------------------------

def loose(answer):
    return [item for item in answer["items"] if item["code"] == "file_time_loose"]


def test_a_cause_later_than_the_file_was_written_is_said_when_only_a_reading_bears_the_order(case):
    """The file was made at T0 and something read it a month later: any event of that month passed for
    its cause."""
    case.stream([rec("a", at=T0 + DAY, summary="download")])
    made, read = cf.at(T0), cf.at(T0 + 30 * DAY)
    cf.files(case, [("dropper.exe", (made, made, made, read), (made,) * 4)])
    assert case.conn.execute("SELECT si_accessed_us - si_created_us FROM fs_rows WHERE name = 'dropper.exe'").fetchone() == (30 * DAY,)
    answer, uids, found = cf.checked(case, [("download", "dropper.exe")])
    assert cf.codes(answer) == [("warn", "file_time_loose")] and answer["result"] == "warn"
    (item,) = answer["items"]
    assert item["steps"] == [uids["download"], uids["dropper.exe"]] and item["cites"] == [found["download"], found["dropper.exe"]]
    assert "접근" in item["detail"] and item["apart_us"] == DAY


def test_an_effect_earlier_than_the_file_is_on_the_disk_is_said_when_only_an_inherited_time_bears_it(case):
    """A file taken out of an archive keeps the time it was last modified where it came from, years
    before it was made here (and its name, given again since, holds that time too): any event of those
    years passed for its effect."""
    case.stream([rec("a", at=T0 + DAY, summary="run")])
    made, old = cf.at(T0 + 10 * DAY), cf.at(T0 - 1000 * DAY)
    cf.files(case, [("tool.exe", (made, old, made, made), (made, old, made, made))])
    assert case.conn.execute("SELECT si_lt_fn FROM fs_rows WHERE name = 'tool.exe'").fetchone() == (0,)
    answer, _, _ = cf.checked(case, [("tool.exe", "run")])
    assert cf.codes(answer) == [("warn", "file_time_loose")]
    assert answer["items"][0]["apart_us"] == 9 * DAY and "생성" in answer["items"][0]["detail"]


def test_a_file_changed_after_it_was_made_bears_an_order_by_its_change(case):
    """What an intruder changed is older than the intrusion by its creation and newer by its change:
    neither link is doubted, and a file changed and read later is in order by its change."""
    case.stream([rec("a", at=T0, summary="logon"), rec("b", at=T0 + HOUR, summary="after")])
    created, changed, read = cf.at(T0 - 30 * DAY), cf.at(T0 + 2 * MINUTE), cf.at(T0 + 40 * DAY)
    cf.files(case, [("web.config", (created, changed, changed, read), (created,) * 4)])
    answer, _, _ = cf.checked(case, [("logon", "web.config"), ("web.config", "logon"), ("web.config", "after")])
    assert answer["result"] == "pass" and answer["items"] == []


def test_what_no_time_of_the_file_bears_still_fails_and_is_said_once(case):
    case.stream([rec("a", at=T0 + 60 * DAY, summary="download")])
    made, read = cf.at(T0), cf.at(T0 + 30 * DAY)
    cf.files(case, [("dropper.exe", (made, made, made, read), (made,) * 4)])
    answer, _, _ = cf.checked(case, [("download", "dropper.exe")])
    assert cf.codes(answer) == [("fail", "effect_before_cause")]


def test_a_stomped_file_is_doubted_by_the_fn_times_it_was_written_at(case):
    """$SI is not believed; of $FN the time of a reading bears no order either."""
    case.stream([rec("a", at=T0 + DAY, summary="download")])
    made, read = cf.at(T0), cf.at(T0 + 30 * DAY)
    cf.files(case, [("coreupdater.exe", cf.same(T0 - 365 * DAY), (made, made, made, read))])
    answer, _, _ = cf.checked(case, [("download", "coreupdater.exe")])
    assert cf.codes(answer) == [("warn", "file_time_loose"), ("warn", "timestomp_suspected")]


# --- the gaps of the chain's machines, looked up by time ----------------------------------------------------------

HOSTS = ("ws01", "srv02", "dc03")
KINDS = ("record_id_jump", "log_cleared", "time_jump")


def gapped(case, per_unit: int = 700):
    """Three machines with two logs each and ``per_unit`` gaps a log, short and long, some within others.
    Returns the gaps as (host, unit, kind, start, end) in the order they were written."""
    draw = random.Random(7)
    for host in HOSTS:
        case.stream([rec(f"{host}-{n}", at=T0 + n * 7 * MINUTE, host=host, channel=("Security", "System")[n % 2],
                         summary=f"{host} {n}") for n in range(60)])
    units = {(host, channel): unit for unit, host, channel in case.conn.execute(
        "SELECT u.unit_id, h.name, u.channel FROM log_units u JOIN hosts h ON h.host_id = u.host_id")}
    written = []
    for (host, channel), unit in sorted(units.items()):
        for n in range(per_unit):
            start = T0 + draw.randrange(0, 420 * MINUTE)
            length = draw.choice((SECOND, 20 * SECOND, 3 * MINUTE, 90 * MINUTE)) if n % 50 else 300 * MINUTE
            written.append((host, f"evtx/{channel}", KINDS[n % 3], start, start + length, unit))
    with connect.immediate(case.conn):
        case.conn.executemany("INSERT INTO unit_gaps (unit_id, start_us, end_us, kind) VALUES (?, ?, ?, ?)",
                              [(unit, start, end, kind) for _, _, kind, start, end, unit in written])
        case.conn.execute("INSERT INTO unit_gaps (unit_id, start_us, end_us, kind) VALUES (?, ?, NULL, 'log_cleared')",
                          (units[("ws01", "Security")], T0))                  # one with no end: no span to lie in
    return [(host, unit, kind, start, end) for host, unit, kind, start, end, _ in written]


def test_the_gaps_over_a_chain_are_what_a_reading_of_every_gap_finds(case):
    written = gapped(case)
    found = cc.cites(case)
    names = [f"{host} {n}" for n in range(0, 60, 3) for host in ("ws01", "srv02")]
    pairs = list(zip(names, names[1:])) + [(names[0], names[-1])]
    chain, uids = cc.chain_of(case, [(name, found[name]) for name in names],
                              [(a, b, "temporal_hypothesis") for a, b in pairs])
    when = {name: T0 + int(name.split()[1]) * 7 * MINUTE for name in names}
    by_host: dict[str, list] = {}
    for host, unit, kind, start, end in sorted(written, key=lambda g: g[3]):     # stable: by start, then as written
        by_host.setdefault(host, []).append((start, end, unit, kind))
    expected = []
    for name in names:
        over = [(unit, kind) for start, end, unit, kind in by_host[name.split()[0]] if start <= when[name] <= end]
        if over:
            expected.append(("step_in_gap", [uids[name]], f"이 단계의 시각이 로그 공백 안에 있다: {over[0][0]} ({over[0][1]})"))
    for a, b in pairs:
        low, high = sorted((when[a], when[b]))
        between = sorted({(unit, kind) for host in {a.split()[0], b.split()[0]}
                          for start, end, unit, kind in by_host[host] if start < high and end > low})
        if between:
            expected.append(("gap_between", [uids[a], uids[b]], "두 단계 사이에 로그 공백이 있다: "
                             + ", ".join(f"{unit} ({kind})" for unit, kind in between[:3])))
    items = cc.answers(cc.verified(case, chain), "log_gap")["items"]
    assert [(item["code"], item["steps"], item["detail"]) for item in items] == expected
    assert {code for code, _, _ in expected} == {"step_in_gap", "gap_between"} and len(expected) > 40


def test_the_gaps_are_read_for_the_machines_of_the_chain_and_by_the_index_of_their_units(case):
    gapped(case, per_unit=40)
    found = cc.cites(case)
    chain, _ = cc.chain_of(case, [("하나", found["srv02 3"]), ("둘", found["srv02 9"])], [("하나", "둘", "temporal_hypothesis")])
    seen: list[str] = []
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        ev.set_trace_callback(seen.append)
        chaincheck.verify(ev, an, chain)
        ev.set_trace_callback(None)
        asked = [sql for sql in seen if "unit_gaps g" in sql]
        assert len(asked) == 1 and "'srv02'" in asked[0] and "ws01" not in asked[0] and "dc03" not in asked[0]
        plan = " | ".join(row[3] for row in ev.execute("EXPLAIN QUERY PLAN " + asked[0]))
    assert "SCAN g" not in plan and "SCAN u" not in plan and "unit_gaps_" in plan, plan
    index = chaincheck._gaps(case.conn, {"srv02"})
    assert set(index) == {"srv02"}                                   # the others' gaps are not in memory


# --- CloudTrail: how far a copy is looked for ------------------------------------------------------------------------

def events(*ids: str) -> bytes:
    base = {"eventVersion": "1.05", "awsRegion": "us-east-1", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets",
            "eventTime": "2019-06-07T11:00:00Z"}
    return json.dumps({"Records": [{**base, "eventID": event_id} for event_id in ids]}).encode()


def parsed(data: bytes):
    found = list(cloud.CloudTrailParser().parse(src(data), ParseContext("root:x/trail.json", "trail.json")))
    return ([f.fields["eventID"] for f in found if isinstance(f, RawRecord)],
            [(f.reason, f.record_ref, f.severity, f.lost) for f in found if isinstance(f, ParseIssue)])


def test_a_file_of_more_events_than_the_ids_remembered_says_how_far_its_copies_were_looked_for(monkeypatch):
    monkeypatch.setattr(cloud, "SEEN_MAX", 3)
    kept, issues = parsed(events("e-1", "e-2", "e-3", "e-3", "e-4", "e-5", "e-1", "e-6"))
    # the copy next to its first is passed over; the one of an event out of the window is kept, as it was
    assert kept == ["e-1", "e-2", "e-3", "e-4", "e-5", "e-1", "e-6"]
    assert issues == [("duplicate_event", "rec:3", "info", 0), ("duplicate_window", "rec:4", "info", 0)]   # said once


def test_a_file_within_the_ids_remembered_says_nothing_of_a_window(monkeypatch):
    monkeypatch.setattr(cloud, "SEEN_MAX", 3)
    kept, issues = parsed(events("e-1", "e-2", "e-3", "e-1"))
    assert kept == ["e-1", "e-2", "e-3"] and issues == [("duplicate_event", "rec:3", "info", 0)]
