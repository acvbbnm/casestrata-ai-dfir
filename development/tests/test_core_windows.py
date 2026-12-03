"""Registry hives, Prefetch and shortcut files (design spec 6.1, Phase B bundle B6): the parsers, the
LZ77+Huffman decompression of Prefetch, the transaction logs handed over with a hive, and the time
zone a SYSTEM hive gives its host."""
import hashlib
import io
import random
import struct
from contextlib import closing

import pytest

from casestrata.core import connect, frames, ids, normalize, worker
from casestrata.core.accessor import discover, roots
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.frames import Request
from casestrata.core.ingest import writer
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, companions, registry
from casestrata.core.parsers import windows_registry as wreg
from casestrata.core.parsers.prefetch import PrefetchParser
from casestrata.core.parsers.windows_lnk import LnkParser
from casestrata.core.parsers.windows_registry import RegistryParser
from casestrata.core.parsers.xpress import XpressError, decompress
from casestrata.core.store import casedir
import lnk_build as lb
import pf_build as pb
import reg_build as rb

T = pb.filetime(1_795_000_000, 1_234_567)


@pytest.fixture(autouse=True)
def every_key(monkeypatch):
    """These are tests of the walk itself (values cut, logs applied, lists that loop): the hives here
    are read key by key. That a SYSTEM or SOFTWARE hive is by default read where its meaning is, is
    looked at in tests/test_core_alpha1_registry.py."""
    monkeypatch.setenv(wreg.FULL, "1")


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def parsed(parser, data: bytes, name: str, along: dict | None = None) -> list:
    return list(parser.parse(src(data), ParseContext(f"root:x/{name}", name, along or {})))


def records(found: list) -> list[RawRecord]:
    return [f for f in found if isinstance(f, RawRecord)]


def issues(found: list) -> list[tuple]:
    return [(i.reason, i.severity, i.lost) for i in found if isinstance(i, ParseIssue)]


def system_tree(zone: str = "Korea Standard Time", name: str = "WIN-LAB01", current: int = 1) -> rb.Key:
    control = rb.key("Control", [
        rb.key("ComputerName", [rb.key("ComputerName", values=[rb.sz("ComputerName", name)])]),
        rb.key("TimeZoneInformation", values=[rb.sz("TimeZoneKeyName", zone), rb.binary("Bias", b"\x1c\xfe\xff\xff")],
               last_write=T),
    ])
    return rb.key("ROOT", [rb.key("Select", values=[rb.dword("Current", current)]),
                           rb.key("ControlSet001", [control]),
                           rb.key("ControlSet002", [rb.key("Control", [rb.key("TimeZoneInformation",
                                                                              values=[rb.sz("TimeZoneKeyName", "UTC")])])])])


# --- registry ------------------------------------------------------------------------------------

def test_each_key_is_a_record_parent_first_with_the_host_and_the_current_time_zone():
    found = parsed(RegistryParser(), rb.hive(system_tree()), "SYSTEM")
    assert issues(found) == []
    keys = [r.fields["key"] for r in records(found)]
    assert keys[:3] == ["\\", "\\Select", "\\ControlSet001"]
    assert keys.index("\\ControlSet001\\Control") < keys.index("\\ControlSet001\\Control\\TimeZoneInformation")
    assert all(r.fields["host"] == "WIN-LAB01" and r.fields["hive"] == "system" for r in records(found))
    zones = [r for r in records(found) if r.fields["kind"] == "time_zone"]
    assert [(r.record_ref, r.fields["time_zone"], r.fields["last_write"]) for r in zones] == [
        ("key:\\ControlSet001\\Control\\TimeZoneInformation", "Korea Standard Time", T)]  # not ControlSet002
    tz = zones[0].fields
    assert tz["values"] == [{"name": "TimeZoneKeyName", "type": "REG_SZ", "data": "Korea Standard Time"},
                            {"name": "Bias", "type": "REG_BINARY", "data": "1cfeffff"}]
    assert frames.encode(zones[0])  # JSON only, and the raw record is that JSON
    assert zones[0].raw.startswith(b'{"hive":"system"')


def test_the_current_control_set_decides_which_zone_is_the_hosts():
    found = parsed(RegistryParser(), rb.hive(system_tree(current=2)), "SYSTEM")
    assert [r.fields["time_zone"] for r in records(found) if r.fields["kind"] == "time_zone"] == ["UTC"]
    # ControlSet002 has no ComputerName: no host
    assert not any("host" in r.fields for r in records(found))


def test_a_hive_that_is_not_system_has_no_host_and_no_zone():
    found = parsed(RegistryParser(), rb.hive(system_tree(), name="\\SOFTWARE"), "SOFTWARE")
    assert {r.fields["hive"] for r in records(found)} == {"software"}
    assert not any("host" in r.fields or r.fields["kind"] != "key" for r in records(found))


def test_many_values_and_long_data_are_cut_and_said():
    values = [rb.dword(f"v{i}", i) for i in range(wreg.VALUES_MAX + 3)] + [rb.sz("long", "x" * 5000)]
    found = parsed(RegistryParser(), rb.hive(rb.key("ROOT", [rb.key("Big", values=values)])), "SOFTWARE")
    big = records(found)[1].fields
    assert len(big["values"]) == wreg.VALUES_MAX and big["values_cut"] is True and big["value_count"] == len(values)
    found = parsed(RegistryParser(), rb.hive(rb.key("ROOT", [rb.key("L", values=[rb.sz("long", "x" * 5000)])])),
                   "SOFTWARE")
    long = records(found)[1].fields
    assert len(long["values"][0]["data"]) == wreg.DATA_MAX and long["values_cut"] is True


def test_a_dirty_hive_without_its_logs_is_read_as_it_is_and_said():
    found = parsed(RegistryParser(), rb.hive(system_tree(), seq=(6, 5)), "SYSTEM")
    assert issues(found) == [("dirty_hive", "degraded", 0)]
    assert len(records(found)) > 5


def logged_pair() -> tuple[bytes, bytes]:
    """A dirty hive that still says UTC, and a log whose one dirty page says Tokyo."""
    before = rb.hive(system_tree("UTC"), seq=(6, 5), pad_to=8192)
    after = rb.hive(system_tree("Tokyo Standard Time"), seq=(6, 6), pad_to=8192)
    assert len(before) == len(after)
    page = after[4096:8192]
    return before, rb.hvle_log([(0, page)], sequence=5, bins=8192)


def test_the_transaction_logs_next_to_a_dirty_hive_are_applied_before_it_is_read():
    hive, log = logged_pair()
    found = parsed(RegistryParser(), hive, "SYSTEM", {"LOG1": src(log)})
    assert [(i.reason, i.severity, i.sample) for i in found if isinstance(i, ParseIssue)] == [
        ("transaction_logs_applied", "info", "1 pages")]
    assert [r.fields["time_zone"] for r in records(found) if r.fields["kind"] == "time_zone"] == ["Tokyo Standard Time"]


def test_a_log_that_cannot_be_applied_leaves_the_hive_as_it_is():
    hive, log = logged_pair()
    broken = log[:512] + b"HvLE" + struct.pack("<I", 8) + log[520:]  # a block shorter than its header
    found = parsed(RegistryParser(), hive, "SYSTEM", {"LOG2": src(broken)})
    assert [i[0] for i in issues(found)] == ["transaction_log_unreadable"]
    assert [r.fields["time_zone"] for r in records(found) if r.fields["kind"] == "time_zone"] == ["UTC"]


def test_a_transaction_log_is_claimed_and_gives_no_records():
    _, log = logged_pair()
    parser = RegistryParser()
    assert parser.sniff(log[:4096], "SYSTEM.LOG1") == 0.9
    assert parser.sniff(rb.hive(system_tree())[:4096], "SYSTEM") == 0.95
    assert parser.sniff(b"regf", "SYSTEM") == 0.0 and parser.sniff(b"x" * 4096, "SYSTEM") == 0.0
    assert issues(parsed(parser, log, "SYSTEM.LOG1")) == [("transaction_log", "info", 0)]
    assert records(parsed(parser, log, "SYSTEM.LOG1")) == []
    assert companions(parser, "SYSTEM") == {"LOG1": "SYSTEM.LOG1", "LOG2": "SYSTEM.LOG2"}
    assert companions(parser, "ntuser.dat.LOG2") == {}
    assert companions(PrefetchParser(), "CMD.EXE-1.pf") == {}
    assert registry.choose(log[:4096], "SYSTEM.LOG1").parser.name == "registry"


def test_a_subkey_list_that_cannot_be_read_loses_what_is_below_it():
    data = bytearray(rb.hive(rb.key("ROOT", [rb.key("A", [rb.key("A1")]), rb.key("B")])))
    # The first nk cell after the root is A: point its subkey list at a cell that is no list.
    a_at = data.index(b"nk\x20\x00", 4096 + 40)
    struct.pack_into("<I", data, a_at + 28, 0x20)  # the root key cell: "nk", not "lf"
    found = parsed(RegistryParser(), bytes(data), "SOFTWARE")
    assert ("subkeys_unreadable", "degraded", 1) in issues(found)
    assert [r.fields["key"] for r in records(found)] == ["\\", "\\A", "\\B"]


def test_a_subkey_list_that_loops_is_said_and_not_followed():
    data = bytearray(rb.hive(rb.key("ROOT", [rb.key("A", [rb.key("A1")])])))
    a_at = data.index(b"nk\x20\x00", 4096 + 40)
    a1_at = data.index(b"nk\x20\x00", a_at + 4)
    # A1 claims one subkey: A itself.
    struct.pack_into("<I", data, a1_at + 20, 1)
    lf = data.index(b"lf\x01\x00", 4096)  # the root's list (one element: A)
    struct.pack_into("<I", data, a1_at + 28, lf - 4 - 4096)
    found = parsed(RegistryParser(), bytes(data), "SOFTWARE")
    assert ("key_loop", "degraded", 0) in issues(found)
    assert [r.fields["key"] for r in records(found)] == ["\\", "\\A", "\\A\\A1"]


def test_a_path_too_long_for_a_reference_is_hashed_and_a_repeated_one_numbered():
    seen: dict = {}
    assert wreg._ref("\\a", seen) == "key:\\a" and wreg._ref("\\a", seen) == "key:\\a:1"
    long = "\\" + "k" * 600
    ref = wreg._ref(long, seen)
    assert ref.startswith("key#") and len(ref) < frames.REF_MAX


# --- Prefetch --------------------------------------------------------------------------------------

@pytest.mark.parametrize("data", [b"", b"a", b"abcabcabc" * 200, bytes(range(256)) * 40, b"z" * 70_000 + b"end"])
@pytest.mark.parametrize("lengths", [pb.UNIFORM, pb.SKEWED])
def test_lz77_huffman_comes_back_as_it_went(data, lengths):
    assert decompress(pb.compress(data, lengths), len(data)) == data


def test_lz77_huffman_of_random_bytes_and_long_matches():
    rng = random.Random(7)
    data = bytes(rng.randrange(256) for _ in range(5000)) + b"q" * 1000 + b"w" * 20
    assert decompress(pb.compress(data), len(data)) == data
    assert decompress(pb.compress(data, matches=False), len(data)) == data


@pytest.mark.parametrize(("blob", "size"), [
    (b"", 1),                                        # no table
    (b"\x00" * 256 + b"\xff" * 8, 4),                # no symbol has a length
    (b"\x11" * 256 + b"\x00" * 8, 4),                # 512 codes of 1 bit: more than the code space
])
def test_lz77_huffman_that_is_not_refuses(blob, size):
    with pytest.raises(XpressError):
        decompress(blob, size)


def test_a_match_before_the_start_of_the_output_is_refused():
    codes = pb.canonical(pb.UNIFORM)
    out = bytearray(bytes((9 | 9 << 4) for _ in range(256)))
    bits = pb._Bits(out)
    bits.put(*codes[256 + 4 * 16 + 0])  # a match of 3 at offset 16 or more, first thing in the output
    bits.put(0, 4)
    bits.finish()
    with pytest.raises(XpressError):
        decompress(bytes(out), 3)


@pytest.mark.parametrize("version", [17, 23, 26, 30, 31])
def test_each_prefetch_version_gives_its_runs_files_and_volumes(version):
    runs = [T, pb.filetime(1_794_000_000), pb.filetime(1_793_000_000)]
    found = parsed(PrefetchParser(), pb.scca(version, runs=runs, count=12), "CMD.EXE-0BD30981.pf")
    assert issues(found) == []
    (record,) = records(found)
    f = record.fields
    assert (record.record_ref, f["version"], f["executable"], f["prefetch_hash"], f["run_count"]) == (
        "pf:0", version, "CMD.EXE", "0BD30981", 12)
    assert f["last_runs"] == (runs[:1] if version in (17, 23) else runs)
    assert f["executable_path"] == "\\VOLUME{01d9}\\WINDOWS\\SYSTEM32\\CMD.EXE"
    assert f["volumes"] == [{"path": "\\VOLUME{01d9-abcd}", "serial": "A1B2C3D4", "created": pb.filetime(1_700_000_000)}]


def test_a_version_30_file_with_the_short_information_block_has_its_run_count_at_0xc8():
    f = records(parsed(PrefetchParser(), pb.scca(30, short_info=True, count=3), "X.pf"))[0].fields
    assert f["run_count"] == 3


def test_a_compressed_prefetch_file_is_read_and_its_raw_is_the_file_as_it_is():
    inner = pb.scca(30, runs=[T], count=2)
    blob = pb.mam(inner)
    parser = PrefetchParser()
    assert parser.sniff(blob[:4096], "CMD.EXE-0BD30981.pf") == 0.95
    assert parser.sniff(blob[:4096], "cmd.bin") == 0.0  # MAM alone is too little to go on
    (record,) = records(parsed(parser, blob, "CMD.EXE-0BD30981.pf"))
    assert record.fields["compressed"] is True and record.fields["last_runs"] == [T] and record.raw == blob
    with_crc = b"MAM\x84" + blob[4:8] + b"\x00" * 4 + blob[8:]
    assert records(parsed(parser, with_crc, "X.pf"))[0].fields["run_count"] == 2


@pytest.mark.parametrize(("blob", "reason"), [
    (b"MAM\x04" + struct.pack("<I", 100) + b"\x00" * 300, "decompress_failed"),
    (b"MAM\x02" + struct.pack("<I", 100) + b"\x00" * 300, "decompress_failed"),
    (b"MAM\x04" + struct.pack("<I", 2**31), "decompress_failed"),
    (pb.mam(b"not a prefetch file at all" * 10), "not_prefetch"),
    (struct.pack("<I", 99) + b"SCCA" + b"\x00" * 200, "unknown_version"),
])
def test_a_prefetch_file_that_cannot_be_read_is_one_lost(blob, reason):
    assert issues(parsed(PrefetchParser(), blob, "X.pf")) == [(reason, "degraded", 1)]


def test_sections_that_point_outside_the_file_are_said_and_the_rest_kept():
    data = bytearray(pb.scca(30, runs=[T], count=4))
    struct.pack_into("<I", data, 0x64, 10**6)   # file names
    struct.pack_into("<I", data, 0x6C, 10**6)   # volumes
    found = parsed(PrefetchParser(), bytes(data), "X.pf")
    assert [i[0] for i in issues(found)] == ["bad_section", "bad_section"]
    f = records(found)[0].fields
    assert (f["run_count"], f["last_runs"], f["files"], f["volumes"], f["executable_path"]) == (4, [T], [], [], None)


# --- LNK ------------------------------------------------------------------------------------------

def test_a_shortcut_gives_its_targets_three_times_to_the_hundred_nanoseconds():
    times = (pb.filetime(1_700_000_000, 1), pb.filetime(1_700_000_100, 2), pb.filetime(1_700_000_050, 3))
    blob = lb.lnk(times=times)
    parser = LnkParser()
    assert parser.sniff(blob, "x.lnk") == 0.95 and parser.sniff(b"L\x00\x00\x00" + b"\x00" * 30, "x.lnk") == 0.0
    found = parsed(parser, blob, "cmd.lnk")
    assert issues(found) == []
    (record,) = records(found)
    f = record.fields
    assert (f["target_created"], f["target_accessed"], f["target_modified"]) == times
    assert (f["target_path"], f["arguments"], f["working_dir"], f["drive_serial"], f["volume_label"], f["machine_id"],
            f["drive_type"], f["file_size"]) == ("C:\\Windows\\System32\\cmd.exe", "/c whoami", "C:\\Windows",
                                                "1234ABCD", "OS", "ws01", "DRIVE_FIXED", 289_792)
    assert record.raw == blob and isinstance(f["details"], dict)
    assert frames.encode(record)


def test_a_shortcut_without_times_has_none_and_one_that_is_not_one_is_lost():
    f = records(parsed(LnkParser(), lb.lnk(), "x.lnk"))[0].fields
    assert (f["target_created"], f["target_accessed"], f["target_modified"]) == (None, None, None)
    assert issues(parsed(LnkParser(), b"\x4c" + b"\x00" * 100, "x.lnk")) == [("not_lnk", "degraded", 1)]


def test_a_shortcut_whose_body_the_wheel_cannot_read_keeps_its_header_times():
    blob = lb.lnk(times=(pb.filetime(1_700_000_000), 0, 0))
    found = parsed(LnkParser(), blob[:0x60], "x.lnk")  # the link info ends in its own header: the wheel raises
    assert issues(found) == [("details_unreadable", "degraded", 0)]
    f = records(found)[0].fields
    assert f["target_created"] == pb.filetime(1_700_000_000) and f["details"] is None
    found = parsed(LnkParser(), blob[:0x4C], "x.lnk")  # nothing after the header: the wheel only warns
    assert issues(found) == [("details_unreadable", "degraded", 0)]
    assert records(found)[0].fields["details"] is not None


# --- the worker, the writer and the engine ------------------------------------------------------

def served(data: bytes, name: str, parser: str, artifact: str, along: dict | None = None) -> list:
    out = io.BytesIO()
    worker.serve(Request(parser, f"root:kape/{name}", hashlib.sha256(data).digest(), len(data), None,
                         artifact=artifact, norm_hash=normalize.default().norm_hash.hex()),
                 src(data), out, companions=along)
    return list(frames.read(io.BytesIO(out.getvalue())))


def test_a_prefetch_file_is_one_event_per_last_run_and_a_shortcut_one_per_time():
    runs = [T, pb.filetime(1_794_000_000)]
    sent = [f for f in served(pb.mam(pb.scca(30, runs=runs)), "CMD.EXE-0BD30981.pf", "prefetch", "prefetch")
            if isinstance(f, RawRecord)]
    times = [(t.ts_field, t.time_kind, t.ts_us, t.tz_basis, t.tz_conf) for t in sent[0].norm.times]
    assert times == [("last_runs.0", "executed", 1_795_000_000_123_456, "utc_by_format", "exact"),
                     ("last_runs.1", "executed", 1_794_000_000_000_000, "utc_by_format", "exact")]
    assert sent[0].norm.columns["process_name"] == "CMD.EXE"
    sent = [f for f in served(lb.lnk(times=(T, 0, T)), "x.lnk", "lnk", "lnk") if isinstance(f, RawRecord)]
    assert [(t.ts_field, t.time_kind) for t in sent[0].norm.times] == [("target_created", "created"),
                                                                       ("target_modified", "modified")]


@pytest.fixture
def conn(tmp_path):
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    (tmp_path / "ev").mkdir()
    with closing(connect.open_evidence(case, "engine")) as opened:
        opened.root = roots.register_root(opened, case, tmp_path / "ev", "kape", source_class="collection",
                                          approval_uid="apr_1")
        yield opened


def sealed(conn, data: bytes, name: str, along: dict | None = None) -> writer.StreamWriter:
    lineage = ids.canonical_lineage(conn.root.label, name)
    stream_id = discover.record(conn, conn.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    opened = writer.open_stream(conn, stream_id, src(data), parser="registry", parser_version="1",
                                fidelity="structured", artifact="registry")
    out = writer.StreamWriter(conn, opened)
    sent = served(data, name, "registry", "registry", along)
    for item in sent:
        if isinstance(item, (RawRecord, ParseIssue)):
            out.add(item)
    out.seal(sent[-1])
    return out


def hosts(conn) -> list[tuple]:
    return conn.execute("SELECT name, tz_name, tz_basis FROM hosts WHERE host_id <> 0 ORDER BY name").fetchall()


def warnings_of(conn) -> list[tuple]:
    return conn.execute("SELECT kind, severity, reason, count FROM ingest_warnings ORDER BY reason").fetchall()


def test_a_system_hive_gives_its_host_the_zone_it_names(conn):
    sealed(conn, rb.hive(system_tree()), "SYSTEM")
    assert hosts(conn) == [("win-lab01", "Asia/Seoul", "host_config")]
    (evidence,) = conn.execute("SELECT tz_evidence FROM hosts WHERE name = 'win-lab01'").fetchone()
    assert "SYSTEM" in evidence and "TimeZoneInformation" in evidence and "Korea Standard Time" in evidence
    (count,) = conn.execute("SELECT count(*) FROM events WHERE event_type = 'host_time_zone'").fetchone()
    assert count == 1


def test_a_second_zone_from_the_evidence_does_not_replace_the_first(conn):
    sealed(conn, rb.hive(system_tree()), "a/SYSTEM")
    sealed(conn, rb.hive(system_tree("Tokyo Standard Time")), "b/SYSTEM")
    assert hosts(conn) == [("win-lab01", "Asia/Seoul", "host_config")]
    assert ("timelining", "degraded", "time_zone_conflict", 1) in warnings_of(conn)


def test_a_zone_a_human_gave_stays(conn):
    with connect.immediate(conn):
        conn.execute("INSERT INTO hosts (name, tz_name, tz_basis) VALUES ('win-lab01', 'Europe/Berlin', 'user_override')")
    sealed(conn, rb.hive(system_tree()), "SYSTEM")
    assert hosts(conn) == [("win-lab01", "Europe/Berlin", "user_override")]


def test_a_zone_nobody_knows_is_said_and_not_given(conn):
    sealed(conn, rb.hive(system_tree("Mars Standard Time")), "SYSTEM")
    assert hosts(conn) == [("win-lab01", None, None)]
    assert ("timelining", "info", "unknown_time_zone", 1) in warnings_of(conn)


def test_a_stream_that_fails_names_no_zone(conn, monkeypatch):
    data = rb.hive(system_tree())
    lineage = ids.canonical_lineage(conn.root.label, "SYSTEM")
    stream_id = discover.record(conn, conn.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    opened = writer.open_stream(conn, stream_id, src(data), parser="registry", parser_version="1",
                                fidelity="structured", artifact="registry")
    out = writer.StreamWriter(conn, opened)
    for item in served(data, "SYSTEM", "registry", "registry"):
        if isinstance(item, (RawRecord, ParseIssue)):
            out.add(item)
    writer.abandon(conn, stream_id, "failed", "worker_died")
    assert conn.execute("SELECT tz_name FROM hosts WHERE tz_name IS NOT NULL").fetchall() == []


def test_a_collection_with_hives_logs_prefetch_and_shortcuts_is_ingested(tmp_path):
    from test_core_engine import ingest, query
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    config = tmp_path / "ev" / "C" / "Windows" / "System32" / "config"
    config.mkdir(parents=True)
    hive, log = logged_pair()
    (config / "SYSTEM").write_bytes(hive)
    (config / "SYSTEM.LOG1").write_bytes(log)
    prefetch = tmp_path / "ev" / "C" / "Windows" / "Prefetch"
    prefetch.mkdir()
    (prefetch / "CMD.EXE-0BD30981.pf").write_bytes(pb.mam(pb.scca(30, runs=[T])))
    (tmp_path / "ev" / "cmd.lnk").write_bytes(lb.lnk(times=(T, 0, 0)))
    assert ingest(case, tmp_path / "ev").state == "finished"
    rows = query(case, "SELECT lineage, parser, artifact_guess, state FROM streams ORDER BY lineage")
    assert rows == [("root:kape/C/Windows/Prefetch/CMD.EXE-0BD30981.pf", "prefetch", "prefetch", "completed"),
                    ("root:kape/C/Windows/System32/config/SYSTEM", "registry", "registry", "completed"),
                    ("root:kape/C/Windows/System32/config/SYSTEM.LOG1", "registry", "registry", "completed"),
                    ("root:kape/cmd.lnk", "lnk", "lnk", "completed")]
    assert query(case, "SELECT name, tz_name, tz_basis FROM hosts WHERE host_id <> 0") == [
        ("win-lab01", "Asia/Tokyo", "host_config")]
    reasons = {r for (r,) in query(case, "SELECT reason FROM ingest_warnings")}
    assert {"transaction_logs_applied", "transaction_log"} <= reasons
    assert query(case, "SELECT count(*) FROM events WHERE artifact = 'prefetch'") == [(1,)]
    assert query(case, "SELECT count(*) FROM events WHERE artifact = 'lnk'") == [(1,)]
