"""$MFT and $UsnJrnl:$J: the parsers, and the rows the writer makes of them
(docs/spec/05_DESIGN_SPEC.md 6.1, 7.2 "파일시스템")."""
import hashlib
import io
import json
import struct
from contextlib import closing

import pytest

from casestrata.core import connect, frames, ids, normalize, worker
from casestrata.core.accessor import discover, roots
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.frames import Request
from casestrata.core.ingest import fsrows, writer
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, registry
from casestrata.core.parsers.mft import MftParser
from casestrata.core.parsers.usn import UsnParser
from casestrata.core.store import casedir
from mft_build import (RECORD, USN_CLOSE, USN_DATA_EXTEND, USN_FILE_CREATE, USN_FILE_DELETE, entry, filetime,
                       usn_v2, usn_v3, volume)

T1 = filetime(1_795_000_000) + 1_234_567  # 2026-11-18 11:06:40.1234567 UTC
T0 = filetime(1_700_000_000)          # 2023-11-14 22:13:20 UTC, a whole second
US1 = 1_795_000_000_123_456           # T1 in microseconds (100 ns cut off)


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def parsed(parser, data: bytes, name: str = "$MFT") -> list:
    return list(parser.parse(src(data), ParseContext(f"root:kape/C/{name}", name)))


def records(found: list) -> list[RawRecord]:
    return [item for item in found if isinstance(item, RawRecord)]


def issues(found: list) -> list[tuple]:
    return [(i.reason, i.severity, i.lost) for i in found if isinstance(i, ParseIssue)]


# --- $MFT -------------------------------------------------------------------------------------------

def sample_mft() -> bytes:
    return volume({
        64: entry(64, "Users", 5, is_dir=True, sequence=2),
        65: entry(65, "payload.dll", 64, parent_seq=2, si=(T0, T0, T0, T0), fn=(T1, T1, T1, T1), size=1234,
                  names=[("PAYLOA~1.DLL", 64, 2, 2), ("link.dll", 5, 5, 1)]),
        66: entry(66, "gone.txt", 5, in_use=False, sequence=3),
    })


def test_each_name_of_a_file_is_a_record_and_the_8dot3_name_rides_along():
    found = records(parsed(MftParser(), sample_mft()))
    by_ref = {r.record_ref: r.fields for r in found}
    assert list(by_ref) == ["mft:0-1", "mft:5-5", "mft:64-2", "mft:65-1", "mft:65-1/1", "mft:66-3"]
    first, second = by_ref["mft:65-1"], by_ref["mft:65-1/1"]
    assert (first["name"], first["path"], first["short_name"], first["parent_entry"], first["parent_sequence"]) == \
        ("payload.dll", "Users\\payload.dll", "PAYLOA~1.DLL", 64, 2)
    assert (second["name"], second["path"], second["short_name"], second["parent_entry"]) == \
        ("link.dll", "link.dll", None, 5)
    assert first["si"] == [T0] * 4 and first["fn"] == [T1] * 4  # FILETIMEs as they are, 100 ns steps kept
    assert (first["size"], first["in_use"], first["is_dir"], first["hard_links"]) == (1234, True, False, 3)
    assert by_ref["mft:64-2"]["is_dir"] is True and by_ref["mft:64-2"]["size"] is None
    assert by_ref["mft:66-3"]["in_use"] is False
    assert all(r.raw == b"" for r in found)  # an MFT record is read again from the source, not copied


def test_a_second_name_in_a_folder_that_was_reused_has_no_path():
    data = volume({64: entry(64, "Old", 5, is_dir=True, sequence=7),
                   65: entry(65, "a.txt", 5, names=[("b.txt", 64, 2, 1)])})
    by_ref = {r.record_ref: r.fields for r in records(parsed(MftParser(), data))}
    assert by_ref["mft:65-1/1"]["path"] is None  # its folder is entry 64 sequence 2; 64 is sequence 7 now


def test_a_torn_record_is_read_and_said():
    data = bytearray(sample_mft())
    at = 66 * RECORD + 510
    data[at:at + 2] = b"\x99\x99"  # the end of the first sector no longer carries the update sequence
    found = parsed(MftParser(), bytes(data))
    assert ("bad_fixup", "degraded", 0) in issues(found)
    assert "mft:66-3" in {r.record_ref for r in records(found)}


def test_a_record_the_wheel_cannot_read_is_one_lost():
    data = bytearray(sample_mft())
    data[66 * RECORD:66 * RECORD + 4] = b"XXXX"  # no FILE signature
    found = parsed(MftParser(), bytes(data))
    assert issues(found) == [("record_unreadable", "degraded", 1)]
    assert "mft:66-3" not in {r.record_ref for r in records(found)}


def test_an_attribute_the_wheel_cannot_read_leaves_the_rest_of_the_record():
    data = bytearray(sample_mft())
    at = 66 * RECORD
    data[at + 20:at + 22] = struct.pack("<H", 0x3F0)  # the first attribute past the end of the record
    found = parsed(MftParser(), bytes(data))
    assert issues(found) == [("attribute_unreadable", "degraded", 0)]
    fields = {r.record_ref: r.fields for r in records(found)}["mft:66-3"]
    assert (fields["name"], fields["si"], fields["fn"], fields["in_use"]) == ("", None, None, False)


def test_the_mft_parser_knows_its_records_by_their_start():
    assert MftParser().sniff(sample_mft()[:4096], "anything") == 0.95
    assert MftParser().sniff(b"FILE" + b"\x00" * 60, "$MFT") == 0.0  # FILE, but not where its fixups would be
    assert registry.choose(sample_mft()[:4096], "$MFT").parser.name == "mft"


# --- $UsnJrnl:$J -----------------------------------------------------------------------------------

def page(*records: bytes) -> bytes:
    data = b"".join(records)
    return data + b"\x00" * (-len(data) % 4096)


def sample_j() -> bytes:
    sparse = b"\x00" * 8192  # what a copy of a sparse $J starts with
    first = usn_v2(8192, 65, 1, 64, 2, T1, USN_FILE_CREATE, "payload.dll")
    second = usn_v2(8192 + len(first), 65, 1, 64, 2, T1 + 10, USN_DATA_EXTEND | USN_CLOSE, "payload.dll")
    third = usn_v3(12288, 70, 4, 5, 5, T0, USN_FILE_DELETE | USN_CLOSE, "gone.txt")
    return sparse + page(first, second) + page(third)


def test_usn_records_of_both_versions_are_read_and_zeroes_skipped():
    found = parsed(UsnParser(), sample_j(), "$J")
    assert issues(found) == []
    got = [(r.record_ref, r.fields["usn"], r.fields["entry"], r.fields["sequence"], r.fields["parent_entry"],
            r.fields["name"], r.fields["reason"], r.fields["major"]) for r in records(found)]
    assert got == [("usn:8192", 8192, 65, 1, 64, "payload.dll", USN_FILE_CREATE, 2),
                   ("usn:8280", 8280, 65, 1, 64, "payload.dll", USN_DATA_EXTEND | USN_CLOSE, 2),
                   ("usn:12288", 12288, 70, 4, 5, "gone.txt", USN_FILE_DELETE | USN_CLOSE, 3)]
    assert records(found)[0].fields["ts"] == T1
    assert records(found)[0].raw == usn_v2(8192, 65, 1, 64, 2, T1, USN_FILE_CREATE, "payload.dll")


def test_damage_in_the_journal_is_counted_once_per_place():
    good = usn_v2(0, 65, 1, 64, 2, T1, USN_FILE_CREATE, "a")
    garbage = b"\xff" * 64
    again = usn_v2(0, 66, 1, 64, 2, T1, USN_FILE_CREATE, "b")  # a USN not above the last one
    later = usn_v2(4096, 67, 1, 64, 2, T1, USN_FILE_CREATE, "c")
    cut = usn_v2(8192, 68, 1, 64, 2, T1, USN_FILE_CREATE, "d")[:40]
    data = page(good, garbage, again) + page(later) + cut
    found = parsed(UsnParser(), data, "$J")
    assert issues(found) == [("bad_record", "degraded", 1), ("usn_out_of_order", "degraded", 1),
                             ("truncated_record", "degraded", 1)]
    assert [r.fields["name"] for r in records(found)] == ["a", "c"]


def test_a_journal_is_known_by_its_name():
    assert UsnParser().sniff(b"\x00" * 4096, "$J") == 0.9
    assert UsnParser().sniff(sample_j()[8192:8192 + 4096], "$UsnJrnl%3A$J") == 0.9
    assert UsnParser().sniff(b"\x00" * 4096, "J") == 0.0
    assert UsnParser().sniff(b"hello world\n" * 300, "$J") == 0.0
    assert registry.choose(b"\x00" * 4096, "$J").parser.name == "usn"


# --- the worker sends them without normalizing -------------------------------------------------------

def test_a_normalizing_worker_leaves_file_system_records_as_they_are():
    data = sample_mft()
    rules = normalize.default().norm_hash.hex()
    out = io.BytesIO()
    worker.serve(Request("mft", "root:kape/C/$MFT", hashlib.sha256(data).digest(), len(data), None,
                         artifact="mft", norm_hash=rules), src(data), out)
    found = list(frames.read(io.BytesIO(out.getvalue())))
    sent = [f for f in found if isinstance(f, RawRecord)]
    assert len(sent) == 6 and all(type(f) is RawRecord for f in sent)


# --- the rows ----------------------------------------------------------------------------------------

@pytest.fixture
def conn(tmp_path):
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    (tmp_path / "ev").mkdir()
    with closing(connect.open_evidence(case, "engine")) as opened:
        opened.root = roots.register_root(opened, case, tmp_path / "ev", "kape", source_class="collection",
                                          approval_uid="apr_1")
        yield opened


def stream(conn, data: bytes, name: str, artifact: str) -> writer.StreamWriter:
    lineage = ids.canonical_lineage(conn.root.label, name)
    stream_id = discover.record(conn, conn.root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
    opened = writer.open_stream(conn, stream_id, src(data), parser=artifact, parser_version="1",
                                fidelity="structured", artifact=artifact)
    return writer.StreamWriter(conn, opened)


def fed(conn, data: bytes, name: str, parser) -> tuple[writer.StreamWriter, str]:
    out = stream(conn, data, name, parser.name)
    found = list(parser.parse(src(data), ParseContext("x", name)))
    for item in found:
        out.add(item)
    kept = records(found)
    state = out.seal(frames.End(len(kept), sum(i.lost for i in found if isinstance(i, ParseIssue))))
    return out, state


def test_an_mft_stream_becomes_file_rows_with_the_timestomp_marks(conn):
    out, state = fed(conn, sample_mft(), "C/$MFT", MftParser())
    assert state == "completed"
    assert conn.execute("SELECT kind, volume, scope, tz_basis FROM fs_sources").fetchall() == \
        [("mft", "C", "live", "utc_by_format")]
    row = conn.execute("SELECT name, path, in_use, is_dir, size, si_created_us, fn_created_us, fn_accessed_us, "
                       "si_lt_fn, usec_zero, attrs FROM fs_rows WHERE entry = 65 AND ordinal = 0").fetchone()
    assert row[:10] == ("payload.dll", "Users\\payload.dll", 1, 0, 1234, 1_700_000_000_000_000, US1, US1, 1, 1)
    assert json.loads(row[10]) == {"hard_links": 3, "namespace": "Win32", "short_name": "PAYLOA~1.DLL",
                                   "si_flags": 0x20}
    assert conn.execute("SELECT count(*), sum(si_lt_fn) FROM fs_rows").fetchone() == (6, 2)  # both names of 65
    uid = conn.execute("SELECT fs_uid FROM fs_rows WHERE entry = 65 AND ordinal = 1").fetchone()[0]
    stream_uid = conn.execute("SELECT stream_uid FROM streams").fetchone()[0]
    assert uid == ids.fs_uid(stream_uid, 65, 1, 1)
    assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM records_raw").fetchone()[0] == 0
    assert conn.execute("SELECT state, sealed, records_ok, events_emitted FROM streams").fetchone() == \
        ("completed", 1, 6, 0)


def test_a_usn_stream_becomes_journal_rows_and_its_unit_spans_them(conn):
    out, state = fed(conn, sample_j(), "C/$Extend/$J", UsnParser())
    assert conn.execute("SELECT kind, volume FROM fs_sources").fetchall() == [("usn", "C")]
    assert conn.execute("SELECT usn, ts_us, entry, sequence, parent_entry, name, reason_mask, attr_mask FROM usn_rows "
                        "ORDER BY usn").fetchall()[0] == (8192, US1, 65, 1, 64, "payload.dll", USN_FILE_CREATE, 0x20)
    assert conn.execute("SELECT records, first_us, last_us FROM unit_streams").fetchone() == \
        (3, 1_700_000_000_000_000, US1 + 1)


def test_a_journal_record_without_a_readable_time_is_said_and_not_written(conn):
    data = page(usn_v2(0, 65, 1, 5, 5, 0, USN_FILE_CREATE, "a"), usn_v2(80, 66, 1, 5, 5, T1, USN_FILE_CREATE, "b"))
    fed(conn, data, "C/$Extend/$J", UsnParser())
    assert conn.execute("SELECT name FROM usn_rows").fetchall() == [("b",)]
    assert conn.execute("SELECT kind, severity, reason, count FROM ingest_warnings").fetchall() == \
        [("timelining", "degraded", "bad_time:ts", 1)]


def mft_fields(**changes) -> dict:
    fields = {"entry": 70, "sequence": 1, "ordinal": 0, "parent_entry": 5, "parent_sequence": 5, "name": "x",
              "path": "x", "in_use": True, "is_dir": False, "size": 1, "si": [T1] * 4, "fn": None}
    fields.update(changes)
    return fields


@pytest.mark.parametrize("changes", [{"entry": -1}, {"entry": True}, {"sequence": 1 << 16}, {"name": None},
                                     {"in_use": 1}, {"si": [T1] * 3}, {"si": ["2026-11-18"] * 4}, {"size": "1"},
                                     {"short_name": 5}])
def test_a_record_that_cannot_be_a_file_row_is_refused(conn, changes):
    out = stream(conn, b"m", "C/$MFT", "mft")
    with pytest.raises(writer.Rejected) as caught:
        out.add(RawRecord("mft:70-1", mft_fields(**changes), b""))
    assert caught.value.reason == writer.NOT_FS_ROW


def test_two_records_at_one_place_or_a_normalized_one_are_refused(conn):
    out = stream(conn, b"m", "C/$MFT", "mft")
    out.add(RawRecord("mft:70-1", mft_fields(), b""))
    out.add(RawRecord("mft:70-1", mft_fields(), b""))
    with pytest.raises(writer.Rejected) as caught:
        out.seal(frames.End(2, 0))
    assert caught.value.reason == writer.DUPLICATE
    norm = frames.Norm("mft", None, "", "file", {}, {}, None, (), ())
    with pytest.raises(writer.Rejected) as caught:
        stream(conn, b"n", "D/$MFT", "mft").add(frames.Record("mft:1-1", mft_fields(), b"", norm))
    assert caught.value.reason == writer.NOT_NORMAL


def test_a_stream_that_is_given_up_takes_its_file_rows_with_it(conn, monkeypatch):
    monkeypatch.setattr(writer, "BATCH", 2)
    out = stream(conn, b"m", "C/$MFT", "mft")
    for n in range(5):
        out.add(RawRecord(f"mft:{70 + n}-1", mft_fields(entry=70 + n), b""))
    assert conn.execute("SELECT count(*) FROM fs_rows").fetchone()[0] == 4
    stream_id = conn.execute("SELECT stream_id FROM streams").fetchone()[0]
    writer.abandon(conn, stream_id, "failed", "worker_died")
    assert conn.execute("SELECT count(*) FROM fs_rows").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM fs_sources").fetchone()[0] == 0


def test_a_collection_with_an_mft_and_a_journal_is_ingested_into_file_rows(tmp_path):
    from test_core_engine import ingest, query
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    (tmp_path / "ev" / "C" / "$Extend").mkdir(parents=True)
    (tmp_path / "ev" / "C" / "$MFT").write_bytes(sample_mft())
    (tmp_path / "ev" / "C" / "$Extend" / "$J").write_bytes(sample_j())
    assert ingest(case, tmp_path / "ev").state == "finished"
    assert query(case, "SELECT lineage, parser, artifact_guess, state, records_ok, events_emitted FROM streams "
                       "ORDER BY lineage") == [("root:kape/C/$Extend/$J", "usn", "usn", "completed", 3, 0),
                                               ("root:kape/C/$MFT", "mft", "mft", "completed", 6, 0)]
    assert query(case, "SELECT kind, volume FROM fs_sources ORDER BY kind") == [("mft", "C"), ("usn", "C")]
    assert query(case, "SELECT count(*) FROM fs_rows")[0][0] == 6
    assert query(case, "SELECT count(*) FROM usn_rows")[0][0] == 3


def test_the_volume_is_the_drive_letter_folder():
    assert fsrows.volume("root:kape/C/$MFT") == "C"
    assert fsrows.volume("root:kape/d/$Extend/$J") == "D"
    assert fsrows.volume("root:kape/files/$MFT") is None
    assert fsrows.volume("root:kape/$MFT") is None
