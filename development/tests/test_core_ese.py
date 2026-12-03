"""The ESE databases of a Windows host (design spec 6.1.1, F8; decision record 005): SRUM's network and
application usage with its id map, the UAL's clients, Windows Search's indexed items.

The databases here are written by Windows' own engine (``esent_build.py``, ``esent.dll``), in the format
of the machine the tests run on: pages of 4, 8 and 32 KiB, fixed, variable and tagged columns, long
values of several chunks, the compression the engine chooses (7-bit, and LZ4 on Windows 11). Until
2026-12-01 they were written by a builder of this project's own, and the reader of this project's own
read those and not these. Elsewhere than on Windows the tests that need the engine are skipped.
"""
import hashlib
import struct
from datetime import datetime, timezone

import pytest

import esent_build as e
from casestrata.core import normalize
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, registry
from casestrata.core.parsers.ese import Database, EseError
from casestrata.core.parsers.ese_artifacts import EseParser, sid

NORM = normalize.default()
T = datetime(2022, 10, 22, 10, 0, tzinfo=timezone.utc)
NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
APPS = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
SID = bytes([1, 5, 0, 0, 0, 0, 0, 5]) + struct.pack("<5I", 21, 1, 2, 3, 1001)
ROLE = "10a9226f-50ee-49d8-a393-9a501d47ce04"
FILETIME = (133109064000000000).to_bytes(8, "little")      # 2022-10-22 10:00 UTC, as the UAL writes a time
LATER = (133109928000000000).to_bytes(8, "little")         # a day later
engine =pytest.mark.skipif(not e.AVAILABLE, reason="needs esent.dll (Windows)")


def parsed(data: bytes, lineage: str):
    name = lineage.rsplit("/", 1)[-1]
    src = SpooledSource(hashlib.sha256(data).digest(), len(data), data)
    return list(EseParser().parse(src, ParseContext(lineage, name, {})))


def records(found):
    return [r for r in found if isinstance(r, RawRecord)]


def issues(found):
    return [(i.reason, i.lost) for i in found if isinstance(i, ParseIssue)]


def srum(folder, page_size=4096, rows=6) -> bytes:
    path = e.make(folder / f"srudb{page_size}_{rows}.dat", {
        "SruDbIdMapTable": ([("IdType", e.UBYTE), ("IdIndex", e.LONG), ("IdBlob", e.LONG_BINARY)], [
            {"IdType": 0, "IdIndex": 10,
             "IdBlob": "\\Device\\HarddiskVolume3\\Users\\bob\\x\\rclone.exe".encode("utf-16-le")},
            {"IdType": 3, "IdIndex": 11, "IdBlob": SID}]),
        NETWORK: ([("AutoIncId", e.LONG), ("TimeStamp", e.DATETIME), ("AppId", e.LONG), ("UserId", e.LONG),
                   ("InterfaceLuid", e.LONGLONG), ("L2ProfileId", e.LONG), ("BytesSent", e.LONGLONG),
                   ("BytesRecvd", e.LONGLONG)],
                  [{"AutoIncId": i, "TimeStamp": T, "AppId": 10, "UserId": 11, "InterfaceLuid": 1, "L2ProfileId": 0,
                    "BytesSent": 5_000_000_000 + i, "BytesRecvd": 1000} for i in range(rows)]),
        APPS: ([("TimeStamp", e.DATETIME), ("AppId", e.LONG), ("UserId", e.LONG), ("ForegroundCycleTime", e.LONGLONG)],
               [{"TimeStamp": T, "AppId": 10, "UserId": 11, "ForegroundCycleTime": 123456}]),
        "{5C8CF1C7-7257-4F13-B223-970EF5939312}": ([("TimeStamp", e.DATETIME)], [{"TimeStamp": T}]),
    }, page_size=page_size)
    return path.read_bytes()


@engine
@pytest.mark.parametrize("page_size", [4096, 8192, 32768])
def test_srum_network_usage_names_its_application_and_user(tmp_path, page_size):
    data = srum(tmp_path, page_size)
    lineage = "root:k/C/Windows/System32/sru/SRUDB.dat"
    assert registry.choose(data[:4096], "SRUDB.dat", lineage=lineage).parser.name == "ese"
    found = parsed(data, lineage)
    rows = [r for r in records(found) if r.fields["code"] == "network_usage"]
    assert len(rows) == 6 and rows[0].fields["app"].endswith("rclone.exe") and rows[0].fields["user"] == "S-1-5-21-1-2-3-1001"
    got = NORM.apply(rows[5].fields, "ese")
    assert (got.event_type, NORM.evidence_of(got.event_type), got.columns["process_name"]) == (
        "network_usage", "network", "rclone.exe")
    assert got.attrs["bytes_out"] == 5_000_000_005 and got.times[0].raw.startswith("2022-10-22T10:00:00")
    (app,) = [r for r in records(found) if r.fields["code"] == "app_usage"]
    assert NORM.evidence_of(NORM.apply(app.fields, "ese").event_type) == "execution"
    assert ("table_not_read", 0) in issues(found)
    assert not [reason for reason, _ in issues(found) if reason.startswith("ese_")]      # nothing was lost


@engine
def test_the_ual_says_which_user_from_which_address_reached_a_role(tmp_path):
    path = e.make(tmp_path / "Current.mdb", {
        "ROLE_IDS": ([("RoleGuid", e.GUID), ("RoleName", e.TEXT)], [{"RoleGuid": ROLE, "RoleName": "File Server"}]),
        "CLIENTS": ([("RoleGuid", e.GUID), ("TotalAccesses", e.LONG), ("InsertDate", e.DATETIME),
                     ("LastAccess", e.DATETIME), ("Address", e.BINARY), ("AuthenticatedUserName", e.TEXT)],
                    [{"RoleGuid": ROLE, "TotalAccesses": 42, "InsertDate": FILETIME, "LastAccess": LATER,
                      "Address": bytes([203, 0, 113, 9]), "AuthenticatedUserName": "corp\\bob"}]),
        "DNS": ([("HostName", e.TEXT), ("Address", e.BINARY), ("LastSeen", e.DATETIME)],
                [{"HostName": "ws07.corp.example", "Address": bytes([10, 0, 0, 7]), "LastSeen": LATER}])})
    client, name = records(parsed(path.read_bytes(), "root:k/C/Windows/System32/LogFiles/Sum/Current.mdb"))
    got = NORM.apply(client.fields, "ese")
    assert (got.event_type, got.columns["src_ip"], got.columns["target_account"], got.attrs["service_name"]) == (
        "server_access_recorded", "203.0.113.9", "corp\\bob", "File Server")
    # The UAL keeps a FILETIME in its DateTime columns. Read as the OLE date the column type says,
    # every access would be of 1899-12-30, before the time of any case.
    assert {t.kind: t.raw for t in got.times} == {"first_seen": "2022-10-22T10:00:00+00:00",
                                                  "last_seen": "2022-10-23T10:00:00+00:00"}
    assert name.fields["last"] == "2022-10-23T10:00:00+00:00" and name.fields["ip"] == "10.0.0.7"


def test_a_date_column_is_read_as_what_fills_it_and_a_column_never_set_is_no_date():
    from casestrata.core.parsers import ese
    ole = struct.unpack("<q", struct.pack("<d", (T - datetime(1899, 12, 30, tzinfo=timezone.utc)).total_seconds() / 86400))[0]
    assert ese.date_time(ole) == "2022-10-22T10:00:00+00:00"                       # SRUM: an OLE date
    assert ese.date_time(133109064000000000) == "2022-10-22T10:00:00+00:00"        # the UAL: a FILETIME
    assert ese.date_time(0) is None and ese.date_time(-1) is None and ese.date_time(12345) is None
    assert ese.date_time(2 ** 63 - 1) is None                                      # no number at all as a double


@engine
@pytest.mark.parametrize("page_size", [4096, 32768])
def test_bytes_the_engine_packs_seven_to_eight_come_out_as_long_as_they_went_in(tmp_path, page_size):
    """A value of bytes below 0x80 in a compressed column is packed seven bits a byte. Where the last
    packed byte holds one bit of the value (a length of 7 more than a multiple of 8), the library
    unpacks a byte too many: a zero at the end, which a text hides and bytes do not."""
    lengths = [1, 6, 7, 8, 15, 119, 127, 135, 255, 1023]
    rows = [{"Id": n, "Bytes": bytes((n + i) % 0x80 for i in range(size)), "Text": "x" * size}
            for n, size in enumerate(lengths)]
    path = e.make(tmp_path / "packed.edb", {"T": (
        [("Id", e.LONG), ("Bytes", e.LONG_BINARY, e.TAGGED | e.COMPRESSED), ("Text", e.LONG_TEXT, e.TAGGED | e.COMPRESSED)],
        rows)}, page_size=page_size)
    db = Database(path.read_bytes())
    got = list(db.rows("T"))
    assert db.damage == []
    assert [(row["Bytes"], row["Text"]) for row in got] == [(row["Bytes"].hex(), row["Text"]) for row in rows]


@engine
def test_windows_search_items_with_long_and_compressed_values(tmp_path):
    item_path = "C:\\Users\\bob\\Documents\\" + "very long folder name\\" * 400 + "secret.docx"   # a long value
    path = e.make(tmp_path / "Windows.edb", {"SystemIndex_PropertyStore": (
        [("WorkID", e.LONG), ("4447-System_ItemPathDisplay", e.LONG_TEXT, e.TAGGED),
         ("4459-System_ItemName", e.LONG_TEXT, e.TAGGED | e.COMPRESSED), ("15F-System_DateModified", e.BINARY, e.TAGGED)],
        [{"WorkID": 1, "4447-System_ItemPathDisplay": item_path, "4459-System_ItemName": "secret.docx",
          "15F-System_DateModified": struct.pack("<Q", 133108704000000000)}])})
    (item,) = records(parsed(path.read_bytes(), "root:k/C/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb"))
    assert item.fields["path"] == item_path and item.fields["name"] == "secret.docx"
    got = NORM.apply(item.fields, "ese")
    assert got.event_type == "file_indexed" and got.columns["file_path"] == item_path
    assert [(t.kind, t.raw[:10]) for t in got.times] == [("modified", "2022-10-22")]


@engine
@pytest.mark.parametrize("page_size", [4096, 8192, 32768])
def test_what_windows_writes_is_read_as_it_was_written(tmp_path, page_size):
    """The values the reader of this project's own did not read: a text long enough to be kept in
    several chunks, bytes whose chunks begin like a compression scheme, a text the engine compressed
    (LZ4 on Windows 11, which the library gives back as noise without the mending in ``ese._mend``)."""
    text = "/Users/kim/Documents/" + "very long folder name/" * 400 + "secret.docx"
    blob = bytes(range(256)) * 60                       # 15 KiB: chunks that begin with every byte there is
    rows = [{"Id": n, "Kind": 3, "When": T, "Big": 5_000_000_000 + n, "Role": ROLE, "Flag": 1,
             "Name": f"report{n}.docx", "Addr": bytes([203, 0, 113, 9]), "Path": text + str(n), "Blob": blob[n:] + blob[:n],
             "Packed": "compressible " * 200 + str(n), "Small": "secret.docx"} for n in range(6)]
    path = e.make(tmp_path / "real.edb", {"T": (
        [("Id", e.LONG), ("Kind", e.UBYTE), ("When", e.DATETIME), ("Big", e.LONGLONG), ("Role", e.GUID), ("Flag", e.BIT),
         ("Name", e.TEXT), ("Addr", e.BINARY), ("Path", e.LONG_TEXT), ("Blob", e.LONG_BINARY),
         ("Packed", e.LONG_TEXT, e.TAGGED | e.COMPRESSED), ("Small", e.LONG_TEXT, e.COMPRESSED)], rows)}, page_size=page_size)
    db = Database(path.read_bytes())
    got = list(db.rows("T"))
    assert db.damage == [] and len(got) == 6
    for n, row in enumerate(got):
        assert row == {"Id": n, "Kind": 3, "When": "2022-10-22T10:00:00+00:00", "Big": 5_000_000_000 + n, "Role": ROLE,
                       "Flag": True, "Name": f"report{n}.docx", "Addr": "cb007109", "Path": text + str(n),
                       "Blob": (blob[n:] + blob[:n]).hex(), "Packed": "compressible " * 200 + str(n), "Small": "secret.docx"}


@engine
def test_a_value_that_is_null_is_absent_and_many_rows_are_all_read(tmp_path):
    rows = [{"Id": n, "Name": f"n{n}"} if n % 2 else {"Id": n} for n in range(5000)]
    path = e.make(tmp_path / "many.edb", {"T": ([("Id", e.LONG), ("Name", e.TEXT)], rows)}, page_size=4096)
    got = list(Database(path.read_bytes()).rows("T"))
    assert len(got) == 5000 and got[0] == {"Id": 0} and got[4999] == {"Id": 4999, "Name": "n4999"}


@engine
def test_damage_is_counted_not_a_crash(tmp_path):
    data = bytearray(srum(tmp_path, 4096, rows=3000))
    at = bytes(data).index(struct.pack("<q", 5_000_000_000 + 1500))       # a record in the middle of the table
    page = at // 4096 * 4096
    data[page + 40:page + 4096] = bytes([0x5A]) * (4096 - 40)             # its page, all but the header, is noise
    found = parsed(bytes(data), "root:k/C/Windows/System32/sru/SRUDB.dat")
    lost = [(reason, n) for reason, n in issues(found) if reason.startswith("ese_")]
    assert lost and all(n >= 1 for _, n in lost)                         # said, and the stream is partial for it
    assert len([r for r in records(found) if r.fields["code"] == "network_usage"]) < 3000


def test_what_is_no_database_is_said():
    assert [i.reason for i in parsed(b"not a database" * 100, "root:k/SRUDB.dat") if isinstance(i, ParseIssue)] == [
        "not_an_ese_database"]
    with pytest.raises(EseError):
        Database(b"\x00" * 1000)
    header = bytearray(8192)
    struct.pack_into("<I", header, 4, 0x89ABCDEF)                         # the signature, and nothing a catalog is
    with pytest.raises(EseError):
        Database(bytes(header))


@engine
def test_an_unknown_ese_database_is_said_and_its_tables_named(tmp_path):
    path = e.make(tmp_path / "other.edb", {"Things": ([("A", e.LONG)], [{"A": 1}])})
    found = parsed(path.read_bytes(), "root:k/other.edb")
    assert records(found) == [] and [i.reason for i in found] == ["ese_database_not_known"]
    assert "Things" in found[0].sample


def test_a_compression_scheme_that_is_none_of_eses_is_an_error_not_a_value():
    """The library gives bytes of a scheme it does not know back as they are. Mended, such a value is
    an error, so that it is counted as not read instead of being passed off as the value."""
    from dissect.esedb import compression

    from casestrata.core.parsers import ese

    ese._mend()
    with pytest.raises(ValueError):
        compression.decompress(bytes([9 << 3, 1, 2, 3]))
    # 7-bit: 'A' and 'a' are fourteen bits, six of them in the last byte, which the first byte says (5: one less)
    assert compression.decompress(bytes([1 << 3 | 5, 0xC1, 0x30])) == b"Aa"


def test_a_binary_sid_reads_as_text():
    assert sid(SID) == "S-1-5-21-1-2-3-1001" and sid(b"\x02") is None
