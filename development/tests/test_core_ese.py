"""The ESE reader and the databases read with it (design spec 6.1.1, F8; decision 17): SRUM's network
and application usage with its id map, the UAL's clients, Windows Search's indexed items; pages of 4
and 32 KiB, branch pages, fixed, variable and tagged columns, long values, 7-bit and Xpress
compression; damage is counted, not a crash.

The databases here are written by ``ese_build.py`` from the same description the reader follows; a
real SRUDB.dat is still to be read (docs/design/PHASE_F_PLAN.md F8)."""
import hashlib
import struct
from datetime import datetime, timezone

import pytest

from casestrata.core import normalize
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, registry, xpress
from casestrata.core.parsers.ese import Database, EseError, seven_bit, uncompress
from casestrata.core.parsers.ese_artifacts import EseParser, sid
from ese_build import Builder, Col

NORM = normalize.default()
T = datetime(2022, 10, 22, 10, 0, tzinfo=timezone.utc)
NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
APPS = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
SID = bytes([1, 5, 0, 0, 0, 0, 0, 5]) + struct.pack("<5I", 21, 1, 2, 3, 1001)


def parsed(data: bytes, lineage: str):
    name = lineage.rsplit("/", 1)[-1]
    src = SpooledSource(hashlib.sha256(data).digest(), len(data), data)
    return list(EseParser().parse(src, ParseContext(lineage, name, {})))


def records(found):
    return [r for r in found if isinstance(r, RawRecord)]


def srum(page_size=4096, branch=False):
    db = Builder(page_size)
    db.table("SruDbIdMapTable", [Col(1, "IdType", 2), Col(2, "IdIndex", 4), Col(256, "IdBlob", 11)], [
        {"IdType": 0, "IdIndex": 10, "IdBlob": "\\Device\\HarddiskVolume3\\Users\\bob\\x\\rclone.exe".encode("utf-16-le")},
        {"IdType": 3, "IdIndex": 11, "IdBlob": SID}])
    db.table(NETWORK, [Col(1, "AutoIncId", 4), Col(2, "TimeStamp", 8), Col(3, "AppId", 4), Col(4, "UserId", 4),
                       Col(5, "InterfaceLuid", 15), Col(6, "L2ProfileId", 4), Col(7, "BytesSent", 15), Col(8, "BytesRecvd", 15)],
             [{"AutoIncId": i, "TimeStamp": T, "AppId": 10, "UserId": 11, "InterfaceLuid": 1, "L2ProfileId": 0,
               "BytesSent": 5_000_000_000 + i, "BytesRecvd": 1000} for i in range(6)], branch=branch)
    db.table(APPS, [Col(1, "TimeStamp", 8), Col(2, "AppId", 4), Col(3, "UserId", 4), Col(4, "ForegroundCycleTime", 15)],
             [{"TimeStamp": T, "AppId": 10, "UserId": 11, "ForegroundCycleTime": 123456}])
    db.table("{5C8CF1C7-7257-4F13-B223-970EF5939312}", [Col(1, "TimeStamp", 8)], [{"TimeStamp": T}])
    return db.build()


@pytest.mark.parametrize(("page_size", "branch"), [(4096, False), (4096, True), (32768, False), (32768, True)])
def test_srum_network_usage_names_its_application_and_user(page_size, branch):
    data = srum(page_size, branch)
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
    assert ("table_not_read", 0) in [(i.reason, i.lost) for i in found if isinstance(i, ParseIssue)]


def test_the_ual_says_which_user_from_which_address_reached_a_role():
    db = Builder()
    db.table("ROLE_IDS", [Col(1, "RoleGuid", 16), Col(128, "RoleName", 10, codepage=1200)],
             [{"RoleGuid": "10a9226f-50ee-49d8-a393-9a501d47ce04", "RoleName": "File Server"}])
    db.table("CLIENTS", [Col(1, "RoleGuid", 16), Col(2, "TotalAccesses", 4), Col(3, "InsertDate", 8), Col(4, "LastAccess", 8),
                         Col(128, "Address", 9), Col(129, "AuthenticatedUserName", 10, codepage=1200)],
             [{"RoleGuid": "10a9226f-50ee-49d8-a393-9a501d47ce04", "TotalAccesses": 42, "InsertDate": T, "LastAccess": T,
               "Address": bytes([203, 0, 113, 9]), "AuthenticatedUserName": "corp\\bob"}])
    (client,) = records(parsed(db.build(), "root:k/C/Windows/System32/LogFiles/Sum/Current.mdb"))
    got = NORM.apply(client.fields, "ese")
    assert (got.event_type, got.columns["src_ip"], got.columns["target_account"], got.attrs["service_name"]) == (
        "server_access_recorded", "203.0.113.9", "corp\\bob", "File Server")
    assert {t.kind for t in got.times} == {"first_seen", "last_seen"}


def test_windows_search_items_with_long_and_compressed_values():
    db = Builder()
    path = "C:\\Users\\bob\\Documents\\" + "very long folder name\\" * 8 + "secret.docx"
    db.table("SystemIndex_PropertyStore", [
        Col(1, "WorkID", 4), Col(256, "4447-System_ItemPathDisplay", 12, codepage=1200, long=True),
        Col(257, "4459-System_ItemName", 12, compress=True), Col(258, "15F-System_DateModified", 9)],
        [{"WorkID": 1, "4447-System_ItemPathDisplay": path, "4459-System_ItemName": "secret.docx",
          "15F-System_DateModified": struct.pack("<Q", 133108704000000000)}])
    (item,) = records(parsed(db.build(), "root:k/C/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb"))
    assert item.fields["path"] == path and item.fields["name"] == "secret.docx"
    got = NORM.apply(item.fields, "ese")
    assert got.event_type == "file_indexed" and got.columns["file_path"] == path
    assert [(t.kind, t.raw[:10]) for t in got.times] == [("modified", "2022-10-22")]


def test_damage_is_counted_not_a_crash():
    data = bytearray(srum())
    at = 6 * 4096                                     # page 5: the first table's leaf
    data[at + 4096 - 4:at + 4096] = struct.pack("<HH", 4000, 4000)   # tag 0 now points past its page
    found = parsed(bytes(data), "root:k/C/Windows/System32/sru/SRUDB.dat")
    assert any(isinstance(i, ParseIssue) and i.reason.startswith("ese_") for i in found)
    assert [i.reason for i in parsed(b"not a database" * 100, "root:k/SRUDB.dat") if isinstance(i, ParseIssue)] == [
        "not_an_ese_database"]
    with pytest.raises(EseError):
        Database(b"\x00" * 1000)


def test_an_unknown_ese_database_is_said_and_its_tables_named():
    db = Builder()
    db.table("Things", [Col(1, "A", 4)], [{"A": 1}])
    found = parsed(db.build(), "root:k/other.edb")
    assert records(found) == [] and [i.reason for i in found] == ["ese_database_not_known"]


def test_compression_schemes():
    assert seven_bit(bytes([0xC1, 0x30]), unicode=False) == "Aa"     # 'A' 0x41 and 'a' 0x61, 7 bits each
    assert uncompress(bytes([1 << 3, 0xC1, 0x30])) == "Aa"
    flags = (1 << 28).to_bytes(4, "little")
    packed = bytes([3 << 3]) + struct.pack("<H", 9) + flags + b"abc" + (((3 - 1) << 3) | (6 - 3)).to_bytes(2, "little")
    assert uncompress(packed) == b"abcabcabc"
    with pytest.raises(EseError):
        uncompress(bytes([7 << 3, 0]))


def test_plain_xpress_long_lengths_and_damage():
    # 'ab' then a match of 2 back, 30 long: the length goes on in a nibble (15) then a byte (30 - 3 - 7 - 15 = 5)
    flags = (1 << 29).to_bytes(4, "little")
    match = (((2 - 1) << 3) | 7).to_bytes(2, "little") + bytes([0x0F, 5])
    assert xpress.decompress_plain(flags + b"ab" + match, 32) == b"ab" * 16
    with pytest.raises(xpress.XpressError):
        xpress.decompress_plain((1 << 31).to_bytes(4, "little") + ((9 << 3) | 0).to_bytes(2, "little"), 10)
    with pytest.raises(xpress.XpressError):
        xpress.decompress_plain(bytes(4) + b"abc", 5)


def test_a_binary_sid_reads_as_text():
    assert sid(SID) == "S-1-5-21-1-2-3-1001" and sid(b"\x02") is None
