"""The first alpha test with a real case (2026-12-01), the CSV Sysinternals' tools write: Autoruns
saves its table in UTF-16 with a byte order mark. The CSV parser looked for a header in the bytes as
UTF-8, found none, and the file went to the text parser: 903 lines of text, no column by its name.

The header of a CSV is read in the encoding the file is in. Its rows then are records with the
header's names, which is all the CSV parser gives (nothing is normalized from them).
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from casestrata.core.accessor.source import SpooledSource
from casestrata.core.parsers import ParseContext, RawRecord, registry
from casestrata.core.parsers.csvfile import CsvParser, header_of

HEADER = "Time,Entry Location,Entry,Enabled,Category,Profile,Description,Signer,Company,Image Path,Version,Launch String"
ROWS = [
    # a row for the place looked at, one field short of the header: as Autoruns writes it before the entries
    '9/17/2020 10:56 AM,HKLM\\System\\CurrentControlSet\\Services,,,"Services",System-wide,,,,,',
    '9/18/2020 7:23 PM,"HKLM\\System\\CurrentControlSet\\Services",coreupdater,enabled,Services,System-wide,'
    '"coreupdater: Core, update",(Not verified),,c:\\windows\\system32\\coreupdater.exe,,'
    '"C:\\Windows\\System32\\coreupdater.exe"',
    '9/17/2020 5:00 PM,"HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",OneDrive,enabled,Logon,'
    'C137\\Administrator,Microsoft OneDrive,(Verified) Microsoft Corporation,Microsoft Corporation,'
    'c:\\users\\administrator\\appdata\\local\\microsoft\\onedrive\\onedrive.exe,20.143.716.3,'
    '"""C:\\Users\\Administrator\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe"" /background"',
]
TEXT = "\r\n".join([HEADER, *ROWS]) + "\r\n"
REAL = Path("C:/dev/cases/case001-szechuan/work/evidence/dc01/autoruns/autorunsc-citadel-dc01.csv")


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data=data)


def records(data: bytes) -> list[RawRecord]:
    ctx = ParseContext("root:kape/autorunsc.csv", "autorunsc.csv")
    return [found for found in CsvParser().parse(src(data), ctx) if isinstance(found, RawRecord)]


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be", "utf-8-sig", "utf-8"])
def test_the_header_is_read_in_the_encoding_of_the_file(encoding):
    """``utf-16`` is with its mark, as Autoruns writes it; the two after it are without one."""
    data = TEXT.encode(encoding)
    names, delimiter = header_of(data[:4096])
    assert names == HEADER.split(",") and delimiter == ","
    assert registry.choose(data[:4096], "autorunsc-citadel-dc01.csv").parser.name == "csv"


def test_its_rows_are_records_with_the_names_of_the_header():
    place, first, second = records(TEXT.encode("utf-16"))
    assert place.fields["Entry Location"] == "HKLM\\System\\CurrentControlSet\\Services" and place.fields["Entry"] == ""
    assert place.fields["Launch String"] is None                        # the field it is short of
    assert list(first.fields) == HEADER.split(",")                       # no mark in the first name
    assert (first.fields["Entry"], first.fields["Image Path"]) == ("coreupdater", "c:\\windows\\system32\\coreupdater.exe")
    assert first.fields["Description"] == "coreupdater: Core, update"    # a comma inside quotes
    assert second.fields["Launch String"] == \
        '"C:\\Users\\Administrator\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background'
    assert place.record_ref == f"off:{len((HEADER + chr(13) + chr(10)).encode('utf-16'))}"
    assert first.raw.decode("utf-16-le").startswith("9/18/2020 7:23 PM")


def test_text_that_is_no_table_is_still_no_csv():
    data = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE]\r\n".encode("utf-16")
    assert header_of(data) is None
    assert registry.choose(data, "export.csv").parser.name != "csv"


@pytest.mark.skipif(not REAL.is_file(), reason="the evidence of the alpha test is not on this machine")
def test_the_table_of_the_case_is_read_as_a_table():
    data = REAL.read_bytes()
    assert registry.choose(data[:4096], REAL.name).parser.name == "csv"
    found = records(data)
    assert len(found) > 500 and all("Entry Location" in record.fields for record in found)
    assert any((record.fields.get("Entry") or "").lower() == "coreupdater" for record in found)
