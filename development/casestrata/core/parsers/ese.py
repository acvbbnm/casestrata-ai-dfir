"""Extensible Storage Engine databases (``.edb``, SRUDB.dat, the UAL's ``.mdb``), read with
``dissect.esedb`` (Fox-IT, Apache-2.0; design spec 13.1 and 13.3, decision record 005).

Until 2026-12-01 this module was a reader of its own, written from the public description of the
format and tried on databases the tests' own writer made. It did not read what Windows writes: of a
database written by ``esent.dll`` (format revision 0x12c, Windows 11) it found no table at pages of
4 and 8 KiB and gave broken values at 32 KiB, and its long value ids were four bytes wide. The
library reads those, long values of either id width, their compressed chunks and multi-valued
columns. Only ``dissect.esedb`` and what it needs (``dissect.cstruct``, ``dissect.util``) are used:
the rest of the dissect project is AGPL and is not.

What is added here: the values in the form the artifact readers were written for (a date as ISO
text, a GUID as text, bytes as hex), and damage counted instead of raised. A database is read
without its transaction logs, as it lies: one that was not closed clean may hold a page of an
earlier state, and a tree that stops being one ends that table (``tree_unreadable``, a loss).

This module imports no database of the case: the worker reads with it.
"""
from __future__ import annotations

import io
import struct
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

SIGNATURE = 0x89ABCDEF
DATE_TIME = 8          # JET_coltypDateTime: an OLE date, eight bytes
FAILED = "!ERROR! "    # what the library puts for a value it could not read (Record.as_dict)
LZ4 = 7                # COMPRESS_LZ4, the scheme Windows 11 compresses a value with
KNOWN_SCHEMES = 7      # the schemes 0..7 are those ESE has; a byte that names another is not a compressed value
SEVEN_BIT = {1: 1, 2: 2}   # COMPRESS_7BITASCII, COMPRESS_7BITUNICODE: the bytes one character unpacks to
# The dates a time of evidence can be (the two ways a DateTime column is filled do not overlap there)
OLE_DAYS = (2.0, 109575.0)                                          # 1900-01-01 .. 2200-01-01 as an OLE date
FILETIME_TICKS = (94_354_848_000_000_000, 189_025_920_000_000_000)   # the same two days as a FILETIME


class EseError(ValueError):
    """The file is not an ESE database, or its catalog cannot be read."""


def ole_time(value: float) -> str | None:
    """An OLE date (days since 1899-12-30, as SRUM and the UAL keep their times) as ISO text, UTC."""
    try:
        if value != value or not -700000 < value < 3000000:   # NaN, or outside any calendar
            return None
        return (datetime(1899, 12, 30, tzinfo=timezone.utc) + timedelta(days=value)).isoformat()
    except (OverflowError, ValueError):
        return None


def filetime(value: int) -> str | None:
    try:
        if value <= 0:
            return None
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)).isoformat()
    except (OverflowError, ValueError):
        return None


def date_time(value: int) -> str | None:
    """The eight bytes of a DateTime column as ISO text, UTC; None when they are no date.

    The column type is an OLE date (a double of days), and SRUM fills it so. The User Access Logging
    database (``LogFiles/Sum/*.mdb``) puts a FILETIME into the same eight bytes (``InsertDate``,
    ``LastAccess``, ``LastSeen``). Read as an OLE date, such a value is a number next to zero, the day
    1899-12-30: every access to a server would be dated before the server was made. The two are told
    apart by which reading is a date at all: no FILETIME between 1900 and 2200 reads as an OLE date
    between those years, and no OLE date as such a FILETIME. A value that is neither (zero, a column
    never set) is no date."""
    try:
        days = struct.unpack("<d", struct.pack("<q", value))[0]
    except struct.error:
        return None
    if days == days and OLE_DAYS[0] <= days <= OLE_DAYS[1]:
        return ole_time(days)
    if FILETIME_TICKS[0] <= value <= FILETIME_TICKS[1]:
        return filetime(value)
    return None


def _mend() -> None:
    """Put right, once, the two things ``dissect.esedb`` 3.18 gets wrong. Both were found on databases
    written by ``esent.dll`` itself (tests/esent_build.py); the pin in pyproject.toml keeps the library
    at the version this was written against.

    LZ4. The library knows the compression schemes up to XPRESS10 and gives the bytes of any other
    back as they are, as if the value were not compressed: a text column Windows 11 compressed with
    LZ4 (scheme 7) came out as noise, and nothing said so. A value of that scheme is one byte of
    scheme, two of the size it unpacks to, then a plain LZ4 block. A scheme byte that names none of
    ESE's is an error here, so that the value is counted as not read.

    Long values. A long value is kept in chunks, and a chunk is compressed when it is shorter than
    the place it takes (the next chunk's offset less its own). The library adds the offsets up
    instead of taking the last one, so from the third chunk on every chunk is taken for compressed,
    and one whose first byte reads as a scheme is unpacked into noise."""
    from dissect.esedb import compression, table
    from dissect.esedb.btree import BTree
    from dissect.esedb.exceptions import NoNeighbourPageError
    from dissect.util.compression import lz4

    if getattr(compression.decompress, "mended", False):
        return
    plain = compression.decompress

    def decompress(buf: bytes) -> bytes:
        scheme = buf[0] >> 3
        if scheme == LZ4:
            size = struct.unpack_from("<H", buf, 1)[0]
            out = lz4.decompress(bytes(buf[3:]), uncompressed_size=size)
            if len(out) != size:
                raise ValueError("an LZ4 value that is not the size it says")
            return out
        if scheme > KNOWN_SCHEMES:
            raise ValueError(f"compression scheme {scheme}")
        out = plain(buf)
        if scheme in SEVEN_BIT:
            # The first byte also says how many bits of the last byte are the value's: the bytes after
            # it hold that many characters of seven bits, and no more. The library unpacks every whole
            # seven bits there are, which is one character too many when the last byte holds one bit.
            count = ((len(buf) - 2) * 8 + (buf[0] & 7) + 1) // 7
            out = out[:count * SEVEN_BIT[scheme]]
        return out

    def get_long_value(self: Any, key: bytes) -> bytes:
        rkey = key[::-1]
        tree = BTree(self.esedb, self.lv_page)
        size = struct.unpack("<2I", tree.search(rkey).data)[1]
        chunks: list[tuple[int, bytes]] = []
        while True:
            try:
                node = tree.next()
            except NoNeighbourPageError:
                break
            if not node.key.startswith(rkey):
                break
            chunks.append((struct.unpack(">I", node.key[-4:])[0], bytes(node.data)))
        out = []
        for index, (offset, chunk) in enumerate(chunks):
            end = chunks[index + 1][0] if index + 1 < len(chunks) else size
            out.append(chunk if len(chunk) == end - offset else compression.decompress(chunk))
        return b"".join(out)

    decompress.mended = True   # type: ignore[attr-defined]
    compression.decompress = decompress
    table.Table.get_long_value = get_long_value


def _plain(kind: int | None, value: Any) -> Any:
    """A value as the artifact readers take it."""
    if isinstance(value, list):                      # a multi-valued column
        return [_plain(kind, one) for one in value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if kind == DATE_TIME and isinstance(value, int):   # the library gives the eight bytes as an integer
        return date_time(value)
    if isinstance(value, str):
        return value.rstrip("\x00")
    return value


class Database:
    """The tables of one database. ``rows`` gives a table's records, each column by its name (absent
    when NULL); what could not be read is in ``damage``, a reason for each."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 668 or struct.unpack_from("<I", data, 4)[0] != SIGNATURE:
            raise EseError("no ESE database header")
        from dissect.esedb import EseDB   # here, so that sniffing in the engine does not load it

        _mend()
        try:
            self._db = EseDB(io.BytesIO(data))
            self.tables = {table.name: table for table in self._db.tables()}
        except Exception as exc:  # noqa: BLE001  whatever the library raises on a file that is no database
            raise EseError(f"the catalog cannot be read ({type(exc).__name__})") from None
        self.damage: list[str] = []

    def rows(self, name: str) -> Iterator[dict[str, Any]]:
        table = self.tables.get(name)
        if table is None:
            raise EseError(f"no table {name}")
        try:
            kinds = {column.name: int(column.type) for column in table.columns}
            for record in table.records():
                try:
                    found = record.as_dict()
                except Exception:  # noqa: BLE001  an empty or cut record: that one is lost
                    self.damage.append("record_unreadable")
                    continue
                out: dict[str, Any] = {}
                for column, value in found.items():
                    if value is None:
                        continue
                    if isinstance(value, str) and value.startswith(FAILED):
                        self.damage.append("value_unreadable")   # the record is given without it
                        continue
                    out[column] = _plain(kinds.get(column), value)
                yield out
        except Exception:  # noqa: BLE001  a page outside the file, a loop, a page that is no page of a tree
            self.damage.append("tree_unreadable")
