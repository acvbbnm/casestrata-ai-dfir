"""A reader of Extensible Storage Engine databases (``.edb``, SRUDB.dat, the UAL's ``.mdb``), in pure
Python (design spec 19, decision 17; Phase F8). Written from the public description of the format
(the ESE database file format documentation, and the Extensible Storage Engine source Microsoft
published under the MIT license); no GPL or AGPL implementation was read (13.3).

The file is pages of ``page size`` bytes; the first two are the header and its shadow, so page *n*
starts at ``(n + 1) * page size``. A page has a header (40 bytes, 80 for 16 and 32 KiB pages of a
format revision 0x11 and later), its values, and at its end a tag array that says where each value
is. Tag 0 is the page's own (a common key prefix); the others are entries. A tree's root page is
its table's FDP; a branch entry holds the page number of a child, a leaf entry holds a record.

The catalog (``MSysObjects``, root page 4) says which tables there are (type 1, with their root
page), their columns (type 2: id, type, size) and their long value trees (type 4). A record is:

    last fixed column id (1 byte), last variable column id (1), offset of the variable part (2)
    fixed columns 1.. in order, each its type's size; then one bit per fixed column, set when NULL
    variable columns 128..: an array of 2-byte end offsets (high bit: NULL), then their bytes
    tagged columns 256..: an array of (column id, offset) pairs, then their bytes; with the new
    record format a value may start with a flag byte (compressed, a long value's id, multi-valued)

A long value is kept in the table's long value tree under its id: the chunks, in key order. A
compressed value starts with a byte whose upper five bits say how (7-bit ASCII, 7-bit Unicode,
Xpress); a value compressed some other way is not read and is said (``EseError``).

Everything read is bounded by the file: a page number outside it, a loop in a tree, a value that
runs past its page are damage, counted per database, never a crash.
"""
from __future__ import annotations

import struct
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from casestrata.core.parsers.xpress import XpressError, decompress_plain

SIGNATURE = 0x89ABCDEF
CATALOG_ROOT = 4
LEAF, PARENT, LONG_VALUE, NEW_FORMAT = 0x0002, 0x0004, 0x0080, 0x2000
TAG_COMPRESSED = 0x4          # the entry starts with the size of the common key it shares with tag 0
PAGES_MAX = 4_000_000

# JET_coltyp -> fixed size (None: variable)
SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 9: None, 10: None, 11: None, 12: None, 13: None,
         14: 4, 15: 8, 16: 16, 17: 2}
TEXT, LONG_TEXT, BINARY, LONG_BINARY = 10, 12, 9, 11
OLE_EPOCH = datetime(1899, 12, 30, tzinfo=timezone.utc)


class EseError(ValueError):
    pass


@dataclass
class Column:
    id: int
    name: str
    type: int
    size: int
    codepage: int = 0


@dataclass
class Table:
    name: str
    objid: int
    root: int
    columns: dict[int, Column] = field(default_factory=dict)
    lv_root: int | None = None


def ole_time(value: float) -> str | None:
    """An OLE automation date (days since 1899-12-30, UTC by how SRUM and the UAL write it) as ISO text with
    no offset: UTC is the format's, which the mapping says (``format: utc``), not an offset the file wrote."""
    if not -657435.0 < value < 2958466.0:
        return None
    return (OLE_EPOCH + timedelta(days=value)).strftime("%Y-%m-%dT%H:%M:%S.%f")


def filetime(value: int) -> str | None:
    if not 10_000_000 * 86400 * 365 < value < 2650467743999999999:
        return None
    return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)).strftime("%Y-%m-%dT%H:%M:%S.%f")


def seven_bit(data: bytes, unicode: bool) -> str:
    """ESE's 7-bit compression: the characters packed 7 bits each, low bits first."""
    out, bits, acc = [], 0, 0
    for byte in data:
        acc |= byte << bits
        bits += 8
        while bits >= 7:
            out.append(acc & 0x7F)
            acc >>= 7
            bits -= 7
    return bytes(out).decode("ascii", "replace") if not unicode else "".join(chr(c) for c in out)


def uncompress(value: bytes) -> bytes | str:
    """A compressed column value: text for the 7-bit schemes, bytes for Xpress."""
    if not value:
        return value
    scheme = value[0] >> 3
    if scheme == 1:
        return seven_bit(value[1:], unicode=False)
    if scheme == 2:
        return seven_bit(value[1:], unicode=True)
    if scheme == 3:
        if len(value) < 3:
            raise EseError("an Xpress value without its size")
        size = struct.unpack_from("<H", value, 1)[0]
        try:
            return decompress_plain(value[3:], size)
        except XpressError as exc:
            raise EseError(f"an Xpress value that does not decompress: {exc}") from None
    raise EseError(f"compression scheme {scheme} is not read")


class Database:
    def __init__(self, data: bytes) -> None:
        if len(data) < 668 or struct.unpack_from("<I", data, 4)[0] != SIGNATURE:
            raise EseError("no ESE database header")
        self.data = data
        self.version = struct.unpack_from("<I", data, 8)[0]
        self.revision = struct.unpack_from("<I", data, 232)[0]
        self.page_size = struct.unpack_from("<I", data, 236)[0]
        if self.page_size not in (2048, 4096, 8192, 16384, 32768):
            raise EseError(f"a page size of {self.page_size}")
        self.large = self.page_size >= 16384
        self.header_size = 80 if self.large and self.revision >= 0x11 else 40
        self.pages = len(data) // self.page_size - 1
        self.damage: list[str] = []
        self._long_values: dict[int, dict[bytes, list[tuple[bytes, bytes]]]] = {}
        self.tables = self._catalog()

    # ---- pages ----------------------------------------------------------------------------------------

    def _page(self, number: int) -> tuple[int, list[tuple[bytes, int]]]:
        """(page flags, [(value, tag flags) for each tag]) of a page."""
        if not 0 < number < min(self.pages, PAGES_MAX):
            raise EseError(f"page {number} is outside the file")
        start = (number + 1) * self.page_size
        page = self.data[start:start + self.page_size]
        flags = struct.unpack_from("<I", page, 36)[0]
        count = struct.unpack_from("<H", page, 34)[0]
        body = page[self.header_size:]
        out = []
        mask = 0x7FFF if self.large else 0x1FFF
        for i in range(count):
            at = self.page_size - 4 * (i + 1)
            if at < self.header_size:
                raise EseError(f"page {number}: more tags than the page holds")
            size, offset = struct.unpack_from("<HH", page, at)
            tag_flags = offset >> 13 if not self.large else 0
            size, offset = size & mask, offset & mask
            value = body[offset:offset + size]
            if len(value) != size:
                raise EseError(f"page {number}: tag {i} runs past the page")
            if self.large and i > 0 and len(value) >= 2:
                tag_flags = value[1] >> 5          # large pages keep the flags in the value's first word
                value = bytes([value[0], value[1] & 0x1F]) + value[2:]
            out.append((value, tag_flags))
        return flags, out

    @staticmethod
    def _entry(value: bytes, tag_flags: int) -> tuple[bytes, bytes]:
        """(local key, data) of a page entry."""
        at = 0
        if tag_flags & TAG_COMPRESSED:
            at += 2                                  # the size of the common key: its bytes are tag 0's
        if at + 2 > len(value):
            raise EseError("an entry without its key size")
        local = struct.unpack_from("<H", value, at)[0] & 0x1FFF
        at += 2
        return value[at:at + local], value[at + local:]

    def _leaves(self, root: int) -> Iterator[tuple[bytes, bytes, int]]:
        """(key, data, page flags) of every leaf entry of a tree, in key order."""
        seen: set[int] = set()
        pending = [root]
        while pending:
            number = pending.pop()
            if number in seen:
                self.damage.append("tree_loop")
                continue
            seen.add(number)
            try:
                flags, tags = self._page(number)
            except EseError:
                self.damage.append("page_unreadable")
                continue
            children = []
            for value, tag_flags in tags[1:]:
                try:
                    key, data = self._entry(value, tag_flags)
                except EseError:
                    self.damage.append("entry_unreadable")
                    continue
                if flags & LEAF:
                    yield key, data, flags
                elif len(data) >= 4:
                    children.append(struct.unpack_from("<I", data, len(data) - 4)[0])
            pending.extend(reversed(children))

    # ---- the catalog ---------------------------------------------------------------------------------

    def _catalog(self) -> dict[str, Table]:
        tables: dict[int, Table] = {}
        columns: list[tuple[int, Column]] = []
        lvs: list[tuple[int, int]] = []
        for _, data, flags in self._leaves(CATALOG_ROOT):
            try:
                row = self._catalog_row(data)
            except (EseError, struct.error):
                self.damage.append("catalog_row_unreadable")
                continue
            kind, objid, ident, coltyp, space, locale, name = row
            if kind == 1:
                tables[ident] = Table(name, ident, coltyp)
            elif kind == 2:
                columns.append((objid, Column(ident, name, coltyp, space, locale)))
            elif kind == 4:
                lvs.append((objid, coltyp))
        for objid, column in columns:
            if objid in tables:
                tables[objid].columns[column.id] = column
        for objid, root in lvs:
            if objid in tables:
                tables[objid].lv_root = root
        return {t.name: t for t in tables.values()}

    @staticmethod
    def _catalog_row(data: bytes) -> tuple[int, int, int, int, int, int, str]:
        """The catalog's own record: its fixed columns are ObjidTable (4), Type (2), Id (4),
        ColtypOrPgnoFDP (4), SpaceUsage (4), Flags (4), PagesOrLocale (4: a column's code page) ...;
        Name is variable column 128."""
        if len(data) < 4 + 26:
            raise EseError("a catalog row too short")
        objid, kind, ident, coltyp, space, _flags, locale = struct.unpack_from("<IHIIIII", data, 4)
        last_var = data[1]
        var_at = struct.unpack_from("<H", data, 2)[0]
        name = ""
        if last_var >= 128:
            count = last_var - 127
            ends = struct.unpack_from(f"<{count}H", data, var_at)
            body = var_at + 2 * count
            first = ends[0]
            if not first & 0x8000:
                name = data[body:body + (first & 0x7FFF)].decode("latin-1")
        return kind, objid, ident, coltyp, space, locale, name

    # ---- records ---------------------------------------------------------------------------------------

    def rows(self, name: str) -> Iterator[dict[str, Any]]:
        """The records of a table, each column by its name (absent when NULL)."""
        table = self.tables.get(name)
        if table is None:
            raise EseError(f"no table {name}")
        for _, data, flags in self._leaves(table.root):
            try:
                yield self._record(table, data, bool(flags & NEW_FORMAT) or self.revision >= 0x11)
            except (EseError, struct.error, UnicodeDecodeError, IndexError, ValueError, OverflowError):
                self.damage.append("record_unreadable")   # an empty or cut record: that one is lost

    def _record(self, table: Table, data: bytes, new_format: bool) -> dict[str, Any]:
        out: dict[str, Any] = {}
        last_fixed, last_var = data[0], data[1]
        var_at = struct.unpack_from("<H", data, 2)[0]
        at = 4
        fixed = [table.columns.get(i) for i in range(1, last_fixed + 1)]
        null_bits = data[var_at - (last_fixed + 7) // 8:var_at] if last_fixed else b""
        for i, column in enumerate(fixed):
            size = (SIZES.get(column.type) or column.size) if column else 0
            if column is None:
                continue
            raw = data[at:at + size]
            at += size
            if null_bits and null_bits[i // 8] >> (i % 8) & 1:
                continue
            out[column.name] = self._value(column, raw)
        if last_var >= 128:
            count = last_var - 127
            ends = struct.unpack_from(f"<{count}H", data, var_at)
            body = var_at + 2 * count
            previous = 0
            for i, end in enumerate(ends):
                stop = end & 0x7FFF
                column = table.columns.get(128 + i)
                if not end & 0x8000 and column is not None:
                    out[column.name] = self._value(column, data[body + previous:body + stop])
                previous = stop
            tagged_at = body + previous
        else:
            tagged_at = var_at
        self._tagged(table, data[tagged_at:], new_format, out)
        return out

    def _tagged(self, table: Table, data: bytes, new_format: bool, out: dict[str, Any]) -> None:
        if len(data) < 4:
            return
        first = struct.unpack_from("<H", data, 2)[0] & 0x3FFF
        count = first // 4
        entries = [struct.unpack_from("<HH", data, 4 * i) for i in range(min(count, len(data) // 4))]
        for i, (ident, offset) in enumerate(entries):
            start = offset & 0x3FFF
            stop = (entries[i + 1][1] & 0x3FFF) if i + 1 < len(entries) else len(data)
            value = data[start:stop]
            column = table.columns.get(ident)
            if column is None or not value:
                continue
            flag = 0
            if new_format and offset & 0x4000:
                flag, value = value[0], value[1:]
            elif not new_format:
                flag = offset >> 14
            if flag & 0x04:                            # the value is in the long value tree
                value = self._long_value(table, value)
            if flag & 0x02:
                found = uncompress(value)
                out[column.name] = found if isinstance(found, str) else self._value(column, found)
                continue
            out[column.name] = self._value(column, value)

    def _long_value(self, table: Table, lvid: bytes) -> bytes:
        """A long value's bytes: its chunks under (id, offset), both big-endian in the key; the
        record that is the id alone is the value's root (its size and references), no data."""
        if table.lv_root is None:
            raise EseError("a long value without a long value tree")
        index = self._long_values.get(table.lv_root)
        if index is None:
            index = self._long_values[table.lv_root] = {}
            for key, data, _ in self._leaves(table.lv_root):
                if len(key) > 4:
                    index.setdefault(key[:4], []).append((key[4:], data))
        want = lvid[:4]
        chunks = index.get(want[::-1]) or index.get(want) or []
        return b"".join(data for _, data in sorted(chunks))

    @staticmethod
    def _value(column: Column, raw: bytes) -> Any:
        kind = column.type
        if kind == 1:
            return bool(raw and raw[0])
        if kind == 2:
            return raw[0] if raw else None
        if kind == 3:
            return struct.unpack("<h", raw)[0] if len(raw) == 2 else None
        if kind == 17:
            return struct.unpack("<H", raw)[0] if len(raw) == 2 else None
        if kind == 4:
            return struct.unpack("<i", raw)[0] if len(raw) == 4 else None
        if kind == 14:
            return struct.unpack("<I", raw)[0] if len(raw) == 4 else None
        if kind in (5, 15):
            return struct.unpack("<q", raw)[0] if len(raw) == 8 else None
        if kind == 6:
            return struct.unpack("<f", raw)[0] if len(raw) == 4 else None
        if kind == 7:
            return struct.unpack("<d", raw)[0] if len(raw) == 8 else None
        if kind == 8:
            return ole_time(struct.unpack("<d", raw)[0]) if len(raw) == 8 else None
        if kind == 16:
            return str(uuid.UUID(bytes_le=raw)) if len(raw) == 16 else raw.hex()
        if kind in (TEXT, LONG_TEXT):
            if column.codepage == 1200:                 # the column's code page: Unicode
                return raw.decode("utf-16-le", "replace").rstrip("\x00")
            return raw.decode("cp1252", "replace").rstrip("\x00")
        return raw.hex()
