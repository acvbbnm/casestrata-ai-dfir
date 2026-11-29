"""A small ESE database writer for the tests (core/parsers/ese.py reads what it writes). It writes the
layout the reader takes from the format's description; a real SRUDB.dat may differ where that
description is wrong, which only a real file shows (docs/design/PHASE_F_PLAN.md F8).

    db = Builder(page_size=4096)
    db.table("T", [Col(1, "A", 4), Col(128, "B", 10, codepage=1200), Col(256, "C", 11)],
             [{"A": 1, "B": "x", "C": b"..."}])
    data = db.build()
"""
from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2}
LEAF, ROOT, PARENT, LV, NEW = 0x2, 0x1, 0x4, 0x80, 0x2000


@dataclass
class Col:
    id: int
    name: str
    type: int
    size: int = 0
    codepage: int = 0
    long: bool = False          # a tagged value kept in the long value tree
    compress: bool = False      # a tagged text value, 7-bit compressed


@dataclass
class _Table:
    name: str
    objid: int
    columns: list[Col]
    rows: list[dict]
    branch: bool = False
    root: int = 0
    lv_root: int | None = None
    lvs: list[tuple[int, bytes]] = field(default_factory=list)


def ole(when: datetime) -> float:
    return (when - datetime(1899, 12, 30, tzinfo=timezone.utc)).total_seconds() / 86400


def seven_bit(text: str) -> bytes:
    acc, bits, out = 0, 0, bytearray()
    for ch in text.encode("ascii"):
        acc |= ch << bits
        bits += 7
        while bits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            bits -= 8
    if bits:
        out.append(acc & 0xFF)
    return bytes(out)


def fixed(col: Col, value) -> bytes:
    kind = col.type
    if kind in (1, 2):
        return bytes([int(value)])
    if kind == 3:
        return struct.pack("<h", value)
    if kind == 17:
        return struct.pack("<H", value)
    if kind == 4:
        return struct.pack("<i", value)
    if kind == 14:
        return struct.pack("<I", value)
    if kind in (5, 15):
        return struct.pack("<q", value)
    if kind == 6:
        return struct.pack("<f", value)
    if kind == 7:
        return struct.pack("<d", value)
    if kind == 8:
        return struct.pack("<d", ole(value) if isinstance(value, datetime) else value)
    if kind == 16:
        return uuid.UUID(value).bytes_le
    raise ValueError(kind)


def variable(col: Col, value) -> bytes:
    if isinstance(value, bytes):
        return value
    return value.encode("utf-16-le" if col.codepage == 1200 else "cp1252")


class Builder:
    def __init__(self, page_size: int = 4096, revision: int = 0x14) -> None:
        self.page_size = page_size
        self.revision = revision
        self.header = 80 if page_size >= 16384 and revision >= 0x11 else 40
        self.tables: list[_Table] = []
        self.pages: dict[int, bytes] = {}
        self.next_page = 5
        self.lv_next = 1

    def table(self, name: str, columns: list[Col], rows: list[dict], *, branch: bool = False) -> None:
        self.tables.append(_Table(name, 100 + len(self.tables), columns, rows, branch))

    # pages --------------------------------------------------------------------------------------------

    def page(self, flags: int, entries: list[tuple[bytes, bytes]], tag0: bytes = b"") -> bytes:
        size, header = self.page_size, self.header
        values = [tag0] + [struct.pack("<H", len(key)) + key + data for key, data in entries]
        body = bytearray()
        tags = []
        for value in values:
            tags.append((len(value), len(body)))
            body += value
        page = bytearray(size)
        struct.pack_into("<I", page, 36, flags)
        struct.pack_into("<H", page, 34, len(values))
        if header + len(body) + 4 * len(values) > size:
            raise ValueError("a page too full")
        page[header:header + len(body)] = body
        for i, (length, offset) in enumerate(tags):
            struct.pack_into("<HH", page, size - 4 * (i + 1), length, offset)
        return bytes(page)

    def _take(self) -> int:
        number = self.next_page
        self.next_page += 1
        return number

    # records ------------------------------------------------------------------------------------------

    def record(self, table: _Table, row: dict) -> bytes:
        cols = {c.id: c for c in table.columns}
        fixed_ids = sorted(i for i in cols if i < 128)
        var_ids = sorted(i for i in cols if 128 <= i < 256)
        tagged_ids = sorted(i for i in cols if i >= 256)
        last_fixed = max(fixed_ids, default=0)
        last_var = max(var_ids, default=127)
        data = bytearray()
        nulls = bytearray((last_fixed + 7) // 8)
        for i in range(1, last_fixed + 1):
            col = cols.get(i)
            size = SIZES.get(col.type) or col.size if col else 0
            value = row.get(col.name) if col else None
            if value is None:
                data += bytes(size)
                nulls[(i - 1) // 8] |= 1 << ((i - 1) % 8)
            else:
                data += fixed(col, value)
        var_at = 4 + len(data) + len(nulls)
        ends, var_body = [], bytearray()
        for i in range(128, last_var + 1):
            col = cols.get(i)
            value = row.get(col.name) if col else None
            if value is None:
                ends.append(len(var_body) | 0x8000)
            else:
                var_body += variable(col, value)
                ends.append(len(var_body))
        tagged = bytearray()
        entries = []
        for i in tagged_ids:
            col = cols[i]
            value = row.get(col.name)
            if value is None:
                continue
            if col.compress:
                payload, flag = bytes([1 << 3]) + seven_bit(value), 0x02
            else:
                payload, flag = variable(col, value), 0x01
            if col.long:
                lid = self.lv_next
                self.lv_next += 1
                table.lvs.append((lid, payload))
                payload, flag = struct.pack("<I", lid), flag | 0x04
            entries.append((i, bytes([flag]) + payload))
        if entries:
            offset = 4 * len(entries)
            head = bytearray()
            for i, value in entries:
                head += struct.pack("<HH", i, offset | 0x4000)
                offset += len(value)
            tagged = head + b"".join(v for _, v in entries)
        return bytes([last_fixed, last_var]) + struct.pack("<H", var_at) + bytes(data) + bytes(nulls) + \
            struct.pack(f"<{len(ends)}H", *ends) + bytes(var_body) + bytes(tagged)

    def catalog_row(self, kind: int, objid: int, ident: int, coltyp: int, space: int, locale: int, name: str) -> bytes:
        fixed_part = struct.pack("<IHIIIII", objid, kind, ident, coltyp, space, 0, locale)
        name_bytes = name.encode("latin-1")
        var_at = 4 + len(fixed_part) + 1
        return bytes([7, 128]) + struct.pack("<H", var_at) + fixed_part + b"\x00" + struct.pack("<H", len(name_bytes)) + name_bytes

    # the file -----------------------------------------------------------------------------------------

    def build(self) -> bytes:
        catalog = []
        for table in self.tables:
            records = [(struct.pack(">I", n), self.record(table, row)) for n, row in enumerate(table.rows)]
            if table.branch and len(records) > 1:
                half = len(records) // 2
                left, right = self._take(), self._take()
                self.pages[left] = self.page(LEAF | NEW, records[:half])
                self.pages[right] = self.page(LEAF | NEW, records[half:])
                table.root = self._take()
                self.pages[table.root] = self.page(ROOT | PARENT, [(records[half - 1][0], struct.pack("<I", left)),
                                                                   (b"", struct.pack("<I", right))])
            else:
                table.root = self._take()
                self.pages[table.root] = self.page(ROOT | LEAF | NEW, records)
            if table.lvs:
                entries = []
                for lid, payload in table.lvs:
                    entries.append((struct.pack(">I", lid), struct.pack("<II", 1, len(payload))))
                    for at in range(0, len(payload), 64):     # chunks of 64 bytes, to test their order
                        entries.append((struct.pack(">II", lid, at), payload[at:at + 64]))
                table.lv_root = self._take()
                self.pages[table.lv_root] = self.page(ROOT | LEAF | LV, entries)
            catalog.append(self.catalog_row(1, table.objid, table.objid, table.root, 0, 0, table.name))
            for col in table.columns:
                catalog.append(self.catalog_row(2, table.objid, col.id, col.type, col.size, col.codepage, col.name))
            if table.lv_root:
                catalog.append(self.catalog_row(4, table.objid, table.objid + 1000, table.lv_root, 0, 0, f"LV{table.name}"))
        self.pages[4] = self.page(ROOT | LEAF | NEW, [(struct.pack(">I", n), row) for n, row in enumerate(catalog)])
        count = max(self.pages) + 2
        out = bytearray(self.page_size * (count + 1))
        struct.pack_into("<II", out, 4, 0x89ABCDEF, 0x620)
        struct.pack_into("<I", out, 232, self.revision)
        struct.pack_into("<I", out, 236, self.page_size)
        for number, page in self.pages.items():
            at = (number + 1) * self.page_size
            out[at:at + self.page_size] = page
        return bytes(out)
