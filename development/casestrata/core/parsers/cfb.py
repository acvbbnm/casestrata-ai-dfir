"""Compound File Binary (Microsoft Open Specifications [MS-CFB]), read only and in pure Python.

What Jump Lists (AutomaticDestinations) are kept in: a small file system of sectors, a FAT that
chains them, a directory of storages and streams, and a mini stream for the streams smaller than the
cutoff (4096 bytes). Only reading: every chain is followed with a visited set and a length bound,
so a file made to loop or to point outside itself raises ``CfbError`` instead of hanging.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

SIGNATURE = bytes.fromhex("d0cf11e0a1b11ae1")
FREE, END, FAT_SECTOR, DIFAT_SECTOR = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC
STREAM_MAX = 64 * 2**20
ENTRIES_MAX = 100_000


class CfbError(ValueError):
    pass


@dataclass(frozen=True)
class Entry:
    name: str
    kind: int            # 1 storage, 2 stream, 5 root
    start: int
    size: int
    created: int         # FILETIME, 0 when not kept
    modified: int


class Compound:
    def __init__(self, data: bytes):
        if len(data) < 512 or data[:8] != SIGNATURE:
            raise CfbError("not a compound file")
        self.data = data
        major = struct.unpack_from("<H", data, 0x1A)[0]
        shift = struct.unpack_from("<H", data, 0x1E)[0]
        if (major, shift) not in ((3, 9), (4, 12)):
            raise CfbError(f"version {major} with sector shift {shift}")
        self.size = 1 << shift
        self.mini_size = 1 << struct.unpack_from("<H", data, 0x20)[0]
        fat_count, dir_start = struct.unpack_from("<II", data, 0x2C)
        self.cutoff, mini_fat_start, mini_fat_count, difat_start, difat_count = struct.unpack_from("<IIIII", data, 0x38)
        difat = list(struct.unpack_from("<109I", data, 0x4C))
        seen: set[int] = set()
        sector = difat_start
        per = self.size // 4 - 1
        while sector not in (END, FREE) and difat_count > 0:
            if sector in seen or len(seen) > 1 << 16:
                raise CfbError("the DIFAT chain loops")
            seen.add(sector)
            block = self._sector(sector)
            difat += struct.unpack_from(f"<{per}I", block, 0)
            sector = struct.unpack_from("<I", block, per * 4)[0]
            difat_count -= 1
        fat_sectors = [s for s in difat if s not in (FREE, END)][:fat_count]
        self.fat = []
        for sector in fat_sectors:
            self.fat += struct.unpack_from(f"<{self.size // 4}I", self._sector(sector), 0)
        self.entries = self._directory(dir_start)
        root = self.entries[0] if self.entries else None
        if root is None or root.kind != 5:
            raise CfbError("no root entry")
        self.mini_fat: list[int] = []
        if mini_fat_count and mini_fat_start not in (END, FREE):
            raw = self._chain(mini_fat_start, None)
            self.mini_fat = list(struct.unpack_from(f"<{len(raw) // 4}I", raw, 0))
        self.mini_stream = self._chain(root.start, root.size) if root.start not in (END, FREE) else b""

    def _sector(self, number: int) -> bytes:
        at = (number + 1) * self.size
        if number > 0xFFFFFFF0 or at + self.size > len(self.data):
            raise CfbError(f"sector {number} is outside the file")
        return self.data[at:at + self.size]

    def _chain(self, start: int, size: int | None) -> bytes:
        out, seen, sector = [], set(), start
        limit = STREAM_MAX if size is None else min(size, STREAM_MAX)
        while sector not in (END, FREE):
            if sector in seen or sector >= len(self.fat) and self.fat:
                raise CfbError("a sector chain loops or leaves the FAT")
            seen.add(sector)
            out.append(self._sector(sector))
            if len(out) * self.size >= limit + self.size:
                break
            sector = self.fat[sector] if sector < len(self.fat) else END
        joined = b"".join(out)
        return joined if size is None else joined[:size]

    def _mini_chain(self, start: int, size: int) -> bytes:
        out, seen, sector = [], set(), start
        while sector not in (END, FREE) and len(out) * self.mini_size < size:
            if sector in seen or sector >= len(self.mini_fat):
                raise CfbError("a mini sector chain loops or leaves the mini FAT")
            seen.add(sector)
            at = sector * self.mini_size
            out.append(self.mini_stream[at:at + self.mini_size])
            sector = self.mini_fat[sector]
        return b"".join(out)[:size]

    def _directory(self, start: int) -> list[Entry]:
        raw = self._chain(start, None)
        out = []
        for at in range(0, min(len(raw), ENTRIES_MAX * 128), 128):
            length = struct.unpack_from("<H", raw, at + 64)[0]
            kind = raw[at + 66]
            name = raw[at:at + max(0, min(length, 64) - 2)].decode("utf-16-le", "replace")
            created, modified, first = struct.unpack_from("<QQI", raw, at + 100)
            size = struct.unpack_from("<Q", raw, at + 120)[0]
            if self.size == 512:
                size &= 0xFFFFFFFF
            out.append(Entry(name, kind, first, size, created, modified))
        return out

    def streams(self) -> list[Entry]:
        return [e for e in self.entries if e.kind == 2]

    def read(self, entry: Entry) -> bytes:
        if entry.size > STREAM_MAX:
            raise CfbError(f"stream {entry.name} is larger than {STREAM_MAX}")
        if entry.size < self.cutoff:
            return self._mini_chain(entry.start, entry.size)
        return self._chain(entry.start, entry.size)
