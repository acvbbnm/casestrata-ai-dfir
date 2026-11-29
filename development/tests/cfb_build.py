"""Small compound files for tests, written from [MS-CFB]: version 3 (512-byte sectors), one FAT
sector, a mini stream for the streams under 4096 bytes. ``compound([(name, data), ...])``."""
from __future__ import annotations

import struct

END, FREE, FATSECT = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD
SECTOR, MINI, CUTOFF = 512, 64, 4096


def _sectors(data: bytes, size: int) -> list[bytes]:
    return [data[i:i + size].ljust(size, b"\x00") for i in range(0, len(data), size)] or []


def _entry(name: str, kind: int, start: int, size: int, child: int = FREE, right: int = FREE) -> bytes:
    raw = name.encode("utf-16-le") + b"\x00\x00"
    return (raw.ljust(64, b"\x00") + struct.pack("<HBB", len(raw), kind, 1) + struct.pack("<III", FREE, right, child)
            + b"\x00" * 16 + b"\x00" * 4 + struct.pack("<QQ", 0, 0) + struct.pack("<IQ", start, size))


def compound(streams: list[tuple[str, bytes]]) -> bytes:
    mini_data, mini_fat, big = b"", [], []
    starts = []
    for _, data in streams:
        if len(data) < CUTOFF:
            first = len(mini_data) // MINI
            count = max(1, (len(data) + MINI - 1) // MINI)
            mini_fat += [first + i + 1 for i in range(count - 1)] + [END]
            mini_data += data.ljust(count * MINI, b"\x00")
            starts.append(("mini", first))
        else:
            big.append(data)
            starts.append(("big", len(big) - 1))
    directory = [None] * (len(streams) + 1)
    sectors: list[bytes] = []
    fat: list[int] = []

    def place(chunks: list[bytes]) -> int:
        if not chunks:
            return END
        first = len(sectors) + 2            # sector 0 is the FAT, 1 the mini FAT
        for i, chunk in enumerate(chunks):
            sectors.append(chunk)
            fat.append(first + i + 1 if i + 1 < len(chunks) else END)
        return first

    dir_bytes_len = (len(streams) + 1) * 128
    dir_chunks = _sectors(b"\x00" * dir_bytes_len, SECTOR)
    dir_start = place(dir_chunks)
    mini_start = place(_sectors(mini_data, SECTOR))
    big_starts = [place(_sectors(data, SECTOR)) for data in big]
    entries = [_entry("Root Entry", 5, mini_start, len(mini_data), child=1)]
    for i, ((name, data), (where, at)) in enumerate(zip(streams, starts)):
        start = at if where == "mini" else big_starts[at]
        entries.append(_entry(name, 2, start, len(data), right=i + 2 if i + 1 < len(streams) else FREE))
    directory_bytes = b"".join(entries)
    for i, chunk in enumerate(_sectors(directory_bytes, SECTOR)):
        sectors[dir_start - 2 + i] = chunk
    fat_table = [FATSECT, END] + fat
    fat_sector = struct.pack(f"<{len(fat_table)}I", *fat_table).ljust(SECTOR, b"\xff")
    mini_sector = struct.pack(f"<{len(mini_fat)}I", *mini_fat).ljust(SECTOR, b"\xff")
    header = (bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6)
              + b"\x00" * 6 + struct.pack("<IIIIIIIII", 0, 1, dir_start, 0, CUTOFF, 1, 1, END, 0)
              + struct.pack("<I", 0) + struct.pack("<108I", *([FREE] * 108)))
    return header.ljust(SECTOR, b"\x00") + fat_sector + mini_sector + b"".join(sectors)
