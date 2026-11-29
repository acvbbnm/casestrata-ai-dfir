"""Synthetic registry hives for tests, written from the public description of the REGF format
(base block, hive bins, nk/vk/lf cells, HvLE transaction log blocks). Small and sound by default;
the tests break them on purpose.

    key("ROOT", [key("Select", values=[dword("Current", 1)]), ...])
    hive(root, seq=(5, 5))          -> bytes of the primary file
    hvle_log(pages, sequence=5)     -> bytes of a new-format transaction log
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

BASE = 4096
HBIN_HEADER = 32
NONE = 0xFFFFFFFF


@dataclass
class Value:
    name: str
    type: int
    data: bytes
    inline: int | None = None   # a DWORD kept in the data offset itself


@dataclass
class Key:
    name: str
    subkeys: list["Key"] = field(default_factory=list)
    values: list[Value] = field(default_factory=list)
    last_write: int = 0x01D9_0000_0000_0000


def key(name: str, subkeys: list[Key] | None = None, values: list[Value] | None = None,
        last_write: int = 0x01D9_0000_0000_0000) -> Key:
    return Key(name, subkeys or [], values or [], last_write)


def sz(name: str, text: str) -> Value:
    return Value(name, 1, (text + "\x00").encode("utf-16-le"))


def dword(name: str, number: int) -> Value:
    return Value(name, 4, b"", inline=number)


def binary(name: str, data: bytes) -> Value:
    return Value(name, 3, data)


def qword(name: str, number: int) -> Value:
    return Value(name, 11, struct.pack("<Q", number))


def multi_sz(name: str, texts: list[str]) -> Value:
    return Value(name, 7, ("\x00".join(texts) + "\x00\x00").encode("utf-16-le"))


class _Cells:
    def __init__(self) -> None:
        self.data = bytearray()

    def add(self, payload: bytes) -> int:
        """The offset (from the start of the hive bins) of a new allocated cell."""
        size = (len(payload) + 4 + 7) // 8 * 8
        offset = HBIN_HEADER + len(self.data)
        self.data += struct.pack("<i", -size) + payload + b"\x00" * (size - 4 - len(payload))
        return offset

    def patch(self, offset: int, at: int, raw: bytes) -> None:
        start = offset - HBIN_HEADER + 4 + at
        self.data[start:start + len(raw)] = raw


def _nk(k: Key, parent: int, root: bool) -> bytes:
    name = k.name.encode("ascii")
    flags = 0x2C if root else 0x20
    return (b"nk" + struct.pack("<HQ4s" + "I" * 13 + "4sHH", flags, k.last_write, b"\x00" * 4, parent, 0, 0, NONE, NONE,
                                0, NONE, NONE, NONE, 0, 0, 0, 0, b"\x00" * 4, len(name), 0) + name)


# Byte positions in an nk cell's payload (after the cell size): signature 2, flags 2, time 8, access 4,
# parent 4 -> subkey count at 20, subkey list at 28, value count at 36, value list at 40.
_SUBKEYS, _SUBLIST, _VALUES, _VALLIST = 20, 28, 36, 40


def hive(root: Key, seq: tuple[int, int] = (5, 5), name: str = "\\REGISTRY\\MACHINE\\SYSTEM",
         pad_to: int = 0) -> bytes:
    cells = _Cells()
    offsets: dict[int, int] = {}

    def place(k: Key, parent: int, is_root: bool) -> None:
        offsets[id(k)] = cells.add(_nk(k, parent, is_root))
        for child in k.subkeys:
            place(child, offsets[id(k)], False)

    place(root, 0, True)  # the root key is the first cell of the first bin

    def fill(k: Key) -> None:
        me = offsets[id(k)]
        if k.subkeys:
            body = b"lf" + struct.pack("<H", len(k.subkeys)) + b"".join(
                struct.pack("<I4s", offsets[id(c)], c.name.encode("ascii")[:4].ljust(4, b"\x00")) for c in k.subkeys)
            cells.patch(me, _SUBKEYS, struct.pack("<I", len(k.subkeys)))
            cells.patch(me, _SUBLIST, struct.pack("<I", cells.add(body)))
        if k.values:
            vks = []
            for v in k.values:
                vname = v.name.encode("ascii")
                if v.inline is not None:
                    size, where = 0x80000004, v.inline
                else:
                    size, where = len(v.data), cells.add(v.data)
                vks.append(cells.add(b"vk" + struct.pack("<HIIIHH", len(vname), size, where, v.type, 1, 0) + vname))
            cells.patch(me, _VALUES, struct.pack("<I", len(k.values)))
            cells.patch(me, _VALLIST, struct.pack("<I", cells.add(b"".join(struct.pack("<I", x) for x in vks))))
        for child in k.subkeys:
            fill(child)

    fill(root)
    used = HBIN_HEADER + len(cells.data)
    size = max((used + 4095) // 4096 * 4096, pad_to)
    free = size - used
    tail = struct.pack("<i", free) + b"\x00" * (free - 4) if free else b""
    hbin = b"hbin" + struct.pack("<II", 0, size) + b"\x00" * 8 + struct.pack("<QI", 0, 0) + bytes(cells.data) + tail
    return base_block(seq, offsets[id(root)], size, name) + hbin


def base_block(seq: tuple[int, int], root: int, bins: int, name: str, file_type: int = 0) -> bytes:
    block = bytearray(BASE)
    struct.pack_into("<4sIIQIIIIIII", block, 0, b"regf", seq[0], seq[1], 0x01D9_0000_0000_0000, 1, 5, file_type, 1,
                     root, bins, 1)
    encoded = name.encode("utf-16-le")[:64]
    block[48:48 + len(encoded)] = encoded
    checksum = 0
    for (word,) in struct.iter_unpack("<I", bytes(block[:508])):
        checksum ^= word
    struct.pack_into("<I", block, 508, checksum)
    return bytes(block)


def hvle_log(pages: list[tuple[int, bytes]], sequence: int, bins: int, name: str = "\\REGISTRY\\MACHINE\\SYSTEM") -> bytes:
    """A new-format log: a 512-byte base block, then one HvLE block with the given dirty pages
    (offset from the start of the hive bins, bytes)."""
    refs = b"".join(struct.pack("<II", offset, len(data)) for offset, data in pages)
    body = b"".join(data for _, data in pages)
    size = (40 + len(refs) + len(body) + 511) // 512 * 512
    block = b"HvLE" + struct.pack("<IIIIIQQ", size, 0, sequence, bins, len(pages), 0, 0) + refs + body
    block += b"\x00" * (size - len(block))
    return base_block((sequence, sequence), 32, bins, name, file_type=6)[:512] + block
