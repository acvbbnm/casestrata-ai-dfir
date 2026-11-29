"""Synthetic Prefetch files and an LZ77+Huffman encoder for tests.

The encoder is written from [MS-XCA] 2.1-2.2 like the decoder (core/parsers/xpress.py), and
mirrors the decoder's reading order: the two 16-bit words read before the first symbol, a new word
each time the bits held run short, the extra bytes of a long match read from the input itself
between the symbol and its offset bits. It searches matches naively; it only has to be correct.
"""
from __future__ import annotations

import struct

BLOCK = 65536


def canonical(lengths: list[int]) -> dict[int, tuple[int, int]]:
    """symbol -> (code, bit length), canonical as [MS-XCA] 2.2.4 orders them."""
    codes: dict[int, tuple[int, int]] = {}
    code = 0
    for bits in range(1, 16):
        for symbol in range(512):
            if lengths[symbol] == bits:
                codes[symbol] = (code, bits)
                code += 1
        code <<= 1
    return codes


UNIFORM = [9] * 512
# Literals below 128 in 8 bits, every other symbol in 10: canonical codes of two lengths.
SKEWED = [8] * 128 + [10] * 384


class _Bits:
    def __init__(self, out: bytearray) -> None:
        self.out = out
        self.bits = 0          # bits written so far
        self.words: list[int] = []
        self.slots: list[int] = []
        self.refills = 0
        self._reserve()
        self._reserve()

    def _reserve(self) -> None:
        self.slots.append(len(self.out))
        self.out += b"\x00\x00"

    def put(self, value: int, count: int) -> None:
        for i in range(count - 1, -1, -1):
            index, at = divmod(self.bits, 16)
            while len(self.words) <= index:
                self.words.append(0)
            if (value >> i) & 1:
                self.words[index] |= 1 << (15 - at)
            self.bits += 1
        # The decoder reads its next word once the bits it holds beyond the 32 run below zero.
        while 16 + 16 * self.refills - self.bits < 0:
            self._reserve()
            self.refills += 1

    def finish(self) -> None:
        for i, slot in enumerate(self.slots):
            word = self.words[i] if i < len(self.words) else 0
            self.out[slot:slot + 2] = struct.pack("<H", word)


def _tokens(data: bytes, start: int, end: int) -> list[tuple]:
    out: list[tuple] = []
    i = start
    while i < end:
        best_len, best_off = 0, 0
        for off in range(1, min(i - start, 4096) + 1):
            n = 0
            while i + n < end and n < 300 and data[i - off + n] == data[i + n]:
                n += 1
            if n > best_len:
                best_len, best_off = n, off
        if best_len >= 3:
            out.append(("match", best_len, best_off))
            i += best_len
        else:
            out.append(("literal", data[i]))
            i += 1
    return out


def compress(data: bytes, lengths: list[int] = UNIFORM, matches: bool = True) -> bytes:
    codes = canonical(lengths)
    table = bytes((lengths[2 * i] & 0x0F) | (lengths[2 * i + 1] << 4) for i in range(256))
    out = bytearray()
    for start in range(0, max(len(data), 1), BLOCK):
        end = min(start + BLOCK, len(data))
        out += table
        bits = _Bits(out)
        tokens = _tokens(data, start, end) if matches else [("literal", b) for b in data[start:end]]
        for token in tokens:
            if token[0] == "literal":
                bits.put(*codes[token[1]])
                continue
            _, length, offset = token
            m = length - 3
            offset_bits = offset.bit_length() - 1
            symbol = 256 + offset_bits * 16 + min(m, 15)
            bits.put(*codes[symbol])
            if m >= 15:
                if m - 15 < 255:
                    out.append(m - 15)
                else:
                    out.append(255)
                    out += struct.pack("<H", m)
            bits.put(offset - (1 << offset_bits), offset_bits)
        bits.finish()
    return bytes(out)


def mam(data: bytes, **kwargs) -> bytes:
    """A Windows 10 compressed Prefetch file around ``data``."""
    return b"MAM\x04" + struct.pack("<I", len(data)) + compress(data, **kwargs)


def filetime(seconds: int, hundreds: int = 0) -> int:
    return (seconds + 11644473600) * 10_000_000 + hundreds


# version -> (file information size, last run offset, count of last runs, run count offset, volume entry size)
LAYOUT = {17: (68, 0x78, 1, 0x90, 40), 23: (156, 0x80, 1, 0x98, 104), 26: (224, 0x80, 8, 0xD0, 104),
          30: (220, 0x80, 8, 0xD0, 96), 31: (220, 0x80, 8, 0xD0, 96)}


def scca(version: int = 30, exe: str = "CMD.EXE", hash_: int = 0x0BD30981, runs: list[int] | None = None,
         count: int = 7, files: list[str] | None = None, volumes: list[tuple[str, int, int]] | None = None,
         short_info: bool = False) -> bytes:
    """An uncompressed SCCA file. ``short_info`` makes a version 30 file whose metrics start at
    0x128 and whose run count is at 0xC8."""
    info, last_at, last_n, count_at, volume_size = LAYOUT[version]
    if short_info:
        info, count_at = 212, 0xC8
    runs = runs or []
    files = files if files is not None else ["\\VOLUME{01d9}\\WINDOWS\\SYSTEM32\\NTDLL.DLL",
                                             f"\\VOLUME{{01d9}}\\WINDOWS\\SYSTEM32\\{exe}"]
    volumes = volumes if volumes is not None else [("\\VOLUME{01d9-abcd}", 0xA1B2C3D4, filetime(1_700_000_000))]
    head = bytearray(84 + info)
    names = b"".join((f + "\x00").encode("utf-16-le") for f in files)
    names_at = len(head)
    vol_at = names_at + len(names)
    vol_at += (-vol_at) % 8
    entries = bytearray(volume_size * len(volumes))
    paths = bytearray()
    for i, (path, serial, created) in enumerate(volumes):
        struct.pack_into("<IIQI", entries, i * volume_size, len(entries) + len(paths), len(path), created, serial)
        paths += (path + "\x00").encode("utf-16-le")
    volume_block = bytes(entries + paths)
    total = vol_at + len(volume_block)
    struct.pack_into("<I4sII", head, 0, version, b"SCCA", 17 if version == 17 else 0x11, total)
    name = exe.encode("utf-16-le")[:58]
    head[16:16 + len(name)] = name
    struct.pack_into("<II", head, 76, hash_, 0)
    metrics = 0x128 if short_info else 84 + info
    struct.pack_into("<IIIIIIIII", head, 0x54, metrics, 0, 0, 0, names_at, len(names), vol_at, len(volumes),
                     len(volume_block))
    for i, t in enumerate(runs[:last_n]):
        struct.pack_into("<Q", head, last_at + 8 * i, t)
    struct.pack_into("<I", head, count_at, count)
    out = bytes(head) + names
    out += b"\x00" * (vol_at - len(out))
    return out + volume_block
