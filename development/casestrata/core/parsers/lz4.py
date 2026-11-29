"""LZ4 block decompression in pure Python (design spec 19, decision 19), written from the public LZ4
Block Format Description (lz4/lz4, doc/lz4_Block_format.md).

A block is a run of sequences. Each starts with a token: its high four bits are the number of literal
bytes, its low four bits the match length less 4; a field of 15 goes on in the bytes that follow
(each adds its value; a byte of 255 means one more follows). Then come the literals, then a two-byte
little-endian offset back into what was written, then the match is copied from there (it may overlap
what it writes, which repeats a short pattern). The last sequence has literals only.

``decompress(block, size)`` gives exactly ``size`` bytes or raises ``Lz4Error``: a block that points
before its start, runs past its end or does not make ``size`` bytes is damage, not data. The systemd
journal stores a compressed field as an 8-byte little-endian size followed by one block
(``journal_blob``).
"""
from __future__ import annotations

import struct

SIZE_MAX = 64 * 2**20   # no field of a journal is larger


class Lz4Error(ValueError):
    pass


def _length(data: bytes, at: int, value: int) -> tuple[int, int]:
    if value != 15:
        return value, at
    while True:
        if at >= len(data):
            raise Lz4Error("a length runs past the end of the block")
        byte = data[at]
        at += 1
        value += byte
        if byte != 255:
            return value, at


def decompress(block: bytes, size: int) -> bytes:
    if not 0 <= size <= SIZE_MAX:
        raise Lz4Error(f"a size of {size} bytes is not believable")
    out = bytearray()
    at, end = 0, len(block)
    while at < end:
        token = block[at]
        at += 1
        literals, at = _length(block, at, token >> 4)
        if at + literals > end:
            raise Lz4Error("literals run past the end of the block")
        out += block[at:at + literals]
        at += literals
        if len(out) > size:
            raise Lz4Error("the block makes more bytes than it says")
        if at == end:
            break                                   # the last sequence: literals only
        if at + 2 > end:
            raise Lz4Error("an offset runs past the end of the block")
        offset = block[at] | block[at + 1] << 8
        at += 2
        if offset == 0 or offset > len(out):
            raise Lz4Error("a match points before the start of the block")
        match, at = _length(block, at, token & 15)
        match += 4
        if len(out) + match > size:
            raise Lz4Error("the block makes more bytes than it says")
        start = len(out) - offset
        if match <= offset:
            out += out[start:start + match]
        else:                                       # overlapping: the pattern repeats
            for i in range(match):
                out.append(out[start + i])
    if len(out) != size:
        raise Lz4Error(f"the block makes {len(out)} bytes, not {size}")
    return bytes(out)


def journal_blob(payload: bytes) -> bytes:
    """A systemd journal field compressed with LZ4: the uncompressed size, then one block."""
    if len(payload) < 8:
        raise Lz4Error("no size before the block")
    return decompress(payload[8:], struct.unpack_from("<Q", payload, 0)[0])
