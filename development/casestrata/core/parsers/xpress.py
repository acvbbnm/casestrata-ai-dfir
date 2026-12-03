"""LZ77+Huffman decompression ("Xpress Huffman"), written from the public specification only:
[MS-XCA] Xpress Compression Algorithm, 2.1 and 2.2 (LZ77+Huffman), and its decompression
pseudocode (2.2.4). No other implementation was looked at (docs/spec/05_DESIGN_SPEC.md 13.3).

Windows 10 and later compress Prefetch files this way inside a ``MAM`` container (``prefetch.py``).

The compressed data is a run of blocks, each giving at most 65536 bytes of output:

    256 bytes     the bit lengths of the 512 Huffman symbols, 4 bits each, the low nibble first
    bit stream    16-bit little-endian words read most significant bit first; a symbol below 256 is
                  that byte, a symbol from 256 up is a match: (symbol - 256) is offset bits * 16 +
                  length; a length of 15 continues in a byte (and then in 16 bits) of the input itself

The output is bounded by the size the container says and nothing else: a crafted input cannot make
more than ``size`` bytes, and a match that reaches before the start of the output is an error.
"""
from __future__ import annotations

SYMBOLS = 512
TABLE_BYTES = 256
MAX_BITS = 15
BLOCK = 65536


class XpressError(ValueError):
    """Bytes that are not LZ77+Huffman data of the size they are said to be."""


def _table(lengths: list[int]) -> list[int]:
    """The decoding table: for each 15-bit prefix, (symbol << 4) | bit length; -1 where no code starts.
    Codes are canonical: shorter codes first, and by symbol value within one length ([MS-XCA] 2.2.4)."""
    table = [-1] * (1 << MAX_BITS)
    code = 0
    for bits in range(1, MAX_BITS + 1):
        for symbol in range(SYMBOLS):
            if lengths[symbol] != bits:
                continue
            span = 1 << (MAX_BITS - bits)
            start = code << (MAX_BITS - bits)
            if start + span > len(table):
                raise XpressError("the code lengths overflow the code space")
            entry = (symbol << 4) | bits
            for i in range(start, start + span):
                table[i] = entry
            code += 1
        code <<= 1
    if all(n == 0 for n in lengths):
        raise XpressError("a block without any symbol")
    return table


def decompress(data: bytes, size: int) -> bytes:
    """The ``size`` bytes that ``data`` holds. Raises ``XpressError``."""
    out = bytearray()
    pos = 0
    end = len(data)

    def word(at: int) -> int:
        # Past the end of the input the stream is taken as zero bits: an encoder may stop writing
        # words the decoder reads ahead but never uses.
        return data[at] | (data[at + 1] << 8) if at + 1 < end else (data[at] if at < end else 0)

    while len(out) < size:
        if pos + TABLE_BYTES > end:
            raise XpressError("the input ends before a block's table")
        lengths = []
        for byte in data[pos:pos + TABLE_BYTES]:
            lengths.append(byte & 0x0F)
            lengths.append(byte >> 4)
        table = _table(lengths)
        pos += TABLE_BYTES
        bits = (word(pos) << 16) | word(pos + 2)
        pos += 4
        extra = 16
        block_end = min(len(out) + BLOCK, size)
        while len(out) < block_end:
            entry = table[bits >> (32 - MAX_BITS)]
            if entry < 0:
                raise XpressError("bits that are no code")
            symbol, length = entry >> 4, entry & 0x0F
            bits = (bits << length) & 0xFFFFFFFF
            extra -= length
            if extra < 0:
                bits |= word(pos) << (-extra)
                extra += 16
                pos += 2
            if symbol < 256:
                out.append(symbol)
                continue
            if symbol == 256 and pos >= end and len(out) == size:
                break
            symbol -= 256
            match_len = symbol & 0x0F
            offset_bits = symbol >> 4
            if match_len == 15:
                if pos >= end:
                    raise XpressError("the input ends inside a match length")
                match_len = data[pos]
                pos += 1
                if match_len == 255:
                    if pos + 1 >= end:
                        raise XpressError("the input ends inside a match length")
                    match_len = data[pos] | (data[pos + 1] << 8)
                    pos += 2
                    if match_len < 15:
                        raise XpressError("a match length below 15 where 15 or more is written")
                    match_len -= 15
                match_len += 15
            match_len += 3
            offset = ((bits >> (32 - offset_bits)) if offset_bits else 0) + (1 << offset_bits)
            bits = (bits << offset_bits) & 0xFFFFFFFF
            extra -= offset_bits
            if extra < 0:
                bits |= word(pos) << (-extra)
                extra += 16
                pos += 2
            start = len(out) - offset
            if start < 0:
                raise XpressError("a match before the start of the output")
            match_len = min(match_len, size - len(out))
            for i in range(match_len):  # byte by byte: a match may overlap what it writes
                out.append(out[start + i])
    return bytes(out)
