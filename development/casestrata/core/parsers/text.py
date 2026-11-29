"""Generic text parser (docs/spec/05_DESIGN_SPEC.md 5.6, 6.1): a file no other parser knows, but
which reads as text, is kept line by line and can be searched (``fidelity='raw_only'``).

- One record per line. ``record_ref`` is the byte offset of the line, ``raw`` its bytes with the line
  ending, the only field is ``text``. Lines of nothing but whitespace or NUL give no record; every
  other byte of the file is in exactly one record.
- A line longer than ``LINE_MAX`` is cut into records of at most that size. Nothing is dropped, the
  cut is reported once per line (``long_line``).
- The encoding is told from the start of the file: UTF-8, or UTF-16 by its byte order mark or by the
  NUL in every other byte. A line that is not UTF-8 is tried as CP949 (``decoded_as:cp949``) and then
  read with the bad bytes replaced (``undecodable_bytes``). Both are guesses about the text only:
  ``raw`` always holds the bytes as they are.
"""
from __future__ import annotations

import codecs
from collections.abc import Iterator
from typing import TYPE_CHECKING, BinaryIO

from casestrata.core.parsers import HEAD_BYTES, ParseContext, ParseIssue, RawRecord

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

SCORE = 0.1          # below what any parser of a known format answers
LINE_MAX = 2**20     # bytes; even, so that a cut never splits a UTF-16 code unit
CHUNK = 2**20
FALLBACKS = ("cp949",)  # tried, in order, for a line that is not UTF-8
CONTROL_SHARE = 20   # text has at most one control character in this many bytes

_PLAIN = frozenset(b"\t\n\v\f\r\x1b")  # control characters found in ordinary logs (ESC: coloured output)
_BOMS = {"utf-8": codecs.BOM_UTF8, "utf-16-le": codecs.BOM_UTF16_LE, "utf-16-be": codecs.BOM_UTF16_BE}


def encoding_of(head: bytes) -> str | None:
    """``utf-8``, ``utf-16-le`` or ``utf-16-be`` when ``head`` starts a text file, else ``None``.

    ``utf-8`` stands for any encoding that keeps ASCII as it is; which one is settled per line.
    """
    if head.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return None  # FF FE 00 00 also starts with the UTF-16 mark
    for name, bom in _BOMS.items():
        if head.startswith(bom):
            return name
    if 0 in head:
        return _wide(head)
    odd = sum(1 for byte in head if (byte < 0x20 and byte not in _PLAIN) or byte == 0x7F)
    return "utf-8" if odd * CONTROL_SHARE <= len(head) else None


def _wide(head: bytes) -> str | None:
    """UTF-16 without a mark, told by text that is mostly ASCII: of each pair of bytes one is NUL at
    least half the time and the other hardly ever (U+AC00 has a NUL there, so not never)."""
    even, odd = head[0::2], head[1::2]
    for name, high, low in (("utf-16-le", odd, even), ("utf-16-be", even, odd)):
        if low and high.count(0) * 2 >= len(high) and low.count(0) * CONTROL_SHARE <= len(low):
            return name
    return None


def _find(buffer: bytes, newline: bytes, start: int, stop: int) -> int:
    """Where the next line ending starts in ``buffer[start:stop]``, or -1. In UTF-16 the two bytes
    of a line ending are one code unit: 0A 00 across two units is not one. ``buffer`` starts on a
    code unit (every piece ends on one, ``LINE_MAX`` being even)."""
    at = buffer.find(newline, start, stop)
    while at >= 0 and at % len(newline):
        at = buffer.find(newline, at + 1, stop)
    return at


def _pieces(handle: BinaryIO, newline: bytes, limit: int) -> Iterator[tuple[int, bytes, bool]]:
    """(offset, bytes, cut) for each line with its ending. A line of more than ``limit`` bytes comes
    as several pieces, all but the last with ``cut`` set. Holds ``limit`` plus one chunk at most."""
    unit = len(newline)
    buffer = b""
    offset = 0  # of buffer[0] in the file
    while True:
        chunk = handle.read(CHUNK)
        buffer += chunk
        start = 0
        while True:
            end = _find(buffer, newline, start, start + limit)
            if end >= 0:
                stop, cut = end + unit, False
            elif len(buffer) - start > limit:
                stop, cut = start + limit, True
                if unit == 1:
                    # Not in the middle of a UTF-8 character: its first byte goes to the next piece.
                    back = stop
                    while back > stop - 3 and buffer[back] & 0xC0 == 0x80:
                        back -= 1
                    if buffer[back] & 0xC0 != 0x80:
                        stop = back
            else:
                break
            yield offset + start, buffer[start:stop], cut
            start = stop
        buffer = buffer[start:]
        offset += start
        if not chunk:
            if buffer:
                yield offset, buffer, False
            return


def _decode(body: bytes, encoding: str) -> tuple[str, str]:
    """The text of a line and, when it was not plainly in ``encoding``, how it was read instead."""
    try:
        return body.decode(encoding), ""
    except UnicodeDecodeError:
        pass
    if encoding == "utf-8":
        for other in FALLBACKS:
            try:
                return body.decode(other), f"decoded_as:{other}"
            except UnicodeDecodeError:
                continue
    return body.decode(encoding, "replace"), "undecodable_bytes"


class TextParser:
    name = "text"
    version = "1"
    artifacts = ("text",)
    origin = "original"
    fidelity = "raw_only"

    def sniff(self, head: bytes, name: str) -> float:
        return SCORE if encoding_of(head) is not None else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, str] | None:
        """The text of a line again, from its bytes (renormalize; UTF-8 lines only, the encoding of the
        stream is not known from one line)."""
        text, how = _decode(raw, "utf-8")
        return {"text": text.rstrip("\r\n")} if not how else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        encoding = encoding_of(src.head(HEAD_BYTES)) or "utf-8"
        bom = _BOMS[encoding]
        inside = False  # in the later pieces of a line that was cut
        with src.open() as handle:
            for offset, piece, cut in _pieces(handle, "\n".encode(encoding), LINE_MAX):
                ref = f"off:{offset}"
                if cut and not inside:
                    yield ParseIssue("long_line", ref, severity="info")
                inside = cut
                body = piece[len(bom):] if offset == 0 and piece.startswith(bom) else piece
                text, how = _decode(body, encoding)
                text = text.rstrip("\r\n")
                if not text.replace("\x00", "").strip():
                    continue
                if how:
                    yield ParseIssue(how, ref, severity="info")
                yield RawRecord(ref, {"text": text}, piece)
