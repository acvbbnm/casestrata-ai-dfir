"""NTFS change journal ``$UsnJrnl:$J``, read in pure Python (docs/spec/05_DESIGN_SPEC.md 6.1).

``$J`` is a sparse stream: what a copy holds is mostly zeroes before the records that are still
there. Records are USN_RECORD_V2 or V3 (the fixed layouts of the Windows SDK), 8-byte aligned, and a
record never crosses a 4 KiB page; zeroes fill the end of a page. A record is a row of ``usn_rows``:

    usn                           its update sequence number (its offset in the journal)
    ts                            the time, a FILETIME integer
    entry, sequence               the file it is about (the low 64 bits of a V3 reference)
    parent_entry, parent_sequence its folder
    name                          the file name
    reason, attr                  the USN_REASON_* and FILE_ATTRIBUTE_* masks
    major                         2 or 3

``raw`` is the record's bytes. ``record_ref`` is ``usn:<usn>``.

    bad_record        bytes that are no record, up to the next place that looks like one (lost 1 each)
    truncated_record  a record cut off by the end of the file (lost 1)
    usn_out_of_order  a USN not above the one before: a record seen twice or garbage that parsed (lost 1)
    usn_v4            range-tracking records (V4); they follow V3 records and are not read (info)
    wide_file_id      a V3 reference with its high half set (ReFS); entry and sequence are the low half (info)
"""
from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from typing import TYPE_CHECKING

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

NAMES = frozenset({"$j", "$usnjrnl:$j", "$usnjrnl%3a$j", "$usnjrnl_$j", "usnjrnl_j"})
CHUNK = 1 << 20
PAGE = 4096
RECORD_MAX = PAGE
_HEAD = struct.Struct("<IHH")
_V2 = struct.Struct("<QQqQIIIIHH")    # after the head: file, parent, usn, time, reason, source, security, attrs,
_V3 = struct.Struct("<QQQQqQIIIIHH")  # name length, name offset (V3: 128-bit references)
_LOW48 = (1 << 48) - 1
_NONZERO = re.compile(rb"[^\x00]")


def _plausible(buffer: bytes | memoryview, at: int) -> bool:
    if len(buffer) - at < _HEAD.size:
        return False
    length, major, minor = _HEAD.unpack_from(buffer, at)
    return major in (2, 3, 4) and minor == 0 and 60 <= length <= RECORD_MAX and length % 8 == 0


class UsnParser:
    name = "usn"
    version = "1"
    artifacts = ("usn",)
    origin = "original"
    fidelity = "structured"
    root_bound = True   # its records name no machine: the same bytes in another collection are that collection's

    def sniff(self, head: bytes, name: str) -> float:
        if name.lower() not in NAMES:
            return 0.0
        start = len(head) - len(head.lstrip(b"\x00"))
        start -= start % 8
        if start == len(head) or _plausible(head, start):  # all zeroes (sparse), or a record where data begins
            return 0.9
        return 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        last: int | None = None
        with src.open() as handle:
            buffer, base, at = b"", 0, 0  # base: offset of buffer[0] in the file; at: always 8-aligned
            eof = bad = False             # bad: inside bytes that are no record
            while True:
                if not eof and len(buffer) - at < RECORD_MAX:
                    more = handle.read(CHUNK)
                    eof = not more
                    buffer, base, at = buffer[at:] + more, base + at, 0
                left = len(buffer) - at
                if left == 0:
                    break
                if left < 8:  # only at the end of the file
                    if buffer[at:].strip(b"\x00") and not bad:
                        yield ParseIssue("truncated_record", f"off:{base + at}", "extraction", "degraded", lost=1)
                    break
                length = _HEAD.unpack_from(buffer, at)[0]
                if length == 0:
                    # Zeroes: the sparse start, or the end of a page. Step to where data begins again.
                    hit = _NONZERO.search(buffer, at)
                    to = hit.start() if hit else len(buffer)
                    at += max((to - at) // 8 * 8, 8) if hit else (to - at) // 8 * 8
                    bad = False
                    continue
                if not _plausible(buffer, at):
                    if not bad:
                        yield ParseIssue("bad_record", f"off:{base + at}", "extraction", "degraded", lost=1)
                        bad = True
                    at += 8
                    continue
                if left < length:  # only at the end of the file: a record is never longer than RECORD_MAX
                    yield ParseIssue("truncated_record", f"off:{base + at}", "extraction", "degraded", lost=1)
                    break
                bad = False
                data = bytes(buffer[at:at + length])
                at += length
                record = self._record(data, base + at - length)
                if isinstance(record, ParseIssue):
                    yield record
                    continue
                usn = record.fields["usn"]
                if last is not None and usn <= last:
                    # Compared with the record before, not with the last one kept: one garbage record
                    # with a large USN would otherwise make every record after it out of order.
                    last = usn
                    yield ParseIssue("usn_out_of_order", record.record_ref, "extraction", "degraded", lost=1)
                    continue
                last = usn
                if record.fields.pop("_wide"):
                    yield ParseIssue("wide_file_id", record.record_ref, "extraction", "info")
                yield record

    @staticmethod
    def _record(data: bytes, offset: int) -> RawRecord | ParseIssue:
        length, major, _ = _HEAD.unpack_from(data, 0)
        if major == 4:
            return ParseIssue("usn_v4", f"off:{offset}", "extraction", "info")
        wide = False
        try:
            if major == 2:
                file_ref, parent_ref, usn, ts, reason, _, _, attrs, name_len, name_off = _V2.unpack_from(data, 8)
            else:
                (file_ref, file_high, parent_ref, parent_high, usn, ts, reason, _, _, attrs, name_len,
                 name_off) = _V3.unpack_from(data, 8)
                wide = bool(file_high or parent_high)
        except struct.error:
            return ParseIssue("bad_record", f"off:{offset}", "extraction", "degraded", lost=1)
        if name_off + name_len > length or name_len % 2 or usn < 0:
            return ParseIssue("bad_record", f"off:{offset}", "extraction", "degraded", lost=1)
        name = data[name_off:name_off + name_len].decode("utf-16-le", "surrogatepass")
        try:
            name.encode("utf-8")
        except UnicodeEncodeError:  # a lone surrogate: NTFS names are not checked UTF-16
            name = data[name_off:name_off + name_len].decode("utf-16-le", "replace")
        fields = {"usn": usn, "ts": ts if 0 < ts < 1 << 63 else None, "entry": file_ref & _LOW48, "sequence": file_ref >> 48,
                  "parent_entry": parent_ref & _LOW48, "parent_sequence": parent_ref >> 48, "name": name,
                  "reason": reason, "attr": attrs, "major": major, "_wide": wide}
        return RawRecord(f"usn:{usn}", fields, data)
