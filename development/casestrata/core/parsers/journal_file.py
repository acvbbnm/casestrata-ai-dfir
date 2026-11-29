"""The systemd journal's own files (``*.journal``, ``*.journal~``), in pure Python, written from the
public description of the format (systemd, docs/JOURNAL_FILE_FORMAT.md) (design spec 6.1.1, F6).

A journal file is a header and then objects, each 8-byte aligned, each with a 16-byte object header
(type, flags, size). An ENTRY object is one log entry: its sequence number, its wall-clock time
(microseconds since the epoch, UTC), its monotonic time and boot, and a list of DATA objects, each a
``FIELD=value`` payload that may be compressed (XZ, LZ4 or ZSTD, per the object's flags). Files of
the compact layout (a header flag) store the DATA offsets in four bytes instead of eight and put
their payloads eight bytes later.

The objects are read in the order they are in the file, which is the order the entries were written.
An entry is given the fields ``journalctl -o json`` gives it: its own fields (a field that appears
twice becomes a list), ``__REALTIME_TIMESTAMP``, ``__MONOTONIC_TIMESTAMP``, ``__SEQNUM``, ``_BOOT_ID``,
and what ``linux.classify`` reads from ``MESSAGE``, under ``cs_`` (as ``linux.JournalParser`` does),
so that the ``journald`` mappings read both alike. ``raw`` is the fields as JSON (the entry's bytes
are spread over objects that other entries share); ``fields_of`` reads them back.

What is not read is said: a payload that does not decompress (``journal_field_unreadable``), ZSTD
without the ``zstandard`` package (``zstd_unavailable``), a file that ends inside an object
(``journal_truncated``, as a journal still being written or copied mid-write does), header flags
of a later format (``journal_format_unknown``).
"""
from __future__ import annotations

import lzma
import struct
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.linux import classify
from casestrata.core.parsers.lz4 import Lz4Error, journal_blob

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

SIGNATURE = b"LPKSHHRH"
FILE_MAX = 1024 * 2**20      # journald's own default limit is far below this
FIELDS_MAX = 4096            # fields of one entry
UNPACKED_MAX = 64 * 2**20    # what one compressed field may unpack to (XZ, LZ4 and ZSTD alike)
CACHE_MAX = 200_000          # decoded DATA payloads kept for the entries that share them

OBJECT_DATA, OBJECT_ENTRY = 1, 3
COMPRESSED_XZ, COMPRESSED_LZ4, COMPRESSED_ZSTD = 1, 2, 4          # object flags
INCOMPATIBLE_KNOWN = 0x1F    # XZ, LZ4, KEYED_HASH, ZSTD, COMPACT
INCOMPATIBLE_COMPACT = 0x10


def _zstd(payload: bytes) -> bytes | None:
    try:
        import zstandard
    except ImportError:
        return None
    return zstandard.ZstdDecompressor().decompress(payload, max_output_size=64 * 2**20)


class JournalFileParser:
    name = "journal_file"
    version = "2"   # what linux.classify reads since syslog 4 (F14)
    artifacts = ("journald",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.95 if head[:8] == SIGNATURE else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            data = handle.read(FILE_MAX + 1)
        if len(data) > FILE_MAX:
            yield ParseIssue("journal_too_large", "file:0", lost=1)
            return
        if len(data) < 240 or data[:8] != SIGNATURE:
            yield ParseIssue("journal_truncated", "file:0", lost=1, sample=data[:16].hex())
            return
        incompatible = struct.unpack_from("<I", data, 12)[0]
        if incompatible & ~INCOMPATIBLE_KNOWN:
            yield ParseIssue("journal_format_unknown", "file:0", lost=1, sample=f"{incompatible:#x}")
            return
        compact = bool(incompatible & INCOMPATIBLE_COMPACT)
        header_size, arena_size = struct.unpack_from("<QQ", data, 88)
        tail = struct.unpack_from("<Q", data, 136)[0]
        limit = min(len(data), header_size + arena_size) if arena_size else len(data)
        payloads: dict[int, tuple[bytes, bytes] | None] = {}
        problems: set[str] = set()
        at = header_size
        while at + 16 <= limit:
            kind, flags = data[at], data[at + 1]
            size = struct.unpack_from("<Q", data, at + 8)[0]
            if kind == 0 or size < 16:
                break                                  # unused space after the last object
            if at + size > len(data):
                yield ParseIssue("journal_truncated", f"obj:{at}", lost=1 if kind == OBJECT_ENTRY else 0,
                                 severity="degraded")
                break
            if kind == OBJECT_ENTRY:
                record = self._entry(data, at, size, compact, payloads, problems)
                if record is not None:
                    yield record
                for reason in sorted(problems):
                    yield ParseIssue(reason, f"entry:{at}", severity="degraded")
                problems.clear()
                if len(payloads) > CACHE_MAX:
                    payloads.clear()
            if tail and at >= tail:
                break
            at += (size + 7) & ~7

    def _payload(self, data: bytes, offset: int, compact: bool,
                 problems: set[str]) -> tuple[bytes, bytes] | None:
        if offset + 64 > len(data) or data[offset] != OBJECT_DATA:
            problems.add("journal_field_unreadable")
            return None
        size = struct.unpack_from("<Q", data, offset + 8)[0]
        start = offset + (72 if compact else 64)
        end = offset + size
        if end > len(data) or end < start:
            problems.add("journal_field_unreadable")
            return None
        body, flags = data[start:end], data[offset + 1]
        try:
            if flags & COMPRESSED_XZ:
                inflate = lzma.LZMADecompressor()
                body = inflate.decompress(body, max_length=UNPACKED_MAX)
                if not inflate.eof:      # larger than a field may unpack to, or cut: that field is lost
                    problems.add("journal_field_unreadable")
                    return None
            elif flags & COMPRESSED_LZ4:
                body = journal_blob(body)
            elif flags & COMPRESSED_ZSTD:
                unpacked = _zstd(body)
                if unpacked is None:
                    problems.add("zstd_unavailable")
                    return None
                body = unpacked
        except (lzma.LZMAError, Lz4Error, Exception):   # noqa: B014 - zstandard raises its own error type
            problems.add("journal_field_unreadable")
            return None
        key, sep, value = body.partition(b"=")
        if not sep or not key:
            problems.add("journal_field_unreadable")
            return None
        return key, value

    def _entry(self, data: bytes, at: int, size: int, compact: bool,
               payloads: dict[int, tuple[bytes, bytes] | None], problems: set[str]) -> RawRecord | None:
        if size < 64:
            problems.add("journal_entry_unreadable")
            return None
        seqnum, realtime, monotonic = struct.unpack_from("<QQQ", data, at + 16)
        boot = data[at + 40:at + 56].hex()
        step = 4 if compact else 16
        fields: dict[str, Any] = {}
        count = 0
        for item in range(at + 64, at + size - step + 1, step):
            if count >= FIELDS_MAX:
                problems.add("journal_entry_cut")
                break
            offset = struct.unpack_from("<I" if compact else "<Q", data, item)[0]
            if offset not in payloads:
                payloads[offset] = self._payload(data, offset, compact, problems)
            found = payloads[offset]
            if found is None:
                continue
            count += 1
            key = found[0].decode("utf-8", "replace")
            value = found[1].decode("utf-8", "replace")
            if key in fields:
                fields[key] = (fields[key] if isinstance(fields[key], list) else [fields[key]]) + [value]
            else:
                fields[key] = value
        fields.update({"__REALTIME_TIMESTAMP": str(realtime), "__MONOTONIC_TIMESTAMP": str(monotonic),
                       "__SEQNUM": str(seqnum), "_BOOT_ID": boot})
        message = fields.get("MESSAGE")
        program = fields.get("SYSLOG_IDENTIFIER") or fields.get("_COMM")
        found = classify(program if isinstance(program, str) else None, message if isinstance(message, str) else None)
        fields.update({f"cs_{k}": v for k, v in found.items()})
        return RawRecord(f"entry:{at}", fields, orjson.dumps(fields, option=orjson.OPT_SORT_KEYS))
