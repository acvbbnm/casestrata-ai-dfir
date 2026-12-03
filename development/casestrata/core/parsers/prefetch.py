"""Windows Prefetch files (.pf), in pure Python (docs/spec/05_DESIGN_SPEC.md 6.1).

One file is one record: the program, how many times it ran, the last times it ran (one on Windows
XP and 7, up to eight from Windows 8), the files it loaded and the volumes they were on. Windows 10
and later keep the file compressed in a ``MAM`` container (LZ77+Huffman, ``xpress.py``).

Formats read, by the version at the start of the SCCA header:

    17  Windows XP, 2003      last run at 0x78, run count at 0x90, volume entries of 40 bytes
    23  Vista, 7              last run at 0x80, run count at 0x98, volume entries of 104 bytes
    26  Windows 8.x           8 last runs at 0x80, run count at 0xD0, volume entries of 104 bytes
    30  Windows 10, 11        as 26 with volume entries of 96 bytes; the run count is at 0xC8 when the
    31                        metrics array starts at 0x128 (a shorter file information block), else 0xD0

The offsets are those of the public descriptions of the format. Versions 30 and 31 were not checked
against a Prefetch file of this PC (C:\\Windows\\Prefetch could not be read).

    record_ref   pf:0 (a Prefetch file holds one record)
    fields       version, executable, prefetch_hash (8 hex digits), run_count, last_runs [FILETIME],
                 executable_path (the loaded file whose name is the executable's), files [path],
                 volumes [{path, serial, created}], compressed
    raw          the bytes of the file as they are (compressed or not)

    not_prefetch       degraded, lost 1: no SCCA header where one should be
    unknown_version    degraded, lost 1
    decompress_failed  degraded, lost 1: the MAM container does not hold what it says
    bad_section        degraded: a section points outside the file; the rest is kept
"""
from __future__ import annotations

import struct
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.xpress import XpressError, decompress

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

SCCA = b"SCCA"
MAM = b"MAM"
SIZE_MAX = 64 * 2**20     # a Prefetch file is tens of KiB; a container that says more is not one
FILES_MAX = 4096
NAME_CHARS = 30           # the executable name field: 60 bytes of UTF-16
# version -> (last run offset, number of last runs, run count offset, volume entry size)
LAYOUTS = {17: (0x78, 1, 0x90, 40), 23: (0x80, 1, 0x98, 104), 26: (0x80, 8, 0xD0, 104),
           30: (0x80, 8, 0xD0, 96), 31: (0x80, 8, 0xD0, 96)}
SHORT_INFO_METRICS = 0x128   # versions 30/31: metrics right after a file information block of 212 bytes


def _u32(data: bytes, at: int) -> int:
    return struct.unpack_from("<I", data, at)[0]


def _u64(data: bytes, at: int) -> int:
    return struct.unpack_from("<Q", data, at)[0]


def _utf16(data: bytes) -> str:
    return data.decode("utf-16-le", errors="replace").split("\x00", 1)[0]


class PrefetchParser:
    name = "prefetch"
    version = "1"
    artifacts = ("prefetch",)
    origin = "original"
    fidelity = "structured"
    root_bound = True   # its records name no machine: the same bytes in another collection are that collection's

    def sniff(self, head: bytes, name: str) -> float:
        if len(head) >= 8 and head[4:8] == SCCA and _u32(head, 0) in LAYOUTS:
            return 0.95
        if head[:3] == MAM and len(head) >= 8 and name.lower().endswith(".pf"):
            return 0.95
        return 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """The fields again: the raw record is the whole file (renormalize)."""
        from casestrata.core.accessor.source import SpooledSource as _Source
        import hashlib as _hashlib

        found = [r for r in self.parse(_Source(_hashlib.sha256(raw).digest(), len(raw), raw), ctx)
                 if isinstance(r, RawRecord)]
        return dict(found[0].fields) if found else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            raw = handle.read(SIZE_MAX + 1)
        if len(raw) > SIZE_MAX:
            yield ParseIssue("not_prefetch", "pf:0", lost=1, sample="larger than a Prefetch file is")
            return
        data, compressed = raw, False
        if raw[:3] == MAM:
            compressed = True
            try:
                data = _unpack(raw)
            except XpressError as exc:
                yield ParseIssue("decompress_failed", "pf:0", lost=1, sample=str(exc)[:200])
                return
        if len(data) < 84 or data[4:8] != SCCA:
            yield ParseIssue("not_prefetch", "pf:0", lost=1, sample=data[:8].hex())
            return
        version = _u32(data, 0)
        if version not in LAYOUTS:
            yield ParseIssue("unknown_version", "pf:0", lost=1, sample=str(version))
            return
        fields, issues = _read(data, version)
        fields["compressed"] = compressed
        yield from issues
        yield RawRecord("pf:0", fields, raw)


def _unpack(raw: bytes) -> bytes:
    if len(raw) < 8:
        raise XpressError("a MAM header shorter than 8 bytes")
    kind = raw[3]
    if kind & 0x0F != 4:  # 4: LZ77+Huffman; the high bit says a CRC32 follows the size
        raise XpressError(f"compression format {kind & 0x0F} is not LZ77+Huffman")
    size = _u32(raw, 4)
    if size > SIZE_MAX:
        raise XpressError(f"{size} bytes are more than a Prefetch file has")
    start = 12 if kind & 0x80 else 8
    return decompress(raw[start:], size)


def _read(data: bytes, version: int) -> tuple[dict[str, Any], list[ParseIssue]]:
    last_at, last_count, count_at, volume_size = LAYOUTS[version]
    issues: list[ParseIssue] = []
    if len(data) < 0x78:  # the section offsets end at 0x78: a file this short has none to read
        return ({"version": version, "executable": _utf16(data[16:16 + 2 * NAME_CHARS]),
                 "prefetch_hash": f"{_u32(data, 76):08X}", "run_count": None, "last_runs": [], "files": [],
                 "volumes": [], "executable_path": None}, [ParseIssue("bad_section", "pf:0", sample="file information")])
    metrics_at = _u32(data, 0x54)
    if version in (30, 31) and metrics_at == SHORT_INFO_METRICS:
        count_at = 0xC8
    fields: dict[str, Any] = {
        "version": version,
        "executable": _utf16(data[16:16 + 2 * NAME_CHARS]),
        "prefetch_hash": f"{_u32(data, 76):08X}",
    }
    end = count_at + 4
    if len(data) < end:
        issues.append(ParseIssue("bad_section", "pf:0", sample="file information"))
        fields.update(run_count=None, last_runs=[], files=[], volumes=[])
        return fields, issues
    fields["run_count"] = _u32(data, count_at)
    fields["last_runs"] = [t for t in (_u64(data, last_at + 8 * i) for i in range(last_count)) if 0 < t < 2**63]
    files = _strings(data, _u32(data, 0x64), _u32(data, 0x68))
    if files is None:
        issues.append(ParseIssue("bad_section", "pf:0", sample="file names"))
        files = []
    fields["files"] = files[:FILES_MAX]
    name = fields["executable"].lower()
    fields["executable_path"] = next((f for f in files if f.lower().rsplit("\\", 1)[-1] == name), None)
    volumes = _volumes(data, _u32(data, 0x6C), _u32(data, 0x70), _u32(data, 0x74), volume_size)
    if volumes is None:
        issues.append(ParseIssue("bad_section", "pf:0", sample="volumes"))
        volumes = []
    fields["volumes"] = volumes
    return fields, issues


def _strings(data: bytes, at: int, size: int) -> list[str] | None:
    if at + size > len(data):
        return None
    text = data[at:at + size].decode("utf-16-le", errors="replace")
    return [s for s in text.split("\x00") if s]


def _volumes(data: bytes, at: int, count: int, size: int, entry: int) -> list[dict[str, Any]] | None:
    if count == 0:
        return []
    if at + size > len(data) or count * entry > size or count > 64:
        return None
    out = []
    for i in range(count):
        base = at + i * entry
        path_at, chars = _u32(data, base), _u32(data, base + 4)
        created, serial = _u64(data, base + 8), _u32(data, base + 16)
        start = at + path_at
        path = _utf16(data[start:start + 2 * chars]) if start + 2 * chars <= len(data) else None
        out.append({"path": path, "serial": f"{serial:08X}", "created": created if 0 < created < 2**63 else None})
    return out
