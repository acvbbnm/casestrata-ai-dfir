"""Portable Executable files (.exe, .dll, .sys), read with ``pefile`` (docs/spec/05_DESIGN_SPEC.md
6.1). A static, read-only look: nothing is run, nothing is unpacked.

One file is one record (``pe:0``). Its time is the header's TimeDateStamp, which the linker writes
and anyone can change: a time of kind ``other``, never taken as when the file arrived.

    machine, characteristics, is_dll, subsystem, timestamp (epoch seconds; None when 0)
    md5, sha1, sha256, imphash
    sections [{name, virtual_size, raw_size, entropy}]
    imports [dll names], import_count (functions), exports (count)
    signed (the security directory holds something: a signature is there, not that it is valid)
    version {CompanyName, FileDescription, OriginalFilename, ProductName, FileVersion, InternalName}
    raw          the JSON of those fields: the file itself stays where it is

    not_pe          degraded, lost 1: pefile cannot read the headers
    pe_warnings     info: what pefile found odd (the first few as samples)
"""
from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

SIZE_MAX = 512 * 2**20
IMPORTS_MAX = 512
SECTIONS_MAX = 96
VERSION_KEYS = ("CompanyName", "FileDescription", "OriginalFilename", "ProductName", "FileVersion", "InternalName")
TEXT_MAX = 1024


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value).replace("\x00", "").strip()[:TEXT_MAX]


class PeParser:
    name = "pe"
    version = "1"
    artifacts = ("pe",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        if len(head) < 64 or head[:2] != b"MZ":
            return 0.0
        (offset,) = struct.unpack_from("<I", head, 0x3C)
        if offset + 4 <= len(head):
            return 0.9 if head[offset:offset + 4] == b"PE\x00\x00" else 0.0
        return 0.6 if name.lower().endswith((".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx")) else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """The fields of a record again: its raw record is their JSON (renormalize)."""
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        import pefile  # the wheel is imported where it is used

        with src.open() as handle:
            data = handle.read(SIZE_MAX + 1)
        if len(data) > SIZE_MAX:
            yield ParseIssue("not_pe", "pe:0", lost=1, sample="larger than is read")
            return
        try:
            pe = pefile.PE(data=data, fast_load=True)
        except Exception as exc:  # bytes an attacker may have written: whatever pefile raises
            yield ParseIssue("not_pe", "pe:0", lost=1, sample=f"{type(exc).__name__}: {exc}"[:200])
            return
        try:
            fields = _fields(pe, data)
        finally:
            pe.close()
        warnings = pe.get_warnings()
        if warnings:
            yield ParseIssue("pe_warnings", "pe:0", severity="info", sample="; ".join(warnings[:3])[:400])
        yield RawRecord("pe:0", fields, orjson.dumps(fields))


def _fields(pe: Any, data: bytes) -> dict[str, Any]:
    import pefile

    header = pe.FILE_HEADER
    stamp = int(header.TimeDateStamp)
    out: dict[str, Any] = {
        "machine": pefile.MACHINE_TYPE.get(header.Machine, hex(header.Machine)),
        "characteristics": int(header.Characteristics),
        "is_dll": bool(header.Characteristics & 0x2000),
        "subsystem": pefile.SUBSYSTEM_TYPE.get(getattr(pe.OPTIONAL_HEADER, "Subsystem", 0), None)
        if hasattr(pe, "OPTIONAL_HEADER") else None,
        "timestamp": stamp or None,
        "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sections": [{"name": _text(s.Name), "virtual_size": int(s.Misc_VirtualSize), "raw_size": int(s.SizeOfRawData),
                      "entropy": round(float(s.get_entropy()), 3)} for s in pe.sections[:SECTIONS_MAX]],
    }
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                               pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                                               pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
                                               pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    except Exception:  # a directory pefile cannot read: what the headers said is kept
        pass
    imports = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    out["imports"] = [_text(entry.dll) for entry in imports[:IMPORTS_MAX]]
    out["import_count"] = sum(len(entry.imports) for entry in imports)
    try:
        out["imphash"] = pe.get_imphash() or None
    except Exception:
        out["imphash"] = None
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    out["exports"] = len(exports.symbols) if exports is not None else 0
    try:
        security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        out["signed"] = bool(security.VirtualAddress and security.Size)
    except (AttributeError, IndexError):
        out["signed"] = False
    version: dict[str, str] = {}
    for info in getattr(pe, "FileInfo", None) or []:
        for entry in info:
            for table in getattr(entry, "StringTable", []):
                for key, value in table.entries.items():
                    name = _text(key)
                    if name in VERSION_KEYS and name not in version:
                        version[name] = _text(value)
    out["version"] = version
    out["original_file_name"] = version.get("OriginalFilename")
    return out
