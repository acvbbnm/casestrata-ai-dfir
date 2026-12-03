"""Windows shortcut files (.lnk), read with ``LnkParse3`` (docs/spec/05_DESIGN_SPEC.md 6.1, [MS-SHLLINK]).

One file is one record. Its three times are those of the link's target when the link was last
saved, read as FILETIME integers from the header (bytes 28-51) rather than from the wheel, whose
date objects stop at microseconds. Each time with a value is an event of its own (6.1, "시각 필드마다
이벤트 1개"): ``target_created``, ``target_modified``, ``target_accessed``.

    record_ref   lnk:0
    fields       target_created, target_modified, target_accessed (FILETIME or None), target_path,
                 arguments, working_dir, description, relative_path, icon_location, file_size,
                 drive_type, drive_serial, volume_label, net_name, machine_id (the tracker block),
                 details (everything the wheel read, as JSON)
    raw          the bytes of the file

    not_lnk            degraded, lost 1: no shell link header, or the wheel could not read the file
    details_unreadable degraded: the header was read, the rest of what the wheel reads was not
"""
from __future__ import annotations

import struct
import warnings
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

# HeaderSize 0x4C and LinkCLSID 00021401-0000-0000-C000-000000000046 ([MS-SHLLINK] 2.1)
HEADER = bytes.fromhex("4c0000000114020000000000c000000000000046")
SIZE_MAX = 1 * 2**20   # a shortcut is a few KiB
TEXT_MAX = 4096
TIMES = (("target_created", 28), ("target_accessed", 36), ("target_modified", 44))


def _filetime(data: bytes, at: int) -> int | None:
    value = struct.unpack_from("<Q", data, at)[0]
    return value if 0 < value < 2**63 else None


def _json(value: Any) -> Any:
    """What the wheel gives, in JSON terms: dates as ISO text, bytes as hex."""
    def default(obj: Any) -> Any:
        if isinstance(obj, (bytes, bytearray)):
            return bytes(obj).hex()
        return str(obj)
    return orjson.loads(orjson.dumps(value, default=default, option=orjson.OPT_NON_STR_KEYS))


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).replace("\x00", "").strip()
    return text[:TEXT_MAX] or None


class LnkParser:
    name = "lnk"
    version = "1"
    artifacts = ("lnk",)
    origin = "original"
    fidelity = "structured"
    root_bound = True   # its records name no machine: the same bytes in another collection are that collection's

    def sniff(self, head: bytes, name: str) -> float:
        return 0.95 if head[:20] == HEADER else 0.0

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
        if len(raw) > SIZE_MAX or len(raw) < 0x4C or raw[:20] != HEADER:
            yield ParseIssue("not_lnk", "lnk:0", lost=1, sample=raw[:20].hex())
            return
        from LnkParse3 import lnk_file  # the wheel is imported where it is used

        fields: dict[str, Any] = {name: _filetime(raw, at) for name, at in TIMES}
        fields["file_size"] = struct.unpack_from("<I", raw, 52)[0]
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            try:
                link = lnk_file(indata=raw)
                details = _json(link.get_json())
            except Exception as exc:  # bytes an attacker may have written: whatever the wheel raises
                yield ParseIssue("details_unreadable", "lnk:0", sample=f"{type(exc).__name__}: {exc}"[:200])
                details = None
        if caught and details is not None:  # the wheel skipped an extra data block it could not read
            yield ParseIssue("details_unreadable", "lnk:0", sample=str(caught[0].message)[:200])
        fields.update(_details(details))
        yield RawRecord("lnk:0", fields, raw)


def _details(details: Any) -> dict[str, Any]:
    if not isinstance(details, dict):
        return {"details": None}
    info = details.get("link_info") or {}
    location = info.get("location_info") or {}
    data = details.get("data") or {}
    extra = details.get("extra") or {}
    tracker = extra.get("DISTRIBUTED_LINK_TRACKER_BLOCK") or {}
    base = info.get("local_base_path_unicode") or info.get("local_base_path")
    suffix = info.get("common_path_suffix_unicode") or info.get("common_path_suffix")
    net = location.get("net_name_unicode") or location.get("net_name")
    if base:
        target = f"{base}{suffix or ''}"
    elif net:
        target = f"{net}\\{suffix}" if suffix else net
    else:
        target = None
    serial = location.get("drive_serial_number")  # the wheel writes hex(n); written as Prefetch does: 8 digits
    if isinstance(serial, str) and serial.lower().startswith("0x"):
        try:
            serial = f"{int(serial, 16):08X}"
        except ValueError:
            pass
    return {
        "target_path": _text(target),
        "arguments": _text(data.get("command_line_arguments")),
        "working_dir": _text(data.get("working_directory")),
        "description": _text(data.get("description")),
        "relative_path": _text(data.get("relative_path")),
        "icon_location": _text(data.get("icon_location")),
        "drive_type": _text(location.get("drive_type")),
        "drive_serial": _text(serial),
        "volume_label": _text(location.get("volume_label_unicode") or location.get("volume_label")),
        "net_name": _text(net),
        "machine_id": _text(tracker.get("machine_identifier")),
        "details": details,
    }
