"""Jump Lists (docs/spec/05_DESIGN_SPEC.md 6.1.1, F4): what a user opened with a program, per program.

    *.automaticDestinations-ms   a compound file ([MS-CFB], ``cfb.py``): one shell link ([MS-SHLLINK])
                                 per stream named by its entry number in hex, and ``DestList``, which
                                 says for each entry when it was last used, how often, and whether
                                 it was pinned
    *.customDestinations-ms      the shell links a program pinned or listed, one after another

One record per shell link, read with the LNK parser (``windows_lnk.py``): the target and its three
times, and from DestList the last use, the count and the pin. The file name before the extension is
the program's AppID. The raw record of a link is its bytes.

DestList's entry layout differs between Windows 7 (version 1) and Windows 10 and 11 (versions 3, 4);
both are read from the published descriptions. An entry that does not fit its version's layout is
passed over and said once (``destlist_unreadable``, info): the links are still read.
"""
from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.cfb import CfbError, Compound
from casestrata.core.parsers.windows_lnk import HEADER, LnkParser

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

FILE_MAX = 64 * 2**20
LINKS_MAX = 10_000


def _destlist(data: bytes) -> tuple[dict[int, dict[str, Any]], bool]:
    """Entry number -> {last_used, count, pinned, path, host}; and whether every entry read."""
    if len(data) < 32:
        return {}, False
    version, count = struct.unpack_from("<II", data, 0)
    # (entry number, last used FILETIME, pin, access count or None, path length) offsets per version
    layout = (0x58, 0x64, 0x6C, None, 0x70) if version == 1 else (0x58, 0x64, 0x6C, 0x74, 0x80)
    out, at, whole = {}, 32, True
    for _ in range(min(count, LINKS_MAX)):
        if at + layout[4] + 2 > len(data):
            whole = False
            break
        number = struct.unpack_from("<I", data, at + layout[0])[0]
        used = struct.unpack_from("<Q", data, at + layout[1])[0]
        pin = struct.unpack_from("<i", data, at + layout[2])[0]
        uses = struct.unpack_from("<I", data, at + layout[3])[0] if layout[3] is not None else None
        length = struct.unpack_from("<H", data, at + layout[4])[0]
        end = at + layout[4] + 2 + length * 2
        if length > 32767 or end > len(data):
            whole = False
            break
        host = data[at + 0x48:at + 0x58].split(b"\x00", 1)[0].decode("ascii", "replace")
        out[number] = {"last_used": used or None, "pinned": pin >= 0, "uses": uses, "host": host or None,
                       "dest_path": data[at + layout[4] + 2:end].decode("utf-16-le", "replace")}
        at = end + (4 if version >= 3 else 0)
    return out, whole


class JumpListParser:
    name = "jumplist"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("jumplist",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        low = name.lower()
        if low.endswith(".automaticdestinations-ms") and head[:8] == bytes.fromhex("d0cf11e0a1b11ae1"):
            return 0.95
        return 0.9 if low.endswith(".customdestinations-ms") else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        return None   # a link's bytes alone do not say its DestList entry: the stored fields stay

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            data = handle.read(FILE_MAX + 1)
        if len(data) > FILE_MAX:   # said, and only that much is read
            yield ParseIssue("file_too_large", "file:0", lost=1, sample=f"more than {FILE_MAX} bytes")
            data = data[:FILE_MAX]
        app = ctx.name.split(".", 1)[0].lower()
        if data[:8] == bytes.fromhex("d0cf11e0a1b11ae1"):
            yield from self._automatic(data, app, ctx)
        else:
            yield from self._custom(data, app, ctx)

    def _automatic(self, data: bytes, app: str, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        try:
            compound = Compound(data)
            streams = compound.streams()
        except (CfbError, struct.error) as exc:
            yield ParseIssue("not_compound_file", "cfb:0", lost=1, sample=str(exc)[:200])
            return
        dest: dict[int, dict[str, Any]] = {}
        for entry in streams:
            if entry.name == "DestList":
                try:
                    dest, whole = _destlist(compound.read(entry))
                except (CfbError, struct.error):
                    dest, whole = {}, False
                if not whole:
                    yield ParseIssue("destlist_unreadable", "stream:DestList", severity="info")
        for entry in streams:
            if entry.name == "DestList":
                continue
            try:
                raw = compound.read(entry)
                number = int(entry.name, 16)
            except (CfbError, ValueError) as exc:
                yield ParseIssue("stream_unreadable", f"stream:{entry.name}", lost=1, sample=str(exc)[:120])
                continue
            fields = _link(raw, ctx)
            if fields is None:
                yield ParseIssue("not_lnk", f"stream:{entry.name}", lost=1)
                continue
            fields.update({"kind": "jumplist_entry", "app_id": app, "entry": number, **dest.get(number, {})})
            yield RawRecord(f"stream:{entry.name}", fields, raw)

    def _custom(self, data: bytes, app: str, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        starts = []
        at = data.find(HEADER)
        while at >= 0 and len(starts) < LINKS_MAX:
            starts.append(at)
            at = data.find(HEADER, at + len(HEADER))
        for i, start in enumerate(starts):
            raw = data[start:starts[i + 1] if i + 1 < len(starts) else len(data)]
            fields = _link(raw, ctx)
            if fields is None:
                yield ParseIssue("not_lnk", f"off:{start}", lost=1)
                continue
            fields.update({"kind": "jumplist_entry", "app_id": app, "position": i})
            yield RawRecord(f"off:{start}", fields, raw)


def _link(raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
    from casestrata.core.accessor.source import SpooledSource as _Source

    found = [r for r in LnkParser().parse(_Source(hashlib.sha256(raw).digest(), len(raw), raw), ctx)
             if isinstance(r, RawRecord)]
    if not found:
        return None
    fields = dict(found[0].fields)
    fields.pop("details", None)     # the wheel's whole reading: the fields above say what matters
    return fields
