"""NTFS ``$MFT``, read with the ``mft`` wheel (docs/spec/05_DESIGN_SPEC.md 6.1, 7.2 "파일시스템").

A record is one name of one file: the writer makes it a row of ``fs_rows``, not an event. A file
with two hard links is two records (``ordinal`` 0 and 1); its DOS 8.3 name is not a record of its own
but ``short_name`` of the name it shortens. The fields:

    entry, sequence, ordinal         the place: MFT entry number, its sequence number, which name
    parent_entry, parent_sequence    the folder this name is in
    name, path                       the name; the path from the root, as far as it can be followed
    in_use, is_dir                   the entry's flags
    size                             of the unnamed $DATA, or as $FILE_NAME says when that is not resident
    si, fn                           [created, modified, changed, accessed] as FILETIME integers, from the
                                     bytes of $STANDARD_INFORMATION and of this $FILE_NAME (the wheel's
                                     date objects stop at microseconds; 100 ns steps are what shows a
                                     time that was set by hand)
    si_flags, hard_links, namespace  as the record has them

``raw`` is empty: an MFT record is a fixed-size block that is read again from the source by its
lineage and entry number (decision item 6), so it is not copied into the database.

    record_unreadable   an entry the wheel could not parse (lost 1, degraded)
    attribute_unreadable  an attribute of an entry it could not parse; the entry is a record with the
                        rest (degraded)
    bad_fixup           an entry whose update sequence did not match: a torn write (degraded; read as is)
    extension_record    an entry that holds attributes of another (info; its names are not read)
"""
from __future__ import annotations

import struct
import warnings
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

MAGIC = b"FILE"
ROOT = 5
UNRESOLVED = ("[UNKNOWN]", "[Orphaned]")  # what the wheel writes for a folder it cannot name
SI, FN, DATA = 0x10, 0x30, 0x80
USA_OFFSETS = (bytes((0x30, 0)), bytes((0x2A, 0)))  # where a FILE record keeps its update sequence: NTFS 3.1, 3.0
DOS = "DOS"  # a namespace whose name is only the 8.3 form of another
_TIMES = struct.Struct("<QQQQ")


def _times(raw: bytes | None, at: int) -> list[int | None] | None:
    """Four FILETIMEs; 0, and what does not fit a signed 64-bit integer (no frame carries it), are None."""
    if raw is None or len(raw) < at + _TIMES.size:
        return None
    return [value if 0 < value < 1 << 63 else None for value in _TIMES.unpack_from(raw, at)]


def _ref(entry: int, sequence: int, ordinal: int) -> str:
    return f"mft:{entry}-{sequence}" if ordinal == 0 else f"mft:{entry}-{sequence}/{ordinal}"


class MftParser:
    name = "mft"
    version = "1"
    artifacts = ("mft",)
    origin = "original"
    fidelity = "structured"
    root_bound = True   # its records name no machine: the same bytes in another collection are that collection's

    def sniff(self, head: bytes, name: str) -> float:
        # Entry 0 is the $MFT's own record; a file of FILE records under another name is one too.
        # The update sequence is at 0x30 since NTFS 3.1 (XP), which put the record number before it,
        # and at 0x2A in NTFS 3.0 (Windows 2000): both are an $MFT.
        return 0.95 if head.startswith(MAGIC) and len(head) >= 48 and head[4:6] in USA_OFFSETS else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        import mft  # the wheel; imported here so that sniffing in the engine does not load it

        with src.open() as handle:
            parser = mft.PyMftParser(handle, skip_errors=True)
            paths: dict[int, tuple[int, str | None]] = {}  # entry -> (sequence, path), of folders seen
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", RuntimeWarning)
                for entry in parser.entries():
                    yield from self._issues(caught)
                    yield from self._entry(parser, entry, paths, caught)
                yield from self._issues(caught)

    @staticmethod
    def _issues(caught: list[warnings.WarningMessage]) -> Iterator[ParseIssue]:
        while caught:
            message = caught.pop(0)
            if issubclass(message.category, RuntimeWarning):
                yield ParseIssue("record_unreadable", "", "extraction", "degraded", lost=1,
                                 sample=str(message.message)[:200])

    def _entry(self, parser: Any, entry: Any, paths: dict[int, tuple[int, str | None]],
               caught: list[warnings.WarningMessage]) -> Iterator[RawRecord | ParseIssue]:
        number, sequence = entry.entry_id, entry.sequence
        if entry.base_entry_id:
            yield ParseIssue("extension_record", _ref(number, sequence, 0), "extraction", "info")
            return
        if not entry.valid_fixup:
            yield ParseIssue("bad_fixup", _ref(number, sequence, 0), "extraction", "degraded")
        si = si_flags = data_size = None
        names: list[Any] = []
        broken = None
        for attribute in entry.attributes():
            try:
                code = attribute.type_code
                if code == SI and si is None:
                    si = _times(attribute.raw_value, 0)
                    raw = attribute.raw_value
                    si_flags = struct.unpack_from("<I", raw, 32)[0] if raw is not None and len(raw) >= 36 else None
                elif code == FN:
                    names.append((attribute.attribute_content, attribute.raw_value))
                elif code == DATA and not attribute.name and data_size is None and attribute.is_resident:
                    # data_size is the length of the attribute record, header included: the content's is its own
                    raw = attribute.raw_value
                    data_size = len(raw) if raw is not None else None
            except (OSError, ValueError, RuntimeError, struct.error) as exc:
                # The wheel reads an attribute's content when asked, and raises on one that points
                # outside its record: that attribute is lost, the entry is not.
                broken = broken or f"{type(exc).__name__}: {exc}"
        if broken is not None:
            yield ParseIssue("attribute_unreadable", _ref(number, sequence, 0), "extraction", "degraded",
                             sample=broken[:200])
        if any(issubclass(m.category, RuntimeWarning) for m in caught):
            # An attribute the wheel could not parse: the entry is still a record, with what was read.
            yield ParseIssue("attribute_unreadable", _ref(number, sequence, 0), "extraction", "degraded",
                             sample=str(caught[0].message)[:200])
            caught.clear()
        kept = [(content, raw) for content, raw in names if str(content.namespace) != DOS] or names[:1]
        short = next((str(content.name) for content, _ in names if str(content.namespace) == DOS), None)
        is_dir = bool(entry.is_dir)
        if not kept:  # an entry without a name still is an entry
            kept = [(None, None)]
        for ordinal, (content, raw) in enumerate(kept):
            name = str(content.name) if content is not None else ""
            parent = content.parent_entry_id if content is not None else None
            parent_seq = content.parent_entry_sequence if content is not None else None
            # Through the folder of this very name, for the first name as for the others: the wheel's
            # full_path prefers the Win32 name, which may be another name of the entry.
            path = self._path(parser, paths, parent, parent_seq, name)
            size = None if is_dir else (data_size if data_size is not None else
                                        (content.logical_size if content is not None else None))
            fields = {"entry": number, "sequence": sequence, "ordinal": ordinal, "parent_entry": parent,
                      "parent_sequence": parent_seq, "name": name, "path": path or None,
                      "in_use": bool(entry.is_allocated), "is_dir": is_dir, "size": size,
                      "si": si, "fn": _times(raw, 8), "si_flags": si_flags, "hard_links": entry.hard_link_count,
                      "namespace": str(content.namespace) if content is not None else None,
                      "short_name": short if ordinal == 0 else None}
            yield RawRecord(_ref(number, sequence, ordinal), fields, b"")

    @staticmethod
    def _path(parser: Any, paths: dict[int, tuple[int, str | None]], parent: int | None, parent_seq: int | None,
              name: str) -> str | None:
        """The path of a second name, through its own folder. None when that folder's entry is gone
        or has been reused (another sequence number)."""
        if parent is None:
            return None
        if parent == ROOT:
            return name
        if parent not in paths:
            folder = parser.get_entry(parent) if parent < parser.number_of_entries() else None
            paths[parent] = (folder.sequence, folder.full_path) if folder is not None else (-1, None)
        seq, folder_path = paths[parent]
        if seq != parent_seq or not folder_path or any(mark in folder_path for mark in UNRESOLVED):
            return None
        return folder_path + "\\" + name
