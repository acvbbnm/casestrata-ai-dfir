"""Disk images read in pure Python (decision 22, ADR 004, PHASE_F_PLAN F18). An image is a container like a
ZIP: each allocated file of each file system in it is a member, ``<image>!p<n>/<path>`` (``p<n>`` is the
partition, 1 based; a volume image with no partition table is ``p1``). A named NTFS stream is a member of
its own, ``p1/<path>:<stream name>``. The image is read, never written.

    containers   raw (``.dd``, ``.img``, ``.raw``, ``.001`` with ``.002`` ... beside it, ``-flat.vmdk``),
                 VHD fixed and dynamic (Microsoft's Virtual Hard Disk Image Format Specification), VHDX
                 fixed and dynamic ([MS-VHDX]), VMDK monolithic sparse and streamOptimized (VMware's Virtual
                 Disk Format 5.0), E01 (EWF version 1 as libewf documents it, ``.E02`` ... beside it: sections,
                 chunk tables, zlib chunks, the MD5 of the hash section checked against the media)
    partitions   MBR (with extended partitions), GPT (512- and 4096-byte sectors)
    file systems NTFS (runlists, resident data, attribute lists, sparse runs, LZNT1 compression, named
                 streams), ext2/3/4 (extents, block maps, inline data, hashed directories read as linear)

What is not read is said: the image as a whole (``Note``: a differencing disk needs its parent, a VMDK
descriptor names its extents in other files, a segment is missing, the image is damaged) or a partition
(``Unread``: BitLocker, LUKS and ext4 encryption; APFS, HFS+, XFS, Btrfs, FAT, exFAT and anything unknown have
no reader here; the EFI system partition and the Microsoft Reserved partition are named as what they are,
``efi_partition`` and ``reserved_partition``). An EFS-encrypted NTFS file is a blocked member. Unallocated space, deleted files, slack and
Volume Shadow Copies are not read.

The bytes of the image are chosen by whoever made it. Every count and offset taken from it is bounded by the
size of what it points into; a structure that does not hold is ``DiskError`` (or a ``struct.error`` and the
like, which ``walk`` takes as damage), never a crash of the engine.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zlib
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, BinaryIO, Union

from casestrata.core.accessor import triage

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

CHUNK = 1 << 20
SECTOR = 512
NAMES = (".dd", ".img", ".raw", ".001", ".e01", ".vhd", ".vhdx", ".avhdx", ".vmdk")
EWF_SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
SKIPPED = ("$badclus:$bad",)   # a sparse stream as large as the volume, of no content
HEARTBEAT_RECORDS = 4096       # records (or directories) between two heartbeats of the listing
COLLECTION_LOGS = ("_copylog.csv", "_skiplog.csv", "_consolelog.txt")      # KAPE's, at the root of its VHDX
DRIVE_FOLDERS = frozenset({"windows", "users", "$mft", "$extend", "programdata", "$recycle.bin"})
SYSTEM_ROOT = frozenset({"windows", "users", "program files", "programdata"})   # at the root of a system volume
DIRECTORIES_MAX = 5_000_000    # ext directories walked at most
_SPLIT_VMDK = re.compile(r"-s\d{3}\.vmdk$")


class DiskError(Exception):
    """An image, a partition or a file that is not read: ``reason`` is the ledger's code for why."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason, self.detail = reason, detail


@dataclass(frozen=True)
class Note:
    """Something about the image as a whole."""
    reason: str
    severity: str      # info, degraded or blocking
    detail: str = ""


@dataclass(frozen=True)
class Unread:
    """A partition that is not read, and why."""
    label: str
    reason: str
    detail: str = ""


@dataclass(frozen=True)
class FileEntry:
    path: str                                   # p<n>/<path in the file system> (in walk's output)
    size: int
    open: Callable[[], Iterator[bytes]] | None = field(default=None, repr=False, compare=False)
    written: float | None = None                # last write, UTC seconds
    reason: str | None = None                   # why it is not read (an EFS-encrypted file)


Found = Union[Note, Unread, FileEntry, None]    # None: the listing is still at work (a heartbeat)


# --- reading the spooled image ------------------------------------------------------------------------

class _Source:
    """Random reads over a spooled file. A handle is kept open only while a listing or a member is being
    read (``_open``), so the spool file can be removed whenever the engine is done with it (on Windows too)."""

    def __init__(self, source: SpooledSource) -> None:
        self._source, self.size = source, source.size
        self._handle: BinaryIO | None = None
        self._users = 0

    def enter(self) -> None:
        if self._users == 0:
            self._handle = self._source.open()
        self._users += 1

    def leave(self) -> None:
        self._users -= 1
        if self._users == 0 and self._handle is not None:
            self._handle.close()
            self._handle = None

    def read(self, at: int, size: int) -> bytes:
        if at < 0 or at >= self.size or size <= 0:
            return b""
        size = min(size, self.size - at)
        if self._handle is not None:
            self._handle.seek(at)
            return self._handle.read(size)
        with self._source.open() as handle:
            handle.seek(at)
            return handle.read(size)


@contextmanager
def _open(sources: Iterable[_Source]) -> Iterator[None]:
    held = list(sources)
    for one in held:
        one.enter()
    try:
        yield
    finally:
        for one in held:
            one.leave()


class Image:
    """The disk an image holds, as bytes from 0 to ``size``."""
    kind = "raw"
    size = 0

    def read(self, at: int, size: int) -> bytes:
        raise NotImplementedError


class Raw(Image):
    """A raw image, in one file or in several (``.001``, ``.002`` ...) read one after the other."""

    def __init__(self, sources: list[_Source]) -> None:
        self._parts, self._starts, at = sources, [], 0
        for one in sources:
            self._starts.append(at)
            at += one.size
        self.size = at

    def read(self, at: int, size: int) -> bytes:
        size = max(0, min(size, self.size - at))
        out = bytearray()
        for start, part in zip(self._starts, self._parts):
            if size <= 0:
                break
            if at >= start + part.size:
                continue
            data = part.read(at - start, size)
            if not data:
                break
            out += data
            at += len(data)
            size -= len(data)
        return bytes(out)


class _Blocks(Image):
    """An image made of blocks of ``block`` bytes, each somewhere in the file or absent (zeros)."""
    block = 1

    def _block(self, index: int, at: int, size: int) -> bytes:
        raise NotImplementedError

    def read(self, at: int, size: int) -> bytes:
        size = max(0, min(size, self.size - at))
        out = bytearray()
        while size > 0:
            index, inside = divmod(at, self.block)
            take = min(size, self.block - inside)
            out += self._block(index, inside, take)
            at += take
            size -= take
        return bytes(out)


class Vhd(_Blocks):
    """The Virtual Hard Disk Image Format Specification: a 512-byte footer ("conectix", big-endian) at the end
    (and its copy at the start of a dynamic disk), the dynamic header ("cxsparse") and its block table; each
    block is a sector bitmap followed by the block's sectors."""
    kind = "vhd"

    def __init__(self, src: _Source) -> None:
        self._src = src
        footer = src.read(src.size - 512, 512)
        if footer[:8] != b"conectix":
            footer = src.read(0, 512)
        if footer[:8] != b"conectix":
            raise DiskError("damaged_image", "no VHD footer")
        self.size = struct.unpack_from(">Q", footer, 48)[0]
        disk_type = struct.unpack_from(">I", footer, 60)[0]
        if disk_type == 4:
            raise DiskError("needs_parent", "a differencing VHD is read with its parent")
        self._fixed = disk_type == 2
        if self._fixed:
            if self.size > src.size:
                raise DiskError("damaged_image", "a fixed VHD smaller than the disk it names")
            return
        if disk_type != 3:
            raise DiskError("unsupported_image", f"VHD disk type {disk_type}")
        header = src.read(struct.unpack_from(">Q", footer, 16)[0], 1024)
        if header[:8] != b"cxsparse":
            raise DiskError("damaged_image", "no VHD dynamic header")
        table_at = struct.unpack_from(">Q", header, 16)[0]
        entries, self.block = struct.unpack_from(">II", header, 28)
        if not self.block or self.block % SECTOR or entries * self.block < self.size or entries > src.size // 4:
            raise DiskError("damaged_image", "a VHD block table that does not cover the disk")
        raw = src.read(table_at, entries * 4).ljust(entries * 4, b"\xff")
        self._table = struct.unpack_from(f">{entries}I", raw)
        sectors = self.block // SECTOR
        self._bitmap = (sectors + 8 * SECTOR - 1) // (8 * SECTOR) * SECTOR    # one bit a sector, whole sectors

    def _block(self, index: int, at: int, size: int) -> bytes:
        place = self._table[index] if index < len(self._table) else 0xFFFFFFFF
        if place == 0xFFFFFFFF:
            return bytes(size)
        return self._src.read(place * SECTOR + self._bitmap + at, size).ljust(size, b"\0")

    def read(self, at: int, size: int) -> bytes:
        if self._fixed:
            return self._src.read(at, max(0, min(size, self.size - at)))
        return super().read(at, size)


def _guid(raw: bytes) -> str:
    a, b, c = struct.unpack_from("<IHH", raw)
    return f"{a:08X}-{b:04X}-{c:04X}-{raw[8:10].hex().upper()}-{raw[10:16].hex().upper()}"


VHDX_BAT = "2DC27766-F623-4200-9D64-115E9BFD4A08"
VHDX_METADATA = "8B7CA206-4790-4B9A-B8FE-575F050F886E"
VHDX_FILE_PARAMETERS = "CAA16737-FA36-4D43-B3B6-33F0AA44E76B"
VHDX_DISK_SIZE = "2FA54224-CD1B-4876-B211-5DBED83BF4B8"
VHDX_LOGICAL_SECTOR = "8141BF1D-A96F-4709-BA47-F233A8FAAB5F"
VHDX_PARENT_LOCATOR = "A8D35F2D-B30B-454D-ABF7-D3D84834AB0C"
_PRESENT, _PARTLY, _ABSENT = 6, 7, 0       # BAT states; 1, 2 and 3 (undefined, zero, unmapped) read as zeros


def _vhdx_tables(src: _Source) -> tuple[dict[str, tuple[int, int]], dict[str, bytes]]:
    """The regions (offset, length) and the metadata items of a VHDX, by GUID."""
    if src.read(0, 8) != b"vhdxfile":
        raise DiskError("damaged_image", "no VHDX file identifier")
    region = src.read(192 * 1024, 64 * 1024)
    if region[:4] != b"regi":
        raise DiskError("damaged_image", "no VHDX region table")
    regions = {}
    for i in range(min(struct.unpack_from("<I", region, 8)[0], 2047)):
        entry = region[16 + 32 * i:48 + 32 * i]
        if len(entry) == 32:
            regions[_guid(entry)] = struct.unpack_from("<QI", entry, 16)
    if VHDX_BAT not in regions or VHDX_METADATA not in regions:
        raise DiskError("damaged_image", "the VHDX region table lacks the BAT or the metadata")
    meta_at, meta_len = regions[VHDX_METADATA]
    meta = src.read(meta_at, min(meta_len, 2**24))
    if meta[:8] != b"metadata":
        raise DiskError("damaged_image", "no VHDX metadata table")
    items = {}
    for i in range(min(struct.unpack_from("<H", meta, 10)[0], 2047)):
        entry = meta[32 + 32 * i:64 + 32 * i]
        if len(entry) == 32:
            offset, length = struct.unpack_from("<II", entry, 16)
            items[_guid(entry)] = meta[offset:offset + length]
    return regions, items


def _locator(item: bytes) -> dict[str, str]:
    """The key-value pairs of a VHDX parent locator (UTF-16LE, offsets from the start of the item)."""
    out = {}
    count = struct.unpack_from("<H", item, 18)[0] if len(item) >= 20 else 0
    for i in range(min(count, 64)):
        if 20 + 12 * i + 12 > len(item):
            break
        key_at, value_at, key_len, value_len = struct.unpack_from("<IIHH", item, 20 + 12 * i)
        key = item[key_at:key_at + key_len].decode("utf-16-le", "replace")
        out[key] = item[value_at:value_at + value_len].decode("utf-16-le", "replace")
    return out


def _data_write_guid(src: _Source) -> str | None:
    """DataWriteGuid of the current header of a VHDX (the one of the two with the higher sequence number)."""
    best = None
    for at in (64 * 1024, 128 * 1024):
        head = src.read(at, 64)
        if len(head) == 64 and head[:4] == b"head":
            sequence = struct.unpack_from("<Q", head, 8)[0]
            if best is None or sequence > best[0]:
                best = (sequence, _guid(head[32:48]))
    return None if best is None else best[1]


def parent_name(source: SpooledSource, name: str) -> str | None:
    """The file name of the parent of a differencing VHDX (from its parent locator: ``relative_path``, else
    ``absolute_win32_path``, else ``volume_path``), to be looked for beside it; None for any other file."""
    if not name.lower().endswith((".vhdx", ".avhdx")):
        return None
    src = _Source(source)
    try:
        with _open([src]):
            _, items = _vhdx_tables(src)
            params = items.get(VHDX_FILE_PARAMETERS, b"")
            if len(params) < 8 or not struct.unpack_from("<I", params, 4)[0] & 2:
                return None
            pairs = _locator(items.get(VHDX_PARENT_LOCATOR, b""))
    except (DiskError, *DAMAGE, OSError):
        return None
    for key in ("relative_path", "absolute_win32_path", "volume_path"):
        found = pairs.get(key, "").replace("/", "\\").rsplit("\\", 1)[-1]
        if found and found not in (".", ".."):
            return found
    return None


class Vhdx(_Blocks):
    """[MS-VHDX]: "vhdxfile"; the region table at 192 KiB names the block allocation table and the metadata
    region; the metadata gives the block size, the disk size and the sector size. A payload block whose BAT
    entry is 6 (present) is at FileOffsetMB; 0 (not present) is its parent's in a differencing disk, zeros in
    any other; 1, 2 and 3 read as zeros. A block that is partly present (7) takes each sector from the block
    or the parent as the sector bitmap of its chunk says. A log that was not replayed is not replayed here."""
    kind = "vhdx"

    def __init__(self, src: _Source, parent: Image | None = None) -> None:
        self._src, self._parent = src, parent
        self.notes: list[Note] = []
        regions, items = _vhdx_tables(src)
        params, disk_size = items.get(VHDX_FILE_PARAMETERS, b""), items.get(VHDX_DISK_SIZE, b"")
        if len(params) < 8 or len(disk_size) < 8:
            raise DiskError("damaged_image", "the VHDX metadata lacks the block or disk size")
        self.block, flags = struct.unpack_from("<II", params)
        self.size = struct.unpack_from("<Q", disk_size)[0]
        sector = items.get(VHDX_LOGICAL_SECTOR, b"")
        self.sector = struct.unpack_from("<I", sector)[0] if len(sector) >= 4 else SECTOR
        if self.block < 2**20 or self.block > 2**28 or self.sector not in (512, 4096):
            raise DiskError("damaged_image", f"VHDX block size {self.block}, sector size {self.sector}")
        self.differencing = bool(flags & 2)
        if self.differencing:
            pairs = _locator(items.get(VHDX_PARENT_LOCATOR, b""))
            if parent is None:
                raise DiskError("needs_parent", "a differencing VHDX is read with its parent beside it"
                                f" ({pairs.get('relative_path') or pairs.get('absolute_win32_path') or 'not named'})")
            if parent.size != self.size:
                raise DiskError("needs_parent", f"the parent beside it is a disk of {parent.size} bytes, not "
                                f"{self.size}")
            if getattr(parent, "write_guid", None) and pairs.get("parent_linkage", "").strip("{}").upper() != \
                    parent.write_guid:   # type: ignore[attr-defined]
                self.notes.append(Note("parent_changed", "degraded", "the parent's DataWriteGuid is not the one the "
                                       "differencing disk was made on: the parent was written to since"))
        self.write_guid = _data_write_guid(src)
        self._ratio = (2**23 * self.sector) // self.block     # payload entries between two sector bitmap entries
        bat_at, bat_len = regions[VHDX_BAT]
        raw = src.read(bat_at, bat_len)
        self._bat = struct.unpack_from(f"<{len(raw) // 8}Q", raw)

    def _entry(self, slot: int) -> int:
        return self._bat[slot] if slot < len(self._bat) else 0

    def _block(self, index: int, at: int, size: int) -> bytes:
        entry = self._entry(index + index // self._ratio)
        state, place = entry & 7, (entry >> 20) * 2**20
        if state == _PRESENT or (state == _PARTLY and self._parent is None):
            return self._src.read(place + at, size).ljust(size, b"\0")
        if self._parent is None or state not in (_ABSENT, _PARTLY):
            return bytes(size)
        here = index * self.block + at
        if state == _ABSENT:
            return self._parent.read(here, size).ljust(size, b"\0")
        chunk, inside = divmod(index, self._ratio)
        bitmap = self._entry(chunk * (self._ratio + 1) + self._ratio)
        first, last = at // self.sector, (at + size - 1) // self.sector
        bits_at = inside * (self.block // self.sector) + first
        bits = self._src.read((bitmap >> 20) * 2**20 + bits_at // 8, (last - first + 8) // 8 + 1) \
            if bitmap & 7 == _PRESENT else b""
        out = bytearray()
        for n in range(first, last + 1):
            bit = bits_at % 8 + (n - first)          # one bit a sector, the lowest bit first
            mine = bit // 8 < len(bits) and bits[bit // 8] >> (bit % 8) & 1
            lo, hi = max(at, n * self.sector), min(at + size, (n + 1) * self.sector)
            if mine:
                out += self._src.read(place + lo, hi - lo).ljust(hi - lo, b"\0")
            else:
                out += self._parent.read(index * self.block + lo, hi - lo).ljust(hi - lo, b"\0")
        return bytes(out)


_VMDK = struct.Struct("<4sIIQQQQIQQQB4sH")   # ... grain directory at 56, compression algorithm at 77


class Vmdk(_Blocks):
    """VMware's Virtual Disk Format 5.0: a sparse extent ("KDMV", little-endian) with a grain directory of
    grain tables; in a streamOptimized extent the header is repeated in the footer with the directory's place,
    and each grain is deflated behind a 12-byte marker (LBA, size)."""
    kind = "vmdk"

    def __init__(self, src: _Source) -> None:
        self._src = src
        head = src.read(0, 512)
        (_, _, flags, capacity, grain, _, _, per_table, _, directory, _, _, _, compress) = _VMDK.unpack_from(head)
        if directory == 0xFFFFFFFFFFFFFFFF:               # streamOptimized: the directory is named in the footer
            footer = src.read(src.size - 1024, 512)
            if footer[:4] != b"KDMV":
                raise DiskError("damaged_image", "a streamOptimized VMDK without its footer")
            directory = _VMDK.unpack_from(footer)[9]
        if not grain or not per_table or grain > 2**16 or per_table > 2**16:
            raise DiskError("damaged_image", f"VMDK grain {grain}, {per_table} entries a table")
        self.size, self.block = capacity * SECTOR, grain * SECTOR
        self._compressed = bool(flags & 0x10000) and compress == 1
        tables = -(-(-(-capacity // grain)) // per_table)
        if tables > src.size // 4 + 1:
            raise DiskError("damaged_image", "a VMDK grain directory larger than the file")
        raw = src.read(directory * SECTOR, tables * 4).ljust(tables * 4, b"\0")
        self._gd, self._per = struct.unpack_from(f"<{tables}I", raw), per_table
        self._tables: dict[int, tuple[int, ...]] = {}
        self._grain: tuple[int, bytes] | None = None

    def _place(self, index: int) -> int | None:
        table, slot = divmod(index, self._per)
        if table >= len(self._gd) or self._gd[table] == 0:
            return None
        if table not in self._tables:
            if len(self._tables) >= 64:
                self._tables.clear()
            raw = self._src.read(self._gd[table] * SECTOR, self._per * 4).ljust(self._per * 4, b"\0")
            self._tables[table] = struct.unpack_from(f"<{self._per}I", raw)
        place = self._tables[table][slot]
        return place * SECTOR if place > 1 else None     # 0 not allocated, 1 a grain of zeros

    def _block(self, index: int, at: int, size: int) -> bytes:
        place = self._place(index)
        if place is None:
            return bytes(size)
        if not self._compressed:
            return self._src.read(place + at, size).ljust(size, b"\0")
        if self._grain is None or self._grain[0] != index:
            length = struct.unpack_from("<I", self._src.read(place + 8, 4).ljust(4, b"\0"))[0]
            try:
                data = zlib.decompress(self._src.read(place + 12, min(length, 2 * self.block + 4096)))
            except zlib.error as exc:
                raise DiskError("damaged_image", f"VMDK grain {index} does not inflate") from exc
            self._grain = (index, data)
        return self._grain[1][at:at + size].ljust(size, b"\0")


class Ewf(Image):
    """EWF version 1 (the E01 of EnCase and of FTK Imager), as libewf documents it. Each segment file starts
    with the signature and its segment number, then sections, each behind a 76-byte descriptor (type, offset
    of the next, size). ``volume`` (or ``disk``) gives the chunk size and the sector count, ``table`` the
    offsets of the chunks in that segment (high bit: zlib-compressed; else the chunk and its Adler-32 follow),
    ``hash`` the MD5 of the media. ``table2`` is a copy of ``table`` and is not read."""
    kind = "e01"

    def __init__(self, segments: list[_Source]) -> None:
        self._segments = segments
        self._chunks: list[tuple[int, int, int, bool]] = []     # segment, start, end, compressed
        self.md5: bytes | None = None
        chunk_count = sector_count = 0
        sectors_per_chunk, bytes_per_sector = 64, 512
        for number, src in enumerate(segments, 1):
            head = src.read(0, 13)
            if len(head) < 13 or head[:8] != EWF_SIGNATURE or struct.unpack_from("<H", head, 9)[0] != number:
                raise DiskError("damaged_image", f"file {number} is not segment {number} of the E01")
            at, sectors_end, seen, last = 13, None, 0, ""
            while 0 < at < src.size and seen < 100_000:
                seen += 1
                descriptor = src.read(at, 76)
                if len(descriptor) < 76:
                    break
                last = descriptor[:16].rstrip(b"\0").decode("ascii", "replace")
                following, size = struct.unpack_from("<QQ", descriptor, 16)
                body = at + 76
                if last in ("volume", "disk") and size >= 76 + 24:
                    chunk_count, sectors_per_chunk, bytes_per_sector, sector_count = \
                        struct.unpack_from("<4xIIIQ", src.read(body, 24).ljust(24, b"\0"))
                elif last == "sectors":
                    sectors_end = min(at + size, src.size)
                elif last == "table":
                    count, base = struct.unpack_from("<I4xQ", src.read(body, 16).ljust(16, b"\0"))
                    count = min(count, max(0, (size - 76 - 24) // 4))
                    raw = src.read(body + 24, count * 4)
                    values = struct.unpack_from(f"<{len(raw) // 4}I", raw)
                    offsets = [base + (v & 0x7FFFFFFF) for v in values]
                    end_of_last = sectors_end if sectors_end is not None else min(at + size, src.size)
                    for i, start in enumerate(offsets):
                        end = offsets[i + 1] if i + 1 < len(offsets) else end_of_last
                        self._chunks.append((number - 1, start, max(start, end), bool(values[i] & 0x80000000)))
                    sectors_end = None
                elif last == "hash" and size >= 76 + 16:
                    self.md5 = src.read(body, 16)
                if last in ("done", "next") or following <= at:
                    break
                at = following
            if last == "done":
                break
        if not self._chunks or not chunk_count:
            raise DiskError("damaged_image", "no EWF volume section or chunk table")
        if len(self._chunks) < chunk_count:
            raise DiskError("needs_segments", f"{len(self._chunks)} of {chunk_count} chunks: the other segment"
                            " files (.E02 ...) go beside the first")
        self.chunk = sectors_per_chunk * bytes_per_sector
        if not 0 < self.chunk <= 2**25:
            raise DiskError("damaged_image", f"EWF chunk size {self.chunk}")
        self.size = sector_count * bytes_per_sector
        self._cache: tuple[int, bytes] | None = None

    def _chunk(self, index: int) -> bytes:
        if self._cache is not None and self._cache[0] == index:
            return self._cache[1]
        if index >= len(self._chunks):
            return bytes(self.chunk)
        segment, start, end, packed = self._chunks[index]
        expected = max(0, min(self.chunk, self.size - index * self.chunk))   # the last chunk may be shorter
        raw = self._segments[segment].read(start, min(end - start, self.chunk + 4096))
        if packed:
            inflate = zlib.decompressobj()
            try:
                data = inflate.decompress(raw, self.chunk)
            except zlib.error as exc:
                raise DiskError("damaged_image", f"EWF chunk {index} does not inflate") from exc
            if not inflate.eof:
                raise DiskError("damaged_image", f"EWF chunk {index} is cut short")
        else:
            data = raw[:expected]
            if len(raw) >= expected + 4 and zlib.adler32(data) != struct.unpack_from("<I", raw, expected)[0]:
                raise DiskError("damaged_image", f"EWF chunk {index}: its checksum differs")
        self._cache = (index, data)
        return data

    def read(self, at: int, size: int) -> bytes:
        size = max(0, min(size, self.size - at))
        out = bytearray()
        while size > 0:
            index, inside = divmod(at, self.chunk)
            data = self._chunk(index)[inside:inside + size]
            if not data:
                out += bytes(size)
                break
            out += data
            at += len(data)
            size -= len(data)
        return bytes(out)

    def verify(self) -> Iterator[Note | None]:
        """The MD5 of the media against the hash section's: a ``Note``, after a heartbeat every 64 MiB."""
        if self.md5 is None:
            yield Note("image_hash_absent", "info", "the E01 has no hash section")
            return
        digest = hashlib.md5(usedforsecurity=False)
        for at in range(0, self.size, CHUNK):
            digest.update(self.read(at, CHUNK))
            if at % (64 * CHUNK) == 0:
                yield None
        if digest.digest() == self.md5:
            yield Note("image_hash_verified", "info", f"MD5 {self.md5.hex()}")
        else:
            yield Note("image_hash_mismatch", "degraded", f"the hash section has {self.md5.hex()}, the media "
                       f"{digest.hexdigest()}")


def part_names(name: str) -> Iterator[str]:
    """The names of the segments that follow a first segment ``name``, in order (to be compared without case)."""
    low = name.lower()
    if low.endswith(".001"):
        for n in range(2, 1000):
            yield f"{name[:-3]}{n:03d}"
    elif low.endswith(".e01"):
        for n in range(2, 100):
            yield f"{name[:-2]}{n:02d}"
        letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        for a in letters:
            for b in letters:
                yield f"{name[:-2]}{a}{b}"


def looks_like(name: str, head: bytes) -> bool:
    """Whether a file is opened as a disk image: its name and its first bytes both say so. A ``.raw`` memory
    dump has no partition table or file system at its start; a fixed VHD's footer is at its end, so the name
    is enough for ``.vhd`` and ``.vmdk``."""
    low = name.lower()
    if not low.endswith(NAMES):
        return False
    if head[:8] in (EWF_SIGNATURE, b"vhdxfile", b"conectix") or head[:4] == b"KDMV":
        return True
    if low.endswith((".vhd", ".vmdk")):
        return True
    return (len(head) >= 512 and head[510:512] == b"\x55\xaa") or head[3:11] == b"NTFS    " or \
        head[1080:1082] == b"\x53\xef"


def open_image(sources: list[_Source], name: str) -> Image:
    first = sources[0]
    head = first.read(0, 512)
    low = name.lower()
    if head[:8] == EWF_SIGNATURE:
        return Ewf(sources)
    if head[:8] == b"vhdxfile":     # the sources after it are its parent, its parent's parent ...
        return Vhdx(first, open_image(sources[1:], "parent.vhdx") if len(sources) > 1 else None)
    if head[:4] == b"KDMV":
        if _SPLIT_VMDK.search(low):
            raise DiskError("separate_extents", "one extent of a split VMDK: the descriptor names the others")
        return Vmdk(first)
    if low.endswith("-flat.vmdk"):
        return Raw(sources[:1])
    if low.endswith(".vmdk"):
        raise DiskError("separate_extents", "a VMDK descriptor names its extents in other files")
    if head[:8] == b"conectix" or first.read(first.size - 512, 8) == b"conectix":
        return Vhd(first)
    return Raw(sources)


# --- partitions ----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Partition:
    index: int
    start: int
    size: int
    kind: str


EXTENDED = {0x05, 0x0F, 0x85}
# Partitions that hold no data of anyone, by their type (``Partition.kind``). The Microsoft Reserved
# partition has no file system at all. The EFI system partition is FAT, with the loader's files: when it is
# not read it is named as what it is, not as a file system nobody knows (docs/PATCHES.md, patch 3-1).
RESERVED = "gpt:E3C9E316-0B5C-4DB8-817D-F92DF00215AE"
EFI_SYSTEM = frozenset({"gpt:C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "mbr:ef"})
NO_READER = frozenset({"unsupported_filesystem", "unknown_filesystem"})


def _volume_boot(sector: bytes) -> bool:
    """A boot sector of a file system (which also ends in 55 AA), not a partition table."""
    return sector[3:11] in (b"NTFS    ", b"EXFAT   ", b"-FVE-FS-") or sector[54:59] in (b"FAT12", b"FAT16") or \
        sector[82:87] == b"FAT32"


def partitions(image: Image) -> list[Partition]:
    for sector in (SECTOR, 4096):
        if image.read(sector, 8) == b"EFI PART":
            return _gpt(image, sector)
    first = image.read(0, SECTOR)
    if len(first) == SECTOR and first[510:512] == b"\x55\xaa" and not _volume_boot(first):
        found = _mbr(image, first)
        if found:
            return found
    return [Partition(1, 0, image.size, "volume")]


def _mbr(image: Image, sector: bytes) -> list[Partition]:
    entries = [sector[446 + 16 * i:462 + 16 * i] for i in range(4)]
    if any(e[0] not in (0, 0x80) for e in entries):
        return []
    out = []
    for entry in entries:
        kind, (lba, count) = entry[4], struct.unpack_from("<II", entry, 8)
        if kind == 0 or count == 0:
            continue
        if kind not in EXTENDED:
            out.append((lba * SECTOR, count * SECTOR, f"mbr:{kind:02x}"))
            continue
        at, seen = lba, set()
        while at not in seen and len(seen) < 128:            # the logical partitions, one EBR after another
            seen.add(at)
            ebr = image.read(at * SECTOR, SECTOR)
            if len(ebr) < SECTOR or ebr[510:512] != b"\x55\xaa":
                break
            own, following = ebr[446:462], ebr[462:478]
            start, length = struct.unpack_from("<II", own, 8)
            if own[4] and length:
                out.append(((at + start) * SECTOR, length * SECTOR, f"mbr:{own[4]:02x}"))
            if not following[4]:
                break
            at = lba + struct.unpack_from("<I", following, 8)[0]
    return [Partition(i + 1, start, size, kind) for i, (start, size, kind) in enumerate(out)]


def _gpt(image: Image, sector: int) -> list[Partition]:
    header = image.read(sector, 92).ljust(92, b"\0")
    entries_at, count, size = struct.unpack_from("<QII", header, 72)
    if not 128 <= size <= 4096 or count > 4096:
        raise DiskError("damaged_image", f"GPT of {count} entries of {size} bytes")
    raw = image.read(entries_at * sector, count * size)
    out = []
    for i in range(count):
        entry = raw[i * size:(i + 1) * size]
        if len(entry) < 128 or not any(entry[:16]):
            continue
        first, last = struct.unpack_from("<QQ", entry, 32)
        if last >= first:
            out.append(Partition(len(out) + 1, first * sector, (last - first + 1) * sector, "gpt:" + _guid(entry)))
    return out


class Volume:
    """A partition of an image, as bytes from 0."""

    def __init__(self, image: Image, start: int, size: int) -> None:
        self.image, self.start, self.size = image, start, size

    def read(self, at: int, size: int) -> bytes:
        size = max(0, min(size, self.size - at))
        return self.image.read(self.start + at, size) if size and at >= 0 else b""


def filesystem(volume: Volume) -> Ntfs | Ext4:
    head = volume.read(0, 4096)
    if head[3:11] == b"NTFS    ":
        return Ntfs(volume)
    if head[3:11] == b"-FVE-FS-":
        raise DiskError("encrypted_volume", "BitLocker")
    if head[:6] == b"LUKS\xba\xbe":
        raise DiskError("encrypted_volume", "LUKS")
    if head[32:36] == b"NXSB":
        raise DiskError("unsupported_filesystem", "APFS (FileVault, when encrypted)")
    if head[:4] == b"XFSB":
        raise DiskError("unsupported_filesystem", "XFS")
    if head[3:11] == b"EXFAT   ":
        raise DiskError("unsupported_filesystem", "exFAT")
    if head[54:59] in (b"FAT12", b"FAT16") or head[82:87] == b"FAT32":
        raise DiskError("unsupported_filesystem", "FAT")
    if head[1080:1082] == b"\x53\xef":
        return Ext4(volume)
    if head[1024:1026] in (b"H+", b"HX"):
        raise DiskError("unsupported_filesystem", "HFS+")
    if volume.read(65536 + 64, 8) == b"_BHRfS_M":
        raise DiskError("unsupported_filesystem", "Btrfs")
    # An LVM2 physical volume: its label ("LABELONE") is in one of the first four sectors, the type of the
    # label ("LVM2 001") 24 bytes on. The file systems are in its logical volumes, which are not read.
    for sector in range(4):
        at = sector * SECTOR
        if head[at:at + 8] == b"LABELONE" and head[at + 24:at + 32] == b"LVM2 001":
            raise DiskError("unsupported_lvm", "an LVM2 physical volume: the file systems are in its logical "
                            "volumes, which this reader does not put together")
    if not any(head):
        raise DiskError("empty_partition", "the start of the partition is all zeros")
    raise DiskError("unknown_filesystem", "no file system this reader knows")


# --- NTFS ------------------------------------------------------------------------------------------------

FILETIME_1970 = 116_444_736_000_000_000
_NAME_RANK = {1: 0, 3: 0, 0: 1, 2: 2}       # Win32, Win32 and DOS, POSIX, DOS 8.3
_REF = 0xFFFFFFFFFFFF                       # the record number in a file reference


def _runs(raw: bytes) -> list[tuple[int, int | None]]:
    """A runlist: (clusters, first cluster or None for a sparse run)."""
    out, at, lcn = [], 0, 0
    while at < len(raw) and raw[at]:
        size, place = raw[at] & 0xF, raw[at] >> 4
        if size == 0 or size > 8 or place > 8 or at + 1 + size + place > len(raw):
            raise DiskError("damaged_filesystem", "a runlist that does not hold")
        length = int.from_bytes(raw[at + 1:at + 1 + size], "little")
        if place:
            lcn += int.from_bytes(raw[at + 1 + size:at + 1 + size + place], "little", signed=True)
            out.append((length, lcn))
        else:
            out.append((length, None))
        at += 1 + size + place
    return out


def lznt1(data: bytes, limit: int) -> bytes:
    """LZNT1 ([MS-XCA] 2.5): chunks of 4096 bytes, each behind a 2-byte header (its stored size less 3 in
    bits 0-11, compressed when bit 15 is set). A compressed chunk is flag bytes, each for eight items: a
    literal byte or a 16-bit copy token, whose split between length and offset depends on the position in
    the chunk."""
    out = bytearray()
    at = 0
    while at + 2 <= len(data) and len(out) < limit:
        header = struct.unpack_from("<H", data, at)[0]
        if header == 0:
            break
        body = data[at + 2:at + 3 + (header & 0xFFF)]
        at += 3 + (header & 0xFFF)
        start = len(out)
        if not header & 0x8000:
            out += body
        else:
            i = 0
            while i < len(body):
                flags = body[i]
                i += 1
                for bit in range(8):
                    if i >= len(body):
                        break
                    if not flags >> bit & 1:
                        out.append(body[i])
                        i += 1
                        continue
                    if i + 2 > len(body):
                        raise DiskError("damaged_filesystem", "an LZNT1 token cut short")
                    token = struct.unpack_from("<H", body, i)[0]
                    i += 2
                    pos, mask, shift = len(out) - start - 1, 0xFFF, 12
                    while pos >= 0x10:
                        mask, shift, pos = mask >> 1, shift - 1, pos >> 1
                    length, back = (token & mask) + 3, (token >> shift) + 1
                    if back > len(out) - start:
                        raise DiskError("damaged_filesystem", "an LZNT1 copy from before its chunk")
                    for _ in range(length):
                        out.append(out[-back])
        if len(out) - start < 4096 and at + 2 <= len(data) and struct.unpack_from("<H", data, at)[0]:
            out += bytes(4096 - (len(out) - start))          # a short chunk that is not the last
    return bytes(out[:limit])


@dataclass
class _Attr:
    type: int
    name: str
    resident: bytes | None
    runs: list[tuple[int, int | None]]
    size: int
    flags: int
    start_vcn: int = 0
    initialized: int = 0
    unit: int = 0                 # compression unit, in clusters
    damaged: bool = False         # its runlist did not hold: its data is not read


class Ntfs:
    def __init__(self, volume: Volume) -> None:
        self.v = volume
        boot = volume.read(0, 512).ljust(512, b"\0")
        per_sector, per_cluster = struct.unpack_from("<HB", boot, 11)
        if per_cluster > 0x80:
            per_cluster = 1 << (256 - per_cluster)
        self.sector, self.cluster = per_sector, per_sector * per_cluster
        record = struct.unpack_from("<b", boot, 64)[0]
        self.record = record * self.cluster if record > 0 else 1 << -record
        if per_sector not in (512, 1024, 2048, 4096) or not 0 < self.cluster <= 2**21 or \
                self.record not in (1024, 2048, 4096):
            raise DiskError("damaged_filesystem", "an NTFS boot sector with sizes that do not hold")
        first = self._fixed(volume.read(struct.unpack_from("<Q", boot, 48)[0] * self.cluster, self.record))
        if first is None:
            raise DiskError("damaged_filesystem", "no FILE record where the boot sector puts $MFT")
        # Record 0's own $DATA first (its first runs hold the records its attribute list names), then all of it.
        own = [a for a in self._attributes(first) if a.type == 0x80 and not a.name and a.start_vcn == 0]
        if not own or own[0].resident is not None:
            raise DiskError("damaged_filesystem", "no $MFT data in record 0")
        self._mft = own[0]
        self._mft = self._streams(0, first)[""]
        if self._mft.damaged:
            raise DiskError("damaged_filesystem", "the runlist of $MFT does not hold")
        # its size is what the record says: no more records than the volume holds are read
        self._mft.size = min(self._mft.size, volume.size // self.record * self.record)

    def _fixed(self, raw: bytes) -> bytes | None:
        """A record with its update sequence put back; None when it is not a FILE record."""
        if len(raw) < 48 or raw[:4] != b"FILE":
            return None
        at, count = struct.unpack_from("<HH", raw, 4)
        out = bytearray(raw)
        usn = raw[at:at + 2]
        for i in range(1, count):
            end = i * self.sector - 2
            if end + 2 > len(out) or at + 2 * i + 2 > len(raw) or out[end:end + 2] != usn:
                break                       # a torn write: the rest is read as it is
            out[end:end + 2] = raw[at + 2 * i:at + 2 * i + 2]
        return bytes(out)

    @staticmethod
    def _attributes(record: bytes) -> list[_Attr]:
        out = []
        at = struct.unpack_from("<H", record, 20)[0]
        while at + 16 <= len(record) and len(out) < 512:
            kind, length = struct.unpack_from("<II", record, at)
            if kind == 0xFFFFFFFF or length < 16 or at + length > len(record):
                break
            nonres, name_len = record[at + 8], record[at + 9]
            name_at, flags = struct.unpack_from("<HH", record, at + 10)
            name = record[at + name_at:at + name_at + 2 * name_len].decode("utf-16-le", "surrogatepass")
            if nonres and length >= 64:
                start_vcn = struct.unpack_from("<Q", record, at + 16)[0]
                runs_at, unit = struct.unpack_from("<HH", record, at + 32)
                size, initialized = struct.unpack_from("<QQ", record, at + 48)
                try:
                    runs, damaged = _runs(record[at + runs_at:at + length]), False
                except DiskError:
                    runs, damaged = [], True
                out.append(_Attr(kind, name, None, runs, size, flags, start_vcn, initialized,
                                 1 << unit if 0 < unit < 16 else 0, damaged))
            elif not nonres and length >= 24:
                vlen, vat = struct.unpack_from("<IH", record, at + 16)
                value = record[at + vat:at + vat + vlen]
                out.append(_Attr(kind, name, value, [], len(value), flags, 0, len(value)))
            at += length
        return out

    def _complete(self, number: int, record: bytes) -> list[_Attr]:
        """The attributes of a file, with those its attribute list puts in other records."""
        attrs = self._attributes(record)
        lists = [a for a in attrs if a.type == 0x20]
        if not lists:
            return attrs
        raw = lists[0].resident if lists[0].resident is not None else self._read(lists[0], 2**20)
        others, at = [], 0
        while at + 26 <= len(raw):
            length = struct.unpack_from("<H", raw, at + 4)[0]
            if length < 26:
                break
            ref = struct.unpack_from("<Q", raw, at + 16)[0] & _REF
            if ref != number and ref not in others and len(others) < 256:
                others.append(ref)
            at += length
        for ref in others:
            other = self._record(ref)
            if other is not None and struct.unpack_from("<Q", other, 32)[0] & _REF == number:
                attrs += [a for a in self._attributes(other) if a.type != 0x20]
        return attrs

    def _streams(self, number: int, record: bytes, attrs: list[_Attr] | None = None) -> dict[str, _Attr]:
        """The $DATA attributes of a file by stream name, the parts of each joined in VCN order."""
        parts: dict[str, list[_Attr]] = {}
        for a in attrs if attrs is not None else self._complete(number, record):
            if a.type == 0x80:
                parts.setdefault(a.name, []).append(a)
        out = {}
        for name, found in parts.items():
            found.sort(key=lambda a: a.start_vcn)
            head = found[0]
            if head.start_vcn != 0:
                continue
            if head.resident is None and len(found) > 1:
                head = _Attr(head.type, head.name, None, [r for a in found for r in a.runs], head.size, head.flags,
                             0, head.initialized, head.unit, any(a.damaged for a in found))
            out[name] = head
        return out

    def _read(self, attr: _Attr, limit: int) -> bytes:
        return b"".join(self._chunks(attr, min(attr.size, limit)))

    def _record(self, number: int) -> bytes | None:
        at = number * self.record
        if at + self.record > self._mft.size:
            return None
        return self._fixed(b"".join(self._chunks(self._mft, self.record, start=at)))

    def _chunks(self, attr: _Attr, size: int, start: int = 0) -> Iterator[bytes]:
        """``size`` bytes of an attribute's data from ``start``. Past the initialized size the data reads as
        zeros, as NTFS has it."""
        if attr.resident is not None:
            yield attr.resident[start:start + size]
            return
        if attr.flags & 0x0001 and attr.unit:
            skip = start
            for piece in self._compressed(attr, start + size):
                if skip >= len(piece):
                    skip -= len(piece)
                    continue
                yield piece[skip:]
                skip = 0
            return
        end, vcn_at = start + size, 0
        for length, lcn in attr.runs:
            run_end = vcn_at + length * self.cluster
            at = max(start, vcn_at)
            while at < min(end, run_end):
                take = min(CHUNK, min(end, run_end) - at)
                if lcn is None or at >= attr.initialized:
                    piece = bytes(take)
                else:
                    piece = self.v.read(lcn * self.cluster + (at - vcn_at), take).ljust(take, b"\0")
                    if at + take > attr.initialized:
                        keep = attr.initialized - at
                        piece = piece[:keep] + bytes(take - keep)
                yield piece
                at += take
            vcn_at = run_end
            if vcn_at >= end:
                return

    @staticmethod
    def _clusters(attr: _Attr) -> Iterator[int | None]:
        for length, lcn in attr.runs:
            for i in range(length):
                yield None if lcn is None else lcn + i

    def _compressed(self, attr: _Attr, size: int) -> Iterator[bytes]:
        """A compressed attribute, unit by unit: a unit stored in all its clusters is as it is, one stored in
        fewer is LZNT1, one in none is zeros."""
        unit, left = attr.unit * self.cluster, size
        clusters = self._clusters(attr)
        while left > 0:
            group = [c for _, c in zip(range(attr.unit), clusters)]
            if not group:
                return
            real = [c for c in group if c is not None]
            packed = b"".join(self.v.read(c * self.cluster, self.cluster) for c in real)
            if not real:
                data = bytes(unit)
            elif len(real) == attr.unit:
                data = packed
            else:
                data = lznt1(packed, unit).ljust(unit, b"\0")
            take = min(left, unit)
            yield data[:take]
            left -= take

    def _records(self) -> Iterator[tuple[int, bytes | None]]:
        """Every record of $MFT in order, read a megabyte at a time."""
        rest, number = b"", 0
        for piece in self._chunks(self._mft, self._mft.size):
            buffer = rest + piece if rest else piece
            whole = len(buffer) // self.record
            for i in range(whole):
                yield number, self._fixed(buffer[i * self.record:(i + 1) * self.record])
                number += 1
            rest = buffer[whole * self.record:]

    @staticmethod
    def _base(record: bytes) -> bool:
        """An in-use base record (an extension record belongs to the file of its base)."""
        return bool(struct.unpack_from("<H", record, 22)[0] & 1) and not struct.unpack_from("<Q", record, 32)[0] & _REF

    @staticmethod
    def _collection(names: dict[int, tuple[int, str]]) -> bool:
        """Whether the volume holds a collection (what KAPE writes into a VHDX): a collection tool's log at its
        root, or a drive-letter folder (at the root or one below) with Windows, Users or $MFT in it."""
        kids = {n: name for n, (parent, name) in names.items() if parent == 5 and n != 5}
        if any(name.lower() in SYSTEM_ROOT for name in kids.values()):
            return False      # a system disk (KAPE may have been run onto it): its own $MFT is the evidence
        if any(name.lower().endswith(COLLECTION_LOGS) for name in kids.values()):
            return True
        letters = {n for n, (parent, name) in names.items()
                   if len(name) == 1 and name.isalpha() and (parent == 5 or names.get(parent, (0, ""))[0] == 5)}
        return any(parent in letters and name.lower() in DRIVE_FOLDERS for parent, name in names.values())

    def files(self, whole: bool = True) -> Iterator[FileEntry | Note | None]:
        """Every file of the volume; with ``whole`` False, of a system disk what ``triage.keep`` keeps."""
        names: dict[int, tuple[int, str]] = {}
        damaged = 0
        for number, record in self._records():           # first pass: the name and parent of every record
            if number % HEARTBEAT_RECORDS == 0:
                yield None
            if record is not None and self._base(record):
                try:
                    name = self._name(self._complete(number, record))
                except (DiskError, *DAMAGE):
                    damaged += 1
                    continue
                if name is not None:
                    names[number] = name
        # In a collection the volume's own metadata ($MFT, $LogFile, $UsnJrnl, System Volume Information)
        # describes the container the tool wrote, at the time it wrote it: not the evidence, which is in the
        # drive-letter folders (C/$MFT is the collected system's).
        collection, left_out = self._collection(names), 0
        # A system disk is read as a triage collection is, unless the whole of it was asked for.
        scoped = not whole and not collection and triage.system_disk(
            {name.lower() for parent, name in names.values() if parent == 5})
        listed = outside = 0
        for number, record in self._records():           # second pass: the files and their streams
            if number % HEARTBEAT_RECORDS == 0:
                yield None
            if record is None or not self._base(record) or struct.unpack_from("<H", record, 22)[0] & 2:
                continue
            path = self._path(number, names)
            if path is None:
                continue
            if collection and (path.startswith("$") or path.split("/", 1)[0].lower() == "system volume information"):
                left_out += 1
                continue
            listed += 1
            if scoped and not triage.keep(path):
                outside += 1
                continue
            try:
                attrs = self._complete(number, record)
            except (DiskError, *DAMAGE):
                yield FileEntry(path, 0, None, None, "damaged_record")
                continue
            info = next((a for a in attrs if a.type == 0x10 and a.resident is not None), None)
            written = None
            if info is not None and len(info.resident) >= 16:
                stamp = struct.unpack_from("<Q", info.resident, 8)[0]
                written = (stamp - FILETIME_1970) / 1e7 if stamp > FILETIME_1970 else None
            for stream, data in sorted(self._streams(number, record, attrs).items()):
                full = path + (f":{stream}" if stream else "")
                if full.lower() in SKIPPED:
                    continue
                if data.flags & 0x4000:
                    yield FileEntry(full, data.size, None, written, "encrypted")
                    continue
                if data.damaged:
                    yield FileEntry(full, data.size, None, written, "damaged_record")
                    continue
                lead = 0
                if full.lower() == "$extend/$usnjrnl:$j":   # sparse at its start: what is left of it is read, from a
                    lead = sum(n for n, _ in self._leading_sparse(data)) * self.cluster // 4096 * 4096   # page on
                size = max(0, data.size - lead)
                yield FileEntry(full, size, (lambda a=data, s=size, at=lead: self._chunks(a, s, at)), written)
        if collection:
            yield Note("collection_container", "info", f"the volume holds a collection: {left_out} files of its own "
                       "file system ($MFT, $LogFile, $UsnJrnl ...) describe the container and are not read")
        if scoped:
            yield Note(triage.SKIPPED, "info", f"{outside} of {listed} files are the system itself (component store, "
                       "packaged apps, libraries) and were not read: a system disk is read as a triage collection "
                       "is. Every file is still a row of $MFT. Ingest with --full-disk to read them all")
        if damaged:
            yield Note("damaged_records", "degraded", f"{damaged} MFT records do not hold: their names, and the paths "
                       "of what is in them, are not known")

    @staticmethod
    def _leading_sparse(attr: _Attr) -> list[tuple[int, int | None]]:
        out = []
        for run in attr.runs:
            if run[1] is not None:
                break
            out.append(run)
        return out

    @staticmethod
    def _name(attrs: list[_Attr]) -> tuple[int, str] | None:
        best = None
        for a in attrs:
            if a.type != 0x30 or a.resident is None or len(a.resident) < 66:
                continue
            parent = struct.unpack_from("<Q", a.resident, 0)[0] & _REF
            length, space = a.resident[64], a.resident[65]
            name = a.resident[66:66 + 2 * length].decode("utf-16-le", "surrogatepass")
            rank = _NAME_RANK.get(space, 3)
            if name and (best is None or rank < best[0]):
                best = (rank, parent, name)
        return None if best is None else (best[1], best[2])

    @staticmethod
    def _path(number: int, names: dict[int, tuple[int, str]]) -> str | None:
        parts, seen = [], set()
        while number != 5:
            if number in seen or number not in names or len(parts) > 255:
                return "$Orphan/" + "/".join(reversed(parts)) if parts else None
            seen.add(number)
            parent, name = names[number]
            parts.append(name)
            number = parent
        return "/".join(reversed(parts)) if parts else None


# --- ext2, ext3, ext4 ---------------------------------------------------------------------------------------

class Ext4:
    def __init__(self, volume: Volume) -> None:
        self.v = volume
        sb = volume.read(1024, 1024).ljust(1024, b"\0")
        log_block = struct.unpack_from("<I", sb, 24)[0]
        if log_block > 6:
            raise DiskError("damaged_filesystem", f"ext block size 1024 << {log_block}")
        self.block = 1024 << log_block
        self.inodes, self.per_group = struct.unpack_from("<I", sb, 0)[0], struct.unpack_from("<I", sb, 40)[0]
        self.inode_size = struct.unpack_from("<H", sb, 88)[0] if struct.unpack_from("<I", sb, 76)[0] >= 1 else 128
        incompat, desc_size = struct.unpack_from("<I", sb, 96)[0], struct.unpack_from("<H", sb, 254)[0]
        self.desc_size = desc_size if incompat & 0x80 and desc_size >= 64 else 32
        self.first = struct.unpack_from("<I", sb, 20)[0]
        if incompat & 0x10000:
            raise DiskError("encrypted_volume", "ext4 encryption")
        if incompat & 0x10:
            raise DiskError("unsupported_filesystem", "ext4 with meta_bg")
        if not self.per_group or not 128 <= self.inode_size <= self.block:
            raise DiskError("damaged_filesystem", "an ext superblock with sizes that do not hold")
        self._tables: dict[int, int] = {}

    def _inode(self, number: int) -> bytes:
        if not 0 < number <= self.inodes:
            raise DiskError("damaged_filesystem", f"inode {number} of {self.inodes}")
        group, index = divmod(number - 1, self.per_group)
        if group not in self._tables:
            desc = self.v.read((self.first + 1) * self.block + group * self.desc_size, self.desc_size)
            desc = desc.ljust(64, b"\0")
            lo = struct.unpack_from("<I", desc, 8)[0]
            hi = struct.unpack_from("<I", desc, 40)[0] if self.desc_size >= 64 else 0
            self._tables[group] = (hi << 32 | lo) * self.block
        return self.v.read(self._tables[group] + index * self.inode_size, self.inode_size).ljust(128, b"\0")

    def _runs(self, inode: bytes) -> list[tuple[int, int | None, int]]:
        """(first logical block, first physical block or None, blocks) of an inode's data, in order."""
        if struct.unpack_from("<I", inode, 32)[0] & 0x80000:
            found = sorted(self._extents(inode[40:100]))
        else:
            found = list(self._mapped(inode[40:100]))
        out: list[tuple[int, int | None, int]] = []
        for logical, physical, count in found:     # adjacent blocks are read together
            if out:
                l0, p0, c0 = out[-1]
                if l0 + c0 == logical and p0 is not None and physical == p0 + c0:
                    out[-1] = (l0, p0, c0 + count)
                    continue
            out.append((logical, physical, count))
        return out

    def _mapped(self, iblock: bytes) -> Iterator[tuple[int, int | None, int]]:
        direct = struct.unpack_from("<15I", iblock)
        for logical, b in enumerate(direct[:12]):
            if b:
                yield logical, b, 1
        logical, per = 12, self.block // 4
        for depth, top in ((1, direct[12]), (2, direct[13]), (3, direct[14])):
            if top:
                yield from self._indirect(top, depth, logical)
            logical += per ** depth

    def _indirect(self, block: int, depth: int, logical: int) -> Iterator[tuple[int, int | None, int]]:
        per = self.block // 4
        entries = struct.unpack_from(f"<{per}I", self.v.read(block * self.block, self.block).ljust(self.block, b"\0"))
        span = per ** (depth - 1)
        for i, entry in enumerate(entries):
            if not entry:
                continue
            if depth == 1:
                yield logical + i, entry, 1
            else:
                yield from self._indirect(entry, depth - 1, logical + i * span)

    def _extents(self, node: bytes, depth_left: int = 6) -> Iterator[tuple[int, int | None, int]]:
        magic, count, _, depth = struct.unpack_from("<HHHH", node)
        if magic != 0xF30A or depth_left <= 0:
            return
        for i in range(min(count, (len(node) - 12) // 12)):
            entry = node[12 + 12 * i:24 + 12 * i]
            if depth == 0:
                logical, length, hi, lo = struct.unpack_from("<IHHI", entry)
                if length > 32768:
                    yield logical, None, length - 32768      # allocated, never written: reads as zeros
                else:
                    yield logical, (hi << 32) | lo, length
            else:
                _, lo, hi = struct.unpack_from("<IIH", entry)
                child = self.v.read(((hi << 32) | lo) * self.block, self.block)
                if len(child) >= 12:
                    yield from self._extents(child, depth_left - 1)

    def _data(self, inode: bytes, size: int) -> Iterator[bytes]:
        if struct.unpack_from("<I", inode, 32)[0] & 0x10000000:   # inline data: in i_block (what does not fit is
            yield inode[40:100][:size]                             # in an extended attribute, not read here)
            return
        at = 0
        for logical, physical, count in self._runs(inode):
            start = logical * self.block
            if start >= size:
                break
            while at < start:
                take = min(CHUNK, start - at)
                yield bytes(take)
                at += take
            end = min(size, start + count * self.block)
            while at < end:
                take = min(CHUNK, end - at)
                if physical is None:
                    yield bytes(take)
                else:
                    yield self.v.read(physical * self.block + (at - start), take).ljust(take, b"\0")
                at += take
        while at < size:
            take = min(CHUNK, size - at)
            yield bytes(take)
            at += take

    @staticmethod
    def _size(inode: bytes) -> int:
        return struct.unpack_from("<I", inode, 4)[0] | struct.unpack_from("<I", inode, 108)[0] << 32

    def _top_names(self) -> set[str]:
        """The names in the root folder, lower case (what says whether this is a system disk)."""
        try:
            inode = self._inode(2)
            raw = b"".join(self._data(inode, min(self._size(inode), 2**28)))
        except (DiskError, *DAMAGE):
            return set()
        names, at = set(), 0
        while at + 8 <= len(raw):
            child, length, name_len, _ = struct.unpack_from("<IHBB", raw, at)
            if length < 8:
                break
            if child:
                names.add(raw[at + 8:at + 8 + name_len].decode("utf-8", "replace").lower())
            at += length
        return names - {".", "..", ""}

    def files(self, whole: bool = True) -> Iterator[FileEntry | Note | None]:
        """Every file of the volume; with ``whole`` False, of a Linux system disk what ``triage.keep_linux``
        keeps. Every folder is still walked: how many files were left is said."""
        scope = None if whole else triage.linux_disk(self._top_names())
        listed = outside = 0
        stack, seen = [(2, "")], set()
        while stack:
            number, path = stack.pop()
            if number in seen or len(seen) >= DIRECTORIES_MAX:
                continue
            seen.add(number)
            if len(seen) % HEARTBEAT_RECORDS == 0:
                yield None
            try:
                inode = self._inode(number)
                raw = b"".join(self._data(inode, min(self._size(inode), 2**28)))
            except (DiskError, *DAMAGE):
                if path:
                    yield FileEntry(path, 0, None, None, "damaged_record")
                continue
            at = 0
            while at + 8 <= len(raw):
                child, length, name_len, kind = struct.unpack_from("<IHBB", raw, at)
                if length < 8:
                    break
                name = raw[at + 8:at + 8 + name_len].decode("utf-8", "surrogateescape")
                at += length
                if not child or name in (".", "..", "") or "/" in name:
                    continue
                full = f"{path}/{name}" if path else name
                if kind == 2:
                    stack.append((child, full))
                elif kind == 1:
                    listed += 1
                    if scope is not None and not triage.keep_linux(full, boot=scope == "boot"):
                        outside += 1
                        continue
                    try:
                        node = self._inode(child)
                    except DiskError:
                        yield FileEntry(full, 0, None, None, "damaged_record")
                        continue
                    size = self._size(node)
                    written = float(struct.unpack_from("<I", node, 16)[0]) or None
                    yield FileEntry(full, size, (lambda n=node, s=size: self._data(n, s)), written)
        if outside:
            yield Note(triage.SKIPPED, "info", f"{outside} of {listed} files are the system itself (programs, "
                       "libraries, the kernel and what its build left, caches) and were not read: a system disk "
                       "is read as a triage collection is. Ingest with --full-disk to read them all")


# --- the listing -----------------------------------------------------------------------------------------

DAMAGE = (struct.error, ValueError, LookupError, ArithmeticError, zlib.error)


def walk(source: SpooledSource, name: str, parts: Iterable[SpooledSource] = (), *, whole: bool = False) -> Iterator[Found]:
    """What an image holds: ``Note``s about the image, then for each partition its files (``FileEntry``, whose
    ``open`` reads it when called) or why it is not read (``Unread``); ``None`` now and then while it reads.

    Of a system disk (Windows: ``triage.keep``; Linux: ``triage.keep_linux``) the files in the triage scope
    are given and how many were left is a note; with ``whole`` every file is given."""
    sources = [_Source(one) for one in (source, *parts)]
    with _open(sources):
        try:
            image = open_image(sources, name)
            found = partitions(image)
        except DiskError as exc:
            yield Note(exc.reason, "blocking", exc.detail)
            return
        except DAMAGE as exc:
            yield Note("damaged_image", "blocking", str(exc)[:200])
            return
        yield from getattr(image, "notes", ())
        if isinstance(image, Ewf):
            try:
                yield from image.verify()
            except DiskError as exc:    # a chunk does not hold: the listing goes on, reading what does
                yield Note("image_hash_unchecked", "degraded", f"{exc.reason}: {exc.detail}")
        for part in found:
            label = f"p{part.index}"
            if part.start >= image.size:
                yield Unread(label, "image_short", f"the partition starts at {part.start}, past the end of the "
                             f"image ({image.size}): a split image is read with its parts beside the first")
                continue
            size = part.size
            if part.start + size > image.size:
                yield Note("image_short", "degraded", f"{label} ends at {part.start + size}, the image at "
                           f"{image.size}: what is past the end reads as nothing")
                size = image.size - part.start
            if part.kind == RESERVED:
                yield Unread(label, "reserved_partition", "a Microsoft Reserved partition (MSR): it never holds "
                             "a file system, and nothing of it is read")
                continue
            try:
                try:
                    fs = filesystem(Volume(image, part.start, size))
                except DiskError as exc:
                    if part.kind in EFI_SYSTEM and exc.reason in NO_READER:
                        raise DiskError("efi_partition", f"the EFI system partition ({exc.detail or exc.reason}): "
                                        "the loader's files, which this reader does not read") from exc
                    raise
                for entry in fs.files(whole=whole):
                    if entry is None:
                        yield None
                        continue
                    if isinstance(entry, Note):
                        yield Note(entry.reason, entry.severity, f"{label}: {entry.detail}")
                        continue
                    opener = None if entry.open is None else _reading(sources, entry.open)
                    yield FileEntry(f"{label}/{entry.path}", entry.size, opener, entry.written, entry.reason)
            except DiskError as exc:
                yield Unread(label, exc.reason, exc.detail)
            except DAMAGE as exc:
                yield Unread(label, "damaged_filesystem", str(exc)[:200])


def _reading(sources: list[_Source], opener: Callable[[], Iterator[bytes]]) -> Callable[[], Iterator[bytes]]:
    def content() -> Iterator[bytes]:
        with _open(sources):
            yield from opener()
    return content
