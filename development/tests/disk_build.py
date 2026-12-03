"""Synthetic disk images for the F18 tests: NTFS and ext4 volumes, MBR and GPT disks, and the containers that
hold a disk (VHD, VHDX, VMDK, E01). Written from the on-disk layouts the reader cites (the NTFS FILE record and
attribute headers, the ext4 superblock, group descriptor, inode and extent tree, the VHD footer and dynamic
header, the VHDX region and metadata tables, the VMDK sparse header, EWF sections), not taken from real images.
"""
from __future__ import annotations

import hashlib
import struct
import uuid
import zlib
from dataclasses import dataclass, field

from mft_build import RECORD, SECTOR, USN_VALUE, file_name, filetime, standard_information

CLUSTER = 4096
T_WRITTEN = 1_717_200_000          # 2024-06-01 00:00 UTC


# --- NTFS ----------------------------------------------------------------------------------------------

def encode_runs(runs: list[tuple[int, int | None]]) -> bytes:
    out, previous = b"", 0
    for length, lcn in runs:
        size = length.to_bytes(max(1, (length.bit_length() + 7) // 8), "little")
        if lcn is None:
            out += bytes([len(size)]) + size
            continue
        delta, n = lcn - previous, 1
        while not -(1 << (8 * n - 1)) <= delta < (1 << (8 * n - 1)):
            n += 1
        out += bytes([n << 4 | len(size)]) + size + delta.to_bytes(n, "little", signed=True)
        previous = lcn
    return out + b"\0"


def resident(type_code: int, content: bytes, *, name: str = "", attr_id: int = 0) -> bytes:
    encoded = name.encode("utf-16-le")
    value_at = (24 + len(encoded) + 7) // 8 * 8
    body = struct.pack("<IIBBHHHIHBB", type_code, 0, 0, len(encoded) // 2, 24 if encoded else 0, 0, attr_id,
                       len(content), value_at, 0, 0) + encoded
    body += b"\0" * (value_at - len(body)) + content
    body += b"\0" * (-len(body) % 8)
    return body[:4] + struct.pack("<I", len(body)) + body[8:]


def nonresident(type_code: int, runs: list[tuple[int, int | None]], size: int, *, name: str = "", flags: int = 0,
                unit: int = 0, initialized: int | None = None, start_vcn: int = 0, attr_id: int = 0) -> bytes:
    encoded, packed = name.encode("utf-16-le"), encode_runs(runs)
    head = 72 if unit else 64
    runs_at = (head + len(encoded) + 7) // 8 * 8
    length = (runs_at + len(packed) + 7) // 8 * 8
    clusters = sum(n for n, _ in runs)
    allocated = clusters * CLUSTER
    body = struct.pack("<IIBBHHHQQHHIQQQ", type_code, length, 1, len(encoded) // 2, head, flags, attr_id, start_vcn,
                       start_vcn + max(0, clusters - 1), runs_at, unit, 0, allocated, size,
                       size if initialized is None else initialized)
    if unit:
        body += struct.pack("<Q", allocated)
    body += encoded
    body += b"\0" * (runs_at - len(body)) + packed
    return body + b"\0" * (length - len(body))


def attribute_list(entries: list[tuple[int, int, int, str]]) -> bytes:
    """$ATTRIBUTE_LIST entries: (type, start VCN, record number, name)."""
    out = b""
    for n, (kind, vcn, ref, name) in enumerate(entries):
        encoded = name.encode("utf-16-le")
        length = (26 + len(encoded) + 7) // 8 * 8
        item = struct.pack("<IHBBQQH", kind, length, len(encoded) // 2, 26, vcn, ref | (1 << 48), n) + encoded
        out += item + b"\0" * (length - len(item))
    return out


def file_record(number: int, attributes: list[bytes], *, is_dir: bool = False, in_use: bool = True,
                base: int = 0) -> bytes:
    first = 0x38
    body = b"".join(attributes) + struct.pack("<I", 0xFFFFFFFF) + b"\0" * 4
    used = first + len(body)
    assert used <= RECORD - 8, used
    header = struct.pack("<4sHHQHHHHIIQHHI", b"FILE", 0x30, 3, 0, 1, 1, first,
                         (1 if in_use else 0) | (2 if is_dir else 0), used, RECORD, base | ((1 << 48) if base else 0),
                         len(attributes), 0, number)
    data = bytearray(header + b"\0" * (first - len(header)) + body)
    data += b"\0" * (RECORD - len(data))
    originals = []
    for sector in range(RECORD // SECTOR):
        end = (sector + 1) * SECTOR
        originals.append(bytes(data[end - 2:end]))
        data[end - 2:end] = struct.pack("<H", USN_VALUE)
    data[0x30:0x36] = struct.pack("<H", USN_VALUE) + b"".join(originals)
    return bytes(data)


def lznt1_compress(data: bytes) -> bytes:
    """A plain LZNT1 compressor (greedy, a short window): what the reader must undo."""
    out = bytearray()
    for start in range(0, len(data), 4096):
        chunk, body, i = data[start:start + 4096], bytearray(), 0
        while i < len(chunk):
            flags_at, flags = len(body), 0
            body.append(0)
            for bit in range(8):
                if i >= len(chunk):
                    break
                best = (0, 0)
                if i:
                    pos, mask, shift = i - 1, 0xFFF, 12
                    while pos >= 0x10:
                        mask, shift, pos = mask >> 1, shift - 1, pos >> 1
                    for back in range(1, min(i, 1 << (16 - shift), 64) + 1):
                        length = 0
                        while i + length < len(chunk) and length < mask + 3 and \
                                chunk[i + length] == chunk[i + length - back]:
                            length += 1
                        if length > best[0]:
                            best = (length, back)
                if best[0] >= 3:
                    body += struct.pack("<H", ((best[1] - 1) << shift) | (best[0] - 3))
                    flags |= 1 << bit
                    i += best[0]
                else:
                    body.append(chunk[i])
                    i += 1
            body[flags_at] = flags
        if len(body) < len(chunk):
            out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
        else:
            out += struct.pack("<H", 0x3000 | (len(chunk) - 1)) + chunk
    return bytes(out)


@dataclass
class Ntfs:
    """An NTFS volume of 4 KiB clusters and 1 KiB records: $MFT at cluster 4 (64 records), data from cluster 32."""
    clusters: int = 512
    records: dict[int, bytes] = field(default_factory=dict)
    data: dict[int, bytes] = field(default_factory=dict)       # cluster -> content
    next_cluster: int = 32
    next_record: int = 24

    def __post_init__(self) -> None:
        t = filetime(T_WRITTEN)
        self.times = (t, t, t, t)
        self.records[5] = self._entry(5, ".", 5, [], is_dir=True)
        self.records[11] = self._entry(11, "$Extend", 5, [], is_dir=True)

    def _entry(self, number: int, name: str, parent: int, data: list[bytes], *, is_dir: bool = False,
               extra: list[bytes] = ()) -> bytes:
        attrs = [resident(0x10, standard_information(*self.times), attr_id=0),
                 resident(0x30, file_name(name, parent, 1, self.times, flags=0x10000000 if is_dir else 0x20),
                          attr_id=1)]
        return file_record(number, attrs + list(extra) + data, is_dir=is_dir)

    def place(self, content: bytes, *, gap: bool = False) -> list[tuple[int, int | None]]:
        """Clusters for ``content``; in two runs with a free cluster between them when ``gap``."""
        count = max(1, -(-len(content) // CLUSTER))
        padded = content.ljust(count * CLUSTER, b"\0")
        runs = []
        pieces = [(0, count // 2), (count // 2, count)] if gap and count > 1 else [(0, count)]
        for a, b in pieces:
            first = self.next_cluster
            for i in range(a, b):
                self.data[first + i - a] = padded[i * CLUSTER:(i + 1) * CLUSTER]
            runs.append((b - a, first))
            self.next_cluster = first + (b - a) + (1 if gap else 0)
        return runs

    def number(self) -> int:
        self.next_record += 1
        return self.next_record

    def folder(self, name: str, parent: int = 5) -> int:
        n = self.number()
        self.records[n] = self._entry(n, name, parent, [], is_dir=True)
        return n

    def file(self, name: str, content: bytes, parent: int = 5, *, resident_data: bool = False, gap: bool = False,
             streams: dict[str, bytes] | None = None, encrypted: bool = False) -> int:
        n = self.number()
        if resident_data:
            data = [resident(0x80, content, attr_id=2)]
        else:
            data = [nonresident(0x80, self.place(content, gap=gap), len(content), flags=0x4000 if encrypted else 0,
                                attr_id=2)]
        for i, (stream, value) in enumerate((streams or {}).items()):
            data.append(resident(0x80, value, name=stream, attr_id=3 + i))
        self.records[n] = self._entry(n, name, parent, data)
        return n

    def compressed(self, name: str, units: list[bytes], parent: int = 5) -> int:
        """A compressed file of 64 KiB units, each given as its content: compressed when it compresses, as
        it is when it does not, sparse when it is all zeros."""
        n, runs, size = self.number(), [], 0
        for unit in units:
            size += len(unit)
            if not any(unit):
                runs.append((16, None))
                continue
            packed = lznt1_compress(unit)
            if len(packed) <= 15 * CLUSTER:
                runs += self.place(packed)
                runs.append((16 - runs[-1][0], None))
            else:
                runs += self.place(unit)
        self.records[n] = self._entry(n, name, parent, [nonresident(0x80, runs, size, flags=0x0001, unit=4,
                                                                    attr_id=2)])
        return n

    def journal(self, content: bytes, lead_clusters: int) -> int:
        n = self.number()
        runs = [(lead_clusters, None)] + self.place(content)
        data = [nonresident(0x80, runs, lead_clusters * CLUSTER + len(content), name="$J", attr_id=2),
                resident(0x80, b"\0" * 32, name="$Max", attr_id=3)]
        self.records[n] = self._entry(n, "$UsnJrnl", 11, data)
        return n

    def listed(self, name: str, content: bytes, parent: int = 5) -> int:
        """A file whose $DATA is in an extension record named by its attribute list."""
        base, ext = self.number(), self.number()
        listing = attribute_list([(0x10, 0, base, ""), (0x30, 0, base, ""), (0x80, 0, ext, "")])
        self.records[base] = self._entry(base, name, parent, [], extra=[resident(0x20, listing, attr_id=4)])
        self.records[ext] = file_record(ext, [nonresident(0x80, self.place(content), len(content), attr_id=2)],
                                        base=base)
        return base

    def build(self) -> bytes:
        mft_runs = [(16, 4)]
        self.records[0] = self._entry(0, "$MFT", 5, [nonresident(0x80, mft_runs, 64 * RECORD, attr_id=2)])
        out = bytearray(self.clusters * CLUSTER)
        boot = bytearray(512)
        boot[0:3], boot[3:11] = b"\xEB\x52\x90", b"NTFS    "
        struct.pack_into("<HB", boot, 11, 512, 8)
        boot[0x15] = 0xF8
        struct.pack_into("<QQQ", boot, 0x28, self.clusters * 8 - 1, 4, 2)
        struct.pack_into("<bxxxb", boot, 0x40, -10, 1)
        boot[510:512] = b"\x55\xaa"
        out[0:512] = boot
        for number, raw in self.records.items():
            at = 4 * CLUSTER + number * RECORD
            out[at:at + RECORD] = raw
        for cluster, raw in self.data.items():
            out[cluster * CLUSTER:(cluster + 1) * CLUSTER] = raw
        return bytes(out)


# --- ext4 ------------------------------------------------------------------------------------------------

BLOCK = 4096


def ext4(files: dict[str, bytes], *, mapped: tuple[str, ...] = (), inline: tuple[str, ...] = (),
         written: int = T_WRITTEN) -> bytes:
    """An ext4 volume of 4 KiB blocks, one group: superblock, group descriptor at block 1, inode table at
    blocks 4-7 (32 inodes of 256 bytes), data from block 16. Files are in extents, in direct blocks
    (``mapped``) or inline (``inline``); folders are made from the paths."""
    blocks = 128
    image = bytearray(blocks * BLOCK)
    inodes: dict[int, bytes] = {}
    next_block, next_inode = [16], [12]
    tree: dict[str, dict] = {"": {}}
    for path in files:
        parts = path.split("/")
        for i in range(1, len(parts)):
            tree.setdefault("/".join(parts[:i]), {})

    def allocate(content: bytes) -> tuple[int, int]:
        first, count = next_block[0], max(1, -(-len(content) // BLOCK))
        image[first * BLOCK:first * BLOCK + len(content)] = content
        next_block[0] += count
        return first, count

    def inode(mode: int, content: bytes, *, how: str) -> bytes:
        node = bytearray(256)
        struct.pack_into("<HHIIII", node, 0, mode, 0, len(content) & 0xFFFFFFFF, written, written, written)
        struct.pack_into("<H", node, 26, 1)
        if how == "inline":
            struct.pack_into("<I", node, 32, 0x10000000)
            node[40:40 + len(content)] = content
        elif how == "mapped":
            first, count = allocate(content)
            struct.pack_into(f"<{count}I", node, 40, *range(first, first + count))
        else:
            first, count = allocate(content)
            struct.pack_into("<I", node, 32, 0x80000)
            struct.pack_into("<HHHHI", node, 40, 0xF30A, 1, 4, 0, 0)
            struct.pack_into("<IHHI", node, 52, 0, count, 0, first)
        struct.pack_into("<I", node, 108, len(content) >> 32)
        return bytes(node)

    numbers = {"": 2}
    for folder in sorted(tree):
        if folder:
            numbers[folder] = next_inode[0]
            next_inode[0] += 1
    for path in files:
        numbers[path] = next_inode[0]
        next_inode[0] += 1
    assert next_inode[0] <= 32

    def parent(path: str) -> str:
        return path.rsplit("/", 1)[0] if "/" in path else ""

    def entries(folder: str) -> bytes:
        kids = [(p, 2) for p in tree if p and parent(p) == folder] + [(p, 1) for p in files if parent(p) == folder]
        items = [(".", numbers[folder], 2), ("..", numbers[parent(folder)], 2)]
        items += [(p.rsplit("/", 1)[-1], numbers[p], kind) for p, kind in kids]
        out = b""
        for i, (name, number, kind) in enumerate(items):
            encoded = name.encode()
            length = (8 + len(encoded) + 3) // 4 * 4
            if i == len(items) - 1:
                length = BLOCK - len(out)
            out += struct.pack("<IHBB", number, length, len(encoded), kind) + encoded
            out += b"\0" * (length - 8 - len(encoded))
        return out

    for folder in sorted(tree, key=lambda p: (p.count("/"), p)):
        inodes[numbers[folder]] = inode(0x41ED, entries(folder), how="extents")
    for path, content in files.items():
        how = "inline" if path in inline else "mapped" if path in mapped else "extents"
        inodes[numbers[path]] = inode(0x81A4, content, how=how)
    sb = bytearray(1024)
    struct.pack_into("<II", sb, 0, 32, blocks)
    struct.pack_into("<III", sb, 20, 0, 2, 2)
    struct.pack_into("<III", sb, 32, 32768, 32768, 32)
    struct.pack_into("<H", sb, 56, 0xEF53)
    struct.pack_into("<I", sb, 76, 1)
    struct.pack_into("<IH", sb, 84, 11, 256)
    struct.pack_into("<III", sb, 92, 0, 0x2 | 0x40 | 0x8000, 0)
    image[1024:2048] = sb
    struct.pack_into("<III", image, BLOCK, 2, 3, 4)
    for number, raw in inodes.items():
        at = 4 * BLOCK + (number - 1) * 256
        image[at:at + 256] = raw
    return bytes(image)


# --- disks -----------------------------------------------------------------------------------------------

def mbr(*volumes: bytes, kinds: tuple[int, ...] = ()) -> bytes:
    """A disk with an MBR and a primary partition for each volume, the first at LBA 2048."""
    table, body, lba = bytearray(512), bytearray(2048 * SECTOR), 2048
    for i, volume in enumerate(volumes):
        count = -(-len(volume) // SECTOR)
        struct.pack_into("<B3xB3xII", table, 446 + 16 * i, 0x80 if i == 0 else 0, kinds[i] if i < len(kinds) else 0x07,
                         lba, count)
        body += volume.ljust(count * SECTOR, b"\0")
        lba += count
    table[510:512] = b"\x55\xaa"
    return bytes(table) + bytes(body[512:])


def extended(primary: bytes, logical: bytes) -> bytes:
    """A primary partition and an extended partition holding one logical partition."""
    first = -(-len(primary) // SECTOR)
    ext_lba = 2048 + first
    second = -(-len(logical) // SECTOR)
    disk = bytearray((ext_lba + 2048 + second) * SECTOR)
    struct.pack_into("<B3xB3xII", disk, 446, 0x80, 0x07, 2048, first)
    struct.pack_into("<B3xB3xII", disk, 462, 0, 0x05, ext_lba, 2048 + second)
    disk[510:512] = b"\x55\xaa"
    disk[2048 * SECTOR:2048 * SECTOR + len(primary)] = primary
    ebr = ext_lba * SECTOR
    struct.pack_into("<B3xB3xII", disk, ebr + 446, 0, 0x83, 2048, second)
    disk[ebr + 510:ebr + 512] = b"\x55\xaa"
    disk[(ext_lba + 2048) * SECTOR:(ext_lba + 2048) * SECTOR + len(logical)] = logical
    return bytes(disk)


BASIC_DATA = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")


def gpt(*volumes: bytes, kinds: tuple[uuid.UUID, ...] = ()) -> bytes:
    """A disk with a GPT and a partition for each volume, the first at LBA 2048; ``kinds`` are their type
    GUIDs (a basic data partition when not given)."""
    counts = [-(-len(volume) // SECTOR) for volume in volumes]
    count = sum(counts)
    disk = bytearray((2048 + count + 34) * SECTOR)
    struct.pack_into("<B3xB3xII", disk, 446, 0, 0xEE, 1, len(disk) // SECTOR - 1)
    disk[510:512] = b"\x55\xaa"
    header = bytearray(92)
    header[0:8] = b"EFI PART"
    struct.pack_into("<IIIIQQQQ16sQII", header, 8, 0x10000, 92, 0, 0, 1, len(disk) // SECTOR - 1, 34,
                     len(disk) // SECTOR - 34, uuid.uuid4().bytes_le, 2, 128, 128)
    disk[512:604] = header
    lba = 2048
    for i, (volume, sectors) in enumerate(zip(volumes, counts)):
        kind = kinds[i] if i < len(kinds) else BASIC_DATA
        entry = kind.bytes_le + uuid.uuid4().bytes_le + struct.pack("<QQQ", lba, lba + sectors - 1, 0)
        disk[1024 + 128 * i:1024 + 128 * i + len(entry)] = entry
        disk[lba * SECTOR:lba * SECTOR + len(volume)] = volume
        lba += sectors
    return bytes(disk)


# --- containers ------------------------------------------------------------------------------------------

def vhd_footer(size: int, disk_type: int, data_offset: int) -> bytes:
    footer = bytearray(512)
    struct.pack_into(">8sIIQI4sIIQQIII", footer, 0, b"conectix", 2, 0x10000, data_offset, 0, b"test", 0x10000,
                     0x5769326B, size, size, 0, disk_type, 0)
    footer[68:84] = uuid.uuid4().bytes
    return bytes(footer)


def vhd_fixed(disk: bytes) -> bytes:
    return disk + vhd_footer(len(disk), 2, 0xFFFFFFFFFFFFFFFF)


def vhd_dynamic(disk: bytes, block: int = 64 * 1024, disk_type: int = 3) -> bytes:
    size = -(-len(disk) // block) * block
    disk = disk.ljust(size, b"\0")
    entries = size // block
    footer = vhd_footer(size, disk_type, 512)
    header = bytearray(1024)
    table_at = 1536
    struct.pack_into(">8sQQIII", header, 0, b"cxsparse", 0xFFFFFFFFFFFFFFFF, table_at, 0x10000, entries, block)
    table_len = -(-entries * 4 // SECTOR) * SECTOR
    out = bytearray(footer + header) + bytearray(b"\xff" * table_len)
    bitmap = (block // SECTOR + 4095) // 4096 * 512
    for i in range(entries):
        piece = disk[i * block:(i + 1) * block]
        if not any(piece):
            continue
        struct.pack_into(">I", out, table_at + 4 * i, len(out) // SECTOR)
        out += b"\xff" * bitmap + piece
    return bytes(out) + footer


def _guid(text: str) -> bytes:
    return uuid.UUID(text).bytes_le


def vhdx_write_guid(image: bytes) -> str:
    """DataWriteGuid of a VHDX this module made (its first header)."""
    return str(uuid.UUID(bytes_le=image[64 * 1024 + 32:64 * 1024 + 48])).upper()


def vhdx(disk: bytes, block: int = 2**20, *, parent: bytes | None = None, parent_name: str = "base.vhdx",
         linkage: str | None = None, partly: bool = False) -> bytes:
    """A VHDX of ``disk``. With ``parent`` (the bytes of the parent's disk) a differencing VHDX: a block that is
    the parent's is left out (state 0); with ``partly`` the first block that differs is partly present (7), only
    its differing sectors marked in the sector bitmap, the others filled with what must not be read."""
    size = -(-len(disk) // block) * block
    disk = disk.ljust(size, b"\0")
    base = None if parent is None else parent.ljust(size, b"\0")
    payload = size // block
    out = bytearray(3 * 2**20)
    out[0:8] = b"vhdxfile"
    write_guid = uuid.uuid4()
    for at, sequence in ((64 * 1024, 2), (128 * 1024, 1)):
        head = bytearray(4096)
        head[0:4] = b"head"
        struct.pack_into("<Q", head, 8, sequence)
        head[16:32], head[32:48] = uuid.uuid4().bytes_le, write_guid.bytes_le
        out[at:at + 4096] = head
    region = bytearray(64 * 1024)
    region[0:4] = b"regi"
    struct.pack_into("<I", region, 8, 2)
    region[16:48] = _guid("2DC27766-F623-4200-9D64-115E9BFD4A08") + struct.pack("<QII", 2 * 2**20, 2**20, 1)
    region[48:80] = _guid("8B7CA206-4790-4B9A-B8FE-575F050F886E") + struct.pack("<QII", 2**20, 2**20, 1)
    out[192 * 1024:256 * 1024] = region
    meta = bytearray(2**20)
    meta[0:8] = b"metadata"
    items = [("CAA16737-FA36-4D43-B3B6-33F0AA44E76B", struct.pack("<II", block, 2 if parent is not None else 0)),
             ("2FA54224-CD1B-4876-B211-5DBED83BF4B8", struct.pack("<Q", size)),
             ("8141BF1D-A96F-4709-BA47-F233A8FAAB5F", struct.pack("<I", 512))]
    if parent is not None:
        pairs = [("parent_linkage", "{" + (linkage or str(uuid.uuid4())).upper() + "}"),
                 ("relative_path", ".\\" + parent_name), ("absolute_win32_path", "D:\\vm\\" + parent_name)]
        locator = bytearray(_guid("B04AEFB7-D19E-4A81-B789-25B8E9445913") + struct.pack("<HH", 0, len(pairs)))
        strings, at = b"", 20 + 12 * len(pairs)
        for key, value in pairs:
            k, v = key.encode("utf-16-le"), value.encode("utf-16-le")
            locator += struct.pack("<IIHH", at + len(strings), at + len(strings) + len(k), len(k), len(v))
            strings += k + v
        items.append(("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C", bytes(locator) + strings))
    struct.pack_into("<H", meta, 10, len(items))
    at = 64 * 1024
    for i, (guid, value) in enumerate(items):
        meta[32 + 32 * i:64 + 32 * i] = _guid(guid) + struct.pack("<IIII", at, len(value), 0, 0)
        meta[at:at + len(value)] = value
        at += 4096
    out[2**20:2 * 2**20] = meta
    bat = bytearray(2**20)
    ratio = (2**23 * 512) // block
    marked = False
    for i in range(payload):
        piece = disk[i * block:(i + 1) * block]
        if base is not None and piece == base[i * block:(i + 1) * block]:
            continue
        if base is None and not any(piece):
            continue
        if base is not None and partly and not marked:
            marked = True
            old = base[i * block:(i + 1) * block]
            bitmap, stored = bytearray(2**20), bytearray(b"\xee" * block)   # \xee: not to be read
            for n in range(block // 512):
                if piece[n * 512:(n + 1) * 512] != old[n * 512:(n + 1) * 512]:
                    stored[n * 512:(n + 1) * 512] = piece[n * 512:(n + 1) * 512]
                    bit = (i % ratio) * (block // 512) + n
                    bitmap[bit // 8] |= 1 << (bit % 8)
            struct.pack_into("<Q", bat, 8 * (i + i // ratio), (len(out) // 2**20) << 20 | 7)
            out += stored
            struct.pack_into("<Q", bat, 8 * ((i // ratio) * (ratio + 1) + ratio), (len(out) // 2**20) << 20 | 6)
            out += bitmap
            continue
        struct.pack_into("<Q", bat, 8 * (i + i // ratio), (len(out) // 2**20) << 20 | 6)
        out += piece
    out[2 * 2**20:3 * 2**20] = bat
    return bytes(out)


def vmdk_sparse(disk: bytes, grain: int = 128) -> bytes:
    sectors = -(-len(disk) // SECTOR)
    grains = -(-sectors // grain)
    per = 512
    tables = -(-grains // per)
    gd_at, gt_at = 1, 2
    overhead = gt_at + tables * (per * 4 // SECTOR)
    header = struct.pack("<4sIIQQQQIQQQB4sH", b"KDMV", 1, 3, sectors, grain, 0, 0, per, 0, gd_at, overhead, 0,
                         b"\n \r\n", 0).ljust(512, b"\0")
    out = bytearray(header) + bytearray((overhead - 1) * SECTOR)
    for t in range(tables):
        struct.pack_into("<I", out, gd_at * SECTOR + 4 * t, gt_at + t * (per * 4 // SECTOR))
    disk = disk.ljust(grains * grain * SECTOR, b"\0")
    for g in range(grains):
        piece = disk[g * grain * SECTOR:(g + 1) * grain * SECTOR]
        if not any(piece):
            continue
        struct.pack_into("<I", out, gt_at * SECTOR + 4 * g, len(out) // SECTOR)
        out += piece
    return bytes(out)


def vmdk_stream(disk: bytes, grain: int = 128) -> bytes:
    sectors = -(-len(disk) // SECTOR)
    grains = -(-sectors // grain)
    per = 512
    tables = -(-grains // per)

    def header(directory: int) -> bytes:
        return struct.pack("<4sIIQQQQIQQQB4sH", b"KDMV", 3, 0x30001, sectors, grain, 0, 0, per, 0, directory, 128,
                           0, b"\n \r\n", 1).ljust(512, b"\0")

    out = bytearray(header(0xFFFFFFFFFFFFFFFF)) + bytearray(127 * SECTOR)
    table = [0] * (tables * per)
    disk = disk.ljust(grains * grain * SECTOR, b"\0")
    for g in range(grains):
        piece = disk[g * grain * SECTOR:(g + 1) * grain * SECTOR]
        if not any(piece):
            continue
        packed = zlib.compress(piece)
        table[g] = len(out) // SECTOR
        marker = struct.pack("<QI", g * grain, len(packed)) + packed
        out += marker + b"\0" * (-len(marker) % SECTOR)
    gts = []
    for t in range(tables):
        out += struct.pack("<QII", per * 4 // SECTOR, 0, 1).ljust(SECTOR, b"\0")       # a grain table marker
        gts.append(len(out) // SECTOR)
        out += struct.pack(f"<{per}I", *table[t * per:(t + 1) * per])
    out += struct.pack("<QII", 1, 0, 2).ljust(SECTOR, b"\0")
    directory = len(out) // SECTOR
    out += struct.pack(f"<{tables}I", *gts).ljust(SECTOR, b"\0")
    out += struct.pack("<QII", 1, 0, 3).ljust(SECTOR, b"\0")
    out += header(directory)
    out += bytes(SECTOR)
    return bytes(out)


EWF = b"EVF\x09\x0d\x0a\xff\x00"


def _section(kind: str, at: int, body: bytes, last: bool = False) -> bytes:
    size = 76 + len(body)
    descriptor = kind.encode().ljust(16, b"\0") + struct.pack("<QQ", at if last else at + size, size) + bytes(40)
    descriptor += struct.pack("<I", zlib.adler32(descriptor))
    return descriptor + body


def e01(disk: bytes, segments: int = 1, *, chunk: int = 32 * 1024, md5: bytes | None = None,
        compress: bool = True) -> list[bytes]:
    """The segment files of an E01 of ``disk``: chunks spread over ``segments`` files, zlib-compressed (or each
    with its Adler-32 when not ``compress``), and the MD5 of the media (or ``md5``) in the last."""
    size = -(-len(disk) // SECTOR) * SECTOR
    disk = disk.ljust(size, b"\0")
    chunks = [disk[i:i + chunk] for i in range(0, size, chunk)]
    per = -(-len(chunks) // segments)
    files = []
    for s in range(segments):
        out = bytearray(EWF + struct.pack("<BHH", 1, s + 1, 0))
        if s == 0:
            body = struct.pack("<B3xIIIQ", 1, len(chunks), chunk // SECTOR, SECTOR, size // SECTOR).ljust(1052, b"\0")
            out += _section("volume", len(out), body)
        mine = chunks[s * per:(s + 1) * per]
        data, offsets = bytearray(), []
        start = len(out) + 76
        for piece in mine:
            if compress:
                packed = zlib.compress(piece)
                if len(packed) < len(piece):
                    offsets.append((start + len(data)) | 0x80000000)
                    data += packed
                    continue
            offsets.append(start + len(data))
            data += piece + struct.pack("<I", zlib.adler32(piece))
        out += _section("sectors", len(out), bytes(data))
        table = struct.pack("<I4xQ4x", len(offsets), 0)
        table += struct.pack("<I", zlib.adler32(table)) + struct.pack(f"<{len(offsets)}I", *offsets) + bytes(4)
        out += _section("table", len(out), table)
        out += _section("table2", len(out), table)
        if s == segments - 1:
            digest = md5 if md5 is not None else hashlib.md5(disk).digest()
            out += _section("hash", len(out), digest + bytes(20))
            out += _section("done", len(out), b"", last=True)
        else:
            out += _section("next", len(out), b"", last=True)
        files.append(bytes(out))
    return files
