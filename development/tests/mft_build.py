"""Synthetic NTFS $MFT and $UsnJrnl:$J bytes for the file-system parser tests.

Written from the on-disk layout (FILE record header, update sequence array, resident attribute
header, $STANDARD_INFORMATION, $FILE_NAME, USN_RECORD_V2/V3), not taken from a real volume.
"""
from __future__ import annotations

import struct

RECORD = 1024
SECTOR = 512
USN_VALUE = 0x0001
EPOCH = 116_444_736_000_000_000  # FILETIME of 1970-01-01


def filetime(seconds: float) -> int:
    """FILETIME of a Unix time; whole 100 ns steps."""
    return EPOCH + round(seconds * 10_000_000)


def _resident(type_code: int, content: bytes, attr_id: int) -> bytes:
    body = struct.pack("<IIBBHHHIHBB", type_code, 0, 0, 0, 0x18, 0, attr_id, len(content), 0x18, 0, 0) + content
    body += b"\x00" * (-len(body) % 8)
    return body[:4] + struct.pack("<I", len(body)) + body[8:]


def standard_information(created: int, modified: int, changed: int, accessed: int, flags: int = 0x20) -> bytes:
    return struct.pack("<QQQQIIII IIQQ".replace(" ", ""), created, modified, changed, accessed, flags, 0, 0, 0,
                       0, 0, 0, 0)


def file_name(name: str, parent: int, parent_seq: int, times: tuple[int, int, int, int], *, namespace: int = 1,
              size: int = 0, flags: int = 0x20) -> bytes:
    encoded = name.encode("utf-16-le")
    return struct.pack("<QQQQQQQIIBB", parent | (parent_seq << 48), *times, size, size, flags, 0,
                       len(encoded) // 2, namespace) + encoded


def record(entry: int, sequence: int, attributes: list[tuple[int, bytes]], *, in_use: bool = True,
           is_dir: bool = False, links: int = 1, base: int = 0) -> bytes:
    """One FILE record with its fixups applied, as it is on disk."""
    first = 0x38
    body = b"".join(_resident(code, content, n) for n, (code, content) in enumerate(attributes))
    body += struct.pack("<I", 0xFFFFFFFF) + b"\x00" * 4
    used = first + len(body)
    assert used <= RECORD - 8
    header = struct.pack("<4sHHQHHHHIIQHHI", b"FILE", 0x30, 3, 0, sequence, links, first,
                         (1 if in_use else 0) | (2 if is_dir else 0), used, RECORD, base, len(attributes), 0, entry)
    data = bytearray(header + b"\x00" * (first - len(header)) + body)
    data += b"\x00" * (RECORD - len(data))
    originals = []
    for sector in range(RECORD // SECTOR):
        end = (sector + 1) * SECTOR
        originals.append(bytes(data[end - 2:end]))
        data[end - 2:end] = struct.pack("<H", USN_VALUE)
    data[0x30:0x36] = struct.pack("<H", USN_VALUE) + b"".join(originals)
    return bytes(data)


def entry(number: int, name: str, parent: int = 5, *, sequence: int = 1, si: tuple[int, int, int, int] | None = None,
          fn: tuple[int, int, int, int] | None = None, size: int = 0, is_dir: bool = False, in_use: bool = True,
          names: list[tuple[str, int, int, int]] | None = None, parent_seq: int = 5) -> bytes:
    """A file or folder with one $SI and one $FN per name. ``names``: more (name, parent, parent
    sequence, namespace) after the first; ``namespace`` 2 is a DOS 8.3 name, 1 Win32, 3 both."""
    t = filetime(1_795_000_000)
    si = si or (t, t, t, t)
    fn = fn or si
    flags = 0x10000000 if is_dir else 0x20
    attrs = [(0x10, standard_information(*si))]
    attrs.append((0x30, file_name(name, parent, parent_seq, fn, size=size, flags=flags)))
    for extra, extra_parent, extra_seq, namespace in names or []:
        attrs.append((0x30, file_name(extra, extra_parent, extra_seq, fn, namespace=namespace, size=size, flags=flags)))
    return record(number, sequence, attrs, in_use=in_use, is_dir=is_dir, links=1 + len(names or []))


def volume(entries: dict[int, bytes], count: int | None = None) -> bytes:
    """An $MFT: the entries by number, zeroes where there is none. Entry 0 ($MFT) and 5 (the root)
    are added when they are not given."""
    entries = dict(entries)
    entries.setdefault(0, entry(0, "$MFT", 5, sequence=1))
    entries.setdefault(5, entry(5, ".", 5, sequence=5, is_dir=True))
    count = count or max(entries) + 1
    return b"".join(entries.get(n, b"\x00" * RECORD) for n in range(count))


# USN_RECORD reasons used by the tests
USN_FILE_CREATE = 0x00000100
USN_DATA_EXTEND = 0x00000002
USN_RENAME_NEW = 0x00002000
USN_FILE_DELETE = 0x00000200
USN_CLOSE = 0x80000000


def usn_v2(usn: int, entry_no: int, seq: int, parent: int, parent_seq: int, ts: int, reason: int, name: str,
           attrs: int = 0x20) -> bytes:
    encoded = name.encode("utf-16-le")
    head = struct.pack("<IHHQQqQIIIIHH", 0, 2, 0, entry_no | (seq << 48), parent | (parent_seq << 48), usn, ts,
                       reason, 0, 0, attrs, len(encoded), 60)
    data = head + encoded
    data += b"\x00" * (-len(data) % 8)
    return struct.pack("<I", len(data)) + data[4:]


def usn_v3(usn: int, entry_no: int, seq: int, parent: int, parent_seq: int, ts: int, reason: int, name: str,
           attrs: int = 0x20) -> bytes:
    encoded = name.encode("utf-16-le")
    file_ref = struct.pack("<QQ", entry_no | (seq << 48), 0)
    parent_ref = struct.pack("<QQ", parent | (parent_seq << 48), 0)
    head = (struct.pack("<IHH", 0, 3, 0) + file_ref + parent_ref
            + struct.pack("<qQIIIIHH", usn, ts, reason, 0, 0, attrs, len(encoded), 76))
    data = head + encoded
    data += b"\x00" * (-len(data) % 8)
    return struct.pack("<I", len(data)) + data[4:]
