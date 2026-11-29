"""Synthetic shortcut files for tests, from [MS-SHLLINK]: ShellLinkHeader, LinkInfo with a VolumeID
and a local base path, StringData (Unicode), a TrackerDataBlock and the terminal block."""
from __future__ import annotations

import struct

CLSID = bytes.fromhex("0114020000000000c000000000000046")
HAS_LINK_INFO, HAS_WORKING_DIR, HAS_ARGUMENTS, IS_UNICODE = 0x02, 0x10, 0x20, 0x80


def lnk(target: str = "C:\\Windows\\System32\\cmd.exe", times: tuple[int, int, int] = (0, 0, 0),
        size: int = 289_792, arguments: str | None = "/c whoami", working_dir: str | None = "C:\\Windows",
        serial: int = 0x1234ABCD, label: str = "OS", machine: str | None = "ws01") -> bytes:
    """``times`` is (created, accessed, written) of the target, FILETIME."""
    flags = HAS_LINK_INFO | IS_UNICODE | (HAS_WORKING_DIR if working_dir else 0) | (HAS_ARGUMENTS if arguments else 0)
    header = struct.pack("<I16sIIQQQIIIH10s", 0x4C, CLSID, flags, 0x20, times[0], times[1], times[2], size, 0, 1, 0,
                         b"\x00" * 10)
    volume = struct.pack("<IIII", 0, 3, serial, 0x10) + label.encode("ascii") + b"\x00"
    volume = struct.pack("<I", len(volume)) + volume[4:]
    base = target.encode("ascii") + b"\x00"
    head_size = 0x1C
    volume_at = head_size
    base_at = volume_at + len(volume)
    suffix_at = base_at + len(base)
    body = volume + base + b"\x00"
    info = struct.pack("<IIIIIII", head_size + len(body), head_size, 1, volume_at, base_at, 0, suffix_at) + body
    strings = b""
    for text in (working_dir, arguments):
        if text:
            strings += struct.pack("<H", len(text)) + text.encode("utf-16-le")
    extra = b""
    if machine is not None:
        extra += struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + machine.encode("ascii").ljust(16, b"\x00") \
            + b"\x11" * 32 + b"\x22" * 32
    return header + info + strings + extra + b"\x00\x00\x00\x00"
