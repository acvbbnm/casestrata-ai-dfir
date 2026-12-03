"""What a registry hive's values mean (docs/spec/05_DESIGN_SPEC.md 6.1.1, Phase F2 to F4).

``windows_registry.py`` gives every key as a record. This module reads, beside those, the values
whose layout Windows documents or forensic practice has described publicly, and gives one record per
thing they hold: a program in the ShimCache, a run time in BAM, a folder in the ShellBags. Each is a
``kind`` of its own (the event code), with the key it came from and that key's last write time.

Written from public descriptions only (13.3): Microsoft Learn (registry keys of Run, Services,
Winlogon, Image File Execution Options, NetworkList, Uninstall, SAM account flags, Shell Folders and
KNOWNFOLDERID), and the published descriptions of the AppCompatCache, BAM, UserAssist, Amcache,
TaskCache DynamicInfo, SAM F value, MRUListEx and shell item (ITEMIDLIST) layouts used throughout
forensic training. Offsets are checked against the data's own sizes; what does not fit is passed
over and said once per hive (``ParseIssue``, info), never guessed.

    shimcache         SYSTEM AppCompatCache: path, the file's modified time, its place in the list.
                      Written at shutdown; a file listed is no proof that it ran (6.1.1)
    bam, dam          SYSTEM bam/dam UserSettings\\<SID>: a program's last run time, the user's SID
    userassist        NTUSER UserAssist: a program or shortcut, run count, focus, last run time
    amcache_file      Amcache InventoryApplicationFile (and the old Root\\File): path, SHA-1, size,
                      publisher; the key's last write is when it was first seen
    amcache_app       Amcache InventoryApplication: an installed application
    amcache_driver    Amcache InventoryDriverBinary: a driver file, SHA-1, signed or not
    service           SYSTEM Services\\<name>: image path, start type, service type, account
    service_dll       SYSTEM Services\\<name>\\Parameters: ServiceDll
    usb_device        SYSTEM Enum\\USBSTOR and Enum\\USB: a device, its serial, friendly name
    usb_first_install, usb_last_arrival, usb_last_removal
                      the device property times (0064, 0066, 0067)
    mounted_device    SYSTEM MountedDevices: a drive letter or volume and the device it was
    shutdown          SYSTEM Control\\Windows ShutdownTime
    autorun           Run, RunOnce, RunServices, policy Run, Winlogon Shell/Userinit/Taskman,
                      IFEO Debugger, AppInit_DLLs (SOFTWARE and NTUSER)
    task_cache        SOFTWARE TaskCache\\Tasks\\{id}: the task path, registration and last run time
    network_profile   SOFTWARE NetworkList\\Profiles: name, category, first and last connection
                      (local time, kept without a zone)
    network_signature SOFTWARE NetworkList\\Signatures: the gateway's MAC address of a profile
    installed_program SOFTWARE Uninstall: name, version, publisher, install date
    sam_user          SAM Users\\<RID>: name, RID, last logon, password set, failed logons, flags
    mru               RecentDocs, RunMRU, TypedPaths, TypedURLs, WordWheelQuery, OpenSave and
                      LastVisited (Pidl)MRU: an entry and its place; only the first place gets the
                      key's last write time, the others have no time of their own
    shellbag          ShellBags (BagMRU): a folder the user opened, by its full path
"""
from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from typing import Any

from casestrata.core.parsers import ParseIssue

FT_LOW = 10_000_000 * 86400 * 365                              # FILETIME of 1602: below (0 too) is no time
FT_HIGH = 116444736000000000 + 10_000_000 * 86400 * 365 * 430  # about 2400: above is no time either
ITEMS_MAX = 100_000        # entries read out of one list value (ShimCache holds up to 1024)

KNOWN_FOLDERS = {
    "{20d04fe0-3aea-1069-a2d8-08002b30309d}": "My Computer", "{59031a47-3f72-44a7-89c5-5595fe6b30ee}": "Users",
    "{450d8fba-ad25-11d0-98a8-0800361b1103}": "My Documents", "{208d2c60-3aea-1069-a2d7-08002b30309d}": "My Network Places",
    "{645ff040-5081-101b-9f08-00aa002f954e}": "Recycle Bin", "{21ec2020-3aea-1069-a2dd-08002b30309d}": "Control Panel",
    "{031e4825-7b94-4dc3-b131-e946b44c8dd5}": "Libraries", "{f02c1a0d-be21-4350-88b0-7367fc96ef3c}": "Network",
    "{679f85cb-0220-4080-b29b-5540cc05aab6}": "Quick Access", "{5399e694-6ce5-4d6c-8fce-1d8870fdcba0}": "Control Panel",
    "{26ee0668-a00a-44d7-9371-beb064c98683}": "Control Panel", "{4234d49b-0245-4df3-b780-3893943456e1}": "Applications",
    "{b4bfcc3a-db2c-424c-b029-7fe99a87c641}": "Desktop", "{374de290-123f-4565-9164-39c4925e467b}": "Downloads",
    "{fdd39ad0-238f-46af-adb4-6c85480369c7}": "Documents", "{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}": "System32",
    "{6d809377-6af0-444b-8957-a3773f02200e}": "Program Files", "{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}": "Program Files (x86)",
    "{f38bf404-1d43-42f2-9305-67de0b28fc23}": "Windows", "{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}": "SysWOW64",
    "{0139d44e-6afe-49f2-8690-3dafcae6ffb8}": "Common Programs", "{a77f5d77-2e2b-44c3-a6a2-aba601054a51}": "Programs",
    "{9e3995ab-1f9c-4f13-b827-48b24b6c7174}": "User Pinned", "{5e6c858f-0e22-4760-9afe-ea3317b67173}": "User Profiles",
    "{33e28130-4e1e-4676-835a-98395c3bc3bb}": "Pictures", "{4bd8d571-6d19-48d3-be97-422220080e43}": "Music",
    "{18989b1d-99b5-455b-841c-ab7c74e4ddfc}": "Videos", "{a4115719-d62e-491d-aa7c-e74b8be3b067}": "Start Menu",
    "{625b53c3-ab48-4ec1-ba1f-a1ef4146fc19}": "Start Menu", "{82a5ea35-d9cd-47c5-9629-e15d2f714e6e}": "Startup",
    "{b97d20bb-f46a-4c97-ba10-5e3608430854}": "Startup",
}
USERASSIST = {"{cebff5cd-ace2-4f4f-9178-9926f41749ea}": "executable", "{f4e57c4b-2036-45f0-a9ab-443bcfe33d9f}": "shortcut",
              "{75048700-ef1f-11d0-9888-006097deacf9}": "active_desktop", "{5e6ab780-7743-11cf-a12b-00aa004ae837}": "explorer"}
USB_TIMES = {"0064": "usb_first_install", "0066": "usb_last_arrival", "0067": "usb_last_removal"}
DEVICE_PROPERTIES = "{83da6326-97a6-4088-9453-a1923f573b29}"
RUN_KEYS = ("\\microsoft\\windows\\currentversion\\run", "\\microsoft\\windows\\currentversion\\runonce",
            "\\microsoft\\windows\\currentversion\\runonceex", "\\microsoft\\windows\\currentversion\\runservices",
            "\\microsoft\\windows\\currentversion\\runservicesonce",
            "\\microsoft\\windows\\currentversion\\policies\\explorer\\run",
            "\\wow6432node\\microsoft\\windows\\currentversion\\run",
            "\\wow6432node\\microsoft\\windows\\currentversion\\runonce",
            "\\microsoft\\windows nt\\currentversion\\terminal server\\install\\software\\microsoft\\windows\\currentversion\\run")
WINLOGON = "\\microsoft\\windows nt\\currentversion\\winlogon"
WINLOGON_VALUES = ("shell", "userinit", "taskman", "appsetup")
IFEO = ("\\microsoft\\windows nt\\currentversion\\image file execution options\\",
        "\\wow6432node\\microsoft\\windows nt\\currentversion\\image file execution options\\")
APPINIT = ("\\microsoft\\windows nt\\currentversion\\windows", "\\wow6432node\\microsoft\\windows nt\\currentversion\\windows")
TASKS = "\\microsoft\\windows nt\\currentversion\\schedule\\taskcache\\tasks\\"
PROFILES = "\\microsoft\\windows nt\\currentversion\\networklist\\profiles\\"
SIGNATURES = "\\microsoft\\windows nt\\currentversion\\networklist\\signatures\\"
UNINSTALL = ("\\microsoft\\windows\\currentversion\\uninstall\\", "\\wow6432node\\microsoft\\windows\\currentversion\\uninstall\\")
EXPLORER = "\\software\\microsoft\\windows\\currentversion\\explorer"
BAGMRU = ("\\local settings\\software\\microsoft\\windows\\shell\\bagmru", "\\software\\microsoft\\windows\\shell\\bagmru",
          "\\software\\microsoft\\windows\\shellnoroam\\bagmru")
NETWORK_CATEGORY = {0: "public", 1: "private", 2: "domain"}
# Defender settings that turn protection off (Microsoft Learn, Microsoft Defender Antivirus policy settings)
DEFENDER_SETTINGS = frozenset({"disableantispyware", "disableantivirus", "disablerealtimemonitoring",
                               "disablebehaviormonitoring", "disableioavprotection", "disableonaccessprotection",
                               "disablescriptscanning", "spynetreporting", "submitsamplesconsent", "tamperprotection"})


def _texts(value: Any) -> list[str]:
    """A REG_SZ or REG_MULTI_SZ value as a list of strings."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v not in (None, "")]
    return []


def _text(value: Any) -> str | None:
    found = _texts(value)
    return found[0] if found else None


# ---- bytes ---------------------------------------------------------------------------------------

def as_bytes(data: Any) -> bytes | None:
    """A value's data as bytes: binary as regipy hands it, or a hex string of it."""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, str) and data and len(data) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", data):
        return bytes.fromhex(data)
    return None


def filetime(data: bytes, at: int = 0) -> int | None:
    """The FILETIME at ``at``, or None when there is none or it is no plausible time (0, or past 2400)."""
    if len(data) < at + 8:
        return None
    value = struct.unpack_from("<Q", data, at)[0]
    return value if FT_LOW < value < FT_HIGH else None


def utf16z(data: bytes, at: int = 0, limit: int | None = None) -> str:
    """The NUL-ended UTF-16LE text at ``at`` (to the end of ``data`` or ``limit`` when there is no NUL)."""
    end = len(data) if limit is None else min(len(data), limit)
    stop = at
    while stop + 1 < end and data[stop:stop + 2] != b"\x00\x00":
        stop += 2
    return data[at:stop].decode("utf-16-le", "replace")


def asciiz(data: bytes, at: int = 0) -> str:
    stop = data.find(b"\x00", at)
    return data[at:stop if stop >= 0 else len(data)].decode("cp1252", "replace")


def systemtime(data: bytes, at: int = 0) -> str | None:
    """A SYSTEMTIME (16 bytes) as ISO text without a zone: Windows writes these in local time."""
    if len(data) < at + 16:
        return None
    y, mo, _, d, h, mi, s, ms = struct.unpack_from("<8H", data, at)
    if not (1601 <= y <= 9999 and 1 <= mo <= 12 and 1 <= d <= 31 and h < 24 and mi < 60 and s < 62 and ms < 1000):
        return None
    return f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{s:02d}.{ms:03d}"


def mru_order(data: Any) -> list[int]:
    """The slots of an MRUListEx (DWORDs, most recent first, ended by 0xFFFFFFFF)."""
    raw = as_bytes(data) or b""
    out = []
    for at in range(0, len(raw) - 3, 4):
        slot = struct.unpack_from("<I", raw, at)[0]
        if slot == 0xFFFFFFFF:
            break
        out.append(slot)
    return out


def guid(data: bytes, at: int) -> str | None:
    if len(data) < at + 16:
        return None
    a, b, c = struct.unpack_from("<IHH", data, at)
    d = data[at + 8:at + 16]
    return f"{{{a:08x}-{b:04x}-{c:04x}-{d[:2].hex()}-{d[2:].hex()}}}"


def rot13(text: str) -> str:
    return text.translate(str.maketrans("ABCDEFGHIJKLMabcdefghijklmNOPQRSTUVWXYZnopqrstuvwxyz",
                                        "NOPQRSTUVWXYZnopqrstuvwxyzABCDEFGHIJKLMabcdefghijklm"))


def known_folder(path: str) -> str:
    """A path that starts with a KNOWNFOLDERID, with the folder's name in its place."""
    hit = re.match(r"(\{[0-9a-fA-F-]{36}\})(.*)", path)
    if not hit:
        return path
    name = KNOWN_FOLDERS.get(hit[1].lower())
    return f"{name}{hit[2]}" if name else path


# ---- shell items (ITEMIDLIST) ----------------------------------------------------------------------

def shell_item(item: bytes) -> tuple[str, int]:
    """(name, type) of one shell item: the bytes after its 2-byte size."""
    if not item:
        return "", -1
    kind = item[0]
    if kind == 0x1F and len(item) >= 18:     # a root folder by its class identifier
        ident = guid(item, 2) or ""
        return KNOWN_FOLDERS.get(ident, ident), kind
    if kind in (0x23, 0x25, 0x29, 0x2A, 0x2E, 0x2F) and len(item) > 1:   # a volume
        text = asciiz(item, 1).strip()
        if kind == 0x2E and len(item) >= 18:
            ident = guid(item, 2) or ""
            return KNOWN_FOLDERS.get(ident, ident), kind
        return text, kind
    if 0x30 <= kind <= 0x3F:                 # a file or a folder
        return _file_entry(item), kind
    if kind in (0x41, 0x42, 0x46, 0x47, 0x4C, 0xC3):   # a network location
        return asciiz(item, 3).strip() or asciiz(item, 4).strip(), kind
    if kind == 0x71 and len(item) >= 30:     # control panel
        return KNOWN_FOLDERS.get(guid(item, 12) or "", "Control Panel"), kind
    if kind == 0x74:                         # a users-files-folder delegate holding a file entry
        name = _long_name(item)
        return (name or "<delegate>"), kind
    if kind == 0x61:                         # a URI
        text = utf16z(item, 0x20) if len(item) > 0x22 else ""
        return text or "<uri>", kind
    return f"<0x{kind:02x}>", kind


def _long_name(item: bytes) -> str | None:
    """The long name in the extension block (0xBEEF0004) of a file entry."""
    at = item.find(b"\x04\x00\xef\xbe")
    start = at - 4           # the block starts with its size (2) and version (2): the signature is at +4
    if at < 0 or start < 0 or start + 8 > len(item):
        return None
    size, version = struct.unpack_from("<HH", item, start)
    offset = {3: 0x14, 7: 0x26, 8: 0x2A, 9: 0x2E}.get(version)
    if version > 9:
        offset = 0x2E
    if offset is None or start + offset >= min(len(item), start + size):
        return None
    name = utf16z(item, start + offset, start + size)
    return name if name and name.isprintable() else None


def _file_entry(item: bytes) -> str:
    if len(item) < 13:
        return ""
    wide = bool(item[0] & 0x04)
    short = utf16z(item, 12) if wide else asciiz(item, 12)
    return _long_name(item) or short


def pidl_path(data: bytes, limit: int = 64) -> tuple[str, list[int]]:
    """The path a shell item list names, and the types of items no name came from."""
    parts, unknown, at = [], [], 0
    while at + 2 <= len(data) and len(parts) < limit:
        size = struct.unpack_from("<H", data, at)[0]
        if size < 3 or at + size > len(data):
            break
        name, kind = shell_item(data[at + 2:at + size])
        if name.startswith("<0x"):
            unknown.append(kind)
        if name:
            parts.append(name)
        at += size
    return join(parts), unknown


def join(parts: list[str]) -> str:
    """Shell item names as one path: a drive or a share starts it over (My Computer, C:\\ is C:\\)."""
    out = ""
    for part in parts:
        if not out or re.fullmatch(r"[A-Za-z]:\\?", part) or part.startswith("\\\\"):
            out = part
        else:
            out = out.rstrip("\\") + "\\" + part
    return out


# ---- the interpreter --------------------------------------------------------------------------------

# Where the interpreter reads, for the two hives that are large on a real machine (a SOFTWARE hive has
# hundreds of thousands of keys, most of them COM classes and side-by-side assemblies). A scope is a
# subtree: its path below the hive's root, lower case; for SYSTEM, below the current control set. The
# registry parser reads these subtrees and not the rest of the hive, unless the whole hive is asked for.
# A branch added to ``_system`` or ``_software`` for a key outside them needs its subtree here.
SCOPES: dict[str, tuple[str, ...]] = {
    "system": (
        "\\control\\computername", "\\control\\timezoneinformation", "\\control\\session manager",
        "\\control\\windows", "\\control\\terminal server", "\\control\\securityproviders", "\\control\\lsa",
        "\\control\\print\\monitors", "\\services", "\\enum\\usbstor", "\\enum\\usb"),
    "software": (
        "\\microsoft\\windows\\currentversion\\run", "\\microsoft\\windows\\currentversion\\runonce",
        "\\microsoft\\windows\\currentversion\\runonceex", "\\microsoft\\windows\\currentversion\\runservices",
        "\\microsoft\\windows\\currentversion\\runservicesonce", "\\microsoft\\windows\\currentversion\\policies",
        "\\microsoft\\windows\\currentversion\\explorer\\startupapproved",
        "\\microsoft\\windows\\currentversion\\uninstall",
        "\\microsoft\\windows\\currentversion\\authentication\\logonui",
        "\\microsoft\\windows nt\\currentversion\\winlogon",
        "\\microsoft\\windows nt\\currentversion\\image file execution options",
        "\\microsoft\\windows nt\\currentversion\\windows",
        "\\microsoft\\windows nt\\currentversion\\schedule\\taskcache",
        "\\microsoft\\windows nt\\currentversion\\networklist",
        "\\microsoft\\windows nt\\currentversion\\profilelist",
        "\\microsoft\\windows nt\\currentversion\\terminal server\\install\\software\\microsoft\\windows\\currentversion\\run",
        "\\microsoft\\powershell\\1\\shellids\\microsoft.powershell",
        "\\microsoft\\windows defender", "\\policies\\microsoft\\windows defender",
        "\\microsoft\\active setup\\installed components", "\\microsoft\\netsh",
        "\\wow6432node\\microsoft\\windows\\currentversion\\run", "\\wow6432node\\microsoft\\windows\\currentversion\\runonce",
        "\\wow6432node\\microsoft\\windows\\currentversion\\uninstall",
        "\\wow6432node\\microsoft\\windows nt\\currentversion\\image file execution options",
        "\\wow6432node\\microsoft\\windows nt\\currentversion\\windows",
        "\\wow6432node\\microsoft\\active setup\\installed components"),
}
# Keys read by themselves, without what is below them (the Windows release is on a key with a large subtree).
SINGLE_KEYS: dict[str, tuple[str, ...]] = {"software": ("\\microsoft\\windows nt\\currentversion",)}
SYSTEM_AT_ROOT = ("\\select", "\\mounteddevices")   # of a SYSTEM hive, beside its control sets


class Interpreter:
    """Reads the keys of one hive as they are walked (parent first) and gives records beside them.

    ``key`` takes a key's path, its last write time and its values as (name, type, data), the data
    as regipy reads it (bytes for binary values, not cut), and yields (kind, fields) or an issue.
    """

    def __init__(self, hive: str, control: str | None):
        self.hive = hive
        self.control = control.lower() if control else None
        self._bags: dict[str, tuple[str, dict[str, bytes]]] = {}   # bag key -> (its path, its slot values)
        self._said: set[str] = set()

    def _once(self, reason: str, sample: str) -> Iterator[ParseIssue]:
        if reason not in self._said:
            self._said.add(reason)
            yield ParseIssue(reason, severity="info", sample=sample[:200])

    def key(self, path: str, last_write: int, values: list[tuple[str, str, Any]]
            ) -> Iterator[tuple[str, dict[str, Any]] | ParseIssue]:
        low = path.lower()
        named = {name.lower(): data for name, _, data in values}
        try:
            if self.hive == "system":
                yield from self._system(low, path, values, named)
            elif self.hive == "software":
                yield from self._software(low, path, values, named, "")
            elif self.hive == "ntuser":
                yield from self._software(low[len("\\software"):] if low.startswith("\\software\\") else "\0",
                                          path, values, named, "\\software")
                yield from self._ntuser(low, path, values, named, last_write)
            elif self.hive == "usrclass":
                yield from self._bag(low, values, named, last_write)
                yield from self._usrclass_f10(low, path, values, named)
            elif self.hive == "amcache":
                yield from self._amcache(low, path, named)
            elif self.hive == "sam":
                yield from self._sam(low, named)
        except (struct.error, ValueError, IndexError) as exc:   # a value shorter or odder than its layout:
            # what the key meant past it is lost (design spec 6.1.1), and the stream is partial
            yield ParseIssue("value_layout_unread", path[:200], severity="degraded", lost=1, sample=str(exc)[:200])

    # SYSTEM
    def _system(self, low: str, path: str, values: list, named: dict) -> Iterator:
        control = self.control
        if not control or not low.startswith(control + "\\"):
            if low == "\\mounteddevices":
                for name, _, data in values:
                    raw = as_bytes(data)
                    if raw is None:
                        continue
                    text = raw.decode("utf-16-le", "replace").rstrip("\x00") if len(raw) > 24 and raw[1:2] == b"\x00" \
                        else raw.hex()
                    yield "mounted_device", {"mount": name, "device": text}
            return
        rest = low[len(control):]
        found = list(self._system_f10(rest, path, values, named))
        if found:
            yield from found
            return
        if rest == "\\control\\session manager\\appcompatcache" and "appcompatcache" in named:
            yield from self._shimcache(as_bytes(named["appcompatcache"]) or b"")
        elif rest == "\\control\\windows" and "shutdowntime" in named:
            stamp = filetime(as_bytes(named["shutdowntime"]) or b"")
            if stamp:
                yield "shutdown", {"shutdown": stamp}
        hit = re.fullmatch(r"\\services\\(bam|dam)\\(?:state\\)?usersettings\\(s-[0-9-]+)", rest)
        if hit:
            for name, _, data in values:
                raw = as_bytes(data)
                if name.lower() in ("version", "sequencenumber") or raw is None:
                    continue
                stamp = filetime(raw)
                if stamp:
                    yield hit[1], {"path": name, "sid": path.rsplit("\\", 1)[1], "last_run": stamp}
            return
        hit = re.fullmatch(r"\\services\\([^\\]+)", rest)
        if hit and ("imagepath" in named or "type" in named):
            fields = {"service": path.rsplit("\\", 1)[1]}
            for src, dst in (("imagepath", "image_path"), ("displayname", "display_name"), ("objectname", "account"),
                             ("start", "start"), ("type", "service_type"), ("description", "description")):
                if named.get(src) not in (None, ""):
                    fields[dst] = named[src] if isinstance(named[src], (int, str)) else str(named[src])
            yield "service", fields
            return
        hit = re.fullmatch(r"\\services\\([^\\]+)\\parameters", rest)
        if hit and isinstance(named.get("servicedll"), str):
            yield "service_dll", {"service": path.split("\\")[-2], "dll": named["servicedll"]}
            return
        hit = re.fullmatch(r"\\enum\\(usbstor|usb)\\([^\\]+)\\([^\\]+)", rest)
        if hit:
            parts = path.split("\\")
            fields = {"bus": hit[1], "device": parts[-2], "serial": parts[-1]}
            for src, dst in (("friendlyname", "friendly_name"), ("devicedesc", "description"), ("mfg", "maker")):
                if isinstance(named.get(src), str) and named[src]:
                    fields[dst] = named[src].split(";")[-1]
            yield "usb_device", fields
            return
        # Windows 8 on: ...\{83da6326-...}\0064 holds the time; Windows 7: ...\00000064\00000000
        hit = re.fullmatch(r"\\enum\\(usbstor|usb)\\([^\\]+)\\([^\\]+)\\properties\\" + re.escape(DEVICE_PROPERTIES)
                           + r"\\(?:0000)?(0064|0066|0067)(?:\\00000000)?", rest)
        if hit:
            parts = path.split("\\")
            depth = len(control.split("\\"))     # \ControlSet001 -> ["", "ControlSet001"]
            for _, _, data in values:
                raw = as_bytes(data)
                stamp = filetime(raw) if raw else (data if isinstance(data, int) and FT_LOW < data < FT_HIGH else None)
                if stamp:
                    yield USB_TIMES[hit[4]], {"bus": hit[1], "device": parts[depth + 2], "serial": parts[depth + 3],
                                              "time": stamp}
                    break

    def _system_f10(self, rest: str, path: str, values: list, named: dict) -> Iterator:
        """F10: the host's name and addresses, remote access, shares, credential and LSA settings,
        AppCertDlls, print monitors and firewall rules (below the current control set)."""
        if rest == "\\control\\computername\\computername" and isinstance(named.get("computername"), str):
            yield "computer_name", {"name": named["computername"]}
        elif re.fullmatch(r"\\services\\tcpip\\parameters\\interfaces\\\{[0-9a-f-]{36}\}", rest):
            addresses = [a for a in _texts(named.get("ipaddress")) + _texts(named.get("dhcpipaddress")) if a and a != "0.0.0.0"]
            if addresses or named.get("dhcpserver"):
                fields: dict[str, Any] = {"interface": path.rsplit("\\", 1)[1], "ip": addresses[0] if addresses else None,
                                          "ips": ", ".join(addresses) or None, "dhcp_server": _text(named.get("dhcpserver")),
                                          "domain": _text(named.get("dhcpdomain")) or _text(named.get("domain"))}
                if isinstance(named.get("leaseobtainedtime"), int):
                    fields["lease_obtained"] = named["leaseobtainedtime"]
                yield "network_interface", {k: v for k, v in fields.items() if v not in (None, "")}
        elif rest == "\\control\\terminal server" and isinstance(named.get("fdenytsconnections"), int):
            yield "rdp_setting", {"rdp_allowed": "false" if named["fdenytsconnections"] else "true"}
        elif rest == "\\services\\lanmanserver\\shares":
            for name, _, data in values:
                yield "share", {"share": name, "definition": " ".join(_texts(data))}
        elif rest == "\\control\\securityproviders\\wdigest" and "uselogoncredential" in named:
            yield "wdigest", {"use_logon_credential": str(named["uselogoncredential"])}
        elif rest == "\\control\\lsa":
            for name, _, data in values:
                if name.lower() not in ("security packages", "notification packages", "authentication packages"):
                    continue
                packages = [p for p in _texts(data) if p and p != '""']
                if packages:
                    yield "autorun", {"location": path, "name": name, "command": ", ".join(packages)}
        elif rest == "\\control\\session manager\\appcertdlls":
            for name, _, data in values:
                if isinstance(data, str) and data.strip():
                    yield "autorun", {"location": path, "name": name, "command": data}
        elif re.fullmatch(r"\\control\\print\\monitors\\[^\\]+", rest) and isinstance(named.get("driver"), str):
            yield "autorun", {"location": path, "name": path.rsplit("\\", 1)[1], "command": named["driver"]}
        elif rest == "\\services\\sharedaccess\\parameters\\firewallpolicy\\firewallrules":
            for name, _, data in values:
                if isinstance(data, str):
                    pairs = dict(p.split("=", 1) for p in data.split("|") if "=" in p)
                    yield "firewall_rule", {"rule_id": name, "rule": pairs.get("Name") or name, "action": pairs.get("Action"),
                                            "direction": pairs.get("Dir"), "active": pairs.get("Active"),
                                            "app": pairs.get("App"), "port": pairs.get("LPort")}

    def _shimcache(self, data: bytes) -> Iterator:
        if len(data) < 8:
            return
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic in (0x30, 0x34) and data[magic:magic + 4] == b"10ts":
            entries, damage = _until_damage(_shim_win10(data, magic))
        elif data[0x80:0x84] in (b"00ts", b"10ts"):
            # Windows 8 writes 0x80 as the first word; Windows 8.1 and Server 2012 R2 write 0 there. What
            # tells the layout is the first entry at 0x80.
            entries, damage = _until_damage(_shim_win8(data))
        elif magic == 0xBADC0FEE:
            entries, damage = _until_damage(_shim_win7(data))
        else:
            yield from self._once("shimcache_format_unknown", f"header 0x{magic:x}")
            return
        for position, (path, modified) in enumerate(entries):
            fields: dict[str, Any] = {"path": path, "position": position}
            if modified:
                fields["modified"] = modified
            yield "shimcache", fields
        if damage is not None:   # the entries before the damaged one stay; it and those after are lost
            yield ParseIssue("shimcache_entry_unread", f"position {len(entries)}", severity="degraded", lost=1,
                             sample=damage[:200])

    # SOFTWARE (and NTUSER's Software key: ``low`` is then the path below \Software)
    def _software(self, low: str, path: str, values: list, named: dict, prefix: str) -> Iterator:
        if low in RUN_KEYS:
            for name, _, data in values:
                if isinstance(data, str) and data.strip():
                    yield "autorun", {"location": path, "name": name, "command": data}
            return
        if low == WINLOGON:
            for name, _, data in values:
                if name.lower() in WINLOGON_VALUES and isinstance(data, str) and data.strip():
                    yield "autorun", {"location": path, "name": name, "command": data}
            return
        if any(low.startswith(base) and "\\" not in low[len(base):] for base in IFEO):
            debugger = named.get("debugger")
            if isinstance(debugger, str) and debugger.strip():
                yield "autorun", {"location": path, "name": "Debugger", "command": debugger,
                                  "target": path.rsplit("\\", 1)[1]}
            return
        if low in APPINIT:
            dlls = named.get("appinit_dlls")
            if isinstance(dlls, str) and dlls.strip(" \x00"):
                yield "autorun", {"location": path, "name": "AppInit_DLLs", "command": dlls,
                                  "enabled": named.get("loadappinit_dlls")}
            return
        if re.fullmatch(r"\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\(run|run32|startupfolder)", low):
            for name, _, data in values:
                raw = as_bytes(data)
                if raw and len(raw) >= 12:
                    fields = {"location": path, "name": name, "enabled": "false" if raw[0] & 1 else "true"}
                    stamp = filetime(raw, 4)
                    if stamp:
                        fields["changed"] = stamp
                    yield "startup_approved", fields
            return
        if low == "\\microsoft\\powershell\\1\\shellids\\microsoft.powershell" and isinstance(named.get("executionpolicy"), str):
            yield "powershell_policy", {"policy": named["executionpolicy"]}
            return
        if prefix:      # what follows is of the SOFTWARE hive only
            return
        found = list(self._software_f10(low, path, values, named))
        if found:
            yield from found
            return
        if low.startswith(TASKS) and "\\" not in low[len(TASKS):]:
            fields: dict[str, Any] = {"task_id": path.rsplit("\\", 1)[1]}
            if isinstance(named.get("path"), str):
                fields["task"] = named["path"]
            dynamic = as_bytes(named.get("dynamicinfo")) or b""
            for at, name in ((4, "registered"), (12, "last_run")):
                stamp = filetime(dynamic, at)
                if stamp:
                    fields[name] = stamp
            yield "task_cache", fields
            return
        if low.startswith(PROFILES) and "\\" not in low[len(PROFILES):]:
            fields = {"profile_id": path.rsplit("\\", 1)[1]}
            for src, dst in (("profilename", "profile_name"), ("description", "description")):
                if isinstance(named.get(src), str):
                    fields[dst] = named[src]
            if isinstance(named.get("category"), int):
                fields["category"] = NETWORK_CATEGORY.get(named["category"], str(named["category"]))
            for src, dst in (("datecreated", "first_connected"), ("datelastconnected", "last_connected")):
                stamp = systemtime(as_bytes(named.get(src)) or b"")
                if stamp:
                    fields[dst] = stamp
            yield "network_profile", fields
            return
        if low.startswith(SIGNATURES) and low.count("\\") == SIGNATURES.count("\\") + 1:
            mac = as_bytes(named.get("defaultgatewaymac"))
            fields = {"profile_id": named.get("profileguid"), "description": named.get("description"),
                      "dns_suffix": named.get("dnssuffix"), "first_network": named.get("firstnetwork")}
            if mac and len(mac) == 6:
                fields["gateway_mac"] = ":".join(f"{b:02x}" for b in mac)
            yield "network_signature", {k: v for k, v in fields.items() if v not in (None, "")}
            return
        for base in UNINSTALL:
            if low.startswith(base) and "\\" not in low[len(base):]:
                name = named.get("displayname")
                if not isinstance(name, str) or not name.strip():
                    return
                fields = {"program": name}
                for src, dst in (("displayversion", "version"), ("publisher", "publisher"),
                                 ("installdate", "install_date"), ("installlocation", "location"),
                                 ("uninstallstring", "uninstall")):
                    if isinstance(named.get(src), (str, int)) and named[src] != "":
                        fields[dst] = str(named[src])
                yield "installed_program", fields
                return

    def _software_f10(self, low: str, path: str, values: list, named: dict) -> Iterator:
        """F10: the Windows release and its install date, the last user at the logon screen, Defender
        exclusions and settings, Active Setup and netsh helpers (SOFTWARE hive)."""
        if low == "\\microsoft\\windows nt\\currentversion" and ("productname" in named or "currentbuild" in named):
            fields = {"product": _text(named.get("productname")), "build": _text(named.get("currentbuild")),
                      "display_version": _text(named.get("displayversion")), "owner": _text(named.get("registeredowner"))}
            if isinstance(named.get("installdate"), int) and named["installdate"] > 0:
                fields["install_time"] = named["installdate"]
            yield "os_version", {k: v for k, v in fields.items() if v not in (None, "")}
        elif low == "\\microsoft\\windows\\currentversion\\authentication\\logonui" and "lastloggedonuser" in named:
            yield "last_logged_on", {"user": _text(named.get("lastloggedonsamuser")) or _text(named.get("lastloggedonuser")),
                                     "display": _text(named.get("lastloggedondisplayname"))}
        elif (hit := re.fullmatch(r"(?:\\policies)?\\microsoft\\windows defender\\exclusions\\(paths|extensions|processes|ipaddresses)",
                                  low)):
            for name, _, _ in values:
                yield "defender_exclusion", {"list": hit[1], "exclusion": name}
        elif re.fullmatch(r"(?:\\policies)?\\microsoft\\windows defender(?:\\real-time protection|\\spynet)?", low):
            for name, _, data in values:
                if name.lower() in DEFENDER_SETTINGS and isinstance(data, int):
                    yield "defender_setting", {"setting": name, "value": str(data)}
        elif re.fullmatch(r"\\(?:wow6432node\\)?microsoft\\active setup\\installed components\\[^\\]+", low):
            stub = named.get("stubpath")
            if isinstance(stub, str) and stub.strip():
                yield "autorun", {"location": path, "name": _text(named.get("")) or path.rsplit("\\", 1)[1], "command": stub}
        elif low == "\\microsoft\\netsh":
            for name, _, data in values:
                if isinstance(data, str) and data.strip():
                    yield "autorun", {"location": path, "name": name, "command": data}

    # NTUSER
    def _ntuser(self, low: str, path: str, values: list, named: dict, last_write: int) -> Iterator:
        yield from self._bag(low, values, named, last_write)
        yield from self._ntuser_f10(low, path, values, named, last_write)
        if not low.startswith(EXPLORER) and not low.startswith("\\software\\microsoft\\internet explorer\\typedurls"):
            return
        rest = low[len(EXPLORER):]
        if re.fullmatch(r"\\mountpoints2\\[^\\]+", rest):
            yield "mount_point", {"mount": path.rsplit("\\", 1)[1], "when": last_write}
            return
        if rest == "\\comdlg32\\cidsizemru":
            order = mru_order(named.get("mrulistex"))
            slots = {name: data for name, _, data in values if name.isdigit()}
            for position, slot in enumerate(order):
                raw = as_bytes(slots.get(str(slot)))
                entry = utf16z(raw) if raw else ""
                if entry:
                    yield from self._mru("cidsizemru", path, position, entry, last_write, rest)
            return
        hit = re.fullmatch(r"\\userassist\\(\{[0-9a-f-]{36}\})\\count", rest)
        if hit:
            for name, _, data in values:
                raw = as_bytes(data)
                decoded = rot13(name)
                if raw is None or decoded.upper().startswith("UEME_CTL"):
                    continue
                fields: dict[str, Any] = {"path": known_folder(decoded), "list": USERASSIST.get(hit[1], hit[1])}
                if len(raw) >= 72:
                    fields["run_count"], fields["focus_count"], fields["focus_ms"] = struct.unpack_from("<III", raw, 4)
                    stamp = filetime(raw, 60)
                elif len(raw) >= 16:
                    count = struct.unpack_from("<I", raw, 4)[0]
                    fields["run_count"] = count - 5 if count >= 5 else count
                    stamp = filetime(raw, 8)
                else:
                    continue
                if stamp:
                    fields["last_run"] = stamp
                yield "userassist", fields
            return
        lists = {"\\recentdocs": "recentdocs", "\\wordwheelquery": "wordwheelquery",
                 "\\comdlg32\\lastvisitedpidlmru": "lastvisitedpidlmru"}
        if rest in lists or re.fullmatch(r"\\recentdocs\\[^\\]+", rest) or re.fullmatch(r"\\comdlg32\\opensavepidlmru\\[^\\]+", rest):
            kind = lists.get(rest) or ("recentdocs" if rest.startswith("\\recentdocs") else "opensavepidlmru")
            order = mru_order(named.get("mrulistex"))
            slots = {name: data for name, _, data in values if name.isdigit()}
            for position, slot in enumerate(order):
                raw = as_bytes(slots.get(str(slot)))
                if raw is None:
                    continue
                if kind == "opensavepidlmru":
                    entry, unknown = pidl_path(raw)
                    if unknown:
                        yield from self._once("shell_item_unknown", f"types {sorted(set(unknown))}")
                elif kind == "lastvisitedpidlmru":
                    program = utf16z(raw)
                    folder, _ = pidl_path(raw[len(program) * 2 + 2:])
                    entry = f"{program} {folder}".strip()
                else:
                    entry = utf16z(raw)
                if not entry:
                    continue
                yield from self._mru(kind, path, position, entry, last_write, rest)
            return
        letters = {"\\runmru": "runmru", "\\comdlg32\\lastvisitedmru": "lastvisitedmru"}
        if rest in letters or re.fullmatch(r"\\comdlg32\\opensavemru\\[^\\]+", rest):
            kind = letters.get(rest, "opensavemru")
            order = named.get("mrulist")
            if not isinstance(order, str):
                return
            for position, letter in enumerate(order):
                entry = named.get(letter.lower())
                if isinstance(entry, str) and entry:
                    yield from self._mru(kind, path, position, entry.removesuffix("\\1"), last_write, rest)
            return
        if rest == "\\typedpaths" or low.startswith("\\software\\microsoft\\internet explorer\\typedurls"):
            kind = "typedpaths" if rest == "\\typedpaths" else "typedurls"
            numbered = sorted(((int(n[3:]), d) for n, _, d in values if re.fullmatch(r"url\d+", n.lower())
                               and isinstance(d, str)), key=lambda x: x[0])
            for position, (_, entry) in enumerate(numbered):
                yield from self._mru(kind, path, position, entry, last_write, rest)

    def _ntuser_f10(self, low: str, path: str, values: list, named: dict, last_write: int) -> Iterator:
        """F10: programs the Program Compatibility Assistant and the search box saw run, Sysinternals
        tools run, Remote Desktop servers connected to, mapped drives, Office's recent files and the
        documents whose content was trusted, and COM servers registered for the user alone."""
        if low == "\\software\\microsoft\\windows nt\\currentversion\\appcompatflags\\compatibility assistant\\store":
            for name, _, _ in values:
                yield "pca_store", {"path": name}
        elif re.fullmatch(r"\\software\\microsoft\\windows\\currentversion\\search\\recentapps\\\{[0-9a-f-]{36}\}", low):
            fields: dict[str, Any] = {"app": _text(named.get("appid")), "path": _text(named.get("apppath")),
                                      "run_count": named.get("launchcount") if isinstance(named.get("launchcount"), int) else None}
            stamp = named.get("lastaccessedtime")
            if isinstance(stamp, int) and FT_LOW < stamp < FT_HIGH:
                fields["last_run"] = stamp
            yield "recent_app", {k: v for k, v in fields.items() if v is not None}
        elif re.fullmatch(r"\\software\\sysinternals\\[^\\]+", low) and named.get("eulaaccepted") == 1:
            yield "sysinternals_eula", {"tool": path.rsplit("\\", 1)[1], "when": last_write}
        elif re.fullmatch(r"\\software\\microsoft\\terminal server client\\servers\\[^\\]+", low):
            yield "rdp_server", {"server": path.rsplit("\\", 1)[1], "user": _text(named.get("usernamehint")), "when": last_write}
        elif low == "\\software\\microsoft\\terminal server client\\default":
            for name, _, data in values:
                hit = re.fullmatch(r"mru(\d+)", name.lower())
                if hit and isinstance(data, str):
                    fields = {"server": data, "position": int(hit[1])}
                    if hit[1] == "0":
                        fields["when"] = last_write
                    yield "rdp_server", fields
        elif re.fullmatch(r"\\network\\[a-z]", low):
            yield "mapped_drive", {"letter": path.rsplit("\\", 1)[1].upper(), "remote": _text(named.get("remotepath")),
                                   "user": _text(named.get("username")), "when": last_write}
        elif (hit := re.fullmatch(r"\\software\\microsoft\\office\\[0-9.]+\\(\w+)\\(?:user mru\\[^\\]+\\)?(?:file|place) mru", low)):
            for name, _, data in values:
                found = re.fullmatch(r"\[F[0-9A-F]+\]\[T([0-9A-F]{16})\](?:\[O[0-9A-F]+\])?\*(.+)", data) if isinstance(data, str) else None
                if found:
                    yield "office_mru", {"app": hit[1], "entry": found[2], "opened": int(found[1], 16), "item": name}
        elif (hit := re.fullmatch(r"\\software\\microsoft\\office\\[0-9.]+\\(\w+)\\security\\trusted documents\\trustrecords", low)):
            for name, _, data in values:
                raw = as_bytes(data)
                if raw and len(raw) >= 8:
                    fields = {"app": hit[1], "document": name,
                              "macros_enabled": "true" if raw[-4:] == b"\xff\xff\xff\x7f" else "false"}
                    stamp = filetime(raw, 0)
                    if stamp:
                        fields["trusted"] = stamp
                    yield "trusted_document", fields
        elif (hit := re.fullmatch(r"\\software\\classes\\clsid\\(\{[0-9a-f-]{36}\})\\(inprocserver32|localserver32)", low)):
            server = _text(named.get("")) or _text(named.get("(default)"))
            if server:
                yield "com_server", {"clsid": hit[1], "server": server, "server_kind": hit[2]}

    def _mru(self, kind: str, path: str, position: int, entry: str, last_write: int, rest: str) -> Iterator:
        fields: dict[str, Any] = {"list": kind, "position": position, "entry": entry}
        if kind in ("recentdocs", "opensavepidlmru", "opensavemru") and rest.count("\\") >= 2:
            fields["extension"] = path.rsplit("\\", 1)[1]
        if position == 0:
            fields["when"] = last_write    # the key was last written when its first entry was
        yield "mru", fields

    def _usrclass_f10(self, low: str, path: str, values: list, named: dict) -> Iterator:
        """F10: MUICache (the programs the shell has run, by path) and the user's own COM servers
        (UsrClass.dat is HKCU\\Software\\Classes)."""
        if low == "\\local settings\\software\\microsoft\\windows\\shell\\muicache":
            for name, _, data in values:
                hit = re.fullmatch(r"(.+?)\.(?:FriendlyAppName|ApplicationCompany)", name, re.I)
                if hit and name.lower().endswith(".friendlyappname"):
                    yield "muicache", {"path": hit[1], "description": data if isinstance(data, str) else None}
        elif (hit := re.fullmatch(r"\\clsid\\(\{[0-9a-f-]{36}\})\\(inprocserver32|localserver32)", low)):
            server = _text(named.get("")) or _text(named.get("(default)"))
            if server:
                yield "com_server", {"clsid": hit[1], "server": server, "server_kind": hit[2]}

    def _bag(self, low: str, values: list, named: dict, last_write: int) -> Iterator:
        base = next((b for b in BAGMRU if low == b or low.startswith(b + "\\")), None)
        if base is None:
            return
        # A bag key's numbered values are the folders below it, one shell item each; the subkey of the
        # same number holds what is below that folder. Each folder is given when its value is met (a
        # folder need not have a subkey), with the time its list was last written.
        if low == base:
            here = ""
        elif low in self._bags:
            here = self._bags[low][0]
        else:
            return
        for slot, _, data in values:
            raw = as_bytes(data)
            if not slot.isdigit() or not raw or len(raw) < 3:
                continue
            size = struct.unpack_from("<H", raw, 0)[0]
            name, kind = shell_item(raw[2:size if 2 < size <= len(raw) else len(raw)])
            if name.startswith("<0x"):
                yield from self._once("shell_item_unknown", f"type 0x{kind:02x}")
            full = join([p for p in (here, name) if p])
            self._bags[f"{low}\\{slot}"] = (full, {})
            if full:
                yield "shellbag", {"path": full, "item_type": f"0x{kind:02x}", "slot": int(slot), "when": last_write}

    # Amcache.hve
    def _amcache(self, low: str, path: str, named: dict) -> Iterator:
        def text(name: str) -> str | None:
            value = named.get(name)
            return str(value) if value not in (None, "") else None

        def sha1(value: Any) -> str | None:
            text_ = str(value or "").lower()
            text_ = text_[4:] if len(text_) == 44 and text_.startswith("0000") else text_
            return text_ if re.fullmatch(r"[0-9a-f]{40}", text_) else None

        if re.fullmatch(r"\\root\\inventoryapplicationfile\\[^\\]+", low):
            fields = {"path": text("lowercaselongpath"), "sha1": sha1(named.get("fileid")), "size": named.get("size"),
                      "publisher": text("publisher"), "product": text("productname"), "version": text("version"),
                      "link_date": text("linkdate"), "name": text("name"), "program_id": text("programid")}
            if fields["path"]:
                yield "amcache_file", {k: v for k, v in fields.items() if v is not None}
        elif re.fullmatch(r"\\root\\file\\[^\\]+\\[^\\]+", low):
            fields = {"path": text("15"), "sha1": sha1(named.get("101"))}
            if fields["path"]:
                yield "amcache_file", {k: v for k, v in fields.items() if v is not None}
        elif re.fullmatch(r"\\root\\inventoryapplication\\[^\\]+", low):
            fields = {"program": text("name"), "publisher": text("publisher"), "version": text("version"),
                      "install_date": text("installdate"), "location": text("rootdirpath"), "source": text("source")}
            if fields["program"]:
                yield "amcache_app", {k: v for k, v in fields.items() if v is not None}
        elif re.fullmatch(r"\\root\\inventorydriverbinary\\[^\\]+", low):
            fields = {"path": path.rsplit("\\", 1)[1], "sha1": sha1(named.get("driverid")), "name": text("drivername"),
                      "product": text("product"), "version": text("productversion"), "signed": text("driversigned")}
            yield "amcache_driver", {k: v for k, v in fields.items() if v is not None}

    # SAM
    def _sam(self, low: str, named: dict) -> Iterator:
        if not re.fullmatch(r"\\sam\\domains\\account\\users\\[0-9a-f]{8}", low):
            return
        f = as_bytes(named.get("f")) or b""
        if len(f) < 0x44:
            return
        fields: dict[str, Any] = {"rid": struct.unpack_from("<I", f, 0x30)[0],
                                  "flags": struct.unpack_from("<H", f, 0x38)[0],
                                  "failed_logons": struct.unpack_from("<H", f, 0x40)[0],
                                  "logon_count": struct.unpack_from("<H", f, 0x42)[0]}
        for at, name in ((0x08, "last_logon"), (0x18, "password_set"), (0x28, "last_failed")):
            stamp = filetime(f, at)
            if stamp:
                fields[name] = stamp
        v = as_bytes(named.get("v")) or b""
        if len(v) >= 0x14:
            offset, length = struct.unpack_from("<II", v, 0x0C)
            start = offset + 0xCC
            if 0 < length <= 512 and start + length <= len(v):
                fields["user"] = v[start:start + length].decode("utf-16-le", "replace")
        fields["disabled"] = bool(fields["flags"] & 0x0001)
        yield "sam_user", fields


def _shim_win10(data: bytes, header: int) -> Iterator[tuple[str, int | None]]:
    at = header
    count = 0
    while at + 12 <= len(data) and data[at:at + 4] == b"10ts" and count < ITEMS_MAX:
        size = struct.unpack_from("<I", data, at + 8)[0]
        body = at + 12
        if body + 2 > len(data):
            return
        length = struct.unpack_from("<H", data, body)[0]
        path = data[body + 2:body + 2 + length].decode("utf-16-le", "replace")
        modified = filetime(data, body + 2 + length)
        yield path, modified
        count += 1
        at = body + size


def _until_damage(found: Iterator[Any]) -> tuple[list[Any], str | None]:
    """The items of ``found`` up to the first that does not hold, and why it did not (None: none)."""
    out: list[Any] = []
    try:
        for item in found:
            out.append(item)
    except (struct.error, ValueError, IndexError, OverflowError) as exc:
        return out, str(exc) or type(exc).__name__
    return out, None


def _shim_win8(data: bytes) -> Iterator[tuple[str, int | None]]:
    at = 0x80
    count = 0
    while at + 12 <= len(data) and data[at:at + 4] in (b"00ts", b"10ts") and count < ITEMS_MAX:
        size = struct.unpack_from("<I", data, at + 8)[0]
        body = at + 12
        length = struct.unpack_from("<H", data, body)[0]
        if body + 2 + length + 2 > len(data) or size < 2 + length:
            raise ValueError(f"an entry at {at} runs past the value")
        path = data[body + 2:body + 2 + length].decode("utf-16-le", "replace")
        cursor = body + 2 + length
        package = struct.unpack_from("<H", data, cursor)[0]
        cursor += 2 + package + 8     # package name, then insert and shim flags
        yield path, filetime(data, cursor)
        count += 1
        at = body + size


def _shim_win7(data: bytes) -> Iterator[tuple[str, int | None]]:
    count = min(struct.unpack_from("<I", data, 4)[0], ITEMS_MAX)
    # 64-bit entries are 48 bytes (a 64-bit path offset), 32-bit ones 32: the one whose first path
    # offset lands inside the value is the layout
    for size, offset_at, time_at, fmt in ((48, 8, 16, "<Q"), (32, 4, 8, "<I")):
        first = 0x80
        if first + size > len(data):
            continue
        length = struct.unpack_from("<H", data, first)[0]
        offset = struct.unpack_from(fmt, data, first + offset_at)[0]
        if 0 < offset < len(data) and offset + length <= len(data):
            break
    else:
        return
    for i in range(count):
        entry = 0x80 + i * size
        if entry + size > len(data):
            return
        length = struct.unpack_from("<H", data, entry)[0]
        offset = struct.unpack_from(fmt, data, entry + offset_at)[0]
        if not 0 < offset <= len(data) - length:
            continue
        yield data[offset:offset + length].decode("utf-16-le", "replace"), filetime(data, entry + time_at)
