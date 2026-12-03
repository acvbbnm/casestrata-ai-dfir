"""macOS artifacts a UAC or Velociraptor collection holds (design spec 6.1.1, F12), each from its public
description (13.3). Apple documents few of them; where only public analyses describe a format the
parser says which, and what it leaves out.

    macos_knowledgec      KnowledgeC.db (SQLite, ZOBJECT and ZSOURCE): app usage and focus streams with
                          start and end times in seconds since 2001
    macos_quarantine      com.apple.LaunchServices.QuarantineEventsV2 (SQLite, LSQuarantineEvent): what
                          was downloaded, from where, by which application, when
    macos_tcc             TCC.db (SQLite, access): the privacy permissions given to applications
    macos_install_history /Library/Receipts/InstallHistory.plist: installed packages and updates
    macos_plist           preferences under Library/Preferences: one record a top-level key; the login
                          items (com.apple.loginitems.plist) and recent items (com.apple.recentitems.plist);
                          and (version 2) the Wi-Fi networks the Mac joined, the login window's last user,
                          Finder's recent folders and desktop volumes, Bluetooth devices, the firewall's state
                          by name; (version 3) the Bluetooth devices of macOS 12 on
                          (com.apple.MobileBluetooth.devices.plist); and the background task database (backgrounditems.btm,
                          BackgroundItems-v*.btm), an NSKeyedArchiver whose paths and bundle identifiers
                          are read (``partial_interpretation``)
    macos_install_log     /var/log/install.log: ``YYYY-MM-DD HH:MM:SS+ZZ host process[pid]: message``
    macos_fsevents        .fseventsd pages (gzip; ``1SLD``, ``2SLD``, ``3SLD``): path, event id, flags and
                          node id as public analyses of the format describe them. Records keep no time
    macos_unified_log     the unified log as ``log show --style ndjson`` (or ``--style json``) writes it,
                          and as Mandiant's unifiedlog_iterator writes it (JSON lines)

The unified log's own files (tracev3) are not read here: their messages are made from format strings
kept in other files (uuidtext, dsc), which one file alone does not have (PHASE_F_PLAN F19).
"""
from __future__ import annotations

import re
import struct
import zlib
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.browsers import _Database, _user
from casestrata.core.parsers.linux import classify
from casestrata.core.parsers.lines import LineParser, head_lines
from casestrata.core.parsers.sqlite_evidence import MAGIC, columns, rows

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

COCOA = 978_307_200          # 2001-01-01 in seconds since 1970
FILE_MAX = 64 * 2**20
TEXT_MAX = 4000


def _cocoa_us(value: Any) -> int | None:
    """Seconds since 2001 (Core Data, NSDate) as microseconds since 1970."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        return int(round((value + COCOA) * 1_000_000))
    return None


def _clean(fields: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in fields.items() if v is not None and v != ""}


class _Sqlite(_Database):
    file = ""

    def sniff(self, head: bytes, name: str) -> float:
        if name.lower() == self.file and head[:16] == MAGIC:
            return 0.9
        return self._companion(head, name)


class KnowledgeCParser(_Sqlite):
    name = "macos_knowledgec"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("knowledgec",)
    base = ("knowledgec.db",)
    file = "knowledgec.db"
    APP = ("/app/usage", "/app/infocus", "/app/activity", "/app/webusage")

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        have = columns(conn, "ZOBJECT")
        if not {"Z_PK", "ZSTREAMNAME"} <= have:
            return
        wanted = [c for c in ("ZVALUESTRING", "ZVALUEINTEGER", "ZSTARTDATE", "ZENDDATE", "ZCREATIONDATE",
                              "ZSECONDSFROMGMT") if c in have]
        select = ", ".join([f"o.{c} AS {c}" for c in ("Z_PK", "ZSTREAMNAME", *wanted)])
        join = ""
        if "ZSOURCE" in have and {"Z_PK", "ZBUNDLEID"} <= columns(conn, "ZSOURCE"):
            select += ", s.ZBUNDLEID AS ZBUNDLEID"
            join = " LEFT JOIN ZSOURCE s ON s.Z_PK = o.ZSOURCE"
        for row in rows(conn, f"SELECT {select} FROM ZOBJECT o{join} ORDER BY o.Z_PK"):
            stream = row.get("ZSTREAMNAME") or ""
            fields = {"kind": "app_usage" if stream.lower() in self.APP else "stream", "user": context["user"],
                      "stream": stream, "value": row.get("ZVALUESTRING"), "value_int": row.get("ZVALUEINTEGER"),
                      "bundle": row.get("ZBUNDLEID"), "start": _cocoa_us(row.get("ZSTARTDATE")),
                      "end": _cocoa_us(row.get("ZENDDATE")), "created": _cocoa_us(row.get("ZCREATIONDATE")),
                      "gmt_offset": row.get("ZSECONDSFROMGMT")}
            yield f"object:{row['Z_PK']}", _clean(fields)


class QuarantineParser(_Sqlite):
    name = "macos_quarantine"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("quarantine",)
    base = ("com.apple.launchservices.quarantineeventsv2",)
    file = "com.apple.launchservices.quarantineeventsv2"

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        have = columns(conn, "LSQuarantineEvent")
        names = [c for c in ("LSQuarantineEventIdentifier", "LSQuarantineTimeStamp", "LSQuarantineAgentBundleIdentifier",
                             "LSQuarantineAgentName", "LSQuarantineDataURLString", "LSQuarantineSenderName",
                             "LSQuarantineSenderAddress", "LSQuarantineTypeNumber", "LSQuarantineOriginTitle",
                             "LSQuarantineOriginURLString") if c in have]
        if not names:
            return
        for i, row in enumerate(rows(conn, f"SELECT {', '.join(names)} FROM LSQuarantineEvent")):
            fields = {"kind": "download", "user": context["user"], "event_id": row.get("LSQuarantineEventIdentifier"),
                      "time": _cocoa_us(row.get("LSQuarantineTimeStamp")),
                      "agent": row.get("LSQuarantineAgentName"), "agent_bundle": row.get("LSQuarantineAgentBundleIdentifier"),
                      "url": row.get("LSQuarantineDataURLString"), "origin_url": row.get("LSQuarantineOriginURLString"),
                      "origin_title": row.get("LSQuarantineOriginTitle"), "sender": row.get("LSQuarantineSenderName"),
                      "sender_address": row.get("LSQuarantineSenderAddress"), "type": row.get("LSQuarantineTypeNumber")}
            yield f"event:{i}", _clean(fields)


TCC_AUTH = {0: "denied", 1: "unknown", 2: "allowed", 3: "limited"}


class TccParser(_Sqlite):
    name = "macos_tcc"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("tcc",)
    base = ("tcc.db",)
    file = "tcc.db"

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        have = columns(conn, "access")
        names = [c for c in ("service", "client", "client_type", "auth_value", "auth_reason", "allowed", "prompt_count",
                             "indirect_object_identifier", "last_modified") if c in have]
        if "service" not in names:
            return
        for i, row in enumerate(rows(conn, f"SELECT {', '.join(names)} FROM access")):
            auth = row.get("auth_value")
            if auth is None and row.get("allowed") is not None:       # before macOS 11: allowed 0 or 1
                auth = 2 if row["allowed"] else 0
            fields = {"kind": "permission", "user": context["user"], "service": row.get("service"),
                      "client": row.get("client"), "client_type": {0: "bundle", 1: "path"}.get(row.get("client_type")),
                      "auth": TCC_AUTH.get(auth, str(auth) if auth is not None else None), "reason": row.get("auth_reason"),
                      "object": row.get("indirect_object_identifier"), "last_modified": row.get("last_modified")}
            yield f"access:{i}", _clean(fields)


# ---- property lists -------------------------------------------------------------------------------------

def _plist(raw: bytes) -> Any:
    import plistlib

    return plistlib.loads(raw)       # refuses entity declarations (no external entities)


def _text(value: Any) -> str | None:
    """A plist value as text for a record: bytes as hex, dates as ISO 8601 (UTC), the rest as JSON."""
    def default(v: Any) -> Any:
        if isinstance(v, (bytes, bytearray)):
            return bytes(v[:512]).hex()
        if isinstance(v, datetime):
            return v.isoformat()
        return str(v)
    if value is None:
        return None
    if isinstance(value, str):
        return value[:TEXT_MAX]
    try:
        return orjson.dumps(value, default=default).decode()[:TEXT_MAX]
    except TypeError:
        return str(value)[:TEXT_MAX]


def _names(listing: Any) -> list[str]:
    items = listing.get("CustomListItems") if isinstance(listing, dict) else None
    return [str(i["Name"]) for i in items or [] if isinstance(i, dict) and i.get("Name")]


_BUNDLE = re.compile(r"[A-Za-z][A-Za-z0-9\-]*(?:\.[A-Za-z0-9\-]+){2,}")


class _Whole:
    origin = "original"
    fidelity = "structured"

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    @staticmethod
    def _read(src: SpooledSource) -> bytes | None:
        with src.open() as handle:
            raw = handle.read(FILE_MAX + 1)
        return None if len(raw) > FILE_MAX else raw


class InstallHistoryParser(_Whole):
    name = "macos_install_history"
    version = "1"
    artifacts = ("macos_installs",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower() == "installhistory.plist" and (head.startswith(b"bplist00") or b"<plist" in head[:1024]) \
            else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        raw = self._read(src)
        if raw is None:
            yield ParseIssue("plist_too_large", "file:0", lost=1)
            return
        try:
            value = _plist(raw)
        except Exception as exc:              # noqa: BLE001 - any damage is one loss
            yield ParseIssue("plist_unreadable", "file:0", lost=1, sample=type(exc).__name__)
            return
        for i, item in enumerate(value if isinstance(value, list) else []):
            if not isinstance(item, dict):
                continue
            when = item.get("date")
            identifiers = item.get("packageIdentifiers")
            fields = _clean({"kind": "install", "package": item.get("displayName"),
                             "version": item.get("displayVersion"), "process": item.get("processName"),
                             "content_type": item.get("contentType"),
                             "identifiers": ", ".join(map(str, identifiers))[:TEXT_MAX] if isinstance(identifiers, list) else None,
                             # a plist date is UTC by the format (seconds since 2001 UTC; <date>...Z</date>)
                             "time": when.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(when, datetime) else None})
            yield RawRecord(f"item:{i}", fields, orjson.dumps(fields))


def _date(value: Any) -> str | None:
    """A plist date as ISO 8601: UTC by the format (seconds since 2001 UTC; <date>...Z</date>)."""
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(value, datetime) else None


_BLUETOOTH_ADDRESS = re.compile(r"[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}")
UNIX_FROM, UNIX_TO = 1_293_840_000, 4_102_444_800     # 2011-01-01 and 2100-01-01, in seconds since 1970


def _unix(value: Any) -> str | None:
    """A number of seconds since 1970 as ISO 8601 (UTC), when it is a time a Mac of 2011 on can have
    written: the same day counted from 2001 is a smaller number and is not read as a time."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not UNIX_FROM <= value < UNIX_TO:
        return None
    return datetime.fromtimestamp(int(value), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ssid(value: Any) -> str | None:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace") or None
    return _text(value)


def _settings(low: str, value: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str]]:
    """The records of the preference files whose keys say what happened on the Mac, and the keys they
    used (mac_apt's airport_preferences, basicinfo, recentitems and bluetooth plugins; Velociraptor's
    MacOS.Network.Bluetooth for the file of macOS 12 on; the NIST macOS Security Compliance Project's
    firewall rules). The other keys stay one record a key."""
    out: list[dict[str, Any]] = []
    used: set[str] = set()
    if low == "com.apple.airport.preferences.plist":
        known = value.get("KnownNetworks")           # RememberedNetworks up to version 14 of the file
        networks = list(known.values()) if isinstance(known, dict) else value.get("RememberedNetworks")
        used |= {"KnownNetworks", "RememberedNetworks"}
        for item in networks if isinstance(networks, list) else []:
            if isinstance(item, dict):
                out.append({"kind": "wifi_network", "item": _ssid(item.get("SSIDString") or item.get("SSID")),
                            "security": _text(item.get("SecurityType")),
                            "last_connected": _date(item.get("LastConnected"))})
    elif low == "com.apple.wifi.known-networks.plist":
        for key, item in value.items():
            if isinstance(item, dict):
                used.add(key)
                out.append({"kind": "wifi_network",
                            "item": _ssid(item.get("SSID")) or re.sub(r"^wifi\.network\.ssid\.", "", str(key)),
                            "security": _text(item.get("SupportedSecurityTypes")), "added": _date(item.get("AddedAt")),
                            "joined_user": _date(item.get("JoinedByUserAt")),
                            "joined_system": _date(item.get("JoinedBySystemAt"))})
    elif low == "com.apple.loginwindow.plist" and value.get("lastUserName"):
        used |= {"lastUserName", "lastUser"}
        out.append({"kind": "last_user", "item": _text(value["lastUserName"]), "action": _text(value.get("lastUser"))})
    elif low == "com.apple.finder.plist":
        folders, volumes = value.get("FXRecentFolders"), value.get("FXDesktopVolumePositions")
        if isinstance(folders, list):
            used.add("FXRecentFolders")
            out += [{"kind": "recent_folder", "item": str(f["name"])} for f in folders
                    if isinstance(f, dict) and f.get("name")]
        if isinstance(volumes, dict):
            used.add("FXDesktopVolumePositions")
            for key in volumes:
                name, _, tail = str(key).rpartition("_")
                try:              # "<volume>_<hex float>": the volume's creation, in seconds since 2001
                    created = _cocoa_us(float.fromhex(tail)) if name else None
                except (ValueError, OverflowError):
                    created = None
                out.append({"kind": "volume", "item": name if created is not None else str(key), "created_us": created})
    elif low == "com.apple.bluetooth.plist":
        cache, paired = value.get("DeviceCache"), value.get("PairedDevices")
        pairs = {str(p).lower() for p in paired} if isinstance(paired, list) else set()
        if isinstance(cache, dict):
            used |= {"DeviceCache", "PairedDevices"}
            for address, item in cache.items():
                if isinstance(item, dict):
                    out.append({"kind": "bluetooth_device", "address": str(address),
                                "item": _text(item.get("Name") or item.get("displayName") or item.get("UserNameKey")),
                                "manufacturer": _text(item.get("Manufacturer")),
                                "paired": "yes" if str(address).lower() in pairs else "no",
                                "name_updated": _date(item.get("LastNameUpdate")),
                                "services_updated": _date(item.get("LastServicesUpdate"))})
    elif low == "com.apple.mobilebluetooth.devices.plist":
        # macOS 12 on (/Library/Bluetooth/Library/Preferences): one entry a device, keyed by its address.
        # mac_apt's bluetooth plugin and Velociraptor's MacOS.Network.Bluetooth both read LastSeenTime as
        # seconds since 1970. A number that is no such time (_unix) is kept as it is and is no time. The
        # whole entry goes along as text: its other keys (the vendor and product numbers and where they are
        # registered, the device class) stay searchable
        for address, item in value.items():
            if isinstance(item, dict) and _BLUETOOTH_ADDRESS.fullmatch(str(address)):
                used.add(address)
                name, default = _text(item.get("Name") or item.get("UserNameKey")), _text(item.get("DefaultName"))
                seen = item.get("LastSeenTime")
                out.append({"kind": "bluetooth_device", "address": str(address), "item": name or default,
                            "default_name": default if name and default != name else None,
                            "last_seen": _unix(seen),
                            "last_seen_value": _text(seen) if seen is not None and _unix(seen) is None else None,
                            "value": _text(item)})
    elif low == "com.apple.alf.plist":
        for key in ("globalstate", "stealthenabled"):     # on: globalstate 1 or 2, stealthenabled 1
            if key in value and isinstance(value[key], int):
                used.add(key)
                on = value[key] in (1, 2) if key == "globalstate" else value[key] == 1
                out.append({"kind": "firewall_setting", "key": key, "value": _text(value[key]), "switched_on": "yes" if on else "no"})
    return out, used


SETTINGS = ("com.apple.airport.preferences.plist", "com.apple.wifi.known-networks.plist", "com.apple.loginwindow.plist",
            "com.apple.finder.plist", "com.apple.bluetooth.plist", "com.apple.mobilebluetooth.devices.plist",
            "com.apple.alf.plist")


class MacPlistParser(_Whole):
    name = "macos_plist"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "3"   # 2: Wi-Fi networks, the login window's last user, Finder's recent folders and volumes,
    #                 Bluetooth devices and the application firewall's state are typed; 3: the Bluetooth
    #                 devices of macOS 12 on (com.apple.MobileBluetooth.devices.plist)
    artifacts = ("macos_plist",)

    def sniff(self, head: bytes, name: str) -> float:
        low = name.lower()
        if (low == "backgrounditems.btm" or re.fullmatch(r"backgrounditems-v\d+\.btm", low)) and head.startswith(b"bplist00"):
            return 0.9
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        if "/library/preferences/" in path and path.endswith(".plist") and \
                (head.startswith(b"bplist00") or b"<plist" in head[:1024]):
            return 0.85
        return 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        raw = self._read(src)
        if raw is None:
            yield ParseIssue("plist_too_large", "file:0", lost=1)
            return
        try:
            value = _plist(raw)
        except Exception as exc:              # noqa: BLE001 - any damage is one loss
            yield ParseIssue("plist_unreadable", "file:0", lost=1, sample=type(exc).__name__)
            return
        user = _user(ctx.lineage)
        low = ctx.name.lower()
        domain = re.sub(r"\.plist$", "", ctx.name, flags=re.I)
        found: list[dict[str, Any]] = []
        if low.endswith(".btm"):
            yield ParseIssue("partial_interpretation", "file:0", severity="info",
                             sample="paths and bundle identifiers of an NSKeyedArchiver")
            found = [{"kind": "login_item", "item": s, "item_kind": k, "source": "btm"} for s, k in self._btm(value)]
        elif low == "com.apple.loginitems.plist" and isinstance(value, dict):
            found = [{"kind": "login_item", "item": n, "item_kind": "name", "source": "loginitems"}
                     for n in _names(value.get("SessionItems"))]
        elif low == "com.apple.recentitems.plist" and isinstance(value, dict):
            found = [{"kind": "recent_item", "list": key, "item": n} for key in ("RecentApplications", "RecentDocuments",
                                                                                "RecentServers", "Hosts")
                     for n in _names(value.get(key))]
        elif low in SETTINGS and isinstance(value, dict):
            found, used = _settings(low, value)
            found += [{"kind": "preference", "key": str(k), "value": _text(v)} for k, v in value.items() if k not in used]
        if not found and isinstance(value, dict):
            found = [{"kind": "preference", "key": str(k), "value": _text(v)} for k, v in value.items()]
        for i, fields in enumerate(found):
            fields = _clean({**fields, "domain": domain, "user": user})
            yield RawRecord(f"item:{i}", fields, orjson.dumps(fields))

    @staticmethod
    def _btm(value: Any) -> list[tuple[str, str]]:
        objects = value.get("$objects") if isinstance(value, dict) else None
        seen: dict[str, str] = {}
        for item in objects if isinstance(objects, list) else []:
            if not isinstance(item, str) or len(item) > 1024:
                continue
            if item.startswith("file://"):
                seen.setdefault(item, "url")
            elif item.startswith("/") and len(item) > 1:
                seen.setdefault(item, "path")
            elif _BUNDLE.fullmatch(item) and not item.startswith(("NS", "$")):
                seen.setdefault(item, "bundle")
        return list(seen.items())


# ---- install.log -----------------------------------------------------------------------------------------

_INSTALL = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?P<off>[+-]\d{2}(?::?\d{2})?) (?P<host>\S+) "
                      r"(?P<program>[^\[:]+?)(?:\[(?P<pid>\d+)\])?: (?P<message>.*)")
_INSTALLED = re.compile(r'Installed "(?P<name>[^"]+)" \((?P<version>[^)]*)\)')


class InstallLogParser(LineParser):
    name = "macos_install_log"
    version = "1"
    artifacts = ("macos_install_log",)

    def sniff(self, head: bytes, name: str) -> float:
        if not name.lower().startswith("install.log"):
            return 0.0
        lines = head_lines(head)
        return 0.9 if lines and sum(1 for line in lines if _INSTALL.match(line)) * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _INSTALL.match(text)
        if hit is None:
            return None
        off = hit["off"]
        offset = f"{off[:3]}:{off[-2:]}" if len(off) > 3 else f"{off}:00"
        fields = {"kind": "line", "ts": hit["ts"].replace(" ", "T") + offset, "host": hit["host"],
                  "program": hit["program"].strip(), "pid": int(hit["pid"]) if hit["pid"] else None,
                  "message": hit["message"]}
        installed = _INSTALLED.search(hit["message"])
        if installed:
            fields.update(kind="install", package=installed["name"], version=installed["version"])
        return _clean(fields)


# ---- FSEvents ------------------------------------------------------------------------------------------

FSE_FLAGS = ((0x00000001, "FolderEvent"), (0x00000002, "Mount"), (0x00000004, "Unmount"),
             (0x00000020, "EndOfTransaction"), (0x00000800, "LastHardLinkRemoved"), (0x00001000, "HardLink"),
             (0x00004000, "SymbolicLink"), (0x00008000, "FileEvent"), (0x00010000, "PermissionChange"),
             (0x00020000, "ExtendedAttrModified"), (0x00040000, "ExtendedAttrRemoved"),
             (0x00100000, "DocumentRevisioning"), (0x00400000, "ItemCloned"), (0x01000000, "Created"),
             (0x02000000, "Removed"), (0x04000000, "InodeMetaMod"), (0x08000000, "Renamed"),
             (0x10000000, "Modified"), (0x20000000, "Exchange"), (0x40000000, "FinderInfoMod"),
             (0x80000000, "FolderCreated"))
FSE_TAIL = {b"1SLD": 12, b"2SLD": 20, b"3SLD": 24}   # event id, flags, node id (2), and 4 more bytes (3)
FSE_MAX = 512 * 2**20


def fse_names(flags: int) -> list[str]:
    return [name for bit, name in FSE_FLAGS if flags & bit]


def _fse_record(path: bytes, tail: bytes, version: bytes) -> dict[str, Any]:
    event_id, flags = struct.unpack_from("<QI", tail, 0)
    names = fse_names(flags)
    kind = ("removed" if "Removed" in names else "renamed" if "Renamed" in names else
            "created" if "Created" in names or "FolderCreated" in names else "modified" if "Modified" in names
            else "changed")
    text = path.decode("utf-8", "replace")
    fields: dict[str, Any] = {"kind": kind, "path": text if text.startswith("/") else "/" + text,
                              "event_id": event_id, "flags": flags, "flag_names": ";".join(names) or None,
                              "folder": "true" if "FolderEvent" in names else "false", "version": version.decode()}
    if len(tail) >= 20:
        fields["node_id"] = struct.unpack_from("<Q", tail, 12)[0]
    return _clean(fields)


class FseventsParser:
    name = "macos_fsevents"
    version = "1"
    artifacts = ("fsevents",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        return 0.9 if "/.fseventsd/" in path and head[:2] == b"\x1f\x8b" else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        path, sep, tail = raw.partition(b"\x00")
        version = {12: b"1SLD", 20: b"2SLD", 24: b"3SLD"}.get(len(tail))
        return _fse_record(path, tail, version) if sep and version else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            packed = handle.read(FILE_MAX + 1)
        if len(packed) > FILE_MAX:
            yield ParseIssue("fsevents_too_large", "file:0", lost=1)
            return
        data = bytearray()
        rest = packed
        try:
            while rest:
                inflate = zlib.decompressobj(31)
                data += inflate.decompress(rest, FSE_MAX - len(data) + 1)   # a limit of 0 would be none
                if inflate.unconsumed_tail or len(data) > FSE_MAX:
                    yield ParseIssue("fsevents_too_large", "file:0", lost=1, sample="more than 512 MiB unpacked")
                    return
                rest = inflate.unused_data
        except zlib.error as exc:
            yield ParseIssue("not_gzip", "file:0", lost=1, sample=str(exc)[:80])
            if not data:
                return
        at = 0
        while at + 12 <= len(data):
            magic = bytes(data[at:at + 4])
            size = FSE_TAIL.get(magic)
            if size is None:
                yield ParseIssue("fsevents_page_unknown", f"off:{at}", lost=1, sample=magic.hex())
                return
            length = struct.unpack_from("<I", data, at + 8)[0]
            end = min(at + length, len(data)) if length >= 12 else len(data)
            pos = at + 12
            while pos < end:
                zero = data.find(b"\x00", pos, end)
                if zero < 0 or zero + 1 + size > end:
                    yield ParseIssue("fsevents_record_cut", f"off:{pos}", lost=1)
                    break
                path, tail = bytes(data[pos:zero]), bytes(data[zero + 1:zero + 1 + size])
                yield RawRecord(f"off:{pos}", _fse_record(path, tail, magic), bytes(data[pos:zero + 1 + size]))
                pos = zero + 1 + size
            at = end


# ---- unified log as tools write it ------------------------------------------------------------------------

def _log_show_time(text: str) -> str | None:
    """``2022-10-22 10:11:12.345678+0900`` (log show) as ISO 8601."""
    hit = re.fullmatch(r"(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)([+-]\d{2}):?(\d{2})", text.strip())
    return f"{hit[1]}T{hit[2]}{hit[3]}:{hit[4]}" if hit else None


class UnifiedLogJsonParser(LineParser):
    name = "macos_unified_log_json"
    version = "1"
    artifacts = ("macos_unified_log",)

    def sniff(self, head: bytes, name: str) -> float:
        text = head[:4096].decode("utf-8", "replace").lstrip("﻿ \r\n[")
        if text.startswith("{") and ('"eventMessage"' in text[:4096] or ('"process_uuid"' in text and '"subsystem"' in text)):
            return 0.9
        return 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw.strip().rstrip(b","))
        except orjson.JSONDecodeError:
            return None
        return self._entry(value) if isinstance(value, dict) else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        if src.head(64).lstrip(b"\xef\xbb\xbf \r\n").startswith(b"["):      # log show --style json: one array
            with src.open() as handle:
                raw = handle.read(FILE_MAX + 1)
            if len(raw) > FILE_MAX:
                yield ParseIssue("json_too_large", "file:0", lost=1, sample="use --style ndjson")
                return
            try:
                entries = orjson.loads(raw)
            except orjson.JSONDecodeError as exc:
                yield ParseIssue("not_json", "file:0", lost=1, sample=str(exc)[:80])
                return
            for i, entry in enumerate(entries if isinstance(entries, list) else []):
                if isinstance(entry, dict):
                    payload = orjson.dumps(entry)
                    yield RawRecord(f"item:{i}", self._entry(entry), payload)
            return
        yield from super().parse(src, ctx)

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        try:
            value = orjson.loads(text)
        except orjson.JSONDecodeError:
            return None
        return self._entry(value) if isinstance(value, dict) else None

    @staticmethod
    def _entry(entry: dict[str, Any]) -> dict[str, Any]:
        process = entry.get("processImagePath") or entry.get("process")
        program = str(process).rsplit("/", 1)[-1] if process else None
        message = entry.get("eventMessage") if "eventMessage" in entry else entry.get("message")
        fields: dict[str, Any] = {"kind": "entry", "process": process, "program": program, "message": message,
                                  "pid": entry.get("processID", entry.get("pid")), "subsystem": entry.get("subsystem"),
                                  "category": entry.get("category"),
                                  "level": entry.get("messageType") or entry.get("log_type"),
                                  "entry_type": entry.get("eventType") or entry.get("event_type"),
                                  "euid": entry.get("userID", entry.get("euid")),
                                  "boot_uuid": entry.get("bootUUID") or entry.get("boot_uuid"),
                                  "sender": entry.get("senderImagePath") or entry.get("library")}
        when = entry.get("timestamp")
        if isinstance(when, str):
            fields["ts"] = _log_show_time(when) or when
        elif isinstance(entry.get("time"), (int, float)):          # unifiedlog_iterator: nanoseconds since 1970
            fields["ts_us"] = int(entry["time"] // 1000)
        found = classify(program, message if isinstance(message, str) else None)
        event = found.pop("event", None)
        fields["event"] = event if event and event != (program or "").lower() else "entry"
        fields.update({k: v for k, v in found.items() if k not in fields})
        return _clean(fields)
