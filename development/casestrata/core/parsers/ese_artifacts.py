"""The ESE databases of a Windows host (design spec 6.1.1, F8), read with ``ese.py``:

    SRUM            System32\\sru\\SRUDB.dat: per hour, what each application used. Its tables are named
                    by GUID; the applications and users are numbers resolved through SruDbIdMapTable
                    (IdType 3 is a user's SID, the others text). Read: network data usage
                    {973F5D5C-...}, application resource usage {D10CA2FE-...}, network connectivity
                    {DD6636C4-...}
    UAL             System32\\LogFiles\\Sum\\*.mdb (Windows Server 2012 on): which client address and user
                    reached which server role, first and last (CLIENTS), and the names it resolved (DNS)
    Windows Search  Windows.edb: the items the indexer saw, by path, with their times
                    (SystemIndex_PropertyStore, or SystemIndex_0A on Windows 7); columns are named
                    ``<id>-System_<property>``

Every record is one row: ``db`` says which database, ``code`` what the row is, and the values the
mappings read are written under plain names (``app``, ``user``, ``bytes_sent`` ...). A table the
parser does not read is said once (``table_not_read``, info), not turned into rows. SRUM's times are
the hour its numbers add up to, not the moment of an act; its last hour may not be written yet.
"""
from __future__ import annotations

import ipaddress
import re
import struct
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, path_of
from casestrata.core.parsers.ese import Database, EseError, filetime

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

FILE_MAX = 768 * 2**20   # the database is read whole; the worker may use 2 GiB (supervisor), so well under it
MAGIC = b"\xef\xcd\xab\x89"
SRUM = {
    "{973F5D5C-1D90-4944-BE8E-24B94231A174}": "network_usage",
    "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}": "app_usage",
    "{DD6636C4-8929-4683-974E-22C046A43763}": "network_connectivity",
}


def sid(blob: bytes) -> str | None:
    """A binary SID as text (S-1-5-21-...)."""
    if len(blob) < 8 or blob[0] != 1:
        return None
    count = blob[1]
    if len(blob) < 8 + 4 * count:
        return None
    authority = int.from_bytes(blob[2:8], "big")
    subs = struct.unpack_from(f"<{count}I", blob, 8)
    return "S-1-" + "-".join([str(authority), *map(str, subs)])


def _bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    try:
        return bytes.fromhex(value) if isinstance(value, str) else b""
    except ValueError:
        return b""


def _address(value: Any) -> str | None:
    raw = _bytes(value)
    try:
        return str(ipaddress.ip_address(raw)) if len(raw) in (4, 16) else None
    except ValueError:
        return None


def kind_of(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1]
    if name == "srudb.dat":
        return "srum"
    if "/logfiles/sum/" in path and name.endswith(".mdb"):
        return "ual"
    if name == "windows.edb":
        return "search"
    return None


class EseParser:
    name = "ese"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "2"   # 2: read with dissect.esedb; version 1 did not read the databases Windows writes
    artifacts = ("ese",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        if head[4:8] != MAGIC:
            return 0.0
        low = name.lower()
        return 0.9 if low in ("srudb.dat", "windows.edb") or low.endswith(".mdb") else 0.5

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        if src.size > FILE_MAX:          # said before anything is read: reading it whole would end the worker
            yield ParseIssue("database_too_large", "file:0", lost=1, sample=f"{src.size} bytes")
            return
        with src.open() as handle:
            data = handle.read(FILE_MAX + 1)
        try:
            db = Database(data)
        except EseError as exc:
            yield ParseIssue("not_an_ese_database", "file:0", lost=1, sample=str(exc)[:120])
            return
        kind = kind_of(path_of(ctx.lineage))
        reader = {"srum": self._srum, "ual": self._ual, "search": self._search}.get(kind or "")
        if reader is None:
            yield ParseIssue("ese_database_not_known", "file:0", severity="info",
                             sample=", ".join(sorted(db.tables))[:120])
            return
        yield from reader(db)
        for reason in sorted(set(db.damage)):
            # a record that cannot be read is one lost; a page, an entry or a catalog row that cannot loses
            # records of a number not known: at least one each (design spec 6.1), and the stream is partial
            yield ParseIssue(f"ese_{reason}", "file:0", lost=db.damage.count(reason), severity="degraded")

    @staticmethod
    def _record(ref: str, fields: dict[str, Any]) -> RawRecord:
        clean = {k: v for k, v in fields.items() if v is not None}
        return RawRecord(ref, clean, orjson.dumps(clean, default=str))

    def _srum(self, db: Database) -> Iterator[RawRecord | ParseIssue]:
        names: dict[int, str] = {}
        if "SruDbIdMapTable" in db.tables:
            for row in db.rows("SruDbIdMapTable"):
                blob = _bytes(row.get("IdBlob"))
                text = sid(blob) if row.get("IdType") == 3 else blob.decode("utf-16-le", "replace").rstrip("\x00")
                if row.get("IdIndex") is not None and text:
                    names[row["IdIndex"]] = text
        for table, code in SRUM.items():
            if table not in db.tables:
                continue
            for i, row in enumerate(db.rows(table)):
                fields = {"db": "srum", "code": code, "table": table, "time": row.get("TimeStamp"),
                          "app": names.get(row.get("AppId")), "app_id": row.get("AppId"),
                          "user": names.get(row.get("UserId")), "user_id": row.get("UserId"),
                          "interface_luid": row.get("InterfaceLuid"), "profile_id": row.get("L2ProfileId")}
                if code == "network_usage":
                    fields.update(bytes_sent=row.get("BytesSent"), bytes_received=row.get("BytesRecvd"))
                elif code == "app_usage":
                    fields.update(foreground_cycles=row.get("ForegroundCycleTime"),
                                  background_cycles=row.get("BackgroundCycleTime"),
                                  bytes_read=row.get("ForegroundBytesRead"), bytes_written=row.get("ForegroundBytesWritten"))
                else:
                    start = row.get("ConnectStartTime")
                    seconds = row.get("ConnectedTime")
                    fields.update(connected_ms=seconds * 1000 if isinstance(seconds, int) else None,
                                  connect_start=filetime(start) if isinstance(start, int) else None)
                yield self._record(f"{code}:{i}", fields)
        rest = sorted(set(db.tables) - set(SRUM) - {"SruDbIdMapTable"} - {t for t in db.tables if t.startswith("MSys")})
        if rest:
            yield ParseIssue("table_not_read", "file:0", severity="info", sample=", ".join(rest)[:120])

    def _ual(self, db: Database) -> Iterator[RawRecord | ParseIssue]:
        roles: dict[str, str] = {}
        if "ROLE_IDS" in db.tables:
            for row in db.rows("ROLE_IDS"):
                if row.get("RoleGuid"):
                    roles[str(row["RoleGuid"]).lower()] = row.get("RoleName") or row.get("ProductName") or ""
        if "CLIENTS" in db.tables:
            for i, row in enumerate(db.rows("CLIENTS")):
                role = str(row.get("RoleGuid") or "").lower()
                yield self._record(f"clients:{i}", {
                    "db": "ual", "code": "client_access", "role": roles.get(role) or role or None,
                    "user": row.get("AuthenticatedUserName"), "ip": _address(row.get("Address")),
                    "first": row.get("InsertDate"), "last": row.get("LastAccess"),
                    "accesses": row.get("TotalAccesses"), "tenant": row.get("TenantId")})
        if "DNS" in db.tables:
            for i, row in enumerate(db.rows("DNS")):
                yield self._record(f"dns:{i}", {"db": "ual", "code": "dns_seen", "name": row.get("HostName"),
                                                "ip": _address(row.get("Address")), "last": row.get("LastSeen")})

    def _search(self, db: Database) -> Iterator[RawRecord | ParseIssue]:
        table = next((t for t in ("SystemIndex_PropertyStore", "SystemIndex_0A") if t in db.tables), None)
        if table is None:
            yield ParseIssue("table_not_read", "file:0", severity="info", sample=", ".join(sorted(db.tables))[:120])
            return

        def find(row: dict[str, Any], prop: str) -> Any:
            for key, value in row.items():
                if key == prop or re.fullmatch(rf"[0-9A-Fa-f]+-{re.escape(prop)}", key):
                    return value
            return None

        def when(value: Any) -> Any:
            if isinstance(value, int):
                return filetime(value)
            raw = _bytes(value)
            return filetime(struct.unpack("<Q", raw)[0]) if len(raw) == 8 else value

        for i, row in enumerate(db.rows(table)):
            yield self._record(f"item:{i}", {
                "db": "search", "code": "indexed_item", "path": find(row, "System_ItemPathDisplay") or find(row, "System_ItemUrl"),
                "name": find(row, "System_ItemName") or find(row, "System_FileName"),
                "owner": find(row, "System_FileOwner"), "size": find(row, "System_Size"),
                "created": when(find(row, "System_DateCreated")), "modified": when(find(row, "System_DateModified")),
                "accessed": when(find(row, "System_DateAccessed")), "gathered": when(find(row, "System_Search_GatherTime"))})
