"""Microsoft cloud audit logs, in pure Python (design spec 6.1.1, F7): the Microsoft 365 unified audit
log, Entra ID sign-in and audit logs, and the Azure activity log, as their exports write them.

Each is read from what Microsoft documents of the export (13.3):

    m365_ual / m365_ual_csv   the Office 365 Management Activity API's records (JSON: one object a
                    line, a JSON array, or {"value": [...]}), and the Purview audit search export (CSV:
                    CreationDate, UserIds, Operations, AuditData, where AuditData is the record as JSON).
                    A record's fields are the API's (CreationTime, UserId, Operation, Workload, ClientIP
                    ...); a CSV row's AuditData is read into them
    entra           sign-in logs (createdDateTime, userPrincipalName, ipAddress, appDisplayName, status)
                    and audit logs (activityDateTime, activityDisplayName, category, initiatedBy,
                    targetResources), as the portal and Microsoft Graph export them, or as Log Analytics
                    does (TimeGenerated, Category SignInLogs or AuditLogs, the record under properties)
    azure_activity  the activity log as the portal downloads it (eventTimestamp, operationName {value},
                    caller, status {value}) and as diagnostic settings write it ({"records": [{time,
                    operationName, resultType, callerIpAddress, identity}]})

The shapes differ between exports, so each parser also writes the few values its mappings read under
``cs_`` (``cs_time``, ``cs_user``, ``cs_ip`` ...), next to the record's own fields and never over them.
An address written with its port (``203.0.113.9:51514``, ``[2001:db8::9]:443``) is given without it.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.csvfile import CsvReading, header_of

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

FILE_MAX = 512 * 2**20
LISTS = ("value", "records", "Records", "data", "items")


def address(value: Any) -> str | None:
    """An IP address without the port an export may have put after it."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    hit = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::\d+)?", text) or re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3}):\d+", text)
    if hit:
        text = hit[1]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def items(data: bytes) -> Iterator[tuple[str, Any]]:
    """(ref, value) of the records of a JSON export: a document (an array, or an object holding the
    array under one of ``LISTS``, or one record) or one record a line."""
    body = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    whole: Any = None
    if body[:1] in (b"[", b"{"):
        try:
            whole = orjson.loads(body)
        except orjson.JSONDecodeError:
            whole = None
    if isinstance(whole, list):
        for i, value in enumerate(whole):
            yield f"rec:{i}", value
        return
    if isinstance(whole, dict):
        for key in LISTS:
            if isinstance(whole.get(key), list):
                for i, value in enumerate(whole[key]):
                    yield f"rec:{i}", value
                return
        yield "rec:0", whole
        return
    offset = 0
    for line in data.splitlines(keepends=True):
        ref, offset = f"off:{offset}", offset + len(line)
        if not line.strip():
            continue
        try:
            yield ref, orjson.loads(line)
        except orjson.JSONDecodeError:
            yield ref, line.decode("utf-8", "replace").rstrip("\r\n")


def _first_keys(head: bytes) -> set[str]:
    """The keys of the first record a JSON export's head shows (a document's first object or the
    first line), without reading the rest."""
    text = head.decode("utf-8", "replace")
    return set(re.findall(r'"([A-Za-z_@.][A-Za-z0-9_@.]*)"\s*:', text[:8192]))


class _CloudJson:
    origin = "original"
    fidelity = "structured"
    wanted: tuple[frozenset[str], ...] = ()

    def sniff(self, head: bytes, name: str) -> float:
        keys = _first_keys(head)
        return 0.85 if any(w <= keys for w in self.wanted) else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return self.fields(value) if isinstance(value, dict) else None

    def fields(self, value: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            data = handle.read(FILE_MAX + 1)
        if len(data) > FILE_MAX:
            yield ParseIssue("export_too_large", "file:0", lost=1)
            return
        for ref, value in items(data):
            if isinstance(value, dict):
                yield RawRecord(ref, self.fields(value), orjson.dumps(value))
            else:
                text = value if isinstance(value, str) else orjson.dumps(value).decode()
                yield ParseIssue("not_a_record", ref, severity="degraded", sample=text[:120])
                yield RawRecord(ref, {"text": text}, text.encode("utf-8"))


# ---- Microsoft 365 unified audit log -------------------------------------------------------------------

UAL_KEYS = frozenset({"CreationTime", "Operation", "Workload"})
UAL_CSV = frozenset({"CreationDate", "Operations", "AuditData"})


def _ual(record: dict[str, Any]) -> dict[str, Any]:
    out = dict(record)
    out["cs_ip"] = address(record.get("ClientIP") or record.get("ClientIPAddress") or record.get("ActorIpAddress"))
    out["cs_operation"] = str(record.get("Operation") or "")
    return out


class M365UalParser(_CloudJson):
    name = "m365_ual"
    version = "1"
    artifacts = ("m365",)
    wanted = (UAL_KEYS,)

    def fields(self, value: dict[str, Any]) -> dict[str, Any]:
        return _ual(value)


class M365UalCsvParser(CsvReading):
    """The Purview audit search export: the record is AuditData, as JSON; the other columns say the
    same in short, and stand in for a row whose AuditData does not read."""
    name = "m365_ual_csv"
    version = "1"
    artifacts = ("m365",)

    def sniff(self, head: bytes, name: str) -> float:
        found = header_of(head)
        return 0.9 if found and UAL_CSV <= set(found[0]) else 0.0

    def row(self, fields: dict[str, Any], ctx: ParseContext) -> dict[str, Any]:
        try:
            record = orjson.loads(fields.get("AuditData") or "")
        except orjson.JSONDecodeError:
            record = None
        if not isinstance(record, dict):
            record = {"CreationTime": fields.get("CreationDate"), "UserId": fields.get("UserIds"),
                      "Operation": fields.get("Operations"), "RecordType": fields.get("RecordType"),
                      "cs_audit_data_unread": True}
        return _ual(record)


# ---- Entra ID ----------------------------------------------------------------------------------------

SIGNIN = frozenset({"createdDateTime", "userPrincipalName"})
AUDIT = frozenset({"activityDateTime", "activityDisplayName"})
ANALYTICS = frozenset({"TimeGenerated", "Category", "properties"})
_ANALYTICS_TABLE = re.compile(rb'"Category"\s*:\s*"(?:SignInLogs|NonInteractiveUserSignInLogs|ServicePrincipalSignInLogs|'
                              rb'AuditLogs)"')


class EntraParser(_CloudJson):
    name = "entra"
    version = "1"
    artifacts = ("entra",)
    wanted = (SIGNIN, AUDIT, ANALYTICS | {"OperationName"})

    def sniff(self, head: bytes, name: str) -> float:
        keys = _first_keys(head)
        if SIGNIN <= keys or AUDIT <= keys:
            return 0.85
        # a Log Analytics export holds every kind of log: only its Entra tables are this parser's
        return 0.85 if ANALYTICS <= keys and _ANALYTICS_TABLE.search(head) else 0.0

    def fields(self, value: dict[str, Any]) -> dict[str, Any]:
        out = dict(value)
        record = value
        if isinstance(value.get("properties"), dict) and "Category" in value:
            record = value["properties"]
            out.update({k: v for k, v in record.items() if k not in out})
        status = record.get("status") if isinstance(record.get("status"), dict) else {}
        if "createdDateTime" in record or "userPrincipalName" in record:
            code = status.get("errorCode")
            out.update(cs_kind="sign_in", cs_time=record.get("createdDateTime") or value.get("TimeGenerated"),
                       cs_user=record.get("userPrincipalName"), cs_ip=address(record.get("ipAddress")),
                       cs_app=record.get("appDisplayName"), cs_client=record.get("clientAppUsed"),
                       cs_outcome=None if code is None else ("success" if str(code) == "0" else "failure"),
                       cs_failure=status.get("failureReason"), cs_error=None if code is None else str(code))
        else:
            actor = record.get("initiatedBy") if isinstance(record.get("initiatedBy"), dict) else {}
            user = actor.get("user") if isinstance(actor.get("user"), dict) else {}
            app = actor.get("app") if isinstance(actor.get("app"), dict) else {}
            targets = record.get("targetResources") if isinstance(record.get("targetResources"), list) else []
            names = [t.get("userPrincipalName") or t.get("displayName") for t in targets if isinstance(t, dict)]
            out.update(cs_kind="audit", cs_time=record.get("activityDateTime") or value.get("TimeGenerated"),
                       cs_user=user.get("userPrincipalName") or app.get("displayName"),
                       cs_ip=address(user.get("ipAddress")), cs_activity=record.get("activityDisplayName"),
                       cs_category=record.get("category"), cs_target=", ".join(n for n in names if n) or None,
                       cs_outcome={"success": "success", "failure": "failure"}.get(str(record.get("result") or "").lower()))
        return out


# ---- Azure activity log ------------------------------------------------------------------------------

ACTIVITY_PORTAL = frozenset({"eventTimestamp", "operationName", "caller"})
ACTIVITY_MONITOR = frozenset({"time", "operationName", "resourceId", "category"})


def _value(item: Any) -> Any:
    return item.get("value") if isinstance(item, dict) else item


class AzureActivityParser(_CloudJson):
    name = "azure_activity"
    version = "1"
    artifacts = ("azure",)
    wanted = (ACTIVITY_PORTAL, ACTIVITY_MONITOR)

    def fields(self, value: dict[str, Any]) -> dict[str, Any]:
        out = dict(value)
        identity = value.get("identity") if isinstance(value.get("identity"), dict) else {}
        claims = identity.get("claims") if isinstance(identity.get("claims"), dict) else {}
        operation = _value(value.get("operationName")) or ""
        status = _value(value.get("status")) or value.get("resultType")
        request = value.get("httpRequest") if isinstance(value.get("httpRequest"), dict) else {}
        out.update(cs_time=value.get("eventTimestamp") or value.get("time"),
                   cs_operation=str(operation).lower(), cs_operation_text=str(operation),
                   cs_caller=value.get("caller") or claims.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn")
                   or claims.get("name"),
                   cs_ip=address(value.get("callerIpAddress") or request.get("clientIpAddress")),
                   cs_status=str(status) if status is not None else None,
                   cs_outcome={"succeeded": "success", "success": "success", "failed": "failure",
                               "failure": "failure"}.get(str(status or "").lower()),
                   cs_resource=value.get("resourceId") or value.get("resourceUri"),
                   cs_category=_value(value.get("category")),
                   cs_subscription=value.get("subscriptionId"))
        return out
