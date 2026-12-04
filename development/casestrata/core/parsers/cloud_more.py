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

import csv
import io
import ipaddress
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.csvfile import CsvReading, header_of
from casestrata.core.parsers.text import _BOMS, _decode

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
    detail = ual_detail(record)
    if detail:
        out["cs_detail"] = detail
    # Parameters by name (patch 9-2-1): a mapping reads a field by its path, and a {Name, Value} list has none
    parameters = _named(record, "Parameters")
    if parameters:
        out["cs_parameters"] = parameters
    return out


# What a business email compromise turns on, said in the summary so the AI need not read every raw record
# (2026-12-03: an O365 case of 9,611 records had 1,162 of 1,284 MCP calls ask for a raw record). Field names
# are those of the Office 365 Management Activity API schema (Exchange mailbox audit, Exchange admin,
# Azure AD): Parameters and OperationProperties are lists of {Name, Value}, ModifiedProperties of
# {Name, NewValue, OldValue}, Target of {ID, Type}.
DETAIL_MAX = 400
VALUE_MAX = 90
CHANGED_MAX = 4           # changed properties named in the line of an operation none of the sets below holds
MAIL_ACCESS = frozenset({"MailItemsAccessed"})
MAIL_RULES = frozenset({"New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "UpdateInboxRules", "New-TransportRule",
                        "Set-TransportRule", "Set-Mailbox"})
MAIL_SENDS = frozenset({"Send", "SendAs", "SendOnBehalf"})
GRANTS = frozenset({"Add-MailboxPermission", "Add-RecipientPermission", "Add-MailboxFolderPermission",
                    "Add member to role.", "Consent to application.", "Add delegated permission grant.",
                    "Add app role assignment to service principal."})
# what a rule does with mail: forwarded, copied, sent on, deleted, moved, marked read, and on which words
RULE_PARTS = (("Name", "규칙"), ("RuleName", "규칙"), ("ForwardTo", "전달"), ("ForwardAsAttachmentTo", "첨부 전달"),
              ("RedirectTo", "리디렉트"), ("BlindCopyTo", "숨은 참조"), ("ForwardingSmtpAddress", "전달 주소"),
              ("ForwardingAddress", "전달 주소"), ("DeliverToMailboxAndForward", "사본 보관"),
              ("DeleteMessage", "삭제"), ("SoftDeleteMessage", "삭제"), ("MoveToFolder", "이동"),
              ("MarkAsRead", "읽음 표시"), ("StopProcessingRules", "다음 규칙 중지"),
              ("SubjectContainsWords", "제목 낱말"), ("BodyContainsWords", "본문 낱말"),
              ("SubjectOrBodyContainsWords", "제목·본문 낱말"), ("From", "보낸 사람"), ("FromAddressContainsWords", "보낸 주소"),
              ("RuleActions", "동작"), ("RuleCondition", "조건"))
GRANT_PARTS = (("Identity", "대상"), ("User", "받는 계정"), ("Trustee", "받는 계정"), ("AccessRights", "권한"),
               ("InheritanceType", "상속"))


def _clip(value: Any) -> str | None:
    if value is None:
        return None
    text = value if isinstance(value, str) else orjson.dumps(value).decode()
    text = " ".join(text.split())
    if not text:
        return None
    return text if len(text) <= VALUE_MAX else text[:VALUE_MAX - 1] + "…"


def _list(value: Any) -> list[Any]:
    """``value`` when it is a list, else none: a record that has a number or a text where the schema has a list
    (a tool that flattened it, a hand-made export) is read as having none, not counted by its characters."""
    return value if isinstance(value, list) else []


def _named(record: dict[str, Any], *keys: str) -> dict[str, Any]:
    """The {Name, Value} lists of ``keys`` (Parameters, OperationProperties), by name."""
    found: dict[str, Any] = {}
    for key in keys:
        for item in _list(record.get(key)):
            if isinstance(item, dict) and isinstance(item.get("Name"), str):
                found.setdefault(item["Name"], item.get("Value"))
    return found


def _modified(record: dict[str, Any]) -> dict[str, Any]:
    """ModifiedProperties by name, the new value of each."""
    return {item["Name"]: item.get("NewValue") for item in _list(record.get("ModifiedProperties"))
            if isinstance(item, dict) and isinstance(item.get("Name"), str)}


def _targets(record: dict[str, Any]) -> list[Any]:
    return [t.get("ID") for t in _list(record.get("Target")) if isinstance(t, dict) and t.get("ID")]


def _joined(parts: list[tuple[str, Any]]) -> str | None:
    said = [f"{label} {text}" for label, value in parts if (text := _clip(value))]
    if not said:
        return None
    detail = " · ".join(dict.fromkeys(said))
    return detail if len(detail) <= DETAIL_MAX else detail[:DETAIL_MAX - 1] + "…"


def _session(record: dict[str, Any]) -> tuple[str, str | None]:
    """The start of the session ID, enough to see two records are of one session, with its label: the record's
    SessionId (``cloud_session``, patch 9-2-1) is "세션"; without it the Entra sign-in session of the app's
    access is "Entra 세션", another ID, not compared on the map."""
    if record.get("SessionId"):
        return "세션", str(record["SessionId"])[:8]
    context = record.get("AppAccessContext")
    value = context.get("AADSessionId") if isinstance(context, dict) else None
    return "Entra 세션", str(value)[:8] if value else None


def ual_detail(record: dict[str, Any]) -> str | None:
    """The fields of a UAL record that a BEC investigation turns on, by its operation, in one line; None for an
    operation it does not know or a record with none of them."""
    operation = str(record.get("Operation") or "")
    app = record.get("ClientAppId") or record.get("AppId")
    if operation in MAIL_ACCESS:
        props = _named(record, "OperationProperties")
        folders = [f for f in _list(record.get("Folders")) if isinstance(f, dict)]
        items = sum(len(_list(f.get("FolderItems"))) for f in folders)
        paths = [f.get("Path") for f in folders if f.get("Path")]
        return _joined([("방식", props.get("MailAccessType")), ("앱", app), _session(record),
                        ("폴더", f"{len(folders)}개({', '.join(map(str, paths[:3]))})" if folders else None),
                        ("항목", f"{items}개" if folders else record.get("OperationCount"))])
    if operation in MAIL_RULES:
        named = _named(record, "Parameters", "OperationProperties")
        return _joined([(label, named.get(key)) for key, label in RULE_PARTS])
    if operation in MAIL_SENDS:
        item = record.get("Item") if isinstance(record.get("Item"), dict) else {}
        return _joined([("제목", item.get("Subject")), ("첨부", item.get("Attachments")), ("앱", app),
                        _session(record)])
    if operation in GRANTS:
        named = _named(record, "Parameters")
        changed = _modified(record)
        targets = _targets(record)
        scope = next((v for k, v in changed.items() if k.endswith(".Scope") or k.endswith("Permissions")), None)
        return _joined([*[(label, named.get(key)) for key, label in GRANT_PARTS],
                        ("역할", changed.get("Role.DisplayName") or changed.get("Role.WellKnownObjectName")),
                        ("동의 유형", changed.get("DelegatedPermissionGrant.ConsentType")),
                        ("관리자 동의", changed.get("ConsentContext.IsAdminConsent")),
                        ("범위", scope), ("앱", app), ("대상 ID", ", ".join(map(str, targets[:3])) or None)])
    # any other: what the record says was searched for or changed, and on what (a directory change, a search)
    changed = _modified(record)
    targets = _targets(record)
    return _joined([("질의", record.get("QueryText") or record.get("SearchQueryText")),
                    *[(f"변경 {name}", value) for name, value in list(changed.items())[:CHANGED_MAX]],
                    ("대상 ID", ", ".join(map(str, targets[:3])) or None)])


class M365UalParser(_CloudJson):
    name = "m365_ual"
    version = "3"             # 2: cs_detail (patch 5-2); 3: cs_parameters (patch 9-2-1)
    artifacts = ("m365",)
    wanted = (UAL_KEYS,)

    def fields(self, value: dict[str, Any]) -> dict[str, Any]:
        return _ual(value)


def _audit_cell(text: str) -> dict[str, Any] | None:
    """The cell of a CSV row that is a JSON record of the unified audit log, read; None without one."""
    try:
        cells = next(csv.reader(io.StringIO(text)), [])
    except csv.Error:
        return None
    for cell in cells:
        if not cell.lstrip().startswith("{"):
            continue
        try:
            record = orjson.loads(cell)
        except orjson.JSONDecodeError:
            continue
        if isinstance(record, dict) and UAL_KEYS <= set(record):
            return record
    return None


class M365UalCsvParser(CsvReading):
    """The Purview audit search export: the record is AuditData, as JSON; the other columns say the
    same in short, and stand in for a row whose AuditData does not read."""
    name = "m365_ual_csv"
    version = "3"             # 2: cs_detail (patch 5-2); 3: cs_parameters, fields_of (patch 9-2-1)
    artifacts = ("m365",)

    def sniff(self, head: bytes, name: str) -> float:
        found = header_of(head)
        return 0.9 if found and UAL_CSV <= set(found[0]) else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """The fields of a row read again without its header (a renormalize job): the record is the AuditData
        cell, the one cell that is a JSON record of the audit log. None for a row without it: its fields came
        from the other columns, by their names, which the row does not carry.

        A row is kept in its file's encoding, without the file's mark (BOM): it is read as the file was, by
        the same decoding (UTF-8, a line not UTF-8 as CP949; UTF-16 of either byte order), and the first of
        these whose AuditData cell is a record of the audit log is the row."""
        for encoding, bom in _BOMS.items():
            body = raw[len(bom):] if raw.startswith(bom) else raw
            text, how = _decode(body, encoding)
            if how == "undecodable_bytes":
                continue
            record = _audit_cell(text)
            if record is not None:
                return _ual(record)
        return None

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
