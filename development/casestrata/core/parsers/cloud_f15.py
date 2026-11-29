"""Cloud logs the table did not know (design spec 6.1.1, F15), each from its provider's documentation of the
export (13.3). As in ``cloud_more``, a parser writes the few values its mappings read under ``cs_`` next to the
record's own fields.

    gcp_audit       Google Cloud Audit Logs (LogEntry with protoPayload AuditLog: methodName, serviceName,
                    resourceName, authenticationInfo.principalEmail, requestMetadata.callerIp, status),
                    as gcloud logging read and log sinks write them (JSON array or lines)
    okta            the Okta System Log (eventType, actor, client.ipAddress, outcome.result, target, published)
    gworkspace      Google Workspace audit activities of the Admin SDK Reports API (id.time,
                    id.applicationName, actor.email, ipAddress, events [{name, type, parameters}])
    guardduty       GuardDuty findings (type, severity, title, resource, service.action), alone or inside an
                    EventBridge event (detail-type "GuardDuty Finding")
    azure_nsg_flow  Azure NSG flow logs (records [{time, properties.flows [{rule, flows [{mac, flowTuples}]}]}]):
                    one record a flow tuple (time, source, destination, ports, protocol, direction, decision)
    vpc_flow        AWS VPC Flow Logs as text (the default format, or the fields a header line names)
    s3_access       Amazon S3 server access logs
    elb_access      Elastic Load Balancing access logs (Application Load Balancer and Classic)
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.cloud_more import FILE_MAX, _CloudJson, address, items
from casestrata.core.parsers.lines import SKIP, LineParser, head_lines

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource


def _get(value: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


# ---- Google Cloud -----------------------------------------------------------------------------------------

class GcpAuditParser(_CloudJson):
    name = "gcp_audit"
    version = "1"
    artifacts = ("gcp_audit",)
    wanted = (frozenset({"protoPayload", "logName"}), frozenset({"protoPayload", "insertId"}))

    def fields(self, value: dict[str, Any]) -> dict[str, Any]:
        proto = value.get("protoPayload") if isinstance(value.get("protoPayload"), dict) else {}
        log = str(value.get("logName") or "")
        status = _get(proto, "status", "code")
        return {**value, "cs_time": value.get("timestamp") or value.get("receiveTimestamp"),
                "cs_user": _get(proto, "authenticationInfo", "principalEmail"),
                "cs_ip": address(_get(proto, "requestMetadata", "callerIp")),
                "cs_user_agent": _get(proto, "requestMetadata", "callerSuppliedUserAgent"),
                "cs_method": proto.get("methodName"), "cs_service": proto.get("serviceName"),
                "cs_resource": proto.get("resourceName"),
                "cs_log": log.rsplit("%2F", 1)[-1].rsplit("/", 1)[-1] or None,
                "cs_outcome": "success" if status in (None, 0) else "failure",
                "cs_project": _get(value, "resource", "labels", "project_id")}


class WorkspaceParser(_CloudJson):
    name = "gworkspace"
    version = "1"
    artifacts = ("gworkspace",)
    wanted = (frozenset({"id", "actor", "events", "kind"}),)

    def sniff(self, head: bytes, name: str) -> float:
        return super().sniff(head, name) if b"admin#reports#activity" in head[:8192] else 0.0

    def fields(self, value: dict[str, Any]) -> dict[str, Any]:
        events = [e for e in value.get("events") or [] if isinstance(e, dict)]
        first = events[0] if events else {}
        params = {}
        for p in first.get("parameters") or []:
            if isinstance(p, dict) and p.get("name"):
                found = next((p[k] for k in ("value", "boolValue", "intValue", "multiValue") if k in p), None)
                params[f"cs_param_{p['name']}"] = ",".join(map(str, found)) if isinstance(found, list) else found
        return {**value, **params, "cs_time": _get(value, "id", "time"), "cs_app": _get(value, "id", "applicationName"),
                "cs_user": _get(value, "actor", "email"), "cs_ip": address(value.get("ipAddress")),
                "cs_event": first.get("name"), "cs_event_type": first.get("type"),
                "cs_events": ",".join(str(e.get("name")) for e in events) or None}


# ---- Okta --------------------------------------------------------------------------------------------------

class OktaParser(_CloudJson):
    name = "okta"
    version = "1"
    artifacts = ("okta",)
    wanted = (frozenset({"eventType", "actor", "published"}),)

    def fields(self, value: dict[str, Any]) -> dict[str, Any]:
        targets = [t for t in value.get("target") or [] if isinstance(t, dict)]
        result = str(_get(value, "outcome", "result") or "").upper()
        return {**value, "cs_user": _get(value, "actor", "alternateId"), "cs_ip": address(_get(value, "client", "ipAddress")),
                "cs_user_agent": _get(value, "client", "userAgent", "rawUserAgent"),
                "cs_outcome": {"SUCCESS": "success", "ALLOW": "success", "FAILURE": "failure", "DENY": "failure"}.get(result),
                "cs_reason": _get(value, "outcome", "reason"),
                "cs_target": targets[0].get("alternateId") if targets else None,
                "cs_target_type": targets[0].get("type") if targets else None}


# ---- GuardDuty --------------------------------------------------------------------------------------------

class GuardDutyParser(_CloudJson):
    name = "guardduty"
    version = "1"
    artifacts = ("guardduty",)
    wanted = (frozenset({"type", "severity", "service", "resource", "accountId"}), frozenset({"detail-type", "detail"}))

    def sniff(self, head: bytes, name: str) -> float:
        if b'"detail-type"' in head[:8192] and b"GuardDuty Finding" not in head[:8192]:
            return 0.0
        return super().sniff(head, name)

    def fields(self, value: dict[str, Any]) -> dict[str, Any]:
        finding = value.get("detail") if isinstance(value.get("detail"), dict) else value
        action = _get(finding, "service", "action") or {}
        remote = None
        for kind in ("networkConnectionAction", "awsApiCallAction", "portProbeAction", "dnsRequestAction"):
            found = action.get(kind) if isinstance(action, dict) else None
            if isinstance(found, dict):
                remote = _get(found, "remoteIpDetails", "ipAddressV4")
                if remote is None and isinstance(found.get("portProbeDetails"), list) and found["portProbeDetails"]:
                    remote = _get(found["portProbeDetails"][0], "remoteIpDetails", "ipAddressV4")
                break
        return {**value, "cs_time": finding.get("updatedAt") or finding.get("createdAt"), "cs_type": finding.get("type"),
                "cs_severity": finding.get("severity"), "cs_title": finding.get("title"),
                "cs_resource": _get(finding, "resource", "resourceType"),
                "cs_instance": _get(finding, "resource", "instanceDetails", "instanceId"),
                "cs_user": _get(finding, "resource", "accessKeyDetails", "userName"),
                "cs_ip": address(remote), "cs_account": finding.get("accountId")}


# ---- Azure NSG flow logs -----------------------------------------------------------------------------------

class NsgFlowParser:
    """One record a flow tuple: ``time,src,dst,sport,dport,proto(T/U),direction(I/O),decision(A/D)`` and, in
    version 2, ``,state(B/C/E),packets out,bytes out,packets in,bytes in``."""
    name = "azure_nsg_flow"
    version = "1"
    artifacts = ("azure_nsg_flow",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        text = head[:8192]
        return 0.9 if b"NetworkSecurityGroupFlowEvent" in text or (b'"flowTuples"' in text and b'"records"' in text) else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    @staticmethod
    def _tuple(text: str, context: dict[str, Any]) -> dict[str, Any]:
        parts = text.split(",")
        names = ("ts", "src", "dst", "sport", "dport", "proto", "direction", "decision", "state", "packets_out", "bytes_out",
                 "packets_in", "bytes_in")
        cells = {n: (parts[i] if i < len(parts) and parts[i] != "" else None) for i, n in enumerate(names)}
        out = {**context, **cells, "kind": "flow", "tuple": text,
               "protocol": {"T": "tcp", "U": "udp"}.get(cells["proto"] or "", cells["proto"]),
               "outcome": {"A": "success", "D": "failure"}.get(cells["decision"] or ""),
               "inbound": {"I": "true", "O": "false"}.get(cells["direction"] or "")}
        return {k: v for k, v in out.items() if v is not None}

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            data = handle.read(FILE_MAX + 1)
        if len(data) > FILE_MAX:
            yield ParseIssue("export_too_large", "file:0", lost=1)
            return
        for ref, record in items(data):
            if not isinstance(record, dict):
                continue
            flows = _get(record, "properties", "flows") or []
            base = {"resource": record.get("resourceId"), "time": record.get("time"), "mac": None}
            for i, rule in enumerate(flows if isinstance(flows, list) else []):
                if not isinstance(rule, dict):
                    continue
                for j, group in enumerate(rule.get("flows") or []):
                    if not isinstance(group, dict):
                        continue
                    for k, text in enumerate(group.get("flowTuples") or []):
                        fields = self._tuple(str(text), {**base, "rule": rule.get("rule"), "mac": group.get("mac")})
                        yield RawRecord(f"{ref}/{i}.{j}.{k}", fields, orjson.dumps(fields))


# ---- AWS text logs --------------------------------------------------------------------------------------------

VPC_DEFAULT = ("version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol", "packets",
               "bytes", "start", "end", "action", "log-status")
PROTOCOLS = {"1": "icmp", "6": "tcp", "17": "udp", "58": "icmp6"}


class VpcFlowParser(LineParser):
    name = "vpc_flow"
    version = "1"
    artifacts = ("vpc_flow",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 3)
        if not lines:
            return 0.0
        if lines[0].startswith("version account-id interface-id") or ("srcaddr" in lines[0] and "dstaddr" in lines[0]):
            return 0.9
        parts = lines[0].split()
        return 0.85 if len(parts) == 14 and parts[0] in ("2", "3", "4", "5") and parts[12] in ("ACCEPT", "REJECT", "-") else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"header": None}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        parts = raw.decode("utf-8", "replace").split()
        return self._row(VPC_DEFAULT, parts) if len(parts) == len(VPC_DEFAULT) else None

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        parts = text.split()
        if state["header"] is None and ("srcaddr" in parts or "version" in parts):
            state["header"] = tuple(parts)
            return SKIP
        names = state["header"] or VPC_DEFAULT
        return self._row(names, parts) if len(parts) == len(names) else None

    @staticmethod
    def _row(names: tuple[str, ...], parts: list[str]) -> dict[str, Any]:
        row = {n.replace("-", "_"): (v if v != "-" else None) for n, v in zip(names, parts)}
        row["kind"] = "flow" if row.get("action") else "nodata"
        row["protocol_name"] = PROTOCOLS.get(row.get("protocol") or "", row.get("protocol"))
        row["outcome"] = {"ACCEPT": "success", "REJECT": "failure"}.get(row.get("action") or "")
        return {k: v for k, v in row.items() if v is not None}


_TOKENS = re.compile(r'"((?:[^"\\]|\\.)*)"|\[([^\]]*)\]|(\S+)')


def _tokens(text: str) -> list[str | None]:
    out: list[str | None] = []
    for m in _TOKENS.finditer(text):
        value = m[1] if m[1] is not None else m[2] if m[2] is not None else m[3]
        out.append(None if value in ("-", "") else value)
    return out


S3_NAMES = ("owner", "bucket", "time", "remote_ip", "requester", "request_id", "operation", "key", "request_uri", "status",
            "error_code", "bytes_sent", "object_size", "total_time", "turnaround_time", "referer", "user_agent", "version_id",
            "host_id", "signature_version", "cipher_suite", "auth_type", "host_header", "tls_version")
_S3_TIME = re.compile(r"(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{2})(\d{2})")
_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


def _clf_time(text: str | None) -> str | None:
    hit = _S3_TIME.fullmatch(text or "")
    if hit is None or hit[2] not in _MONTHS:
        return None
    return f"{hit[3]}-{_MONTHS[hit[2]]:02d}-{hit[1]}T{hit[4]}{hit[5]}:{hit[6]}"


class S3AccessParser(LineParser):
    name = "s3_access"
    version = "1"
    artifacts = ("s3_access",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 3)
        hits = sum(1 for line in lines if len(_tokens(line)) >= 18 and _S3_TIME.fullmatch(str(_tokens(line)[2]))
                   and re.fullmatch(r"(?:REST|WEBSITE|BATCH|S3)\.[A-Z_.]+", str(_tokens(line)[6])))
        return 0.9 if lines and hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        cells = _tokens(text)
        if len(cells) < 18:
            return None
        row = {n: v for n, v in zip(S3_NAMES, cells) if v is not None}
        row["ts"] = _clf_time(row.get("time"))
        row["kind"] = "request"
        row["cs_ip"] = address(row.get("remote_ip"))
        return {k: v for k, v in row.items() if v is not None}


ALB_NAMES = ("type", "time", "elb", "client", "target", "request_processing_time", "target_processing_time",
             "response_processing_time", "elb_status_code", "target_status_code", "received_bytes", "sent_bytes", "request",
             "user_agent", "ssl_cipher", "ssl_protocol", "target_group_arn", "trace_id", "domain_name", "chosen_cert_arn",
             "matched_rule_priority", "request_creation_time", "actions_executed", "redirect_url", "error_reason")
CLB_NAMES = ("time", "elb", "client", "backend", "request_processing_time", "backend_processing_time",
             "response_processing_time", "elb_status_code", "backend_status_code", "received_bytes", "sent_bytes", "request",
             "user_agent", "ssl_cipher", "ssl_protocol")
_ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")


class ElbAccessParser(LineParser):
    name = "elb_access"
    version = "1"
    artifacts = ("elb_access",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 3)
        hits = 0
        for line in lines:
            cells = _tokens(line)
            if len(cells) >= 15 and ((cells[0] in ("http", "https", "h2", "grpcs", "ws", "wss") and _ISO_TIME.fullmatch(str(cells[1])))
                                     or _ISO_TIME.fullmatch(str(cells[0]))):
                hits += 1
        return 0.88 if lines and hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        cells = _tokens(text)
        names = ALB_NAMES if cells and not _ISO_TIME.fullmatch(str(cells[0])) else CLB_NAMES
        if len(cells) < len(CLB_NAMES):
            return None
        row = {n: v for n, v in zip(names, cells) if v is not None}
        client, _, port = str(row.get("client") or "").rpartition(":")
        row.update(kind="request", client_ip=address(client), client_port=port if port.isdigit() else None)
        request = str(row.get("request") or "").split()
        if len(request) >= 2:
            row.update(method=request[0], url=request[1])
        return {k: v for k, v in row.items() if v is not None}
