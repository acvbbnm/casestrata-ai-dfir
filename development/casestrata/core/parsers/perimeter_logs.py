"""Logs of perimeter devices and proxies (design spec 6.1.1, F15), each from the vendor's public log reference
(13.3). They come as syslog lines, so a line may start with a syslog header; what follows is read.

    fortigate   FortiOS log messages: ``key=value`` pairs (date, time, devname, type, subtype, srcip, dstip,
                srcport, dstport, action, user, remip, msg)
    panos       PAN-OS syslog (CSV): TRAFFIC, THREAT, GLOBALPROTECT and SYSTEM logs by their documented field
                order
    cisco_asa   Cisco ASA syslog messages (``%ASA-<severity>-<id>: <text>``): connections built and denied,
                AAA and management logins, VPN sessions, commands run
    checkpoint  Check Point Log Exporter syslog (``key="value"`` pairs inside ``[...]`` or ``|``-separated)
    squid       Squid's native access.log (time.ms, elapsed, client, code/status, bytes, method, URL, user,
                hierarchy/peer, type)
    nfdump_csv  NetFlow and IPFIX flows as ``nfdump -o csv`` writes them (ts, te, sa, da, sp, dp, pr, ...)

A value written in the log is kept as written; only addresses, ports and outcomes are made uniform.
"""
from __future__ import annotations

import csv
import re
from typing import Any

from casestrata.core.parsers import ParseContext
from casestrata.core.parsers.cloud_more import address
from casestrata.core.parsers.csvfile import CsvReading, header_of
from casestrata.core.parsers.lines import LineParser, head_lines

_PAIR = re.compile(r'([A-Za-z_][\w.\-]*)=(?:"((?:[^"\\]|\\.)*)"|(\S*))')
_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
_SYSLOG_HEAD = re.compile(r"^(?:<\d{1,3}>)?(?:\d+ )?(?:[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+) \S+ (?:\S+?:\s)?")


def _pairs(text: str) -> dict[str, str]:
    return {m[1]: (m[2] if m[2] is not None else m[3]) for m in _PAIR.finditer(text)}


def _outcome(action: str | None) -> str | None:
    action = (action or "").lower()
    if action in ("accept", "allow", "allowed", "pass", "permit", "permitted", "success", "succeeded", "login", "tunnel-up",
                  "ssl-login-success", "close", "server-rst", "client-rst", "timeout"):
        return "success"
    if action in ("deny", "denied", "drop", "dropped", "block", "blocked", "reject", "rejected", "failure", "failed",
                  "ssl-login-fail", "reset-both", "reset-client", "reset-server"):
        return "failure"
    return None


# ---- FortiGate ------------------------------------------------------------------------------------------

class FortiGateParser(LineParser):
    name = "fortigate"
    version = "2"   # 2: the outcome is the status where a line has both (a failed login was read as one that succeeded)
    artifacts = ("fortigate",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        hits = sum(1 for line in lines if "devname=" in line and "logid=" in line and "type=" in line)
        return 0.9 if lines and hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        pairs = _pairs(text[text.find("date="):] if "date=" in text else text)
        if "logid" not in pairs:
            return None
        kind = "event"
        kind_of = (pairs.get("type"), pairs.get("subtype"))
        if kind_of[0] == "traffic":
            kind = "traffic"
        elif kind_of == ("event", "vpn") or (pairs.get("action") or "").startswith(("ssl-login", "tunnel-")):
            kind = "vpn"
        elif kind_of in (("event", "user"), ("event", "system")) and pairs.get("user") and \
                re.search(r"log(?:in|on)|auth", (pairs.get("action") or "") + " " + (pairs.get("logdesc") or ""), re.I):
            kind = "login"
        elif kind_of[0] in ("utm", "virus", "ips", "attack", "webfilter", "anomaly"):
            kind = "threat"
        when = f"{pairs['date']}T{pairs['time']}" if pairs.get("date") and pairs.get("time") else None
        out = {**pairs, "kind": kind, "ts": when, "cs_src": address(pairs.get("srcip") or pairs.get("remip")),
               "cs_dst": address(pairs.get("dstip") or pairs.get("locip")),
               # status says how it ended where a log has both (action="login" status="failed" is a
               # login that failed); the action speaks only where the status says nothing of the outcome
               "cs_outcome": _outcome(pairs.get("status")) or _outcome(pairs.get("action"))}
        return {k: v for k, v in out.items() if v not in (None, "")}


# ---- Palo Alto Networks PAN-OS ---------------------------------------------------------------------------

PAN_COMMON = ("future_use1", "receive_time", "serial", "type", "subtype", "future_use2", "generated_time")
PAN_TRAFFIC = PAN_COMMON + ("src", "dst", "natsrc", "natdst", "rule", "srcuser", "dstuser", "app", "vsys", "from", "to",
                            "inbound_if", "outbound_if", "log_action", "future_use3", "sessionid", "repeatcnt", "sport",
                            "dport", "natsport", "natdport", "flags", "proto", "action")
PAN_THREAT = PAN_TRAFFIC + ("misc", "threatid", "category", "severity", "direction")
PAN_GP = PAN_COMMON + ("vsys", "eventid", "stage", "auth_method", "tunnel_type", "srcuser", "srcregion", "machinename",
                       "public_ip", "public_ipv6", "private_ip", "private_ipv6", "hostid", "serialnumber", "client_ver",
                       "client_os", "client_os_ver", "repeatcnt", "reason", "error", "opaque", "status", "location",
                       "login_duration", "connect_method", "error_code", "portal")
PAN_SYSTEM = PAN_COMMON + ("vsys", "eventid", "object", "future_use3", "future_use4", "module", "severity", "opaque")
PAN_TYPES = {"TRAFFIC": PAN_TRAFFIC, "THREAT": PAN_THREAT, "GLOBALPROTECT": PAN_GP, "SYSTEM": PAN_SYSTEM}


class PanOsParser(LineParser):
    name = "panos"
    version = "1"
    artifacts = ("panos",)

    @staticmethod
    def _cells(text: str) -> list[str] | None:
        body = _SYSLOG_HEAD.sub("", text, count=1)
        try:
            cells = next(csv.reader([body]))
        except (csv.Error, StopIteration):
            return None
        return cells if len(cells) > 7 and cells[3] in PAN_TYPES and re.fullmatch(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}",
                                                                                   cells[1] or "") else None

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        hits = sum(1 for line in lines if self._cells(line))
        return 0.9 if lines and hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        cells = self._cells(text)
        if cells is None:
            return None
        names = PAN_TYPES[cells[3]]
        row = {n: v for n, v in zip(names, cells) if v not in ("", None) and not n.startswith("future_use")}
        row["kind"] = cells[3].lower()
        if cells[3] == "GLOBALPROTECT":
            row["kind"] = "globalprotect"
        when = row.get("generated_time") or row.get("receive_time")
        row["ts"] = when.replace("/", "-").replace(" ", "T") if when else None
        row["cs_src"] = address(row.get("src") or row.get("public_ip"))
        row["cs_dst"] = address(row.get("dst"))
        row["cs_outcome"] = _outcome(row.get("action") or row.get("status"))
        return {k: v for k, v in row.items() if v is not None}


# ---- Cisco ASA ------------------------------------------------------------------------------------------------

_ASA = re.compile(r"%(?:ASA|FTD)-(?P<sev>\d)-(?P<id>\d{6}): (?P<text>.*)")
_ASA_CONN = re.compile(r"(?P<what>Built|Teardown) (?P<dir>inbound|outbound)? ?(?P<proto>\w+) connection \d+ for "
                       r"(?P<sif>[^:]+):(?P<sip>[0-9A-Fa-f:.]+)/(?P<sport>\d+).*? to (?P<dif>[^:]+):(?P<dip>[0-9A-Fa-f:.]+)/(?P<dport>\d+)")
_ASA_DENY = re.compile(r"Deny (?P<proto>\w+) src (?P<sif>[^:]+):(?P<sip>[0-9A-Fa-f:.]+)/(?P<sport>\d+) dst "
                       r"(?P<dif>[^:]+):(?P<dip>[0-9A-Fa-f:.]+)/(?P<dport>\d+)")
_ASA_DENY_INBOUND = re.compile(r"Deny inbound (?P<proto>\w+) from (?P<sip>[0-9A-Fa-f:.]+)/(?P<sport>\d+) to "
                               r"(?P<dip>[0-9A-Fa-f:.]+)/(?P<dport>\d+)")
_ASA_USER = re.compile(r"(?:user = |Uname: |User <|User '|user '|user \")(?P<user>[^\s:>'\",]+)")
_ASA_IP = re.compile(r"(?:IP <|user IP = |IP address: |from )(?P<ip>[0-9A-Fa-f:.]+)")
ASA_KINDS = {"302013": "connection", "302015": "connection", "302014": "connection_end", "302016": "connection_end",
             "106001": "denied", "106006": "denied", "106007": "denied", "106014": "denied", "106015": "denied",
             "106021": "denied", "106023": "denied", "106100": "denied",
             "113004": "aaa", "113005": "aaa", "113012": "aaa", "113015": "aaa", "611101": "aaa", "611102": "aaa",
             "605004": "management_login", "605005": "management_login",
             "722051": "vpn", "716001": "vpn", "716002": "vpn", "722022": "vpn", "722023": "vpn", "113039": "vpn",
             "111008": "command", "111009": "command", "111010": "command"}
ASA_FAILED = frozenset({"113005", "113015", "611102", "605004"})


class CiscoAsaParser(LineParser):
    name = "cisco_asa"
    version = "1"
    artifacts = ("cisco_asa",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        hits = sum(1 for line in lines if _ASA.search(line))
        return 0.9 if lines and hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _ASA.search(text)
        if hit is None:
            return None
        message, code = hit["text"], hit["id"]
        head = text[:hit.start()]
        stamp = re.match(r"(?:<\d+>)?(?P<mon>[A-Z][a-z]{2}) (?P<day>[ \d]\d)(?: (?P<year>\d{4}))? (?P<clock>\d{2}:\d{2}:\d{2})", head)
        fields: dict[str, Any] = {"kind": ASA_KINDS.get(code, "message"), "code": code, "severity": hit["sev"],
                                  "message": message}
        if stamp and stamp["year"] and stamp["mon"] in _MONTHS:       # "logging timestamp" with the year
            fields["ts"] = f"{stamp['year']}-{_MONTHS[stamp['mon']]:02d}-{int(stamp['day']):02d}T{stamp['clock']}"
        elif stamp:                                                    # a BSD syslog time: no year
            fields["ts_bsd"] = f"{stamp['mon']} {stamp['day']} {stamp['clock']}"
        found = _ASA_CONN.search(message) or _ASA_DENY.search(message) or _ASA_DENY_INBOUND.search(message)
        if found:
            groups = found.groupdict()
            fields.update(protocol=groups.get("proto"), cs_src=address(groups["sip"]), src_port=groups["sport"],
                          cs_dst=address(groups["dip"]), dst_port=groups["dport"], src_if=groups.get("sif"),
                          dst_if=groups.get("dif"), direction=groups.get("dir"))
        user = _ASA_USER.search(message)
        ip = _ASA_IP.search(message)
        if user:
            fields["user"] = user["user"]
        if ip and not found:
            fields["cs_src"] = address(ip["ip"])
        if code in ("111008", "111009", "111010"):
            command = re.search(r"executed (?:the )?'([^']*)'", message)
            fields["command"] = command[1] if command else None
        fields["cs_outcome"] = "failure" if code in ASA_FAILED or fields["kind"] == "denied" else \
            "success" if fields["kind"] in ("aaa", "management_login", "vpn", "connection") else None
        return {k: v for k, v in fields.items() if v is not None}


# ---- Check Point --------------------------------------------------------------------------------------------

class CheckPointParser(LineParser):
    name = "checkpoint"
    version = "1"
    artifacts = ("checkpoint",)

    @staticmethod
    def _fields(text: str) -> dict[str, str] | None:
        body = text[text.find("[Fields@"):] if "[Fields@" in text else text
        if "|" in body and "=" in body and "[Fields@" not in body:
            pairs = dict(p.split("=", 1) for p in body.split("|") if "=" in p)
        else:
            pairs = _pairs(body)
        return pairs if ("product" in pairs or "Product" in pairs) and ("action" in pairs or "src" in pairs) else None

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        hits = sum(1 for line in lines if self._fields(line) and ("Check Point" in line or "VPN-1" in line or "Fields@" in line
                                                                  or "product=" in line))
        return 0.88 if lines and hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        pairs = self._fields(text)
        if pairs is None:
            return None
        pairs = {k.strip().lower(): v.strip() for k, v in pairs.items()}
        action = pairs.get("action", "")
        out = {**pairs, "kind": "traffic" if action.lower() in ("accept", "drop", "reject", "block", "allow") else "event",
               "cs_src": address(pairs.get("src")), "cs_dst": address(pairs.get("dst")), "cs_outcome": _outcome(action),
               "cs_time": pairs.get("time")}
        if "login" in action.lower() or "log in" in action.lower():
            out["kind"] = "login"
        return {k: v for k, v in out.items() if v not in (None, "")}


# ---- Squid ---------------------------------------------------------------------------------------------------

_SQUID = re.compile(r"(?P<ts>\d{9,10}\.\d{3})\s+(?P<elapsed>-?\d+)\s+(?P<client>\S+)\s+(?P<code>[A-Z_]+)/(?P<status>\d{3})\s+"
                    r"(?P<bytes>\d+)\s+(?P<method>[A-Z]+)\s+(?P<url>\S+)\s+(?P<user>\S+)\s+(?P<hier>[A-Z_]+)/(?P<peer>\S+)"
                    r"\s+(?P<type>\S+)")


class SquidParser(LineParser):
    name = "squid"
    version = "1"
    artifacts = ("squid",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        hits = sum(1 for line in lines if _SQUID.match(line))
        return 0.9 if lines and hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _SQUID.match(text)
        if hit is None:
            return None
        row = {k: (v if v != "-" else None) for k, v in hit.groupdict().items()}
        host = re.match(r"(?:[a-z]+://)?([^/:]+)", row["url"] or "")
        row.update(kind="request", cs_src=address(row["client"]), cs_dst=address(row["peer"]),
                   domain=host[1] if host and row["method"] != "CONNECT" else (row["url"] or "").split(":", 1)[0])
        return {k: v for k, v in row.items() if v is not None}


# ---- nfdump CSV ------------------------------------------------------------------------------------------------

class NfdumpCsvParser(CsvReading):
    name = "nfdump_csv"
    version = "1"
    artifacts = ("netflow",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        found = header_of(head)
        return 0.9 if found and {"ts", "te", "sa", "da", "sp", "dp", "pr"} <= set(found[0]) else 0.0

    def row(self, fields: dict[str, Any], ctx: ParseContext) -> dict[str, Any]:
        if not fields.get("sa"):
            return {**fields, "kind": "summary"}      # nfdump's summary lines at the end
        return {**fields, "kind": "flow", "cs_src": address(fields.get("sa")), "cs_dst": address(fields.get("da")),
                "protocol": str(fields.get("pr") or "").lower() or None}
