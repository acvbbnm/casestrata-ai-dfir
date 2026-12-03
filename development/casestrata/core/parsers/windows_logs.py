"""Text logs of a Windows host beyond the event logs (design spec 6.1.1, F11), each from its public
description (13.3):

    windows_firewall  pfirewall.log, the W3C-like log of Windows Defender Firewall (``#Fields: date time
                      action protocol src-ip dst-ip src-port dst-port ... path pid``). Its times are local
                      (``#Time Format: Local``), so they are given without a zone
    dhcp_server       DhcpSrvLog-<day>.log: after its legend, CSV rows ``ID,Date,Time,Description,IP Address,
                      Host Name,MAC Address,User Name,...`` (local time)
    dns_server        the DNS server's debug log: a packet a line, ``<date> <time> <AM|PM> <thread> PACKET
                      <context> <proto> <Snd|Rcv> <address> ... [flags] <type> <name>`` with the name written
                      as (length)label pairs (local time)
    mssql_errorlog    SQL Server's ERRORLOG: ``<date> <time> <source> <message>``; logons read from it
    dotnet_usage      CLR_v4.0\\UsageLogs\\<program>.log: the file exists because the program loaded the
                      .NET runtime; its lines are the assemblies (no times)
    exchange_tracking Exchange message tracking logs (``#Fields: date-time,client-ip,...``, CSV, UTC)
    anydesk           AnyDesk's ad.trace and ad_svc.trace (``<level> <date> <time> <process> <pid> <tid>
                      <module> - <message>``) and connection_trace.txt (``Incoming|Outgoing <date>, <time>
                      <how> <id> <id>``)
    teamviewer        TeamViewer's Connections_incoming.txt (tab-separated: id, name, start, end, user, type,
                      session id) and its log (``<date> <time> <pid> <tid> <rest>``)
    hosts_file        the hosts file of Windows and of Unix: an address and the names it is given
"""
from __future__ import annotations

import csv
import re
from typing import Any

from casestrata.core.parsers import ParseContext, path_of
from casestrata.core.parsers.cloud_more import address
from casestrata.core.parsers.lines import SKIP, LineParser, head_lines
from casestrata.core.parsers.windows_more import W3cParser


def _local(date: str, time: str) -> str:
    return f"{date}T{time}"


class FirewallLogParser(W3cParser):
    name = "windows_firewall"
    version = "1"
    artifacts = ("windows_firewall",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 6)
        return 0.9 if any("Microsoft Windows Firewall" in line for line in lines) and \
            any(line.startswith("#Fields:") for line in lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        fields = super().line(text, ctx, state)
        if isinstance(fields, dict):
            fields["kind"] = "firewall"
            if fields.get("date") and fields.get("time"):
                fields["timestamp"] = _local(fields["date"], fields["time"])     # local time: no zone
        return fields


_DHCP_HEADER = "ID,Date,Time,Description"


class DhcpServerLogParser(LineParser):
    name = "dhcp_server"
    version = "1"
    artifacts = ("dhcp_server",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower().startswith("dhcpsrvlog") and (_DHCP_HEADER.encode() in head or
                                                                  "ID,Date,Time".encode("utf-16-le") in head) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        if text.startswith(_DHCP_HEADER):
            state["columns"] = [c.strip() for c in text.split(",")]
            return SKIP
        columns = state.get("columns")
        if not columns:
            return {"kind": "legend", "text": text}
        values = [v.strip() for v in text.split(",")]
        row = dict(zip(columns, values))
        if not row.get("ID", "").isdigit():
            return None
        date = row.get("Date", "")
        hit = re.fullmatch(r"(\d{2})/(\d{2})/(\d{2,4})", date)
        year = hit[3] if hit and len(hit[3]) == 4 else (f"20{hit[3]}" if hit else None)
        return {k: v for k, v in {
            "kind": "lease", "event_id": row["ID"], "description": row.get("Description"),
            "ip": row.get("IP Address") or None, "host": row.get("Host Name") or None,
            "mac": row.get("MAC Address") or None, "user": row.get("User Name") or None,
            "time": f"{year}-{hit[1]}-{hit[2]}T{row.get('Time', '')}" if hit else None}.items() if v}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """None: what a line means depends on the lines before it (the legend and the column header), which
        renormalize does not have; the fields stored when the stream was read are kept."""
        return None


_DNS = re.compile(r"(?P<date>\d{1,2}/\d{1,2}/\d{4}) (?P<time>\d{1,2}:\d{2}:\d{2}) ?(?P<ampm>AM|PM)? +(?P<thread>[0-9A-F]+) "
                  r"PACKET +(?P<context>[0-9A-F]+) +(?P<proto>UDP|TCP) +(?P<dir>Snd|Rcv) +(?P<ip>[0-9A-Fa-f:.]+) +"
                  r"(?P<xid>[0-9a-f]+) +(?P<response>R)? *(?P<op>[QNU?]) +\[(?P<flags>[^\]]*)\] +(?P<type>\S+) +(?P<name>\S+)")


def _dns_name(text: str) -> str:
    return ".".join(re.findall(r"\(\d+\)([^()]+)", text)) or text


class DnsServerLogParser(LineParser):
    name = "dns_server"
    version = "1"
    artifacts = ("dns_server",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 30)
        return 0.9 if sum(1 for line in lines if _DNS.match(line)) >= 1 and \
            (name.lower().startswith("dns") or any("Message logging key" in line for line in lines)) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _DNS.match(text)
        if hit is None:
            return {"kind": "line", "text": text}
        month, day, year = hit["date"].split("/")
        hour, minute, second = hit["time"].split(":")
        hour = int(hour)
        if hit["ampm"] == "PM" and hour != 12:
            hour += 12
        elif hit["ampm"] == "AM" and hour == 12:
            hour = 0
        return {"kind": "query" if not hit["response"] else "response", "time":
                f"{year}-{int(month):02d}-{int(day):02d}T{hour:02d}:{minute}:{second}", "direction": hit["dir"],
                "ip": hit["ip"], "proto": hit["proto"], "type": hit["type"], "name": _dns_name(hit["name"]),
                "flags": hit["flags"].strip()}


_SQL = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+) (?P<source>\S+) +(?P<message>.*)")
_SQL_LOGIN = re.compile(r"Login (?P<result>succeeded|failed) for user '(?P<user>[^']*)'\.(?P<rest>.*?)(?:\[CLIENT: (?P<ip>[^\]]+)\])?\s*$")


class MssqlErrorlogParser(LineParser):
    name = "mssql_errorlog"
    version = "1"
    artifacts = ("mssql_errorlog",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 4)
        return 0.9 if name.upper().startswith("ERRORLOG") and lines and _SQL.match(lines[0]) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _SQL.match(text)
        if hit is None:
            return None
        fields: dict[str, Any] = {"kind": "line", "ts": hit["ts"].replace(" ", "T", 1), "source": hit["source"],
                                  "message": hit["message"]}
        login = _SQL_LOGIN.match(hit["message"])
        if login:
            fields.update(kind="login", outcome="success" if login["result"] == "succeeded" else "failure",
                          user=login["user"], ip=login["ip"], reason=login["rest"].strip(" .") or None)
        return {k: v for k, v in fields.items() if v is not None}


class DotnetUsageParser(LineParser):
    name = "dotnet_usage"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("dotnet_usage",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        return 0.9 if re.search(r"/clr_v[0-9.]+(?:_32)?/usagelogs/[^/]+\.log$", path) else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        program = ctx.name[:-4] if ctx.name.lower().endswith(".log") else ctx.name
        hit = re.search(r"/(?:users|home)/([^/]+)/", path_of(ctx.lineage))
        return {"program": program, "user": hit[1] if hit else None, "first": True}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        first, state["first"] = state["first"], False
        parts = [p.strip('"') for p in text.split(",")]
        return {k: v for k, v in {"kind": "program" if first else "assembly", "program": state["program"],
                                  "user": state["user"], "assembly": parts[1] if len(parts) > 1 else text}.items() if v}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """None: what a line means depends on the lines before it (the program's own line comes first, the assemblies it loaded after), which renormalize does not
        have; the fields stored when the stream was read are kept."""
        return None


class ExchangeTrackingParser(W3cParser):
    """Message tracking logs: ``#Fields: date-time,client-ip,client-hostname,server-ip,...`` then CSV rows."""
    name = "exchange_tracking"
    version = "1"
    artifacts = ("exchange_tracking",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 6)
        return 0.9 if any(line.startswith("#Software: Microsoft Exchange") for line in lines) and \
            any(line.startswith("#Fields: date-time") for line in lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        if text.startswith("#"):
            if text.startswith("#Fields:"):
                state["fields"] = [c.strip() for c in text[len("#Fields:"):].split(",")]
            return SKIP
        names = state.get("fields")
        if not names:
            return None
        values = next(csv.reader([text]))
        if len(values) != len(names):
            return None
        row = {n: v or None for n, v in zip(names, values)}
        row["kind"] = "message"
        return row


_ANYDESK = re.compile(r"\s*(?P<level>info|warning|error|debug)\s+(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+(?P<proc>\S+)"
                      r"\s+(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?:\S+\s+)?(?P<module>\S+)\s+-\s+(?P<message>.*)")
_ANYDESK_CONN = re.compile(r"(?P<dir>Incoming|Outgoing)\s+(?P<date>\d{4}-\d{2}-\d{2}), (?P<time>\d{2}:\d{2})\s+(?P<how>\S+)\s+"
                           r"(?P<a>\d+)\s+(?P<b>\d+)")
_ANYDESK_IP = re.compile(r"(?:Logged in from|Accepting from|Remote address:?)\s+(?P<ip>[0-9A-Fa-f:.]+)")


class AnyDeskParser(LineParser):
    name = "anydesk"
    version = "1"
    artifacts = ("anydesk",)

    def sniff(self, head: bytes, name: str) -> float:
        low = name.lower()
        return 0.9 if low in ("ad.trace", "ad_svc.trace", "connection_trace.txt") else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        conn = _ANYDESK_CONN.match(text)
        if conn:
            return {"kind": "connection", "direction": conn["dir"].lower(), "ts": f"{conn['date']}T{conn['time']}:00",
                    "how": conn["how"], "remote_id": conn["a"], "local_id": conn["b"]}
        hit = _ANYDESK.match(text)
        if hit is None:
            return None
        fields = {"kind": "trace", "ts": hit["ts"].replace(" ", "T", 1), "level": hit["level"], "module": hit["module"],
                  "pid": hit["pid"], "message": hit["message"]}
        ip = _ANYDESK_IP.search(hit["message"])
        if ip:
            fields.update(kind="remote_address", ip=address(ip["ip"]) or ip["ip"])
        return fields


_TV_LOG = re.compile(r"(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<rest>.*)")
_TV_TIME = re.compile(r"(\d{2})-(\d{2})-(\d{4}) (\d{2}:\d{2}:\d{2})")


class TeamViewerParser(LineParser):
    name = "teamviewer"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("teamviewer",)

    def sniff(self, head: bytes, name: str) -> float:
        low = name.lower()
        return 0.9 if low.startswith("connections") and low.endswith(".txt") or \
            re.fullmatch(r"teamviewer\d*_logfile(?:_old)?\.log", low) else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"connections": ctx.name.lower().startswith("connections")}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        if state["connections"]:
            parts = text.split("\t")
            if len(parts) < 5:
                return None

            def when(value: str) -> str | None:
                hit = _TV_TIME.fullmatch(value.strip())
                return f"{hit[3]}-{hit[2]}-{hit[1]}T{hit[4]}" if hit else None
            return {k: v for k, v in {"kind": "connection", "remote_id": parts[0], "remote_name": parts[1] or None,
                                      "start": when(parts[2]), "end": when(parts[3]), "user": parts[4] or None,
                                      "type": parts[5] if len(parts) > 5 else None,
                                      "session": parts[6] if len(parts) > 6 else None}.items() if v}
        hit = _TV_LOG.match(text)
        if hit is None:
            return None
        return {"kind": "log", "ts": hit["ts"].replace("/", "-").replace(" ", "T", 1), "pid": hit["pid"], "message": hit["rest"]}


class HostsFileParser(LineParser):
    name = "hosts_file"
    version = "1"
    artifacts = ("hosts_file",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        return 0.9 if path.endswith(("/windows/system32/drivers/etc/hosts", "/etc/hosts")) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        body = text.split("#", 1)[0].strip()
        if not body:
            return {"kind": "comment", "text": text}
        parts = body.split()
        if len(parts) < 2:
            return None
        return {"kind": "entry", "ip": parts[0], "name": parts[1], "aliases": " ".join(parts[2:]) or None}
