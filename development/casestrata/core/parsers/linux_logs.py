"""Server logs of Linux hosts (design spec 6.1.1, F12), each from its public description (13.3):

    db_server_log   MySQL and MariaDB error and general query logs, PostgreSQL's server log with its
                    default ``log_line_prefix`` (``%m [%p] ``, optionally ``%q%u@%d ``): logins that
                    succeeded or failed (who, from where), connections and statements
    web_error       nginx's error log (``YYYY/MM/DD HH:MM:SS [level] pid#tid: *cid message, client: ...,
                    request: "..."``) and Apache's (``[Day Mon DD HH:MM:SS[.us] YYYY] [module:level]
                    [pid N] [client ip:port] message``). Both write the server's local time
    cri_log         container logs a container runtime writes for Kubernetes (``/var/log/pods``,
                    ``/var/log/containers``): ``<RFC 3339 time> <stdout|stderr> <F|P> <message>``
    k8s_audit       the Kubernetes API server's audit log (audit.k8s.io/v1 ``Event`` objects, one a line)

What a line shows is put next to it; what it does not show (whether a MySQL ``Connect`` was let in) is
not guessed.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

import orjson

from casestrata.core.parsers import ParseContext, path_of
from casestrata.core.parsers.lines import LineParser, head_lines

_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                       "Dec"), 1)}


def _ip(text: str | None) -> str | None:
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        return None


def _zone(ts: str, zone: str | None) -> tuple[str, str | None]:
    """A time and the zone written after it: UTC and GMT and numeric offsets go into the time; a zone
    name (KST, CET) cannot be read without the host's rules and is kept apart, the time left local."""
    if not zone:
        return ts, None
    if zone in ("UTC", "GMT", "Z"):
        return ts + "Z", None
    hit = re.fullmatch(r"([+-])(\d{2}):?(\d{2})?", zone)
    if hit:
        return f"{ts}{hit[1]}{hit[2]}:{hit[3] or '00'}", None
    return ts, zone


# ---- MySQL, MariaDB, PostgreSQL --------------------------------------------------------------------------

_MYSQL = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?P<z>Z|[+-]\d{2}:\d{2})?\s+"
                    r"(?P<thread>\d+)(?:\s+\[(?P<level>[A-Za-z]+)\])?(?:\s+\[(?P<code>MY-\d+)\])?"
                    r"(?:\s+\[(?P<subsystem>[A-Za-z]+)\])?\s+(?P<message>.*)")
_MYSQL_OLD = re.compile(r"(?P<ts>\d{6}\s+\d{1,2}:\d{2}:\d{2})\s+(?:(?P<thread>\d+)\s+)?(?:\[(?P<level>[A-Za-z]+)\]\s+)?"
                        r"(?P<message>.*)")
_MYSQL_GENERAL = re.compile(r"(?P<command>Connect|Query|Quit|Init DB|Execute|Prepare|Field List)\t(?P<argument>.*)")
_MYSQL_DENIED = re.compile(r"Access denied for user '(?P<user>[^']*)'@'(?P<host>[^']*)'(?: \(using password: (?P<pw>\w+)\))?")
_MYSQL_CONNECT = re.compile(r"(?P<user>[^@\s]*)@(?P<host>\S+)(?: as \S+)? on\s*(?P<db>\S*)(?: using (?P<how>.*))?")
_PG = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)(?: (?P<z>[A-Za-z]{2,5}|[+-]\d{2}(?::?\d{2})?))?"
                 r" \[(?P<pid>\d+)\](?:-\d+)? (?:(?P<user>[^@\s]*)@(?P<db>\S*) )?(?P<level>[A-Z]+):\s+(?P<message>.*)")
_PG_AUTHORIZED = re.compile(r"connection authorized: user=(?P<user>\S+)(?: database=(?P<db>\S+))?")
_PG_FAILED = re.compile(r'password authentication failed for user "(?P<user>[^"]*)"')
_PG_HBA = re.compile(r'no pg_hba\.conf entry for host "(?P<host>[^"]*)", user "(?P<user>[^"]*)", database "(?P<db>[^"]*)"')
_PG_RECEIVED = re.compile(r"connection received: host=(?P<host>\S+)(?: port=(?P<port>\d+))?")
_PG_STATEMENT = re.compile(r"(?:statement|execute [^:]*): (?P<statement>.*)", re.S)


def _db_program(path: str) -> str | None:
    if "postgres" in path or "/pg_log/" in path:
        return "postgresql"
    if "mysql" in path or "mariadb" in path or path.endswith((".err", "/mysqld.log")):
        return "mysql"
    return None


class DbServerLogParser(LineParser):
    name = "db_server_log"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("db_server_log",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        program = _db_program(path)
        if program is None or ("/var/log/" not in path and "/var/lib/" not in path):
            return 0.0
        lines = head_lines(head)
        pattern = _PG if program == "postgresql" else None
        hits = sum(1 for line in lines if (pattern.match(line) if pattern else (_MYSQL.match(line) or
                                                                                    _MYSQL_OLD.match(line))))
        return 0.9 if lines and hits * 2 >= len(lines) else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"program": _db_program(path_of(ctx.lineage)) or "mysql"}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        if state["program"] == "postgresql":
            return self._postgres(text)
        return self._mysql(text)

    @staticmethod
    def _mysql(text: str) -> dict[str, Any] | None:
        hit = _MYSQL.match(text)
        old = None if hit else _MYSQL_OLD.match(text)
        if hit is None and old is None:
            return None
        if hit:
            ts, zone = _zone(hit["ts"].replace(" ", "T", 1), hit["z"])
            fields: dict[str, Any] = {"kind": "line", "program": "mysql", "ts": ts, "zone": zone,
                                      "thread": int(hit["thread"]), "level": hit["level"], "code": hit["code"],
                                      "message": hit["message"]}
        else:                                       # MySQL 5.6 and older: YYMMDD H:MM:SS, local time
            day, clock = old["ts"].split()
            fields = {"kind": "line", "program": "mysql", "ts": f"20{day[:2]}-{day[2:4]}-{day[4:6]}T{int(clock[:-6]):02d}"
                      f"{clock[-6:]}", "thread": int(old["thread"]) if old["thread"] else None, "level": old["level"],
                      "message": old["message"]}
        message = fields["message"]
        general = _MYSQL_GENERAL.match(message)
        if general:
            argument = general["argument"]
            if general["command"] == "Connect":
                connect = _MYSQL_CONNECT.match(argument)
                if connect:
                    fields.update(kind="connect", user=connect["user"] or None, src_ip=_ip(connect["host"]),
                                  host=None if _ip(connect["host"]) else connect["host"], database=connect["db"] or None)
            elif general["command"] in ("Query", "Execute"):
                fields.update(kind="query", statement=argument)
        denied = _MYSQL_DENIED.search(message)
        if denied:
            fields.update(kind="login", outcome="failure", user=denied["user"], src_ip=_ip(denied["host"]),
                          host=None if _ip(denied["host"]) else denied["host"], password_used=denied["pw"])
        return {k: v for k, v in fields.items() if v is not None}

    @staticmethod
    def _postgres(text: str) -> dict[str, Any] | None:
        hit = _PG.match(text)
        if hit is None:
            return None
        ts, zone = _zone(hit["ts"].replace(" ", "T", 1), hit["z"])
        fields: dict[str, Any] = {"kind": "line", "program": "postgresql", "ts": ts, "zone": zone,
                                  "pid": int(hit["pid"]), "user": hit["user"] or None, "database": hit["db"] or None,
                                  "level": hit["level"], "message": hit["message"]}
        message = hit["message"]
        for pattern, kind, outcome in ((_PG_AUTHORIZED, "login", "success"), (_PG_FAILED, "login", "failure"),
                                       (_PG_HBA, "login", "failure")):
            found = pattern.search(message)
            if found:
                fields.update(kind=kind, outcome=outcome, user=found["user"])
                if "db" in pattern.groupindex and found["db"]:
                    fields["database"] = found["db"]
                if "host" in pattern.groupindex:
                    fields.update(src_ip=_ip(found["host"]), host=None if _ip(found["host"]) else found["host"])
                break
        else:
            received = _PG_RECEIVED.search(message)
            statement = _PG_STATEMENT.match(message)
            if received:
                fields.update(kind="connect", src_ip=_ip(received["host"]),
                              host=None if _ip(received["host"]) else received["host"],
                              src_port=int(received["port"]) if received["port"] else None)
            elif statement and hit["level"] == "LOG":
                fields.update(kind="query", statement=statement["statement"])
        return {k: v for k, v in fields.items() if v is not None}


# ---- web server error logs -------------------------------------------------------------------------------

_NGINX = re.compile(r"(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] (?P<pid>\d+)#(?P<tid>\d+): "
                    r"(?:\*(?P<cid>\d+) )?(?P<message>.*)")
_NGINX_PART = re.compile(r', (?P<key>client|server|request|upstream|host|referrer): (?:"(?P<quoted>[^"]*)"|(?P<bare>[^,]*))')
_APACHE = re.compile(r"\[(?:\w{3} )?(?P<mon>\w{3}) (?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2})(?P<frac>\.\d+)? "
                     r"(?P<year>\d{4})\] \[(?:(?P<module>[^:\]]+):)?(?P<level>[^\]]+)\]"
                     r"(?: \[pid (?P<pid>\d+)(?::tid \d+)?\])?(?: \(\d+\)[^\[]*?)?(?: \[client (?P<client>[^\]]+)\])? "
                     r"(?P<message>.*)")


def _client(text: str | None) -> tuple[str | None, int | None]:
    if not text:
        return None, None
    text = text.strip()
    hit = re.fullmatch(r"\[?([0-9A-Fa-f:.]+?)\]?(?::(\d+))?", text)
    if hit and _ip(hit[1]):
        return _ip(hit[1]), int(hit[2]) if hit[2] else None
    return _ip(text), None


class WebErrorParser(LineParser):
    name = "web_error"
    version = "1"
    artifacts = ("web_error",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        if not lines or "error" not in name.lower():
            return 0.0
        hits = sum(1 for line in lines if _NGINX.match(line) or _APACHE.match(line))
        return 0.85 if hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _NGINX.match(text)
        if hit:
            parts = {m["key"]: (m["quoted"] if m["quoted"] is not None else m["bare"]).strip()
                     for m in _NGINX_PART.finditer(hit["message"])}
            message = _NGINX_PART.split(hit["message"], maxsplit=1)[0] if parts else hit["message"]
            ip, port = _client(parts.get("client"))
            request = parts.get("request")
            fields: dict[str, Any] = {"kind": "client_error" if ip else "server", "server_program": "nginx",
                                      "ts": hit["ts"].replace("/", "-").replace(" ", "T", 1), "level": hit["level"],
                                      "pid": int(hit["pid"]), "message": message, "src_ip": ip, "src_port": port,
                                      "request": request, "host": parts.get("host"), "referrer": parts.get("referrer")}
        else:
            hit = _APACHE.match(text)
            if hit is None or hit["mon"] not in _MONTHS:
                return None
            ip, port = _client(hit["client"])
            fields = {"kind": "client_error" if ip else "server", "server_program": "apache",
                      "ts": f"{hit['year']}-{_MONTHS[hit['mon']]:02d}-{int(hit['day']):02d}T{hit['clock']}{hit['frac'] or ''}",
                      "level": hit["level"], "module": hit["module"], "pid": int(hit["pid"]) if hit["pid"] else None,
                      "message": hit["message"], "src_ip": ip, "src_port": port}
        request = fields.get("request")
        if request:
            words = request.split()
            if len(words) >= 2:
                fields.update(method=words[0], url=words[1])
        return {k: v for k, v in fields.items() if v is not None}


# ---- container runtime logs -----------------------------------------------------------------------------

_CRI = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})) (?P<stream>stdout|stderr) "
                  r"(?P<tag>[FP]) ?(?P<message>.*)")
_PODS = re.compile(r"/var/log/pods/(?P<ns>[^_/]+)_(?P<pod>[^_/]+)_[^/]+/(?P<container>[^/]+)/")
_CONTAINERS = re.compile(r"/var/log/containers/(?P<pod>[^_/]+)_(?P<ns>[^_/]+)_(?P<container>.+)-(?P<id>[0-9a-f]{64})\.log")


class CriLogParser(LineParser):
    name = "cri_log"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("container_log",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        if "/var/log/pods/" not in path and "/var/log/containers/" not in path:
            return 0.0
        lines = head_lines(head)
        return 0.9 if lines and all(_CRI.match(line) for line in lines) else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        path = path_of(ctx.lineage)
        hit = _PODS.search(path) or _CONTAINERS.search(path)
        if hit is None:
            return {}
        out = {"namespace": hit["ns"], "pod": hit["pod"], "container": hit["container"]}
        if "id" in hit.groupdict() and hit["id"]:
            out["container_id"] = hit["id"]
        return out

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _CRI.match(text)
        if hit is None:
            return None
        return {"kind": "output", "time": hit["ts"], "stream": hit["stream"], "partial": hit["tag"] == "P",
                "log": hit["message"], **state}


# ---- Kubernetes audit log -------------------------------------------------------------------------------

_K8S_CHANGE = frozenset({"create", "update", "patch", "delete", "deletecollection"})
_K8S_EXEC = frozenset({"exec", "attach", "portforward"})


class K8sAuditParser(LineParser):
    name = "k8s_audit"
    version = "1"
    artifacts = ("k8s_audit",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 2)
        return 0.9 if lines and all('"audit.k8s.io/' in line and line.lstrip().startswith("{") for line in lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        try:
            event = orjson.loads(text)
        except orjson.JSONDecodeError:
            return None
        if not isinstance(event, dict) or event.get("kind") != "Event":
            return None
        ref = event.get("objectRef") if isinstance(event.get("objectRef"), dict) else {}
        user = event.get("user") if isinstance(event.get("user"), dict) else {}
        status = event.get("responseStatus") if isinstance(event.get("responseStatus"), dict) else {}
        ips = event.get("sourceIPs") if isinstance(event.get("sourceIPs"), list) else []
        verb, stage = str(event.get("verb") or ""), event.get("stage")
        kind = "stage"
        if stage in ("ResponseComplete", "Panic"):
            if ref.get("subresource") in _K8S_EXEC and verb in ("create", "get"):
                kind = "exec"
            elif verb in _K8S_CHANGE:
                kind = "change"
            else:
                kind = "read"
        fields = {"kind": kind, "audit_id": event.get("auditID"), "stage": stage, "verb": verb or None,
                  "user": user.get("username"), "groups": ",".join(user.get("groups") or []) or None,
                  "source_ip": _ip(str(ips[0])) if ips else None, "user_agent": event.get("userAgent"),
                  "resource": ref.get("resource"), "subresource": ref.get("subresource"),
                  "namespace": ref.get("namespace"), "name": ref.get("name"), "uri": event.get("requestURI"),
                  "code": status.get("code"), "received": event.get("requestReceivedTimestamp"),
                  "completed": event.get("stageTimestamp")}
        return {k: v for k, v in fields.items() if v is not None}
