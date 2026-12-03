"""Linux logs, in pure Python (docs/spec/05_DESIGN_SPEC.md 6.1): syslog files (auth.log, secure,
syslog, messages ...), the audit log (audit.log) and the systemd journal as ``journalctl -o json``
writes it. Lines are records as ``lines.py`` says.

syslog (artifact ``syslog``). A line is ``<time> <host> <program>[<pid>]: <message>`` with the time
written either the BSD way (``Nov 21 09:00:01``, no year and no zone) or as ISO 8601 (rsyslog's
high-precision format). Fields: ``ts``, ``host``, ``program``, ``pid``, ``message``, ``log`` (the
file's name without its rotation), and ``event`` with what ``classify`` makes of the message.
A message that is the XML of a Sysmon for Linux event is read into ``Event`` (the EVTX parser's
shape) and its ``event`` is ``sysmon_<EventID>``.

auditd (artifact ``auditd``). A line is ``[node=<host> ]type=<TYPE> msg=audit(<epoch>:<serial>):
key=value ...``. Fields: ``node``, ``type``, ``ts`` (the epoch as written), ``serial``, ``event``
(``<ts>:<serial>``, which the lines of one audit event share) and the key=value pairs under ``data``
(quotes taken off; a value audit wrote in hex is kept as written, and as text under ``<key>_text``).

journald (artifact ``journald``). A line is one JSON object of journal fields. Fields: the object as
it is, plus what ``classify`` reads from ``MESSAGE`` for ``SYSLOG_IDENTIFIER``, each under ``cs_``
(``cs_event``, ``cs_user`` ...) so that no journal field is written over.

``classify(program, message)`` reads the few messages whose meaning a mapping needs: sshd's accepted
and failed logons and invalid users, sudo's commands, useradd's new users. Anything else is the
program's name. What it reads is put next to the message, never in place of it.
"""
from __future__ import annotations

import re
from typing import Any

import orjson

from casestrata.core.parsers import ParseContext
from casestrata.core.parsers.lines import LineParser, base_name, head_lines

_BSD = re.compile(r"(?P<ts>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<rest>.*)")
_ISO = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?) (?P<host>\S+) "
                  r"(?P<rest>.*)")
_TAG = re.compile(r"(?P<program>[^\s:\[\]]{1,64})(?:\[(?P<pid>\d{1,10})\])?: ?(?P<message>.*)")

_SSH_OK = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_FAIL = re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
_SUDO = re.compile(r"\s*(?P<user>\S+) : .*?(?:TTY=(?P<tty>\S+) ; )?(?:PWD=(?P<pwd>\S+) ; )?USER=(?P<as>\S+) ; "
                   r"COMMAND=(?P<command>.*)")
_USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")
# pam_unix(8): "[pam_unix(<service>:auth): ]authentication failure; logname= uid=0 ... rhost=<host>  user=<user>".
# Older syslogs put the module in the tag instead ("sshd(pam_unix)[pid]: authentication failure; ...").
_PAM_FAIL = re.compile(r"(?:pam_unix\((?P<service>[^:)\s]+)(?::[a-z]+)?\): )?authentication failure; (?P<pairs>.*)")
_PAM_PAIR = re.compile(r"(?P<key>logname|uid|euid|tty|ruser|rhost|user)=(?P<value>\S*)")
# F14: more messages whose meaning a mapping needs
_SU_OK = re.compile(r"(?:Successful su for (?P<to>\S+) by (?P<by>\S+))|(?:\(to (?P<to2>\S+)\) (?P<by2>\S+) on (?P<tty>\S+))")
_SU_FAIL = re.compile(r"FAILED SU \(to (?P<to>\S+)\) (?P<by>\S+) on (?P<tty>\S+)")
_PAM_SESSION = re.compile(r"pam_unix\((?P<service>[^:)\s]+):session\): session (?P<state>opened|closed) for user "
                          r"(?P<user>[^\s(]+)(?:\(uid=\d+\))?(?: by (?P<by>[^\s(]*)(?:\(uid=(?P<uid>\d+)\))?)?")
_PAM_CHAUTHTOK = re.compile(r"pam_unix\((?P<service>[^:)\s]+):chauthtok\): password changed for (?P<user>\S+)")
_ADD_TO_GROUP = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
_NEW_GROUP = re.compile(r"(?:new group|group added to /etc/group): name=(?P<group>[^,\s]+)")
_USERMOD = re.compile(r"(?:change user|lock user|unlock user|change user name) '(?P<user>[^']+)'")
_SSH_GONE = re.compile(r"(?:Disconnected from (?:invalid |authenticating )?user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+))|"
                       r"(?:Received disconnect from (?P<ip2>\S+) port (?P<port2>\d+))|"
                       r"(?:Connection closed by (?:invalid |authenticating )?(?:user (?P<user3>\S+) )?(?P<ip3>[0-9A-Fa-f:.]+) port (?P<port3>\d+))")
_CRON_CMD = re.compile(r"\((?P<user>[^)]+)\) CMD \((?P<command>.*)\)\s*$")
_SYSTEMD = re.compile(r"(?:(?P<started>Started|Stopped|Starting|Stopping) (?P<what>.+?)\.?$)|(?:(?P<unit>\S+\.service): "
                      r"(?:Failed with result|Main process exited, code=exited, status=[1-9])|(?:Failed to start (?P<what2>.+?)\.?$))")
_UPTIME = re.compile(r"^\[\s*\d+\.\d+\]\s*")
_USB_NEW = re.compile(r"usb (?P<port>[\d.\-]+): New USB device found, idVendor=(?P<vendor>[0-9a-fA-F]{4}), "
                      r"idProduct=(?P<product>[0-9a-fA-F]{4})")
_USB_INFO = re.compile(r"usb (?P<port>[\d.\-]+): (?P<key>Product|Manufacturer|SerialNumber): (?P<value>.*)")
_FIREWALL = re.compile(r"(?:\[(?P<prefix>UFW [A-Z ]+)\]\s*|(?P<prefix2>\S.*?)\s*)?IN=(?P<in>\S*) OUT=(?P<out>\S*) .*?SRC=(?P<src>\S+) "
                       r"DST=(?P<dst>\S+) .*?PROTO=(?P<proto>\S+)(?: SPT=(?P<spt>\d+) DPT=(?P<dpt>\d+))?")
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_IPV6 = re.compile(r"[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+")


def _pam_failure(program: str, message: str) -> dict[str, Any] | None:
    """A pam_unix authentication failure: the user and where the attempt came from. ``rhost`` is an
    address or a host name as the resolver gave it; only an address goes to ``src_ip``."""
    hit = _PAM_FAIL.match(message)
    if hit is None or (hit["service"] is None and not program.endswith("(pam_unix)")):
        return None
    pairs = {p["key"]: p["value"] for p in _PAM_PAIR.finditer(hit["pairs"])}
    rhost = pairs.get("rhost") or None
    is_ip = rhost is not None and (_IPV4.fullmatch(rhost) is not None or _IPV6.fullmatch(rhost) is not None)
    return {"event": "pam_auth_failure", "user": pairs.get("user") or None,
            "service": hit["service"] or program.split("(", 1)[0],
            "src_ip": rhost if is_ip else None, "remote_host": None if is_ip else rhost}


def classify(program: str | None, message: str | None) -> dict[str, Any]:
    """``event`` and what was read from a message whose meaning is known."""
    program = (program or "").lower()
    message = message or ""
    if message.lstrip().startswith("<Event"):
        event = sysmon_event(message)
        if event is not None:
            return {"event": "sysmon_" + event["System"]["EventID"], "Event": event}
    pam = _pam_failure(program, message)
    if pam is not None:
        return pam
    more = _more(program.split("(", 1)[0], message)
    if more is not None:
        return more
    if program == "sshd":
        for event, pattern in (("ssh_accepted", _SSH_OK), ("ssh_failed", _SSH_FAIL), ("ssh_invalid_user", _SSH_INVALID)):
            hit = pattern.match(message)
            if hit:
                out = {"event": event, "user": hit["user"], "src_ip": hit["ip"], "src_port": hit["port"]}
                if "method" in pattern.groupindex:
                    out["auth_method"] = hit["method"]
                return out
    if program == "sudo":
        hit = _SUDO.match(message)
        if hit:
            return {"event": "sudo_command", "user": hit["user"], "run_as": hit["as"], "command": hit["command"],
                    "cwd": hit["pwd"]}
    if program == "useradd":
        hit = _USERADD.search(message)
        if hit:
            return {"event": "user_created", "user": hit["user"]}
    return {"event": program or None}


def sysmon_event(message: str) -> dict[str, Any] | None:
    """Sysmon for Linux writes each event to syslog as the XML of a Windows event (Sysinternals,
    SysmonForLinux): ``<Event><System>...<EventID>1</EventID>...</System><EventData><Data Name=..>``.
    It is read into the shape the EVTX parser gives (``Event.System``, ``Event.EventData``)."""
    text = message.strip()
    if not text.startswith("<Event") or "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]
    system: dict[str, Any] = {}
    data: dict[str, Any] = {}
    for part in root:
        if local(part.tag) == "System":
            for node in part:
                name = local(node.tag)
                if name == "Provider":
                    system["Provider"] = {"Name": node.get("Name")}
                elif name == "TimeCreated":
                    system["TimeCreated"] = {"SystemTime": node.get("SystemTime")}
                elif name == "Execution":
                    system["Execution"] = {"ProcessID": node.get("ProcessID"), "ThreadID": node.get("ThreadID")}
                elif name == "Security":
                    system["Security"] = {"UserId": node.get("UserId")}
                else:
                    system[name] = (node.text or "").strip()
        elif local(part.tag) == "EventData":
            for node in part:
                if node.get("Name"):
                    data[node.get("Name")] = (node.text or "").strip()
    if "EventID" not in system:
        return None
    return {"System": system, "EventData": data}


def _more(program: str, message: str) -> dict[str, Any] | None:
    """The messages F14 reads: su, PAM sessions, password and group changes, sshd's disconnects, cron's
    commands, systemd's units, the kernel's USB devices and firewall (UFW, iptables LOG) lines."""
    hit = _PAM_SESSION.search(message)
    if hit:
        return {"event": "session_" + hit["state"], "user": hit["user"], "service": hit["service"],
                "by": hit["by"] or None}
    hit = _PAM_CHAUTHTOK.search(message)
    if hit:
        return {"event": "password_changed", "user": hit["user"], "service": hit["service"]}
    if program == "su":
        hit = _SU_FAIL.search(message)
        if hit:
            return {"event": "su_failed", "user": hit["by"], "run_as": hit["to"], "tty": hit["tty"]}
        hit = _SU_OK.search(message)
        if hit:
            return {"event": "su_success", "user": hit["by"] or hit["by2"], "run_as": hit["to"] or hit["to2"],
                    "tty": hit["tty"]}
    if program in ("usermod", "gpasswd", "groupadd", "groupmod", "passwd", "chpasswd", "useradd"):
        hit = _ADD_TO_GROUP.search(message)
        if hit:
            return {"event": "group_member_added", "user": hit["user"], "group": hit["group"]}
        hit = _NEW_GROUP.search(message)
        if hit:
            return {"event": "group_created", "group": hit["group"]}
        hit = _USERMOD.search(message)
        if hit:
            return {"event": "user_modified", "user": hit["user"]}
    if program == "sshd":
        hit = _SSH_GONE.search(message)
        if hit:
            return {"event": "ssh_disconnected", "user": hit["user"] or hit["user3"],
                    "src_ip": hit["ip"] or hit["ip2"] or hit["ip3"], "src_port": hit["port"] or hit["port2"] or hit["port3"]}
    if program in ("cron", "crond", "cron.daily"):
        hit = _CRON_CMD.search(message)
        if hit:
            return {"event": "cron_command", "user": hit["user"], "command": hit["command"]}
    if program == "systemd":
        hit = _SYSTEMD.search(message)
        if hit:
            state = (hit["started"] or "failed").lower()
            return {"event": "service_" + {"starting": "started", "stopping": "stopped"}.get(state, state),
                    "service": (hit["what"] or hit["unit"] or hit["what2"] or "").strip() or None}
    if program == "kernel":
        text = _UPTIME.sub("", message)
        hit = _USB_NEW.search(text)
        if hit:
            return {"event": "usb_device", "usb_port": hit["port"], "device": f"{hit['vendor']}:{hit['product']}".lower()}
        hit = _USB_INFO.search(text)
        if hit:
            return {"event": "usb_device", "usb_port": hit["port"], hit["key"].lower(): hit["value"].strip()}
        hit = _FIREWALL.search(text)
        if hit and ("IN=" in text and "SRC=" in text):
            prefix = (hit["prefix"] or hit["prefix2"] or "").strip()
            action = prefix.split()[-1].lower() if prefix else None
            return {"event": "firewall_log", "action": action, "prefix": prefix or None, "in": hit["in"] or None,
                    "out": hit["out"] or None, "src_ip": hit["src"], "dst_ip": hit["dst"], "protocol": hit["proto"],
                    "src_port": hit["spt"], "dst_port": hit["dpt"],
                    "outcome": "failure" if action in ("block", "drop", "reject", "deny") else
                    "success" if action in ("allow", "accept") else None}
    return None


class SyslogParser(LineParser):
    name = "syslog"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "4"   # 2: pam_unix authentication failures are read (who, from where); 3: Sysmon for Linux;
    # 4: su, PAM sessions, group and password changes, sshd disconnects, cron, systemd, USB, firewall lines (F14)
    artifacts = ("syslog",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        if not lines:
            return 0.0
        hits = sum(1 for line in lines if self._split(line) is not None)
        return 0.7 if hits * 2 > len(lines) else 0.0

    @staticmethod
    def _split(text: str) -> dict[str, Any] | None:
        hit = _BSD.fullmatch(text) or _ISO.fullmatch(text)
        if hit is None:
            return None
        tag = _TAG.fullmatch(hit["rest"])
        if tag is None:
            return None
        return {"ts": hit["ts"], "host": hit["host"], "program": tag["program"],
                "pid": int(tag["pid"]) if tag["pid"] else None, "message": tag["message"]}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        fields = self._split(text)
        if fields is None:
            return None
        fields["log"] = base_name(ctx.name)
        fields.update(classify(fields["program"], fields["message"]))
        return fields


_AUDIT = re.compile(r"(?:node=(?P<node>\S+) )?type=(?P<type>[A-Z0-9_]+) msg=audit\((?P<ts>\d{1,12}\.\d{1,9}):"
                    r"(?P<serial>\d{1,20})\):\s?(?P<rest>.*)")
_PAIR = re.compile(r"""(?P<key>[A-Za-z0-9_\-]+)=(?:"(?P<quoted>[^"]*)"|'(?P<single>[^']*)'|(?P<bare>\S*))""")
_HEX = re.compile(r"(?:[0-9A-F]{2})+")
# (arch, syscall) of execve and execveat: x86_64, i386, aarch64 (Linux system call tables)
EXECVE_SYSCALLS = frozenset({("c000003e", "59"), ("c000003e", "322"), ("40000003", "11"), ("40000003", "358"),
                             ("c00000b7", "221"), ("c00000b7", "281")})
# (arch, syscall) of the socket calls and of loading a kernel module: x86_64, aarch64 (Linux system call
# tables). i386 multiplexes sockets through socketcall(2), whose first argument says which: it is not split.
SOCKET_SYSCALLS = {("c000003e", "42"): "SYSCALL_CONNECT", ("c000003e", "43"): "SYSCALL_ACCEPT",
                   ("c000003e", "288"): "SYSCALL_ACCEPT", ("c000003e", "49"): "SYSCALL_BIND",
                   ("c00000b7", "203"): "SYSCALL_CONNECT", ("c00000b7", "202"): "SYSCALL_ACCEPT",
                   ("c00000b7", "242"): "SYSCALL_ACCEPT", ("c00000b7", "200"): "SYSCALL_BIND",
                   ("c000003e", "175"): "SYSCALL_MODULE", ("c000003e", "313"): "SYSCALL_MODULE",
                   ("c00000b7", "105"): "SYSCALL_MODULE", ("c00000b7", "273"): "SYSCALL_MODULE"}
HEX_KEYS = frozenset({"proctitle", "cmd", "data", "a0", "a1", "a2", "a3", "a4", "a5", "acct", "exe", "name", "cwd"})


def _audit_pairs(rest: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    # A user-space message carries its own pairs inside msg='...': they are read as pairs too.
    for hit in _PAIR.finditer(rest.replace("msg='", "").rstrip("'")):
        key = hit["key"]
        if key in out:
            continue
        quoted = hit["quoted"] if hit["quoted"] is not None else hit["single"]
        value = quoted if quoted is not None else hit["bare"]
        out[key] = value
        if quoted is None and key in HEX_KEYS and len(value) >= 2 and _HEX.fullmatch(value):
            try:
                out[f"{key}_text"] = bytes.fromhex(value).replace(b"\x00", b" ").decode("utf-8", "replace")
            except ValueError:
                pass
    return out


class AuditParser(LineParser):
    name = "auditd"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "2"   # 2: socket and module system calls are told apart; SOCKADDR is read (F14)
    artifacts = ("auditd",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        hits = sum(1 for line in lines if _AUDIT.match(line))
        return 0.8 if lines and hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _AUDIT.match(text)
        if hit is None:
            return None
        data = _audit_pairs(hit["rest"])
        command = data.get("cmd_text") or data.get("proctitle_text") or data.get("cmd")
        if hit["type"] == "EXECVE":  # the arguments of the program started, a0 to a<argc-1>
            try:
                count = min(int(data.get("argc", "0")), 256)
            except ValueError:
                count = 0
            parts = [data.get(f"a{i}_text") or data.get(f"a{i}") for i in range(count)]
            command = " ".join(p for p in parts if p) or command
        exe = data.get("exe_text") or data.get("exe")
        code = hit["type"]
        if code == "SYSCALL" and (data.get("arch"), data.get("syscall")) in EXECVE_SYSCALLS:
            code = "SYSCALL_EXECVE"  # a program was started; any other system call is not that
        elif code == "SYSCALL":
            code = SOCKET_SYSCALLS.get((data.get("arch"), data.get("syscall")), code)
        socket = sockaddr(data.get("saddr")) if hit["type"] == "SOCKADDR" else {}
        return {**socket, "node": hit["node"], "type": hit["type"], "code": code, "ts": hit["ts"], "serial": int(hit["serial"]),
                "event": f"{hit['ts']}:{hit['serial']}", "data": data, "command": command, "exe": exe,
                "account": data.get("acct_text") or data.get("acct") or data.get("id"),
                "outcome": {"success": "success", "yes": "success", "failed": "failure", "no": "failure"}.get(
                    (data.get("res") or data.get("success") or "").lower()),
                "addr": data.get("addr") if data.get("addr") not in (None, "?") else None,
                "log": base_name(ctx.name)}


def sockaddr(hexed: str | None) -> dict[str, Any]:
    """A SOCKADDR record's ``saddr`` (a ``struct sockaddr`` in hex): its family, address and port, or path."""
    try:
        raw = bytes.fromhex(hexed or "")
    except ValueError:
        return {}
    if len(raw) < 2:
        return {}
    family = int.from_bytes(raw[:2], "little")
    if family == 2 and len(raw) >= 8:
        return {"sock_family": "inet", "sock_port": int.from_bytes(raw[2:4], "big"),
                "sock_ip": ".".join(str(b) for b in raw[4:8])}
    if family == 10 and len(raw) >= 24:
        import ipaddress
        return {"sock_family": "inet6", "sock_port": int.from_bytes(raw[2:4], "big"),
                "sock_ip": str(ipaddress.IPv6Address(raw[8:24]))}
    if family == 1:
        return {"sock_family": "unix", "sock_path": raw[2:].split(b"\x00", 1)[0].decode("utf-8", "replace") or None}
    return {"sock_family": str(family)}


_ZONE = re.compile(r"[A-Za-z][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+){0,2}")


class EtcTimezoneParser:
    """``/etc/timezone`` (Debian and its kin): one line, the host's IANA zone. With it, the host's name
    from ``hostname`` in the same folder, which the engine hands over (``companions``). One record,
    without a time; the writer gives the zone to the host (``host_config``, 6.4 row 4), as it does
    for a SYSTEM hive. A folder without ``hostname`` gives a zone no host can take
    (``time_zone_without_host``)."""
    name = "etc_timezone"
    version = "1"
    artifacts = ("linux_tz",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        if name != "timezone" or len(head) > 128:
            return 0.0
        text = head.decode("ascii", "replace").strip()
        return 0.8 if _ZONE.fullmatch(text) else 0.0

    def companions(self, name: str) -> dict[str, str]:
        return {"hostname": "hostname"} if name == "timezone" else {}

    def parse(self, src: Any, ctx: ParseContext) -> Any:
        from casestrata.core.parsers import RawRecord

        with src.open() as handle:
            raw = handle.read(129)
        zone = raw.decode("ascii", "replace").strip()
        fields: dict[str, Any] = {"time_zone": zone, "kind": "time_zone"}
        host = ctx.companions.get("hostname")
        if host is not None:
            with host.open() as handle:
                name = handle.read(256).decode("utf-8", "replace").strip().split("\n", 1)[0].strip()
            if name:
                fields["host"] = name
        yield RawRecord("file:0", fields, raw)


class JournalParser(LineParser):
    name = "journald"
    version = "2"   # 2: what syslog's classify reads since its version 4 (F14), Sysmon for Linux under cs_Event
    artifacts = ("journald",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 3)
        try:
            first = orjson.loads(lines[0]) if lines else None
        except orjson.JSONDecodeError:
            return 0.0
        return 0.85 if isinstance(first, dict) and "__REALTIME_TIMESTAMP" in first else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        try:
            value = orjson.loads(text)
        except orjson.JSONDecodeError:
            return None
        if not isinstance(value, dict):
            return None
        message = value.get("MESSAGE")
        found = classify(value.get("SYSLOG_IDENTIFIER") or value.get("_COMM"),
                         message if isinstance(message, str) else None)
        return {**value, **{f"cs_{k}": v for k, v in found.items()}}
