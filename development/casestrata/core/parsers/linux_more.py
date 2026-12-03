"""Linux and macOS host artifacts a UAC collection holds, in pure Python (design spec 6.1.1, F6).

Each is written from the format's public description (13.3):

    utmp            wtmp, btmp, utmp: glibc's ``struct utmp`` on 64-bit Linux, 384 bytes a record
                    (utmp(5)). Logons, logouts, boots and run levels; every btmp record is a failed one
    lastlog         lastlog(8): ``struct lastlog``, 292 bytes, at the place of the user's id
    faillog         faillog(5): ``struct faillog``, 32 bytes, at the place of the user's id (F12)
    bodyfile        the Sleuth Kit body format (``MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime``)
                    UAC writes with stat(1): the four times of each file, in seconds
    uac_live        the command results under UAC's ``live_response/``: ps, ss, netstat, lsof, who, w and
                    last, read by their header line; and (F12) uname, uptime, lsmod, mount, dpkg -l,
                    rpm -qa, ip addr, ip route, ip neigh, arp, iptables-save, docker ps and crontab -l;
                    and (version 3) systemctl list-units and list-unit-files, env and a process's environ;
                    and (version 4) systemctl list-timers.
                    What they show is the state at collection time; that time, and the host, come from
                    UAC's output name (``uac-<host>-<os>-<YYYYmmddHHMMSS>``). last and lastb (version 3)
                    are the logins wtmp and btmp held, each at its own login time
    shell_history   bash and zsh history: one command a line; bash's ``#<epoch>`` lines (HISTTIMEFORMAT)
                    and zsh's extended ``: <epoch>:<seconds>;<command>`` give the time; and the Python,
                    MySQL, PostgreSQL and SQLite shells' histories (F12)
    editor_history  vim's ~/.viminfo and less's ~/.lesshst: files opened and shell commands run (F12)
    linux_config    cron tables and at jobs, systemd units, rc.local and the shell start-up files,
                    ld.so.preload, authorized_keys, sudoers, passwd, group and shadow; and (F12)
                    known_hosts, ssh_config, sshd_config, PAM, init scripts, XDG autostart entries,
                    update-motd.d, modules-load.d, hostname and os-release: one record a line (a unit,
                    an at job, a script, a desktop entry or os-release is one record), told by the place
    package_log     dpkg.log, apt's history.log, yum.log and dnf.log: packages put in and taken out
    docker_json     Docker's json-file container logs
    web_access      NCSA common and combined access logs (Apache, nginx)
    tzif            /etc/localtime (tzfile(5)): its zone, found by comparing its transitions with the
                    zones of the tz database Python knows; with the host name from /etc/hostname beside it
    launchd_plist   macOS LaunchAgents and LaunchDaemons property lists (launchd.plist(5))

shadow's password hashes stay in the record's original bytes as everything does (decision 25); the
fields say only how a password is kept (its scheme, locked or empty).
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import struct
from collections.abc import Iterator
from functools import lru_cache
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import HEAD_BYTES, ParseContext, ParseIssue, RawRecord, path_of
from casestrata.core.parsers.lines import SKIP, LineParser, base_name, head_lines

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

FILE_MAX = 16 * 2**20


def _text(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _user_of(path: str) -> str | None:
    """The account whose home a file is in: /home/<x>/, /Users/<x>/ (macOS) or /root/."""
    path = path.replace("\\", "/").lower()
    hit = re.search(r"/(?:home|users)/([^/]+)/", path)
    if hit and hit[1] not in ("shared", "public"):
        return hit[1]
    return "root" if "/root/" in path else None


# ---- wtmp, btmp, utmp --------------------------------------------------------------------------------

UTMP = struct.Struct("<hxxi32s4s32s256shhiii16s20x")      # 384 bytes (utmp(5), glibc x86-64)
UT_TYPES = {1: "run_level", 2: "boot", 3: "new_time", 4: "old_time", 5: "init", 6: "login_process",
            7: "login", 8: "logout", 9: "accounting"}
_UTMP_NAME = re.compile(r"(?P<log>[wbu]tmp)(?:[.\-].*)?")


def _address(raw: bytes) -> str | None:
    if not any(raw):
        return None
    if not any(raw[4:]):
        return str(ipaddress.IPv4Address(raw[:4]))
    return str(ipaddress.IPv6Address(raw))


class UtmpParser:
    name = "utmp"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("utmp",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        if not _UTMP_NAME.fullmatch(name.lower()) or len(head) < UTMP.size:
            return 0.0
        kind = struct.unpack_from("<h", head, 0)[0]
        return 0.9 if 0 <= kind <= 9 else 0.0

    @staticmethod
    def _fields(slot: bytes, log: str) -> dict[str, Any] | None:
        (kind, pid, line, _id, user, host, _term, _exit, session, sec, usec, addr) = UTMP.unpack(slot)
        if kind == 0:
            return None
        user_text = _text(user)
        code = UT_TYPES.get(kind, "other")
        if log == "btmp":
            code = "failed_login"
        elif code == "run_level" and user_text == "shutdown":
            code = "shutdown"
        fields: dict[str, Any] = {"code": code, "log": log, "type": kind, "pid": pid, "tty": _text(line),
                                  "user": user_text or None, "remote": _text(host) or None,
                                  "session": session, "ip": _address(addr)}
        if sec > 0:
            fields["time_us"] = sec * 1_000_000 + max(0, min(usec, 999_999))
        return {k: v for k, v in fields.items() if v is not None}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        hit = _UTMP_NAME.fullmatch(ctx.name.lower())
        return self._fields(raw, hit["log"]) if hit and len(raw) == UTMP.size else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        hit = _UTMP_NAME.fullmatch(ctx.name.lower())
        log = hit["log"] if hit else "wtmp"
        offset = 0
        with src.open() as handle:
            while True:
                slot = handle.read(UTMP.size)
                if not slot:
                    return
                if len(slot) < UTMP.size:
                    yield ParseIssue("utmp_truncated", f"off:{offset}", lost=1)
                    return
                fields = self._fields(slot, log)
                if fields is not None:
                    yield RawRecord(f"off:{offset}", fields, slot)
                offset += UTMP.size


# ---- lastlog ------------------------------------------------------------------------------------------

LASTLOG = struct.Struct("<i32s256s")                       # 292 bytes (lastlog(8), glibc x86-64)


class LastlogParser:
    name = "lastlog"
    version = "1"
    artifacts = ("lastlog",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower() == "lastlog" else 0.0

    @staticmethod
    def _fields(slot: bytes, uid: int) -> dict[str, Any] | None:
        when, line, host = LASTLOG.unpack(slot)
        if when <= 0:
            return None
        return {"code": "last_login", "uid": uid, "time": when, "tty": _text(line) or None,
                "remote": _text(host) or None}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        return None   # the user's id is the record's place, which its bytes do not hold

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        uid = 0
        with src.open() as handle:
            while True:
                chunk = handle.read(LASTLOG.size * 4096)
                if not chunk:
                    return
                whole = len(chunk) - len(chunk) % LASTLOG.size
                if any(chunk):          # a lastlog is mostly holes: most chunks are all zeros
                    for at in range(0, whole, LASTLOG.size):
                        fields = self._fields(chunk[at:at + LASTLOG.size], uid + at // LASTLOG.size)
                        if fields is not None:
                            fields = {k: v for k, v in fields.items() if v is not None}
                            yield RawRecord(f"uid:{fields['uid']}", fields, chunk[at:at + LASTLOG.size])
                if whole < len(chunk):
                    yield ParseIssue("lastlog_truncated", f"uid:{uid + whole // LASTLOG.size}", lost=1)
                    return
                uid += whole // LASTLOG.size


FAILLOG = struct.Struct("<hh12sqq")      # struct faillog (faillog(5), x86-64): 32 bytes at the user's id


class FaillogParser:
    """``/var/log/faillog`` (faillog(5)): for each user id the count of failed logins since the last
    good one, the limit, the terminal and the time of the last failure."""
    name = "faillog"
    version = "1"
    artifacts = ("faillog",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        return 0.9 if path.endswith("/var/log/faillog") else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        return None   # the user's id is the record's place, which its bytes do not hold

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        uid = 0
        with src.open() as handle:
            while True:
                chunk = handle.read(FAILLOG.size * 4096)
                if not chunk:
                    return
                whole = len(chunk) - len(chunk) % FAILLOG.size
                if any(chunk):
                    for at in range(0, whole, FAILLOG.size):
                        count, limit, line, when, lock = FAILLOG.unpack(chunk[at:at + FAILLOG.size])
                        if count <= 0 and when <= 0:
                            continue
                        fields = {"kind": "failures", "uid": uid + at // FAILLOG.size, "count": count,
                                  "limit": limit or None, "tty": _text(line) or None,
                                  "time": when if when > 0 else None, "lock_seconds": lock or None}
                        fields = {k: v for k, v in fields.items() if v is not None}
                        yield RawRecord(f"uid:{fields['uid']}", fields, chunk[at:at + FAILLOG.size])
                if whole < len(chunk):
                    yield ParseIssue("faillog_truncated", f"uid:{uid + whole // FAILLOG.size}", lost=1)
                    return
                uid += whole // FAILLOG.size


# ---- bodyfile -----------------------------------------------------------------------------------------

def _seconds(text: str) -> int | None:
    """A bodyfile time in seconds, as microseconds; 0 and - mean the file system does not keep it."""
    try:
        value = float(text)
    except ValueError:
        return None
    if not 0 < value < 2**40:    # inf, nan and the like: no time the file system kept
        return None
    return int(round(value * 1_000_000))


class BodyfileParser(LineParser):
    name = "bodyfile"
    version = "1"
    artifacts = ("bodyfile",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        good = sum(1 for line in lines if line.count("|") >= 10 and self._split(line) is not None)
        if lines and good * 2 > len(lines):
            return 0.9 if name.lower() in ("bodyfile.txt", "bodyfile") or name.lower().endswith(".body") else 0.6
        return 0.0

    @staticmethod
    def _split(text: str) -> dict[str, Any] | None:
        parts = text.split("|")
        if len(parts) < 11:
            return None
        md5, tail = parts[0], parts[-9:]
        name = "|".join(parts[1:-9])
        inode, mode, uid, gid, size, atime, mtime, ctime, crtime = tail
        if not re.fullmatch(r"[0-9a-fA-F]{32}|0", md5) or not size.strip("-").isdigit():
            return None
        name = name.strip()
        target = None
        if name.startswith("'") or name.startswith("\""):   # stat's %N: quoted, and "-> target" for a link
            quote = name[0]
            body, sep, rest = name[1:].partition(quote)
            name = body
            hit = re.match(r"\s*->\s*(['\"])(.*)\1\s*$", rest) if sep else None
            target = hit[2] if hit else None
        fields: dict[str, Any] = {"kind": "file", "path": name, "mode": mode, "md5": md5 if md5 != "0" else None,
                                  "inode": int(inode) if inode.isdigit() else None,
                                  "uid": int(uid) if uid.isdigit() else None, "gid": int(gid) if gid.isdigit() else None,
                                  "size": int(size) if size.isdigit() else None, "link_target": target,
                                  "accessed": _seconds(atime), "modified": _seconds(mtime),
                                  "changed": _seconds(ctime), "created": _seconds(crtime)}
        return {k: v for k, v in fields.items() if v is not None}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        return self._split(text)


# ---- UAC live response --------------------------------------------------------------------------------

_UAC_NAME = re.compile(r"uac-(?P<host>[^/!]+?)-(?:linux|macos|freebsd|netbsd|openbsd|solaris|aix|esxi|android|"
                       r"netscaler)-(?P<at>\d{14})", re.I)
# column headers with a space in them, made one word so that a header splits like its rows
_HEADER_WORDS = (("Local Address:Port", "Local_Address:Port"), ("Peer Address:Port", "Peer_Address:Port"),
                 ("Local Address", "Local_Address"), ("Foreign Address", "Foreign_Address"),
                 ("PID/Program name", "PID/Program_name"))
_TABLES = {"ps": ("PID",), "ss": ("Netid", "State"), "netstat": ("Proto",), "lsof": ("COMMAND",)}
_PROCESS = re.compile(r'users:\(\("(?P<name>[^"]+)",pid=(?P<pid>\d+)')


def _endpoint(text: str | None) -> tuple[str | None, int | None]:
    """``10.0.0.5:22``, ``[fe80::1]:22``, ``*:*``, ``0.0.0.0:*`` as (address, port)."""
    if not text:
        return None, None
    host, _, port = text.rpartition(":")
    host = host.strip("[]").split("%", 1)[0]
    try:
        address = str(ipaddress.ip_address(host))
    except ValueError:
        address = None
    return address, int(port) if port.isdigit() else None


_LSMOD = re.compile(r"(?P<module>[A-Za-z0-9_\-]+)\s+(?P<size>\d+)\s+(?P<count>-?\d+)\s*(?P<users>\S*)")
_MOUNT = re.compile(r"(?P<device>\S+) on (?P<point>.+?) type (?P<fs>\S+)(?: \((?P<options>[^)]*)\))?")
_DPKG_L = re.compile(r"(?P<state>[a-zA-Z][a-zA-Z ]?[a-zA-Z ]?)\s+(?P<package>\S+)\s+(?P<version>\S+)\s+(?P<arch>\S+)\s*(?P<description>.*)")
_RPM = re.compile(r"(?P<name>.+)-(?P<version>[^-]+)-(?P<release>[^-]+?)(?:\.(?P<arch>noarch|x86_64|i[3-6]86|aarch64|"
                  r"ppc64le|s390x|src))?")
_IP_LINK = re.compile(r"\d+: (?P<iface>[^:@\s]+)(?:@\S+)?: ")
_IP_ADDR = re.compile(r"\s+inet6? (?P<ip>[0-9A-Fa-f:.]+)/(?P<prefix>\d+)")
_IP_ETHER = re.compile(r"\s+link/(?P<link>\S+) (?P<mac>[0-9a-fA-F:]{17})")
_ROUTE = re.compile(r"(?P<dest>default|[0-9A-Fa-f:.]+(?:/\d+)?)(?: via (?P<gateway>[0-9A-Fa-f:.]+))?(?: dev (?P<dev>\S+))?")
_NEIGH = re.compile(r"(?P<ip>[0-9A-Fa-f:.]+) dev (?P<dev>\S+)(?: lladdr (?P<mac>[0-9a-fA-F:]{17}))?\s*(?P<state>[A-Z]*)")
_ARP = re.compile(r"\S+ \((?P<ip>[0-9A-Fa-f:.]+)\) at (?P<mac>[0-9a-fA-F:]{17}|<incomplete>)(?: \[\w+\])?(?: on (?P<dev>\S+))?")
_IPTABLES = re.compile(r"-A (?P<chain>\S+)\s+(?P<rule>.*)")


def _ip_or_none(text: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address(text)) if text else None
    except ValueError:
        return None


_UNIT_TYPES = r"(?:service|socket|target|timer|mount|automount|swap|path|slice|scope|device)"
_UNIT = re.compile(rf"(?P<unit>\S+\.{_UNIT_TYPES})\s+(?P<load>\S+)\s+(?P<active>\S+)\s+(?P<sub>\S+)(?:\s+(?P<description>.*))?")
_UNIT_FILE = re.compile(rf"(?P<unit>\S+\.{_UNIT_TYPES})\s+(?P<state>[a-z][a-z\-]*)(?:\s+(?P<preset>\S+))?")
# systemctl list-timers: NEXT LEFT LAST PASSED UNIT ACTIVATES. A time is "Sun 2022-10-23 00:00:01 UTC"; a timer
# that never ran or will not run again has "n/a" (older systemd) or "-" there. LEFT and PASSED are spans of
# time: "3h 12min left" and "20h ago" up to systemd 253, "3h 12min" for LEFT from 254 on (systemctl-list-units.c:
# TABLE_TIMESTAMP_LEFT), and "4min ago" for a LEFT that is overdue. So a cell is told by how it starts, not
# by how it ends: a time with a weekday, a span with a number
_TIMER_DATE = (r"[A-Z][a-z]{2} \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}"
               r"(?: (?:[A-Z][A-Za-z]{1,5}|[+-]\d{2}(?::?\d{2})?))?")
_TIMER_NONE = r"(?:n/a|-)"
_TIMER_SPAN = r"(?:\d[\w.µ]*|[a-z]+)(?: (?:\d[\w.µ]*|[a-z]+))*"
_TIMER = re.compile(rf"(?P<next>{_TIMER_DATE}|{_TIMER_NONE})\s+(?P<left>{_TIMER_NONE}|{_TIMER_SPAN})\s+"
                    rf"(?P<last>{_TIMER_DATE}|{_TIMER_NONE})\s+(?P<passed>{_TIMER_NONE}|{_TIMER_SPAN})\s+"
                    rf"(?P<unit>\S+\.timer)(?:\s+(?P<activates>\S.*))?")
_TIMER_AT = re.compile(r"[A-Z][a-z]{2} (?P<day>\d{4}-\d{2}-\d{2}) (?P<clock>\d{2}:\d{2}:\d{2})(?: (?P<zone>\S+))?")


def _timer_time(text: str) -> str | None:
    """A time of systemctl list-timers as the Timeliner reads it: with its offset when the line gives one
    (UTC, GMT, +03), else the wall clock of the host (a zone's abbreviation names no one zone: CST, IST)."""
    hit = _TIMER_AT.fullmatch(text)
    if hit is None:
        return None
    offset = re.fullmatch(r"([+-]\d{2}):?(\d{2})?", hit["zone"] or "")
    if offset:
        return f"{hit['day']}T{hit['clock']}{offset[1]}:{offset[2] or '00'}"
    return f"{hit['day']}T{hit['clock']}" + ("Z" if hit["zone"] in ("UTC", "GMT") else "")


_ENV = re.compile(r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)=")
_MONTH = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                      "Dec"), 1)}
_LAST_WHEN = re.compile(r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +"
                        r"(?P<day>\d{1,2}) (?P<hm>\d{2}:\d{2})(?::(?P<sec>\d{2}) (?P<year>\d{4}))?")
_LAST_ENDS = ("in", "running", "logout", "down", "crash")   # the last words of a session's end, not a host


def _last(text: str, failed: bool, host_last: bool) -> dict[str, Any] | None:
    """A line of last(1) or lastb(1) as UAC ran them (``last``, ``last -i``, ``last -a -F``, and with ``-f``
    on each utmp, wtmp or btmp file it found, rotated ones too): a login, a failed one, or a boot that
    the file held. ``-a`` puts the host last; ``-F`` writes the year, without it the time is the BSD
    syslog form and takes its year from the file's day (6.4). No login: the line that ends an output
    (``<file name> begins <time>``: ``wtmp.1 begins``, ``btmp-20221001 begins``), a shutdown, and the
    clock changes BSD and macOS print (``old time``, ``new time``). FreeBSD writes a boot ``boot time``."""
    hit = _LAST_WHEN.search(text)
    if hit is None:
        return None
    head, tail = text[:hit.start()].split(), text[hit.end():].strip()
    if not head or head[0] == "shutdown" or head[1:2] == ["begins"] or head[:2] in (["old", "time"], ["new", "time"]):
        return None
    host = None
    if host_last:
        words = tail.split()
        if words and not words[-1].startswith("(") and words[-1] not in _LAST_ENDS:
            host, tail = words[-1], tail[: tail.rfind(words[-1])].strip()
    length = re.search(r"\(([^)]*)\)$", tail)
    if length:
        tail = tail[: length.start()].strip()
    end = (tail[1:].strip() if tail.startswith("-") else tail) or None
    if hit["year"]:
        at = f"{hit['year']}-{_MONTH[hit['mon']]:02d}-{int(hit['day']):02d}T{hit['hm']}:{hit['sec']}"
    else:
        at = f"{hit['mon']} {int(hit['day']):2d} {hit['hm']}:00"
    if head[0] == "reboot" or head[:2] == ["boot", "time"]:
        return {"kind": "boot", "login_at": at, "description": host or " ".join(head[3:]) or None, "session_end": end}
    if not host_last:
        host = head[2] if len(head) > 2 else None
    src = _ip_or_none(host)
    return {"kind": "login_failed" if failed else "login", "user": head[0], "tty": head[1] if len(head) > 1 else None,
            "login_at": at, "src": src, "src_host": host if host and src is None and not host.startswith(":") else None,
            "session_end": end, "session_length": length.group(1) if length else None}


class UacLiveParser(LineParser):
    name = "uac_live"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "4"   # 2: system, packages, network, containers and crontab results are read (F12); 3: systemctl
    #                 units and unit files, environment variables, and last·lastb as logins with their times;
    #                 4: systemctl list-timers as scheduled tasks, with the time each last ran
    artifacts = ("uac_live",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        return 0.9 if "/live_response/" in path and head_lines(head, 1) else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        stem = re.sub(r"\.(?:txt|out|log)$", "", ctx.name, flags=re.I)
        words = [w for w in re.split(r"[_\s]", stem) if w]
        command = re.split(r"[_.\s]", ctx.name, maxsplit=1)[0].lower()
        sub = next((w.lower() for w in words[1:] if not w.startswith("-")), "")
        state: dict[str, Any] = {"command": command, "sub": sub, "header": None,
                                 "options": {w for w in words[1:] if w.startswith("-")}}
        if command == "crontab":                 # crontab -l -u <user>: the user is the word after -u
            after = [w for i, w in enumerate(words) if i and words[i - 1] == "-u"]
            state["user"] = after[0] if after else None
        process = re.search(r"/proc/(\d+)/", ctx.lineage)   # live_response/process/proc/<pid>/environ.txt
        if process:
            state["pid"] = process.group(1)
        hit = _UAC_NAME.search(ctx.lineage)
        if hit:
            at = hit["at"]
            state["collected_at"] = f"{at[:4]}-{at[4:6]}-{at[6:8]}T{at[8:10]}:{at[10:12]}:{at[12:14]}"
            state["host"] = hit["host"]
        return state

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        state = self.start(ctx)
        if state["command"] in _TABLES or state["command"] in ("docker", "iptables-save", "ip6tables-save") or \
                (state["command"] == "ip" and state["sub"] in ("addr", "a", "address")):
            return None   # the line is read by the header or the interface before it
        return super().fields_of(raw, ctx)

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        command = state["command"]
        base = {k: state[k] for k in ("collected_at", "host") if k in state}
        if command in _TABLES:
            if state["header"] is None:
                words = text
                for spaced, joined in _HEADER_WORDS:
                    words = words.replace(spaced, joined)
                columns = words.split()
                if any(token in columns for token in _TABLES[command]):
                    state["header"] = [c.lower() for c in columns]
                    return SKIP
                return {"kind": "line", "command": command, "text": text, **base}
            row = self._row(command, state["header"], text)
            return {**row, "command": command, "text": text, **base}
        if command in ("last", "lastb"):
            found = _last(text, command == "lastb", "-a" in state["options"])
            if found is None:
                return {"kind": "line", "command": command, "text": text, **base}
            return {k: v for k, v in {**found, "command": command, "text": text, **base}.items() if v is not None}
        if command in ("who", "w", "users"):
            parts = text.split()
            if not parts or (command == "w" and parts[0] == "USER") or text.startswith(("wtmp begins", "btmp begins")):
                return {"kind": "line", "command": command, "text": text, **base}
            return {"kind": "session", "command": command, "user": parts[0],
                    "tty": parts[1] if len(parts) > 1 else None, "text": text, **base}
        found = self._more(command, state, text)
        if found is None:
            return {"kind": "line", "command": command, "text": text, **base}
        return {k: v for k, v in {**found, "command": command, "text": text, **base}.items() if v is not None}

    @staticmethod
    def _more(command: str, state: dict[str, Any], text: str) -> dict[str, Any] | None:
        """The results F12 reads: what the host was at collection time (all ``collection_state``)."""
        sub = state["sub"]
        if command in ("uname", "uptime", "hostname", "hostnamectl", "id", "date", "timedatectl"):
            return {"kind": "system_info", "item": command}
        if command == "lsmod":
            hit = _LSMOD.fullmatch(text.strip())
            if hit is None or hit["module"] == "Module":
                return None
            return {"kind": "kernel_module", "module": hit["module"], "size": int(hit["size"]),
                    "used_by": hit["users"] or None}
        if command == "mount":
            hit = _MOUNT.fullmatch(text.strip())
            return {"kind": "mount", "device": hit["device"], "mount_point": hit["point"], "fs_type": hit["fs"],
                    "options": hit["options"]} if hit else None
        if command == "dpkg":
            if text.startswith(("Desired=", "|", "+++", "||/")):
                return None
            hit = _DPKG_L.fullmatch(text.rstrip())
            return {"kind": "package", "state": hit["state"].strip(), "package": hit["package"],
                    "version": hit["version"], "arch": hit["arch"], "description": hit["description"] or None} \
                if hit and hit["state"].strip() else None
        if command == "rpm":
            hit = _RPM.fullmatch(text.strip())
            return {"kind": "package", "state": "installed", "package": hit["name"],
                    "version": f"{hit['version']}-{hit['release']}", "arch": hit["arch"]} if hit else None
        if command == "ip" and sub in ("addr", "a", "address"):
            link = _IP_LINK.match(text)
            if link:
                state["iface"] = link["iface"]
                return None
            hit = _IP_ADDR.match(text)
            if hit:
                return {"kind": "interface", "interface": state.get("iface"), "ip": _ip_or_none(hit["ip"]),
                        "prefix": int(hit["prefix"])}
            hit = _IP_ETHER.match(text)
            return {"kind": "interface", "interface": state.get("iface"), "mac": hit["mac"].lower()} if hit else None
        if command == "ip" and sub in ("route", "r"):
            hit = _ROUTE.match(text.strip())
            return {"kind": "route", "destination": hit["dest"], "gateway": _ip_or_none(hit["gateway"]),
                    "interface": hit["dev"]} if hit else None
        if (command == "ip" and sub in ("neigh", "n", "neighbour", "neighbor")) or command == "arp":
            hit = _NEIGH.fullmatch(text.strip()) if command == "ip" else _ARP.match(text.strip())
            if hit is None or _ip_or_none(hit["ip"]) is None:
                return None
            mac = hit["mac"] if hit["mac"] and hit["mac"] != "<incomplete>" else None
            return {"kind": "neighbor", "ip": _ip_or_none(hit["ip"]), "mac": mac.lower() if mac else None,
                    "interface": hit["dev"]}
        if command in ("iptables-save", "ip6tables-save"):
            if text.startswith("*"):
                state["table"] = text[1:].strip()
                return None
            hit = _IPTABLES.match(text.strip())
            return {"kind": "firewall_rule", "table": state.get("table"), "chain": hit["chain"],
                    "rule": hit["rule"]} if hit else None
        if command == "docker" and sub == "ps":
            if state.get("columns") is None:
                if text.startswith("CONTAINER ID"):
                    state["columns"] = [(m.start(), m.group().strip()) for m in re.finditer(r"\S+(?: \S+)*", text)]
                return None
            cols = state["columns"]
            cells = {}
            for i, (at, name) in enumerate(cols):
                end = cols[i + 1][0] if i + 1 < len(cols) else None
                cells[name] = text[at:end].strip() or None
            return {"kind": "container", "container_id": cells.get("CONTAINER ID"), "image": cells.get("IMAGE"),
                    "container_command": (cells.get("COMMAND") or "").strip('"') or None, "status": cells.get("STATUS"),
                    "ports": cells.get("PORTS"), "names": cells.get("NAMES")}
        if command == "systemctl" and sub == "list-units":
            hit = _UNIT.fullmatch(text.strip().lstrip("●*").strip())
            return {"kind": "unit", "unit": hit["unit"], "unit_load": hit["load"],
                    "unit_status": f"{hit['active']} {hit['sub']}", "description": hit["description"]} if hit else None
        if command == "systemctl" and sub == "list-unit-files":
            hit = _UNIT_FILE.fullmatch(text.strip())
            return {"kind": "unit_file", "unit": hit["unit"], "unit_state": hit["state"],
                    "preset": hit["preset"]} if hit else None
        if command == "systemctl" and sub == "list-timers":
            hit = _TIMER.fullmatch(text.strip())
            if hit is None:
                return None
            starts = hit["activates"]       # the units it starts ("a.service, b.service"); none: "n/a" or "-"
            return {"kind": "timer", "unit": hit["unit"], "activates": starts if starts not in ("n/a", "-") else None,
                    "last_run": _timer_time(hit["last"]),
                    "next_run": hit["next"] if _TIMER_AT.fullmatch(hit["next"]) else None}
        if command in ("env", "environ"):        # env.txt; process/proc/<pid>/environ.txt (strings of it)
            hit = _ENV.match(text)
            return {"kind": "environment", "variable": hit["name"], "pid": state.get("pid")} if hit else None
        if command == "crontab":
            stripped = text.strip()
            if not stripped or stripped.startswith("#") or _CRON_ENV.match(stripped):
                return None
            parts = stripped.split(None, 1 if stripped.startswith("@") else 5)
            if len(parts) < (2 if stripped.startswith("@") else 6):
                return None
            return {"kind": "cron_job", "schedule": " ".join(parts[:-1]), "cron_command": parts[-1],
                    "user": state.get("user")}
        return None

    @staticmethod
    def _row(command: str, header: list[str], text: str) -> dict[str, Any]:
        parts = text.split(None, len(header) - 1)
        if command == "netstat" and parts and parts[0].startswith(("udp", "raw")) and len(parts) == len(header) - 1:
            parts.insert(5, "")                      # a UDP row has no State
        cells = dict(zip(header, parts))
        if command == "ps":
            line = cells.get("cmd") or cells.get("command") or ""
            first = line.split(" ", 1)[0].strip("[]")
            return {"kind": "process", "pid": cells.get("pid"), "ppid": cells.get("ppid"),
                    "user": cells.get("uid") or cells.get("user"), "command_line": line or None,
                    "process": first.rsplit("/", 1)[-1] or None, "started": cells.get("stime") or cells.get("start")}
        if command in ("ss", "netstat"):
            local, local_port = _endpoint(cells.get("local_address:port") or cells.get("local_address"))
            peer, peer_port = _endpoint(cells.get("peer_address:port") or cells.get("foreign_address"))
            out = {"kind": "socket", "protocol": cells.get("netid") or cells.get("proto"),
                   "state": cells.get("state") or None, "local_ip": local, "local_port": local_port,
                   "peer_ip": peer, "peer_port": peer_port}
            owner = cells.get("process") or cells.get("pid/program_name") or ""
            hit = _PROCESS.search(owner)
            if hit:
                out.update(process=hit["name"], pid=hit["pid"])
            elif "/" in owner:
                pid, _, name = owner.partition("/")
                out.update(process=name.strip() or None, pid=pid if pid.isdigit() else None)
            return out
        return {"kind": "open_file", "process": cells.get("command"), "pid": cells.get("pid"),
                "user": cells.get("user"), "fd": cells.get("fd"), "type": cells.get("type"), "name": cells.get("name")}


# ---- shell history ------------------------------------------------------------------------------------

_HISTORY = frozenset({".bash_history", ".zsh_history", ".sh_history", ".history", ".ash_history", ".zhistory",
                      ".python_history", ".mysql_history", ".psql_history", ".sqlite_history"})
_BASH_TIME = re.compile(r"#(\d{9,11})")
_ZSH = re.compile(r": (\d{9,11}):(\d+);(.*)", re.S)


class ShellHistoryParser(LineParser):
    name = "shell_history"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "2"   # 2: the Python, MySQL, PostgreSQL and SQLite shells' histories as well (F12)
    artifacts = ("shell_history",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower() in _HISTORY else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"user": _user_of(ctx.lineage), "shell": ctx.name.lower().lstrip(".").split("_", 1)[0]}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _BASH_TIME.fullmatch(text)
        if hit:
            state["ts"] = int(hit[1])
            return SKIP
        fields: dict[str, Any] = {"kind": "command", "shell": state.get("shell"), "user": state.get("user")}
        zsh = _ZSH.fullmatch(text)
        if zsh:
            fields.update(ts=int(zsh[1]), duration_ms=int(zsh[2]) * 1000, command=zsh[3])
        else:
            # the MySQL client writes a space as \040 (readline's history escaping)
            fields["command"] = text.replace("\\040", " ") if state.get("shell") == "mysql" else text
            if "ts" in state:
                fields["ts"] = state.pop("ts")
        return {k: v for k, v in fields.items() if v is not None}


# ---- vim and less ---------------------------------------------------------------------------------------

_VIM_BAR = re.compile(r"\|(\d+),(\d+),(\d+)(?:,|$)")
_SHELL_ESCAPE = re.compile(r"[%.$'<>,\d\s+\-]*(?:r|w|read|write)?\s*!(.+)")   # :!cmd, :r !cmd, :%!cmd


def _vim_block(lines: list[str]) -> dict[str, Any] | None:
    """A block of ``~/.viminfo`` (vim's :help viminfo-file): a line of its own kind and the lines under
    it that start with ``|`` (vim 8's version 2 items: ``|<type>,<kind>,<time>,...``) or a tab."""
    head = lines[0]
    when = None
    for line in lines[1:]:
        bar = _VIM_BAR.match(line)
        if bar and int(bar[3]) > 0:
            when = int(bar[3])
        if line.startswith("\t*\t"):                 # a file's last-use time under "History of marks"
            parts = line.split("\t")
            if len(parts) > 2 and parts[2].isdigit():
                when = int(parts[2])
    if head.startswith(":"):
        escape = _SHELL_ESCAPE.fullmatch(head[1:].strip())
        if escape:
            return {"kind": "shell_escape", "command": escape[1].strip(), "ts": when, "program": "vim"}
        return {"kind": "editor_command", "command": head[1:], "ts": when, "program": "vim"}
    if head[:1] in "?/":
        return {"kind": "search", "text": head[1:], "ts": when, "program": "vim"}
    if head.startswith("> "):
        return {"kind": "file", "path": head[2:].strip(), "ts": when, "program": "vim"}
    if head[:1] in "'-":
        parts = head.split(None, 3)
        return {"kind": "file_mark", "path": parts[3] if len(parts) > 3 else None, "ts": when, "program": "vim"}
    if head[:1] in "\"=@":
        return {"kind": "register" if head[:1] == '"' else "history", "text": "\n".join(lines)[:4000], "ts": when,
                "program": "vim"}
    return None


class EditorHistoryParser:
    """vim's ``~/.viminfo`` and less's ``~/.lesshst``: the files opened, the commands typed and the
    shell commands run from inside them (``:!cmd`` in vim, ``!cmd`` in less)."""
    name = "editor_history"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("editor_history",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        low = name.lower()
        if low in (".viminfo", "_viminfo", ".lesshst") and b"\x00" not in head[:HEAD_BYTES]:
            return 0.9
        return 0.0

    @staticmethod
    def _blocks(text: str, less: bool) -> Iterator[tuple[int, list[str]]]:
        start, block = 0, []
        for number, line in enumerate(text.split("\n")):
            line = line.rstrip("\r")
            if not less and (line.startswith("|") or line.startswith("\t")) and block:
                block.append(line)
                continue
            if block:
                yield start, block
            block, start = ([line], number) if line.strip() and not line.startswith(("#", "*encoding")) else ([], number)
        if block:
            yield start, block

    @staticmethod
    def _less(line: str, section: str | None) -> dict[str, Any] | None:
        if not line.startswith('"'):
            return None
        value = line[1:]
        if section == ".shell":
            return {"kind": "shell_escape", "command": value.lstrip("!"), "program": "less"}
        if section == ".mark":
            parts = value.split(None, 4)
            return {"kind": "file", "path": parts[-1], "program": "less"}
        return {"kind": "search", "text": value, "program": "less"}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        text = raw.decode("utf-8", "replace")
        if ctx.name.lower() == ".lesshst":
            return None   # a line's section (.search, .shell) is in a line before it
        lines = text.rstrip("\n").split("\n")
        fields = _vim_block(lines)
        return None if fields is None else {k: v for k, v in {**fields, "user": _user_of(ctx.lineage)}.items()
                                            if v is not None}

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            raw = handle.read(FILE_MAX + 1)
        if len(raw) > FILE_MAX:
            yield ParseIssue("history_too_large", "file:0", lost=1)
            return
        text = raw.decode("utf-8", "replace")
        user = _user_of(ctx.lineage)
        less = ctx.name.lower() == ".lesshst"
        section = None
        for number, lines in self._blocks(text, less):
            if less:
                if lines[0].startswith("."):
                    section = lines[0].strip()
                    continue
                fields = self._less(lines[0], section)
            else:
                fields = _vim_block(lines)
            if fields is None:
                continue
            fields = {k: v for k, v in {**fields, "user": user}.items() if v is not None}
            yield RawRecord(f"line:{number}", fields, ("\n".join(lines) + "\n").encode("utf-8"))


# ---- configuration files -------------------------------------------------------------------------------

_CRON_ENV = re.compile(r"\s*[A-Za-z_][A-Za-z0-9_]*\s*=")
_KEY = re.compile(r"(?:^|\s)((?:ssh|ecdsa|sk)-[\w@.\-]+|ssh-ed25519)\s+([A-Za-z0-9+/=]{16,})(?:\s+(.*))?$")
_SECTION = re.compile(r"\[([A-Za-z]+)\]")
# files read whole: one record a file
WHOLE_KINDS = frozenset({"systemd", "at", "init_script", "autostart", "motd_script", "os_release"})
_RC_DIR = re.compile(r"/etc/(?:rc\.d/)?rc[0-6s]\.d/")


def config_kind(path: str) -> str | None:
    """What kind of configuration file a lineage is (as ``path_of`` spells it), or None."""
    name = path.rsplit("/", 1)[-1]
    if "/var/spool/cron/atjobs/" in path or "/var/spool/at/" in path:
        return "at"
    if path.endswith(("/etc/crontab", "/etc/anacrontab")) or "/etc/cron.d/" in path or "/var/spool/cron/" in path:
        return "cron"
    if "/systemd/" in path and name.endswith((".service", ".timer", ".socket", ".path")):
        return "systemd"
    if path.endswith(("/etc/rc.local", "/etc/rc.d/rc.local", "/etc/profile", "/etc/bash.bashrc")) or \
            name in (".bashrc", ".profile", ".bash_profile", ".zshrc") or "/etc/profile.d/" in path:
        return "startup"
    if path.endswith("/etc/ld.so.preload"):
        return "preload"
    if "/.ssh/authorized_keys" in path:
        return "ssh_keys"
    if "/.ssh/known_hosts" in path or path.endswith("/etc/ssh/ssh_known_hosts"):
        return "known_hosts"
    if path.endswith(("/.ssh/config", "/etc/ssh/ssh_config")) or "/etc/ssh/ssh_config.d/" in path:
        return "ssh_config"
    if path.endswith("/etc/ssh/sshd_config") or "/etc/ssh/sshd_config.d/" in path:
        return "sshd_config"
    if "/etc/pam.d/" in path or path.endswith("/etc/pam.conf"):
        return "pam"
    if "/etc/init.d/" in path or _RC_DIR.search(path):
        return "init_script"
    if ("/xdg/autostart/" in path or "/.config/autostart/" in path) and name.endswith(".desktop"):
        return "autostart"
    if "/etc/update-motd.d/" in path:
        return "motd_script"
    if ("/etc/modules-load.d/" in path and name.endswith(".conf")) or path.endswith("/etc/modules"):
        return "modules_load"
    if path.endswith("/etc/hostname"):
        return "hostname"
    if path.endswith(("/etc/os-release", "/usr/lib/os-release")):
        return "os_release"
    if path.endswith("/etc/sudoers") or "/etc/sudoers.d/" in path:
        return "sudoers"
    for kind in ("passwd", "group", "shadow"):
        if path.endswith(f"/etc/{kind}"):
            return kind
    return None


def _option(text: str) -> tuple[str, str]:
    """An ssh_config(5) or sshd_config(5) line: keyword, then the arguments after spaces or one ``=``."""
    hit = re.match(r"\s*([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*)", text)
    return (hit[1], hit[2].strip()) if hit else (text.strip(), "")


def _desktop(text: str) -> dict[str, str]:
    """A desktop entry (XDG Desktop Entry Specification): the keys of [Desktop Entry]."""
    keys: dict[str, str] = {}
    inside = False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            inside = line == "[Desktop Entry]"
            continue
        key, sep, value = line.partition("=")
        if inside and sep and not line.startswith("#"):
            keys.setdefault(key.strip(), value.strip())
    return keys


def _script_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def _fingerprint(key: str) -> str | None:
    try:
        blob = base64.b64decode(key, validate=True)
    except ValueError:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _unit(text: str) -> dict[str, Any]:
    """A systemd unit file: its keys by section, a key given twice as a list (ExecStart, Environment)."""
    found: dict[str, Any] = {}
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        hit = _SECTION.fullmatch(line)
        if hit:
            section = hit[1]
            continue
        key, sep, value = line.partition("=")
        if not sep:
            continue
        name = f"{section}.{key.strip()}" if section else key.strip()
        if name in found:
            found[name] = (found[name] if isinstance(found[name], list) else [found[name]]) + [value.strip()]
        else:
            found[name] = value.strip()
    return found


class LinuxConfigParser(LineParser):
    name = "linux_config"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "2"   # 2: known_hosts, ssh and sshd config, PAM, init scripts, XDG autostart, motd, modules, identity (F12)
    artifacts = ("linux_config",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        kind = config_kind(path)
        if kind is None or b"\x00" in head[:HEAD_BYTES]:
            return 0.0
        return 0.9

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        path = path_of(ctx.lineage)
        kind = config_kind(path)
        user = None
        if kind == "cron" and "/var/spool/cron/" in path:
            user = ctx.name                          # a user's own crontab is named after the user
        elif kind in ("ssh_keys", "startup", "known_hosts", "ssh_config", "autostart"):
            user = _user_of(path)
        return {"kind": kind, "user": user, "file": path.split("/", 1)[-1] if "/" in path else path, "block": None}

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        state = self.start(ctx)
        if state["kind"] not in WHOLE_KINDS:
            yield from super().parse(src, ctx)
            return
        with src.open() as handle:
            raw = handle.read(FILE_MAX + 1)
        if len(raw) > FILE_MAX:
            yield ParseIssue("config_too_large", "file:0", lost=1)
            return
        yield RawRecord("file:0", self._whole(raw.decode("utf-8", "replace"), ctx, state), raw)

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        state = self.start(ctx)
        if state["kind"] in WHOLE_KINDS:
            return self._whole(raw.decode("utf-8", "replace"), ctx, state)
        if state["kind"] in ("ssh_config", "sshd_config"):
            return None   # an option's Host or Match block is in the lines before it
        return super().fields_of(raw, ctx)

    @staticmethod
    def _whole(text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any]:
        kind, base = state["kind"], {"file": state["file"]}
        if kind == "init_script":     # an LSB header (Provides, Short-Description) or chkconfig's description
            header = dict(re.findall(r"^#\s*(Provides|Short-Description|Description|description|chkconfig):\s*(.+)$",
                                     text, re.M))
            daemon = re.search(r"^\s*DAEMON=['\"]?([^'\"\s]+)", text, re.M)
            return {k: v for k, v in {"kind": "init_script", "name": ctx.name, "script": text[:65536],
                                      "description": header.get("Short-Description") or header.get("Description")
                                      or header.get("description"), "provides": header.get("Provides"),
                                      "command": daemon[1] if daemon else None, **base}.items() if v is not None}
        if kind == "motd_script":
            lines = [line for line in _script_lines(text) if not line.startswith("#!")]
            return {k: v for k, v in {"kind": "motd_script", "name": ctx.name, "script": text[:65536],
                                      "command": "; ".join(lines)[:4000] or None, **base}.items() if v is not None}
        if kind == "autostart":
            keys = _desktop(text)
            return {k: v for k, v in {"kind": "autostart_entry", "name": keys.get("Name") or ctx.name,
                                      "command": keys.get("Exec"), "hidden": keys.get("Hidden"),
                                      "enabled": keys.get("X-GNOME-Autostart-enabled"), "user": state["user"],
                                      **base}.items() if v is not None}
        if kind == "os_release":
            keys = {k: v.strip().strip("\"'") for k, v in re.findall(r"^([A-Z_]+)=(.*)$", text, re.M)}
            return {k: v for k, v in {"kind": "os_release", "os_name": keys.get("PRETTY_NAME") or keys.get("NAME"),
                                      "os_id": keys.get("ID"), "os_version": keys.get("VERSION_ID"),
                                      **base}.items() if v is not None}
        if state["kind"] == "at":
            commands = [line for line in text.splitlines() if line.strip() and not line.startswith("#")
                        and not _CRON_ENV.match(line) and not line.startswith(("export ", "cd ", "umask "))]
            return {"kind": "at_job", "name": ctx.name, "script": text[:65536], "command": commands[-1] if commands else None,
                    "user": next((m[1] for m in re.finditer(r"#\s*mail\s+(\S+)", text)), None)}
        keys = _unit(text)
        start = keys.get("Service.ExecStart") or keys.get("Timer.Unit") or keys.get("Socket.ListenStream")
        first = start[0] if isinstance(start, list) else start
        return {k: v for k, v in {
            "kind": "systemd_unit", "unit": ctx.name, "file": state["file"],
            "description": keys.get("Unit.Description"), "exec_start": first.lstrip("-@+!:") if first else None,
            "user": keys.get("Service.User"), "type": keys.get("Service.Type"),
            "wanted_by": keys.get("Install.WantedBy") if not isinstance(keys.get("Install.WantedBy"), list)
            else " ".join(keys["Install.WantedBy"]),
            "keys": keys}.items() if v is not None}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        kind = state["kind"]
        stripped = text.strip()
        base = {"file": state["file"]}
        if kind == "sudoers" and stripped.startswith(("#include", "@include")):
            return {"kind": "sudo_include", "text": stripped, **base}
        if not stripped or stripped.startswith("#"):
            return {"kind": "comment", "text": text, **base}
        found = self._more(kind, stripped, state, base)
        if found is not None:
            return {k: v for k, v in found.items() if v is not None}
        if kind == "cron":
            return self._cron(stripped, state, base)
        if kind in ("startup", "preload"):
            return {"kind": "startup_command" if kind == "startup" else "preload_library", "text": stripped,
                    "user": state["user"], **base}
        if kind == "ssh_keys":
            hit = _KEY.search(stripped)
            if hit is None:
                return None
            options = stripped[:hit.start(1)].strip() or None
            return {k: v for k, v in {"kind": "ssh_key", "user": state["user"], "key_type": hit[1],
                                      "fingerprint": _fingerprint(hit[2]), "comment": hit[3], "options": options,
                                      **base}.items() if v is not None}
        if kind == "sudoers":
            if stripped.startswith("Defaults"):
                return {"kind": "sudo_default", "text": stripped, **base}
            return {"kind": "sudo_rule", "text": stripped, "user": stripped.split()[0],
                    "nopasswd": "true" if "NOPASSWD" in stripped else "false", **base}
        parts = stripped.split(":")
        if kind == "passwd" and len(parts) == 7:
            return {"kind": "account", "user": parts[0], "uid": int(parts[2]) if parts[2].isdigit() else None,
                    "gid": int(parts[3]) if parts[3].isdigit() else None, "gecos": parts[4] or None,
                    "home": parts[5], "shell": parts[6], **base}
        if kind == "group" and len(parts) == 4:
            return {"kind": "group", "group": parts[0], "gid": int(parts[2]) if parts[2].isdigit() else None,
                    "members": parts[3] or None, **base}
        if kind == "shadow" and len(parts) >= 8:
            secret = parts[1]
            scheme = re.match(r"\$([0-9a-z]+)\$", secret)
            fields: dict[str, Any] = {
                "kind": "shadow", "user": parts[0], "locked": "true" if secret.startswith(("!", "*")) else "false",
                "no_password": "true" if secret == "" else "false", "scheme": scheme[1] if scheme else None, **base}
            if parts[2].isdigit():
                fields["password_changed"] = int(parts[2]) * 86400
            return {k: v for k, v in fields.items() if v is not None}
        return None

    @staticmethod
    def _more(kind: str, text: str, state: dict[str, Any], base: dict[str, Any]) -> dict[str, Any] | None:
        """The line kinds of F12."""
        if kind == "known_hosts":   # sshd(8) SSH_KNOWN_HOSTS FILE FORMAT: [marker] hosts keytype key [comment]
            parts = text.split()
            marker = parts.pop(0) if parts and parts[0].startswith("@") else None
            if len(parts) < 3:
                return {"kind": "line", "text": text, **base}
            hosts = parts[0]
            first = hosts.split(",", 1)[0]
            hit = re.fullmatch(r"\[([^\]]+)\]:(\d+)", first)
            name, port = (hit[1], int(hit[2])) if hit else (first, None)
            hashed = hosts.startswith("|1|")
            ips = [_ip_or_none(re.sub(r"^\[|\](:\d+)?$", "", h)) for h in hosts.split(",")]
            ip = next((i for i in ips if i), None)
            return {"kind": "known_host", "user": state["user"], "hosts": hosts, "marker": marker,
                    "host": None if hashed or _ip_or_none(name) else name, "ip": ip, "port": port,
                    "hashed": "true" if hashed else "false", "key_type": parts[1],
                    "fingerprint": _fingerprint(parts[2]), "comment": " ".join(parts[3:]) or None, **base}
        if kind in ("ssh_config", "sshd_config"):
            option, value = _option(text)
            if option.lower() in ("host", "match"):
                state["block"] = f"{option} {value}"
            return {"kind": "ssh_option" if kind == "ssh_config" else "sshd_option", "option": option, "value": value,
                    "block": state["block"], "user": state["user"], **base}
        if kind == "pam":           # pam.conf(5): [service] type control module-path module-arguments
            if text.startswith("@include"):
                return {"kind": "pam_include", "text": text, **base}
            hit = re.match(r"(?P<service>\S+\s+)?(?P<type>-?(?:auth|account|password|session))\s+"
                           r"(?P<control>\[[^\]]*\]|\S+)\s+(?P<module>\S+)\s*(?P<args>.*)", text)
            if hit is None:
                return {"kind": "line", "text": text, **base}
            service = (hit["service"] or "").strip() or base["file"].rsplit("/", 1)[-1]
            return {"kind": "pam_rule", "service": service, "pam_type": hit["type"].lstrip("-"),
                    "pam_control": hit["control"], "module": hit["module"], "arguments": hit["args"] or None, **base}
        if kind == "modules_load":
            return {"kind": "module_autoload", "module": text.split()[0], "text": text, **base}
        if kind == "hostname":
            return {"kind": "hostname", "name": text.split()[0], **base}
        return None

    @staticmethod
    def _cron(text: str, state: dict[str, Any], base: dict[str, Any]) -> dict[str, Any] | None:
        if _CRON_ENV.match(text):
            return {"kind": "cron_env", "text": text, **base}
        system = state["user"] is None              # /etc/crontab, /etc/cron.d: the sixth field is the user
        parts = text.split(None, 6)
        if base["file"].endswith("anacrontab"):
            parts = text.split(None, 3)
            if len(parts) < 4:
                return None
            return {"kind": "cron_job", "schedule": " ".join(parts[:3]), "command": parts[3], "user": "root", **base}
        if text.startswith("@"):
            head = text.split(None, 2 if system else 1)
            if len(head) < (3 if system else 2):
                return None
            return {"kind": "cron_job", "schedule": head[0], "user": head[1] if system else state["user"],
                    "command": head[-1], **base}
        need = 7 if system else 6
        parts = text.split(None, need - 1)
        if len(parts) < need:
            return None
        return {"kind": "cron_job", "schedule": " ".join(parts[:5]), "user": parts[5] if system else state["user"],
                "command": parts[-1], **base}


# ---- package logs -------------------------------------------------------------------------------------

_DPKG = re.compile(r"(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) (install|upgrade|remove|purge|configure|trigproc|status|startup)"
                   r" (.*)")
_APT = re.compile(r"(Start-Date|End-Date|Commandline|Requested-By|Install|Upgrade|Remove|Purge|Reinstall|Downgrade|Error)"
                  r": (.*)")
_YUM = re.compile(r"([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (Installed|Updated|Erased|Removed|Reinstalled): (\S+)")
_DNF = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(Z|[+-]\d{2}:?\d{2}) (\w+) (.*)")
_DNF_PACKAGE = re.compile(r"(Installed|Upgraded|Upgrade|Erase|Removed|Reinstalled|Downgraded|Installing|Upgrading|"
                          r"Erasing): (\S+)")


def _offset(text: str) -> str:
    return "+00:00" if text == "Z" else (text if ":" in text else f"{text[:3]}:{text[3:]}")


class PackageLogParser(LineParser):
    name = "package_log"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("package_log",)

    def sniff(self, head: bytes, name: str) -> float:
        log = base_name(name.lower())
        if log in ("dpkg.log", "history.log", "yum.log", "dnf.log", "dnf.rpm.log"):
            lines = head_lines(head)
            if any(p.match(line) for line in lines for p in (_DPKG, _APT, _YUM, _DNF)):
                return 0.9
        return 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"log": base_name(ctx.name.lower())}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        log = state["log"]
        if log == "dpkg.log":
            hit = _DPKG.fullmatch(text)
            if hit is None:
                return None
            rest = hit[4].split()
            fields: dict[str, Any] = {"log": log, "ts": f"{hit[1]}T{hit[2]}", "action": hit[3]}
            if hit[3] in ("install", "upgrade", "remove", "purge") and rest:
                package, _, arch = rest[0].partition(":")
                fields.update(code="package_change", package=package, arch=arch or None,
                              version=rest[-1] if len(rest) > 1 and rest[-1] != "<none>" else None)
            else:
                fields.update(code="package_status", text=hit[4])
            return {k: v for k, v in fields.items() if v is not None}
        if log == "history.log":
            hit = _APT.fullmatch(text)
            if hit is None:
                return None
            key, value = hit[1], hit[2].strip()
            if key == "Start-Date":
                state["ts"] = re.sub(r"\s+", "T", value, count=1)
                state.pop("user", None)
                return {"log": log, "code": "package_status", "text": text, "ts": state["ts"]}
            if key == "Requested-By":
                state["user"] = value.split(" (", 1)[0]
            fields = {"log": log, "ts": state.get("ts"), "user": state.get("user")}
            if key == "Commandline":
                fields.update(code="package_command", command=value)
            elif key in ("Install", "Upgrade", "Remove", "Purge", "Reinstall", "Downgrade"):
                packages = re.findall(r"([^\s,:()]+)(?::[a-z0-9]+)? \(([^)]*)\)", value)
                one = packages[0] if len(packages) == 1 else (None, None)
                fields.update(code="package_change", action=key.lower(), packages=value, package=one[0],
                              version=one[1].split(",", 1)[0].strip() if one[1] else None, count=len(packages) or None)
            else:
                fields.update(code="package_status", text=text)
            return {k: v for k, v in fields.items() if v is not None}
        if log == "yum.log":
            hit = _YUM.fullmatch(text)
            if hit is None:
                return None
            return {"log": log, "ts": hit[1], "code": "package_change", "action": hit[2].lower(), "package": hit[3]}
        hit = _DNF.fullmatch(text)
        if hit is None:
            return None
        fields = {"log": log, "ts": hit[1] + _offset(hit[2]), "level": hit[3]}
        package = _DNF_PACKAGE.search(hit[4])
        command = re.match(r"(?:Command|Command line): (.*)", hit[4])
        if package:
            fields.update(code="package_change", action=package[1].lower(), package=package[2])
        elif command:
            fields.update(code="package_command", command=command[1])
        else:
            fields.update(code="package_status", text=hit[4])
        return fields


# ---- Docker -------------------------------------------------------------------------------------------

class DockerJsonParser(LineParser):
    name = "docker_json"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("docker",)

    def sniff(self, head: bytes, name: str) -> float:
        if "-json.log" not in name.lower():
            return 0.0
        lines = head_lines(head, 1)
        try:
            first = orjson.loads(lines[0]) if lines else None
        except orjson.JSONDecodeError:
            return 0.0
        return 0.9 if isinstance(first, dict) and "log" in first and "time" in first else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        hit = re.search(r"/containers/([0-9a-f]{12,64})/", path_of(ctx.lineage))
        return {"container": hit[1] if hit else None}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        try:
            value = orjson.loads(text)
        except orjson.JSONDecodeError:
            return None
        if not isinstance(value, dict) or not isinstance(value.get("log"), str):
            return None
        return {k: v for k, v in {"kind": "container_log", "log": value["log"].rstrip("\r\n"),
                                  "stream": value.get("stream"), "time": value.get("time"),
                                  "container": state.get("container")}.items() if v is not None}


# ---- web server access logs --------------------------------------------------------------------------

_ACCESS = re.compile(r'(?P<client>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<request>[^"]*)" '
                     r'(?P<status>\d{3}|-) (?P<bytes>\d+|-)(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?.*')


class WebAccessParser(LineParser):
    name = "web_access"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("web_access",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head)
        hits = sum(1 for line in lines if _ACCESS.fullmatch(line))
        return 0.8 if lines and hits * 2 > len(lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _ACCESS.fullmatch(text)
        if hit is None:
            return None
        method, _, rest = hit["request"].partition(" ")
        uri, _, protocol = rest.rpartition(" ") if " " in rest else (rest, "", "")
        fields = {"kind": "request", "client": hit["client"], "user": hit["user"] if hit["user"] != "-" else None,
                  "ts": hit["ts"], "method": method or None, "uri": uri or None, "protocol": protocol or None,
                  "status": hit["status"] if hit["status"] != "-" else None,
                  "bytes": int(hit["bytes"]) if hit["bytes"].isdigit() else None,
                  "referer": hit["referer"] if hit["referer"] not in (None, "-") else None,
                  "agent": hit["agent"] if hit["agent"] not in (None, "-") else None, "log": base_name(ctx.name)}
        return {k: v for k, v in fields.items() if v is not None}


# ---- /etc/localtime -----------------------------------------------------------------------------------

REGIONS = ("Africa", "America", "Antarctica", "Arctic", "Asia", "Atlantic", "Australia", "Europe", "Indian",
           "Pacific")


Local = tuple[int, str]   # (offset from UTC in seconds, abbreviation)


def tzif_transitions(data: bytes) -> tuple[list[tuple[int, Local]], Local] | None:
    """The (UTC second, local time type after it) of a TZif file's transitions, from its 64-bit block
    when it has one, and its last local time type; None when it is no TZif file (tzfile(5))."""
    def block(at: int, wide: bool) -> tuple[list[tuple[int, Local]], Local, int] | None:
        if data[at:at + 4] != b"TZif" or len(data) < at + 44:
            return None
        isut, isstd, leap, times, types, chars = struct.unpack_from(">6I", data, at + 20)
        size = 8 if wide else 4
        start = at + 44
        end = start + times * size + times + types * 6 + chars + leap * (size + 4) + isstd + isut
        if end > len(data) or types == 0:
            return None
        moments = struct.unpack_from(f">{times}{'q' if wide else 'i'}", data, start)
        index = data[start + times * size:start + times * size + times]
        base = start + times * size + times
        names = data[base + types * 6:base + types * 6 + chars]
        local = []
        for i in range(types):
            offset, _dst, at_name = struct.unpack_from(">iBB", data, base + i * 6)
            local.append((offset, names[at_name:].split(b"\0", 1)[0].decode("ascii", "replace")))
        if any(i >= types for i in index):
            return None
        return [(moments[i], local[index[i]]) for i in range(times)], local[index[-1]] if times else local[0], end
    first = block(0, False)
    if first is None:
        return None
    if data[4:5] in (b"2", b"3", b"4"):
        second = block(first[2], True)
        if second is not None:
            return second[0], second[1]
    return first[0], first[1]


def _moments(found: tuple[list[tuple[int, Local]], Local]) -> list[tuple[int, Local]]:
    # what a datetime can hold: the "big bang" a 64-bit file starts with is no transition to compare
    return [(t, local) for t, local in found[0] if -62135596800 < t < 253402300799 - 86400]


@lru_cache(maxsize=1)
def _database() -> tuple[tuple[tuple[str, tuple[tuple[int, Local], ...], Local], ...], frozenset[str]]:
    """Every zone of the tz database Python reads (the tzdata package, else the system's TZPATH):
    its transitions, its last offset, and which names are links to another zone (tzdata.zi)."""
    import importlib.resources
    from pathlib import Path
    from zoneinfo import TZPATH, available_timezones

    def reader():
        try:
            root = importlib.resources.files("tzdata").joinpath("zoneinfo")
            if root.is_dir():
                return lambda name: root.joinpath(*name.split("/")).read_bytes(), root.joinpath("tzdata.zi")
        except ModuleNotFoundError:
            pass
        for folder in TZPATH:
            if Path(folder).is_dir():
                return lambda name, f=folder: (Path(f) / name).read_bytes(), Path(folder) / "tzdata.zi"
        return None, None
    read, index = reader()
    if read is None:
        return (), frozenset()
    links: set[str] = set()
    try:
        for line in index.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[0] == "L":
                links.add(parts[2])
    except OSError:
        pass
    zones = []
    for name in sorted(available_timezones()):
        try:
            found = tzif_transitions(read(name))
        except OSError:
            continue
        if found is not None:
            zones.append((name, tuple(_moments(found)), found[1]))
    return tuple(zones), frozenset(links)


def zone_of(data: bytes) -> tuple[str | None, int]:
    """The IANA zone whose transitions a TZif file holds, and how many names of the database match it
    (a zone and its links). Two files of one zone differ in how far they reach: an old 32-bit file
    stops in 1901 and 2038, a "slim" one stops where its closing rule takes over. So:

    - both have transitions or neither has; without any, their one local time type (offset and
      abbreviation) is the same (a slim file's last type is that of its last written transition,
      which a file written further out passes, so it is not compared otherwise);
    - where both files have transitions, they are the same, abbreviations and all;
    - a transition of the file outside the zone's own is checked against the zone's rule;
    - the zone has no transition inside the span the file covers that the file lacks.
    """
    from datetime import datetime, timedelta, timezone
    from zoneinfo import ZoneInfo

    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)   # fromtimestamp refuses times before 1970 on Windows
    found = tzif_transitions(data)
    if found is None:
        return None, 0
    mine, last = _moments(found), found[1]
    times = {t for t, _ in mine}
    zones, links = _database()
    matches = []
    for name, theirs, their_last in zones:
        if (not mine) != (not theirs) or (not mine and their_last != last):
            continue
        if mine:
            start, end = max(mine[0][0], theirs[0][0]), min(mine[-1][0], theirs[-1][0])
            if [m for m in mine if start <= m[0] <= end] != [t for t in theirs if start <= t[0] <= end]:
                continue
            if any(mine[0][0] <= t <= mine[-1][0] and t not in times for t, _ in theirs):
                continue
            outside = [m for m in mine if not start <= m[0] <= end]
            if outside:
                zone = ZoneInfo(name)

                def local(t: int) -> Local:
                    at = (epoch + timedelta(seconds=t)).astimezone(zone)
                    return int(at.utcoffset().total_seconds()), at.tzname() or ""
                if any(local(t) != want for t, want in outside):
                    continue
        matches.append(name)
    if not matches:
        return None, 0

    def rank(name: str) -> tuple[int, int, int, str]:
        region = name.split("/", 1)[0]
        return (1 if name in links else 0, 0 if region in REGIONS else 1, name.count("/"), name)
    return min(matches, key=rank), len(matches)


class TzifParser:
    """``/etc/localtime``: the zone of the host as a compiled TZif file, and the host's name from
    ``hostname`` in the same folder. One record, as ``etc_timezone`` gives (artifact ``linux_tz``)."""
    name = "tzif"
    version = "1"
    artifacts = ("linux_tz",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if head[:4] == b"TZif" and name.lower() == "localtime" else 0.0

    def companions(self, name: str) -> dict[str, str]:
        return {"hostname": "hostname"} if name.lower() == "localtime" else {}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        return None   # the host name came from a file beside it

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            raw = handle.read(1 << 20)
        zone, count = zone_of(raw)
        if zone is None:
            yield ParseIssue("time_zone_not_known", "file:0", lost=1, sample=raw[-64:].decode("ascii", "replace"))
            return
        fields: dict[str, Any] = {"kind": "time_zone", "time_zone": zone, "zone_matches": count}
        host = ctx.companions.get("hostname")
        if host is not None:
            with host.open() as handle:
                name = handle.read(256).decode("utf-8", "replace").strip().split("\n", 1)[0].strip()
            if name:
                fields["host"] = name
        yield RawRecord("file:0", fields, raw)


# ---- macOS launchd ------------------------------------------------------------------------------------

class LaunchdPlistParser:
    name = "launchd_plist"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("launchd",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        if not re.search(r"/library/launch(?:agents|daemons)/[^/]+\.plist$", path):
            return 0.0
        return 0.9 if head.startswith(b"bplist00") or b"<plist" in head[:1024] else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        found = [r for r in self._records(raw, ctx) if isinstance(r, RawRecord)]
        return dict(found[0].fields) if found else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            raw = handle.read(FILE_MAX + 1)
        if len(raw) > FILE_MAX:
            yield ParseIssue("plist_too_large", "file:0", lost=1)
            return
        yield from self._records(raw, ctx)

    @staticmethod
    def _records(raw: bytes, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        import plistlib

        try:
            value = plistlib.loads(raw)       # refuses entity declarations (no external entities)
        except Exception as exc:              # noqa: BLE001 - any damage is one loss
            yield ParseIssue("plist_unreadable", "file:0", lost=1, sample=type(exc).__name__)
            return
        if not isinstance(value, dict):
            yield ParseIssue("plist_unreadable", "file:0", lost=1)
            return
        arguments = value.get("ProgramArguments")
        arguments = [str(a) for a in arguments] if isinstance(arguments, list) else []
        program = value.get("Program") or (arguments[0] if arguments else None)
        path = path_of(ctx.lineage)

        def flag(key: str) -> str | None:
            item = value.get(key)
            return None if item is None else ("true" if item is True else "false" if item is False else str(item))
        fields = {"kind": "launchd_job", "label": value.get("Label"), "program": str(program) if program else None,
                  "arguments": " ".join(arguments) or None, "run_at_load": flag("RunAtLoad"),
                  "keep_alive": flag("KeepAlive"), "disabled": flag("Disabled"), "run_as": value.get("UserName"),
                  "scope": "daemon" if "/launchdaemons/" in path else "agent", "user": _user_of(path),
                  "file": path.split("/", 1)[-1]}
        yield RawRecord("file:0", {k: v for k, v in fields.items() if v is not None}, raw)
