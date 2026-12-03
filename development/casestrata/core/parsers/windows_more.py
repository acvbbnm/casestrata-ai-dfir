"""Windows artifacts beyond the event logs and the registry (docs/spec/05_DESIGN_SPEC.md 6.1.1, F2 to F4).

Each is written from a public description of its layout (13.3):

    recentfilecache   RecentFileCache.bcf (Windows 7): the programs it lists, in order. No times
    task_xml          a scheduled task's XML (System32\\Tasks): registration date (local time), author,
                      the commands it runs, the account, hidden or not. A document with a DTD is refused
    wmi_repository    the WMI repository's OBJECTS.DATA: event consumers, filters and bindings found by
                      their class names (carved, so ``partial_interpretation``, info, every time)
    recycle_bin       a Recycle Bin $I file (Windows Vista on, versions 1 and 2): original path, size,
                      when it was deleted, and the $R file that holds the content
    powershell_history  PSReadLine's ConsoleHost_history.txt: one command a line, the user from the
                      path. No times: PSReadLine keeps none
    setupapi          setupapi.dev.log: each device install section, its device and start time (local)
    wer               a Windows Error Reporting .wer report: the program, its path, when it failed
    w3c               W3C extended logs (IIS): the fields the #Fields header names; times are UTC
    mplog             Defender's MPLog: the lines that start with a time
    pca               Windows 11's Program Compatibility Assistant files (appcompat\\pca): PcaAppLaunchDic.txt
                      (path|last launch) and PcaGeneralDb0/1.txt (time|status|path|description|vendor|
                      version|program id|exit code); times are UTC
"""
from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.lines import SKIP, LineParser, head_lines

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

FILE_MAX = 64 * 2**20          # a whole-file artifact read at once is no larger
FT_EPOCH = 116444736000000000


def _whole(src: SpooledSource, limit: int = FILE_MAX) -> bytes:
    with src.open() as handle:
        return handle.read(limit + 1)


def _filetime(data: bytes, at: int) -> int | None:
    if len(data) < at + 8:
        return None
    value = struct.unpack_from("<Q", data, at)[0]
    return value if 10_000_000 * 86400 * 365 < value < FT_EPOCH + 10_000_000 * 86400 * 365 * 430 else None


def _user_of(path: str) -> str | None:
    hit = re.search(r"/users/([^/]+)/", path.replace("\\", "/").lower()) or \
        re.search(r"/home/([^/]+)/", path.replace("\\", "/").lower())
    return hit[1] if hit and hit[1] not in ("public", "default", "all users") else None


class _Whole:
    """A parser of one file at a time (raw: the file as it is)."""
    origin = "original"
    fidelity = "structured"

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        from casestrata.core.accessor.source import SpooledSource as _Source
        import hashlib as _hashlib

        found = [r for r in self.parse(_Source(_hashlib.sha256(raw).digest(), len(raw), raw), ctx)
                 if isinstance(r, RawRecord)]
        return dict(found[0].fields) if len(found) == 1 else None


# ---- RecentFileCache.bcf ---------------------------------------------------------------------------

class RecentFileCacheParser(_Whole):
    name = "recentfilecache"
    version = "1"
    artifacts = ("recentfilecache",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower() == "recentfilecache.bcf" and len(head) >= 20 else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        return None   # the raw record is the whole file: the entries are not one record

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        data = _whole(src, FILE_MAX)
        if len(data) > FILE_MAX:   # past what is read whole: said, and only that much is read
            yield ParseIssue("file_too_large", "file:0", lost=1, sample=f"more than {FILE_MAX} bytes")
            data = data[:FILE_MAX]
        at, position = 20, 0
        while at + 4 <= len(data):
            length = struct.unpack_from("<I", data, at)[0]
            end = at + 4 + length * 2
            if length == 0 or length > 32767 or end + 2 > len(data):
                yield ParseIssue("entry_unreadable", f"off:{at}", lost=1)
                return
            path = data[at + 4:end].decode("utf-16-le", "replace")
            fields = {"kind": "recentfilecache", "path": path, "position": position}
            yield RawRecord(f"off:{at}", fields, data[at:end + 2])
            at, position = end + 2, position + 1


# ---- scheduled task XML ----------------------------------------------------------------------------

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


class TaskXmlParser(_Whole):
    name = "task_xml"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("task_xml",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        if "/windows/system32/tasks/" not in path and "/windows/syswow64/tasks/" not in path:
            return 0.0
        text = _text(head)
        return 0.9 if "<Task" in text else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        import xml.etree.ElementTree as ET

        raw = _whole(src, FILE_MAX)
        if len(raw) > FILE_MAX:   # past what is read whole: said, and only that much is read
            yield ParseIssue("file_too_large", "file:0", lost=1, sample=f"more than {FILE_MAX} bytes")
            raw = raw[:FILE_MAX]
        text = _text(raw)
        if "<!DOCTYPE" in text or "<!ENTITY" in text:
            yield ParseIssue("dtd_refused", "task:0", lost=1)
            return
        try:   # decoded already: the declaration's encoding (UTF-16) is no longer true of it
            root = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("﻿")))
        except ET.ParseError as exc:
            yield ParseIssue("not_task_xml", "task:0", lost=1, sample=str(exc)[:200])
            return
        below = ctx.lineage.replace("\\", "/")
        at = below.lower().find("/tasks/")      # KAPE keeps System32/Tasks, Velociraptor and others may not
        fields: dict[str, Any] = {"kind": "task", "task": "\\" + below[at + 7:].replace("/", "\\") if at >= 0 else ctx.name}
        commands, triggers = [], []
        for node in root.iter():
            tag = _local(node.tag)
            value = (node.text or "").strip()
            if tag == "Date" and _local(_parent_tag(root, node)) == "RegistrationInfo":
                fields["registered"] = value
            elif tag in ("Author", "Description", "URI", "UserId", "RunLevel", "Hidden", "Enabled", "LogonType"):
                fields.setdefault(tag.lower(), value)
            elif tag == "Exec":
                command = next((c.text or "" for c in node if _local(c.tag) == "Command"), "").strip()
                arguments = next((c.text or "" for c in node if _local(c.tag) == "Arguments"), "").strip()
                commands.append(f"{command} {arguments}".strip())
            elif tag == "ComHandler":
                clsid = next((c.text or "" for c in node if _local(c.tag) == "ClassId"), "").strip()
                commands.append(f"com:{clsid}")
            elif tag.endswith("Trigger") and tag != "Triggers":
                triggers.append(tag)
        if "uri" in fields:
            fields["task"] = fields["uri"]
        fields["commands"] = commands
        fields["command"] = commands[0] if commands else None
        fields["triggers"] = triggers
        yield RawRecord("task:0", fields, raw)


def _parent_tag(root: Any, node: Any) -> str:
    for parent in root.iter():
        if node in list(parent):
            return parent.tag
    return ""


def _text(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if len(raw) > 1 and raw[1:2] == b"\x00":
        return raw.decode("utf-16-le", "replace")
    return raw.decode("utf-8", "replace")


# ---- WMI repository ---------------------------------------------------------------------------------

WMI_CLASSES = (b"CommandLineEventConsumer", b"ActiveScriptEventConsumer", b"__EventFilter",
               b"__FilterToConsumerBinding", b"LogFileEventConsumer", b"NTEventLogEventConsumer",
               b"SMTPEventConsumer")
WMI_DEFAULT = ("SCM Event Log Consumer", "BVTConsumer", "SCM Event Log Filter", "BVTFilter")   # what Windows has
CHUNK = 16 * 2**20
WINDOW = 4096


class WmiRepositoryParser:
    name = "wmi_repository"
    version = "1"
    artifacts = ("wmi_repository",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower() == "objects.data" else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        return _wmi_fields(raw)

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        yield ParseIssue("partial_interpretation", severity="info", sample="event subscriptions found by class name")
        pattern = re.compile(b"|".join(re.escape(c) + b"|" + re.escape(c.decode().encode("utf-16-le"))
                                       for c in WMI_CLASSES))
        with src.open() as handle:
            base, tail = 0, b""
            piece = handle.read(CHUNK)
            while piece:
                after = handle.read(CHUNK)
                data, start = tail + piece, base - len(tail)
                for hit in pattern.finditer(data):
                    # a match too near the end is met again at the start of the next piece
                    if after and hit.start() + WINDOW > len(data):
                        continue
                    window = data[hit.start():hit.start() + WINDOW]
                    fields = _wmi_fields(window)
                    if fields:
                        yield RawRecord(f"off:{start + hit.start()}", fields, window)
                tail = data[-WINDOW:] if after else b""
                base += len(piece)
                piece = after


def _strings(data: bytes) -> list[str]:
    found = [m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{4,}", data)]
    found += [m.decode("utf-16-le") for m in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", data)]
    return found


def _wmi_fields(window: bytes) -> dict[str, Any] | None:
    """What follows a class name in OBJECTS.DATA: the instance's strings (ASCII or UTF-16)."""
    cls = next((c.decode() for c in WMI_CLASSES
                if window.startswith(c) or window.startswith(c.decode().encode("utf-16-le"))), None)
    if cls is None:
        return None
    wide = window.startswith(cls.encode("utf-16-le"))
    body = window[len(cls) * (2 if wide else 1):WINDOW]
    rest = [s for s in _strings(body) if s != cls][:16]
    if not rest:
        return None
    fields: dict[str, Any] = {"kind": "wmi_" + ("binding" if "Binding" in cls else "filter" if "Filter" in cls else "consumer"),
                              "class": cls, "strings": rest}
    query = next((s for s in rest if s.upper().startswith("SELECT ")), None)
    command = next((s for s in rest if re.search(r"\.(exe|ps1|vbs|js|bat|cmd)\b|powershell|cmd /c", s, re.I)), None)
    if query:
        fields["query"] = query
    if command:
        fields["command"] = command
    fields["name"] = next((s for s in rest if s != query and s != command), None)
    fields["default"] = any(d in rest for d in WMI_DEFAULT)
    return fields


# ---- Recycle Bin $I ------------------------------------------------------------------------------

class RecycleBinParser(_Whole):
    name = "recycle_bin"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "2"   # 2: the $R's lineage, beside its name (F17)
    artifacts = ("recycle_bin",)

    def sniff(self, head: bytes, name: str) -> float:
        if not name.upper().startswith("$I") or len(head) < 24:
            return 0.0
        return 0.9 if struct.unpack_from("<Q", head, 0)[0] in (1, 2) else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        data = _whole(src, 1 << 16)
        if len(data) > 1 << 16:   # past what is read whole: said, and only that much is read
            yield ParseIssue("file_too_large", "file:0", lost=1, sample=f"more than {1 << 16} bytes")
            data = data[:1 << 16]
        version = struct.unpack_from("<Q", data, 0)[0] if len(data) >= 8 else 0
        if version == 1 and len(data) >= 24 + 2:
            path = data[24:24 + 520].decode("utf-16-le", "replace").split("\x00", 1)[0]
        elif version == 2 and len(data) >= 28:
            length = struct.unpack_from("<I", data, 24)[0]
            path = data[28:28 + length * 2].decode("utf-16-le", "replace").rstrip("\x00")
        else:
            yield ParseIssue("not_recycle_info", "file:0", lost=1, sample=data[:16].hex())
            return
        fields = {"kind": "recycled", "path": path, "size": struct.unpack_from("<Q", data, 8)[0],
                  "deleted": _filetime(data, 16), "version": version, "content_file": "$R" + ctx.name[2:],
                  # where the deleted file itself is in the collection: the $R next to this $I (F17)
                  "content_lineage": ctx.lineage[:len(ctx.lineage) - len(ctx.name)] + "$R" + ctx.name[2:]
                  if ctx.lineage.endswith(ctx.name) else None,
                  "sid": next((p for p in ctx.lineage.replace("\\", "/").split("/") if p.upper().startswith("S-1-")), None)}
        yield RawRecord("file:0", {k: v for k, v in fields.items() if v is not None}, data)


# ---- line-based Windows logs -------------------------------------------------------------------------

class PowerShellHistoryParser(LineParser):
    name = "powershell_history"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("powershell_history",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower() == "consolehost_history.txt" else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"user": _user_of(ctx.lineage)}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        fields = {"kind": "ps_command", "command": text}
        user = state.get("user") if "user" in state else _user_of(ctx.lineage)
        if user:
            fields["user"] = user
        return fields


_SETUP_HEAD = re.compile(r">>>\s+\[(?P<what>.*)\]\s*$")
_SETUP_START = re.compile(r">>>\s+Section start (?P<when>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)")


class SetupApiParser(LineParser):
    name = "setupapi"
    version = "1"
    artifacts = ("setupapi",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower().startswith("setupapi") and name.lower().endswith(".log") else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        head = _SETUP_HEAD.match(text)
        if head:
            state["what"] = head["what"]
            return {"kind": "section", "text": text}
        start = _SETUP_START.match(text)
        if start and state.get("what"):
            what = state["what"]
            device = what.split(" - ", 1)[1] if " - " in what else None
            return {"kind": "device_install", "section": what, "device": device, "started": start["when"]}
        return {"kind": "line", "text": text}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """None: what a line means depends on the lines before it (a device's section header and its start line), which renormalize does not
        have; the fields stored when the stream was read are kept."""
        return None


class WerParser(_Whole):
    name = "wer"
    version = "1"
    artifacts = ("wer",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower().endswith(".wer") and "Version=" in _text(head)[:64] else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        raw = _whole(src, FILE_MAX)
        if len(raw) > FILE_MAX:   # past what is read whole: said, and only that much is read
            yield ParseIssue("file_too_large", "file:0", lost=1, sample=f"more than {FILE_MAX} bytes")
            raw = raw[:FILE_MAX]
        pairs: dict[str, str] = {}
        for line in _text(raw).splitlines():
            key, sep, value = line.partition("=")
            if sep:
                pairs.setdefault(key.strip(), value.strip())
        if "EventType" not in pairs and "AppName" not in pairs:
            yield ParseIssue("not_wer", "file:0", lost=1)
            return
        sig = {pairs.get(f"Sig[{i}].Name", ""): pairs.get(f"Sig[{i}].Value") for i in range(10)}
        time = pairs.get("EventTime")
        fields = {"kind": "wer_report", "event": pairs.get("EventType"), "app_name": pairs.get("AppName"),
                  "app_path": pairs.get("AppPath"), "report_id": pairs.get("ReportIdentifier"),
                  "time": int(time) if time and time.isdigit() else None,
                  "module": sig.get("Fault Module Name") or sig.get("Faulting module name"),
                  "exception": sig.get("Exception Code")}
        yield RawRecord("file:0", {k: v for k, v in fields.items() if v is not None}, raw)


class W3cParser(LineParser):
    name = "w3c"
    version = "1"
    artifacts = ("w3c",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 6)
        return 0.85 if any(line.startswith("#Fields:") for line in lines) and \
            any(line.startswith(("#Software:", "#Version:")) for line in lines) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        if text.startswith("#"):
            if text.startswith("#Fields:"):
                state["fields"] = text[len("#Fields:"):].split()
            return SKIP
        names = state.get("fields")
        if not names:
            return None
        values = text.split(" ")
        if len(values) != len(names):
            return None
        fields = {n: (None if v == "-" else v.replace("+", " ") if n == "cs(User-Agent)" else v)
                  for n, v in zip(names, values)}
        if fields.get("date") and fields.get("time"):
            fields["timestamp"] = f"{fields['date']}T{fields['time']}Z"
        fields["kind"] = "w3c"
        return fields


_MPLOG = re.compile(r"(?P<when>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(?P<text>.*)")


class MpLogParser(LineParser):
    name = "mplog"
    version = "2"   # 2: a line is a detection, a scan, an exclusion change or another line (F14)
    artifacts = ("mplog",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower().startswith("mplog") and name.lower().endswith(".log") else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _MPLOG.match(text.lstrip("﻿"))
        if not hit:
            state["_quiet"] = True
            return None
        message = hit["text"]
        threat = re.search(r"(?:Threat|threat)\s*(?:Name)?\s*[:=]\s*(\S+)", message)
        path = re.search(r"([A-Za-z]:\\[^\"<>|\r\n]+?\.(?:exe|dll|ps1|bat|vbs|js|sys))", message)
        upper = message.upper()
        kind = "mplog"
        if "EXCLUSION" in upper:
            kind = "exclusion"
        elif threat or "DETECTION" in upper or "DETECTED" in upper:
            kind = "detection"
        elif "SCAN" in upper and any(w in upper for w in ("START", "BEGIN", "END", "COMPLETE", "FINISH", "CANCEL")):
            kind = "scan"
        return {"kind": kind, "time": hit["when"], "message": message,
                **({"threat": threat[1]} if threat else {}), **({"path": path[1]} if path else {})}


# ---- Program Compatibility Assistant (Windows 11 22H2 on) -----------------------------------------------

_PCA_TIME = re.compile(r"(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)")


class PcaParser(LineParser):
    """``PcaAppLaunchDic.txt``: one program a line, ``path|last launch time``; ``PcaGeneralDb0.txt``
    and ``PcaGeneralDb1.txt``: ``time|run status|path|description|vendor|version|program id|exit code``.
    The times are UTC, as the public descriptions of the files say; the mapping reads them so (``format: utc``)."""
    name = "pca"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("pca",)

    def sniff(self, head: bytes, name: str) -> float:
        low = name.lower()
        return 0.9 if low == "pcaapplaunchdic.txt" or re.fullmatch(r"pcageneraldb\d\.txt", low) else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"log": ctx.name.lower()}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        parts = text.split("|")
        def when(value: str) -> str | None:
            hit = _PCA_TIME.fullmatch(value.strip())
            return f"{hit[1]}T{hit[2]}" if hit else None     # UTC by the format: the mapping says so
        if state["log"].startswith("pcaapplaunchdic") and len(parts) == 2:
            return {"kind": "launch", "log": state["log"], "path": parts[0], "time": when(parts[1])}
        if len(parts) >= 8:
            fields = {"kind": "general", "log": state["log"], "time": when(parts[0]), "status": parts[1], "path": parts[2],
                      "description": parts[3], "vendor": parts[4], "version": parts[5], "program_id": parts[6],
                      "exit_code": parts[7]}
            return {k: v for k, v in fields.items() if v not in (None, "")}
        return None

