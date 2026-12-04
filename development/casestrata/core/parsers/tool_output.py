"""What other tools made of the evidence: Hayabusa, Plaso and Eric Zimmerman's tools (docs/spec/
05_DESIGN_SPEC.md 5.10, 6.1). The files are read; the tools are never run.

Every parser here says ``origin = 'tool_output'``: the stream is a conversion someone else made, so a
time in it is at best ``external_tool`` / ``assumed`` (6.4 row 5) and its log units are of their own
scope, apart from the logs observed in the original (5.10).

Hayabusa (artifact ``hayabusa``): the CSV or JSONL timeline of detections, one row per detection.
Its columns are Timestamp, RuleTitle, Level, Computer, Channel, EventID, RecordID, Details,
ExtraFieldInfo (more with other profiles). A Hayabusa file holds only what its rules matched.

Plaso (artifact ``plaso``): psort's ``dynamic`` CSV (datetime, timestamp_desc, source, source_long,
message, parser, display_name, tag) and ``json_line`` output. The ``l2tcsv`` format, whose date and
time are in two columns, is not read.

Eric Zimmerman's tools (artifact ``ezt``): the CSV of EvtxECmd, PECmd, LECmd, JLECmd, SrumECmd
(network usage), MFTECmd ($MFT), AppCompatCacheParser, AmcacheParser (files, programs, drivers),
RECmd (batch), SBECmd, RBCmd and WxTCmd, told by their columns, and SQLECmd's, told by the name it
gives its files (its columns are each map's own); ``tool`` names which, and is the channel.
Their times are written without a zone and are UTC by the tools' documentation.

YARA (artifact ``yara``, Sprint 2B): what yara(1) wrote with ``-m -g -e -s`` when the yara adapter ran it,
one record per rule that matched with the strings it found. YARA writes no time.

Sprint 3:

    * ``tshark_objects`` and ``archive_manifest``: the JSON lines the engine wrote of the files tshark cut out of a
      capture (``--export-objects``) and 7-Zip extracted from an archive (ingest/tools.py, ``_manifest``): a line per
      file (``object``: its name, size, SHA-256, kind by its first bytes, the start of it when it looks like text),
      per file refused (``refused``: a link, a second name), the limit that was reached (``limit``), and for 7-Zip how
      a run that failed ended (``run_error``). The files themselves are not in it
    * ``capa_json``: capa's JSON document (``capa -j``), a record per rule that matched with its ATT&CK techniques
      and MBC behaviours; library rules are left out
    * ``readpst_mbox``: the mbox readpst wrote of a PST, read as the mbox parser reads one
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.csvfile import CsvReading, header_of
from casestrata.core.parsers.lines import UNPARSED, LineParser, head_lines
from casestrata.core.parsers.mail import MboxParser

HAYABUSA = frozenset({"Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID"})
PLASO = frozenset({"datetime", "timestamp_desc", "source", "source_long", "message", "parser"})
# tool -> the columns its CSV is known by
EZ_TOOLS = (
    ("EvtxECmd", frozenset({"RecordNumber", "EventRecordId", "TimeCreated", "EventId", "Channel", "Computer",
                            "MapDescription"})),
    ("PECmd", frozenset({"SourceFilename", "ExecutableName", "RunCount", "LastRun", "Hash"})),
    ("JLECmd", frozenset({"SourceFile", "AppId", "AppIdDescription", "TargetCreated", "TargetModified",
                          "TargetAccessed", "LocalPath"})),
    ("LECmd", frozenset({"SourceFile", "SourceCreated", "TargetCreated", "TargetModified", "TargetAccessed",
                         "LocalPath", "MachineID"})),
    ("SrumECmd", frozenset({"Timestamp", "ExeInfo", "BytesReceived", "BytesSent"})),
    ("MFTECmd", frozenset({"EntryNumber", "SequenceNumber", "ParentPath", "FileName", "Created0x10",
                           "LastModified0x10"})),
    # Phase F7: the tools that read what F2 to F4 read, for a case that holds their CSV instead
    ("AppCompatCacheParser", frozenset({"ControlSet", "CacheEntryPosition", "Path", "LastModifiedTimeUTC"})),
    ("AmcacheParser", frozenset({"ProgramId", "FileKeyLastWriteTimestamp", "SHA1", "FullPath"})),
    ("AmcacheParserPrograms", frozenset({"ProgramId", "KeyLastWriteTimestamp", "Name", "Publisher", "InstallDate"})),
    ("AmcacheParserDrivers", frozenset({"KeyName", "KeyLastWriteTimestamp", "DriverName", "DriverTimeStamp"})),
    ("RECmd", frozenset({"HivePath", "HiveType", "Description", "Category", "KeyPath", "ValueName", "ValueData",
                         "LastWriteTimestamp"})),
    ("SBECmd", frozenset({"BagPath", "Slot", "AbsolutePath", "ShellType", "LastWriteTime"})),
    ("RBCmd", frozenset({"SourceName", "FileType", "FileName", "FileSize", "DeletedOn"})),
    ("WxTCmd", frozenset({"Executable", "DisplayText", "StartTime", "EndTime", "ActivityType"})),
)
# SQLECmd writes one CSV per map, with the map's own columns; it is told by the name it gives the file:
# <yyyyMMddHHmmss>_<map name>_<the database>.csv
_SQLECMD = re.compile(r"\d{14}_([A-Za-z0-9]+(?:_[A-Za-z0-9]+)*)_[^\\/]+\.csv", re.I)


def ez_tool(columns: set[str], name: str = "") -> str | None:
    for tool, known in EZ_TOOLS:
        if known <= columns:
            return tool
    if _SQLECMD.fullmatch(name):
        return "SQLECmd"
    return None


class _ToolCsv(CsvReading):
    origin = "tool_output"


class HayabusaCsvParser(_ToolCsv):
    name = "hayabusa_csv"
    version = "1"
    artifacts = ("hayabusa",)

    def sniff(self, head: bytes, name: str) -> float:
        found = header_of(head)
        return 0.9 if found and HAYABUSA <= set(found[0]) else 0.0


class PlasoCsvParser(_ToolCsv):
    name = "plaso_csv"
    version = "1"
    artifacts = ("plaso",)

    def sniff(self, head: bytes, name: str) -> float:
        found = header_of(head)
        return 0.9 if found and PLASO <= set(found[0]) else 0.0


class EzToolsCsvParser(_ToolCsv):
    name = "ezt_csv"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("ezt",)

    def sniff(self, head: bytes, name: str) -> float:
        found = header_of(head)
        return 0.9 if found and ez_tool(set(found[0]), name) else 0.0

    def row(self, fields: dict[str, Any], ctx: ParseContext) -> dict[str, Any]:
        fields["tool"] = ez_tool(set(fields), ctx.name)
        if fields["tool"] == "SQLECmd":
            hit = _SQLECMD.fullmatch(ctx.name)
            fields["sqlecmd_map"] = hit[1] if hit else None
        if fields["tool"] == "MFTECmd" and fields.get("FileName"):
            parent = (fields.get("ParentPath") or "").rstrip("\\")
            fields["FullPath"] = f"{parent}\\{fields['FileName']}" if parent else fields["FileName"]
        return fields


TSHARK = frozenset({"frame.time_epoch", "ip.src", "ip.dst", "tcp.stream"})


def _first(fields: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = fields.get(name)
        if value not in (None, ""):
            return value
    return None


def _flag(value: Any) -> bool:
    """A boolean field of tshark: ``1``, or ``True`` in some versions."""
    return str(value or "").strip().lower() in ("1", "true")


def tshark_kind(fields: dict[str, Any]) -> str:
    """What a frame of tshark's field output is a sign of, by the fields that are filled: the ``kind`` the
    mappings of ``tshark`` go by. Which way a frame goes is kept: a reply (DNS answer, HTTP response, the
    server's certificate) comes from the server, and is never read as the client asking."""
    if _first(fields, "dns.qry.name"):
        return "dns_response" if _flag(fields.get("dns.flags.response")) else "dns"
    if _first(fields, "http.request.method"):
        return "http"
    if _first(fields, "http.response.code"):
        return "http_response"
    handshake = str(fields.get("tls.handshake.type") or "").split(",")[0].strip()
    if handshake == "1":
        return "tls"            # the client hello, with or without a server name: not a conversation again
    if handshake or _first(fields, "x509ce.dNSName"):
        return "tls_server"
    if _first(fields, "smb2.filename", "smb.file"):
        return "smb"
    if _first(fields, "tcp.srcport"):
        return "tcp"
    if _first(fields, "udp.srcport"):
        return "udp"
    return "frame"


class TsharkCsvParser(_ToolCsv):
    """tshark's field output (``-T fields -E header=y -E separator=,``) as the ``tshark`` adapter asks for it
    (ingest/tools.py): one row per frame its display filter kept. The address and port of IPv4 and IPv6,
    TCP and UDP are put in one place each, and ``kind`` says which of DNS, HTTP, TLS, SMB or a TCP or UDP
    conversation the frame is."""
    name = "tshark_csv"
    version = "1"
    artifacts = ("tshark",)

    def sniff(self, head: bytes, name: str) -> float:
        found = header_of(head)
        return 0.9 if found and TSHARK <= set(found[0]) else 0.0

    def row(self, fields: dict[str, Any], ctx: ParseContext) -> dict[str, Any]:
        fields["src_ip"] = _first(fields, "ip.src", "ipv6.src")
        fields["dst_ip"] = _first(fields, "ip.dst", "ipv6.dst")
        fields["src_port"] = _first(fields, "tcp.srcport", "udp.srcport")
        fields["dst_port"] = _first(fields, "tcp.dstport", "udp.dstport")
        fields["kind"] = tshark_kind(fields)
        fields["smb_file"] = _first(fields, "smb2.filename", "smb.file")
        fields["tls_name"] = _first(fields, "tls.handshake.extensions_server_name", "x509ce.dNSName")
        fields["dns_answer"] = _first(fields, "dns.a", "dns.aaaa", "dns.cname")
        return fields


class _ToolJson(LineParser):
    origin = "tool_output"
    keys: frozenset[str] = frozenset()

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 2)
        try:
            first = orjson.loads(lines[0]) if lines else None
        except orjson.JSONDecodeError:
            return 0.0
        return 0.9 if isinstance(first, dict) and self.keys <= set(first) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        try:
            value = orjson.loads(text)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None


class HayabusaJsonParser(_ToolJson):
    """Hayabusa's JSONL keeps Details as an object; ``Details_text`` writes it as the CSV does
    (``key: value | key: value``), beside it."""
    name = "hayabusa_json"
    version = "1"
    artifacts = ("hayabusa",)
    keys = HAYABUSA

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        value = super().line(text, ctx, state)
        if value is not None and isinstance(value.get("Details"), dict):
            value["Details_text"] = " | ".join(f"{k}: {v}" for k, v in value["Details"].items())
        return value


class PlasoJsonParser(_ToolJson):
    name = "plaso_json"
    version = "1"
    artifacts = ("plaso",)
    keys = frozenset({"timestamp", "timestamp_desc", "data_type"})  # timestamp: microseconds since the epoch


# yara(1) with -m -g -e -s, as the yara adapter asks for it (ingest/tools.py), writes per rule that matched
#   <namespace>:<rule> [<tags>] [<meta>] <target>
# and below it, per string found, ``0x<offset>:$<id>: <data>``. Tags and meta are written as ``[]`` when
# there are none, so both brackets are always there: a line without them is no match line. A meta value is
# quoted and may hold ``]``. A namespace is what the person wrote before a rule file's path (``my-rules:...``);
# the data of a string is its bytes as found, so it may hold a line break: a line under a string that is no
# rule line and no string line goes on with that string. The bytes are not always UTF-8 (a path in the
# console's code page, the bytes of a match): what is not is read as U+FFFD, the raw bytes stay as they were.
YARA_RULE = re.compile(r"(?:(?P<namespace>[^\s:\[\]]+):)?(?P<rule>[A-Za-z_]\w*)"
                       r" \[(?P<tags>[\w,]*)\]"
                       r" \[(?P<meta>(?:[^\]\"]|\"(?:[^\"\\]|\\.)*\")*)\]"
                       r" (?P<target>\S.*)")
YARA_STRING = re.compile(r"0x(?P<offset>[0-9a-fA-F]+):(?P<id>\$\w*): ?(?P<data>.*)")
YARA_NAME = "yara.txt"
YARA_KEPT = 50        # strings kept in the fields of one match (all of them stay in its raw bytes)
YARA_DATA = 200       # characters kept of the data of one string
YARA_BLOCK = 1 << 20  # bytes of one match with its strings: past it the rest are kept as their own records


def _yara_block(text: str) -> dict[str, Any] | None:
    """The fields of one match: its rule line and the string lines under it. None: the first line is no
    rule line."""
    lines = [line.rstrip("\r") for line in text.split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    hit = YARA_RULE.fullmatch(lines[0]) if lines else None
    if hit is None or YARA_STRING.fullmatch(lines[0]):
        return None
    strings: list[dict[str, Any]] = []
    count = 0
    for line in lines[1:]:
        found = YARA_STRING.fullmatch(line)
        if found is None:
            if not count:
                return None               # a line under the rule line before any string: no match yara writes
            if count <= YARA_KEPT:        # the data of the string above went on past a line break
                last = strings[-1]
                last["data"] = (last["data"] + "\n" + line)[:YARA_DATA]
            continue
        count += 1
        if len(strings) < YARA_KEPT:
            strings.append({"offset": int(found["offset"], 16), "id": found["id"],
                            "data": found["data"][:YARA_DATA]})
    return {"kind": "match", "tool": "yara", "rule": hit["rule"], "namespace": hit["namespace"] or "default",
            "tags": hit["tags"] or "", "meta": hit["meta"] or "", "target": hit["target"],
            "string_count": count, "strings": strings}


def _yara_text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace").lstrip("﻿")


class YaraOutputParser:
    """What yara(1) wrote when the yara adapter ran it on one stream (Sprint 2B): one record per rule that
    matched, its raw bytes the rule line with the string lines under it. ``target`` is the path of the copy
    the tool was given, not where the stream is; the stream is the one this output is under (its parent).
    A run that matched nothing writes nothing, and is no stream at all (the engine records the run)."""
    name = "yara_output"
    version = "2"     # 2 (patch 7-1): any bytes, a namespace with a hyphen, a string's data past a line break
    artifacts = ("yara",)
    origin = "tool_output"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        if name.lower() != YARA_NAME:
            return 0.0
        first = _yara_text(head.split(b"\n", 1)[0]).rstrip("\r")
        return 0.9 if _yara_block(first) is not None else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        return _yara_block(_yara_text(raw))

    def parse(self, src: Any, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        block: list[tuple[int, bytes]] = []

        def flush() -> Iterator[RawRecord | ParseIssue]:
            if not block:
                return
            offset, raw = block[0][0], b"".join(piece for _, piece in block)
            block.clear()
            ref = f"off:{offset}"
            fields = self.fields_of(raw, ctx)
            if fields is None:
                text = _yara_text(raw).strip()
                yield ParseIssue(UNPARSED, ref, severity="degraded", sample=text[:120])
                fields = {"text": text}
            yield RawRecord(ref, fields, raw)

        size = 0
        in_string = False        # the line before was a string of a match (or went on with one)
        with src.open() as handle:
            offset = 0
            for piece in iter(lambda: handle.readline(YARA_BLOCK), b""):
                text = _yara_text(piece).rstrip("\r\n")
                if YARA_STRING.fullmatch(text) is not None:
                    starts, in_string = False, True
                elif in_string and YARA_RULE.fullmatch(text) is None:
                    starts = False       # the data of that string went on past a line break
                else:
                    starts, in_string = True, False
                if block and (starts or size + len(piece) > YARA_BLOCK):
                    yield from flush()
                    size = 0
                block.append((offset, piece))
                size += len(piece)
                offset += len(piece)
            yield from flush()


class _Manifest(LineParser):
    """A file of JSON lines the engine wrote of what a program cut out (Sprint 3), known by its name alone."""
    origin = "tool_output"
    names: tuple[str, ...] = ()

    def sniff(self, head: bytes, name: str) -> float:
        if name.lower() not in self.names:
            return 0.0
        lines = head_lines(head, 2)
        try:
            first = orjson.loads(lines[0]) if lines else None
        except orjson.JSONDecodeError:
            return 0.0
        return 0.9 if isinstance(first, dict) and isinstance(first.get("kind"), str) and "tool" in first else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        try:
            value = orjson.loads(text)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) and isinstance(value.get("kind"), str) else None


class TsharkObjectsParser(_Manifest):
    name = "tshark_objects"
    version = "1"
    artifacts = ("tshark_objects",)
    names = ("tshark_objects.jsonl",)


class ArchiveManifestParser(_Manifest):
    name = "archive_manifest"
    version = "1"
    artifacts = ("archive_manifest",)
    names = ("7z_manifest.jsonl",)


CAPA_NAME = "capa.json"
CAPA_MAX = 256 * 2**20       # bytes of capa's document read: more is said, not cut
CAPA_TEXT = 300              # characters kept of a rule's name, namespace and lists


def _capa_list(items: Any, *names: str) -> str:
    """capa's ATT&CK or MBC entries of a rule as one text: ``T1055 Process Injection, ...``."""
    out = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict):
            words = [str(item.get(n)) for n in ("id", *names) if item.get(n)]
            if words:
                out.append(" ".join(words))
        elif isinstance(item, str):
            out.append(item)
    return ", ".join(out)[:CAPA_TEXT]


class CapaJsonParser:
    """capa's JSON document (``capa -j``, its result document): ``meta`` (the sample's hashes, the format and
    arch it found) and ``rules``, each rule that matched with its ``meta`` (name, namespace, ``attack``, ``mbc``,
    ``lib``) and where it matched (``matches``). A record per rule; a library rule (``lib``), which only helps
    other rules, is left out. capa writes no time."""
    name = "capa_json"
    version = "1"
    artifacts = ("capa",)
    origin = "tool_output"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        if name.lower() != CAPA_NAME or not head.lstrip().startswith(b"{"):
            return 0.0
        return 0.9 if b'"meta"' in head[:65536] or b'"rules"' in head[:65536] else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def parse(self, src: Any, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            data = handle.read(CAPA_MAX + 1)
        if len(data) > CAPA_MAX:
            yield ParseIssue("tool_output_too_large", "file:0", lost=1)
            return
        try:
            document = orjson.loads(data)
        except orjson.JSONDecodeError:
            document = None
        rules = document.get("rules") if isinstance(document, dict) else None
        if not isinstance(rules, dict):
            yield ParseIssue("not_capa_json", "file:0", lost=1, sample=data[:120].decode("utf-8", "replace"))
            return
        meta = document.get("meta") if isinstance(document.get("meta"), dict) else {}
        sample = meta.get("sample") if isinstance(meta.get("sample"), dict) else {}
        analysis = meta.get("analysis") if isinstance(meta.get("analysis"), dict) else {}
        for n, rule in enumerate(sorted(rules)):
            value = rules[rule] if isinstance(rules[rule], dict) else {}
            about = value.get("meta") if isinstance(value.get("meta"), dict) else {}
            if about.get("lib") is True:
                continue
            matches = value.get("matches")
            fields = {"kind": "capability", "tool": "capa", "rule": str(about.get("name") or rule)[:CAPA_TEXT],
                      "namespace": str(about.get("namespace") or "")[:CAPA_TEXT],
                      "attack": _capa_list(about.get("attack"), "technique", "subtechnique"),
                      "mbc": _capa_list(about.get("mbc"), "objective", "behavior", "method"),
                      "matches": len(matches) if isinstance(matches, (list, dict)) else 0,
                      "sha256": str(sample.get("sha256") or "")[:64],
                      "format": str(analysis.get("format") or "")[:40]}
            yield RawRecord(f"rule:{n}", fields, orjson.dumps(fields))


class ReadpstMboxParser(MboxParser):
    """The mbox readpst wrote of an Outlook PST or OST (the readpst adapter): its folders one after the other, each
    message read as the mbox parser reads one. A tool's output: the stream is under the PST."""
    name = "readpst_mbox"
    version = "1"
    origin = "tool_output"

    def sniff(self, head: bytes, name: str) -> float:
        return super().sniff(head, name) if name.lower() == "readpst.mbox" else 0.0
