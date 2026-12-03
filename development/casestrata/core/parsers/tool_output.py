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
"""
from __future__ import annotations

import re
from typing import Any

import orjson

from casestrata.core.parsers import ParseContext
from casestrata.core.parsers.csvfile import CsvReading, header_of
from casestrata.core.parsers.lines import LineParser, head_lines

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
