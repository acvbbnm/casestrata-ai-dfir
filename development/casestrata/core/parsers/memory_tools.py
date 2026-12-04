"""What memory analysis tools made of a memory image (design spec 6.1.1, F7; decision 24). CaseStrata
does not read a memory image itself: a person runs Volatility or MemProcFS on it and adds what they
wrote. These are tool outputs (5.10): their times are at best ``assumed``, and what is not in them is no
evidence that it was not in memory.

    volatility      Volatility 3 in every renderer it has: JSON (an array of rows; a tree plugin's
                    children under ``__children``), JSON lines, CSV, and the text tables of ``quick`` (tabs)
                    and ``pretty`` (`` | ``); Volatility 2's text tables (a header line, then a line of
                    dashes whose runs give the columns)
    memprocfs       MemProcFS's forensic CSV files (process.csv, net.csv, timeline_*.csv)

The output does not say which plugin wrote it, so the plugin is told by the columns (``PLUGINS``),
with the file name as a hint. Every row gives the values its mappings read under ``cs_`` (``cs_pid``,
``cs_name``, ``cs_created`` ...), whatever the tool and version called the column, next to the row's
own fields. A row of a plugin not known here is kept with its columns (``plugin: row``).

Version 2 (Sprint 2B): what the ``vol3`` adapter writes (core/ingest/tools.py) is the rows of several plugins
in one file of JSON lines, each with the plugin that printed it (``__plugin``, ``windows.pslist``). Such a row
is of that plugin (``PLUGIN_ROWS``; one not listed is told by its columns), and keeps its name as
``vol_plugin``. A file without that key is read as before.
"""
from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import HEAD_BYTES, ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.cloud_more import address

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

FILE_MAX = 256 * 2**20

# plugin -> the columns it is known by (lower case; any one set of them is enough)
PLUGINS: tuple[tuple[str, tuple[frozenset[str], ...]], ...] = (
    ("netscan", (frozenset({"localaddr", "foreignaddr", "pid"}), frozenset({"local address", "foreign address", "pid"}),
                 frozenset({"srcaddr", "dstaddr", "pid"}))),
    ("malfind", (frozenset({"pid", "protection", "hexdump"}), frozenset({"pid", "start vpn", "protection"}))),
    ("svcscan", (frozenset({"name", "binary", "state", "start"}), frozenset({"service name", "binary path"}))),
    ("dlllist", (frozenset({"pid", "base", "path", "loadtime"}), frozenset({"pid", "base", "path", "name", "size"}))),
    ("cmdline", (frozenset({"pid", "process", "args"}), frozenset({"pid", "command line"}))),
    ("bash", (frozenset({"pid", "process", "commandtime", "command"}),)),
    ("process", (frozenset({"pid", "ppid", "imagefilename"}), frozenset({"pid", "ppid", "comm"}),
                 frozenset({"pid", "ppid", "name", "start"}), frozenset({"pid", "ppid", "shortname", "createtime"}))),
    ("timeline", (frozenset({"time", "type", "action", "pid", "text"}),)),
)


# Volatility 3's plugin names (their last part) -> the plugin their rows are read as
PLUGIN_ROWS = {"pslist": "process", "pstree": "process", "psscan": "process", "cmdline": "cmdline",
               "netscan": "netscan", "netstat": "netscan", "malfind": "malfind", "svcscan": "svcscan",
               "dlllist": "dlllist", "bash": "bash"}
NAMED = "__plugin"


def plugin_of(columns: set[str]) -> str | None:
    low = {c.lower() for c in columns}
    for plugin, known in PLUGINS:
        if any(k <= low for k in known):
            return plugin
    return None


def _get(row: dict[str, Any], *names: str) -> Any:
    low = {k.lower(): v for k, v in row.items()}
    for name in names:
        value = low.get(name.lower())
        if value not in (None, "", "-", "N/A", "n/a"):
            return value
    return None


def _when(value: Any) -> Any:
    """A time as the tools write it, in a form the Timeliner reads: ``2022-10-22 10:11:12.000000 UTC``
    (Volatility 3's text), ``2022-10-22 10:11:12 UTC+0000`` (Volatility 2)."""
    if not isinstance(value, str):
        return value
    text = value.strip()
    hit = re.fullmatch(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*(?:UTC)?\s*([+-]\d{2}:?\d{2})?", text)
    if hit is None:
        return value
    zone = hit[3] or "+00:00"
    return f"{hit[1]}T{hit[2]}{zone if ':' in zone else zone[:3] + ':' + zone[3:]}"


def _int(value: Any) -> int | None:
    try:
        return int(str(value), 0) if value is not None else None
    except ValueError:
        return None


def canonical(row: dict[str, Any], plugin: str) -> dict[str, Any]:
    """The row with its plugin and the ``cs_`` values the mappings read."""
    out: dict[str, Any] = {**row, "plugin": plugin}
    out["cs_pid"] = _int(_get(row, "PID", "Pid"))
    out["cs_ppid"] = _int(_get(row, "PPID"))
    out["cs_name"] = _get(row, "ImageFileName", "Name", "COMM", "ShortName", "Process", "Owner")
    out["cs_created"] = _when(_get(row, "CreateTime", "Start", "Created", "Time", "CommandTime", "LoadTime"))
    out["cs_exited"] = _when(_get(row, "ExitTime", "Exit"))
    if plugin == "cmdline":
        out["cs_command"] = _get(row, "Args", "Command Line")
    elif plugin == "bash":
        out["cs_command"] = _get(row, "Command")
    elif plugin == "netscan":
        local, remote = _get(row, "LocalAddr", "Local Address", "SrcAddr"), _get(row, "ForeignAddr", "Foreign Address", "DstAddr")
        local_port, remote_port = _get(row, "LocalPort", "SrcPort"), _get(row, "ForeignPort", "DstPort")
        if local and local_port is None and ":" in str(local):          # Volatility 2 writes address:port
            local, _, local_port = str(local).rpartition(":")
        if remote and remote_port is None and ":" in str(remote):
            remote, _, remote_port = str(remote).rpartition(":")
        out.update(cs_local_ip=address(local), cs_local_port=_int(local_port), cs_remote_ip=address(remote),
                   cs_remote_port=_int(remote_port), cs_state=_get(row, "State"), cs_proto=_get(row, "Proto", "Protocol"))
    elif plugin == "malfind":
        out["cs_protection"] = _get(row, "Protection")
        out["cs_start"] = _get(row, "Start VPN", "Address", "Start")
        out["cs_created"] = None
    elif plugin == "svcscan":
        out["cs_service"] = _get(row, "Name", "Service Name")
        out["cs_binary"] = _get(row, "Binary", "Binary Path")
        out["cs_state"] = _get(row, "State")
        out["cs_created"] = None
    elif plugin == "dlllist":
        out["cs_path"] = _get(row, "Path")
        out["cs_name"] = _get(row, "Process", "ImageFileName") or out["cs_name"]
    elif plugin == "timeline":
        out["cs_text"] = _get(row, "Text")
    return {k: v for k, v in out.items() if v is not None}


def _flatten(rows: Any, depth: int = 0) -> Iterator[dict[str, Any]]:
    """The rows of a Volatility 3 JSON tree, children after their parent."""
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        children = row.get("__children")
        yield {**{k: v for k, v in row.items() if k != "__children"}, "TreeDepth": row.get("TreeDepth", depth)}
        if children:
            yield from _flatten(children, depth + 1)


def _text_table(lines: list[str]) -> tuple[list[str], list[list[str]]] | None:
    """Volatility 3's quick (tabs) and pretty (' | ') tables, and Volatility 2's (dashes under the header)."""
    body = [line for line in lines if line.strip()]
    while body and (body[0].startswith("Volatility") or body[0].startswith("Progress") or body[0].startswith("WARNING")
                    or body[0].startswith("*")):
        body.pop(0)
    if len(body) < 2:
        return None
    header = body[0]
    if "\t" in header:
        columns = [c.strip() for c in header.split("\t")]
        return columns, [[c.strip() for c in line.split("\t")] for line in body[1:]]
    if " | " in header:
        columns = [c.strip(" *") for c in header.split(" | ")]
        return columns, [[c.strip(" *") for c in line.split(" | ")] for line in body[1:]]
    if re.fullmatch(r"[-\s]+", body[1]) and "-" in body[1]:
        spans = [(m.start(), m.end()) for m in re.finditer(r"-+", body[1])]
        def cut(line: str) -> list[str]:
            cells = [line[a:spans[i + 1][0] if i + 1 < len(spans) else len(line)].strip() for i, (a, _) in enumerate(spans)]
            return cells
        return cut(header), [cut(line) for line in body[2:]]
    return None


class VolatilityParser:
    name = "volatility"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "2"
    artifacts = ("memory",)
    origin = "tool_output"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        text = head.decode("utf-8", "replace").lstrip("﻿")
        if text.startswith("Volatility 3 Framework") or text.startswith("Volatility Foundation Volatility Framework"):
            return 0.95
        found = self._rows(head, name, partial=len(head) >= HEAD_BYTES)  # a head that is the whole file is not cut
        if found is None:
            return 0.0
        plugin, rows = found
        # a plugin told by its columns, or rows of the vol3 adapter's file, which name their plugin (``__plugin``)
        # whether or not it is one known here; a file named like a plugin with neither is not taken
        return 0.85 if plugin or any(isinstance(r.get(NAMED), str) for r in rows[:5]) else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def _rows(self, data: bytes, name: str, partial: bool = False) -> tuple[str | None, list[dict[str, Any]]] | None:
        text = data.decode("utf-8", "replace").lstrip("﻿")
        stripped = text.lstrip()
        rows: list[dict[str, Any]] = []
        if stripped.startswith("["):
            try:
                value = orjson.loads(stripped)
            except orjson.JSONDecodeError:
                if not partial:
                    return None
                keys = set(re.findall(r'"([^"]+)"\s*:', stripped[:4096]))
                return (plugin_of(keys), [{}]) if plugin_of(keys) else None
            rows = list(_flatten(value))
        elif stripped.startswith("{"):
            for line in stripped.splitlines():
                try:
                    item = orjson.loads(line)
                except orjson.JSONDecodeError:
                    if partial:
                        break
                    continue
                if isinstance(item, dict):
                    rows.append(item)
        else:
            lines = text.splitlines()
            if partial:
                lines = lines[:-1] or lines
            first = next((line for line in lines if line.strip()), "")
            if first.count(",") >= 2 and not first.startswith("Volatility"):
                reader = csv.DictReader(io.StringIO("\n".join(lines)))
                # a CSV with a PID column is not yet Volatility's: its CSV starts with TreeDepth, or the
                # file is named after the plugin (MemProcFS's are told by their names)
                if "TreeDepth" not in (reader.fieldnames or []) and not _hinted(name) and self.name != "memprocfs":
                    return None
                rows = [dict(r) for r in reader]
            else:
                table = _text_table(lines)
                if table is None:
                    return None
                columns, cells = table
                rows = [dict(zip(columns, line)) for line in cells if len(line) >= len(columns) - 1]
        if not rows:
            return None
        plugin = plugin_of(set().union(*(set(r) for r in rows[:5])))
        if plugin is None and not _hinted(name) and not any(isinstance(r.get(NAMED), str) for r in rows[:5]):
            return None
        return plugin, rows

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            data = handle.read(FILE_MAX + 1)
        if len(data) > FILE_MAX:
            yield ParseIssue("tool_output_too_large", "file:0", lost=1)
            return
        found = self._rows(data, ctx.name)
        if found is None:
            yield ParseIssue("not_a_memory_table", "file:0", lost=1, sample=data[:120].decode("utf-8", "replace"))
            return
        plugin, rows = found
        for i, row in enumerate(rows):
            named = row.get(NAMED) if isinstance(row.get(NAMED), str) else None
            own = {k: v for k, v in row.items() if k is not None and k != NAMED}
            if named is not None:     # a row of the vol3 adapter's file: of the plugin it names
                kind = PLUGIN_ROWS.get(named.rsplit(".", 1)[-1].lower()) or plugin_of(set(own)) or "row"
                fields = canonical(own, kind)
                fields["vol_plugin"] = named[:80]
            else:
                fields = canonical(own, plugin or "row")
            fields["tool"] = "volatility"
            yield RawRecord(f"row:{i}", fields, orjson.dumps(fields, default=str))


def _hinted(name: str) -> bool:
    return bool(re.search(r"(?:windows|linux|mac)\.\w+|pslist|pstree|psscan|netscan|netstat|malfind|svcscan|"
                          r"dlllist|cmdline|bash", name.lower()))


class MemProcFsParser(VolatilityParser):
    name = "memprocfs"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("memory",)

    def sniff(self, head: bytes, name: str) -> float:
        low = name.lower()
        if low not in ("process.csv", "net.csv") and not low.startswith("timeline_"):
            return 0.0
        rows = self._rows(head, name, partial=len(head) >= HEAD_BYTES)   # a head that is the whole file is not cut
        return 0.9 if rows is not None and rows[0] else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        for item in super().parse(src, ctx):
            if isinstance(item, RawRecord):
                fields = {**item.fields, "tool": "memprocfs"}
                yield RawRecord(item.record_ref, fields, orjson.dumps(fields, default=str))
            else:
                yield item
