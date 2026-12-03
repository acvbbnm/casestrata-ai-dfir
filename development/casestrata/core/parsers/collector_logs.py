"""What the collection tools write about the collection itself (design spec 6.1.1, F13): which files were
copied (with their original path, times and hash), which could not be, on which host, when, and what
went wrong. Each is read from the tool's documentation and its output as published (13.3).

    kape_log           KAPE's ``<time>_CopyLog.csv`` (CopiedTimestamp, SourceFile, DestinationFile, FileSize,
                       SourceFileSha1, DeferredCopy, CreatedOnUtc, ModifiedOnUtc, LastAccessedOnUtc),
                       ``<time>_SkipLog.csv`` (the files it did not copy and why) and ``<time>_ConsoleLog.txt``
                       (its version and command line). The time in the name is when KAPE ran
    velociraptor_meta  an offline collection's ``client_info.json`` (the client's host name and OS),
                       ``collection_context.json`` (when, which artifacts, how many rows and files),
                       ``uploads.json`` (each uploaded file), ``log.json`` (the collector's log, its
                       errors) and ``requests.json`` (the queries it ran)
    uac_log            UAC's ``uac.log``: ``YYYY-MM-DD HH:MM:SS ±ZZZZ LEVEL message`` (its version, the
                       host name, the operating system, the profile, the commands that failed)
    hash_list          UAC's ``hash_executables/*.md5`` and ``*.sha1``: md5sum and sha1sum lines of the
                       executables found at collection time

A column is found by its name in the header, so that the order of columns may change between versions.
"""
from __future__ import annotations

import csv
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, path_of
from casestrata.core.parsers.lines import SKIP, LineParser, head_lines

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

FILE_MAX = 64 * 2**20
_KAPE_NAME = re.compile(r"(?P<at>\d{4}-\d{2}-\d{2}T\d{6})_(?P<log>copylog|skiplog|consolelog)\.(?:csv|txt)$", re.I)
_UAC_NAME = re.compile(r"uac-(?P<host>[^/!]+?)-(?:linux|macos|freebsd|netbsd|openbsd|solaris|aix|esxi|android|"
                       r"netscaler)-(?P<at>\d{14})", re.I)


def _clean(fields: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in fields.items() if v is not None and v != ""}


def _int(text: Any) -> int | None:
    try:
        return int(str(text).replace(",", ""))
    except (TypeError, ValueError):
        return None


def _uac_context(lineage: str) -> dict[str, Any]:
    hit = _UAC_NAME.search(lineage)
    if hit is None:
        return {}
    at = hit["at"]
    return {"host": hit["host"], "collected_at": f"{at[:4]}-{at[4:6]}-{at[6:8]}T{at[8:10]}:{at[10:12]}:{at[12:14]}"}


# ---- KAPE ---------------------------------------------------------------------------------------------

def _column(row: dict[str, str], *names: str) -> str | None:
    for name in names:
        value = row.get(name.lower())
        if value not in (None, ""):
            return value
    return None


class KapeLogParser(LineParser):
    name = "kape_log"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("collector_log",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.95 if _KAPE_NAME.search(name) else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        hit = _KAPE_NAME.search(ctx.name)
        log = hit["log"].lower() if hit else "consolelog"
        at = hit["at"] if hit else None
        state: dict[str, Any] = {"log": log, "header": None, "tool": "kape"}
        if at:
            state["collected_at"] = f"{at[:10]}T{at[11:13]}:{at[13:15]}:{at[15:17]}"
        return state

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        if self.start(ctx)["log"] != "consolelog":
            return None   # a CSV row is read by the header line
        return super().fields_of(raw, ctx)

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        base = {k: state[k] for k in ("tool", "collected_at") if k in state}
        if state["log"] == "consolelog":
            fields: dict[str, Any] = {"kind": "console", "message": text, **base}
            version = re.search(r"KAPE version ([\d.]+)", text, re.I)
            if version:
                fields["tool_version"] = version[1]
            if "--tsource" in text or "--msource" in text:
                fields["kind"] = "collection"
                fields["targets"] = " ".join(re.findall(r"--(?:target|module)\s+(\S+)", text)) or None
                source = re.search(r"--tsource\s+(\S+)", text)
                fields["source"] = source[1] if source else None
            return _clean(fields)
        try:
            cells = next(csv.reader([text]))
        except (csv.Error, StopIteration):
            return None
        if state["header"] is None:
            state["header"] = [c.strip().lower() for c in cells]
            return SKIP
        row = dict(zip(state["header"], cells))
        source = _column(row, "SourceFile", "Source", "SourceFileName")
        if state["log"] == "copylog":
            return _clean({"kind": "copied", "source": source, "destination": _column(row, "DestinationFile", "Destination"),
                           "size": _int(_column(row, "FileSize", "Size")), "sha1": _column(row, "SourceFileSha1", "Sha1"),
                           "deferred": _column(row, "DeferredCopy"), "copied_at": _column(row, "CopiedTimestamp", "Timestamp"),
                           "created": _column(row, "CreatedOnUtc"), "modified": _column(row, "ModifiedOnUtc"),
                           "accessed": _column(row, "LastAccessedOnUtc"), **base})
        return _clean({"kind": "skipped", "source": source, "reason": _column(row, "Reason", "SkipReason", "Message"),
                       "at": _column(row, "SkippedTimestamp", "SkipTimestamp", "Timestamp"), **base})


# ---- Velociraptor ------------------------------------------------------------------------------------------

_VR_FILES = {"client_info.json": "client", "collection_context.json": "collection", "uploads.json": "upload",
             "log.json": "log", "requests.json": "request"}


def _epoch_us(value: Any) -> int | None:
    """An epoch as Velociraptor writes it (seconds, milliseconds, microseconds or nanoseconds) in microseconds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    for limit, factor in ((1e17, 1e-3), (1e14, 1), (1e11, 1e3)):
        if value > limit:
            return int(value * factor)
    return int(value * 1_000_000)


def _pick(item: dict[str, Any], *names: str) -> Any:
    for name in names:
        if item.get(name) not in (None, ""):
            return item[name]
    return None


class VelociraptorMetaParser:
    name = "velociraptor_meta"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("collector_log",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        low = name.lower()
        if low not in _VR_FILES:
            return 0.0
        text = head[:4096].decode("utf-8", "replace").lstrip("\ufeff \r\n")
        if not text.startswith(("{", "[")):
            return 0.0
        if low in ("client_info.json", "collection_context.json", "uploads.json"):
            return 0.9
        # log.json and requests.json are common names: only Velociraptor's own shapes are taken
        marks = ('"client_time"', '"_ts"', '"Query"', '"VQL"', '"artifacts"', '"max_upload_bytes"')
        return 0.9 if any(m in text for m in marks) else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return self._fields(_VR_FILES.get(ctx.name.lower(), "item"), value) if isinstance(value, dict) else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            raw = handle.read(FILE_MAX + 1)
        if len(raw) > FILE_MAX:
            yield ParseIssue("velociraptor_file_too_large", "file:0", lost=1)
            return
        kind = _VR_FILES.get(ctx.name.lower(), "item")
        try:
            whole = orjson.loads(raw)
            items = whole if isinstance(whole, list) else [whole]
            refs = [f"item:{i}" for i in range(len(items))]
            payloads = [orjson.dumps(i) for i in items]
        except orjson.JSONDecodeError:                      # JSON lines
            items, refs, payloads = [], [], []
            offset = 0
            for line in raw.split(b"\n"):
                if line.strip():
                    try:
                        items.append(orjson.loads(line))
                        refs.append(f"off:{offset}")
                        payloads.append(line)
                    except orjson.JSONDecodeError:
                        yield ParseIssue("not_json", f"off:{offset}", lost=1, sample=line[:80].decode("utf-8", "replace"))
                offset += len(line) + 1
        for ref, item, payload in zip(refs, items, payloads):
            if isinstance(item, dict):
                yield RawRecord(ref, self._fields(kind, item), payload)

    @staticmethod
    def _fields(kind: str, item: dict[str, Any]) -> dict[str, Any]:
        fields: dict[str, Any] = {"kind": kind, "tool": "velociraptor"}
        if kind == "client":
            hostname = _pick(item, "Hostname", "hostname", "Fqdn", "fqdn")
            fields.update(hostname=hostname, host=hostname, fqdn=_pick(item, "Fqdn", "fqdn"),
                          os=" ".join(str(v) for v in (_pick(item, "OS", "os", "System"), _pick(item, "Release", "release"),
                                                       _pick(item, "Platform", "platform")) if v) or None,
                          client_id=_pick(item, "ClientId", "client_id"))
        elif kind == "collection":
            artifacts = _pick(item, "artifacts_with_results", "artifacts")
            request = item.get("request") if isinstance(item.get("request"), dict) else {}
            if artifacts is None:
                artifacts = request.get("artifacts")
            fields.update(session_id=_pick(item, "session_id", "flow_id"),
                          time_us=_epoch_us(_pick(item, "start_time", "create_time")),
                          state=_pick(item, "state", "status"),
                          rows=_pick(item, "total_collected_rows"), files=_pick(item, "total_uploaded_files"),
                          artifacts=", ".join(map(str, artifacts))[:4000] if isinstance(artifacts, list) else artifacts,
                          error=_pick(item, "status", "backtrace") if str(_pick(item, "state") or "").upper() == "ERROR" else None)
        elif kind == "upload":
            parts = item.get("_Components")
            fields.update(path=_pick(item, "vfs_path", "_path", "path") or ("/".join(map(str, parts)) if isinstance(parts, list) else None),
                          size=_pick(item, "file_size", "size", "Size"), uploaded=_pick(item, "uploaded_size"),
                          time_us=_epoch_us(_pick(item, "Timestamp", "started", "_ts")))
        elif kind == "log":
            level = str(_pick(item, "level", "Level") or "")
            fields.update(kind="collection_error" if level.upper() in ("ERROR", "ERR") else "log", level=level or None,
                          message=_pick(item, "message", "msg", "Message"),
                          time_us=_epoch_us(_pick(item, "_ts", "client_time", "time")))
        else:
            fields.update(message=_pick(item, "Name", "name", "Query", "VQL"))
        return _clean(fields)


# ---- UAC ---------------------------------------------------------------------------------------------

_UAC_LINE = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?: (?P<off>[+-]\d{4}))? (?P<level>[A-Z]{3,8}) (?P<message>.*)")
_UAC_SETTING = re.compile(r"(?P<key>Hostname|Operating system|System architecture|Profile|Artifacts? file\(s\)|Artifacts|"
                          r"Output directory|Output file|Temp directory|Current user|Command line|Mount point|UAC version|"
                          r"Source):\s*(?P<value>.*)", re.I)


class UacLogParser(LineParser):
    name = "uac_log"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("collector_log",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower() == "uac.log" else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"tool": "uac", **_uac_context(ctx.lineage)}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = _UAC_LINE.match(text)
        base = {k: state[k] for k in ("tool", "host", "collected_at") if k in state}
        if hit is None:
            return {"kind": "line", "message": text, **base}
        off = hit["off"]
        ts = hit["ts"].replace(" ", "T") + (f"{off[:3]}:{off[3:]}" if off else "")
        level = hit["level"]
        message = hit["message"]
        fields: dict[str, Any] = {"kind": "line", "ts": ts, "level": level, "message": message, **base}
        setting = _UAC_SETTING.match(message)
        if level in ("ERROR", "ERR", "WARNING", "WARN", "FAIL", "FAILED"):
            fields["kind"] = "collection_error"
        elif setting:
            key = setting["key"].lower()
            fields.update(kind="hostname" if key == "hostname" else "setting", key=setting["key"], value=setting["value"])
            if key == "hostname":
                fields["hostname"] = setting["value"]
        elif re.match(r"UAC \(Unix-like Artifacts Collector\)\s+\S+", message):
            fields.update(kind="collection", tool_version=message.rsplit(None, 1)[-1])
        return _clean(fields)


class HashListParser(LineParser):
    name = "hash_list"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("collector_log",)
    LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        if "/hash_executables/" not in path or not path.endswith((".md5", ".sha1", ".sha256")):
            return 0.0
        lines = head_lines(head, 3)
        return 0.9 if not lines or all(re.match(r"[0-9a-fA-F]{32,64}\s", line) for line in lines) else 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"tool": "uac", **_uac_context(ctx.lineage)}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        hit = re.match(r"(?P<hash>[0-9a-fA-F]{32,64})\s+\*?(?P<path>.+)", text)
        if hit is None or len(hit["hash"]) not in self.LENGTHS:
            return None
        algorithm = self.LENGTHS[len(hit["hash"])]
        return {"kind": "hash", "algorithm": algorithm, algorithm: hit["hash"].lower(), "path": hit["path"],
                **{k: state[k] for k in ("tool", "host", "collected_at") if k in state}}


def kape_lineage(copylog_lineage: str, source: str) -> str | None:
    """Where KAPE put a copied file, as ``path_of`` spells it: under the folder of the CopyLog, the source
    path with its drive letter as a folder (``C:\\Windows\\x`` -> ``<folder>/c/windows/x``)."""
    hit = re.match(r"([A-Za-z]):[\\/](.+)", source or "")
    if hit is None:
        return None
    folder = path_of(copylog_lineage).rsplit("/", 1)[0]
    return f"{folder}/{hit[1].lower()}/{hit[2].replace(chr(92), '/').lower()}"
