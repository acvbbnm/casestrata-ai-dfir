"""What a Velociraptor offline collection's VQL wrote (design spec 6.1.1, F7): ``results/<artifact>.json``,
one JSON row a line, the artifact's name in the file's name (``Windows.System.Pslist.json``, with
``/`` written as ``%2F`` when an artifact has a source: ``Windows.KapeFiles.Targets%2FUploads.json``).
The collected files themselves, under ``uploads/``, are read by the parsers of their formats.

Velociraptor documents what each artifact's rows hold; the artifacts whose rows say the same as a
host artifact CaseStrata reads are told by their names (``KINDS``): processes, network connections,
services, accounts, scheduled tasks and start-up items, and (version 2) the Prefetch files it parsed,
the files a collector artifact matched or copied (the two list sources of Generic.Collectors.File and of
the KAPE and triage targets: version 3 tells them by the source's name, so that the other sources of a
triage artifact, the results of its rules, stay rows), and the hits of a YARA scan (``*.Detection.Yara.*``): on a file, or in a
process's memory (``*.Detection.Yara.Process``). Other ``*.Detection.*`` artifacts are lists (autoruns,
install history, log lines), not hits. Their values are written under ``cs_`` (``cs_pid``, ``cs_name``
...) next to the row's own; any other artifact's rows are kept as they are (``vr_kind: row``), and so
is a row of a known artifact that lacks the columns that say what it is (``REQUIRED``): a kind is never
given to a row it does not fit. These are a tool's output (5.10): what a query chose to return, so what
is not in them is no evidence that it was not on the host.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.cloud_more import address
from casestrata.core.parsers.lines import LineParser
from casestrata.core.parsers.text import encoding_of

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

# (artifact name pattern, kind)
ARRAY_MAX = 256 * 2**20   # an older collector's results as one JSON array, parsed whole
KINDS = (
    (re.compile(r"(windows|linux|macos|generic)\.(system|sys)\.pslist", re.I), "process"),
    (re.compile(r"\.network\.(netstat|netstatenriched)", re.I), "connection"),
    (re.compile(r"windows\.system\.services|linux\.sys\.services", re.I), "service"),
    (re.compile(r"\.sys\.users|windows\.sys\.allusers", re.I), "account"),
    (re.compile(r"windows\.system\.taskscheduler|linux\.sys\.crontab", re.I), "task"),
    (re.compile(r"windows\.sys\.startupitems|windows\.persistence\.|windows\.sysinternals\.autoruns|"
                r"macos\.sys\.launchagents", re.I), "autorun"),
    (re.compile(r"\.forensics\.prefetch", re.I), "prefetch"),
    # the two lists of a collector artifact, by the names of its sources: what its globs matched ("All Matches
    # Metadata"; "All_Matches_Metadata" in the Windows triage artifact built from rules; "All File Metadata"
    # in the KAPE targets up to 0.74) and what it copied ("Uploads"). The other sources of a triage artifact
    # are the results of its rules (a process list, the targets of shortcuts): not lists of collected files
    (re.compile(r"(?:(?:generic|windows)\.collectors\.file|windows\.kapefiles\.targets|windows\.triage\.targets|"
                r"linux\.triage\.uac)/(?:all[ _](?:matches|file)[ _]metadata|uploads)$", re.I), "file"),
    (re.compile(r"\.detection\.yara\.process", re.I), "process_detection"),
    (re.compile(r"\.detection\.yara\.", re.I), "detection"),
)
# the columns that say what a row of the kind is: one of each group, or the row stays untyped
REQUIRED = {"prefetch": (("cs_name", "cs_path"),), "file": (("cs_path",),),
            "detection": (("cs_rule",), ("cs_path",)), "process_detection": (("cs_rule",), ("cs_name", "cs_pid"))}


def _artifact(name: str) -> str:
    """The artifact (and its source) a results file is of, from the file's name as the lineage spells it.
    Velociraptor writes the ``/`` between an artifact and its source as ``%2F``, and the lineage writes that
    ``%`` as ``%25`` (ids.py): the parser is given ``Windows.Triage.Targets%252FUploads.json``."""
    stem = re.sub(r"\.json$", "", name, flags=re.I)
    stem = re.sub(r"%([0-9A-Fa-f]{2})", lambda hit: chr(int(hit[1], 16)), stem)   # the lineage's own escapes
    return re.sub(r"%2[Ff]", "/", stem)


def _kind(artifact: str) -> str:
    return next((kind for pattern, kind in KINDS if pattern.search(artifact)), "row")


def _get(row: dict[str, Any], *names: str) -> Any:
    for name in names:
        node: Any = row
        for part in name.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        if node not in (None, ""):
            return node
    return None


def _int(value: Any) -> int | None:
    try:
        return int(value) if value is not None and not isinstance(value, bool) else None
    except (TypeError, ValueError):
        return None


def _epoch(value: Any) -> Any:
    """A time VQL wrote with now() (a number of seconds since 1970) as UTC text; a text time as it is."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return value
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _tags(row: dict[str, Any]) -> Any:
    tags = _get(row, "Tags")
    return (", ".join(map(str, tags)) or None) if isinstance(tags, list) else tags


def helpers(row: dict[str, Any], kind: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if kind == "process":
        out = {"cs_pid": _int(_get(row, "Pid")), "cs_ppid": _int(_get(row, "Ppid")), "cs_name": _get(row, "Name"),
               "cs_command": _get(row, "CommandLine", "Cmdline"), "cs_path": _get(row, "Exe", "Path"),
               "cs_user": _get(row, "Username", "User"), "cs_created": _get(row, "CreateTime", "StartTime")}
    elif kind == "connection":
        out = {"cs_pid": _int(_get(row, "Pid")), "cs_name": _get(row, "Name"),
               "cs_local_ip": address(_get(row, "Laddr.IP", "Laddr")), "cs_local_port": _int(_get(row, "Laddr.Port", "Lport")),
               "cs_remote_ip": address(_get(row, "Raddr.IP", "Raddr")), "cs_remote_port": _int(_get(row, "Raddr.Port", "Rport")),
               "cs_state": _get(row, "Status", "State"), "cs_proto": _get(row, "Type", "Family"),
               "cs_created": _get(row, "Timestamp")}
    elif kind == "service":
        out = {"cs_service": _get(row, "Name"), "cs_display": _get(row, "DisplayName"),
               "cs_command": _get(row, "PathName", "AbsoluteExePath", "ImagePath"), "cs_state": _get(row, "State"),
               "cs_start": _get(row, "StartMode", "Start"), "cs_user": _get(row, "UserAccount", "ServiceAccount")}
    elif kind == "account":
        out = {"cs_user": _get(row, "Name", "User"), "cs_uid": _get(row, "Uid", "SID"),
               "cs_home": _get(row, "Directory", "Homedir"), "cs_description": _get(row, "Description"),
               "cs_last_login": _get(row, "LastLogin")}
    elif kind == "task":
        command = _get(row, "Command")
        arguments = _get(row, "Arguments")
        out = {"cs_task": _get(row, "OSPath", "FullPath", "Name"), "cs_command": " ".join(str(x) for x in (command, arguments)
                                                                                         if x) or None,
               "cs_user": _get(row, "UserId", "User"), "cs_schedule": _get(row, "StartBoundary", "Schedule")}
    elif kind == "autorun":
        out = {"cs_name": _get(row, "Name", "Entry"), "cs_location": _get(row, "OSPath", "Entry Location", "Location"),
               "cs_command": _get(row, "Details", "Image Path", "Launch String", "CommandLine")}
    elif kind == "prefetch":
        # Windows.Forensics.Prefetch: LastRunTimes is the list the file keeps (up to eight from Windows 8)
        runs = row.get("LastRunTimes")
        out = {"cs_name": _get(row, "Executable"), "cs_path": _get(row, "ExecutablePath", "Binary"),
               "cs_run_count": _int(_get(row, "RunCount")), "cs_hash": _get(row, "Hash"),
               "cs_runs": [t for t in runs if isinstance(t, str) and t][:8] if isinstance(runs, list) else None}
    elif kind == "file":
        # Generic.Collectors.File: "All Matches Metadata" (what matched) and "Uploads" (what was copied)
        out = {"cs_path": _get(row, "SourceFile", "OSPath"), "cs_size": _int(_get(row, "Size", "FileSize")),
               "cs_sha256": _get(row, "SourceFileSha256"), "cs_copy": _get(row, "DestinationFile"),
               "cs_created": _get(row, "Created", "Btime"), "cs_modified": _get(row, "Modified", "Mtime"),
               "cs_changed": _get(row, "Changed", "Ctime"), "cs_accessed": _get(row, "LastAccessed", "Atime"),
               "cs_copied": _epoch(_get(row, "CopiedOnTimestamp"))}   # now(): seconds since 1970
    elif kind == "detection":
        # Generic.Detection.Yara.Glob and the other YARA scans of files: the file's own times, never the time
        # of the scan
        out = {"cs_rule": _get(row, "Rule"), "cs_path": _get(row, "OSPath"), "cs_tags": _tags(row),
               "cs_created": _get(row, "Btime"), "cs_modified": _get(row, "Mtime"),
               "cs_changed": _get(row, "Ctime"), "cs_accessed": _get(row, "Atime")}
    elif kind == "process_detection":
        # Windows.Detection.Yara.Process: a hit in a process's memory. ExePath is the program the process
        # runs, not a file that matched; the row has no time of its own
        out = {"cs_rule": _get(row, "Rule"), "cs_name": _get(row, "ProcessName"), "cs_pid": _int(_get(row, "Pid")),
               "cs_process_path": _get(row, "ExePath"), "cs_command": _get(row, "CommandLine"),
               "cs_tags": _tags(row)}
    return {k: v for k, v in out.items() if v is not None and v != []}


def fields(row: dict[str, Any], artifact: str, kind: str) -> dict[str, Any]:
    """A row as a record: the row, the artifact and kind, and the kind's values (``helpers``)."""
    found = helpers(row, kind)
    if not all(any(found.get(name) is not None for name in group) for group in REQUIRED.get(kind, ())):
        kind, found = "row", {}          # not the columns of the kind: kept as it is
    return {**row, "vr_artifact": artifact, "vr_kind": kind, **found}


class VelociraptorParser(LineParser):
    name = "velociraptor"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "3"   # 2: Prefetch, the files of a collector artifact and detection hits are typed; 3: the file
    #                 lists are told by their source's name too (the triage artifacts built from rules)
    artifacts = ("velociraptor",)
    origin = "tool_output"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        """A file of ``results/`` that holds rows: an object a line, or one array of objects (an
        older collector; ``parse`` reads both). An empty file is a source that gave no rows. Anything
        else there is not a results file: a file without a line break was taken for one whatever it
        held (no whole line to look at), and an array was not."""
        if not re.search(r"/results/[^/]+\.json$", path):
            return 0.0
        if encoding_of(head) != "utf-8":
            return 0.0
        text = head.decode("utf-8", "replace").lstrip("\ufeff").lstrip()
        if not text or text.startswith("{"):
            return 0.9
        if text.startswith("["):
            inside = text[1:].lstrip()
            return 0.9 if not inside or inside[0] in "{]" else 0.0
        return 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        artifact = _artifact(ctx.name)
        return {"artifact": artifact, "kind": _kind(artifact)}

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        try:
            row = orjson.loads(text)
        except orjson.JSONDecodeError:
            return None
        if not isinstance(row, dict):
            return None
        return fields(row, state["artifact"], state["kind"])

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        # a results file of an older collector is one JSON array, not lines
        head = src.head(64)
        if head.lstrip()[:1] == b"[":
            if src.size > ARRAY_MAX:   # parsed whole: a larger one would end the worker
                yield ParseIssue("results_too_large", "file:0", lost=1, sample=f"{src.size} bytes")
                return
            with src.open() as handle:
                data = handle.read()
            try:
                rows = orjson.loads(data)
            except orjson.JSONDecodeError:
                yield ParseIssue("not_velociraptor_results", "file:0", lost=1)
                return
            state = self.start(ctx)
            for i, row in enumerate(rows if isinstance(rows, list) else []):
                if isinstance(row, dict):
                    yield RawRecord(f"rec:{i}", fields(row, state["artifact"], state["kind"]), orjson.dumps(row))
            return
        yield from super().parse(src, ctx)

