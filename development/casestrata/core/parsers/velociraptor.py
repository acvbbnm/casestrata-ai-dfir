"""What a Velociraptor offline collection's VQL wrote (design spec 6.1.1, F7): ``results/<artifact>.json``,
one JSON row a line, the artifact's name in the file's name (``Windows.System.Pslist.json``, with
``/`` written as ``%2F`` when an artifact has a source: ``Windows.KapeFiles.Targets%2FUploads.json``).
The collected files themselves, under ``uploads/``, are read by the parsers of their formats.

Velociraptor documents what each artifact's rows hold; the artifacts whose rows say the same as a
host artifact CaseStrata reads are told by their names (``KINDS``): processes, network connections,
services, accounts, scheduled tasks and start-up items. Their values are written under ``cs_``
(``cs_pid``, ``cs_name`` ...) next to the row's own; any other artifact's rows are kept as they are
(``vr_kind: row``). These are a tool's output (5.10): what a query chose to return, so what is not in
them is no evidence that it was not on the host.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.cloud_more import address
from casestrata.core.parsers.lines import LineParser, head_lines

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
)


def _artifact(name: str) -> str:
    stem = re.sub(r"\.json$", "", name, flags=re.I)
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
    return {k: v for k, v in out.items() if v is not None}


class VelociraptorParser(LineParser):
    name = "velociraptor"
    version = "1"
    artifacts = ("velociraptor",)
    origin = "tool_output"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        if not re.search(r"/results/[^/]+\.json$", path):
            return 0.0
        lines = head_lines(head, 1)
        return 0.9 if not lines or lines[0].startswith("{") else 0.0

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
        return {**row, "vr_artifact": state["artifact"], "vr_kind": state["kind"], **helpers(row, state["kind"])}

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
                    fields = {**row, "vr_artifact": state["artifact"], "vr_kind": state["kind"], **helpers(row, state["kind"])}
                    yield RawRecord(f"rec:{i}", fields, orjson.dumps(row))
            return
        yield from super().parse(src, ctx)

