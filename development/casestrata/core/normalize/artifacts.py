"""The baseline artifact table (``artifacts.yaml``, docs/spec/05_DESIGN_SPEC.md 6.1.2).

What a collection holds and what CaseStrata makes of each kind of file: read into typed events
(``interpreted``, by a parser from a version on), kept as text (``raw_only``) or not read
(``unsupported``, with a reason). The table is data: the coverage screen, MCP, the absence checks
(a template's ``needs``) and the collection requests all read it, and its hash is part of the
policy hash, so a verdict says which table it was judged under.

An entry that is not interpreted says what becomes of it: ``plan`` (the Phase F step that reads it,
docs/design/PHASE_F_PLAN.md), ``decision`` (the design spec 19 item that settles it), or
``kept: true`` (it stays unread, for the ``reason`` given). An interpreted entry whose parser is still
to come names its step in ``plan`` too.

A stream's path is its lineage with ``\\`` and ``!`` as ``/``, ``%XX`` decoded (a Velociraptor
upload's name) and lower case. In a pattern only ``*`` (anything, across folders) and ``?`` (one
character) are special; ``[root]`` (UAC's folder) is plain text.

Pure: no database, no I/O but reading the table file (the worker side may import it).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from casestrata.core.parsers import path_of  # noqa: F401 (the spelling the table matches)

HERE = Path(__file__).resolve().parent
FILE = HERE / "artifacts.yaml"
STATUSES = ("interpreted", "raw_only", "unsupported")
SYSTEMS = ("windows", "linux", "macos", "network", "cloud", "any")
ID = re.compile(r"[a-z][a-z0-9_]*")
STEP = re.compile(r"F[0-9]{1,2}")


class TableError(ValueError):
    def __init__(self, problem: str):
        super().__init__(f"artifacts.yaml: {problem}")
        self.problem = problem


@dataclass(frozen=True)
class Entry:
    id: str
    title: str
    os: str
    paths: tuple[str, ...]
    parsers: tuple[str, ...]        # streams these parsers took belong to it, wherever they are
    status: str
    readers: tuple[str, ...]        # the parsers that interpret it (status interpreted)
    since: int                      # ... from this parser version on
    reason: str | None
    collectors: tuple[str, ...]
    pattern: re.Pattern[str] | None
    plan: tuple[str, ...] = ()      # the Phase F steps that read it
    decision: int | None = None     # the design spec 19 item that settles it
    kept: bool = False              # stays unread, for the reason given

    def holds(self, path: str, parser: str | None) -> bool:
        return (self.pattern is not None and self.pattern.fullmatch(path) is not None) or \
            (parser is not None and parser in self.parsers)

    def reads(self, parser: str | None, version: str | None) -> bool:
        """Does a stream read by ``parser`` at ``version`` have this entry interpreted? An export profile's
        version is the hash of its content (tool_output): any is the profile as it is, never "older"."""
        return self.status == "interpreted" and parser in self.readers and \
            (_version(version) >= self.since or _hashed(version))


@dataclass(frozen=True)
class Collector:
    id: str
    title: str
    marks: tuple[str, ...]
    expects: tuple[str, ...]
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class Table:
    entries: tuple[Entry, ...]
    collectors: tuple[Collector, ...]
    sha256: bytes

    def entry(self, entry_id: str) -> Entry | None:
        return next((e for e in self.entries if e.id == entry_id), None)

    def entries_for(self, path: str, parser: str | None) -> list[Entry]:
        return [e for e in self.entries if e.holds(path, parser)]


def _hashed(text: str | None) -> bool:
    return bool(text) and re.fullmatch(r"[0-9a-f]{8,64}", text) is not None and not text.isdigit()


def _version(text: str | None) -> int:
    try:
        return int(str(text or "0").split(".", 1)[0])
    except ValueError:
        return 0


def _glob(patterns: tuple[str, ...]) -> re.Pattern[str] | None:
    if not patterns:
        return None
    parts = []
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern or pattern != pattern.lower():
            raise TableError(f"a path pattern is a non-empty lower-case string: {pattern!r}")
        parts.append(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."))
    return re.compile("|".join(f"(?:{p})" for p in parts), re.S)


def _names(value: Any, what: str) -> tuple[str, ...]:
    if value is None:
        return ()
    items = value if isinstance(value, list) else [value]
    if not all(isinstance(v, str) and v for v in items):
        raise TableError(f"{what} is a name or a list of names")
    return tuple(items)


def _entry(raw: Any) -> Entry:
    if not isinstance(raw, dict):
        raise TableError("an artifact is a mapping")
    unknown = set(raw) - {"id", "title", "os", "paths", "parsers", "status", "reader", "reason", "collectors",
                          "plan", "decision", "kept"}
    if unknown:
        raise TableError(f"{raw.get('id')}: unknown keys {sorted(unknown)}")
    eid = raw.get("id")
    if not isinstance(eid, str) or not ID.fullmatch(eid):
        raise TableError(f"an artifact id is a lower-case name: {eid!r}")
    title = raw.get("title")
    if not isinstance(title, str) or not title.strip():
        raise TableError(f"{eid}: title is required")
    system = raw.get("os")
    if system not in SYSTEMS:
        raise TableError(f"{eid}: os is one of {SYSTEMS}")
    status = raw.get("status")
    if status not in STATUSES:
        raise TableError(f"{eid}: status is one of {STATUSES}")
    paths = _names(raw.get("paths"), f"{eid}: paths")
    parsers = _names(raw.get("parsers"), f"{eid}: parsers")
    if not paths and not parsers:
        raise TableError(f"{eid}: paths or parsers tell its streams")
    readers: tuple[str, ...] = ()
    since = 0
    if status == "interpreted":
        reader = raw.get("reader")
        if not isinstance(reader, dict) or set(reader) != {"parser", "since"}:
            raise TableError(f"{eid}: an interpreted artifact has reader: {{parser, since}}")
        readers = _names(reader["parser"], f"{eid}: reader.parser")
        since = reader["since"]
        if isinstance(since, bool) or not isinstance(since, int) or since < 1:
            raise TableError(f"{eid}: reader.since is a parser version (1 or more)")
        if raw.get("reason") is not None and not isinstance(raw["reason"], str):
            raise TableError(f"{eid}: reason is text")
    else:
        if "reader" in raw:
            raise TableError(f"{eid}: only an interpreted artifact has a reader")
        if not isinstance(raw.get("reason"), str) or not raw["reason"].strip():
            raise TableError(f"{eid}: a {status} artifact says why (reason)")
    plan = _names(raw.get("plan"), f"{eid}: plan")
    if not all(STEP.fullmatch(step) for step in plan):
        raise TableError(f"{eid}: plan names Phase F steps (F0, F11 ...)")
    decision = raw.get("decision")
    if decision is not None and (isinstance(decision, bool) or not isinstance(decision, int) or decision < 1):
        raise TableError(f"{eid}: decision is a design spec 19 item number")
    kept = raw.get("kept", False)
    if not isinstance(kept, bool):
        raise TableError(f"{eid}: kept is true or false")
    if kept and (plan or decision is not None):
        raise TableError(f"{eid}: a kept artifact has no plan or decision")
    if kept and status == "interpreted":
        raise TableError(f"{eid}: kept is for an artifact that stays unread")
    if status != "interpreted" and not (kept or plan or decision is not None):
        raise TableError(f"{eid}: a {status} artifact says what becomes of it (plan, decision or kept)")
    return Entry(eid, title.strip(), system, paths, parsers, status, readers, since, raw.get("reason"),
                 _names(raw.get("collectors"), f"{eid}: collectors"), _glob(paths), plan, decision, kept)


def load(path: Path | str | None = None) -> Table:
    path = Path(path) if path is not None else FILE
    body = path.read_bytes()
    data = yaml.safe_load(body.decode("utf-8"))
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise TableError("schema: 1")
    if set(data) - {"schema", "collectors", "artifacts"}:
        raise TableError(f"unknown keys {sorted(set(data) - {'schema', 'collectors', 'artifacts'})}")
    raw_entries = data.get("artifacts")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise TableError("artifacts is a list")
    entries = tuple(_entry(raw) for raw in raw_entries)
    ids = [e.id for e in entries]
    if len(set(ids)) != len(ids):
        raise TableError(f"an id is used twice: {sorted({i for i in ids if ids.count(i) > 1})}")
    collectors = []
    raw_collectors = data.get("collectors") or {}
    if not isinstance(raw_collectors, dict):
        raise TableError("collectors is a mapping")
    for cid, raw in raw_collectors.items():
        if not isinstance(raw, dict) or set(raw) != {"title", "marks", "expects"}:
            raise TableError(f"collector {cid}: {{title, marks, expects}}")
        expects = _names(raw["expects"], f"collector {cid}: expects")
        missing = [e for e in expects if e not in ids]
        if missing:
            raise TableError(f"collector {cid} expects unknown artifacts {missing}")
        marks = _names(raw["marks"], f"collector {cid}: marks")
        collectors.append(Collector(str(cid), str(raw["title"]), marks, expects, _glob(marks)))
    known = {c.id for c in collectors}
    for entry in entries:
        if set(entry.collectors) - known:
            raise TableError(f"{entry.id}: unknown collectors {sorted(set(entry.collectors) - known)}")
    digest = hashlib.sha256(b"casestrata-artifacts-1\n" + body.replace(b"\r\n", b"\n")).digest()
    return Table(entries, tuple(collectors), digest)


@lru_cache(maxsize=1)
def table() -> Table:
    return load()
