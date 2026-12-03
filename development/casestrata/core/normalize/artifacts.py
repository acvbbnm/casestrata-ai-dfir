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

A path is not tried against every pattern: ``Table.entries_for`` first takes the entries one of whose
patterns can match it at all (``_Finder``), from what every match of a pattern must hold. A disk image
is hundreds of thousands of files and the table some 350 patterns; trying them all took the scope of
such a case 46 microseconds a file, every time it was asked for.

Pure: no database, no I/O but reading the table file (the worker side may import it).
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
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
    kinds: tuple[str, ...] = ()     # interpreted: the event codes of its records, when it shares its file with
    #                                 other entries (a hive: ShimCache, BAM, services ...); none: any typed record
    along: bool = False             # interpreted: read with the file it belongs to (a hive's LOG1, a -wal) and
    #                                 nothing of its own comes out of it: being read is all it promises
    unless: re.Pattern[str] | None = None    # paths its patterns match that are another entry's all the same
    #                                 (``*.dmp`` is a memory image, unless it is where crash dumps are kept)

    def holds(self, path: str, parser: str | None) -> bool:
        named = self.pattern is not None and self.pattern.fullmatch(path) is not None and \
            (self.unless is None or self.unless.fullmatch(path) is None)
        return named or (parser is not None and parser in self.parsers)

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


def _anchor(pattern: str) -> tuple[str, Any]:
    """What every path a glob matches holds, the cheapest to look up first:

    name  a folder or file name of its own: a part between slashes with nothing special in it. The
          slashes of the pattern are slashes of the path, so the part is a whole name there too
    ext   the extension its file name ends with (``*_copylog.csv``): the text from the last dot on, when
          nothing special follows the dot
    end   how it ends, when after its last ``*`` come plain text and then only ``?`` (``*.e0?``,
          ``*.e01/p??``): (the length of that end, the plain text). A file inside a disk image has
          ``.e01/p2/`` in its path, so the text alone would name every file of the image
    text  its longest run of plain text ("" when it has none)
    """
    parts = pattern.split("/")
    whole = [part for part in parts if part and "*" not in part and "?" not in part]
    if whole:
        return "name", whole[-1]
    tail = parts[-1][parts[-1].rfind("."):] if "." in parts[-1] else ""
    if len(tail) > 1 and "*" not in tail and "?" not in tail:
        return "ext", tail
    end = pattern[pattern.rfind("*") + 1:]
    plain = end.rstrip("?")
    if plain and "?" not in plain:
        return "end", (len(end), plain)
    return "text", max(re.split(r"[*?]", pattern), key=len)


class _Finder:
    """Which of some sets of glob patterns can match a path at all. The patterns still decide
    (``Entry.holds``); this only spares trying them all."""

    def __init__(self, sets: Sequence[tuple[str, ...]]) -> None:
        found: dict[str, dict[Any, set[int]]] = {kind: defaultdict(set) for kind in ("name", "ext", "end", "text")}
        for index, patterns in enumerate(sets):
            for pattern in patterns:
                kind, key = _anchor(pattern)
                found[kind][key].add(index)
        self._always = tuple(sorted(found["text"].pop("", ())))   # a pattern of nothing but * and ?
        self._names = {text: tuple(sorted(held)) for text, held in found["name"].items()}
        self._exts = {text: tuple(sorted(held)) for text, held in found["ext"].items()}
        ends: dict[tuple[int, int], dict[str, tuple[int, ...]]] = defaultdict(dict)
        for (size, plain), held in found["end"].items():
            ends[size, len(plain)][plain] = tuple(sorted(held))
        # (where the plain text starts and stops, counted from the end of the path; the texts there)
        self._ends = tuple((-size, (length - size) or None, texts) for (size, length), texts in sorted(ends.items()))
        self._texts = tuple((text, tuple(sorted(held))) for text, held in sorted(found["text"].items()))

    def candidates(self, path: str) -> tuple[int, ...]:
        """The sets one of whose patterns may match ``path`` (a set can be named twice)."""
        held, names = self._always, self._names
        parts = path.split("/")
        for part in parts:
            if part in names:
                held += names[part]
        dot = parts[-1].rfind(".")
        if dot >= 0:
            held += self._exts.get(parts[-1][dot:], ())
        for start, stop, texts in self._ends:
            held += texts.get(path[start:stop], ())
        for text, sets in self._texts:
            if text in path:
                held += sets
        return held


@dataclass(frozen=True)
class Table:
    entries: tuple[Entry, ...]
    collectors: tuple[Collector, ...]
    sha256: bytes
    _by_id: dict[str, Entry] = field(init=False, repr=False, compare=False)
    _by_parser: dict[str, tuple[int, ...]] = field(init=False, repr=False, compare=False)
    _finder: _Finder = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        by_parser: dict[str, list[int]] = defaultdict(list)
        for index, entry in enumerate(self.entries):
            for parser in entry.parsers:
                by_parser[parser].append(index)
        object.__setattr__(self, "_by_id", {e.id: e for e in self.entries})
        object.__setattr__(self, "_by_parser", {name: tuple(held) for name, held in by_parser.items()})
        # the entries, then the collection tools: one look at a path finds both
        object.__setattr__(self, "_finder",
                           _Finder([e.paths for e in self.entries] + [c.marks for c in self.collectors]))

    def entry(self, entry_id: str) -> Entry | None:
        return self._by_id.get(entry_id)

    def entries_for(self, path: str, parser: str | None) -> list[Entry]:
        """The entries that hold the stream, in the table's order."""
        return self.held_by(path, parser)[0]

    def held_by(self, path: str, parser: str | None) -> tuple[list[Entry], list[Collector]]:
        """The entries that hold the stream, and the collection tools whose own file it is (KAPE's copy log,
        UAC's uac.log), both in the table's order."""
        found = self._finder.candidates(path)
        if parser is not None:
            found += self._by_parser.get(parser, ())
        if not found:
            return [], []
        entries, count, order = self.entries, len(self.entries), sorted(set(found))
        return ([entries[i] for i in order if i < count and entries[i].holds(path, parser)],
                [tool for tool in (self.collectors[i - count] for i in order if i >= count)
                 if tool.pattern is not None and tool.pattern.fullmatch(path)])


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
                          "plan", "decision", "kept", "kinds", "along", "unless"}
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
    kinds = _names(raw.get("kinds"), f"{eid}: kinds")
    along = raw.get("along", False)
    if not isinstance(along, bool):
        raise TableError(f"{eid}: along is true or false")
    if (kinds or along) and status != "interpreted":
        raise TableError(f"{eid}: kinds and along say what an interpreted artifact gives")
    if kinds and along:
        raise TableError(f"{eid}: an artifact read along with another gives no records of its own")
    unless = tuple(_names(raw.get("unless"), f"{eid}: unless"))
    if unless and not paths:
        raise TableError(f"{eid}: unless takes paths away from those the entry names")
    return Entry(eid, title.strip(), system, paths, parsers, status, readers, since, raw.get("reason"),
                 _names(raw.get("collectors"), f"{eid}: collectors"), _glob(paths), plan, decision, kept, kinds, along,
                 _glob(unless))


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
