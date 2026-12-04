"""EDR and SIEM exports read through export profiles (docs/spec/05_DESIGN_SPEC.md 5.10, 6.1).

A profile (``core/normalize/profiles/<name>.yaml``) only takes the envelope off: it says how a file
of the product is told (``detect``), which logical artifact its records are (``artifact``), and
where in a record the host, channel, event code, event time and the original event's fields are
(``record``). The record it builds is what that artifact's own parser would give, so the mapping
files of the artifact apply as they are (6.2). Adding a product is one profile and one golden test.

    schema: 1
    name: ecs_winlog
    source: "<the public document the profile was written from>"
    detect: {format: jsonl | csv, keys: [<paths that must be there>], without: [<paths that must not>]}
    artifact: evtx
    keep: false                  # true: the record starts as the export's own fields
    record:                      # <path in the record>: {from: <path or list of paths>} | {const: <value>}
      Event.System.Channel: {from: winlog.channel}   # or a list of those, each with when: {<path>: [values]}
    rest: {into: Event.EventData, except: [Hostname, Channel]}   # a flat export: its other top-level
                                 # fields (not empty) are the original event's fields, put under one path

Each profile is a parser of its own (``export:<name>``) whose version is the profile's content hash,
so a changed profile is a changed parser. It says ``origin = 'tool_output'``; under a root
registered as a query export the stream is ``query_export`` (``writer.open_stream``). Either way the
times are ``external_tool`` at best and the log units are not the observed ones.

Profiles are read with PyYAML from files: this module imports nothing of ``normalize``.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

import orjson
import yaml

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.csvfile import CsvReading, header_of
from casestrata.core.parsers.lines import LineParser, head_lines

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

PROFILES = Path(__file__).resolve().parent.parent / "normalize" / "profiles"
FORMATS = ("jsonl", "csv")
_MISSING = object()


class ProfileError(ValueError):
    """A profile file that cannot be used."""


def lookup(fields: Any, path: str) -> Any:
    """The value at a dotted path, nested objects or flat dotted keys alike (as ``normalize.lookup``)."""
    parts = path.split(".")
    node, i = fields, 0
    while i < len(parts):
        if not isinstance(node, Mapping):
            return _MISSING
        for j in range(len(parts), i, -1):
            key = ".".join(parts[i:j])
            if key in node:
                node, i = node[key], j
                break
        else:
            return _MISSING
    return node


@dataclass(frozen=True)
class LocalTime:
    """A wall clock without a zone (``local``) given the offset of the host's clock, which the same record
    gives twice: when the collector took the record in, once on the host's wall clock and once in UTC
    (``offset_of``: [the wall clock, the UTC time]). Their difference is the offset plus the seconds the
    record took between the two (patch 9-2: NXLog's EventReceivedTime and @timestamp, 1 to 6 seconds apart in
    the APT29 datasets, where @timestamp itself was up to 498 seconds after the event).

    The value is the wall clock as the record wrote it with that offset after it (``2019-05-02 23:17:35-04:00``):
    the Timeliner puts it in UTC, and the event's ts_raw is the record's own time with what was found for it.
    The offset is the one of a zone in use (``ZONE_OFFSETS_MIN``) the difference is nearest to, and the
    difference may be at most ``LEAD_S`` before it and ``LAG_MAX_S`` after it (the UTC time is taken later).
    Anything else gives no value, and the next source is used: a record held back longer reads as another
    zone (a whole hour late is another offset), which no record can tell by itself."""
    local: str
    received_local: str
    received_utc: str

    def value(self, found: Mapping[str, Any]) -> str | None:
        written = lookup(found, self.local)
        event, local, utc = (_wall(written), _wall(lookup(found, self.received_local)),
                             _instant(lookup(found, self.received_utc)))
        if event is None or local is None or utc is None:
            return None
        # UTC minus the wall clock: minus the zone's offset (east of UTC), and the seconds between the readings
        difference = (utc - local).total_seconds()
        offset_min = min(ZONE_OFFSETS_MIN, key=lambda m: abs(difference + m * 60))
        if not -LEAD_S <= difference + offset_min * 60 <= LAG_MAX_S:
            return None
        sign, size = ("+" if offset_min >= 0 else "-"), abs(offset_min)
        return f"{written.strip()}{sign}{size // 60:02d}:{size % 60:02d}"


LEAD_S = 30               # the UTC reading may be this much before the wall clock's (two clocks of one machine)
LAG_MAX_S = 120           # and this much after it: the collector's own handing on (1 to 6 seconds seen)
# The offsets of the zones in use, in minutes east of UTC (IANA tz database, standard and daylight time).
ZONE_OFFSETS_MIN = tuple(sorted({h * 60 for h in range(-12, 15)} | {
    -570, -210, -150, 210, 270, 330, 345, 390, 525, 570, 630, 765, 825}))
_WALL_TEXT = re.compile(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?")


def _wall(value: Any) -> datetime | None:
    hit = _WALL_TEXT.fullmatch(value.strip()) if isinstance(value, str) else None
    if not hit:
        return None
    try:
        return datetime(*(int(hit[i]) for i in range(1, 7)), int((hit[7] or "0").ljust(6, "0")))
    except ValueError:
        return None


def _instant(value: Any) -> datetime | None:
    """A time that says its offset (Z or ±hh:mm), as a UTC wall clock; None for one that does not."""
    if not isinstance(value, str):
        return None
    try:
        at = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if at.tzinfo is None:
        return None
    return at.astimezone(timezone.utc).replace(tzinfo=None)


def _source(found: Mapping[str, Any], source: str | LocalTime) -> Any:
    return source.value(found) if isinstance(source, LocalTime) else lookup(found, source)


def _put(record: dict[str, Any], path: str, value: Any) -> None:
    node = record
    parts = path.split(".")
    for part in parts[:-1]:
        child = node.get(part)
        if not isinstance(child, dict):
            child = node[part] = {}
        node = child
    node[parts[-1]] = value


@dataclass(frozen=True)
class Profile:
    name: str
    source: str
    format: str
    keys: tuple[str, ...]
    without: tuple[str, ...]
    artifact: str
    keep: bool
    rest: tuple[str, frozenset[str]] | None   # (into, the envelope's keys): the other top-level fields go into
    # (path, alternatives): each alternative is (when, sources, const); the first whose ``when`` holds is used
    record: tuple[tuple[str, tuple[tuple[tuple[tuple[str, frozenset[str]], ...], tuple[str, ...], Any], ...]], ...]
    digest: str

    def matches(self, sample: Mapping[str, Any]) -> bool:
        return all(lookup(sample, k) is not _MISSING for k in self.keys) and \
            all(lookup(sample, k) is _MISSING for k in self.without)

    def build(self, found: Mapping[str, Any]) -> dict[str, Any]:
        record: dict[str, Any] = dict(found) if self.keep else {}
        for path, alternatives in self.record:
            for when, sources, const in alternatives:
                if not all(str(lookup(found, key)) in values for key, values in when):
                    continue
                if not sources:
                    _put(record, path, const)
                    break
                value = next((v for v in (_source(found, s) for s in sources)
                              if v is not _MISSING and v is not None and v != ""), None)
                if value is not None:
                    _put(record, path, value)
                break
        if self.rest is not None:
            into, envelope = self.rest
            _put(record, into, {k: v for k, v in found.items() if k not in envelope and v is not None and v != ""})
        return record


def _paths(rel: str, value: Any, what: str) -> tuple[str, ...]:
    items = value if isinstance(value, list) else [value]
    if not items or not all(isinstance(x, str) and x and not x.startswith(".") and not x.endswith(".") for x in items):
        raise ProfileError(f"{rel}: {what} is a dotted path or a list of them")
    return tuple(items)


def _sources(rel: str, value: Any) -> tuple[str | LocalTime, ...]:
    """The paths of ``from``, where one may also be ``{local: <path>, offset_of: [<wall clock>, <UTC>]}``."""
    out: list[str | LocalTime] = []
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, dict):
            given = item.get("offset_of")
            if set(item) != {"local", "offset_of"} or not isinstance(given, list) or len(given) != 2:
                raise ProfileError(f"{rel}: a local time in from is {{local: <path>, offset_of: [<wall clock>, <UTC>]}}")
            local, = _paths(rel, item["local"], "local")
            wall, utc = _paths(rel, given, "offset_of")
            out.append(LocalTime(local, wall, utc))
        else:
            out.extend(_paths(rel, item, "from"))
    if not out:
        raise ProfileError(f"{rel}: from is a dotted path or a list of them")
    return tuple(out)


def load(path: Path) -> Profile:
    rel = path.name
    raw = path.read_bytes()
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ProfileError(f"{rel}: not readable YAML: {exc}") from None
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise ProfileError(f"{rel}: a profile is a mapping with schema 1")
    unknown = set(data) - {"schema", "name", "source", "detect", "artifact", "keep", "record", "rest"}
    if unknown:
        raise ProfileError(f"{rel}: unknown key {sorted(unknown)[0]!r}")
    if data.get("name") != path.stem:
        raise ProfileError(f"{rel}: name must be {path.stem!r}, the file's")
    if not isinstance(data.get("source"), str) or not data["source"].strip():
        raise ProfileError(f"{rel}: source (the public document it was written from) is required")
    detect = data.get("detect")
    if not isinstance(detect, dict) or detect.get("format") not in FORMATS or not detect.get("keys"):
        raise ProfileError(f"{rel}: detect needs a format ({', '.join(FORMATS)}) and keys")
    if set(detect) - {"format", "keys", "without"}:
        raise ProfileError(f"{rel}: detect takes format, keys and without")
    artifact = data.get("artifact")
    if not isinstance(artifact, str) or not artifact:
        raise ProfileError(f"{rel}: artifact (the logical artifact of its records) is required")
    rules = []
    record = data.get("record") or {}
    if not isinstance(record, dict):
        raise ProfileError(f"{rel}: record is a mapping")
    for target, specs in record.items():
        _paths(rel, target, "a record path")
        alternatives = []
        for spec in specs if isinstance(specs, list) else [specs]:
            if not isinstance(spec, dict) or set(spec) - {"from", "const", "when"} or                     len({"from", "const"} & set(spec)) != 1:
                raise ProfileError(f"{rel}: {target}: give from or const (and, in a list, when)")
            when = spec.get("when") or {}
            if not isinstance(when, dict) or not all(isinstance(v, list) and v for v in when.values()):
                raise ProfileError(f"{rel}: {target}: when maps a path to the values it may have")
            condition = tuple((_paths(rel, k, "when")[0], frozenset(str(x) for x in v)) for k, v in when.items())
            if "from" in spec:
                alternatives.append((condition, _sources(rel, spec["from"]), None))
            else:
                alternatives.append((condition, (), spec["const"]))
        if not alternatives:
            raise ProfileError(f"{rel}: {target}: give from or const")
        rules.append((target, tuple(alternatives)))
    rest = data.get("rest")
    if rest is not None:
        if not isinstance(rest, dict) or set(rest) != {"into", "except"} or not isinstance(rest["except"], list) or \
                not all(isinstance(k, str) and k for k in rest["except"]):
            raise ProfileError(f"{rel}: rest is {{into: <path>, except: [<top-level keys of the envelope>]}}")
        rest = (_paths(rel, rest["into"], "rest.into")[0], frozenset(rest["except"]))
    return Profile(data["name"], data["source"], detect["format"], _paths(rel, detect["keys"], "keys"),
                   _paths(rel, detect.get("without") or [], "without") if detect.get("without") else (),
                   artifact, bool(data.get("keep", False)), rest, tuple(rules),
                   hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()[:16])  # the same on every checkout


def profiles(folder: Path = PROFILES) -> tuple[Profile, ...]:
    return tuple(load(path) for path in sorted(folder.glob("*.yaml"))) if folder.is_dir() else ()


class _JsonExport(LineParser):
    origin = "tool_output"

    def __init__(self, profile: Profile) -> None:
        self.profile = profile
        self.name = f"export:{profile.name}"
        self.version = profile.digest
        self.artifacts = (profile.artifact,)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 2)
        try:
            first = orjson.loads(lines[0]) if lines else None
        except orjson.JSONDecodeError:
            return 0.0
        return 0.92 if isinstance(first, dict) and self.profile.matches(first) else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        try:
            value = orjson.loads(text)
        except orjson.JSONDecodeError:
            return None
        return self.profile.build(value) if isinstance(value, dict) else None


class _CsvExport(CsvReading):
    origin = "tool_output"

    def __init__(self, profile: Profile) -> None:
        self.profile = profile
        self.name = f"export:{profile.name}"
        self.version = profile.digest
        self.artifacts = (profile.artifact,)

    def sniff(self, head: bytes, name: str) -> float:
        found = header_of(head)
        return 0.92 if found and self.profile.matches({k: "" for k in found[0]}) else 0.0

    def row(self, fields: dict[str, Any], ctx: ParseContext) -> dict[str, Any]:
        return self.profile.build(fields)


def parsers(folder: Path = PROFILES) -> tuple[Any, ...]:
    """One parser per profile, in the order of their names."""
    return tuple(_JsonExport(p) if p.format == "jsonl" else _CsvExport(p) for p in profiles(folder))
