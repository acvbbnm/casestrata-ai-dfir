"""Normalization: the one layer that turns the fields a parser read into the columns and ``attrs`` of
an event (docs/spec/05_DESIGN_SPEC.md 6.2, 6.3).

Two kinds of YAML file drive it, and nothing else:

    fields.yaml                    the field dictionary: names, types, where each is kept, Sigma aliases
    mappings/<artifact>/_artifact.yaml
                                   what every record of the artifact gives: host, channel, event code,
                                   times, summary
    mappings/<artifact>/<name>.yaml
                                   one kind of record: what it matches and the fields it fills

A file that names an event type names its evidence class too (``evidence``, ``EVIDENCE``): what that
kind of event shows, so that an analysis asks "what ran" of execution evidence and not of a list that
only says a file was there (ShimCache, Amcache). An event type has one class in every file. An
artifact file without an event type says so (``catch_all: true``): its records that no mapping
matches stay untyped (searchable, seen by no template or rule). A record whose event code no file maps
gets the issue ``no_mapping:<code>``; an artifact with no event code (csv, text) gets none.

``compile()`` reads them all once and refuses anything it cannot vouch for: a name the dictionary does
not have, a transform that cannot give the field's type, two files that match the same record, a file
without its ``source`` (the public document the mapping was written from, 13.3), an event type without
its evidence class or with two. An engine with a
mapping it refused does not start, so a record is never normalized by half a rule set.

``Normalizer.apply(fields, artifact)`` then gives the normalized values of one record. It reads no
times (``timeliner`` does) and touches no database: it runs in the worker, next to the parser.

This module imports no database, no network and nothing of ``store``; its errors are its own
(``MappingError``) and the engine reports them as ``E_INVALID_PARAMS``.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import string
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from casestrata.core.timeliner import FORMATS

HERE = Path(__file__).resolve().parent
FIELDS_FILE = "fields.yaml"
MAPPINGS = "mappings"
COMMON = "_artifact.yaml"
SCHEMA = 1

# The events columns a mapping may fill (the rest are identity, time, host and the stream's own).
COLUMNS = frozenset({
    "event_type", "event_code", "outcome", "actor_account", "target_account", "logon_type", "session_id",
    "src_ip", "src_port", "dst_ip", "dst_port", "domain", "process_name", "process_path", "command_line",
    "pid", "parent_pid", "parent_name", "file_path", "file_hash", "registry_key"})
TYPES = ("account", "int", "port", "ip", "keyword", "text", "path", "name", "hash", "outcome")
TIME_KINDS = ("event", "created", "modified", "accessed", "changed", "executed", "first_seen", "last_seen",
              "collected", "other")
OUTCOMES = ("success", "failure")
# What a kind of event shows (docs/design/PHASE_F_PLAN.md F0). Only `execution` says a program ran;
# `presence` says a file or a program was on the machine (ShimCache, Amcache), which is not the same.
EVIDENCE = ("execution", "presence", "configuration", "access", "logon", "account", "network", "device",
            "deletion", "change", "detection", "collection_state", "log_integrity", "other")
EMPTY = frozenset({""})         # values that count as missing unless a field says more
SUMMARY_MAX = 2000               # characters
NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
ARTIFACT = re.compile(r"[a-z][a-z0-9_]{0,31}")
CONTEXT = ("host", "channel", "event_code", "event_type")  # names a summary may use besides fields
NO_TIME_ZERO = ("webkit", "filetime")   # formats whose 0 is how a file says "no time" (Chromium's end_time of
#                                         an interrupted download, a FILETIME never set): no time source, no error


class MappingError(ValueError):
    """A dictionary or mapping file that cannot be used. ``file`` is relative to the mapping folder."""

    def __init__(self, file: str, problem: str) -> None:
        super().__init__(f"{file}: {problem}")
        self.file = file
        self.problem = problem


# ---------------------------------------------------------------- transforms
# Each takes the value found (or the values, for account_join) and gives (result, problem). A result
# of None with no problem means the value is missing; a problem is a short code for the warning.

def _text(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value).strip()
    return None


def _t_str(value: Any) -> tuple[Any, str | None]:
    text = _text(value)
    return (text, None) if text is not None else (None, "not_scalar")


def _t_lower(value: Any) -> tuple[Any, str | None]:
    text, problem = _t_str(value)
    return (text.lower() if text is not None else None), problem


def _t_int(value: Any) -> tuple[Any, str | None]:
    if isinstance(value, bool):
        return None, "not_int"
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            number = int(text, 16) if text[:2].lower() == "0x" else int(text, 10)
        except ValueError:
            return None, "not_int"
    else:
        return None, "not_int"
    return (number, None) if -(1 << 63) <= number < (1 << 63) else (None, "not_int")


def _t_port(value: Any) -> tuple[Any, str | None]:
    number, problem = _t_int(value)
    if problem:
        return None, "not_port"
    return (number, None) if 0 <= number <= 65535 else (None, "not_port")


def _t_ip(value: Any) -> tuple[Any, str | None]:
    text = _text(value)
    if text is None:
        return None, "not_ip"
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None, "not_ip"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address), None


def _t_hash(value: Any) -> tuple[Any, str | None]:
    text = _text(value)
    if text is None:
        return None, "not_hash"
    text = text.lower()
    return (text, None) if re.fullmatch(r"(?:[0-9a-f]{2}){16,64}", text) else (None, "not_hash")


def _t_basename(value: Any) -> tuple[Any, str | None]:
    text, problem = _t_str(value)
    if text is None:
        return None, problem
    return re.split(r"[\\/]", text)[-1] or None, None


def _t_account(value: Any) -> tuple[Any, str | None]:
    text, problem = _t_str(value)
    return (text.lower() or None) if text is not None else None, problem


def _t_account_join(domain: Any, name: Any) -> tuple[Any, str | None]:
    """``<domain>\\<name>`` in lower case (6.3); the name alone when the domain is not known."""
    name_text, problem = _t_str(name)
    if problem or not name_text:
        return None, problem
    domain_text, problem = _t_str(domain) if domain is not None else ("", None)
    if problem:
        return None, problem
    if not domain_text or "\\" in name_text:
        return name_text.lower(), None
    return f"{domain_text}\\{name_text}".lower(), None


def _t_host(value: Any) -> tuple[Any, str | None]:
    """The short host name in lower case (6.3); an address stays the address."""
    text, problem = _t_str(value)
    if not text:
        return None, problem
    text = text.lower().rstrip(".")
    ip, _ = _t_ip(text)
    if ip is not None:
        return ip, None
    return text.split(".", 1)[0] or None, None


# name -> (function, number of values it takes, the field types it can give)
TRANSFORMS: dict[str, tuple[Any, int, frozenset[str]]] = {
    "str": (_t_str, 1, frozenset({"keyword", "text", "path", "name"})),
    "lower": (_t_lower, 1, frozenset({"keyword", "text", "path", "name", "outcome"})),
    "int": (_t_int, 1, frozenset({"int"})),
    "port": (_t_port, 1, frozenset({"port"})),
    "ip": (_t_ip, 1, frozenset({"ip"})),
    "hash": (_t_hash, 1, frozenset({"hash"})),
    "basename": (_t_basename, 1, frozenset({"name"})),
    "account": (_t_account, 1, frozenset({"account"})),
    "account_join": (_t_account_join, 2, frozenset({"account"})),
    "host": (_t_host, 1, frozenset({"host"})),
}
DEFAULT_TRANSFORM = {"account": "account", "int": "int", "port": "port", "ip": "ip", "keyword": "lower",
                     "text": "str", "path": "str", "name": "str", "hash": "hash", "outcome": "lower",
                     "host": "host"}


# ---------------------------------------------------------------- compiled form

@dataclass(frozen=True)
class FieldSpec:
    """One standard field of the dictionary."""
    name: str
    type: str
    storage: str          # column | attr
    sigma: tuple[str, ...]


@dataclass(frozen=True)
class _Rule:
    """How one field is filled from a record."""
    name: str
    type: str
    sources: tuple[str, ...]      # field paths; empty with const
    const: Any
    transform: str
    empty: frozenset[str]
    pattern: re.Pattern[str] | None
    table: Mapping[str, str] | None


@dataclass(frozen=True)
class _Mapping:
    file: str
    artifact: str
    channel: str | None           # lower case; None matches every channel
    codes: frozenset[str] | None  # None matches every code
    lane: str | None
    event_type: str | None
    times: tuple[tuple[str, str, str], ...] | None   # (field path, time_kind, format); None keeps the artifact's
    rules: tuple[_Rule, ...]
    summary: tuple[tuple[str, str | None], ...] | None
    evidence: str | None = None   # with event_type
    untimed: str | None = None    # why its events have no time (the format writes none)
    attack: tuple[str, ...] = ()  # MITRE ATT&CK technique IDs an event of it may be a sign of (hints, F16)
    providers: frozenset[str] | None = None  # lower case; None matches every provider (the record's attr
    #                                          ``provider``: an event log channel is written by many, F19)


@dataclass(frozen=True)
class _Common:
    file: str
    artifact: str
    lane: str
    event_type: str | None
    host: _Rule | None
    channel: _Rule | None
    event_code: _Rule | None
    times: tuple[tuple[str, str, str], ...]
    rules: tuple[_Rule, ...]
    summary: tuple[tuple[str, str | None], ...] | None
    evidence: str | None = None   # with event_type
    catch_all: bool = False       # without event_type: the records no mapping matches stay untyped
    untimed: str | None = None    # why its events have no time (the format writes none)
    attack: tuple[str, ...] = ()  # MITRE ATT&CK technique IDs (hints, F16)


@dataclass(frozen=True)
class TimeSource:
    """A time field of the record: one event is made per time source that has a value."""
    field: str      # the field path, the event's ts_field
    kind: str       # time_kind
    raw: Any        # the value as the record has it
    format: str = "auto"  # how the Timeliner reads it (timeliner.FORMATS)


@dataclass(frozen=True)
class Normalized:
    """What one record normalizes to. ``columns`` are events columns, ``attrs`` the JSON of attributes."""
    artifact: str
    host: str | None
    channel: str
    event_code: str | None
    lane: str
    event_type: str | None
    columns: Mapping[str, Any]
    attrs: Mapping[str, Any]
    summary: str | None
    times: tuple[TimeSource, ...]
    mapping: str | None             # the mapping file used besides the artifact's own, if any
    issues: tuple[str, ...]         # normalization warning reasons, e.g. 'not_ip:src_ip', 'no_mapping:4624'
    fqdn: str | None = None         # the host as written, when it was a dotted name (hosts.fqdn, 6.3)


# ---------------------------------------------------------------- loading

class _Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):   # type: ignore[misc]
    """SafeLoader that refuses a key given twice: PyYAML would keep the last one without a word.
    libyaml's where PyYAML was built with it (as the rules are read): a worker is started for every
    stream and reads the six hundred mapping files first, which took half a second with the loader
    written in Python."""


def _no_duplicates(loader: _Loader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"key given twice: {key!r}", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def _load(path: Path, rel: str) -> dict[str, Any]:
    try:
        data = yaml.load(path.read_bytes().decode("utf-8"), Loader=_Loader)  # noqa: S506 - SafeLoader subclass
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise MappingError(rel, f"not readable YAML: {exc}") from None
    if not isinstance(data, dict):
        raise MappingError(rel, "the file is not a mapping of keys")
    if data.get("schema") != SCHEMA:
        raise MappingError(rel, f"schema must be {SCHEMA}")
    return data


def _keys(rel: str, where: str, data: Mapping[str, Any], allowed: set[str], required: set[str] = frozenset()) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise MappingError(rel, f"{where}: unknown key {unknown[0]!r}")
    missing = sorted(required - set(data))
    if missing:
        raise MappingError(rel, f"{where}: {missing[0]!r} is required")


def _dictionary(directory: Path) -> tuple[dict[str, FieldSpec], tuple[str, ...]]:
    rel = FIELDS_FILE
    data = _load(directory / FIELDS_FILE, rel)
    _keys(rel, "dictionary", data, {"schema", "lanes", "fields"}, {"lanes", "fields"})
    lanes = data["lanes"]
    if not isinstance(lanes, list) or not lanes or not all(isinstance(x, str) and NAME.fullmatch(x) for x in lanes):
        raise MappingError(rel, "lanes must be a list of lower-case names")
    if not isinstance(data["fields"], dict) or not data["fields"]:
        raise MappingError(rel, "fields must be a mapping of names")
    fields: dict[str, FieldSpec] = {}
    aliases: dict[str, str] = {}
    for name, spec in data["fields"].items():
        if not isinstance(name, str) or not NAME.fullmatch(name) or name in CONTEXT:
            raise MappingError(rel, f"bad field name {name!r}")
        if not isinstance(spec, dict):
            raise MappingError(rel, f"{name}: must be a mapping")
        _keys(rel, name, spec, {"type", "storage", "sigma"}, {"type", "storage"})
        if spec["type"] not in TYPES:
            raise MappingError(rel, f"{name}: unknown type {spec['type']!r}")
        if spec["storage"] not in ("column", "attr"):
            raise MappingError(rel, f"{name}: storage must be column or attr")
        if (spec["storage"] == "column") != (name in COLUMNS):
            raise MappingError(rel, f"{name}: storage=column is for the events columns only")
        sigma = spec.get("sigma", [])
        if not isinstance(sigma, list) or not all(isinstance(x, str) and x for x in sigma):
            raise MappingError(rel, f"{name}: sigma must be a list of names")
        for alias in sigma:
            if alias in aliases:
                raise MappingError(rel, f"{name}: Sigma name {alias!r} is already {aliases[alias]}")
            aliases[alias] = name
        fields[name] = FieldSpec(name, spec["type"], spec["storage"], tuple(sigma))
    return fields, tuple(lanes)


def _path(rel: str, where: str, value: Any) -> str:
    if not isinstance(value, str) or not value or value.startswith(".") or value.endswith(".") or ".." in value:
        raise MappingError(rel, f"{where}: a field path is a non-empty dotted name")
    return value


def _rule(rel: str, name: str, type_: str, spec: Any) -> _Rule:
    if not isinstance(spec, dict):
        raise MappingError(rel, f"{name}: must be a mapping")
    _keys(rel, name, spec, {"from", "const", "transform", "empty", "pattern", "map"})
    if ("from" in spec) == ("const" in spec):
        raise MappingError(rel, f"{name}: give exactly one of from and const")
    transform = spec.get("transform", DEFAULT_TRANSFORM[type_])
    if transform not in TRANSFORMS:
        raise MappingError(rel, f"{name}: unknown transform {transform!r}")
    function, arity, gives = TRANSFORMS[transform]
    if type_ not in gives:
        raise MappingError(rel, f"{name}: transform {transform} cannot give a {type_}")
    const = None
    sources: tuple[str, ...] = ()
    if "const" in spec:
        if "transform" in spec or "empty" in spec or "pattern" in spec or "map" in spec:
            raise MappingError(rel, f"{name}: const takes nothing else")
        const, problem = function(spec["const"]) if arity == 1 else (None, "two values")
        if problem or const is None or (type_ == "outcome" and const not in OUTCOMES):
            raise MappingError(rel, f"{name}: const {spec['const']!r} is not a {type_}")
    else:
        raw = spec["from"]
        sources = tuple(_path(rel, name, x) for x in (raw if isinstance(raw, list) else [raw]))
        if not sources:
            raise MappingError(rel, f"{name}: from is empty")
        if arity == 2 and len(sources) != 2:
            raise MappingError(rel, f"{name}: {transform} takes two fields")
    empty = spec.get("empty", [])
    if not isinstance(empty, list) or not all(isinstance(x, str) for x in empty):
        raise MappingError(rel, f"{name}: empty must be a list of strings")
    pattern = None
    if "pattern" in spec:
        try:
            pattern = re.compile(spec["pattern"])
        except (re.error, TypeError) as exc:
            raise MappingError(rel, f"{name}: bad pattern: {exc}") from None
        if pattern.groups != 1:
            raise MappingError(rel, f"{name}: a pattern has exactly one group")
    table = spec.get("map")
    if table is not None:
        if not isinstance(table, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in table.items()):
            raise MappingError(rel, f"{name}: map is from strings to strings")
        if type_ == "outcome" and not set(table.values()) <= set(OUTCOMES):
            raise MappingError(rel, f"{name}: an outcome maps to success or failure")
    return _Rule(name, type_, sources, const, transform, EMPTY | frozenset(empty), pattern, table)


def _rules(rel: str, data: Mapping[str, Any], fields: Mapping[str, FieldSpec]) -> tuple[_Rule, ...]:
    out = []
    for section, storage in (("fields", "column"), ("attrs", "attr")):
        block = data.get(section, {})
        if not isinstance(block, dict):
            raise MappingError(rel, f"{section} must be a mapping")
        for name, spec in block.items():
            if name not in fields:
                raise MappingError(rel, f"{section}: {name!r} is not in the field dictionary")
            if fields[name].storage != storage:
                raise MappingError(rel, f"{section}: {name} is kept as {fields[name].storage}, not under {section}")
            out.append(_rule(rel, name, fields[name].type, spec))
    return tuple(out)


def _times(rel: str, value: Any) -> tuple[tuple[str, str, str], ...]:
    if not isinstance(value, list):
        raise MappingError(rel, "time must be a list")
    out = []
    for item in value:
        if not isinstance(item, dict):
            raise MappingError(rel, "time: each entry is a mapping")
        _keys(rel, "time", item, {"field", "kind", "format"}, {"field", "kind"})
        if item["kind"] not in TIME_KINDS:
            raise MappingError(rel, f"time: unknown kind {item['kind']!r}")
        if item.get("format", "auto") not in FORMATS:
            raise MappingError(rel, f"time: unknown format {item['format']!r}")
        out.append((_path(rel, "time", item["field"]), item["kind"], item.get("format", "auto")))
    if len({f for f, _, _ in out}) != len(out):
        raise MappingError(rel, "time: a field is listed twice")
    return tuple(out)


def _summary(rel: str, value: Any, names: set[str]) -> tuple[tuple[str, str | None], ...]:
    if not isinstance(value, str):
        raise MappingError(rel, "summary must be a string")
    parts = []
    try:
        for literal, name, spec, conversion in string.Formatter().parse(value):
            if name is not None and (spec or conversion or name not in names):
                raise MappingError(rel, f"summary: {{{name}}} is not a field name")
            parts.append((literal, name))
    except ValueError as exc:
        raise MappingError(rel, f"summary: {exc}") from None
    return tuple(parts)


def _lane(rel: str, value: Any, lanes: tuple[str, ...]) -> str:
    if value not in lanes:
        raise MappingError(rel, f"lane must be one of {', '.join(lanes)}")
    return value


def _event_type(rel: str, value: Any) -> str | None:
    if value is not None and (not isinstance(value, str) or not NAME.fullmatch(value)):
        raise MappingError(rel, "event_type is a lower-case name")
    return value


def _source(rel: str, data: Mapping[str, Any]) -> None:
    if not isinstance(data.get("source"), str) or not data["source"].strip():
        raise MappingError(rel, "source (the public document this was written from) is required")


def _evidence(rel: str, data: Mapping[str, Any], event_type: str | None) -> str | None:
    """A file that names an event type names its evidence class; one that does not, does not."""
    value = data.get("evidence")
    if event_type is None:
        if value is not None:
            raise MappingError(rel, "evidence goes with event_type: this file names no event type")
        return None
    if value not in EVIDENCE:
        raise MappingError(rel, f"evidence (what a {event_type} shows) must be one of {', '.join(EVIDENCE)}")
    return value


_TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _attack(rel: str, data: Mapping[str, Any]) -> tuple[str, ...]:
    """``attack``: the ATT&CK techniques an event of the file may be a sign of. A hint for the person and the
    AI who choose the technique of a step; it decides nothing."""
    value = data.get("attack", [])
    if not isinstance(value, list) or not all(isinstance(v, str) and _TECHNIQUE.fullmatch(v) for v in value):
        raise MappingError(rel, "attack is a list of ATT&CK technique IDs (T1059 or T1059.001)")
    if value and data.get("event_type") is None:
        raise MappingError(rel, "attack goes with an event_type")
    return tuple(value)


def _untimed(rel: str, data: Mapping[str, Any]) -> str | None:
    value = data.get("untimed")
    if value is not None and (not isinstance(value, str) or not value.strip()):
        raise MappingError(rel, "untimed says why the events have no time")
    return value


def _common(rel: str, artifact: str, data: dict[str, Any], fields: Mapping[str, FieldSpec],
            lanes: tuple[str, ...], names: set[str]) -> _Common:
    _keys(rel, "artifact", data, {"schema", "source", "artifact", "lane", "event_type", "evidence", "catch_all",
                                  "untimed", "host", "channel", "event_code", "time", "fields", "attrs", "summary",
                                  "attack"},
          {"source", "artifact", "lane"})
    _source(rel, data)
    if data["artifact"] != artifact:
        raise MappingError(rel, f"artifact must be {artifact!r}, the folder's name")
    event_type = _event_type(rel, data.get("event_type"))
    catch_all = data.get("catch_all", False)
    if not isinstance(catch_all, bool):
        raise MappingError(rel, "catch_all is true or false")
    if event_type is None and not catch_all:
        raise MappingError(rel, "an artifact file without event_type says catch_all: true (its unmatched records "
                                "stay untyped)")
    if event_type is not None and catch_all:
        raise MappingError(rel, "catch_all is for an artifact file without event_type")
    host = _rule(rel, "host", "host", data["host"]) if "host" in data else None
    channel = _rule(rel, "channel", "text", data["channel"]) if "channel" in data else None
    code = _rule(rel, "event_code", "keyword", {"transform": "str", **data["event_code"]}) \
        if isinstance(data.get("event_code"), dict) else (_rule(rel, "event_code", "keyword", data["event_code"])
                                                         if "event_code" in data else None)
    return _Common(rel, artifact, _lane(rel, data["lane"], lanes), event_type,
                   host, channel, code, _times(rel, data.get("time", [])), _rules(rel, data, fields),
                   _summary(rel, data["summary"], names) if "summary" in data else None,
                   _evidence(rel, data, event_type), catch_all, _untimed(rel, data), _attack(rel, data))


def _mapping(rel: str, artifact: str, data: dict[str, Any], fields: Mapping[str, FieldSpec],
             lanes: tuple[str, ...], names: set[str]) -> _Mapping:
    _keys(rel, "mapping", data, {"schema", "source", "match", "lane", "event_type", "evidence", "untimed", "time",
                                 "fields", "attrs", "summary", "attack"}, {"source", "match"})
    _source(rel, data)
    match = data["match"]
    if not isinstance(match, dict):
        raise MappingError(rel, "match must be a mapping")
    _keys(rel, "match", match, {"artifact", "channel", "event_code", "provider"}, {"artifact"})
    if match["artifact"] != artifact:
        raise MappingError(rel, f"match.artifact must be {artifact!r}, the folder's name")
    channel = match.get("channel")
    if channel is not None and (not isinstance(channel, str) or not channel):
        raise MappingError(rel, "match.channel is a non-empty string")
    codes = match.get("event_code")
    if codes is not None:
        codes = codes if isinstance(codes, list) else [codes]
        if not codes or not all(isinstance(c, (str, int)) and not isinstance(c, bool) for c in codes):
            raise MappingError(rel, "match.event_code is a code or a list of codes")
        codes = frozenset(str(c) for c in codes)
    if channel is None and codes is None:
        raise MappingError(rel, "match needs a channel or an event_code; the artifact's own file covers the rest")
    providers = match.get("provider")
    if providers is not None:
        providers = providers if isinstance(providers, list) else [providers]
        if not providers or not all(isinstance(p, str) and p.strip() for p in providers):
            raise MappingError(rel, "match.provider is a provider name or a list of them")
        providers = frozenset(p.strip().lower() for p in providers)
    event_type = _event_type(rel, data.get("event_type"))
    return _Mapping(rel, artifact, channel.lower() if channel else None, codes,
                    _lane(rel, data["lane"], lanes) if "lane" in data else None,
                    event_type,
                    _times(rel, data["time"]) if "time" in data else None,
                    _rules(rel, data, fields), _summary(rel, data["summary"], names) if "summary" in data else None,
                    _evidence(rel, data, event_type), _untimed(rel, data), _attack(rel, data), providers)


def _classes(commons: Mapping[str, _Common], mappings: Mapping[str, list[_Mapping]]) -> dict[str, str]:
    """event type -> evidence class, the same in every file; a mapping that types nothing under an
    artifact that types nothing is refused (a file of its own that matches records must say what they are)."""
    found: dict[str, tuple[str, str]] = {}
    files = [(c.file, c.event_type, c.evidence) for c in commons.values()]
    for c in commons.values():
        if c.event_type is not None and not c.times and c.untimed is None:
            raise MappingError(c.file, "its events have no time: say why (untimed)")
    for artifact, listed in mappings.items():
        common = commons[artifact]
        for m in listed:
            if m.event_type is None and common.event_type is None:
                raise MappingError(m.file, "names no event_type, and neither does the artifact file")
            times = m.times if m.times is not None else common.times
            if not times and m.untimed is None and common.untimed is None:
                raise MappingError(m.file, "its events have no time: say why (untimed)")
            files.append((m.file, m.event_type, m.evidence))
    for file, event_type, evidence in files:
        if event_type is None:
            continue
        seen = found.setdefault(event_type, (evidence, file))
        if seen[0] != evidence:
            raise MappingError(file, f"{event_type} is evidence {evidence!r} here but {seen[0]!r} in {seen[1]}")
    return {event_type: evidence for event_type, (evidence, _) in found.items()}


def _overlap(a: _Mapping, b: _Mapping) -> bool:
    channels = a.channel is None or b.channel is None or a.channel == b.channel
    codes = a.codes is None or b.codes is None or bool(a.codes & b.codes)
    providers = a.providers is None or b.providers is None or bool(a.providers & b.providers)
    return channels and codes and providers


def _files(directory: Path) -> list[tuple[str, Path]]:
    """Every file norm_hash covers, as (path relative to the folder in posix form, path)."""
    out = [(FIELDS_FILE, directory / FIELDS_FILE)]
    root = directory / MAPPINGS
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if path.is_file():
                out.append((path.relative_to(directory).as_posix(), path))
    return out


def compile(directory: Path | str | None = None) -> Normalizer:  # noqa: A001 - the name the spec gives
    """Read the dictionary and every mapping under ``directory`` (this package's own by default)."""
    directory = Path(directory) if directory is not None else HERE
    fields, lanes = _dictionary(directory)
    names = set(fields) | set(CONTEXT)
    commons: dict[str, _Common] = {}
    mappings: dict[str, list[_Mapping]] = {}
    digest = hashlib.sha256()
    for rel, path in _files(directory):
        # Line endings aside, as the rule set's and the profiles' hashes: a Windows checkout (autocrlf)
        # and a Linux one of the same mappings are the same rule set.
        content = path.read_bytes().replace(b"\r\n", b"\n")
        digest.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(content).hexdigest().encode() + b"\n")
        if rel == FIELDS_FILE:
            continue
        parts = rel.split("/")
        if len(parts) != 3 or not parts[2].endswith(".yaml"):
            raise MappingError(rel, "mapping files are mappings/<artifact>/<name>.yaml")
        artifact = parts[1]
        if not ARTIFACT.fullmatch(artifact):
            raise MappingError(rel, "an artifact folder is a lower-case name")
        data = _load(path, rel)
        if parts[2] == COMMON:
            commons[artifact] = _common(rel, artifact, data, fields, lanes, names)
        else:
            mappings.setdefault(artifact, []).append(_mapping(rel, artifact, data, fields, lanes, names))
    for artifact, found in mappings.items():
        if artifact not in commons:
            raise MappingError(found[0].file, f"the artifact has no {COMMON}")
        for i, a in enumerate(found):
            for b in found[i + 1:]:
                if _overlap(a, b):
                    raise MappingError(b.file, f"matches the same records as {a.file}")
    return Normalizer(fields, lanes, commons, mappings, digest.digest(), _classes(commons, mappings))


@lru_cache(maxsize=1)
def default() -> Normalizer:
    """The package's own rule set, compiled once per process."""
    return compile()


def norm_hash(directory: Path | str | None = None) -> bytes:
    """SHA-256 over the sorted (path, SHA-256 of content) list of the dictionary and every mapping file."""
    return (compile(directory) if directory is not None else default()).norm_hash


# ---------------------------------------------------------------- applying

_MISSING = object()


def lookup(fields: Any, path: str) -> Any:
    """The value at a dotted path, or ``_MISSING``. A key may itself hold dots (Zeek's ``id.orig_h``):
    at each level the longest run of path parts that is a key wins. A number indexes a list."""
    parts = path.split(".")
    node, i = fields, 0
    while i < len(parts):
        if isinstance(node, Mapping):
            for j in range(len(parts), i, -1):
                key = ".".join(parts[i:j])
                if key in node:
                    node, i = node[key], j
                    break
            else:
                return _MISSING
        elif isinstance(node, list) and parts[i].isdigit() and int(parts[i]) < len(node):
            node, i = node[int(parts[i])], i + 1
        else:
            return _MISSING
    return node


class Normalizer:
    """A compiled rule set. Immutable and shared by every record of a worker."""

    def __init__(self, fields: Mapping[str, FieldSpec], lanes: tuple[str, ...], commons: Mapping[str, _Common],
                 mappings: Mapping[str, list[_Mapping]], digest: bytes,
                 classes: Mapping[str, str] | None = None) -> None:
        self.fields = dict(fields)
        self.lanes = lanes
        self.norm_hash = digest
        self._commons = dict(commons)
        self._mappings = {a: tuple(m) for a, m in mappings.items()}
        self.sigma = {alias: spec.name for spec in fields.values() for alias in spec.sigma}
        self._classes = dict(classes or {})

    @property
    def artifacts(self) -> tuple[str, ...]:
        return tuple(sorted(self._commons))

    def artifacts_of_lane(self, lane: str) -> tuple[str, ...]:
        """The artifacts whose records are of ``lane`` unless a mapping of theirs says otherwise, sorted
        (``cloud``: the audit records a cloud keeps of itself, whichever cloud)."""
        return tuple(sorted(a for a, common in self._commons.items() if common.lane == lane))

    def evidence_of(self, event_type: str | None) -> str | None:
        """The evidence class of an event type; None for an untyped event or a type no file names."""
        return self._classes.get(event_type) if event_type else None

    def event_types(self, *classes: str) -> tuple[str, ...]:
        """The event types of these evidence classes, sorted (for a query filter)."""
        unknown = set(classes) - set(EVIDENCE)
        if unknown:
            raise ValueError(f"not evidence classes: {', '.join(sorted(unknown))}")
        return tuple(sorted(t for t, c in self._classes.items() if c in classes))

    def event_type_for(self, artifact: str, channel: str, code: str | None, provider: str | None = None) -> str | None:
        """The event type a record of this artifact, channel, event code (and provider) gets (None: untyped)."""
        common = self._commons.get(artifact)
        if common is None:
            return None
        mapping = self._find(artifact, channel, code, provider)
        return (mapping.event_type if mapping and mapping.event_type else None) or common.event_type

    def attack_of(self, artifact: str, channel: str, code: str | None, provider: str | None = None) -> tuple[str, ...]:
        """The ATT&CK technique hints of an event of this artifact, channel, code (and provider): its mapping
        file's, else the artifact's (F16). A hint, never a verdict."""
        common = self._commons.get(artifact)
        if common is None:
            return ()
        mapping = self._find(artifact, channel, code, provider)
        if mapping is not None and mapping.event_type:
            return mapping.attack
        return common.attack if common.event_type else ()

    def attack_by_type(self) -> dict[str, tuple[str, ...]]:
        """event type -> the ATT&CK technique hints of the mapping files that give that type, sorted.
        For counting what in a case may be a sign of which technique, by event type (an index)."""
        found: dict[str, set[str]] = {}
        for common in self._commons.values():
            if common.event_type and common.attack:
                found.setdefault(common.event_type, set()).update(common.attack)
        for mappings in self._mappings.values():
            for mapping in mappings:
                if mapping.event_type and mapping.attack:
                    found.setdefault(mapping.event_type, set()).update(mapping.attack)
        return {name: tuple(sorted(hints)) for name, hints in sorted(found.items())}

    def catch_all(self, artifact: str) -> bool:
        """Whether the artifact's records that no mapping matches stay untyped."""
        common = self._commons.get(artifact)
        return bool(common and common.catch_all)

    def mapping_files(self) -> tuple[str, ...]:
        return tuple(sorted([c.file for c in self._commons.values()]
                            + [m.file for found in self._mappings.values() for m in found]))

    def _find(self, artifact: str, channel: str, code: str | None, provider: str | None = None) -> _Mapping | None:
        channel, provider = channel.lower(), provider.strip().lower() if isinstance(provider, str) else None
        for mapping in self._mappings.get(artifact, ()):
            if (mapping.channel is None or mapping.channel == channel) and \
                    (mapping.codes is None or (code is not None and code in mapping.codes)) and \
                    (mapping.providers is None or (provider is not None and provider in mapping.providers)):
                return mapping
        return None

    @staticmethod
    def _value(rule: _Rule, fields: Any) -> tuple[Any, str | None]:
        if not rule.sources:
            return rule.const, None
        function, arity, _ = TRANSFORMS[rule.transform]
        found = []
        for source in rule.sources:
            value = lookup(fields, source)
            if value is _MISSING or value is None or (isinstance(value, str) and value.strip() in rule.empty):
                value = None
            elif rule.pattern is not None:
                text = _text(value)
                hit = rule.pattern.search(text) if text is not None else None
                value = hit.group(1) if hit and hit.group(1) is not None else None
            found.append(value)
        if arity == 2:
            if found[1] is None:
                return None, None
            result, problem = function(found[0], found[1])
        else:
            first = next((v for v in found if v is not None), None)
            if first is None:
                return None, None
            result, problem = function(first)
        if problem or result is None:
            return None, problem
        if rule.table is not None:
            result = rule.table.get(str(result), result)
        if rule.type == "outcome" and result not in OUTCOMES:
            return None, "not_outcome"
        return result, None

    def apply(self, fields: Mapping[str, Any], artifact: str) -> Normalized:
        """Normalize one record that a parser of ``artifact`` read."""
        common = self._commons.get(artifact)
        issues: list[str] = []
        if common is None:
            return Normalized(artifact, None, "", None, "other", None, {}, {}, None, (), None,
                              (f"no_artifact_mapping:{artifact}",))
        context: dict[str, Any] = {}
        for key, rule in (("host", common.host), ("channel", common.channel), ("event_code", common.event_code)):
            value, problem = self._value(rule, fields) if rule is not None else (None, None)
            if problem:
                issues.append(f"{problem}:{key}")
            context[key] = value
        channel = context["channel"] or ""
        code = context["event_code"]
        values: dict[str, Any] = {}

        def apply(rules: tuple[_Rule, ...]) -> None:
            for rule in rules:
                value, problem = self._value(rule, fields)
                if problem:
                    issues.append(f"{problem}:{rule.name}")
                if value is not None:
                    values[rule.name] = value
                else:
                    values.pop(rule.name, None)

        apply(common.rules)   # first: the artifact's attrs name the provider a mapping may match on (F19)
        mapping = self._find(artifact, channel, code, values.get("provider"))
        if mapping is None and code is not None:
            issues.append(f"no_mapping:{code}")
        apply(mapping.rules if mapping else ())
        event_type = (mapping.event_type if mapping and mapping.event_type else None) or common.event_type
        context["event_type"] = event_type
        times = []
        for path, kind, fmt in (mapping.times if mapping and mapping.times is not None else common.times):
            raw = lookup(fields, path)
            if raw is not _MISSING and raw is not None and not (isinstance(raw, str) and not raw.strip()) and \
                    not (fmt in NO_TIME_ZERO and raw in (0, "0")):
                times.append(TimeSource(path, kind, raw, fmt))
        template = (mapping.summary if mapping and mapping.summary is not None else None) or common.summary
        summary = None
        if template is not None:
            out = []
            for literal, name in template:
                out.append(literal)
                if name is not None:
                    value = values.get(name, context.get(name))
                    out.append("-" if value is None else str(value))
            summary = "".join(out)[:SUMMARY_MAX]
        columns = {k: v for k, v in values.items() if self.fields[k].storage == "column"}
        if code is not None:
            columns["event_code"] = code
        if event_type is not None:
            columns["event_type"] = event_type
        attrs = {k: v for k, v in values.items() if self.fields[k].storage == "attr"}
        lane = (mapping.lane if mapping and mapping.lane else None) or common.lane
        fqdn = None
        if context["host"] is not None and common.host is not None and common.host.sources:
            written = next((v for v in (lookup(fields, s) for s in common.host.sources)
                            if v is not _MISSING and v is not None), None)
            text = _text(written)
            text = text.lower().rstrip(".") if text else None
            if text and "." in text and _t_ip(text)[0] is None:
                fqdn = text
        return Normalized(artifact, context["host"], channel, code, lane, event_type, columns, attrs, summary,
                          tuple(times), mapping.file if mapping else None, tuple(issues), fqdn)
