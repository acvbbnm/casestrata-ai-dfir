"""The absence policy: expectation templates and what each reason asks for (docs/spec/05_DESIGN_SPEC.md
9.2, 9.4, 9.6).

``absent`` comes only from a template here. A template names the log unit it is about (artifact,
channel), the predicate in standard fields, its parameters, and whether the event is recorded by
default. The policy hash covers every file, so a result says which policy it was judged under, and a
quiet change to a file shows as another hash. A policy a person adds is ``custom`` and is shown so.
"""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from casestrata.core.normalize import artifacts

HERE = Path(__file__).parent
PARAM_TYPES = ("host", "time_range", "account", "ip", "keyword", "hash")
# predicate field -> Filter field (core/query)
PREDICATE_FIELDS = {"event_code": "event_codes", "event_type": "event_types", "outcome": "outcomes",
                    "target_account": "targets", "actor_account": "actors", "account": "accounts",
                    "src_ip": "src_ips", "dst_ip": "dst_ips", "ip": "ips", "process_name": "processes",
                    "file_hash": "hashes", "session_id": "sessions"}
EVIDENCE_KINDS = ("same_unit_event_code",)
# reason code -> the condition of 9.3 it belongs to ("" for none)
REASONS = {"not_collected": "a", "log_not_retained": "a", "derived_source": "a", "log_gap": "b",
           "log_cleared": "b", "incomplete_ingest": "c", "parser_gap": "c", "not_interpreted": "c", "untyped": "c",
           "no_records": "c",
           "event_not_logged": "d",
           "ambiguous_time": "e", "scan_incomplete": "f", "free_predicate": "",
           # collection requests only (9.6, decisions 23 and 24): no absence check gives them
           "memory_not_analyzed": "", "memory_plugin_missing": "", "locked_archive": "",
           "unified_log_not_exported": "", "collection_failed": "", "collected_file_changed": "",
           "collected_file_missing": "",
           # the second alpha test: a volume of an image that is not read, and a file read to no record
           "lvm_not_read": "", "read_no_records": "",
           # Sprint 2B: a capture tshark was not run on, and a disk image read as a triage collection
           "pcap_payload_not_read": "", "skipped_os_triage": "",
           # Sprint 3: an Outlook PST/OST no parser reads, which readpst can turn into mbox
           "mail_pst_not_read": ""}


class PolicyError(ValueError):
    def __init__(self, file: str, problem: str):
        super().__init__(f"{file}: {problem}")
        self.file, self.problem = file, problem


@dataclass(frozen=True)
class Template:
    id: str
    title: str
    source: str
    artifact: str
    channels: tuple[str, ...]          # empty: any channel of the artifact
    predicate: Mapping[str, Any]       # standard field -> tuple of values or "$param"
    params: Mapping[str, str]          # name -> type, "?" when it may be left out
    logged_by_default: bool
    logging_evidence: tuple[Mapping[str, Any], ...]
    needs: str | None = None           # the baseline artifact table entry it is judged through (6.1.2)


@dataclass(frozen=True)
class Action:
    action: str
    request: str


@dataclass(frozen=True)
class Policy:
    templates: Mapping[str, Template]
    actions: Mapping[str, Action]
    clock_skew_us: int
    policy_hash: bytes
    origin: str                        # builtin | custom


def _template(file: str, raw: Any) -> Template:
    if not isinstance(raw, dict):
        raise PolicyError(file, "a template is a mapping")
    unknown = set(raw) - {"id", "title", "source", "unit", "predicate", "params", "logged_by_default",
                          "logging_evidence", "needs"}
    if unknown:
        raise PolicyError(file, f"unknown keys {sorted(unknown)}")
    tid = raw.get("id")
    if not isinstance(tid, str) or not tid.replace("_", "").isalnum():
        raise PolicyError(file, "a template has a plain id")
    for key in ("title", "source"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise PolicyError(file, f"{tid}: {key} is required (source: the public document)")
    unit = raw.get("unit")
    if not isinstance(unit, dict) or not isinstance(unit.get("artifact"), str) or set(unit) - {"artifact", "channel"}:
        raise PolicyError(file, f"{tid}: unit is {{artifact, channel}}")
    channel = unit.get("channel")
    channels = () if channel is None else ((channel,) if isinstance(channel, str) else tuple(channel))
    params = raw.get("params")
    if not isinstance(params, dict):
        raise PolicyError(file, f"{tid}: params is a mapping")
    for name, kind in params.items():
        if not isinstance(kind, str) or kind.rstrip("?") not in PARAM_TYPES:
            raise PolicyError(file, f"{tid}: parameter {name} has an unknown type {kind!r}")
    if params.get("host") != "host" or params.get("window") != "time_range":
        raise PolicyError(file, f"{tid}: a template is asked about one host (host: host) in a window (window: time_range)")
    predicate = raw.get("predicate")
    if not isinstance(predicate, dict) or not predicate:
        raise PolicyError(file, f"{tid}: predicate is a mapping of standard fields")
    made: dict[str, Any] = {}
    for name, value in predicate.items():
        if name not in PREDICATE_FIELDS:
            raise PolicyError(file, f"{tid}: {name} is not a predicate field")
        if isinstance(value, str) and value.startswith("$"):
            if value[1:] not in params or value[1:] in ("host", "window"):
                raise PolicyError(file, f"{tid}: {value} is not one of its parameters")
            made[name] = value
        elif isinstance(value, (list, tuple)) and value and all(isinstance(v, (str, int)) for v in value):
            made[name] = tuple(str(v) for v in value)
        elif isinstance(value, (str, int)) and not isinstance(value, bool):
            made[name] = (str(value),)
        else:
            raise PolicyError(file, f"{tid}: {name} is a value, a list or a parameter")
    logged = raw.get("logged_by_default")
    if not isinstance(logged, bool):
        raise PolicyError(file, f"{tid}: logged_by_default is true or false")
    evidence = raw.get("logging_evidence") or []
    if not isinstance(evidence, list) or (not logged and not evidence):
        raise PolicyError(file, f"{tid}: an event not logged by default needs logging_evidence")
    for item in evidence:
        if not isinstance(item, dict) or not any(k in item for k in EVIDENCE_KINDS) or \
                set(item) - {*EVIDENCE_KINDS, "min_count", "max_age_s", "state"}:
            raise PolicyError(file, f"{tid}: logging_evidence entries are {list(EVIDENCE_KINDS)}")
        if not isinstance(item.get("min_count", 1), int) or item.get("min_count", 1) < 1:
            raise PolicyError(file, f"{tid}: min_count is 1 or more")
        # how far before and after a window a record may be to stand for the recording in it (patch 9-3)
        age = item.get("max_age_s", 3600)
        if not isinstance(age, int) or isinstance(age, bool) or age < 1:
            raise PolicyError(file, f"{tid}: max_age_s is a number of seconds, 1 or more")
        # a record of a state (a registry key), not of a log that may be turned off: one at or before the
        # window's end stands for it, and no time around the window is asked (patch 9-3)
        if not isinstance(item.get("state", False), bool) or (item.get("state") and "max_age_s" in item):
            raise PolicyError(file, f"{tid}: state is true or false, and a state has no max_age_s")
    needs = raw.get("needs")
    if needs is not None and (not isinstance(needs, str) or artifacts.table().entry(needs) is None):
        raise PolicyError(file, f"{tid}: needs names an entry of the baseline artifact table")
    return Template(tid, raw["title"], raw["source"], unit["artifact"], channels, made, dict(params), logged,
                    tuple(dict(item) for item in evidence), needs)


def _hash(files: list[Path], root: Path) -> bytes:
    """Over every policy file and the baseline artifact table: a verdict that leaned on what was
    interpreted (6.1.2) says which table it was judged under."""
    digest = hashlib.sha256(b"casestrata-policy-2\n")
    named = [(path.relative_to(root).as_posix(), path) for path in files] + [("normalize/artifacts.yaml", artifacts.FILE)]
    for rel, path in named:
        body = path.read_bytes().replace(b"\r\n", b"\n")
        name = rel.encode()
        digest.update(len(name).to_bytes(4, "big") + name + len(body).to_bytes(8, "big") + body)
    return digest.digest()


def load(directory: str | Path | None = None, origin: str = "builtin") -> Policy:
    root = Path(directory) if directory is not None else HERE
    if origin not in ("builtin", "custom"):
        raise ValueError("origin is builtin or custom")
    head = root / "policy.yaml"
    files = sorted([head, *(root / "expectations").glob("*.yaml")])
    if not head.is_file():
        raise PolicyError("policy.yaml", "missing")
    main = yaml.safe_load(head.read_text(encoding="utf-8"))
    if not isinstance(main, dict) or main.get("schema") != 1:
        raise PolicyError("policy.yaml", "schema: 1")
    skew = main.get("clock_skew_us")
    if isinstance(skew, bool) or not isinstance(skew, int) or skew < 0:
        raise PolicyError("policy.yaml", "clock_skew_us is microseconds")
    actions_raw = main.get("actions")
    if not isinstance(actions_raw, dict) or set(actions_raw) != set(REASONS):
        raise PolicyError("policy.yaml", f"actions names every reason code: {sorted(REASONS)}")
    actions = {}
    for code, entry in actions_raw.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("action"), str) or \
                not isinstance(entry.get("request"), str):
            raise PolicyError("policy.yaml", f"{code}: {{action, request}}")
        actions[code] = Action(entry["action"], entry["request"])
    templates: dict[str, Template] = {}
    for path in files:
        if path == head:
            continue
        body = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(body, dict) or body.get("schema") != 1 or not isinstance(body.get("templates"), list):
            raise PolicyError(path.name, "schema: 1 and a list of templates")
        for raw in body["templates"]:
            made = _template(path.name, raw)
            if made.id in templates:
                raise PolicyError(path.name, f"{made.id} is defined twice")
            templates[made.id] = made
    return Policy(templates, actions, skew, _hash(files, root), origin)


@lru_cache(maxsize=1)
def builtin() -> Policy:
    return load()
