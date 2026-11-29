"""Rules over normalized events: a subset of Sigma (docs/spec/05_DESIGN_SPEC.md 6.5).

A rule is evaluated on what normalization made of a record, its columns and ``attrs``, never on the
raw record. Its field names are taken to standard fields through the field dictionary's ``sigma``
aliases (or are standard names themselves); ``EventID`` is the event code. A rule that names a field
no standard field stands for, or uses what this evaluator does not do, is kept as ``skipped`` with
the reason (``unmapped_field:<name>``, ``unsupported:<what>``, ``unmapped_logsource:<...>``): the
detection screen always says how many rules are active and how many were skipped, so no rule drops
out in silence.

What is read of Sigma:

    logsource   product, service, category, mapped to artifact, channel and event type (LOGSOURCES)
    detection   named selections: a mapping (all of its fields) or a list of mappings (any of them);
                a field is ``Name|modifier|...`` with contains, startswith, endswith, all, re, cidr;
                a value is a string with * and ? wildcards (case-insensitive), a number, null (the
                field is missing) or a list (any; all with ``|all``)
    condition   and, or, not, parentheses, ``1 of <name*>``, ``all of <name*>``, ``1 of them``,
                ``all of them``; a list of conditions is any of them
    not read    keyword lists, aggregations (``| count``), correlations, other modifiers

This module imports no database: the worker evaluates rules next to the normalizer, and the engine
evaluates them again over stored events in ``rescan_rules``.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

BUILTIN = Path(__file__).resolve().parent / "builtin"
MODIFIERS = frozenset({"contains", "startswith", "endswith", "all", "re", "cidr"})
CONTEXT = frozenset({"event_type", "event_code", "artifact", "channel", "lane", "host"})  # a rule may name these too

# (product, service or category) -> what the event must be. Keys are lower case.
LOGSOURCES: dict[tuple[str, str], dict[str, Any]] = {
    ("windows", "security"): {"artifact": {"evtx"}, "channel": {"security"}},
    ("windows", "system"): {"artifact": {"evtx"}, "channel": {"system"}},
    ("windows", "sysmon"): {"artifact": {"evtx"}, "channel": {"microsoft-windows-sysmon/operational"}},
    ("windows", "powershell"): {"artifact": {"evtx"}, "channel": {"microsoft-windows-powershell/operational"}},
    # A category is an event type on the product's own artifacts: a Zeek connection is no Windows one.
    ("windows", "process_creation"): {"artifact": {"evtx", "mde"}, "event_type": {"process_start"}},
    ("windows", "network_connection"): {"artifact": {"evtx", "mde"}, "event_type": {"network_connect"}},
    ("windows", "ps_script"): {"artifact": {"evtx"}, "event_code": {"4104"}},
    ("linux", "auth"): {"artifact": {"syslog", "journald", "auditd"}, "lane": {"auth"}},
    ("linux", "process_creation"): {"artifact": {"auditd", "syslog", "journald"},
                                    "event_type": {"process_start", "privileged_command"}},
    ("aws", "cloudtrail"): {"artifact": {"cloudtrail"}},
    # host artifacts (PHASE_F_PLAN F16): categories of this project's own, by the event type a mapping gives
    ("windows", "autorun"): {"artifact": {"registry", "ezt", "velociraptor", "mde"}, "event_type": {"autorun_configured"}},
    ("windows", "service_config"): {"artifact": {"registry", "velociraptor"}, "event_type": {"service_configured"}},
    ("windows", "antivirus_config"): {"artifact": {"registry", "evtx", "mplog", "mde"}, "event_type": {"antivirus_changed"}},
    ("windows", "credential_config"): {"artifact": {"registry"}, "event_type": {"credential_setting"}},
    ("windows", "scheduled_task"): {"artifact": {"task_xml", "job", "registry", "evtx", "mde", "velociraptor"},
                                    "event_type": {"task_registered", "scheduled_task_changed", "scheduled_task_updated"}},
    ("windows", "wmi_event"): {"artifact": {"wmi_repository", "evtx", "velociraptor"}, "event_type": {"wmi_subscription"}},
    ("windows", "software_install"): {"artifact": {"registry", "evtx", "velociraptor"}, "event_type": {"program_installed"}},
    ("windows", "remote_tool"): {"artifact": {"anydesk", "teamviewer"}, "event_type": {"remote_tool_session"}},
    ("linux", "configuration"): {"artifact": {"linux_config", "uac_live"}},
    ("linux", "cron"): {"artifact": {"linux_config", "uac_live"}, "event_type": {"task_registered"}},
}


class RuleError(ValueError):
    """A rule file that is not YAML or not a mapping."""


@dataclass(frozen=True)
class Rule:
    uid: str
    title: str
    level: str | None
    author: str | None
    skip_reason: str | None
    test: Callable[[Mapping[str, Any]], bool] | None = field(default=None, compare=False, repr=False)

    @property
    def active(self) -> bool:
        return self.skip_reason is None

    def matches(self, view: Mapping[str, Any]) -> bool:
        return self.test is not None and self.test(view)


@dataclass(frozen=True)
class Ruleset:
    source: str
    license: str
    sha256: bytes
    rules: tuple[Rule, ...]

    @property
    def active(self) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if r.active)

    def match(self, view: Mapping[str, Any]) -> tuple[str, ...]:
        """The uids of the active rules ``view`` matches, in rule order."""
        return tuple(r.uid for r in self.rules if r.active and r.matches(view))


class _Skip(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def view_of(artifact: str, channel: str, event_code: str | None, lane: str, columns: Mapping[str, Any],
            attrs: Mapping[str, Any], host: str | None = None) -> dict[str, Any]:
    """What a rule sees of one event: the standard fields, and the event's place."""
    out = {**dict(attrs), **dict(columns)}
    out.update({"artifact": artifact, "channel": channel or "", "event_code": event_code, "lane": lane, "host": host})
    return out


def _glob(pattern: str, before: str = "", after: str = "") -> re.Pattern[str]:
    # Sigma: * any run, ? one character, \ escapes them; matched without regard to case. The wildcards a
    # modifier adds (contains, startswith, endswith) are put around the value, never read with it: a value
    # that ends in a backslash ('\AppData\') keeps it, and does not escape the wildcard after it.
    out, i = [before], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    out.append(after)
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


def _matcher(modifiers: list[str], value: Any) -> Callable[[Any], bool]:
    if value is None:
        return lambda found: found is None
    if "re" in modifiers:
        pattern = re.compile(str(value))
        return lambda found: found is not None and pattern.search(str(found)) is not None
    if "cidr" in modifiers:
        network = ipaddress.ip_network(str(value), strict=False)

        def in_network(found: Any) -> bool:
            try:
                return found is not None and ipaddress.ip_address(str(found)) in network
            except ValueError:
                return False
        return in_network
    text = str(value) if not isinstance(value, bool) else str(value).lower()
    before = ".*" if "contains" in modifiers or "endswith" in modifiers else ""
    after = ".*" if "contains" in modifiers or "startswith" in modifiers else ""
    pattern = _glob(text, before, after)
    return lambda found: found is not None and pattern.fullmatch(str(found)) is not None


def _field(name: str, aliases: Mapping[str, str], standard: frozenset[str]) -> str:
    if name == "EventID":
        return "event_code"
    if name in aliases:
        return aliases[name]
    if name in standard:
        return name
    raise _Skip(f"unmapped_field:{name}")


def _selection(spec: Any, aliases: Mapping[str, str], standard: frozenset[str]) -> Callable[[Mapping[str, Any]], bool]:
    if isinstance(spec, list):
        if all(isinstance(item, dict) for item in spec) and spec:
            parts = [_selection(item, aliases, standard) for item in spec]
            return lambda view: any(p(view) for p in parts)
        raise _Skip("unsupported:keywords")
    if not isinstance(spec, dict) or not spec:
        raise _Skip("unsupported:selection")
    tests = []
    for key, value in spec.items():
        name, *modifiers = str(key).split("|")
        unknown = [m for m in modifiers if m not in MODIFIERS]
        if unknown:
            raise _Skip(f"unsupported:modifier:{unknown[0]}")
        target = _field(name, aliases, standard)
        values = value if isinstance(value, list) else [value]
        if not values:
            raise _Skip("unsupported:empty_list")
        if any(isinstance(v, (dict, list)) for v in values):  # a nested mapping would never match a value
            raise _Skip("unsupported:value_object")
        try:
            checks = [_matcher(modifiers, v) for v in values]
        except (re.error, ValueError) as exc:
            raise _Skip("unsupported:bad_value") from None  # a pattern or network that does not compile
        every = "all" in modifiers

        def test(view: Mapping[str, Any], target: str = target, checks: list = checks, every: bool = every) -> bool:
            found = view.get(target)
            results = (check(found) for check in checks)
            return all(results) if every else any(results)
        tests.append(test)
    return lambda view: all(t(view) for t in tests)


_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _condition(text: str, selections: Mapping[str, Callable]) -> Callable[[Mapping[str, Any]], bool]:
    if "|" in text:
        raise _Skip("unsupported:aggregation")
    tokens, at = [], 0
    while at < len(text):
        hit = _TOKEN.match(text, at)
        if hit is None:
            if text[at:].strip():
                raise _Skip("unsupported:condition")
            break
        tokens.append(hit.group(1))
        at = hit.end()
    position = 0

    def peek() -> str | None:
        return tokens[position] if position < len(tokens) else None

    def take() -> str:
        nonlocal position
        if position >= len(tokens):
            raise _Skip("unsupported:condition")
        position += 1
        return tokens[position - 1]

    def group(pattern: str) -> list[Callable]:
        # Sigma: "them" leaves out the selections whose names start with an underscore
        names = [n for n in selections if not n.startswith("_")] if pattern == "them" \
            else [n for n in selections if fnmatch.fnmatchcase(n, pattern)]
        if not names:
            raise _Skip(f"unsupported:condition_names:{pattern}")
        return [selections[n] for n in names]

    def atom() -> Callable:
        word = take()
        if word == "(":
            inner = expression()
            if take() != ")":
                raise _Skip("unsupported:condition")
            return inner
        if word == "not":
            inner = atom()
            return lambda view: not inner(view)
        if word in ("1", "all") and peek() == "of":
            take()
            parts = group(take())
            if word == "1":
                return lambda view: any(p(view) for p in parts)
            return lambda view: all(p(view) for p in parts)
        if word not in selections:
            raise _Skip(f"unsupported:condition_names:{word}")
        return selections[word]

    def conjunction() -> Callable:
        parts = [atom()]
        while peek() == "and":
            take()
            parts.append(atom())
        return parts[0] if len(parts) == 1 else (lambda view: all(p(view) for p in parts))

    def expression() -> Callable:
        parts = [conjunction()]
        while peek() == "or":
            take()
            parts.append(conjunction())
        return parts[0] if len(parts) == 1 else (lambda view: any(p(view) for p in parts))

    result = expression()
    if position != len(tokens):
        raise _Skip("unsupported:condition")
    return result


def _logsource(spec: Any) -> Callable[[Mapping[str, Any]], bool]:
    if not isinstance(spec, dict):
        raise _Skip("unmapped_logsource:none")
    product = str(spec.get("product", "")).lower()
    wants: dict[str, set] = {}
    for part in ("service", "category"):
        if part in spec:
            found = LOGSOURCES.get((product, str(spec[part]).lower()))
            if found is None:
                raise _Skip(f"unmapped_logsource:{product}/{spec[part]}")
            for key, values in found.items():
                wants[key] = wants[key] & values if key in wants else set(values)
    if not wants:
        raise _Skip(f"unmapped_logsource:{product}")

    def test(view: Mapping[str, Any]) -> bool:
        for key, values in wants.items():
            found = view.get(key)
            if found is None or str(found).lower() not in values:
                return False
        return True
    return test


def compile_rule(data: Any, aliases: Mapping[str, str], standard: frozenset[str], fallback_uid: str) -> Rule:
    if not isinstance(data, dict):
        return Rule(fallback_uid, fallback_uid, None, None, "unsupported:not_a_rule")
    uid = str(data.get("id") or fallback_uid)
    title = str(data.get("title") or uid)
    level = str(data["level"]) if data.get("level") is not None else None
    author = str(data["author"]) if data.get("author") is not None else None
    try:
        if "correlation" in data:
            raise _Skip("unsupported:correlation")
        source = _logsource(data.get("logsource"))
        detection = data.get("detection")
        if not isinstance(detection, dict) or "condition" not in detection:
            raise _Skip("unsupported:detection")
        selections = {name: _selection(spec, aliases, standard)
                      for name, spec in detection.items() if name != "condition"}
        conditions = detection["condition"]
        conditions = conditions if isinstance(conditions, list) else [conditions]
        compiled = [_condition(str(c), selections) for c in conditions]
    except _Skip as skip:
        return Rule(uid, title, level, author, skip.reason[:200])
    return Rule(uid, title, level, author, None,
                lambda view: source(view) and any(c(view) for c in compiled))


def load(folder: Path, aliases: Mapping[str, str], standard: frozenset[str], *, source: str,
         license: str) -> Ruleset:
    """Every ``*.yml`` and ``*.yaml`` rule file of ``folder``, in the order of their names. A file may
    hold several documents. The hash covers the files' names and contents, line endings aside."""
    digest = hashlib.sha256()
    rules = []
    for path in sorted([*folder.glob("*.yml"), *folder.glob("*.yaml")]) if folder.is_dir() else []:
        raw = path.read_bytes().replace(b"\r\n", b"\n")
        digest.update(path.name.encode("utf-8") + b"\x00" + hashlib.sha256(raw).digest())
        try:
            documents = list(yaml.safe_load_all(raw.decode("utf-8")))
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            raise RuleError(f"{path.name}: {exc}") from None
        for n, document in enumerate(documents):
            if document is None:
                continue
            rules.append(compile_rule(document, aliases, standard, f"{path.stem}#{n}"))
    seen = set()
    for rule in rules:
        if rule.uid in seen:
            raise RuleError(f"rule id {rule.uid} is given twice")
        seen.add(rule.uid)
    return Ruleset(source, license, digest.digest(), tuple(rules))


def builtin(normalizer: Any) -> Ruleset:
    """The rules shipped with CaseStrata, compiled against ``normalizer``'s field dictionary."""
    return load(BUILTIN, normalizer.sigma, frozenset(normalizer.fields) | CONTEXT, source="CaseStrata builtin rules",
                license="CaseStrata project license (rules written for it)")
