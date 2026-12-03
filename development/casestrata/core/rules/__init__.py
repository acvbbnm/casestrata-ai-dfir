"""Rules over normalized events: Sigma, as the rules of SigmaHQ are written (docs/spec/05_DESIGN_SPEC.md 6.5).

A rule is evaluated on what normalization made of a record, its columns and ``attrs``, never on the
raw record. Its field names are taken to standard fields through the field dictionary's ``sigma``
aliases (or are standard names themselves); ``EventID`` is the event code, ``Computer`` the host,
``Channel`` the channel. A rule that names a field no standard field stands for, or uses what this
evaluator does not do, is kept as ``skipped`` with the reason (``unmapped_field:<name>``,
``unsupported:<what>``, ``unmapped_logsource:<...>``): the detection screen always says how many
rules are active and how many were skipped, so no rule drops out in silence.

What is read of Sigma:

    logsource   product, service, category, mapped to artifact, channel, event type and event code
                (LOGSOURCES; a product alone to its artifacts, PRODUCTS)
    detection   named selections: a mapping (all of its fields), a list of mappings (any of them), or
                keywords (a text or a list of texts: any of them in any text value of the event)
    a field     ``Name|modifier|...``. A value is a text with * and ? wildcards (case-insensitive), a
                number, null (the field is missing) or a list (any; all with ``|all``)
    modifiers   contains, startswith, endswith, all, cased, exists, re (with i, m, s), cidr,
                gt, gte, lt, lte, windash, base64, base64offset, utf16le, utf16be, utf16, wide
    condition   and, or, not, parentheses, ``1 of <name*>``, ``all of <name*>``, ``<n> of <name*>``,
                ``... of them``; a list of conditions is any of them. The words in any case
                (``AND NOT``), a name with a hyphen (``sel-1``)
    numbers     a value a log wrote in hexadecimal (``0x1a2c``, a process id in Security 4688) is that
                number for gt, gte, lt, lte and for a value that must be equal
    addresses   ``cidr``: an IPv4 address written as IPv6 (``::ffff:10.1.2.3``) is that IPv4 address
    patterns    ``re``: one that tries every split of a text is not run (``patterns.py``)
    kept        tags (``attack.t1059.001``), and for a match the fields it rested on
    not read    aggregations (``| count``), correlations, placeholders (``expand``), ``fieldref``

Rules are indexed by what they need of an event's place: its artifact and event code, and its
channel and event type, where the log source or an ``EventID`` every match must have says so. An
event is matched against the rules that could fit it, not against all of them (thousands, with the
rules of SigmaHQ, most of them for a process creation: a logon is not tried on those).

This module imports no database: the worker evaluates rules next to the normalizer, and the engine
evaluates them again over stored events in ``rescan_rules``.
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import itertools
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from casestrata.core.rules.patterns import backtracks

BUILTIN = Path(__file__).resolve().parent / "builtin"
SHAPES = frozenset({"contains", "startswith", "endswith"})
CHANGES = ("windash", "utf16le", "utf16be", "utf16", "wide", "base64", "base64offset")   # they make other values of a value
MODIFIERS = SHAPES | frozenset(CHANGES) | frozenset({"all", "cased", "exists", "re", "i", "m", "s", "cidr",
                                                      "gt", "gte", "lt", "lte"})
CONTEXT = frozenset({"event_type", "event_code", "artifact", "channel", "lane", "host"})  # a rule may name these too
OWN_ALIASES = {"EventID": "event_code", "Computer": "host", "ComputerName": "host", "Channel": "channel"}
DASHES = "-/–—―"            # what a Windows program takes for the dash of a flag
FILES_MAX = 50_000                         # rule files of one folder
UID_MAX = 200                              # what a frame takes for a rule's id (frames.REASON_MAX)
UNNAMED = "Data"                           # what a rule of SigmaHQ's calls the data of a Windows event that has no name
RAW = "raw"                                # in a view: the record as its parser read it, when that can be had again
LEAVES_MAX = 4000                          # the values of a record a keyword is looked for in
BLANKS = frozenset({"-", ""})              # what a log writes for no value, and the mappings read as none (``empty``)
DEPTH_MAX = 12
Match = frozenset                          # the fields a match rested on; None is no match
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)   # libyaml where PyYAML was built with it: ten times faster
_NONE = object()

_SYSMON = "microsoft-windows-sysmon/operational"
_PS = "microsoft-windows-powershell/operational"


def _channel(*names: str) -> dict[str, Any]:
    return {"artifact": {"evtx"}, "channel": set(names)}


def _kind(*types: str, artifacts: Iterable[str] = ("evtx",), codes: Iterable[str] = ()) -> dict[str, Any]:
    wants: dict[str, Any] = {"artifact": set(artifacts), "event_type": set(types)}
    if codes:
        wants["event_code"] = set(codes)
    return wants


# (product, service or category) -> what the event must be. Keys are lower case; a category without a
# product has "" for it. A category is an event type on the product's own artifacts: a Zeek
# connection is no Windows one.
LOGSOURCES: dict[tuple[str, str], dict[str, Any]] = {
    # Windows, by channel
    ("windows", "security"): _channel("security"),
    ("windows", "system"): _channel("system"),
    ("windows", "application"): _channel("application"),
    ("windows", "sysmon"): _channel(_SYSMON),
    ("windows", "powershell"): _channel(_PS),
    ("windows", "powershell-classic"): _channel("windows powershell"),
    ("windows", "taskscheduler"): _channel("microsoft-windows-taskscheduler/operational"),
    ("windows", "wmi"): _channel("microsoft-windows-wmi-activity/operational"),
    ("windows", "windefend"): _channel("microsoft-windows-windows defender/operational"),
    ("windows", "firewall-as"): _channel("microsoft-windows-windows firewall with advanced security/firewall"),
    ("windows", "bits-client"): _channel("microsoft-windows-bits-client/operational"),
    ("windows", "applocker"): _channel("microsoft-windows-applocker/msi and script", "microsoft-windows-applocker/exe and dll",
                                       "microsoft-windows-applocker/packaged app-deployment",
                                       "microsoft-windows-applocker/packaged app-execution"),
    ("windows", "terminalservices-localsessionmanager"):
        _channel("microsoft-windows-terminalservices-localsessionmanager/operational"),
    ("windows", "ntlm"): _channel("microsoft-windows-ntlm/operational"),
    ("windows", "dns-server"): _channel("dns server"),
    ("windows", "codeintegrity-operational"): _channel("microsoft-windows-codeintegrity/operational"),
    ("windows", "smbclient-security"): _channel("microsoft-windows-smbclient/security"),
    ("windows", "shell-core"): _channel("microsoft-windows-shell-core/operational"),
    # Windows, by what happened (Sysmon's events, and what else gives the same event type)
    ("windows", "process_creation"): _kind("process_start", artifacts=("evtx", "mde")),
    ("windows", "process_termination"): _kind("process_end"),
    ("windows", "network_connection"): _kind("network_connect", artifacts=("evtx", "mde")),
    ("windows", "file_event"): _kind("file_create"),
    ("windows", "file_delete"): _kind("file_deleted"),
    ("windows", "file_change"): _kind("file_time_changed"),
    ("windows", "file_block"): _kind("file_blocked"),
    ("windows", "create_stream_hash"): _kind("file_stream_created"),
    ("windows", "raw_access_thread"): _kind("raw_disk_read"),
    ("windows", "registry_event"): _kind("registry_set", "registry_key_change"),
    ("windows", "registry_set"): _kind("registry_set"),
    ("windows", "registry_add"): _kind("registry_key_change", codes=("12",)),
    ("windows", "registry_delete"): _kind("registry_key_change", codes=("12",)),
    ("windows", "registry_rename"): _kind("registry_key_change", codes=("14",)),
    ("windows", "image_load"): _kind("image_loaded", codes=("7",)),
    ("windows", "driver_load"): _kind("image_loaded", codes=("6",)),
    ("windows", "dns_query"): _kind("dns_query"),
    ("windows", "pipe_created"): _kind("named_pipe"),
    ("windows", "process_access"): _kind("process_access", codes=("10",)),
    ("windows", "create_remote_thread"): _kind("process_access", codes=("8",)),
    ("windows", "process_tampering"): _kind("process_tampering"),
    ("windows", "clipboard_capture"): _kind("clipboard_changed"),
    ("windows", "ps_script"): {"artifact": {"evtx"}, "event_code": {"4104"}},
    ("windows", "ps_module"): {"artifact": {"evtx"}, "channel": {_PS}, "event_code": {"4103"}},
    ("windows", "ps_classic_start"): {"artifact": {"evtx"}, "channel": {"windows powershell"}, "event_code": {"400"}},
    # Linux
    ("linux", "auth"): {"artifact": {"syslog", "journald", "auditd"}, "lane": {"auth"}},
    ("linux", "auditd"): {"artifact": {"auditd"}},
    ("linux", "syslog"): {"artifact": {"syslog", "journald"}},
    ("linux", "sshd"): {"artifact": {"syslog", "journald"}},
    ("linux", "sudo"): {"artifact": {"syslog", "journald"}},
    ("linux", "cron"): {"artifact": {"syslog", "journald", "linux_config", "uac_live"}},
    ("linux", "process_creation"): {"artifact": {"auditd", "syslog", "journald"},
                                    "event_type": {"process_start", "privileged_command"}},
    # clouds and services
    ("aws", "cloudtrail"): {"artifact": {"cloudtrail"}},
    ("azure", "activitylogs"): {"artifact": {"azure"}},
    ("azure", "signinlogs"): {"artifact": {"entra"}, "event_type": {"logon"}},
    ("azure", "auditlogs"): {"artifact": {"entra"}},
    ("m365", "audit"): {"artifact": {"m365"}},
    ("m365", "threat_management"): {"artifact": {"m365"}},
    ("m365", "exchange"): {"artifact": {"m365"}},
    ("gcp", "gcp.audit"): {"artifact": {"gcp_audit"}},
    ("google_workspace", "google_workspace.admin"): {"artifact": {"gworkspace"}},
    ("okta", "okta"): {"artifact": {"okta"}},
    ("kubernetes", "audit"): {"artifact": {"k8s_audit"}},
    # the network, by what wrote the record
    ("zeek", "conn"): {"artifact": {"zeek"}, "event_type": {"network_connect", "network_flow"}},
    ("zeek", "dns"): {"artifact": {"zeek"}, "event_type": {"dns_query"}},
    ("", "firewall"): {"artifact": {"fortigate", "panos", "cisco_asa", "checkpoint", "windows_firewall"}},
    ("", "webserver"): {"artifact": {"web_access", "w3c"}},
    ("", "proxy"): {"artifact": {"squid"}},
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
    ("linux", "cron_config"): {"artifact": {"linux_config", "uac_live"}, "event_type": {"task_registered"}},
}
# A rule that names a product and nothing else: the product's own records.
PRODUCTS: dict[str, set[str]] = {
    "windows": {"evtx", "evt"}, "linux": {"syslog", "journald", "auditd"}, "macos": {"macos_unified_log"},
    "aws": {"cloudtrail"}, "azure": {"azure", "entra"}, "gcp": {"gcp_audit"}, "m365": {"m365"}, "okta": {"okta"},
    "zeek": {"zeek"},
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
    test: Callable[[Mapping[str, Any]], Match | None] | None = field(default=None, compare=False, repr=False)
    tags: tuple[str, ...] = ()
    artifacts: frozenset[str] | None = field(default=None, compare=False)   # the artifacts it can fit; None: any
    codes: frozenset[str] | None = field(default=None, compare=False)       # the event codes it can fit; None: any
    channels: frozenset[str] | None = field(default=None, compare=False)    # the channels, in lower case
    types: frozenset[str] | None = field(default=None, compare=False)       # the event types

    @property
    def active(self) -> bool:
        return self.skip_reason is None

    def matches(self, view: Mapping[str, Any]) -> bool:
        return self.test is not None and self.test(view) is not None

    def explain(self, view: Mapping[str, Any]) -> tuple[str, ...] | None:
        """The fields the match rests on, sorted; None when the event does not match."""
        found = self.test(view) if self.test is not None else None
        return None if found is None else tuple(sorted(found))


@dataclass(frozen=True)
class Ruleset:
    source: str
    license: str
    sha256: bytes
    rules: tuple[Rule, ...]
    _index: dict[Any, tuple[int, ...]] = field(default_factory=dict, compare=False, repr=False)

    def __post_init__(self) -> None:
        index: dict[Any, list[int]] = {}
        for number, rule in enumerate(self.rules):
            if not rule.active:
                continue
            for key in itertools.product(*(sorted(values) if values is not None else (None,)
                                           for values in (rule.artifacts, rule.codes, rule.channels, rule.types))):
                index.setdefault(key, []).append(number)
        self._index.update({key: tuple(numbers) for key, numbers in index.items()})

    @property
    def active(self) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if r.active)

    def candidates(self, view: Mapping[str, Any]) -> tuple[Rule, ...]:
        """The active rules that could fit an event of this artifact, event code, channel and event
        type, in rule order."""
        # in lower case, as a rule's own test of its log source compares them: a code written
        # ``StopLogging`` in the record and ``stoplogging`` in the rule is the same code
        place = tuple(None if value is None else str(value).lower()
                      for value in (view.get("artifact"), view.get("event_code"), view.get("channel"), view.get("event_type")))
        keys = itertools.product(*((value, None) for value in place))
        numbers = sorted({n for key in keys for n in self._index.get(key, ())})
        return tuple(self.rules[n] for n in numbers)

    def match(self, view: Mapping[str, Any]) -> tuple[str, ...]:
        """The uids of the active rules ``view`` matches, in rule order."""
        return tuple(r.uid for r in self.candidates(view) if r.matches(view))

    def explain(self, view: Mapping[str, Any]) -> tuple[tuple[str, tuple[str, ...]], ...]:
        """(uid, the fields the match rests on) of the active rules ``view`` matches, in rule order."""
        out = []
        for rule in self.candidates(view):
            found = rule.explain(view)
            if found is not None:
                out.append((rule.uid, found))
        return tuple(out)


class _Skip(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def view_of(artifact: str, channel: str, event_code: str | None, lane: str, columns: Mapping[str, Any],
            attrs: Mapping[str, Any], host: str | None = None, raw: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """What a rule sees of one event: the standard fields, the event's place, and (``raw``) the record
    as its parser read it. ``raw`` is given only where it can be had again from what the case keeps
    (a parser with ``fields_of``): a rescan must see what the ingest saw."""
    out = {**dict(attrs), **dict(columns)}
    out.update({"artifact": artifact, "channel": channel or "", "event_code": event_code, "lane": lane, "host": host})
    if isinstance(raw, Mapping):
        out[RAW] = raw
    return out


def _scalar(value: Any) -> Any:
    return value if isinstance(value, (str, int, float)) else _NONE


def _original(raw: Any, name: str) -> Any:
    """The value a record has under the name a rule of SigmaHQ's calls a field by, as the record was
    read; ``_NONE`` when it has none. A Windows event: its data by the names Windows gives them
    (``EventData``, or the one element of ``UserData``). Any other record: the key, or the path
    with dots (``userIdentity.type``)."""
    if not isinstance(raw, Mapping):
        return _NONE
    event = raw.get("Event")
    if isinstance(event, Mapping):
        data = event.get("EventData")
        if isinstance(data, Mapping) and name in data:
            return _scalar(data[name])
        if name == UNNAMED and isinstance(data, Mapping):
            # the data of the event that has no name, as the parser numbers it (Data_0, Data_1 ...): a
            # rule's ``Data`` is all of it, in its order (the classic PowerShell log keeps the host
            # application in the third item, an application's log its text in the first)
            items = sorted((int(key[5:]), value) for key, value in data.items()
                           if key.startswith("Data_") and key[5:].isdigit() and isinstance(value, (str, int, float)))
            return "\n".join(str(value) for _, value in items) if items else _NONE
        user = event.get("UserData")
        if isinstance(user, Mapping):
            for inner in user.values():
                if isinstance(inner, Mapping) and name in inner:
                    return _scalar(inner[name])
        return _NONE
    if name in raw:
        return _scalar(raw[name])
    node: Any = raw
    for part in name.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return _NONE
        node = node[part]
    return _scalar(node)


def _leaves(raw: Any):
    """(name, text) of every value in a record as it was read, as far as ``LEAVES_MAX`` and ``DEPTH_MAX``."""
    todo = [("", raw, 0)]
    given = 0
    while todo and given < LEAVES_MAX:
        name, node, depth = todo.pop()
        if isinstance(node, Mapping):
            if depth < DEPTH_MAX:
                todo.extend((str(key), value, depth + 1) for key, value in node.items())
        elif isinstance(node, (list, tuple)):
            if depth < DEPTH_MAX:
                todo.extend((name, value, depth + 1) for value in node)
        elif isinstance(node, str):
            given += 1
            yield name, node
        elif isinstance(node, (int, float)) and not isinstance(node, bool):
            given += 1
            yield name, str(node)


def _glob(pattern: str, before: str = "", after: str = "", cased: bool = False) -> re.Pattern[str]:
    # Sigma: * any run, ? one character, \ escapes them; matched without regard to case unless the rule
    # says cased. The wildcards a modifier adds (contains, startswith, endswith) are put around the
    # value, never read with it: a value that ends in a backslash ('\AppData\') keeps it, and does not
    # escape the wildcard after it.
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
    return re.compile("".join(out), re.DOTALL if cased else re.IGNORECASE | re.DOTALL)


def _dashes(text: str) -> list[str]:
    """``windash``: the value with the dash of each flag (a dash or a slash before a word, at the
    start or after a blank) written every way Windows programs take it. Every mix of them for up
    to three flags; beyond that all flags the same way, so that the list stays short."""
    places = [m.start(1) for m in re.finditer(r"(?:^|\s)([-/])(?=\w)", text)]
    if not places:
        return [text]
    mixes = itertools.product(DASHES, repeat=len(places)) if len(places) <= 3 else ((d,) * len(places) for d in DASHES)
    out = []
    for mix in mixes:
        made = list(text)
        for place, dash in zip(places, mix):
            made[place] = dash
        out.append("".join(made))
    return list(dict.fromkeys(out))


def _offsets(data: bytes) -> list[str]:
    """``base64offset``: what ``data`` looks like inside a longer base64 text, at each of the three
    places it can start (the characters its neighbours take part in are left off).

    A value of one byte fixes no character at the second place (and none of no bytes anywhere): what
    is left to look for is the empty text, which is in every text. Such a value is not looked for."""
    out = []
    for shift in range(3):
        encoded = base64.b64encode(b"\x00" * shift + data).decode("ascii")
        start = (0, 2, 3)[shift]
        end = (None, -3, -2)[(len(data) + shift) % 3]
        out.append(encoded[start:end])
    if not all(out):
        raise _Skip("unsupported:base64offset_short")
    return out


def _changed(modifiers: list[str], value: Any) -> tuple[list[Any], bool]:
    """The values a value stands for after the modifiers that change it, in their order, and whether
    they are literal (encoded text: no wildcards, and case counts)."""
    values: list[Any] = [value]
    literal = False
    for modifier in modifiers:
        if modifier not in CHANGES:
            continue
        made: list[Any] = []
        for one in values:
            if modifier == "windash":
                made += _dashes(str(one)) if isinstance(one, str) else [one]
            elif modifier in ("utf16le", "wide", "utf16be", "utf16"):
                if not isinstance(one, str):
                    raise _Skip(f"unsupported:modifier_order:{modifier}")
                codecs = {"utf16le": ("utf-16-le",), "wide": ("utf-16-le",), "utf16be": ("utf-16-be",),
                          "utf16": ("utf-16-le", "utf-16-be")}[modifier]
                made += [one.encode(codec) for codec in codecs]
            else:
                data = one if isinstance(one, bytes) else str(one).encode("utf-8")
                made += _offsets(data) if modifier == "base64offset" else [base64.b64encode(data).decode("ascii")]
                literal = True
        values = made
    if any(isinstance(one, bytes) for one in values):      # an encoding that is never made text again
        raise _Skip("unsupported:modifier_order:utf16")
    return values, literal


_HEX = re.compile(r"[+-]?0[xX][0-9A-Fa-f]+")
_DECIMAL = re.compile(r"[+-]?[0-9]+")


def _hex(found: Any) -> int | None:
    """The number a text is when it is written in hexadecimal (``0x1a2c``, as Windows writes a
    process id or a logon id in the Security log); None for anything else."""
    if isinstance(found, str) and _HEX.fullmatch(found.strip()):
        return int(found.strip(), 16)
    return None


def _decimal(found: Any) -> int | None:
    if isinstance(found, int) and not isinstance(found, bool):
        return found
    if isinstance(found, str) and _DECIMAL.fullmatch(found.strip()):
        return int(found.strip())
    return None


def _number(found: Any) -> float | None:
    if isinstance(found, bool):
        return None
    hexed = _hex(found)
    if hexed is not None:
        return float(hexed)
    try:
        return float(found)
    except (TypeError, ValueError):
        return None


def _family(address: Any, network: Any) -> Any:
    """``address`` as an address of the network's kind: an IPv4 address a log wrote as IPv6
    (``::ffff:10.1.2.3``, as a socket that listens on both hands it over) is that IPv4 address, and
    an IPv4 address stands in the IPv6 network written for such. None when it is neither."""
    if address.version == network.version:
        return address
    if address.version == 6:
        return address.ipv4_mapped
    return ipaddress.IPv6Address(f"::ffff:{address}")


def _matcher(modifiers: list[str], value: Any) -> Callable[[Any], bool]:
    """One value of a field as a test of what the event has there. ``modifiers`` are checked before."""
    if "exists" in modifiers:
        wanted = value if isinstance(value, bool) else str(value).strip().lower() == "true"
        return lambda found: (found is not None) == wanted
    if value is None:
        return lambda found: found is None
    if "re" in modifiers:
        flags = (re.IGNORECASE if "i" in modifiers else 0) | (re.MULTILINE if "m" in modifiers else 0) | \
                (re.DOTALL if "s" in modifiers else 0)
        pattern = re.compile(str(value), flags)
        if backtracks(str(value), flags):      # on a text made for it, it does not end
            raise _Skip("unsupported:regex_backtracking")
        return lambda found: found is not None and pattern.search(str(found)) is not None
    if "cidr" in modifiers:
        network = ipaddress.ip_network(str(value), strict=False)

        def in_network(found: Any) -> bool:
            if found is None:
                return False
            try:
                address = _family(ipaddress.ip_address(str(found).strip()), network)
            except ValueError:
                return False
            return address is not None and address in network
        return in_network
    compare = next((m for m in ("gt", "gte", "lt", "lte") if m in modifiers), None)
    if compare is not None:
        bound = _number(value)
        if bound is None:
            raise ValueError("not a number")
        test = {"gt": lambda n: n > bound, "gte": lambda n: n >= bound, "lt": lambda n: n < bound,
                "lte": lambda n: n <= bound}[compare]
        return lambda found: (number := _number(found)) is not None and test(number)
    values, literal = _changed(modifiers, value)
    before = ".*" if "contains" in modifiers or "endswith" in modifiers else ""
    after = ".*" if "contains" in modifiers or "startswith" in modifiers else ""
    cased = literal or "cased" in modifiers
    tests = []
    for one in values:
        text = str(one) if not isinstance(one, bool) else str(one).lower()
        if literal:
            flags = re.DOTALL
            tests.append(re.compile(before + re.escape(text) + after, flags))
        else:
            tests.append(_glob(text, before, after, cased))
    # A value that must be equal, and is a number: the same number written in hexadecimal on either
    # side is equal too. Only then: two decimal texts are equal as they are written ("04" is not 4).
    whole = None if set(modifiers) - {"all", "cased"} else _hex(value) if _hex(value) is not None else _decimal(value)
    if whole is None:
        return lambda found: found is not None and any(p.fullmatch(str(found)) is not None for p in tests)
    hexed = _hex(value) is not None

    def equal(found: Any) -> bool:
        if found is None:
            return False
        if any(p.fullmatch(str(found)) is not None for p in tests):
            return True
        theirs = _hex(found)
        if theirs is None and hexed:
            theirs = _decimal(found)
        return theirs == whole
    return equal


def _field(name: str, aliases: Mapping[str, str], standard: frozenset[str]) -> str:
    if name in OWN_ALIASES:
        return OWN_ALIASES[name]
    if name in aliases:
        return aliases[name]
    if name in standard:
        return name
    raise _Skip(f"unmapped_field:{name}")


def _modifiers(key: str) -> tuple[str, list[str]]:
    name, *modifiers = str(key).split("|")
    unknown = [m for m in modifiers if m not in MODIFIERS]
    if unknown:
        raise _Skip(f"unsupported:modifier:{unknown[0]}")
    if len([m for m in modifiers if m in SHAPES]) > 1 or (set(modifiers) & {"i", "m", "s"} and "re" not in modifiers):
        raise _Skip("unsupported:modifier_order")
    return name, modifiers


def _keywords(spec: Any) -> Callable[[Mapping[str, Any]], Match | None]:
    """A selection that is texts and no field: any of them in any text the event holds."""
    words = spec if isinstance(spec, list) else [spec]
    if not words or any(isinstance(w, (dict, list)) or w is None for w in words):
        raise _Skip("unsupported:keywords")
    patterns = [_glob(str(word), ".*", ".*") for word in words]

    def test(view: Mapping[str, Any]) -> Match | None:
        for name, found in view.items():
            if name in CONTEXT or not isinstance(found, str):
                continue
            if any(pattern.fullmatch(found) is not None for pattern in patterns):
                return Match((name,))
        # and in the record as it was read: most of a record no mapping names is only there
        for name, found in _leaves(view.get(RAW)):
            if any(pattern.fullmatch(found) is not None for pattern in patterns):
                return Match((name or RAW,))
        return None
    return test


def _selection(spec: Any, aliases: Mapping[str, str], standard: frozenset[str]) -> Callable[[Mapping[str, Any]], Match | None]:
    if isinstance(spec, list) and spec and all(isinstance(item, dict) for item in spec):
        parts = [_selection(item, aliases, standard) for item in spec]

        def any_of(view: Mapping[str, Any]) -> Match | None:
            for part in parts:
                found = part(view)
                if found is not None:
                    return found
            return None
        return any_of
    if isinstance(spec, (list, str, int, float)) and not isinstance(spec, bool):
        return _keywords(spec)
    if not isinstance(spec, dict) or not spec:
        raise _Skip("unsupported:selection")
    tests = []
    for key, value in spec.items():
        name, modifiers = _modifiers(key)
        target = _field(name, aliases, standard)
        values = value if isinstance(value, list) else [value]
        if not values:
            raise _Skip("unsupported:empty_list")
        if any(isinstance(v, (dict, list)) for v in values):  # a nested mapping would never match a value
            raise _Skip("unsupported:value_object")
        try:
            checks = [_matcher(modifiers, v) for v in values]
        except (re.error, ValueError, UnicodeError):
            raise _Skip("unsupported:bad_value") from None  # a pattern, a network or a number that is none
        # A field written by the name SigmaHQ's rules use is read from the record as it was read, where
        # the record has it: those rules are written for what the log says ("-" for no address, the
        # user's name without its domain, upper and lower case as they were), and the standard field
        # holds what the mapping made of it. A field written by its standard name is the standard field.
        # A rule that asks for "-" asks for no value. Where only the standard field is there (a record
        # whose own values cannot be had again), the mapping has made "-" into none: none is what it asks for.
        blank = not (set(modifiers) - {"all", "cased"}) and any(isinstance(v, str) and v in BLANKS for v in values)
        tests.append((target, checks, "all" in modifiers,
                      name if name != target and name not in OWN_ALIASES else None, blank))

    def test(view: Mapping[str, Any]) -> Match | None:
        raw = view.get(RAW)
        for target, checks, every, written, blank in tests:
            found = _original(raw, written) if written is not None and raw is not None else _NONE
            if found is _NONE:
                found = view.get(target)
                if found is None and blank:
                    continue
            results = (check(found) for check in checks)
            if not (all(results) if every else any(results)):
                return None
        return Match(target for target, *_ in tests)
    return test


def event_codes(spec: Any) -> frozenset[str] | None:
    """The event codes a selection needs: its plain ``EventID`` values, when it is one mapping that
    names them without a wildcard. None when it says nothing that narrows."""
    if not isinstance(spec, dict) or "EventID" not in spec:
        return None
    values = spec["EventID"] if isinstance(spec["EventID"], list) else [spec["EventID"]]
    if not values or any(v is None or isinstance(v, (dict, list, bool)) or any(c in str(v) for c in "*?") for v in values):
        return None
    return frozenset(str(v).lower() for v in values)


_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*\-]+)")
WORDS = frozenset({"and", "or", "not", "of", "all", "any", "them"})    # of a condition, in any case


def _tokens(text: str, names: Iterable[str] = ()) -> list[str]:
    """The words of a condition. Its own words are given in lower case however they were written
    (``sel AND NOT filter``, as rules outside SigmaHQ often have it), unless a selection is called
    exactly so; a name may hold a hyphen (``sel-1``, ``filter-main``)."""
    if "|" in text:
        raise _Skip("unsupported:aggregation")
    named = set(names)
    tokens, at = [], 0
    while at < len(text):
        hit = _TOKEN.match(text, at)
        if hit is None:
            if text[at:].strip():
                raise _Skip("unsupported:condition")
            break
        word = hit.group(1)
        tokens.append(word.lower() if word not in named and word.lower() in WORDS else word)
        at = hit.end()
    return tokens


def _every(parts: list[Callable]) -> Callable[[Mapping[str, Any]], Match | None]:
    """All of ``parts``, in their order, as far as the first that says no: what follows it is not
    evaluated (a pattern of a later part is not run on an event an ``EventID`` before it ruled out)."""
    def every(view: Mapping[str, Any]) -> Match | None:
        found = []
        for part in parts:
            hit = part(view)
            if hit is None:
                return None
            found.append(hit)
        return Match().union(*found)
    return every


def _condition(text: str, selections: Mapping[str, Callable]) -> Callable[[Mapping[str, Any]], Match | None]:
    tokens = _tokens(text, selections)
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
            return lambda view: Match() if inner(view) is None else None
        if (word in ("all", "any") or word.isdigit()) and peek() == "of":
            take()
            parts = group(take())
            if word == "all":
                return _every(parts)
            least = 1 if word == "any" else int(word)

            def some(view: Mapping[str, Any]) -> Match | None:
                # every part that fits is kept (the fields a match rests on), so all are tried:
                # until too few are left for ``least`` to be reached
                found = []
                for left, part in zip(range(len(parts), 0, -1), parts):
                    if len(found) + left < least:
                        return None
                    hit = part(view)
                    if hit is not None:
                        found.append(hit)
                return Match().union(*found) if len(found) >= least and found else None
            return some
        if word not in selections:
            raise _Skip(f"unsupported:condition_names:{word}")
        return selections[word]

    def conjunction() -> Callable:
        parts = [atom()]
        while peek() == "and":
            take()
            parts.append(atom())
        return parts[0] if len(parts) == 1 else _every(parts)

    def expression() -> Callable:
        parts = [conjunction()]
        while peek() == "or":
            take()
            parts.append(conjunction())
        if len(parts) == 1:
            return parts[0]

        def either(view: Mapping[str, Any]) -> Match | None:
            for part in parts:
                found = part(view)
                if found is not None:
                    return found
            return None
        return either

    result = expression()
    if position != len(tokens):
        raise _Skip("unsupported:condition")
    return result


def _needed(text: str, specs: Mapping[str, Any]) -> frozenset[str] | None:
    """The event codes every match of a condition has: those of the selections that stand alone
    among the parts it joins with ``and`` at its top (``selection and not 1 of filter_*`` needs what
    ``selection`` needs). A condition with ``or`` at its top says nothing here (None)."""
    parts: list[list[str]] = [[]]
    depth = 0
    for token in _tokens(text, specs):
        depth += (token == "(") - (token == ")")
        if depth == 0 and token == "or":
            return None
        if depth == 0 and token == "and":
            parts.append([])
        else:
            parts[-1].append(token)
    found = [codes for codes in (event_codes(specs.get(p[0])) for p in parts if len(p) == 1) if codes is not None]
    return frozenset.intersection(*found) if found else None


def _logsource(spec: Any) -> tuple[Callable[[Mapping[str, Any]], bool], dict[str, set]]:
    if not isinstance(spec, dict):
        raise _Skip("unmapped_logsource:none")
    product = str(spec.get("product", "")).lower()
    wants: dict[str, set] = {}
    for part in ("service", "category"):
        if part in spec:
            name = str(spec[part]).lower()
            found = LOGSOURCES.get((product, name)) or LOGSOURCES.get(("", name))
            if found is None:
                raise _Skip(f"unmapped_logsource:{product}/{spec[part]}")
            for key, values in found.items():
                wants[key] = wants[key] & values if key in wants else set(values)
    if not wants:
        if product not in PRODUCTS:
            raise _Skip(f"unmapped_logsource:{product}")
        wants["artifact"] = set(PRODUCTS[product])

    def test(view: Mapping[str, Any]) -> bool:
        for key, values in wants.items():
            found = view.get(key)
            if found is None or str(found).lower() not in values:
                return False
        return True
    return test, wants


def compile_rule(data: Any, aliases: Mapping[str, str], standard: frozenset[str], fallback_uid: str) -> Rule:
    if not isinstance(data, dict):
        return Rule(fallback_uid, fallback_uid, None, None, "unsupported:not_a_rule")
    uid = _uid(str(data.get("id") or fallback_uid))
    title = str(data.get("title") or uid)
    level = str(data["level"]) if data.get("level") is not None else None
    author = str(data["author"]) if data.get("author") is not None else None
    tags = tuple(str(t)[:100] for t in data["tags"][:50]) if isinstance(data.get("tags"), list) else ()
    try:
        if "correlation" in data:
            raise _Skip("unsupported:correlation")
        source, wants = _logsource(data.get("logsource"))
        detection = data.get("detection")
        if not isinstance(detection, dict) or "condition" not in detection:
            raise _Skip("unsupported:detection")
        if "timeframe" in detection:        # the window of a count: no selection, and nothing here counts
            raise _Skip("unsupported:timeframe")
        specs = {str(name): spec for name, spec in detection.items() if name != "condition"}
        selections = {name: _selection(spec, aliases, standard) for name, spec in specs.items()}
        conditions = detection["condition"]
        conditions = [str(c) for c in (conditions if isinstance(conditions, list) else [conditions])]
        compiled = [_condition(c, selections) for c in conditions]
        needed = [_needed(c, specs) for c in conditions]
    except _Skip as skip:
        return Rule(uid, title, level, author, skip.reason[:200], tags=tags)
    codes = wants.get("event_code")
    if all(n is not None for n in needed):      # every way the rule can match needs one of these codes
        said = frozenset().union(*needed)
        codes = said if codes is None else {c for c in codes if c in said}

    def test(view: Mapping[str, Any]) -> Match | None:
        if not source(view):
            return None
        for condition in compiled:
            found = condition(view)
            if found is not None:
                return found
        return None
    return Rule(uid, title, level, author, None, test, tags,
                frozenset(wants["artifact"]) if "artifact" in wants else None,
                frozenset(str(c).lower() for c in codes) if codes is not None else None,   # as the source test compares them
                frozenset(wants["channel"]) if "channel" in wants else None,
                frozenset(wants["event_type"]) if "event_type" in wants else None)


def _uid(text: str) -> str:
    """A rule's id as a frame and the ledger take it: a longer one (a rule without an id is called by
    its path) is cut and told apart by a hash of the whole."""
    if len(text) <= UID_MAX:
        return text
    return text[:UID_MAX - 17] + "~" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def _files(folder: Path) -> list[Path]:
    """The rule files of a folder and the folders in it (the rules of SigmaHQ are in folders by
    product and category), in the order of their paths. A folder whose name ends like a rule file's
    is a folder."""
    if not folder.is_dir():
        return []
    found = sorted((p for p in {*folder.rglob("*.yml"), *folder.rglob("*.yaml")} if not p.is_dir()),
                   key=lambda p: p.relative_to(folder).as_posix())
    if len(found) > FILES_MAX:
        raise RuleError(f"{folder.name}: more than {FILES_MAX} rule files")
    return found


def load(folder: Path, aliases: Mapping[str, str], standard: frozenset[str], *, source: str,
         license: str, more: Iterable[Path] = ()) -> Ruleset:
    """Every ``*.yml`` and ``*.yaml`` rule file of ``folder`` and of the folders in ``more`` (with the
    folders inside them), in the order of their names. A file may hold several documents. The hash
    covers the files' names and contents, line endings aside. A file of a folder in ``more`` that
    cannot be read, is not YAML or is no rule is a skipped rule, not an error: a folder of thousands
    of rules a person points at must not keep the engine from starting over one of them.

    Of two rules of one id the first read is the rule. The second is not dropped: when it says
    something else it is a skipped rule of its own (``duplicate_id:<id>``), so that a rule a person
    changed and kept the id of is seen not to run. The same rule read twice (a folder named twice)
    is one rule."""
    digest = hashlib.sha256()
    rules: list[tuple[Rule, Any, str]] = []
    for number, base in enumerate(dict.fromkeys([Path(folder), *(Path(m) for m in more)])):
        own = number == 0
        for path in _files(Path(base)):
            name = path.relative_to(base).as_posix()
            stem = name.rsplit(".", 1)[0]
            try:
                raw = path.read_bytes().replace(b"\r\n", b"\n")
            except OSError as exc:
                if own:
                    raise RuleError(f"{path.name}: {type(exc).__name__}") from None
                digest.update(f"{number}:{name}".encode("utf-8") + b"\x00unreadable")
                rules.append((Rule(_uid(f"{stem}#0"), stem[-200:], None, None, "unsupported:unreadable"), None, name))
                continue
            digest.update((name if own else f"{number}:{name}").encode("utf-8") + b"\x00" + hashlib.sha256(raw).digest())
            try:
                documents = list(yaml.load_all(raw.decode("utf-8"), Loader=_LOADER))   # noqa: S506  a safe loader
            except (UnicodeDecodeError, yaml.YAMLError, RecursionError) as exc:
                if own:
                    raise RuleError(f"{path.name}: {exc}") from None
                rules.append((Rule(_uid(f"{stem}#0"), stem[-200:], None, None, "unsupported:not_yaml"), None, name))
                continue
            for n, document in enumerate(documents):
                if document is None:
                    continue
                rules.append((compile_rule(document, aliases, standard, f"{stem}#{n}"), document, f"{stem}#{n}"))
    seen: dict[str, Any] = {}
    kept = []
    for rule, document, where in rules:
        if rule.uid in seen:
            if not more:
                raise RuleError(f"rule id {rule.uid} is given twice")
            if document is not None and document == seen[rule.uid]:
                continue                        # the same rule, read twice
            other = _uid(f"{rule.uid}@{where}")
            if other not in seen:
                seen[other] = document
                kept.append(Rule(other, rule.title, rule.level, rule.author, f"duplicate_id:{rule.uid}"[:200], tags=rule.tags))
            continue
        seen[rule.uid] = document
        kept.append(rule)
    return Ruleset(source, license, digest.digest(), tuple(kept))


def builtin(normalizer: Any, more: Iterable[str | Path] = ()) -> Ruleset:
    """The rules shipped with CaseStrata, and those of the folders a person named (``more``: the rules
    of SigmaHQ, a team's own), compiled against ``normalizer``'s field dictionary. No rule of another
    project is shipped: a folder named here is read where it is, and its license is its own."""
    folders = [Path(m) for m in more]
    missing = [str(f) for f in folders if not f.is_dir()]
    if missing:
        raise RuleError(f"not a folder of rules: {missing[0]}")
    source = "CaseStrata builtin rules" + "".join(f" + {f}" for f in folders)
    license = "CaseStrata project license (rules written for it)" + \
        ("; the rules of the named folders under the licenses of those folders" if folders else "")
    return load(BUILTIN, normalizer.sigma, frozenset(normalizer.fields) | CONTEXT, source=source, license=license,
                more=folders)
