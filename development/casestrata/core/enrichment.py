"""The bridge to online threat intelligence (Sprint 2B Pillar 4): a file out, a file back, nothing on the network.

CaseStrata asks no service anything. A person exports a request file of the case's indicators, carries it to a PC
that may go online, has it looked up there (any TI service, any tool), and imports the answer file. What may leave
the case is held to the fourth grade alone, the indicators that name nothing of the victim:

    sha256   a SHA-256 written as 64 hex digits (the hash, never the file)
    ip       an address on the public internet (``is_global``), outside every private, shared, documentation,
             loopback, link-local, multicast and reserved block, and outside the IPv6 forms that carry an IPv4
             address (mapped, 6to4, Teredo, NAT64): those can carry an inside address
    domain   a name of the public DNS: two labels at least, a top label of letters, none of the suffixes kept
             for inside names (.local, .corp, .internal, .lan, .home, .arpa, .test, .example, ...), and none of
             the case's own names (the domains of its accounts' mail addresses, of its hosts, and of the
             machines it logged on to by name)

Everything else is of grades one and two (an address of mail, a path, an account, a host, a private address, a
GUID, a file's bytes) and never leaves: asked for one by name, ``plan`` refuses the whole request
(E_INVALID_PARAMS, reason ``egress_forbidden``); drawn from the case, it is counted (``blocked_internal_count``).

A person approves each crossing with the passphrase (an ``ingest_request`` approval whose proposal is the list
that leaves, or the hash of the answer that came back). An answer is read as untrusted data: its size, its form
and every field are checked, and its rows go to ``case_memory`` (``entry_type='ti_enrichment'``) with the
approval's ID. The evidence database is never written.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from casestrata.core import decide, ids, seal, ti_rows
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError

SCHEMA_VERSION = 1
KINDS = ("sha256", "ip", "domain")
ENTRY = ti_rows.ENTRY            # case_memory: one row of an answer
EXPORTED = "ti_export"           # case_memory: a request that left, by the SHA-256 of its file
FORBIDDEN = "egress_forbidden"   # detail.reason of a request that names an indicator of grade one or two
EXPORT_MAX = 2000                # indicators in one request
SCAN_MAX = 200_000               # distinct values of one column read for a request
RESPONSE_MAX = 8 * 1024 * 1024   # bytes of an answer file
RESULTS_MAX = 20_000
VERDICTS = ti_rows.VERDICTS
TEXT_MAX = {"provider": 100, "summary": 2000, "queried_at": 40, "reference_url": 2000, "tag": 100}
TAGS_MAX = 50
REPORT_ROWS = ti_rows.REPORT_ROWS

# why a value may not leave (``blocked``); the first nine are of grades one and two. The last two (patch 9-3): a
# public address or name a person declared the organisation's own (``org_scope``)
EMAIL, PATH, GUID, INTERNAL_IP, SINGLE_LABEL, INTERNAL_SUFFIX, CASE_DOMAIN, ORG_SCOPE_IP, ORG_SCOPE_DOMAIN = (
    "email", "path", "guid", "internal_ip", "single_label", "internal_suffix", "case_domain", "org_scope_ip",
    "org_scope_domain")
INTERNAL = frozenset({EMAIL, PATH, GUID, INTERNAL_IP, SINGLE_LABEL, INTERNAL_SUFFIX, CASE_DOMAIN, ORG_SCOPE_IP,
                      ORG_SCOPE_DOMAIN})
# case_memory: what a person declared the organisation owns (patch 9-3), the latest line of it is what holds
ORG_SCOPE, OWNED_ASSETS = ti_rows.ORG_SCOPE, ti_rows.OWNED_ASSETS
ORG_SCOPE_MAX = 500              # domains, blocks and tenants of one declaration, each
DNS_ONLY, OBSERVED, NOT_IN_EVIDENCE = "dns_only", "observed", "not_in_evidence"   # where a name was seen
DNS_ONLY_HELD = "dns_only_unverified"   # a name seen in DNS questions alone: held for a person, not sent
NOT_SHA256, NOT_IP, NOT_DOMAIN, KIND_NOT_ALLOWED, NOT_TEXT = (
    "not_sha256", "not_ip", "not_domain", "kind_not_allowed", "not_text")

SHA256 = re.compile(r"[0-9a-f]{64}")
GUID_RE = re.compile(r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?")
LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
TOP = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}")
# top labels kept for names inside a network (RFC 2606, 6761, 6762, 8375, and the ones in use for it)
INSIDE_TOPS = frozenset({"local", "lan", "internal", "intranet", "corp", "home", "arpa", "localhost", "localdomain",
                         "example", "invalid", "test", "private", "domain", "workgroup", "onion", "alt"})
INSIDE_NAMES = frozenset({"example.com", "example.net", "example.org"})
# blocks no address of which leaves, whatever ``is_global`` of this Python says of it
BLOCKED_NETS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
    # 2001::/23, the IETF's protocol assignments: Teredo, ORCHIDv2 (2001:20::/28, a hash, not an address), DRIP and
    # the rest, some of which this Python calls global
    "::/96", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
    "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8"))
# names under which names of many owners are, a registry's (under a country code) or a provider's (its tenants):
# the tenant's or owner's name is the case's, the suffix is not. Only names known to be one are here: a name not
# here is taken for an owner's, so a gap in the list keeps more in, never lets more out.
PUBLIC_SUFFIXES = frozenset({
    "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr", "re.kr", "pe.kr", "ms.kr", "hs.kr", "es.kr", "sc.kr", "kg.kr",
    "mil.kr", "seoul.kr", "busan.kr",
    "co.jp", "ac.jp", "go.jp", "or.jp", "ne.jp", "ed.jp", "lg.jp", "gr.jp",
    "co.uk", "ac.uk", "gov.uk", "org.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk", "nhs.uk", "police.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw", "idv.tw",
    "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk", "idv.hk",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "co.za", "org.za", "gov.za", "ac.za",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "co.id", "or.id", "go.id", "ac.id",
    "com.br", "net.br", "org.br", "gov.br", "com.mx", "org.mx", "gob.mx", "com.tr", "org.tr", "gov.tr",
    "com.vn", "gov.vn", "co.th", "or.th", "go.th", "ac.th", "com.my", "gov.my", "com.ph", "gov.ph",
    "co.il", "org.il", "gov.il", "ac.il", "com.ar", "gob.ar", "co.uk.com",
})
PROVIDER_SUFFIXES = frozenset({
    "onmicrosoft.com", "sharepoint.com", "mail.protection.outlook.com", "azurewebsites.net", "cloudapp.net",
    "cloudapp.azure.com", "windows.net", "blob.core.windows.net", "azurefd.net", "trafficmanager.net",
    "amazonaws.com", "s3.amazonaws.com", "compute.amazonaws.com", "compute-1.amazonaws.com", "elb.amazonaws.com",
    "cloudfront.net", "elasticbeanstalk.com", "appspot.com", "googleusercontent.com", "firebaseapp.com", "web.app",
    "github.io", "herokuapp.com", "blogspot.com", "pages.dev", "workers.dev", "vercel.app", "netlify.app",
    "ngrok.io", "ngrok-free.app", "duckdns.org", "no-ip.org", "ddns.net"})
# the events whose ``domain`` names a machine the host logged on to by name: an inside name, and its parent too
NAMED_MACHINES = ("rdp_client_connect", "credential_validation", "explicit_credentials", "ssh_known_host", "hosts_entry")
COLUMNS = (("file_hash", "sha256"), ("domain", "domain"), ("src_ip", "ip"), ("dst_ip", "ip"))


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


# --- the grade of one value ----------------------------------------------------------------------------------

def _ip(value: str, owned_cidrs: Sequence[Any] = ()) -> tuple[str | None, str | None]:
    if "%" in value:
        return None, NOT_IP                 # a zone of a link-local address names an interface of the host
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None, NOT_IP
    if any(address.version == net.version and address in net for net in owned_cidrs):
        return None, ORG_SCOPE_IP           # the organisation's own, as a person declared it
    if any(address in net for net in BLOCKED_NETS if net.version == address.version) or not address.is_global or \
            address.is_private or address.is_loopback or address.is_link_local or address.is_multicast or \
            address.is_reserved or address.is_unspecified:
        return None, INTERNAL_IP
    return str(address), None


def _domain(value: str, inside: frozenset[str], owned_domains: frozenset[str] = frozenset()) -> tuple[str | None,
                                                                                                        str | None]:
    name = value.lower()
    if name.endswith(".."):
        return None, NOT_DOMAIN             # one dot ends a whole name (the root); two are no name
    name = name[:-1] if name.endswith(".") else name
    if not name.isascii() or len(name) > 253:
        return None, NOT_DOMAIN
    labels = name.split(".")
    if len(labels) < 2:
        return None, SINGLE_LABEL
    if not all(LABEL.fullmatch(label) for label in labels) or not TOP.fullmatch(labels[-1]):
        return None, NOT_DOMAIN
    if any(name == n or name.endswith("." + n) for n in owned_domains):
        return None, ORG_SCOPE_DOMAIN
    if labels[-1] in INSIDE_TOPS or any(name == n or name.endswith("." + n) for n in INSIDE_NAMES):
        return None, INTERNAL_SUFFIX
    if any(name == n or name.endswith("." + n) for n in inside):
        return None, CASE_DOMAIN
    return name, None


def grade4(kind: Any, value: Any, inside: frozenset[str] = frozenset(), *,
           owned_domains: frozenset[str] = frozenset(), owned_cidrs: Sequence[Any] = ()) -> tuple[str | None,
                                                                                                  str | None]:
    """(the value as it leaves, None) when ``value`` is an indicator of the fourth grade of ``kind``, else
    (None, why not). ``inside``: the case's own domains (``case_domains``). ``owned_domains``, ``owned_cidrs``: the
    public names (and the names under them) and address blocks a person declared the organisation's own
    (``load_org_scope``): never sent, whatever they look like."""
    if not isinstance(value, str) or not value or len(value) > 253 or any(c.isspace() or ord(c) < 0x20 for c in value):
        return None, NOT_TEXT
    if "@" in value:
        return None, EMAIL
    if "/" in value or "\\" in value:
        return None, PATH
    if GUID_RE.fullmatch(value):
        return None, GUID
    if kind == "sha256":
        lowered = value.lower()
        return (lowered, None) if SHA256.fullmatch(lowered) else (None, NOT_SHA256)
    if kind == "ip":
        return _ip(value, owned_cidrs)
    if kind == "domain":
        return _domain(value, inside, owned_domains)
    return None, KIND_NOT_ALLOWED


# --- what the organisation owns (patch 9-3) -------------------------------------------------------------------------

def _scope_domain(value: Any, field: str) -> str:
    name = value.strip().lower().rstrip(".") if isinstance(value, str) else ""
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not name.isascii() or \
            not all(LABEL.fullmatch(label) for label in labels) or not TOP.fullmatch(labels[-1]):
        raise _invalid(f"{field}는 점이 하나 이상 있는 도메인 이름입니다", field=field)
    return name


def _list(value: Any, field: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)) or len(value) > ORG_SCOPE_MAX:
        raise _invalid(f"{field}는 {ORG_SCOPE_MAX}개 이하의 목록입니다", field=field)
    return list(value)


def org_scope_checked(scope: Any) -> dict[str, Any]:
    """A declaration of what the organisation owns, as it is kept: ``domains`` (lower case, no last dot),
    ``cidrs`` (each a network, ``ip_network(strict=False)``), ``tenant_domains`` (a tenant's GUID, lower case, to its
    domain). Anything else is E_INVALID_PARAMS: nothing half kept."""
    if not isinstance(scope, Mapping) or set(scope) - {"domains", "cidrs", "tenant_domains"}:
        raise _invalid("조직 범위는 domains, cidrs, tenant_domains로 된 객체입니다", field="org_scope")
    domains = sorted({_scope_domain(d, "domains") for d in _list(scope.get("domains"), "domains")})
    cidrs = []
    for block in _list(scope.get("cidrs"), "cidrs"):
        try:
            cidrs.append(ipaddress.ip_network(block.strip(), strict=False) if isinstance(block, str) else None)
        except ValueError:
            cidrs.append(None)
        if cidrs[-1] is None:
            raise _invalid("cidrs는 203.0.113.0/24 같은 주소 블록입니다", field="cidrs")
    tenants = scope.get("tenant_domains") or {}
    if not isinstance(tenants, Mapping) or len(tenants) > ORG_SCOPE_MAX:
        raise _invalid(f"tenant_domains는 {ORG_SCOPE_MAX}개 이하의 GUID: 도메인 객체입니다", field="tenant_domains")
    mapped = {}
    for guid, name in tenants.items():
        if not isinstance(guid, str) or not GUID_RE.fullmatch(guid.strip()):
            raise _invalid("tenant_domains의 키는 테넌트 GUID입니다", field="tenant_domains")
        mapped[guid.strip().strip("{}").lower()] = _scope_domain(name, "tenant_domains")
    return {"domains": domains, "cidrs": sorted({str(n) for n in cidrs}), "tenant_domains": dict(sorted(mapped.items()))}


def load_org_scope(analysis: sqlite3.Connection | None) -> dict[str, Any]:
    """What a person last declared the organisation owns (``case_memory`` ``org_scope``/``owned_assets``), with the
    approval and time of it; an empty declaration when there is none or no analysis database is given (a call made
    before patch 9-3 reads as it did)."""
    found = ti_rows.declared_org_scope(analysis)
    if found is None:
        return {"domains": [], "cidrs": [], "tenant_domains": {}, "approval_uid": None, "declared_at": None}
    return {**org_scope_checked(found[0]), "approval_uid": found[1], "declared_at": found[2]}


def owned(scope: Mapping[str, Any]) -> dict[str, Any]:
    """The keyword arguments of ``grade4`` from a declaration (``load_org_scope``)."""
    return {"owned_domains": frozenset(scope.get("domains") or ()),
            "owned_cidrs": tuple(ipaddress.ip_network(c) for c in scope.get("cidrs") or ())}


def org_scope_proposal(scope: Any) -> tuple[str, dict[str, Any]]:
    """(target_id, proposal) a person signs to declare what the organisation owns: the very declaration."""
    checked = org_scope_checked(scope)
    return f"{ORG_SCOPE}:{OWNED_ASSETS}:{_sha(_canonical(checked))}", {"kind": ORG_SCOPE, **checked}


def declare_org_scope(evidence: sqlite3.Connection, analysis: sqlite3.Connection, key: seal.Key, view_digest: Any,
                      scope: Any) -> dict[str, Any]:
    """A person declares what the organisation owns: the approval and the line of the case's memory, in one go."""
    target, proposal = org_scope_proposal(scope)
    checked = {k: proposal[k] for k in ("domains", "cidrs", "tenant_domains")}

    def record(approval: seal.Approval) -> None:
        # a line of its own for each declaration (``case_memory`` keeps one line of a key): the last one is the one
        # in force, and the ones before it stay as they were signed
        analysis.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, "
                         "created_at) VALUES (?, ?, ?, NULL, 'human', ?, ?)",
                         (ORG_SCOPE, f"{OWNED_ASSETS}:{approval.approval_uid}", json.dumps(checked, sort_keys=True),
                          approval.approval_uid, _now()))

    approval = decide.approve(evidence, analysis, key, target_kind="ingest_request", target_id=target,
                              decision="authorize", view_digest=view_digest, proposal=proposal, then=record)
    return {**checked, "approval_uid": approval.approval_uid}


def public_suffix(name: str) -> bool:
    """Whether ``name`` is known to be a registry's or a provider's, under which names of many owners are
    (``co.kr``, ``onmicrosoft.com``): never the case's own. Not the whole Public Suffix List: the names in
    ``PUBLIC_SUFFIXES`` and ``PROVIDER_SUFFIXES``, and nothing guessed from how a name looks."""
    return name in PUBLIC_SUFFIXES or name in PROVIDER_SUFFIXES


def case_domains(evidence: sqlite3.Connection) -> frozenset[str]:
    """The case's own names, which never leave: the domains of its accounts' mail addresses, its hosts' names and
    the parents of them, and the machines it logged on to by name with their parents. Inside the caller's read."""
    names: set[str] = set()

    def add(name: Any, parent: bool) -> None:
        if not isinstance(name, str) or "." not in name:
            return
        name = name.strip().lower().rstrip(".")
        if not name or "/" in name or "\\" in name or public_suffix(name):
            return
        names.add(name)
        labels = name.split(".")
        above = ".".join(labels[1:])
        if parent and len(labels) > 2 and not public_suffix(above):
            names.add(above)

    for column in ("actor_account", "target_account"):
        for (account,) in evidence.execute(f"SELECT DISTINCT {column} FROM events WHERE {column} LIKE '%@%' "
                                           f"LIMIT {SCAN_MAX}"):
            add(account.rpartition("@")[2], False)
    for name, fqdn in evidence.execute("SELECT name, fqdn FROM hosts"):
        add(name, True)
        add(fqdn, True)
    marks = ",".join("?" * len(NAMED_MACHINES))
    for (name,) in evidence.execute(f"SELECT DISTINCT domain FROM events WHERE domain IS NOT NULL AND event_type IN "
                                    f"({marks}) LIMIT {SCAN_MAX}", NAMED_MACHINES):
        add(name, True)
    return frozenset(n for n in names if "." in n)


# --- a request ------------------------------------------------------------------------------------------------

# an event that names a name without going to it (patch 9-3): a DNS question (``dns_query``), its answer or a name
# a cache kept (``name_resolved``: tshark, the UAL DNS table), a hosts file line (``hosts_entry``), and a flow of a
# capture that is a DNS exchange (the flow's ``domain`` is then its question). A name seen in these alone was asked
# for, never shown to be reached.
NAME_ONLY_TYPES = ("dns_query", "name_resolved", "hosts_entry")
DNS_PORTS = (53, 5353, 5355)
DNS_EVENT = (f"(lane = 'dns' OR event_type LIKE '%dns%' OR event_type IN "
             f"({', '.join(repr(t) for t in NAME_ONLY_TYPES)}) OR (artifact = 'pcap' AND "
             f"(dst_port IN {DNS_PORTS} OR src_port IN {DNS_PORTS})))")


def _drawn(evidence: sqlite3.Connection, inside: frozenset[str],
           owned_scope: Mapping[str, Any] | None = None) -> tuple[dict[tuple[str, str], dict[str, Any]], Counter, int]:
    found: dict[tuple[str, str], dict[str, Any]] = {}
    blocked: Counter = Counter()
    seen: set[tuple[str, str]] = set()
    considered = 0
    marks = ",".join("?" * len(NAMED_MACHINES))
    for column, kind in COLUMNS:
        # the name of a machine logged on to is the case's own: it is not drawn as an indicator at all
        skip = (f" AND (event_type IS NULL OR event_type NOT IN ({marks}))", NAMED_MACHINES) if column == "domain" \
            else ("", ())
        rows = evidence.execute(f"SELECT {column}, count(*), min(event_id), "
                                f"sum(CASE WHEN {DNS_EVENT} THEN 0 ELSE 1 END) FROM events WHERE {column} IS NOT NULL "
                                f"AND {column} <> ''{skip[0]} GROUP BY {column} LIMIT {SCAN_MAX}", skip[1])
        for value, count, first, traffic in rows:
            if (kind, value) in seen:
                continue
            seen.add((kind, value))
            considered += 1
            shown, why = grade4(kind, value, inside, **(owned_scope or {}))
            if why is not None:
                blocked[why] += 1
                continue
            item = found.setdefault((kind, shown), {"kind": kind, "value": shown, "events": 0, "first": first,
                                                    "traffic": 0})
            item["events"] += count
            item["traffic"] += traffic or 0
            item["first"] = min(item["first"], first)
    for item in found.values():
        traffic = item.pop("traffic")
        item["source_basis"] = DNS_ONLY if item["kind"] == "domain" and traffic == 0 else OBSERVED
    return found, blocked, considered


def _named_basis(evidence: sqlite3.Connection, items: Sequence[dict[str, Any]]) -> None:
    """Where each indicator a person named is in the case: ``observed``, ``dns_only`` (a name asked in DNS
    questions alone) or ``not_in_evidence``; with how many events have it. A name is looked up in one pass over
    the events (no index has the column); an address and a hash through their indexes."""
    names = sorted({i["value"] for i in items if i["kind"] == "domain"})
    by_name: dict[str, list[int]] = {}
    for start in range(0, len(names), 500):
        part = names[start:start + 500]
        for name, count, traffic in evidence.execute(
                f"SELECT lower(rtrim(domain, '.')), count(*), sum(CASE WHEN {DNS_EVENT} THEN 0 ELSE 1 END) "
                f"FROM events WHERE domain IS NOT NULL AND lower(rtrim(domain, '.')) IN "
                f"({','.join('?' * len(part))}) GROUP BY 1", part):
            held = by_name.setdefault(name, [0, 0])
            held[0] += count
            held[1] += traffic or 0
    for item in items:
        if item["kind"] == "domain":
            count, traffic = by_name.get(item["value"], (0, 0))
        elif item["kind"] == "ip":
            count = sum(evidence.execute(f"SELECT count(*) FROM (SELECT 1 FROM events WHERE {col} = ? LIMIT 1000)",
                                         (item["value"],)).fetchone()[0] for col in ("src_ip", "dst_ip"))
            traffic = count
        else:
            count = evidence.execute("SELECT count(*) FROM (SELECT 1 FROM events WHERE file_hash IN (?, ?) LIMIT 1000)",
                                     (item["value"], item["value"].upper())).fetchone()[0]
            traffic = count
        item["events"] = count
        item["source_basis"] = NOT_IN_EVIDENCE if count == 0 else DNS_ONLY if traffic == 0 else OBSERVED


def _cites(evidence: sqlite3.Connection, items: Sequence[dict[str, Any]]) -> None:
    for item in items:
        first = item.pop("first", None)
        row = evidence.execute("SELECT event_uid FROM events WHERE event_id = ?", (first,)).fetchone() \
            if first is not None else None
        item["cites"] = [ids.format_cite("ev", bytes(row[0]))] if row else []


def plan(evidence: sqlite3.Connection, analysis: sqlite3.Connection | None = None, *,
         only: Sequence[Any] | None = None, include_dns_only: bool = False) -> dict[str, Any]:
    """What a request would carry out of the case: the indicators of the fourth grade, drawn from its events (or
    ``only`` those named, ``[{kind, value}]``, each of which must be of that grade), with what was kept in.

    ``analysis``: where a person's declaration of what the organisation owns is (``load_org_scope``): its names and
    blocks never leave, drawn or named (patch 9-3). Drawn from the events, a name seen in DNS questions alone
    (``source_basis`` ``dns_only``: asked for, never shown to be reached, an inside name of the organisation as
    often as not) is held for a person (``held_for_review``, ``dns_only_unverified``) unless ``include_dns_only``.
    Named (``only``), each indicator is looked up in the case and said (``source_basis``), with a warning for one the
    case does not have or has in DNS questions alone."""
    scope = load_org_scope(analysis)
    keep_in = owned(scope)
    held: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    with reading(evidence):
        inside = case_domains(evidence)
        if only is not None:
            if not isinstance(only, Sequence) or isinstance(only, (str, bytes)) or not only or len(only) > EXPORT_MAX:
                raise _invalid(f"반출할 지표는 1~{EXPORT_MAX}개의 목록입니다", field="items")
            chosen: dict[tuple[str, str], dict[str, Any]] = {}
            refused = []
            for index, named in enumerate(only):
                kind = named.get("kind") if isinstance(named, Mapping) else None
                shown, why = grade4(kind, named.get("value") if isinstance(named, Mapping) else None, inside,
                                    **keep_in)
                if why is not None:
                    refused.append({"index": index, "kind": str(kind)[:20], "why": why})
                    continue
                chosen.setdefault((kind, shown), {"kind": kind, "value": shown, "events": 0, "index": index})
            if refused:
                # the value is not said back: it is what must not travel, in a log or on a screen
                raise _invalid("1·2등급 지표(내부 주소, 계정, 경로, 메일 주소, 조직 소유 자산 등)는 반출할 수 없습니다",
                               reason=FORBIDDEN, refused=refused[:50], refused_count=len(refused))
            items = list(chosen.values())
            _named_basis(evidence, items)
            for item in items:
                index = item.pop("index")
                if item["source_basis"] != OBSERVED:
                    warnings.append({"index": index, "kind": item["kind"], "value": item["value"],
                                     "why": item["source_basis"]})
            blocked: Counter = Counter()
            considered = len(only)
            for item in items:
                item["cites"] = []
        else:
            found, blocked, considered = _drawn(evidence, inside, keep_in)
            order = {k: i for i, k in enumerate(KINDS)}
            # the rarest first: an address seen once is more often what a person looks up than a CDN seen a million times
            items = sorted(found.values(), key=lambda i: (order[i["kind"]], i["events"], i["value"]))
            if not include_dns_only:
                held = [i for i in items if i["source_basis"] == DNS_ONLY]
                items = [i for i in items if i["source_basis"] != DNS_ONLY]
    over = max(0, len(items) - EXPORT_MAX)
    items = items[:EXPORT_MAX]
    held = held[:EXPORT_MAX]
    if only is None:
        with reading(evidence):
            _cites(evidence, items)
            _cites(evidence, held)
    listed = [{"kind": i["kind"], "value": i["value"]} for i in items]
    return {"items": items, "counts": dict(Counter(i["kind"] for i in items)), "considered": considered,
            "blocked": dict(blocked), "blocked_internal_count": sum(n for why, n in blocked.items() if why in INTERNAL),
            "not_allowed_count": sum(n for why, n in blocked.items() if why not in INTERNAL),
            "over_cap": over, "items_sha256": _sha(_canonical(listed)),
            "held_for_review": [{"kind": i["kind"], "value": i["value"], "events": i["events"],
                                 "reason": DNS_ONLY_HELD, "cites": i["cites"]} for i in held],
            "warnings": warnings,
            "org_scope": {"domains": len(scope["domains"]), "cidrs": len(scope["cidrs"]),
                          "blocked": sum(blocked[why] for why in (ORG_SCOPE_IP, ORG_SCOPE_DOMAIN)),
                          "approval_uid": scope["approval_uid"]}}


def export_proposal(planned: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """(target_id, proposal) a person signs to let a request leave: the very list, by kind and value."""
    if not planned["items"]:
        raise _invalid("반출할 4등급 지표가 없습니다", reason="nothing_to_export")
    return (f"ti_export:{planned['items_sha256']}",
            {"kind": EXPORTED, "items_sha256": planned["items_sha256"], "count": len(planned["items"]),
             "items": [{"kind": i["kind"], "value": i["value"]} for i in planned["items"]],
             "blocked_internal_count": planned["blocked_internal_count"]})


def export(evidence: sqlite3.Connection, analysis: sqlite3.Connection, key: seal.Key, view_digest: Any, *,
           only: Sequence[Any] | None = None, include_dns_only: bool = False) -> tuple[seal.Approval, bytes]:
    """A person lets the request leave: the approval, the request's record and its file's bytes, in one go."""
    from casestrata.core import connect
    planned = plan(evidence, analysis, only=only, include_dns_only=include_dns_only)
    target, proposal = export_proposal(planned)
    case_uid = connect.read_format(evidence, "evidence")[1]
    made: dict[str, bytes] = {}

    def record(approval: seal.Approval) -> None:
        body = {"schema_version": SCHEMA_VERSION, "case_id": case_uid, "approval_uid": approval.approval_uid,
                "exported_at": _now(), "items": [{"kind": i["kind"], "value": i["value"], "cites": i["cites"]}
                                                 for i in planned["items"]]}
        data = json.dumps(body, ensure_ascii=False, indent=1).encode()
        made["data"] = data
        analysis.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, "
                         "created_at) VALUES (?, ?, ?, NULL, 'human', ?, ?)",
                         (EXPORTED, _sha(data), json.dumps({"items_sha256": planned["items_sha256"],
                                                            "count": len(planned["items"]),
                                                            "items": proposal["items"]}, sort_keys=True),
                          approval.approval_uid, body["exported_at"]))

    approval = decide.approve(evidence, analysis, key, target_kind="ingest_request", target_id=target,
                              decision="authorize", view_digest=view_digest, proposal=proposal, then=record)
    return approval, made["data"]


# --- an answer ------------------------------------------------------------------------------------------------

def _text(value: Any, field: str, index: int, *, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > TEXT_MAX[field] or \
            any(ord(c) < 0x20 and c not in "\n\t" for c in value):
        raise _invalid(f"results[{index}].{field}는 {TEXT_MAX[field]}자 이하의 텍스트입니다", field=field, index=index)
    return value


def read_response(evidence: sqlite3.Connection, analysis: sqlite3.Connection, data: bytes) -> dict[str, Any]:
    """An answer file, checked field by field. It came from outside: nothing in it is followed or run."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > RESPONSE_MAX:
        raise _invalid(f"응답 파일은 {RESPONSE_MAX // (1024 * 1024)}MiB 이하입니다", reason="too_large")
    try:
        body = json.loads(bytes(data).decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError):     # nested deeper than the parser goes: no answer
        raise _invalid("응답 파일은 UTF-8 JSON입니다", reason="not_json") from None
    if not isinstance(body, dict) or body.get("schema_version") != SCHEMA_VERSION:
        raise _invalid(f"schema_version {SCHEMA_VERSION}의 응답이 아닙니다", reason="schema_version")
    unknown = sorted(set(body) - {"schema_version", "request_sha256", "results"})
    if unknown:
        raise _invalid("응답에 모르는 항목이 있습니다", reason="unknown_field", fields=unknown[:10])
    results = body.get("results")
    if not isinstance(results, list) or len(results) > RESULTS_MAX:
        raise _invalid(f"results는 {RESULTS_MAX}개 이하의 목록입니다", reason="results")
    request = body.get("request_sha256")
    asked: set[tuple[str, str]] | None = None
    keep_in = owned(load_org_scope(analysis))      # an answer naming the organisation's own is no answer of a request
    with reading(evidence), reading(analysis):
        if request is not None:
            if not isinstance(request, str) or not SHA256.fullmatch(request):
                raise _invalid("request_sha256은 64자리 소문자 16진수입니다", reason="request_sha256")
            row = analysis.execute("SELECT value_json FROM case_memory WHERE entry_type = ? AND key_text = ?",
                                   (EXPORTED, request)).fetchone()
            if row is None:
                raise _invalid("이 사건에서 반출한 요청이 아닙니다", reason="unknown_request")
            asked = {(i["kind"], i["value"]) for i in json.loads(row[0])["items"]}
        inside = case_domains(evidence)
    taken: dict[tuple[str, str, str], dict[str, Any]] = {}
    for index, result in enumerate(results):
        if not isinstance(result, dict):
            raise _invalid(f"results[{index}]는 객체입니다", index=index)
        extra = sorted(set(result) - {"kind", "value", "provider", "verdict", "score", "tags", "summary", "queried_at",
                                      "reference_url"})
        if extra:
            raise _invalid(f"results[{index}]에 모르는 항목이 있습니다", reason="unknown_field", index=index,
                           fields=extra[:10])
        kind = result.get("kind")
        value, why = grade4(kind, result.get("value"), inside, **keep_in)
        if why is not None:
            raise _invalid(f"results[{index}]의 지표는 4등급 지표가 아닙니다", reason="not_grade4", index=index, why=why)
        if asked is not None and (kind, value) not in asked:
            raise _invalid(f"results[{index}]는 이 요청에 없던 지표입니다", reason="not_requested", index=index)
        verdict = result.get("verdict")
        if verdict not in VERDICTS:
            raise _invalid(f"results[{index}].verdict는 {', '.join(VERDICTS)} 가운데 하나입니다", field="verdict",
                           index=index)
        score = result.get("score")
        if score is not None and (isinstance(score, bool) or not isinstance(score, (int, float)) or
                                  score != score or not -1e6 <= score <= 1e6):
            raise _invalid(f"results[{index}].score는 숫자입니다", field="score", index=index)
        tags = result.get("tags", [])
        if not isinstance(tags, list) or len(tags) > TAGS_MAX:
            raise _invalid(f"results[{index}].tags는 {TAGS_MAX}개 이하의 목록입니다", field="tags", index=index)
        tags = [_text(t, "tag", index) for t in tags]
        queried = _text(result.get("queried_at"), "queried_at", index)
        try:
            datetime.fromisoformat(str(queried).replace("Z", "+00:00"))
        except ValueError:
            raise _invalid(f"results[{index}].queried_at은 ISO 8601 시각입니다", field="queried_at",
                           index=index) from None
        url = _text(result.get("reference_url"), "reference_url", index, required=False)
        # one address with no space or line break anywhere: text after a break is no part of a link
        if url is not None and not re.fullmatch(r"https?://[^\s/]\S*", url):
            raise _invalid(f"results[{index}].reference_url은 http(s) 주소입니다", field="reference_url", index=index)
        provider = _text(result.get("provider"), "provider", index)
        # the same indicator of the same provider twice: the later row is the one kept (as a later answer is)
        taken.pop((kind, value, provider), None)
        taken[(kind, value, provider)] = {
            "kind": kind, "value": value, "provider": provider, "verdict": verdict, "score": score, "tags": tags,
            "summary": _text(result.get("summary", ""), "summary", index, required=False) or "",
            "queried_at": queried, "reference_url": url}
    out = list(taken.values())
    if not out:
        raise _invalid("가져올 결과가 없습니다", reason="no_results")
    return {"response_sha256": _sha(bytes(data)), "request_sha256": request, "results": out,
            "duplicates": len(results) - len(out),
            "counts": dict(Counter(r["verdict"] for r in out)), "providers": sorted({r["provider"] for r in out})}


def import_proposal(read: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """(target_id, proposal) a person signs to take an answer in: its hash and what it says, counted."""
    return (f"ti_import:{read['response_sha256']}",
            {"kind": "ti_import", "response_sha256": read["response_sha256"], "request_sha256": read["request_sha256"],
             "count": len(read["results"]), "duplicates": read["duplicates"], "counts": read["counts"],
             "providers": read["providers"]})


def import_results(evidence: sqlite3.Connection, analysis: sqlite3.Connection, key: seal.Key, data: bytes,
                   view_digest: Any) -> tuple[seal.Approval, int]:
    """A person takes an answer in: the approval and its rows in ``case_memory``, in one transaction. A later
    answer of the same provider for the same indicator takes the place of the earlier one."""
    read = read_response(evidence, analysis, data)
    target, proposal = import_proposal(read)

    def store(approval: seal.Approval) -> None:
        for r in read["results"]:
            value = {**r, "response_sha256": read["response_sha256"], "request_sha256": read["request_sha256"],
                     "source": "external_ti"}
            analysis.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, "
                             "created_at) VALUES (?, ?, ?, NULL, 'human', ?, ?) ON CONFLICT (entry_type, key_text) DO "
                             "UPDATE SET value_json = excluded.value_json, approval_uid = excluded.approval_uid, "
                             "created_at = excluded.created_at",
                             (ENTRY, f"{r['kind']}:{r['value']}|{r['provider']}", json.dumps(value, ensure_ascii=False,
                                                                                            sort_keys=True),
                              approval.approval_uid, _now()))

    approval = decide.approve(evidence, analysis, key, target_kind="ingest_request", target_id=target,
                              decision="authorize", view_digest=view_digest, proposal=proposal, then=store)
    return approval, len(read["results"])


results = ti_rows.results            # reading what was taken in has no signature: ti_rows.py
report_rows = ti_rows.report_rows
