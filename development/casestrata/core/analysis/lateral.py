"""Movement between machines, and between the premises and the cloud (Evidence Atlas ``lateral.py`` on the query layer).

``lateral_movement`` lists hops: a remote logon on a machine (Windows 4624 network or remote
interactive, an SSH login, a wtmp login from another address), a logon with explicit credentials
towards another machine (4648), a share reached from another address (5140, 5145), the traces a client
leaves on the machine it ran on (the RDP client's servers and its 1024 events, the hosts of an
account's known_hosts; F16), and flows to the ports of remote administration seen by a network sensor. The source of a hop is the
machine the record names (the workstation name), else the machine an address belongs to when one
machine alone is seen using it, else the address itself. ``chains`` puts hops end to end in time.

``hybrid_pivot`` lists links between on-premises records and cloud audit records: the same address,
the same identity, the same session, or staging on a machine followed by a high-impact cloud action.
A link is ``high`` only when it is shown to be the same actor: a credential both sides name (an access
key, an ARN), a session both carry, or an identity mapping a person approved. The same plain account
name on both sides is a homonym until then: ``alex`` on the VPN and ``alex`` in IAM may be two people
(FR-03). Such a link stays ``medium`` or ``low`` and says ``homonym_unverified``.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from casestrata.core import normalize
from casestrata.core.analysis import account_form, host_form, ip_of, is_remote, result
from casestrata.core.query import AnalysisResult, Filter, Reader, params_sha256
from casestrata.core.store import query as q

SECOND = 1_000_000
ADMIN_PORTS = {22: "ssh", 135: "rpc", 445: "smb", 3389: "rdp", 5985: "winrm", 5986: "winrm"}
REMOTE_LOGON_TYPES = {3: "network_logon", 10: "rdp"}
CITES_KEPT = 5
_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_ARN = re.compile(r"\barn:aws[\w-]*:(?:iam|sts)::\d{12}:[\w+=,.@/-]+", re.I)
CLOUD_IMPACT = {"PutObject", "CopyObject", "GetObject", "CreateAccessKey", "CreateUser", "AttachUserPolicy",
                "PutBucketPolicy", "PutBucketAcl", "DeleteTrail", "StopLogging", "CreateLoginProfile"}
STAGING_PROCESSES = {"aws.exe", "aws", "rclone.exe", "rclone", "s3cmd", "s3browser.exe"}


@dataclass
class Hop:
    method: str                 # network_logon | rdp | ssh | explicit_credentials | rdp_client | ssh_client | smb_share
    #                             remote_login | flow:<service>
    src: str                    # a machine (short name) or an address
    src_kind: str               # host | ip
    dst: str
    dst_kind: str
    account: str
    first_us: int | None
    last_us: int | None
    count: int = 0
    cites: list[str] = field(default_factory=list)
    basis: str = ""             # how the source was named: workstation | address_of_host | address


def _when(row: Mapping[str, Any]) -> int | None:
    return row.get("ts_us")


def _addresses(rows: Iterable[Mapping[str, Any]]) -> tuple[dict[str, str], set[str]]:
    """address -> the one machine seen using it as its own, and the addresses more than one machine
    used. Only a connection the machine itself started says that: a Sysmon 3 with ``Initiated``
    true. Of a connection it accepted the source is the other side (Sysmon ``Initiated`` false, an
    MDE inbound row), and a network sensor's records name the sensor, not an endpoint."""
    seen: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        initiated = str((row.get("attrs") or {}).get("initiated", "")).strip().lower()
        if row.get("artifact") != "evtx" or initiated != "true":
            continue
        ip, host = row.get("src_ip"), host_form(row.get("host"))
        if ip and host and is_remote(ip):
            seen[str(ip_of(ip))].add(host)
    return ({ip: next(iter(hosts)) for ip, hosts in seen.items() if len(hosts) == 1},
            {ip for ip, hosts in seen.items() if len(hosts) > 1})


def lateral_movement(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *,
                     budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Hop]:
    """The hops between machines within ``flt`` (its time window and hosts narrow every source)."""
    base = Filter.of(flt).canonical()
    logons = q.scan(conn, {**base, "event_codes": ["4624"], "artifacts": ["evtx"]}, budget=budget)
    explicit = q.scan(conn, {**base, "event_codes": ["4648"], "artifacts": ["evtx"]}, budget=budget)
    ssh = q.scan(conn, {**base, "event_codes": ["ssh_accepted"]}, budget=budget)
    flows = q.scan(conn, {**base, "event_types": ["network_connect"]}, budget=budget)
    clients = q.scan(conn, {**base, "event_types": ["rdp_client_connect", "ssh_known_host"]}, budget=budget)
    shares = q.scan(conn, {**base, "event_types": ["share_accessed"], "artifacts": ["evtx"]}, budget=budget)
    wtmp = q.scan(conn, {**base, "event_types": ["logon"], "artifacts": ["utmp"]}, budget=budget)
    own, shared = _addresses(flows.rows)
    hops: dict[tuple, Hop] = {}
    notes: list[dict[str, Any]] = []

    def source(ip: Any, workstation: Any = None) -> tuple[str, str, str]:
        # a workstation field holding an address names no machine: the record's source address says
        # more (an RDP client gives its own idea of itself, often another interface's address)
        if workstation and host_form(workstation) and not ip_of(workstation):
            return host_form(workstation), "host", "workstation"
        if not is_remote(ip) and ip_of(workstation):
            ip = workstation
        address = str(ip_of(ip)) if ip_of(ip) else str(ip or "")
        if address in own:
            return own[address], "host", "address_of_host"
        return address, "ip", "address"

    def add(method: str, src: tuple[str, str, str], dst: str, dst_kind: str, account: str, row: Mapping[str, Any]):
        if not src[0] or not dst or (src[1] == dst_kind and src[0] == dst):
            return
        key = (method, src[0], dst, account)
        hop = hops.get(key)
        if hop is None:
            hop = hops[key] = Hop(method, src[0], src[1], dst, dst_kind, account, _when(row), _when(row), basis=src[2])
        hop.count += 1
        when = _when(row)
        if when is not None:
            hop.first_us = when if hop.first_us is None else min(hop.first_us, when)
            hop.last_us = when if hop.last_us is None else max(hop.last_us, when)
        if len(hop.cites) < CITES_KEPT:
            hop.cites.append(row["cite"])

    for row in logons.rows:
        method = REMOTE_LOGON_TYPES.get(row.get("logon_type"))
        if method and (is_remote(row.get("src_ip")) or row.get("attrs", {}).get("workstation")):
            add(method, source(row.get("src_ip"), row.get("attrs", {}).get("workstation")), host_form(row["host"]),
                "host", account_form(row.get("target_account"))[0], row)
    for row in explicit.rows:
        target = host_form(row.get("domain")) or (str(ip_of(row.get("dst_ip"))) if is_remote(row.get("dst_ip")) else "")
        if target:
            kind = "ip" if ip_of(target) else "host"
            if kind == "ip" and target in own:
                target, kind = own[target], "host"
            add("explicit_credentials", (host_form(row["host"]), "host", "record_host"), target, kind,
                account_form(row.get("target_account"))[0], row)
    for row in ssh.rows:
        if is_remote(row.get("src_ip")):
            add("ssh", source(row.get("src_ip")), host_form(row["host"]), "host",
                account_form(row.get("target_account"))[0], row)
    for row in clients.rows:      # a client's trace is on the machine it ran on: that machine is the source
        target = host_form(row.get("domain")) or (str(ip_of(row.get("dst_ip"))) if is_remote(row.get("dst_ip")) else "")
        if target:
            kind = "ip" if ip_of(target) else "host"
            if kind == "ip" and target in own:
                target, kind = own[target], "host"
            method = "rdp_client" if row.get("event_type") == "rdp_client_connect" else "ssh_client"
            add(method, (host_form(row["host"]), "host", "record_host"), target, kind,
                account_form(row.get("target_account") or row.get("actor_account"))[0], row)
    for row in shares.rows:
        if is_remote(row.get("src_ip")):
            add("smb_share", source(row.get("src_ip")), host_form(row["host"]), "host",
                account_form(row.get("actor_account"))[0], row)
    for row in wtmp.rows:
        if row.get("outcome") == "failure":   # btmp: a failed login reached nothing, as a failed 4625 does not
            continue
        workstation = row.get("attrs", {}).get("workstation")
        if is_remote(row.get("src_ip")) or (workstation and workstation not in (":0", ":1")):
            add("remote_login", source(row.get("src_ip"), workstation), host_form(row["host"]), "host",
                account_form(row.get("target_account"))[0], row)
    for row in flows.rows:
        service = ADMIN_PORTS.get(row.get("dst_port"))
        src, dst = row.get("src_ip"), row.get("dst_ip")
        if service and is_remote(src) and is_remote(dst):
            dst_name = str(ip_of(dst))
            dst_kind = "ip"
            if dst_name in own:
                dst_name, dst_kind = own[dst_name], "host"
            add(f"flow:{service}", source(src), dst_name, dst_kind, "", row)
    if shared:
        notes.append({"code": "address_shared", "addresses": sorted(shared)[:20],
                      "detail": "이 주소들은 여러 장비가 썼다: 주소만으로 출발 장비를 정하지 않았다"})
    unnamed = sum(1 for h in hops.values() if h.src_kind == "ip")
    if unnamed:
        notes.append({"code": "source_unnamed", "hops": unnamed,
                      "detail": "출발 장비를 기록으로 알 수 없어 주소로 남긴 이동이 있다"})
    items = sorted(hops.values(), key=lambda h: (h.first_us is None, h.first_us or 0, h.method, h.src, h.dst))
    return result(items, [logons, explicit, ssh, flows, clients, shares, wtmp], params_sha256(kind="lateral_movement", filter=base),
                  notes)


@dataclass(frozen=True)
class Chain:
    hosts: tuple[str, ...]
    hops: tuple[Hop, ...]
    start_us: int | None


def chains(hops: Sequence[Hop], limit: int = 20) -> tuple[Chain, ...]:
    """Hops end to end: each next hop leaves the machine the previous one reached, no earlier than
    it arrived. Starting points are the sources nothing reached before they moved on (a patient
    zero candidate, not a finding)."""
    timed = [h for h in hops if h.first_us is not None]
    out_of: dict[str, list[Hop]] = defaultdict(list)
    reached: dict[str, int] = {}
    for hop in timed:
        out_of[hop.src].append(hop)
        reached[hop.dst] = min(reached.get(hop.dst, hop.first_us), hop.first_us)
    for value in out_of.values():
        value.sort(key=lambda h: h.first_us)
    starts = sorted({h.src for h in timed if h.src not in reached or reached[h.src] > h.first_us},
                    key=lambda s: out_of[s][0].first_us)
    found: list[Chain] = []
    for start in starts:
        stack = [(start, (start,), (), out_of[start][0].first_us)]
        while stack and len(found) < limit:
            node, path, taken, since = stack.pop()
            onward = [h for h in out_of.get(node, ()) if h.first_us >= since and h.dst not in path]
            if not onward and taken:
                found.append(Chain(path, taken, taken[0].first_us))
            for hop in reversed(onward):
                stack.append((hop.dst, path + (hop.dst,), taken + (hop,), hop.first_us))
    found.sort(key=lambda c: (-len(c.hops), c.start_us or 0))
    return tuple(found[:limit])


# --- the premises and the cloud -------------------------------------------------------------------

@dataclass(frozen=True)
class Side:
    cite: str
    host: str
    artifact: str
    ts_us: int | None
    summary: str | None
    who: str
    address: str


@dataclass(frozen=True)
class Pivot:
    bridge: str                 # shared_ip | shared_identity | shared_session | cloud_staging_sequence
    value: str
    onprem: Side
    cloud: Side
    delta_s: float | None
    confidence: str             # high | medium | low
    corroborated_identity: bool
    basis: str


def _strong(row: Mapping[str, Any]) -> set[str]:
    """Credentials a record names: access keys and ARNs, anywhere in its text columns."""
    found = set()
    for name in ("actor_account", "target_account", "command_line", "summary"):
        text = str(row.get(name) or "")
        found |= {m.lower() for m in _KEY.findall(text)}
        found |= {m.lower() for m in _ARN.findall(text)}
    for value in (row.get("attrs") or {}).values():
        if isinstance(value, str):
            found |= {m.lower() for m in _KEY.findall(value)} | {m.lower() for m in _ARN.findall(value)}
    return found


def _idents(row: Mapping[str, Any]) -> set[str]:
    out = set()
    for name in ("actor_account", "target_account"):
        full, bare = account_form(row.get(name))
        out |= {v for v in (full, bare) if v}
    return out


def _side(row: Mapping[str, Any]) -> Side:
    who = row.get("actor_account") or row.get("target_account") or ""
    return Side(row["cite"], row.get("host", ""), row.get("artifact", ""), row.get("ts_us"), row.get("summary"),
                str(who), str(row.get("src_ip") or ""))


def hybrid_pivot(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *, window_minutes: int = 30,
                 identity_mappings: Sequence[tuple[str, str]] = (), allowlist: Iterable[str] = (),
                 budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Pivot]:
    """Links between the premises and the cloud audit log. ``identity_mappings`` are (on-premises
    identity, cloud identity) pairs a person approved (case memory); ``allowlist`` the values a person
    marked as normal, which link nothing."""
    window = max(60, int(window_minutes) * 60) * SECOND   # at least a minute
    base = Filter.of(flt).canonical()
    allow = {str(a).strip().lower() for a in allowlist if str(a).strip()}
    pairs = [(str(a).strip().lower(), str(b).strip().lower()) for a, b in identity_mappings if a and b]
    cloud = q.scan(conn, {**base, "artifacts": ["cloudtrail"]}, budget=budget)
    times = [r["ts_us"] for r in cloud.rows if r.get("ts_us") is not None]
    scans = [cloud]
    if not cloud.rows:
        return result((), scans, params_sha256(kind="hybrid_pivot", filter=base, window=window_minutes),
                      [{"code": "no_cloud_audit", "detail": "클라우드 감사 기록이 없다"}])
    span = {"from_us": min(times) - 48 * window, "to_us": max(times) + 48 * window + 1} if times else {}
    near = {k: v for k, v in base.items() if k not in ("from_us", "to_us")}
    onprem_scan = q.scan(conn, {**near, **span}, budget=budget)
    scans.append(onprem_scan)
    onprem = [r for r in onprem_scan.rows if r.get("artifact") != "cloudtrail"]
    ran = set(normalize.default().event_types("execution"))
    by_ip: dict[str, list] = defaultdict(list)
    by_ident: dict[str, list] = defaultdict(list)
    by_session: dict[str, list] = defaultdict(list)
    strong_of: dict[str, set[str]] = {}
    for row in onprem:
        for name in ("src_ip", "dst_ip"):
            ip = ip_of(row.get(name))
            if ip is not None and ip.is_global:
                by_ip[str(ip)].append(row)
        for ident in _idents(row):
            by_ident[ident].append(row)
        if row.get("session_id"):
            by_session[str(row["session_id"]).lower()].append(row)
        strong_of[row["cite"]] = _strong(row)

    pivots: dict[tuple, Pivot] = {}

    def check(onp: Mapping[str, Any], cld: Mapping[str, Any]) -> tuple[bool, str]:
        shared = sorted(_strong(cld) & strong_of.get(onp["cite"], set()))
        if shared:
            return True, f"credential:{shared[0]}"
        session = cld.get("session_id")
        if session and str(session).lower() == str(onp.get("session_id") or "").lower():
            return True, f"session:{session}"
        onp_ids, cld_ids = _idents(onp), _idents(cld)
        for left, right in pairs:
            if left in onp_ids and right in cld_ids:
                return True, f"identity_mapping:{left}={right}"
        same = sorted(onp_ids & cld_ids)
        if same:
            return False, f"homonym_unverified:{same[0]} (동명 계정 · 계정 매핑/세션 미확인)"
        return False, ""

    def add(bridge: str, value: str, onp: Mapping[str, Any], cld: Mapping[str, Any], confidence: str,
            corroborated: bool, basis: str) -> None:
        if value.lower() in allow:
            return
        delta = (abs(cld["ts_us"] - onp["ts_us"]) / SECOND
                 if cld.get("ts_us") is not None and onp.get("ts_us") is not None else None)
        key = (bridge, value.lower(), onp["cite"], cld["cite"])
        if key not in pivots:
            pivots[key] = Pivot(bridge, value, _side(onp), _side(cld), delta, confidence, corroborated, basis)

    def close(onp: Mapping[str, Any], cld: Mapping[str, Any], within: int) -> bool | None:
        if onp.get("ts_us") is None or cld.get("ts_us") is None:
            return None
        return abs(cld["ts_us"] - onp["ts_us"]) <= within

    for cld in cloud.rows:
        ip = ip_of(cld.get("src_ip"))
        if ip is not None:
            for onp in by_ip.get(str(ip), ()):
                near_enough = close(onp, cld, 48 * window)
                if near_enough is False:
                    continue
                corroborated, detail = check(onp, cld)
                tight = close(onp, cld, window)
                if corroborated:
                    confidence = "high" if tight else "medium"
                else:
                    confidence = "medium" if tight else "low"
                add("shared_ip", str(ip), onp, cld, confidence, corroborated,
                    f"shared_ip+{detail}" if detail else "shared_ip_only (신원·세션 미확인 연결 후보)")
        for ident in sorted(_idents(cld) | _strong(cld)):
            for onp in by_ident.get(ident, ()):
                corroborated, detail = check(onp, cld)
                tight = close(onp, cld, window)
                strong = ident.startswith(("akia", "asia", "arn:aws"))
                if corroborated:
                    confidence = "high" if (strong or tight) else "medium"
                else:
                    confidence = "medium" if tight else "low"
                add("shared_identity", ident, onp, cld, confidence, corroborated,
                    f"shared_identity+{detail or 'homonym_unverified (동명 계정 · 매핑/세션 미확인)'}")
        for left, right in pairs:
            if right in _idents(cld):
                for onp in by_ident.get(left, ()):
                    if close(onp, cld, 48 * window) is False:
                        continue
                    add("shared_identity", f"{left}={right}", onp, cld, "high" if close(onp, cld, window) else "medium",
                        True, f"shared_identity+identity_mapping:{left}={right}")
        session = str(cld.get("session_id") or "").lower()
        for onp in by_session.get(session, ()) if session else ():
            add("shared_session", session, onp, cld, "high" if close(onp, cld, window) is not False else "medium",
                True, f"shared_session+session:{session}")
        if cld.get("event_code") in CLOUD_IMPACT and cld.get("ts_us") is not None:
            for onp in onprem:
                # a staging tool that ran: a ShimCache or Amcache entry of rclone.exe is a file that was there,
                # and its time is the file's (docs/design/PHASE_F_PLAN.md F0)
                if onp.get("event_type") not in ran:
                    continue
                staged = (str(onp.get("process_name") or "").lower() in STAGING_PROCESSES
                          or " s3 " in f" {str(onp.get('command_line') or '').lower()} ")
                if staged and onp.get("ts_us") is not None and 0 <= cld["ts_us"] - onp["ts_us"] <= window:
                    add("cloud_staging_sequence", f"{onp.get('process_name') or 'staging'}->{cld['event_code']}",
                        onp, cld, "medium", False, "temporal_staging_sequence")
    order = {"high": 0, "medium": 1, "low": 2}
    items = sorted(pivots.values(), key=lambda p: (order[p.confidence], p.cloud.ts_us or 0, p.bridge))
    notes = []
    if any("homonym_unverified" in p.basis for p in items):
        notes.append({"code": "homonym_unverified",
                      "detail": "같은 이름의 계정만으로는 같은 사람이라고 하지 않았다: 계정 매핑이나 세션, 자격 증명이 필요하다"})
    return result(items, scans, params_sha256(kind="hybrid_pivot", filter=base, window=window_minutes,
                                              mappings=sorted(pairs), allowlist=sorted(allow)), notes)
