"""Movement between machines, and between the premises and the cloud (Evidence Atlas ``lateral.py`` on the query layer).

``lateral_movement`` lists hops: a remote logon on a machine (a Windows logon of the network or remote
interactive type, an SSH login, a login the Linux audit log or wtmp records from another address), a
logon with explicit credentials towards another machine (4648), a share reached from another address (5140, 5145), the traces a client
leaves on the machine it ran on (the RDP client's servers and its 1024 events, the hosts of an
account's known_hosts; F16), and flows to the ports of remote administration seen by a network sensor. The source of a hop is the
machine the record names (the workstation name), else the machine an address belongs to when one
machine alone is seen using it, else the address itself. ``chains`` puts hops end to end in time.

``hybrid_pivot`` lists links between on-premises records and cloud audit records: the same address,
the same identity, the same session, or staging on a machine followed by a high-impact cloud action.
A link is ``high`` only when it is shown to be the same actor: a credential both sides name (an access
key, an ARN), a session both carry, or an identity mapping a person approved. The same plain account
name on both sides is a homonym until then: ``alex`` on the VPN and ``alex`` in IAM may be two people
(FR-03). Such a link stays ``medium`` or ``low`` and says ``homonym_unverified``. A link is listed once
for a machine and a cloud actor and counts its pairs of records; a case with nothing of the premises is
answered from the ledger of units (``no_onprem_evidence``), with no row read (patch 3-1).
"""
from __future__ import annotations

import re
import time
from bisect import bisect_left, bisect_right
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
# The login ledgers an operating system keeps of itself: a record a login, with where it came from.
# A product's own sign-in (a firewall's administrator, a database login), an EDR's logon without its
# type and what a tool printed of wtmp (UAC's ``last``: the same logins again) are not counted as
# movement to a machine.
OS_LOGINS = frozenset({"utmp", "auditd"})
SSH_LOGS = frozenset({"journald", "macos_unified_log", "syslog"})   # the artifacts whose mappings write ``ssh_accepted``
_MACHINE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?")   # a host name or an address, nothing else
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


def cloud_artifacts() -> frozenset[str]:
    """The artifacts that are a cloud's own audit records, whichever cloud (CloudTrail, the Azure
    activity log, Entra, M365, GCP, Google Workspace ...): the normalizer's, not a list kept here."""
    return frozenset(normalize.default().artifacts_of_lane("cloud"))


def _addresses(owners: Iterable[Any]) -> tuple[dict[str, str], set[str]]:
    """address -> the one machine seen using it as its own, and the addresses more than one machine
    used. Only a connection the machine itself started says that: a record that says so itself
    (``initiated`` true, as a Sysmon 3 does), whatever log it is in. Of a connection it accepted the
    source is the other side, and a network sensor's records, which say nothing of who started, name
    the sensor, not an endpoint. ``owners``: the (address, machine) pairs of those records, which the
    query layer counts (``address_owners``)."""
    seen: dict[str, set[str]] = defaultdict(set)
    for owner in owners:
        if owner.address and owner.host and is_remote(owner.address):
            seen[str(ip_of(owner.address))].add(owner.host)
    return ({ip: next(iter(hosts)) for ip, hosts in seen.items() if len(hosts) == 1},
            {ip for ip, hosts in seen.items() if len(hosts) > 1})


def _in_order(*scans: Any) -> list[Mapping[str, Any]]:
    """The rows of several scans as one listing: each row once, in time order, those without a time last."""
    rows = {row["cite"]: row for scan in scans for row in scan.rows}
    return sorted(rows.values(), key=lambda row: (row.get("ts_us") is None, row.get("ts_us") or 0, row["cite"]))


def lateral_movement(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *,
                     budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Hop]:
    """The hops between machines within ``flt`` (its time window and hosts narrow every source).

    The database leaves out what cannot be a hop (patch 4): of the Windows logons only those that came
    over the network or by RDP are read (a server's service logons are most of its log), of the
    connections only those to a port of remote administration. Which machine an address is the own one
    of is counted there as well, over every connection a machine started, not over the rows a scan
    handed out. All of it shares one time budget: each reading has what is left of it."""
    base = Filter.of(flt).canonical()
    deadline = time.monotonic() + budget

    def scan(types: Sequence[str], outcomes: Sequence[str] = (), **only: Sequence[Any]) -> Any:
        """The rows of these event types, of ``only`` where given: within what the caller's own filter
        allows of that field, and nothing read when the two have nothing in common."""
        narrowed: dict[str, Any] = {**base, "event_types": list(types)}
        if outcomes:
            narrowed["outcomes"] = list(outcomes)
        for name, values in only.items():
            asked = base.get(name)
            narrowed[name] = [v for v in values if asked is None or v in asked]
            if not narrowed[name]:
                return q.measured(conn, {**base, "event_types": list(types)})
        return q.scan(conn, narrowed, budget=max(0.0, deadline - time.monotonic()))
    # Every logon that succeeded, whatever wrote it: a Windows log old or new, sshd, the Linux audit
    # log, wtmp. What kind of logon it is is told by the record below. The failed ones are left out
    # by the query, not after it: a brute force is hundreds of thousands of them, and they would use
    # the rows this scan may read before the one logon that got in is reached.
    remote = scan(["logon"], ["success"], logon_types=sorted(REMOTE_LOGON_TYPES))
    # With the logs that write the code named: an event code alone has no index (``ev_code`` begins with
    # the artifact), and every row of the case was walked in time order for these.
    sshd = scan(["logon"], ["success"], artifacts=sorted(SSH_LOGS), event_codes=["ssh_accepted"])
    logins = scan(["logon"], ["success"], artifacts=sorted(OS_LOGINS))
    explicit = scan(["explicit_credentials"])
    flows = scan(["network_connect"], dst_ports=sorted(ADMIN_PORTS))
    clients = scan(["rdp_client_connect", "ssh_known_host"])
    # 5140 and 5145 are written by the machine that gave the share. The same type from a client's
    # registry (a mapped drive) or a network sensor is on another machine than the one reached.
    shares = scan(["share_accessed"], artifacts=["evtx"])
    owners = q.address_owners(conn, {**base, "event_types": ["network_connect"]}, same_host=host_form,
                              budget=max(0.0, deadline - time.monotonic()))
    own, shared = _addresses(owners.items)
    hops: dict[tuple, Hop] = {}
    notes: list[dict[str, Any]] = []
    if not owners.scan.complete:
        notes.append({"code": "address_owners_unknown", "stopped_by": owners.scan.stopped_by,
                      "detail": "주소를 쓴 장비를 시간 안에 세지 못했다: 출발지는 주소로 남겼다"})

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

    authenticated = []   # auditd USER_AUTH from another address: counted where no login says the same
    for row in _in_order(remote, sshd, logins):
        src_ip, workstation = row.get("src_ip"), row.get("attrs", {}).get("workstation")
        account = account_form(row.get("target_account"))[0]
        if row.get("logon_type") is not None:    # Windows says how the logon came: only these two are remote
            method = REMOTE_LOGON_TYPES.get(row.get("logon_type"))
            if method and (is_remote(src_ip) or workstation):
                add(method, source(src_ip, workstation), host_form(row["host"]), "host", account, row)
        elif row.get("event_code") == "ssh_accepted":
            if is_remote(src_ip):
                add("ssh", source(src_ip), host_form(row["host"]), "host", account, row)
        elif row.get("artifact") in OS_LOGINS:
            # the place a login came from, when the record names a machine: wtmp keeps ``:0``,
            # ``tmux(3012).%0`` and ``:pts/0:S.0`` there for a session of the machine itself
            named = workstation if isinstance(workstation, str) and _MACHINE.fullmatch(workstation) else None
            if not (is_remote(src_ip) or named):
                continue
            if row.get("event_code") == "USER_AUTH":
                authenticated.append((row, src_ip, named, account))
            else:
                add("remote_login", source(src_ip, named), host_form(row["host"]), "host", account, row)
    # auditd writes the authentication (USER_AUTH) and then the login (USER_LOGIN) of one SSH session:
    # the login counts. A session without a terminal may leave the authentication alone, and then it does.
    logged = {key for key in hops if key[0] == "remote_login"}
    for row, src_ip, named, account in authenticated:
        src = source(src_ip, named)
        if ("remote_login", src[0], host_form(row["host"]), account) not in logged:
            add("remote_login", src, host_form(row["host"]), "host", account, row)
    for row in explicit.rows:
        target = host_form(row.get("domain")) or (str(ip_of(row.get("dst_ip"))) if is_remote(row.get("dst_ip")) else "")
        if target:
            kind = "ip" if ip_of(target) else "host"
            if kind == "ip" and target in own:
                target, kind = own[target], "host"
            add("explicit_credentials", (host_form(row["host"]), "host", "record_host"), target, kind,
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
    return result(items, [remote, sshd, logins, explicit, flows, clients, shares, owners],
                  params_sha256(kind="lateral_movement", filter=base),
                  notes)


@dataclass(frozen=True)
class Chain:
    hosts: tuple[str, ...]
    hops: tuple[Hop, ...]
    start_us: int | None


@dataclass(frozen=True)
class Chains:
    items: tuple[Chain, ...]
    truncated: bool             # there were more than ``limit``: these are the first found, the longest first
    limit: int


def chains(hops: Sequence[Hop], limit: int = 20) -> tuple[Chain, ...]:
    """The chains of ``chains_within``, without the word on whether they are all of them."""
    return chains_within(hops, limit).items


def chains_within(hops: Sequence[Hop], limit: int = 20) -> Chains:
    """Hops end to end: each next hop leaves the machine the previous one reached, no earlier than
    it arrived. Starting points are the sources nothing reached before they moved on (a patient
    zero candidate, not a finding). No more than ``limit`` are kept, and ``truncated`` says when
    there were more: a list cut without a word reads as the whole of it."""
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
        while stack and len(found) <= limit:     # one past the limit: enough to know there are more
            node, path, taken, since = stack.pop()
            onward = [h for h in out_of.get(node, ()) if h.first_us >= since and h.dst not in path]
            if not onward and taken:
                found.append(Chain(path, taken, taken[0].first_us))
            for hop in reversed(onward):
                stack.append((hop.dst, path + (hop.dst,), taken + (hop,), hop.first_us))
    truncated = len(found) > limit
    found = found[:limit]
    found.sort(key=lambda c: (-len(c.hops), c.start_us or 0))
    return Chains(tuple(found), truncated, limit)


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
    count: int = 1              # the pairs of records this line stands for: ``onprem`` and ``cloud`` are the best of them


NEAREST = 8                 # the records of a key on a machine a cloud record is weighed against: the nearest in time
FAR = 48                    # windows: how far apart two records that share an address, a name or a session may be
PAIRING_STEP = 64           # cloud records between two looks at the clock
_ORDER = {"high": 0, "medium": 1, "low": 2}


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


class _Record:
    """A record and what the pairing asks of it, read from the row once."""
    __slots__ = ("row", "ts", "machine", "who", "strong", "idents", "session")

    def __init__(self, row: Mapping[str, Any]) -> None:
        self.row = row
        self.ts: int | None = row.get("ts_us")
        self.machine = host_form(row.get("host"))
        self.who = str(row.get("actor_account") or row.get("target_account") or "")
        self.strong = _strong(row)
        self.idents = _idents(row)
        self.session = str(row.get("session_id") or "").lower()


class _Bucket:
    """The records of one key on one machine: those with a UTC time in its order, and those without."""
    __slots__ = ("times", "timed", "untimed")

    def __init__(self) -> None:
        self.times: list[int] = []
        self.timed: list[_Record] = []
        self.untimed: list[_Record] = []

    def add(self, record: _Record) -> None:
        if record.ts is None:
            self.untimed.append(record)
        else:                                       # records come in time order
            self.times.append(record.ts)
            self.timed.append(record)

    def near(self, at: int | None, low: int | None, high: int | None, keep: int,
             untimed: bool = True) -> tuple[int, list[_Record]]:
        """How many records are within ``low`` and ``high`` (no bound when None), and the ``keep`` of them
        nearest to ``at``. A record without a time is not known to be far: it counts (unless ``untimed`` is
        false), and so does every record when ``at`` itself is not known."""
        loose = self.untimed if untimed else []
        if at is None:
            return len(self.timed) + len(loose), self.timed[:keep] + loose[:keep]
        first = 0 if low is None else bisect_left(self.times, low)
        end = len(self.times) if high is None else bisect_right(self.times, high)
        picked: list[_Record] = []
        after = min(max(bisect_left(self.times, at), first), end)
        before = after - 1
        while len(picked) < keep and (before >= first or after < end):
            if before < first or (after < end and self.times[after] - at <= at - self.times[before]):
                picked.append(self.timed[after])
                after += 1
            else:
                picked.append(self.timed[before])
                before -= 1
        return max(0, end - first) + len(loose), picked + loose[:keep]


def _put(index: dict[str, dict[str, _Bucket]], key: str, record: _Record) -> None:
    machines = index.get(key)
    if machines is None:
        machines = index[key] = {}
    bucket = machines.get(record.machine)
    if bucket is None:
        bucket = machines[record.machine] = _Bucket()
    bucket.add(record)


class _Line:
    """A link as it is listed: a bridge and its value between one machine and one cloud actor."""
    __slots__ = ("bridge", "value", "count", "rank", "onprem", "cloud", "delta", "confidence", "corroborated", "basis")

    def __init__(self, bridge: str, value: str) -> None:
        self.bridge, self.value, self.count = bridge, value, 0
        self.rank: tuple | None = None
        self.onprem: Any = None
        self.cloud: Any = None
        self.delta: float | None = None
        self.confidence, self.corroborated, self.basis = "low", False, ""


def hybrid_pivot(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *, window_minutes: int = 30,
                 identity_mappings: Sequence[tuple[str, str]] = (), allowlist: Iterable[str] = (),
                 budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Pivot]:
    """Links between the premises and the cloud audit log. ``identity_mappings`` are (on-premises
    identity, cloud identity) pairs a person approved (case memory); ``allowlist`` the values a person
    marked as normal, which link nothing.

    A link is one line for a bridge, its value, a machine and a cloud actor, and counts the pairs of
    records it stands for (``Pivot.count``): an address or an account both sides share made a line for
    every pair. Each cloud record is weighed against the ``NEAREST`` records of a key on a machine, and the
    pair that says most (the highest confidence, then the nearest in time) is the one shown. Two records
    link through an address, a name or a session when they are within ``FAR`` windows of each other;
    through a credential whenever. ``budget`` is the time of the two scans together; the pairing stops at
    it too (it has a quarter of it at least), and the result then says it is not complete."""
    window = max(60, int(window_minutes) * 60) * SECOND   # at least a minute
    base = Filter.of(flt).canonical()
    allow = {str(a).strip().lower() for a in allowlist if str(a).strip()}
    pairs = [(str(a).strip().lower(), str(b).strip().lower()) for a, b in identity_mappings if a and b]
    cloud_side = cloud_artifacts()
    params = params_sha256(kind="hybrid_pivot", filter=base, window=window_minutes, mappings=sorted(pairs),
                           allowlist=sorted(allow))
    deadline = time.monotonic() + budget             # of both scans together: the second has what the first left

    def left() -> float:
        return max(0.0, deadline - time.monotonic())

    # A case of cloud audit records alone has nothing to link them to. The ledger of units says so: as it
    # was, "everything else" was scanned, every row of it was the cloud's again and was thrown away here.
    held_info = q.artifacts_held(conn)
    held = held_info.artifacts
    if held and not held - cloud_side:
        return result((), [q.measured(conn, base)], params,
                      [{"code": "no_onprem_evidence", "detail": "온프레미스 기록이 없다: 이 사건의 증거는 클라우드 감사 기록뿐이다"}])
    # When a mostly-cloud case only carries a handful of non-cloud rows (e.g. SHA256SUMS.txt beside a
    # CloudTrail archive), check whether any non-cloud row actually holds a linkable signal before
    # spending seconds scanning hundreds of thousands of cloud rows.
    named = set(base.get("artifacts") or ())
    pre_wanted = sorted((named or held) - cloud_side) if (named or held) else []
    onprem_est = sum(held_info.counts.get(a, 0) for a in pre_wanted)
    cloud_est = sum(held_info.counts.get(a, 0) for a in (held & cloud_side))
    if pre_wanted and cloud_est and 0 < onprem_est < cloud_est and onprem_est <= 10_000:
        if not q.has_linkable_events(conn, pre_wanted):
            return result((), [q.measured(conn, base)], params,
                          [{"code": "no_onprem_evidence",
                            "detail": "온프레미스 기록에 클라우드와 연결할 주소·계정·세션·반출 흔적이 없다"}])

    # Every cloud's audit records, whatever artifacts the filter names: those narrow the premises'
    # side. (Left to the filter, one that names only a VPN log would be told there is no cloud audit.)
    cloud = q.scan(conn, {**base, "artifacts": sorted(cloud_side)}, budget=left())
    scans = [cloud]
    if not cloud.rows:
        return result((), scans, params, [{"code": "no_cloud_audit", "detail": "클라우드 감사 기록이 없다"}])
    clouds = [_Record(row) for row in cloud.rows]
    times = [c.ts for c in clouds if c.ts is not None]
    span = {"from_us": min(times) - FAR * window, "to_us": max(times) + FAR * window + 1} if times else {}
    near = {k: v for k, v in base.items() if k not in ("from_us", "to_us", "artifacts")}
    # The premises' side is asked of the database without the cloud's artifacts: those the filter names, or
    # all the case holds. Should the ledger not name what was just read of the cloud, it is not gone by:
    # everything is read and the cloud's rows are left out here, as before.
    trusted = {str(c.row.get("artifact") or "") for c in clouds} <= held
    wanted = sorted((named or held) - cloud_side) if named or trusted else None
    onprem: list[_Record] = []
    if wanted is None or wanted:
        onprem_scan = q.scan(conn, {**near, **span, **({"artifacts": wanted} if wanted else {})}, budget=left())
        scans.append(onprem_scan)
        onprem = [_Record(row) for row in onprem_scan.rows if row.get("artifact") not in cloud_side]
    onprem.sort(key=lambda r: (r.ts is None, r.ts or 0))

    # The records of the premises by what a cloud record is looked up with, each by machine in time order.
    ran = set(normalize.default().event_types("execution"))
    by_ip: dict[str, dict[str, _Bucket]] = {}
    by_ident: dict[str, dict[str, _Bucket]] = {}
    by_session: dict[str, dict[str, _Bucket]] = {}
    staging: dict[str, dict[str, _Bucket]] = {}
    for onp in onprem:
        row = onp.row
        for address in {str(ip) for ip in (ip_of(row.get("src_ip")), ip_of(row.get("dst_ip")))
                        if ip is not None and ip.is_global}:
            _put(by_ip, address, onp)
        # by its accounts, and by the credentials it names: a cloud record is looked up by both (an access
        # key typed on a workstation is in a command line, not in an account column)
        for ident in onp.idents | onp.strong:
            _put(by_ident, ident, onp)
        if onp.session:
            _put(by_session, onp.session, onp)
        # a staging tool that ran: a ShimCache or Amcache entry of rclone.exe is a file that was there,
        # and its time is the file's (docs/design/PHASE_F_PLAN.md F0)
        if onp.ts is not None and row.get("event_type") in ran:
            process = str(row.get("process_name") or "")
            if process.lower() in STAGING_PROCESSES or " s3 " in f" {str(row.get('command_line') or '').lower()} ":
                _put(staging, process or "staging", onp)

    def check(onp: _Record, cld: _Record) -> tuple[bool, str]:
        shared = sorted(cld.strong & onp.strong)
        if shared:
            return True, f"credential:{shared[0]}"
        if cld.session and cld.session == onp.session:
            return True, f"session:{cld.row.get('session_id')}"
        for left_id, right_id in pairs:
            if left_id in onp.idents and right_id in cld.idents:
                return True, f"identity_mapping:{left_id}={right_id}"
        same = sorted(onp.idents & cld.idents)
        if same:
            return False, f"homonym_unverified:{same[0]} (동명 계정 · 계정 매핑/세션 미확인)"
        return False, ""

    def close(onp: _Record, cld: _Record, within: int) -> bool | None:
        if onp.ts is None or cld.ts is None:
            return None
        return abs(cld.ts - onp.ts) <= within

    def by_address(onp: _Record, cld: _Record) -> tuple[str, bool, str]:
        corroborated, detail = check(onp, cld)
        tight = close(onp, cld, window)
        if corroborated:
            confidence = "high" if tight else "medium"
        else:
            confidence = "medium" if tight else "low"
        return confidence, corroborated, f"shared_ip+{detail}" if detail else "shared_ip_only (신원·세션 미확인 연결 후보)"

    def by_name(onp: _Record, cld: _Record, strong: bool) -> tuple[str, bool, str]:
        corroborated, detail = check(onp, cld)
        tight = close(onp, cld, window)
        if corroborated:
            confidence = "high" if (strong or tight) else "medium"
        else:
            confidence = "medium" if tight else "low"
        return (confidence, corroborated,
                f"shared_identity+{detail or 'homonym_unverified (동명 계정 · 매핑/세션 미확인)'}")

    lines: dict[tuple, _Line] = {}

    def weigh(bridge: str, value: str, cld: _Record, buckets: Mapping[str, _Bucket] | None, low: int | None,
              high: int | None, judge: Any, keep: int = NEAREST, untimed: bool = True) -> None:
        """One cloud record against the records of one key, machine by machine: those within ``low`` and
        ``high`` are counted, the nearest ``keep`` of them judged, and the best pair stands for the line."""
        if not buckets or value.lower() in allow:
            return
        for machine, bucket in buckets.items():
            count, picked = bucket.near(cld.ts, low, high, keep, untimed)
            if not count:
                continue
            key = (bridge, value.lower(), machine, cld.who.lower())
            line = lines.get(key)
            if line is None:
                line = lines[key] = _Line(bridge, value)
            line.count += count
            for onp in picked:
                confidence, corroborated, basis = judge(onp, cld)
                delta = abs(cld.ts - onp.ts) / SECOND if cld.ts is not None and onp.ts is not None else None
                rank = (_ORDER[confidence], delta is None, delta or 0.0)
                if line.rank is None or rank < line.rank:
                    line.rank, line.onprem, line.cloud = rank, onp, cld
                    line.delta, line.confidence, line.corroborated, line.basis = delta, confidence, corroborated, basis

    # The pairing has the time the scans left, and a quarter of the budget when they left less: what was
    # read is put together. Past that it stops, and the result says it is not all of it.
    until = max(deadline, time.monotonic() + budget / 4)
    stopped = None
    for n, cld in enumerate(clouds):
        if n % PAIRING_STEP == 0 and time.monotonic() > until:
            stopped = "time_budget"
            break
        at = cld.ts
        low, high = (at - FAR * window, at + FAR * window) if at is not None else (None, None)
        ip = ip_of(cld.row.get("src_ip"))
        if ip is not None:
            weigh("shared_ip", str(ip), cld, by_ip.get(str(ip)), low, high, by_address)
        for ident in sorted(cld.idents | cld.strong):
            # a credential (an access key, an ARN) is the same one whenever it is used: two records that
            # share only a name are a link when they are near, like two that share an address
            strong = ident.startswith(("akia", "asia", "arn:aws"))
            weigh("shared_identity", ident, cld, by_ident.get(ident), None if strong else low, None if strong else high,
                  lambda onp, cld, strong=strong: by_name(onp, cld, strong))
        for left_id, right_id in pairs:
            if right_id in cld.idents:
                weigh("shared_identity", f"{left_id}={right_id}", cld, by_ident.get(left_id), low, high,
                      lambda onp, cld: ("high" if close(onp, cld, window) else "medium", True,
                                        f"shared_identity+identity_mapping:{left_id}={right_id}"))
        if cld.session:
            # close only when both times are known and within the window: a record without a UTC time
            # (``close`` is None) is not known to be near, and what is not known is not ``high``
            weigh("shared_session", cld.session, cld, by_session.get(cld.session), low, high,
                  lambda onp, cld: ("high" if close(onp, cld, window) is True else "medium", True,
                                    f"shared_session+session:{cld.session}"))
        code = cld.row.get("event_code")
        if code in CLOUD_IMPACT and at is not None:
            # the staging tools that ran within the window before this action: looked up in their time
            # order (as it was, every record of the premises was walked for every such cloud record)
            for label, buckets in staging.items():
                weigh("cloud_staging_sequence", f"{label}->{code}", cld, buckets, at - window, at,
                      lambda onp, cld: ("medium", False, "temporal_staging_sequence"), keep=1, untimed=False)
    items = sorted((Pivot(line.bridge, line.value, _side(line.onprem.row), _side(line.cloud.row), line.delta,
                          line.confidence, line.corroborated, line.basis, line.count) for line in lines.values()),
                   key=lambda p: (_ORDER[p.confidence], p.cloud.ts_us or 0, p.bridge, p.value, p.onprem.host))
    notes = []
    if any("homonym_unverified" in p.basis for p in items):
        notes.append({"code": "homonym_unverified",
                      "detail": "같은 이름의 계정만으로는 같은 사람이라고 하지 않았다: 계정 매핑이나 세션, 자격 증명이 필요하다"})
    return result(items, scans, params, notes, stopped=stopped)
