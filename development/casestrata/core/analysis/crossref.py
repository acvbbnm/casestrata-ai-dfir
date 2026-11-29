"""One account, host, address, session or file hash across every source of the case (Evidence Atlas ``crossref.py``; the hash since F16: an Amcache SHA-1, a Sysmon or EDR SHA-256, a mail attachment's, a hash list's).

Each hit names the standard field that carries the value, so the link can be checked in both records.
A match is graded, never assumed:

    exact      the same identifier in the same form (an address, ``CORP\\alice``, a host name, a session)
    mapped     another form of the same account, joined by a record that names both for one identity
               (a 4624 whose target is ``CORP\\alice`` with the SID ``S-1-5-21-...``); that record is
               the basis. Well-known SIDs (SYSTEM, LOCAL SERVICE ...) are the same on every machine and
               join nothing
    name_only  only the bare name agrees (``alice``, ``CORP\\alice``, ``alice@corp.com``; ``WS01`` and
               ``ws01.corp.local``). Whether it is the same identity is not shown, and the notes say so
    mention    the value is in the text of a record (the full-text index), not in a field of its kind

Nothing here says two records are one act: it lists shared references.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from casestrata.core.analysis import account_form, host_form, ip_of, result
from casestrata.core.errors import CaseStrataError
from casestrata.core.query import AnalysisResult, Filter, Reader, params_sha256
from casestrata.core.query import search as text_search
from casestrata.core.store import query as q

KEY_TYPES = ("account", "host", "ip", "session", "hash")
HASH_ATTRS = ("sha1", "md5")   # the hashes kept as attributes; SHA-256 is the file_hash column


def _types(*classes: str) -> tuple[str, ...]:
    from casestrata.core import normalize

    return normalize.default().event_types(*classes)
ORDER = {"exact": 0, "mapped": 1, "mention": 2, "name_only": 3}
ACCOUNT_FIELDS = ("actor_account", "target_account")
ACCOUNT_SID = re.compile(r"^S-1-(?:5-21|12-1)-\d+(?:-\d+)+$", re.I)
SID_OF = {"actor_account": "actor_sid", "target_account": "target_sid"}
HOST_SCOPED_SESSIONS = {"evtx"}   # a Windows logon ID is numbered per machine


@dataclass
class Hit:
    cite: str
    stream: str
    origin: str
    host: str
    artifact: str
    channel: str
    ts_us: int | None
    strength: str
    fields: list[dict[str, Any]] = field(default_factory=list)   # {field, value, strength[, mapping_record]}


def _grade(key_type: str, query: Mapping[str, str], value: Any) -> str | None:
    if value in (None, ""):
        return None
    if key_type == "account":
        full, bare = account_form(value)
        if not full:
            return None
        if full == query["full"]:
            return "exact"
        if bare and bare == query["bare"]:
            return "name_only"
        return None
    if key_type == "host":
        text = str(value).strip().lower()
        if text == query["full"]:
            return "exact"
        return "name_only" if host_form(text) == query["bare"] else None
    if key_type == "ip":
        ip = ip_of(value)
        return "exact" if ip is not None and str(ip) == query["full"] else None
    return "exact" if str(value).strip().lower() == query["full"] else None


def _query(key_type: str, value: Any) -> dict[str, str]:
    if key_type == "account":
        full, bare = account_form(value)
    elif key_type == "host":
        full, bare = str(value or "").strip().lower(), host_form(value)
    elif key_type == "ip":
        ip = ip_of(value)
        if ip is None:
            raise CaseStrataError("E_INVALID_PARAMS", "주소가 아닙니다", {"value": str(value)[:80]})
        full = bare = str(ip)
    else:
        full = bare = str(value or "").strip().lower()
    if not full:
        raise CaseStrataError("E_INVALID_PARAMS", "찾을 것이 없습니다", {"key_type": key_type})
    return {"full": full, "bare": bare}


def cross_reference(conn: Reader, key_type: str, value: Any, flt: Filter | Mapping[str, Any] | None = None, *,
                    budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Hit]:
    if key_type not in KEY_TYPES:
        raise CaseStrataError("E_INVALID_PARAMS", f"key_type은 {', '.join(KEY_TYPES)} 가운데 하나입니다")
    query = _query(key_type, value)
    base = Filter.of(flt).canonical()
    scans, notes = [], []
    rows: dict[str, Mapping[str, Any]] = {}
    mapping_record: dict[str, str] = {}    # account full form -> the record that maps it to the queried one

    def take(found: q.Scanned) -> None:
        scans.append(found)
        for row in found.rows:
            rows.setdefault(row["cite"], row)

    if key_type == "account":
        forms = {query["full"], query["bare"], value if isinstance(value, str) else query["full"]}
        take(q.scan(conn, {**base, "accounts": sorted(f for f in forms if f)}, budget=budget))
        # every record of the bare name in any form: the scan of the auth lane, in Python
        take(q.scan(conn, {**base, "lanes": ["auth"]}, budget=budget))
        # the account records of other lanes too: SAM users, passwd and group lines, cloud identities (F16)
        take(q.scan(conn, {**base, "event_types": list(_types("account"))}, budget=budget))
        sids = set()
        for row in list(rows.values()):
            for name in ACCOUNT_FIELDS:
                sid = str((row.get("attrs") or {}).get(SID_OF[name]) or "")
                if account_form(row.get(name))[0] == query["full"] and ACCOUNT_SID.match(sid):
                    sids.add(sid.upper())
                    mapping_record.setdefault(f"sid:{sid.upper()}", row["cite"])
        for sid in sorted(sids):
            for attr in SID_OF.values():
                take(q.scan(conn, {**base, "attrs": {attr: sid}}, budget=budget))
        for row in rows.values():
            for name in ACCOUNT_FIELDS:
                sid = str((row.get("attrs") or {}).get(SID_OF[name]) or "").upper()
                full = account_form(row.get(name))[0]
                if sid in sids and full and full != query["full"]:
                    mapping_record.setdefault(full, mapping_record[f"sid:{sid}"])
    elif key_type == "host":
        take(q.scan(conn, {**base, "hosts": sorted({query["full"], query["bare"]})}, budget=budget))
        take(q.scan(conn, {**base, "event_codes": ["4648"]}, budget=budget))  # names a target machine
        # records that name a machine as what they are about (F16): the host's own name (ComputerName,
        # /etc/hostname, a collector's client info), and where a client went (RDP servers, known_hosts)
        take(q.scan(conn, {**base, "event_types": ["host_identity", "collector_host", "rdp_client_connect",
                                                   "ssh_known_host"]}, budget=budget))
    elif key_type == "ip":
        take(q.scan(conn, {**base, "ips": [query["full"]]}, budget=budget))
    elif key_type == "hash":
        take(q.scan(conn, {**base, "hashes": [query["full"]]}, budget=budget))
        for attr in HASH_ATTRS:
            take(q.scan(conn, {**base, "attrs": {attr: query["full"]}}, budget=budget))
    else:
        take(q.scan(conn, {**base, "sessions": sorted({query["full"], str(value).strip()})}, budget=budget))

    hits: list[Hit] = []
    for row in rows.values():
        matched = []
        if key_type == "account":
            candidates = [(name, row.get(name)) for name in ACCOUNT_FIELDS]
        elif key_type == "host":
            candidates = [("host", row.get("host")), ("domain", row.get("domain")),
                          ("workstation", (row.get("attrs") or {}).get("workstation"))]
        elif key_type == "ip":
            candidates = [("src_ip", row.get("src_ip")), ("dst_ip", row.get("dst_ip"))]
        elif key_type == "hash":
            candidates = [("file_hash", row.get("file_hash"))] + [(a, (row.get("attrs") or {}).get(a)) for a in HASH_ATTRS]
        else:
            candidates = [("session_id", row.get("session_id"))]
        for name, field_value in candidates:
            strength = _grade(key_type, query, field_value)
            entry = {"field": name, "value": str(field_value)[:300]}
            if key_type == "account" and strength in (None, "name_only"):
                full = account_form(field_value)[0]
                if full in mapping_record:
                    strength, entry["mapping_record"] = "mapped", mapping_record[full]
            if strength:
                entry["strength"] = strength
                matched.append(entry)
        if matched:
            hits.append(Hit(row["cite"], row["stream"], row["origin"], row["host"], row["artifact"], row["channel"],
                            row.get("ts_us"), min((m["strength"] for m in matched), key=ORDER.get), matched))

    # the value in free text (a syslog message, a command line)
    mentioned = set()
    try:
        page = text_search.search(conn, query["full"], "phrase" if " " in query["full"] else "word", base,
                                  limit=200, budget=min(budget, 2.0))
    except CaseStrataError as exc:  # a value the index cannot take (punctuation only) mentions nothing
        if exc.code != "E_INVALID_PARAMS":
            raise
        page = None
    if page is not None:
        if page.has_more or not page.scan_complete:
            notes.append({"code": "mentions_cut", "detail": "본문 언급은 앞의 200건만 보았다", "total": page.total,
                          "total_kind": page.total_kind})
        known = {h.cite for h in hits}
        for row in page.rows:
            if row["cite"] not in known:
                mentioned.add(row["cite"])
                hits.append(Hit(row["cite"], row["stream"], row["origin"], row["host"], row["artifact"],
                                row["channel"], row.get("ts_us"), "mention", [{"field": "text", "strength": "mention"}]))

    if mentioned:   # found by the text index, not by the scan its report counts
        notes.append({"code": "text_mentions", "records": len(mentioned),
                      "detail": "본문 언급은 색인 검색으로 찾았다: scan의 건수에 들지 않는다"})
    name_only = [h for h in hits if h.strength == "name_only"]
    if key_type == "account" and name_only:
        forms = sorted({account_form(f["value"])[0] for h in name_only for f in h.fields if f["strength"] == "name_only"})
        notes.append({"code": "account_mapping_missing", "records": len(name_only), "forms": forms[:6],
                      "detail": "이름만 같은 계정 표기: 같은 계정이라는 근거 기록이 사건에 없다"})
    if key_type == "host" and name_only:
        notes.append({"code": "host_name_ambiguous", "records": len(name_only),
                      "detail": "짧은 이름과 FQDN만 같다: 같은 장비라는 근거 기록이 없다"})
    if key_type == "session":
        streams = {h.stream for h in hits}
        if len(streams) <= 1:
            notes.append({"code": "session_not_recorded",
                          "detail": "이 세션 ID를 기록한 출처가 하나뿐이거나 없다: 다른 출처와 잇는 기록이 없다"})
        scoped = sorted({h.host or "(호스트 미상)" for h in hits if h.artifact in HOST_SCOPED_SESSIONS})
        if len(scoped) > 1:
            notes.append({"code": "session_scope_ambiguous", "hosts": scoped[:6],
                          "detail": "로그온 ID는 장비마다 따로 매겨진다: 여러 장비의 같은 값은 같은 세션의 근거가 아니다"})
    derived = sum(1 for h in hits if h.origin != "original")
    if derived:
        notes.append({"code": "derived_hits", "records": derived,
                      "detail": "내보내기·도구 산출물의 적중은 원본과 별개의 근거가 아니다"})
    hits.sort(key=lambda h: (h.ts_us is None, h.ts_us or 0, h.cite))
    return result(hits, scans, params_sha256(kind="cross_reference", key_type=key_type, value=query, filter=base),
                  notes)


def by_stream(hits: list[Hit]) -> list[dict[str, Any]]:
    """Hits per source stream (two machines' auth.log are two sources)."""
    grouped: dict[str, dict[str, Any]] = {}
    for hit in hits:
        entry = grouped.setdefault(hit.stream, {"stream": hit.stream, "origin": hit.origin, "artifact": hit.artifact,
                                                "host": hit.host, "records": 0, "strengths": {}})
        entry["records"] += 1
        entry["strengths"][hit.strength] = entry["strengths"].get(hit.strength, 0) + 1
    return sorted(grouped.values(), key=lambda e: -e["records"])
