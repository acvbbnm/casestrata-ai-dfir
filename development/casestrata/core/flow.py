"""The attack flow screen: what the attackers did, apart from how the AI found it (docs/design/
PRODUCT_FLOW_AND_UI.md, redesign of 2026-11-29).

The investigation map shows the AI's way through the case. This screen shows only its result, the kill
chain steps (``chain_steps``), three ways:

- tracks: each attacker's steps in time order, with host, time, the behaviour summary and the cited
  record. Steps of no attacker make a track of their own.
- zones and moves: where the steps happened (a host, the cloud, the network), and each change of place
  between two steps of a track, as one arrow.
- matrix: the steps by MITRE ATT&CK tactic, and in each tactic by technique ID.

A step is ``adopted`` when a person wrote it, or adopted it or its chain on evidence that has not changed
since (the board's rule), ``ai`` otherwise: the screen draws both, the AI's lighter. Times and hosts are those of the cited records (the map's), never the step's own words.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from casestrata.core import map as map_mod
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query

# The enterprise tactics the map knows (map.STAGES), with their ATT&CK IDs and Korean names.
TACTICS = {
    "reconnaissance": ("TA0043", "정찰"), "initial_access": ("TA0001", "최초 침투"), "execution": ("TA0002", "실행"),
    "persistence": ("TA0003", "지속"), "privilege_escalation": ("TA0004", "권한 상승"),
    "defense_evasion": ("TA0005", "방어 회피"), "credential_access": ("TA0006", "자격 증명 접근"),
    "discovery": ("TA0007", "내부 탐색"), "lateral_movement": ("TA0008", "횡이동"), "collection": ("TA0009", "수집"),
    "command_and_control": ("TA0011", "명령 제어"), "exfiltration": ("TA0010", "유출"), "impact": ("TA0040", "영향"),
}
CLOUD = {"cloudtrail", "azure", "m365", "gcp", "okta"}
NETWORK = {"pcap", "zeek", "suricata", "firewall", "vpn", "proxy", "waf"}


def _place(evidence: Any, cite: str, host: str | None) -> tuple[str, str, str]:
    """(zone key, zone kind, label) of where a cited record happened."""
    artifact = None
    if cite.startswith("ev:"):
        try:
            row = store_query.get_event(evidence, cite)
        except CaseStrataError:   # a cite that no longer reads is placed by its host alone
            row = None
        artifact = (row or {}).get("artifact")
    if artifact in CLOUD:
        return (f"cloud:{host}" if host else "cloud", "cloud", f"클라우드 {host}" if host else "클라우드")
    if artifact in NETWORK and not host:
        return "network", "network", "네트워크"
    if host:
        return f"host:{host}", "host", host
    return "unknown", "unknown", "위치 미상"


def build(evidence: Any, analysis: Any) -> dict[str, Any]:
    drawn = map_mod.build(evidence, analysis, compare=False)
    points = {p["id"]: p for p in drawn["points"]}
    written = analysis.execute(
        "SELECT s.step_uid, s.stage, s.technique, s.cite, s.title, s.summary, s.origin, s.position, c.chain_uid, "
        "c.name FROM chain_steps s JOIN causal_chains c ON c.chain_id = s.chain_id ORDER BY c.chain_id, s.position"
    ).fetchall()
    taken = map_mod.adopted_steps(evidence, analysis)      # the board's rule (the latest decision of the step was read)
    steps: list[dict[str, Any]] = []
    zones: dict[str, dict[str, Any]] = {}
    for uid, stage, technique, cite, title, summary, origin, position, chain_uid, chain_name in written:
        point = points.get(cite) or {}
        time = point.get("time") or {}
        host = time.get("host")
        key, kind, label = _place(evidence, cite, host)
        zones.setdefault(key, {"key": key, "kind": kind, "label": label, "steps": 0})["steps"] += 1
        steps.append({
            "step": uid, "chain": chain_uid, "chain_name": chain_name, "position": position, "cite": cite,
            "title": title, "summary": summary, "technique": technique,
            "stage": map_mod.stage_of(stage) or map_mod.stage_of(title),
            "state": "adopted" if uid in taken else "ai",
            "ts_us": time.get("ts_us"), "tz_conf": time.get("tz_conf"), "host": host, "zone": key,
            "actors": list(point.get("actors") or []), "missing": bool(point.get("missing")),
        })

    def when(step: dict[str, Any]) -> tuple:
        return (step["ts_us"] is None, step["ts_us"] or 0, step["chain"], step["position"])

    owners: dict[str | None, list[dict[str, Any]]] = defaultdict(list)
    for step in steps:
        for owner in step["actors"] or [None]:
            owners[owner].append(step)
    order = [a["actor_uid"] for a in drawn["actors"]] + [None]
    tracks = []
    for owner in [o for o in order if o in owners]:
        tracks.append({"actor": owner, "steps": [s["step"] for s in sorted(owners[owner], key=when)]})
    # A move is a change of place between two steps in a row of one kill chain (a chain is one line of
    # the attack; two chains side by side in time would only zigzag). The same way twice is one arrow.
    chains: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for step in steps:
        chains[step["chain"]].append(step)
    arrows: dict[tuple[str, str], dict[str, Any]] = {}
    for rows in chains.values():
        rows = sorted(rows, key=when)
        for before, after in zip(rows, rows[1:]):
            if before["zone"] == after["zone"] or "unknown" in (before["zone"], after["zone"]):
                continue
            move = arrows.setdefault((before["zone"], after["zone"]), {
                "from": before["zone"], "to": after["zone"], "steps": [], "ts_us": after["ts_us"], "state": "adopted"})
            move["steps"].append(after["step"])
            if after["ts_us"] is not None and (move["ts_us"] is None or after["ts_us"] < move["ts_us"]):
                move["ts_us"] = after["ts_us"]
            if after["state"] != "adopted":
                move["state"] = "ai"
    moves = sorted(arrows.values(), key=lambda m: (m["ts_us"] is None, m["ts_us"] or 0))
    cells: dict[str, dict[str | None, list[str]]] = defaultdict(lambda: defaultdict(list))
    for step in sorted(steps, key=when):
        cells[step["stage"] or ""][step["technique"]].append(step["step"])
    by_uid = {s["step"]: s for s in steps}
    matrix = []
    for tactic in map_mod.STAGES:
        found = cells.get(tactic, {})
        matrix.append({"tactic": tactic, "id": TACTICS[tactic][0], "label": TACTICS[tactic][1], "techniques": [
            {"technique": technique, "steps": uids,
             "state": "adopted" if all(by_uid[u]["state"] == "adopted" for u in uids) else "ai"}
            for technique, uids in sorted(found.items(), key=lambda kv: (kv[0] is None, kv[0] or ""))]})
    unstaged = cells.get("", {})
    return {
        "actors": drawn["actors"], "steps": steps, "tracks": tracks, "zones": list(zones.values()), "moves": moves,
        "matrix": matrix, "unstaged": [u for uids in unstaged.values() for u in uids], "version": drawn["version"],
    }
