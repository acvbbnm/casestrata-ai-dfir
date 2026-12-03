"""Which areas of an attack the case has looked at (requirement FR-07.3; the "unchecked domain" of FR-05.1).

An area is an ATT&CK tactic. For each one this puts side by side what was said and what the evidence
holds:

    steps   the kill chain steps placed in the area: adopted by a person, or still an AI's draft
    signs   detections of rules tagged with the tactic (or with a technique of it), and events of a kind
            whose mapping names a technique of it

and from the two, the state of the area:

    adopted    a person adopted a step there
    draft      steps an AI wrote, none adopted yet
    unchecked  signs in the evidence and no step: nobody has said what they are
    quiet      no sign and no step. That is not "nothing happened there": only that nothing this case
               holds points at it (what was not collected, or is read by no rule or mapping, gives no sign)

It is derived each time it is asked for, from the evidence and the board as they are: nothing is
stored (the ``coverage_matrix`` table of the earlier design, which an agent loop filled, is not used).
A sign is a hint, never a verdict: an event type counts for every tactic its techniques belong to.
"""
from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from casestrata.core import flow, normalize
from casestrata.core import map as map_mod
from casestrata.core.connect import reading
from casestrata.core.store import query as store_query

# ATT&CK technique -> the tactics it belongs to (enterprise matrix), for the techniques the mappings and
# the rules shipped name. ``tests/test_core_attack_areas.py`` holds every technique a mapping names to this table.
TECHNIQUE_TACTICS: dict[str, tuple[str, ...]] = {
    "T1021": ("lateral_movement",),
    "T1037": ("persistence", "privilege_escalation"),
    "T1053": ("execution", "persistence", "privilege_escalation"),
    "T1059": ("execution",),
    "T1070": ("defense_evasion",),
    "T1078": ("initial_access", "persistence", "privilege_escalation", "defense_evasion"),
    "T1098": ("persistence", "privilege_escalation"),
    "T1105": ("command_and_control",),
    "T1112": ("defense_evasion",),
    "T1114": ("collection",),
    "T1136": ("persistence",),
    "T1197": ("defense_evasion", "persistence"),
    "T1203": ("execution",),
    "T1219": ("command_and_control",),
    "T1222": ("defense_evasion",),
    "T1526": ("discovery",),
    "T1530": ("collection",),
    "T1543": ("persistence", "privilege_escalation"),
    "T1546": ("persistence", "privilege_escalation"),
    "T1547": ("persistence", "privilege_escalation"),
    "T1548": ("privilege_escalation", "defense_evasion"),
    "T1552": ("credential_access",),
    "T1556": ("credential_access", "defense_evasion", "persistence"),
    "T1562": ("defense_evasion",),
    "T1574": ("persistence", "privilege_escalation", "defense_evasion"),
    "T1580": ("discovery",),
    "T1609": ("execution",),
    "T1648": ("execution",),
    "T1651": ("execution",),
}
STATES = ("adopted", "draft", "unchecked", "quiet")
SIGNS_SHOWN = 5
_TECHNIQUE_TAG = re.compile(r"t\d{4}(?:\.\d{3})?")


def tactics_of(technique: str | None) -> tuple[str, ...]:
    """The tactics of a technique or sub-technique ID; none for one the table does not have."""
    return TECHNIQUE_TACTICS.get((technique or "").upper().split(".")[0], ())


def tag_tactics(tags: Any) -> tuple[str, ...]:
    """The tactics a rule's tags name (``attack.persistence``); when they name none, those of the
    techniques they name (``attack.t1053.005``)."""
    named, techniques = set(), set()
    for tag in tags if isinstance(tags, (list, tuple)) else ():
        low = str(tag).lower()
        if not low.startswith("attack."):
            continue
        rest = low[len("attack."):].replace("-", "_")
        if rest in map_mod.STAGES:
            named.add(rest)
        elif _TECHNIQUE_TAG.fullmatch(rest):
            techniques.add(rest)
    found = named or {tactic for technique in techniques for tactic in tactics_of(technique)}
    return tuple(tactic for tactic in map_mod.STAGES if tactic in found)


def _steps(evidence: sqlite3.Connection, analysis: sqlite3.Connection) -> dict[str, dict[str, int]]:
    with reading(evidence), reading(analysis):
        rows = analysis.execute("SELECT step_uid, stage, title, technique FROM chain_steps").fetchall()
        taken = map_mod.adopted_steps(evidence, analysis)        # the board's rule, as the map and the flow
    out: dict[str, dict[str, int]] = {}
    for uid, stage, title, technique in rows:
        placed = map_mod.stage_of(stage) or map_mod.stage_of(title)
        areas = (placed,) if placed else tactics_of(technique)[:1]      # where the step was put, else its technique's first
        state = "adopted" if uid in taken else "draft"
        for area in areas:
            out.setdefault(area, {"adopted": 0, "draft": 0})[state] += 1
    return out


def _signs(evidence: sqlite3.Connection) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    by_type = normalize.default().attack_by_type()
    with reading(evidence):
        # When no row is out of sight the test of visibility is left out (store/query.py ``seen``): the
        # detections are counted without looking each event up, the types from their index alone.
        seen = store_query.seen(evidence)
        rules = evidence.execute(
            "SELECT r.rule_uid, r.title, r.tags, count(*) FROM detections d JOIN rules r ON r.rule_id = d.rule_id "
            + ("" if seen == "1" else f"JOIN events e ON e.event_id = d.event_id WHERE {seen} ")
            + "GROUP BY r.rule_id").fetchall()
        types = evidence.execute(
            f"SELECT e.event_type, count(*) FROM events e WHERE e.event_type IN ({','.join('?' * len(by_type))}) "
            f"AND {seen} GROUP BY e.event_type", list(by_type)).fetchall() if by_type else []
    for uid, title, tags, count in rules:
        try:
            listed = json.loads(tags) if tags else []
        except ValueError:
            listed = []
        for tactic in tag_tactics(listed):
            out.setdefault(tactic, []).append({"kind": "rule", "name": uid, "title": title, "count": count})
    for event_type, count in types:
        techniques = by_type.get(event_type, ())
        for tactic in map_mod.STAGES:
            if any(tactic in tactics_of(technique) for technique in techniques):
                out.setdefault(tactic, []).append({"kind": "event_type", "name": event_type, "count": count,
                                                   "techniques": list(techniques)})
    return out


def build(evidence: sqlite3.Connection, analysis: sqlite3.Connection) -> dict[str, Any]:
    steps, signs = _steps(evidence, analysis), _signs(evidence)
    areas, counts = [], dict.fromkeys(STATES, 0)
    for tactic in map_mod.STAGES:
        said = steps.get(tactic, {"adopted": 0, "draft": 0})
        seen = sorted(signs.get(tactic, ()), key=lambda sign: (-sign["count"], sign["kind"], sign["name"]))
        detections = sum(sign["count"] for sign in seen if sign["kind"] == "rule")
        events = sum(sign["count"] for sign in seen if sign["kind"] == "event_type")
        state = "adopted" if said["adopted"] else "draft" if said["draft"] else "unchecked" if seen else "quiet"
        counts[state] += 1
        areas.append({"tactic": tactic, "id": flow.TACTICS[tactic][0], "label": flow.TACTICS[tactic][1], "state": state,
                      "steps_adopted": said["adopted"], "steps_draft": said["draft"], "detections": detections,
                      "events": events, "signs": seen[:SIGNS_SHOWN], "signs_more": max(0, len(seen) - SIGNS_SHOWN)})
    return {"generation": store_query.generation(evidence), "areas": areas, "counts": counts}


def unchecked(evidence: sqlite3.Connection, analysis: sqlite3.Connection) -> list[dict[str, Any]]:
    """The areas with signs and no step, for an overview: tactic, label and how many signs."""
    return [{"tactic": area["tactic"], "label": area["label"], "detections": area["detections"], "events": area["events"]}
            for area in build(evidence, analysis)["areas"] if area["state"] == "unchecked"]
