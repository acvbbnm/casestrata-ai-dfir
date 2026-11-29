"""Drafts on the investigation board: pins, annotations, causal chains with their steps and links
(design spec 7.3; architecture 3, "보드 작성").

The AI writes drafts only. It cannot change what a person wrote or adopted, and nobody adopts here:
adoption is an ``adopt`` row of the approval chain (Phase D), and ``adopted_by`` / ``adopted_at`` are
display copies of it. Every piece of evidence a draft names must exist when it is written
(``E_CITE_NOT_FOUND``) and keeps the event's interpretation revision.
"""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any

from casestrata.core.connect import immediate, reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query

LINK_BASES = ("direct_reference", "cross_artifact_corroboration", "temporal_hypothesis")
ANNOTATION_KINDS = ("comment", "tag", "ioc")
TEXT_MAX = 4000
TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")   # MITRE ATT&CK: T1059, T1059.001


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _text(value: Any, name: str, required: bool = True, limit: int = TEXT_MAX) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise CaseStrataError("E_INVALID_PARAMS", f"{name}이(가) 필요합니다", {"field": name})
        return None
    if not isinstance(value, str) or len(value) > limit or "\x00" in value:
        raise CaseStrataError("E_INVALID_PARAMS", f"{name}은(는) {limit}자 이하의 텍스트입니다", {"field": name})
    return value


def _origin(origin: str) -> str:
    if origin not in ("ai", "human"):
        raise CaseStrataError("E_INVALID_PARAMS", "origin은 ai나 human입니다")
    return origin


def pin(analysis: sqlite3.Connection, evidence: sqlite3.Connection, cite: str, title: str, *, tag: str | None = None,
        note: str | None = None, origin: str = "ai") -> str:
    _text(title, "title", limit=300)
    _text(tag, "tag", required=False, limit=80)
    _text(note, "note", required=False)
    found = store_query.cited(evidence, cite)
    uid = f"pin_{secrets.token_hex(8)}"
    with immediate(analysis):
        analysis.execute("INSERT INTO pins (pin_uid, cite, cite_rev, title, tag, note, origin, created_at, updated_at) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (uid, found.cite, found.interp_rev, title, tag, note, _origin(origin), _now(), _now()))
    return uid


def annotate(analysis: sqlite3.Connection, evidence: sqlite3.Connection, cite: str, kind: str, *,
             comment: str | None = None, tag: str | None = None, ioc_type: str | None = None,
             ioc_value: str | None = None, author: str = "ai", origin: str = "ai") -> str:
    if kind not in ANNOTATION_KINDS:
        raise CaseStrataError("E_INVALID_PARAMS", f"kind는 {', '.join(ANNOTATION_KINDS)} 가운데 하나입니다")
    if kind == "ioc":
        _text(ioc_type, "ioc_type", limit=40)
        _text(ioc_value, "ioc_value", limit=1000)
    _text(comment, "comment", required=kind == "comment")
    found = store_query.cited(evidence, cite)
    uid = f"ann_{secrets.token_hex(8)}"
    with immediate(analysis):
        analysis.execute("INSERT INTO annotations (annotation_uid, cite, kind, tag, comment, ioc_type, ioc_value, author, "
                         "origin, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (uid, found.cite, kind, tag, comment, ioc_type, ioc_value, _text(author, "author", limit=80),
                          _origin(origin), _now()))
    return uid


def chain(analysis: sqlite3.Connection, name: str, *, description: str | None = None, origin: str = "ai") -> str:
    _text(name, "name", limit=300)
    _text(description, "description", required=False)
    uid = f"chn_{secrets.token_hex(8)}"
    with immediate(analysis):
        analysis.execute("INSERT INTO causal_chains (chain_uid, name, description, origin, created_at, updated_at) "
                         "VALUES (?, ?, ?, ?, ?, ?)", (uid, name, description, _origin(origin), _now(), _now()))
    return uid


def _chain_id(analysis: sqlite3.Connection, chain_uid: str, origin: str) -> int:
    row = analysis.execute("SELECT chain_id, origin, adopted_by FROM causal_chains WHERE chain_uid = ?",
                           (chain_uid,)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 킬체인이 없습니다", {"chain_uid": str(chain_uid)[:80]})
    if origin == "ai" and (row[1] == "human" or row[2] is not None):
        raise CaseStrataError("E_HUMAN_ONLY", "사람이 쓰거나 채택한 킬체인은 사람만 바꿉니다")
    return row[0]


def technique_of(value: Any) -> str | None:
    """A MITRE ATT&CK technique ID (T1059) or sub-technique ID (T1059.001), upper case; None for none."""
    if value is None or value == "":
        return None
    text = value.strip().upper() if isinstance(value, str) else ""
    if not TECHNIQUE.fullmatch(text):
        raise CaseStrataError("E_INVALID_PARAMS", "technique는 MITRE ATT&CK 기법 ID입니다(T1059 또는 T1059.001)",
                              {"argument": "technique"})
    return text


def add_step(analysis: sqlite3.Connection, evidence: sqlite3.Connection, chain_uid: str, cite: str, title: str, *,
             stage: str | None = None, summary: str | None = None, technique: str | None = None,
             origin: str = "ai") -> str:
    _text(title, "title", limit=300)
    _text(stage, "stage", required=False, limit=80)
    _text(summary, "summary", required=False)
    technique = technique_of(technique)
    found = store_query.cited(evidence, cite)
    uid = f"stp_{secrets.token_hex(8)}"
    with immediate(analysis):
        cid = _chain_id(analysis, chain_uid, _origin(origin))
        position = analysis.execute("SELECT coalesce(max(position), 0) + 1 FROM chain_steps WHERE chain_id = ?",
                                    (cid,)).fetchone()[0]
        analysis.execute("INSERT INTO chain_steps (step_uid, chain_id, position, stage, cite, cite_rev, title, summary, "
                         "technique, origin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (uid, cid, position, stage, found.cite, found.interp_rev, title, summary, technique, origin))
    return uid


def technique_hints(evidence: sqlite3.Connection, cite: str) -> list[str]:
    """The ATT&CK techniques the mapping of a cited event names as hints (PHASE_F_PLAN F16). The step's
    technique is what the AI or the person writes; this only says what such an event is often a sign of."""
    from casestrata.core import ids, normalize

    parsed = ids.parse_cite(cite)
    if parsed.kind != "ev":
        return []
    with reading(evidence):
        row = evidence.execute("SELECT coalesce(u.artifact, s.artifact_guess), coalesce(u.channel, ''), e.event_code, "
                               "json_extract(e.attrs, '$.provider') "
                               "FROM events e JOIN streams s ON s.stream_id = e.stream_id "
                               "LEFT JOIN log_units u ON u.unit_id = e.unit_id WHERE e.event_uid = ?", (parsed.uid,)).fetchone()
    if row is None or row[0] is None:
        return []
    return list(normalize.default().attack_of(row[0], row[1], row[2], row[3]))


def link(analysis: sqlite3.Connection, chain_uid: str, from_step: str, to_step: str, basis: str, rationale: str, *,
         origin: str = "ai") -> str:
    if basis not in LINK_BASES:
        raise CaseStrataError("E_INVALID_PARAMS", f"basis는 {', '.join(LINK_BASES)} 가운데 하나입니다")
    _text(rationale, "rationale")
    uid = f"lnk_{secrets.token_hex(8)}"
    with immediate(analysis):
        cid = _chain_id(analysis, chain_uid, _origin(origin))
        steps = dict(analysis.execute("SELECT step_uid, step_id FROM chain_steps WHERE chain_id = ? AND step_uid IN (?, ?)",
                                      (cid, from_step, to_step)).fetchall())
        if from_step not in steps or to_step not in steps or from_step == to_step:
            raise CaseStrataError("E_INVALID_PARAMS", "연결은 같은 킬체인의 두 단계를 잇습니다")
        analysis.execute("INSERT INTO chain_links (link_uid, chain_id, from_step_id, to_step_id, basis, rationale, origin) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?)", (uid, cid, steps[from_step], steps[to_step], basis, rationale,
                                                          origin))
    return uid


# --- edits and reading back ------------------------------------------------------------------------

EDITABLE = {
    "pin": ("pins", "pin_uid", {"title": 300, "tag": 80, "note": TEXT_MAX}, True),
    "chain": ("causal_chains", "chain_uid", {"name": 300, "description": TEXT_MAX}, True),
    "chain_step": ("chain_steps", "step_uid", {"title": 300, "stage": 80, "summary": TEXT_MAX, "technique": 12}, False),
    "chain_link": ("chain_links", "link_uid", {"rationale": TEXT_MAX}, False),
}
REQUIRED = {"title", "name", "rationale"}


def edit(analysis: sqlite3.Connection, kind: str, uid: str, fields: dict[str, Any], *, origin: str = "ai") -> int:
    """Change the text of a board item; its ``rev`` goes up, so an approval of it goes stale. The AI
    edits its own drafts only, not what a person wrote or adopted."""
    if kind not in EDITABLE:
        raise CaseStrataError("E_INVALID_PARAMS", f"kind는 {', '.join(EDITABLE)} 가운데 하나입니다")
    table, column, allowed, stamped = EDITABLE[kind]
    if not isinstance(fields, dict) or not fields or set(fields) - set(allowed):
        raise CaseStrataError("E_INVALID_PARAMS", f"fields는 {', '.join(allowed)} 가운데에서 고릅니다")
    if "technique" in fields:   # an ID or nothing: an empty value takes the technique away
        fields = {**fields, "technique": technique_of(fields["technique"])}
    for name, value in fields.items():
        if name == "technique":
            continue
        _text(value, name, required=name in REQUIRED, limit=allowed[name])
    if kind == "chain_link" and "basis" in fields and fields["basis"] not in LINK_BASES:
        raise CaseStrataError("E_INVALID_PARAMS", f"basis는 {', '.join(LINK_BASES)} 가운데 하나입니다")
    _origin(origin)
    with immediate(analysis):
        row = analysis.execute(f"SELECT origin, adopted_by, rev FROM {table} WHERE {column} = ?", (uid,)).fetchone()
        if row is None:
            raise CaseStrataError("E_NOT_FOUND", f"그런 {kind}이(가) 없습니다", {"uid": str(uid)[:80]})
        if origin == "ai" and (row[0] == "human" or row[1] is not None):
            raise CaseStrataError("E_HUMAN_ONLY", "사람이 쓰거나 채택한 것은 사람만 바꿉니다")
        if origin == "ai" and kind in ("chain_step", "chain_link"):   # a part of a chain is the chain's
            parent = analysis.execute(f"SELECT c.origin, c.adopted_by FROM {table} t JOIN causal_chains c "
                                      f"ON c.chain_id = t.chain_id WHERE t.{column} = ?", (uid,)).fetchone()
            if parent[0] == "human" or parent[1] is not None:
                raise CaseStrataError("E_HUMAN_ONLY", "사람이 쓰거나 채택한 킬체인은 사람만 바꿉니다")
        sets = ", ".join(f"{name} = ?" for name in fields) + ", rev = rev + 1" + (", updated_at = ?" if stamped else "")
        values = [*fields.values(), *([_now()] if stamped else []), uid]
        analysis.execute(f"UPDATE {table} SET {sets} WHERE {column} = ?", values)
        return row[2] + 1


def refer(analysis: sqlite3.Connection, step_uid: str, target_kind: str, target_id: str, *,
          note: str | None = None, origin: str = "ai") -> None:
    """Tie a chain step to the reasoning (a hypothesis, a decision or a citation)."""
    if target_kind not in ("hypothesis", "decision", "citation", "expectation"):
        raise CaseStrataError("E_INVALID_PARAMS", "target_kind는 hypothesis, expectation, decision, citation 가운데 하나입니다")
    _text(target_id, "target_id", limit=200)
    _text(note, "note", required=False)
    with immediate(analysis):
        row = analysis.execute("SELECT step_id FROM chain_steps WHERE step_uid = ?", (step_uid,)).fetchone()
        if row is None:
            raise CaseStrataError("E_NOT_FOUND", "그런 단계가 없습니다", {"step_uid": str(step_uid)[:80]})
        analysis.execute("INSERT OR IGNORE INTO chain_step_refs (step_id, target_kind, target_id, note, origin, "
                         "created_at) VALUES (?, ?, ?, ?, ?, ?)",
                         (row[0], target_kind, target_id, note, _origin(origin), _now()))


def save_search(analysis: sqlite3.Connection, name: str, params: dict[str, Any], *, author: str = "human") -> int:
    _text(name, "name", limit=200)
    if not isinstance(params, dict):
        raise CaseStrataError("E_INVALID_PARAMS", "params는 객체입니다")
    with immediate(analysis):
        analysis.execute("INSERT INTO saved_searches (name, params_json, author, created_at) VALUES (?, ?, ?, ?) "
                         "ON CONFLICT (name) DO UPDATE SET params_json = excluded.params_json",
                         (name, json.dumps(params, ensure_ascii=False, sort_keys=True), author, _now()))
        return analysis.execute("SELECT search_id FROM saved_searches WHERE name = ?", (name,)).fetchone()[0]


def _rows(analysis: sqlite3.Connection, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
    cur = analysis.execute(sql, args)
    names = [d[0] for d in cur.description]
    return [dict(zip(names, r)) for r in cur.fetchall()]


def listing(analysis: sqlite3.Connection) -> dict[str, Any]:
    """The whole board: pins, annotations, chains with their steps, links and references, saved
    searches. Not evidence rows: citations are keys to look up."""
    with reading(analysis):
        pins = _rows(analysis, "SELECT pin_uid, cite, cite_rev, title, tag, note, rev, origin, adopted_by, adopted_at, "
                               "created_at, updated_at FROM pins ORDER BY pin_id")
        notes = _rows(analysis, "SELECT annotation_uid, cite, kind, tag, comment, ioc_type, ioc_value, author, origin, "
                                "adopted_by, adopted_at, created_at FROM annotations ORDER BY annotation_id")
        chains = _rows(analysis, "SELECT chain_id, chain_uid, name, description, rev, origin, adopted_by, adopted_at, "
                                 "created_at, updated_at FROM causal_chains ORDER BY chain_id")
        for chain_row in chains:
            cid = chain_row.pop("chain_id")
            chain_row["steps"] = _rows(analysis, "SELECT step_id, step_uid, position, stage, technique, cite, cite_rev, "
                                                 "title, summary, rev, origin, adopted_by, adopted_at FROM chain_steps "
                                                 "WHERE chain_id = ? ORDER BY position, step_id", (cid,))
            uids = {s["step_id"]: s["step_uid"] for s in chain_row["steps"]}
            for step in chain_row["steps"]:
                step["refs"] = _rows(analysis, "SELECT target_kind, target_id, note, origin FROM chain_step_refs "
                                               "WHERE step_id = ? ORDER BY ref_id", (step.pop("step_id"),))
            links = _rows(analysis, "SELECT link_uid, from_step_id, to_step_id, basis, rationale, rev, origin, "
                                    "adopted_by, adopted_at FROM chain_links WHERE chain_id = ? ORDER BY link_id", (cid,))
            for item in links:
                item["from_step"], item["to_step"] = uids.get(item.pop("from_step_id")), uids.get(item.pop("to_step_id"))
            chain_row["links"] = links
        saved = _rows(analysis, "SELECT name, params_json, author, created_at FROM saved_searches ORDER BY name")
    for row in saved:
        row["params"] = json.loads(row.pop("params_json"))
    return {"pins": pins, "annotations": notes, "chains": chains, "saved_searches": saved}
