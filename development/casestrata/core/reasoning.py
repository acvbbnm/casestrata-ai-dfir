"""The record of an investigation's reasoning, in the analysis database (Evidence Atlas ``reasoning.py``; design
spec 7.3, 9).

Hypotheses, the evidence each expects, the checks of that evidence (``core/expect.py``), citations,
decisions at branch points, gaps written down by the AI or a person, and checks of a chain. The AI
and a person both write these; neither writes a judgment here. A hypothesis's ``status`` is what its
author proposes; the verdict is a person's, and exists only as a row of the approval chain (Phase D).

Records only grow: an expectation's definition never changes after it is made (its results do, in
``inv_expectation_runs``); a decision, a gap and a check are never changed or removed (the schema's
triggers). A hypothesis whose statement changes gets a new ``rev``, so an approval of the old text
can be seen to be stale (10.6).

A citation must name evidence that exists and is visible when it is written (``E_CITE_NOT_FOUND``);
it keeps the event's interpretation revision (``cite_rev``), so a later reinterpretation shows.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from casestrata.core import expect
from casestrata.core import policy as policy_mod
from casestrata.core.connect import immediate, reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.query import Filter
from casestrata.core.store import query as store_query

STATUSES = ("open", "supported", "refuted", "inconclusive")
POLARITIES = ("expect_present", "expect_absent")
STANCES = ("supports", "refutes", "context")
ORIGINS = ("ai", "human")
TARGETS = ("hypothesis", "expectation", "decision", "gap", "chain", "chain_step", "pin", "annotation", "candidate")
GAP_REASONS = ("not_collected", "log_not_retained", "log_gap", "log_cleared", "incomplete_ingest", "parser_gap",
               "event_not_logged", "ambiguous_time", "scan_incomplete", "derived_source", "out_of_scope", "other")
CHECK_RESULTS = ("pass", "warn", "fail")
TEXT_MAX = 4000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


def _text(value: Any, name: str, required: bool = True, limit: int = TEXT_MAX) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise _invalid(f"{name}이(가) 필요합니다", field=name)
        return None
    if not isinstance(value, str) or len(value) > limit or "\x00" in value:
        raise _invalid(f"{name}은(는) {limit}자 이하의 텍스트입니다", field=name)
    return value


def _choice(value: Any, allowed: Sequence[str], name: str) -> str:
    if value not in allowed:
        raise _invalid(f"{name}은(는) {', '.join(allowed)} 가운데 하나입니다", field=name)
    return value


def _uid(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _hypothesis_id(analysis: sqlite3.Connection, uid: str | None) -> int | None:
    if uid is None:
        return None
    row = analysis.execute("SELECT hypothesis_id FROM inv_hypotheses WHERE hypothesis_uid = ?", (uid,)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 가설이 없습니다", {"hypothesis_uid": str(uid)[:80]})
    return row[0]


def open_hypothesis(analysis: sqlite3.Connection, title: str, statement: str, *, parent_uid: str | None = None,
                    session_id: str | None = None, origin: str = "ai") -> str:
    _text(title, "title", limit=300)
    _text(statement, "statement")
    _choice(origin, ORIGINS, "origin")
    uid = _uid("hyp")
    with immediate(analysis):
        parent = _hypothesis_id(analysis, parent_uid)
        analysis.execute("INSERT INTO inv_hypotheses (hypothesis_uid, session_id, parent_id, title, statement, status, "
                         "origin, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?)",
                         (uid, session_id, parent, title, statement, origin, _now(), _now()))
    return uid


def update_hypothesis(analysis: sqlite3.Connection, uid: str, *, status: str | None = None,
                      reason: str | None = None, statement: str | None = None, origin: str = "ai") -> int:
    """Propose a status (with its reason) or change the statement; the hypothesis's ``rev`` after.

    The AI does not rewrite the statement of a hypothesis a person wrote: nothing would show that a
    person's own words changed. One of its own that a person judged it may rewrite, and the judgment is
    then stale (``rev`` rises): the person sees it and looks again. A status is a proposal on any."""
    if status is None and statement is None:
        raise _invalid("상태나 내용을 주세요")
    _choice(origin, ORIGINS, "origin")
    if status is not None:
        _choice(status, STATUSES, "status")
        _text(reason, "reason")
    elif reason is not None:
        raise _invalid("이유는 상태와 함께 줍니다. 상태 없이 준 이유는 어디에도 남지 않습니다", field="reason")
    if statement is not None:
        _text(statement, "statement")
    with immediate(analysis):
        hid = _hypothesis_id(analysis, uid)
        if hid is None:
            raise _invalid("가설 ID가 필요합니다", field="hypothesis_uid")
        if statement is not None and origin == "ai":
            written_by = analysis.execute("SELECT origin FROM inv_hypotheses WHERE hypothesis_id = ?", (hid,)).fetchone()[0]
            if written_by == "human":
                raise CaseStrataError("E_HUMAN_ONLY", "사람이 쓴 가설의 본문은 사람만 바꿉니다")
        if statement is not None:
            analysis.execute("UPDATE inv_hypotheses SET statement = ?, rev = rev + 1, updated_at = ? "
                             "WHERE hypothesis_id = ? AND statement <> ?", (statement, _now(), hid, statement))
        if status is not None:
            analysis.execute("UPDATE inv_hypotheses SET status = ?, status_reason = ?, updated_at = ? "
                             "WHERE hypothesis_id = ?", (status, reason, _now(), hid))
        return analysis.execute("SELECT rev FROM inv_hypotheses WHERE hypothesis_id = ?", (hid,)).fetchone()[0]


def add_expectation(analysis: sqlite3.Connection, hypothesis_uid: str, description: str, polarity: str, *,
                    template_id: str | None = None, params: Mapping[str, Any] | None = None,
                    predicate: Mapping[str, Any] | None = None, origin: str = "ai",
                    policy: policy_mod.Policy | None = None) -> str:
    """An expected piece of evidence: a server template with its parameters (which can come out
    ``absent``), or a free predicate (which cannot, 9.2). Checked now, so that a check never fails
    on its definition; never changed after."""
    _text(description, "description")
    _choice(polarity, POLARITIES, "polarity")
    _choice(origin, ORIGINS, "origin")
    params = dict(params or {})
    if (template_id is None) == (predicate is None):
        raise _invalid("template_id와 predicate 가운데 하나만 주세요")
    if template_id is not None:
        policy = policy or policy_mod.builtin()
        template = policy.templates.get(template_id)
        if template is None:
            raise _invalid("그런 템플릿이 없습니다", template=template_id)
        expect._bind(template, params)
    else:
        Filter.of(predicate)
    uid = _uid("exp")
    with immediate(analysis):
        hid = _hypothesis_id(analysis, hypothesis_uid)
        analysis.execute("INSERT INTO inv_expectations (expectation_uid, hypothesis_id, description, polarity, template_id, "
                         "params_json, predicate_json, origin, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (uid, hid, description, polarity, template_id, json.dumps(params, sort_keys=True),
                          json.dumps(dict(predicate), sort_keys=True) if predicate is not None else None, origin,
                          _now()))
    return uid


def _target_exists(analysis: sqlite3.Connection, kind: str, target_id: str) -> None:
    table = {"hypothesis": ("inv_hypotheses", "hypothesis_uid"), "expectation": ("inv_expectations", "expectation_uid")}
    if kind in table:
        name, column = table[kind]
        if analysis.execute(f"SELECT 1 FROM {name} WHERE {column} = ?", (target_id,)).fetchone() is None:
            raise CaseStrataError("E_NOT_FOUND", f"그런 {kind}이(가) 없습니다", {"target_id": str(target_id)[:80]})


def cite(analysis: sqlite3.Connection, evidence: sqlite3.Connection, target_kind: str, target_id: str, cite_key: str,
         stance: str, *, note: str | None = None, origin: str = "ai") -> int:
    """Tie evidence to a record of the reasoning. The evidence must exist now (E_CITE_NOT_FOUND)."""
    _choice(target_kind, TARGETS, "target_kind")
    _text(target_id, "target_id", limit=200)
    _choice(stance, STANCES, "stance")
    _choice(origin, ORIGINS, "origin")
    _text(note, "note", required=False)
    found = store_query.cited(evidence, cite_key)
    with immediate(analysis):
        _target_exists(analysis, target_kind, target_id)
        return analysis.execute("INSERT INTO inv_citations (target_kind, target_id, cite, cite_rev, stance, note, origin, "
                                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                (target_kind, target_id, found.cite, found.interp_rev, stance, note, origin,
                                 _now())).lastrowid


def record_decision(analysis: sqlite3.Connection, question: str, chosen: str, rationale: str, *,
                    options: Sequence[str] = (), hypothesis_uid: str | None = None, session_id: str | None = None,
                    step_num: int | None = None, origin: str = "ai") -> int:
    _text(question, "question")
    _text(chosen, "chosen", limit=1000)
    _text(rationale, "rationale")
    _choice(origin, ORIGINS, "origin")
    options = [str(o) for o in options]
    if options and chosen not in options:
        raise _invalid("chosen은 보기 가운데 하나입니다", field="chosen")
    if step_num is not None and (isinstance(step_num, bool) or not isinstance(step_num, int) or step_num < 0):
        raise _invalid("step_num은 개수입니다", field="step_num")
    with immediate(analysis):
        hid = _hypothesis_id(analysis, hypothesis_uid)
        return analysis.execute("INSERT INTO inv_decisions (session_id, step_num, hypothesis_id, question, options_json, "
                                "chosen, rationale, origin, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (session_id, step_num, hid, question, json.dumps(options, ensure_ascii=False), chosen,
                                 rationale, origin, _now())).lastrowid


def mark_gap(analysis: sqlite3.Connection, description: str, reason: str, *, hypothesis_uid: str | None = None,
             coverage: Mapping[str, Any] | None = None, session_id: str | None = None, origin: str = "ai") -> int:
    """A gap written down by the AI or a person. Shown apart from the engine's own (9.6): it is a
    claim, not a computation."""
    _text(description, "description")
    _choice(reason, GAP_REASONS, "reason")
    _choice(origin, ORIGINS, "origin")
    body = dict(coverage or {})
    with immediate(analysis):
        hid = _hypothesis_id(analysis, hypothesis_uid)
        return analysis.execute("INSERT INTO inv_gaps (hypothesis_id, description, reason, coverage_json, origin, "
                                "session_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                                (hid, description, reason, json.dumps(body, ensure_ascii=False, sort_keys=True),
                                 origin, session_id, _now())).lastrowid


def record_check(analysis: sqlite3.Connection, target_kind: str, target_id: str, check_kind: str, result: str, *,
                 generation: int, detail: str | None = None, cites: Sequence[str] = (), origin: str = "ai",
                 session_id: str | None = None) -> int:
    _text(target_kind, "target_kind", limit=40)
    _text(target_id, "target_id", limit=200)
    _text(check_kind, "check_kind", limit=80)
    _choice(result, CHECK_RESULTS, "result")
    _choice(origin, ("system", *ORIGINS), "origin")
    _text(detail, "detail", required=False)
    with immediate(analysis):
        return analysis.execute("INSERT INTO inv_checks (target_kind, target_id, check_kind, result, detail, cites_json, "
                                "origin, session_id, generation, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (target_kind, target_id, check_kind, result, detail, json.dumps(list(cites)), origin,
                                 session_id, int(generation), _now())).lastrowid


def tree(analysis: sqlite3.Connection) -> list[dict[str, Any]]:
    """The hypotheses as a tree, each with its expectations (and their latest result), citations,
    gaps and decisions. Not evidence rows: the citations are keys, to be looked up."""
    with reading(analysis):
        hyps = analysis.execute("SELECT hypothesis_id, hypothesis_uid, parent_id, title, statement, rev, status, "
                                "status_reason, origin, created_at FROM inv_hypotheses ORDER BY hypothesis_id").fetchall()
        expectations = analysis.execute(
            "SELECT x.hypothesis_id, x.expectation_uid, x.description, x.polarity, x.template_id, x.params_json, "
            "x.predicate_json, r.result, r.reasons_json, r.generation, r.policy_origin FROM inv_expectations x "
            "LEFT JOIN inv_expectation_runs r ON r.run_id = (SELECT max(run_id) FROM inv_expectation_runs "
            "WHERE expectation_id = x.expectation_id) ORDER BY x.expectation_id").fetchall()
        citations = analysis.execute("SELECT target_kind, target_id, cite, cite_rev, stance, note, origin FROM inv_citations "
                                     "ORDER BY citation_id").fetchall()
        gaps = analysis.execute("SELECT hypothesis_id, description, reason, coverage_json, origin FROM inv_gaps "
                                "ORDER BY gap_id").fetchall()
        decisions = analysis.execute("SELECT hypothesis_id, question, chosen, rationale, options_json, origin "
                                     "FROM inv_decisions ORDER BY decision_id").fetchall()
    nodes: dict[int, dict[str, Any]] = {}
    for hid, uid, parent, title, statement, rev, status, reason, origin, created in hyps:
        nodes[hid] = {"hypothesis_uid": uid, "parent": parent, "title": title, "statement": statement, "rev": rev,
                      "proposed_status": status, "status_reason": reason, "origin": origin, "created_at": created,
                      "expectations": [], "citations": [], "gaps": [], "decisions": [], "children": []}
    by_uid = {node["hypothesis_uid"]: node for node in nodes.values()}
    for hid, uid, description, polarity, template, params, predicate, result, reasons, generation, porigin in expectations:
        nodes[hid]["expectations"].append({
            "expectation_uid": uid, "description": description, "polarity": polarity, "template_id": template,
            "params": json.loads(params), "predicate": json.loads(predicate) if predicate else None,
            "latest": None if result is None else {"result": result, "reasons": json.loads(reasons),
                                                    "generation": generation, "policy_origin": porigin}})
    exp_owner = {e["expectation_uid"]: node for node in nodes.values() for e in node["expectations"]}
    for kind, target, cite_key, rev, stance, note, origin in citations:
        entry = {"cite": cite_key, "cite_rev": rev, "stance": stance, "note": note, "origin": origin,
                 "target_kind": kind, "target_id": target}
        owner = by_uid.get(target) if kind == "hypothesis" else exp_owner.get(target) if kind == "expectation" else None
        if owner is not None:
            owner["citations"].append(entry)
    for hid, description, reason, body, origin in gaps:
        if hid in nodes:
            nodes[hid]["gaps"].append({"description": description, "reason": reason, "coverage": json.loads(body),
                                       "origin": origin})
    for hid, question, chosen, rationale, options, origin in decisions:
        if hid in nodes:
            nodes[hid]["decisions"].append({"question": question, "chosen": chosen, "rationale": rationale,
                                            "options": json.loads(options), "origin": origin})
    roots = []
    for hid, node in nodes.items():
        parent = node.pop("parent")
        (nodes[parent]["children"] if parent in nodes else roots).append(node)
    return roots


def cited_keys(analysis: sqlite3.Connection) -> dict[str, list[dict[str, Any]]]:
    """Every citation key in the reasoning, with what cites it."""
    out: dict[str, list[dict[str, Any]]] = {}
    with reading(analysis):
        for cite_key, kind, target, stance, origin in analysis.execute(
                "SELECT cite, target_kind, target_id, stance, origin FROM inv_citations ORDER BY citation_id"):
            out.setdefault(cite_key, []).append({"target_kind": kind, "target_id": target, "stance": stance,
                                                 "origin": origin})
    return out


# Approvals that are not in force: a revocation itself, and every approval of a target that has a
# later row (a newer judgment, or the revocation that took it back). The one rule ``digest.state_of``
# and the map go by too: the latest row of a target is its judgment, and after a revocation it has
# none. (An older approval of the same target does not come back into force when a later one is
# revoked: the display copy ``adopted_by`` is cleared then, and the three must say the same.)
REVOKED = ("SELECT x.approval_uid FROM approvals x WHERE x.decision = 'revoke' OR EXISTS (SELECT 1 FROM approvals n "
           "WHERE n.target_kind = x.target_kind AND n.target_id = x.target_id AND n.seq > x.seq)")


def candidate_handling(analysis: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    """Per candidate: the latest decision of a person (approval-backed review) and the AI's proposals."""
    out: dict[str, dict[str, Any]] = {}
    with reading(analysis):
        for uid, decision, reason, linked_to, approval in analysis.execute(
                f"WITH live AS (SELECT * FROM candidate_reviews WHERE approval_uid NOT IN ({REVOKED})) "
                "SELECT candidate_uid, decision, reason, linked_to, approval_uid FROM live r WHERE review_id = "
                "(SELECT max(review_id) FROM live WHERE candidate_uid = r.candidate_uid)"):
            out.setdefault(uid, {})["review"] = {"decision": decision, "reason": reason, "linked_to": linked_to,
                                                 "approval_uid": approval}
        for uid, proposal, link_key in analysis.execute(
                "SELECT candidate_uid, proposal, link_key FROM candidate_proposals ORDER BY proposal_id"):
            out.setdefault(uid, {}).setdefault("proposals", []).append({"proposal": proposal, "link_key": link_key})
    return out


def propose_link(analysis: sqlite3.Connection, candidate_uid: str, proposal: str, *, link_key: str | None = None,
                 cites: Sequence[str] = (), session_id: str | None = None) -> int:
    """The AI's proposal to link a candidate to the reasoning. It does not handle the candidate: only
    a person does (an approval-backed review, Phase D)."""
    _text(candidate_uid, "candidate_uid", limit=80)
    _text(proposal, "proposal")
    _text(link_key, "link_key", required=False, limit=200)
    with immediate(analysis):
        return analysis.execute("INSERT INTO candidate_proposals (candidate_uid, proposal, link_key, cites_json, "
                                "session_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                                (candidate_uid, proposal, link_key, json.dumps(list(cites)), session_id,
                                 _now())).lastrowid


# --- what a person decided, for the analyses to use (read only) ------------------------------------

def approved_mappings(analysis: sqlite3.Connection) -> list[tuple[str, str]]:
    """(on-premises identity, cloud identity) pairs a person approved (``decide.mapping_proposal``).
    The pair is read from the signed approval, not from the case-memory copy, and an entry whose
    approval is of another target or was revoked is not used: a mapping is what turns a homonym
    into one actor."""
    out = []
    with reading(analysis):
        for (body,) in analysis.execute(
                "SELECT json_extract(a.digest_input, '$.proposal.identity_mapping') FROM case_memory m "
                "JOIN approvals a ON a.approval_uid = m.approval_uid AND a.target_kind = 'reinterpretation' "
                "AND a.target_id = 'identity:' || m.key_text AND a.decision = 'authorize' "
                f"WHERE m.entry_type = 'identity_mapping' AND a.approval_uid NOT IN ({REVOKED}) ORDER BY m.memory_id"):
            pair = json.loads(body) if body else {}
            left, right = pair.get("onprem"), pair.get("cloud")
            if left and right:
                out.append((str(left), str(right)))
    return out


def approved_allowlist(analysis: sqlite3.Connection) -> list[str]:
    """Allowlist keys whose entry is backed by a live ``accept`` of that very key."""
    with reading(analysis):
        return [k for (k,) in analysis.execute(
            "SELECT m.key_text FROM case_memory m JOIN approvals a ON a.approval_uid = m.approval_uid "
            "AND a.target_kind = 'allowlist' AND a.target_id = m.key_text AND a.decision = 'accept' "
            f"WHERE m.entry_type = 'allowlist' AND a.approval_uid NOT IN ({REVOKED}) ORDER BY m.memory_id")]


def human_pins(analysis: sqlite3.Connection) -> list[str]:
    """The citations of pins a person wrote or adopted (a live ``adopt`` row of the approval chain;
    ``adopted_by`` is a display copy and is not trusted here)."""
    with reading(analysis):
        return [c for (c,) in analysis.execute(
            "SELECT cite FROM pins p WHERE origin = 'human' OR EXISTS (SELECT 1 FROM approvals a WHERE "
            "a.target_kind = 'pin' AND a.target_id = p.pin_uid AND a.decision = 'adopt' "
            f"AND a.approval_uid NOT IN ({REVOKED})) ORDER BY pin_id")]


def read_focus(analysis: sqlite3.Connection, slot: str = "human") -> dict[str, Any]:
    if slot not in ("human", "ai"):
        raise _invalid("slot은 human이나 ai입니다")
    with reading(analysis):
        row = analysis.execute("SELECT payload, updated_at FROM focus_state WHERE slot = ?", (slot,)).fetchone()
    return {"slot": slot, "payload": json.loads(row[0]) if row else None, "updated_at": row[1] if row else None}


def write_focus(analysis: sqlite3.Connection, slot: str, payload: Mapping[str, Any]) -> None:
    """The view of one side. The AI writes its own slot only (a suggestion); it never moves the
    person's screen."""
    if slot not in ("human", "ai"):
        raise _invalid("slot은 human이나 ai입니다")
    body = json.dumps(dict(payload), ensure_ascii=False, sort_keys=True)
    if len(body) > 8192:
        raise _invalid("공유 시야는 8KiB까지입니다")
    with immediate(analysis):
        analysis.execute("INSERT INTO focus_state (slot, payload, updated_at) VALUES (?, ?, ?) ON CONFLICT (slot) "
                         "DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at",
                         (slot, body, _now()))


def case_memory(analysis: sqlite3.Connection, entry_type: str | None = None) -> list[dict[str, Any]]:
    """Case memory entries; ``approved`` says whether a person approved one (only those are used)."""
    where, args = ("WHERE entry_type = ?", [entry_type]) if entry_type else ("", [])
    with reading(analysis):
        return [{"entry_type": t, "key_text": k, "value": json.loads(v), "note": n, "origin": o,
                 "approved": a is not None, "created_at": c} for t, k, v, n, o, a, c in analysis.execute(
            f"SELECT entry_type, key_text, value_json, note, origin, approval_uid, created_at FROM case_memory {where} "
            "ORDER BY memory_id", args)]
