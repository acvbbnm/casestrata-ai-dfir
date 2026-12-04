"""The investigation map (Phase E, docs/design/PRODUCT_FLOW_AND_UI.md 2.A): what the AI looked at, where
it went from there, which hypotheses it weighed and dropped, what a person adopted, and the kill chain
that came of it, as one answer for the screen.

Points:
- evidence: a citation key (``ev:``/``fs:``/``usn:``) the AI started from, or a board item cites;
- entity: a value the AI started from (``ip:``, ``account:``, ``host:`` ...);
- hypothesis: ``inv_hypotheses``;
- dead end: looks into the evidence that found nothing, one point for the looks from one record for one
  reason (``repeat_count`` of them, by ``tools``).

An evidence point or a hypothesis says what it stands for in the case (``claim``): the step of a kill chain
(title, summary, technique, stage, how it is tied to the steps beside it), the hypothesis (statement, state
and its reason, the citations for and against) or the pin (title, note). A way gone more than once for one
reason is one line with its ``count``.

States (colour and line on the screen): ``adopted`` (a person adopted or made it), ``ai`` (the AI found
grounds for it), ``hypothesis`` (weighed, no grounds yet), ``closed`` (looked at and dropped).

The axis is order only: ``order`` is the point's time in microseconds (UTC) or the time of the points
next to it; points whose only time has no zone (``tz_conf = ambiguous``) go to ``undated``. A tool call
is not a point: the many calls of a session collapse into the clues they started from and found.

This module reads the analysis database and asks ``store.query`` for the evidence (rule 1).
"""
from __future__ import annotations

import json
import math
import time
from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from casestrata.core import actors as actors_mod
from casestrata.core import digest, ids, normalize, timeliner
from casestrata.core.errors import CaseStrataError
from casestrata.core.query import search as text_search
from casestrata.core.store import query as store_query

STATES = ("adopted", "ai", "hypothesis", "closed")
# kill chain stages (MITRE ATT&CK tactics, in order); a step's free-text stage is read into one of them
STAGES = ("reconnaissance", "initial_access", "execution", "persistence", "privilege_escalation", "defense_evasion",
          "credential_access", "discovery", "lateral_movement", "collection", "command_and_control", "exfiltration",
          "impact")
STAGE_WORDS = {
    "reconnaissance": ("recon", "정찰", "스캔"),
    "initial_access": ("initial", "침투", "최초", "phish", "피싱", "access"),
    "execution": ("execut", "실행"),
    "persistence": ("persist", "지속", "상주"),
    "privilege_escalation": ("privilege", "escalat", "권한"),
    "defense_evasion": ("evasion", "회피", "삭제", "clear"),
    "credential_access": ("credential", "자격", "계정 탈취", "dump"),
    "discovery": ("discover", "탐색", "정보 수집"),
    "lateral_movement": ("lateral", "횡이동", "측면"),
    "collection": ("collect", "수집"),
    "command_and_control": ("command", "c2", "명령", "제어"),
    "exfiltration": ("exfil", "유출"),
    "impact": ("impact", "ransom", "랜섬", "암호화", "파괴", "영향"),
}
EVIDENCE_KINDS = ("ev", "fs", "usn")
# a record of the board that is named and is not there any more: said as what it was, not by its ID
GONE = {"step": "킬체인 단계(없어짐)", "pin": "핀(없어짐)", "chain": "킬체인(없어짐)"}
LABEL_MAX = 120
CLAIM_CITES = 5          # citations of a hypothesis a point's claim names (their counts are whole)


def stage_of(text: str | None) -> str | None:
    """A step's stage as one of ``STAGES``; None when the words name none of them."""
    if not text:
        return None
    low = text.lower().replace("-", "_").replace(" ", "_")
    if low in STAGES:
        return low
    low = text.lower()
    for stage, words in STAGE_WORDS.items():
        if any(word in low for word in words):
            return stage
    return None


def _kind(ref: str) -> str:
    return ref.split(":", 1)[0]


def _json(text: str | None) -> list[str]:
    try:
        found = json.loads(text or "[]")
    except ValueError:
        return []
    return [r for r in found if isinstance(r, str)] if isinstance(found, list) else []


def canonical(ref: str, hosts: Mapping[str, str]) -> str:
    """A reference as the map names its point. A host is one point however it was written: in lower
    case, and under the name the evidence gives it when what was written is another name of it
    (``store.query.host_names``: its full name, an alias) or its name with a domain after it."""
    kind, _, value = ref.partition(":")
    if kind != "host":
        return ref
    name = value.strip().lower()
    found = hosts.get(name) or hosts.get(name.split(".", 1)[0])
    return f"host:{found or name}"


def _short(text: Any, limit: int = LABEL_MAX) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _plain(text: Any) -> str:
    """Text with its runs of white space as one space: the same reason written twice is one reason."""
    return " ".join(str(text or "").split())


def _evidence_time(evidence: Any, ref: str) -> dict[str, Any] | None:
    """Time, zone confidence, host and a label of a citation; None when it is gone."""
    try:
        kind = ids.parse_cite(ref).kind
        row = store_query.get_event(evidence, ref) if kind == "ev" else (
            store_query.get_file(evidence, ref) if kind == "fs" else None)
    except CaseStrataError:
        return None
    if row is None:
        return None
    if kind == "ev":
        # the record wrote no year: whatever year the time has was the file's date or a person's, and said
        no_year = timeliner.yearless(row.get("ts_raw")) is not None
        return {"ts_us": row.get("ts_us"), "ts_naive_us": row.get("ts_naive_us"), "tz_conf": row.get("tz_conf"),
                "tz_basis": row.get("tz_basis"), "host": row.get("host") or None, "no_year": no_year,
                "label": _short(row.get("summary") or row.get("artifact") or ref)}
    times = [v for k, v in row.items() if k.endswith("_us") and isinstance(v, int)]
    return {"ts_us": min(times) if times else None, "ts_naive_us": None, "tz_conf": "exact" if times else None,
            "tz_basis": None, "host": row.get("host") or None, "label": _short(row.get("name") or row.get("path") or ref)}


TIES_SHOWN = 6           # values two linked steps share that a point's claim names, the rarest first
TIED_LINKS_MAX = 60      # links whose events are compared on one map
# Records the index offers for a value that are looked at to count it. A limit on the time a map takes, not on
# what is a tie: past it the count is of those, said as "at least", and comes after the values counted whole.
COUNT_CAP = 50_000
COUNT_BUDGET_S = 2.0     # what one map spends counting; the next map counts what is left (what is counted is kept)
# A value names something when its field is of these types in the field dictionary (normalize/fields.yaml): an
# account, an address, a name, a path, a hash, a keyword or a text. Of the numbers, a process ID alone: a count
# of bytes or a record's own number alike in two events ties nothing.
_NAMING = frozenset({"account", "ip", "name", "path", "hash", "keyword", "text"})
_NAMING_NUMBERS = ("pid", "parent_pid")
# what kind of record an event is, not what it is of: two logons share their code and are not one thing
_KIND = frozenset({"event_type", "event_code", "cloud_action"})
# what names a thing on one host only: the same process ID or logon session on two hosts is two things
_HOST_BOUND = frozenset({"pid", "parent_pid", "session_id"})
_HOST = "host"


def _naming_columns() -> tuple[str, ...]:
    fields = normalize.default().fields
    return tuple(c for c in store_query.COLUMNS if c in fields and c not in _KIND and fields[c].type in _NAMING)


def _values(row: Mapping[str, Any]) -> dict[Any, tuple[list[str], Any]]:
    """The values of a normalized event that name something, folded value -> (the fields it is in, the value
    as the event has it): its columns and attrs as the mapping of its artifact read them, so a syslog line, a
    CSV row and a JSON record are compared alike whatever their encoding and size, and its host."""
    fields = normalize.default().fields
    out: dict[Any, tuple[list[str], Any]] = {}
    for name, value in [(c, row.get(c)) for c in store_query.COLUMNS] + list((row.get("attrs") or {}).items()):
        spec = fields.get(name)
        if spec is None or name in _KIND or value is None or isinstance(value, bool):
            continue
        if isinstance(value, int):
            if name in _NAMING_NUMBERS:
                out.setdefault(value, ([], value))[0].append(name)
        elif isinstance(value, str) and spec.type in _NAMING and len(value.strip()) >= 2:
            # folded as the count folds it (ASCII letters), so two values told alike are counted alike
            out.setdefault(text_search.fold(value.strip()), ([], value.strip()))[0].append(name)
    if row.get("host"):
        out[(_HOST, text_search.fold(row["host"]))] = ([_HOST], row["host"])
    return out


_TIES_KEPT: dict[str, Any] = {}


def _tie_cache(evidence: Any) -> dict[str, Any]:
    """What ``ties`` read and counted, kept from one map to the next while the evidence stays as it was (an
    event's values, a value's count and the case's total change only when records are written or taken away),
    and the time this map may spend counting. One case at a time, told by its evidence file and its state."""
    mark = tuple(evidence.execute(
        "SELECT (SELECT value FROM meta WHERE key = 'case_uid'), (SELECT value FROM meta WHERE key = 'generation'), "
        "(SELECT count(*) FROM streams WHERE sealed = 1), (SELECT coalesce(max(raw_id), 0) FROM records_raw)").fetchone())
    mark += tuple(row[2] for row in evidence.execute("PRAGMA database_list") if row[1] == "main")
    kept = _TIES_KEPT.get("kept")
    if kept is None or kept["mark"] != mark:
        kept = {"mark": mark, "rows": {}, "counts": {}, "total": {}}
        _TIES_KEPT["kept"] = kept         # a new one, not the old one emptied: a map still on the old one keeps it
    return {"rows": kept["rows"], "counts": kept["counts"], "total": kept["total"],
            "until": time.monotonic() + COUNT_BUDGET_S}


def _rank(tie: dict[str, Any]) -> tuple[int, int]:
    """Counted whole first, the rarest first; then those counted in part (at least); then those not counted."""
    if tie["records"] is None:
        return (2, 0)
    return (0 if tie["whole"] else 1, tie["records"])


def ties(evidence: Any, a: str, b: str, *, cache: dict[str, Any] | None = None) -> dict[str, Any]:
    """What two cited events hold alike: the values of both that name something (``_values``), each with the
    fields it is in on each side and how many raw records of the case have an event that holds it, the rarest
    first (``TIES_SHOWN``), and how many records the case has (``total``). Nothing is left out for being common:
    the rarer a value, the more it says the two events belong together, and the count with the total is said
    so a person weighs it in a case of four records or of a million. A process ID or a logon session ties two
    events on one host only, and is counted on it. A count that is not whole says why (``why``): "cap" (the
    index's first ``COUNT_CAP`` records taken), "index" (fewer than the records of the two events themselves:
    the mapping wrote the value otherwise than the record, and the count is those, at least), "budget" (the
    map had no time left; the next map counts it), "no_terms" or "error" (``records`` None). Machine compared:
    a value alike is no proof of the step, and none alike is said, not hidden. ``compared`` False when either
    is no event of the case (a file system row)."""
    cache = {} if cache is None else cache
    rows: dict[str, Any] = cache.setdefault("rows", {})
    asked = [cite for cite in (a, b) if cite not in rows]
    if asked:
        found_rows = store_query.events_of(evidence, asked)
        for cite in asked:
            rows[cite] = found_rows.get(cite)
    if rows[a] is None or rows[b] is None:
        return {"compared": False, "why": "not_event"}
    total = cache.setdefault("total", {})
    if "records" not in total:
        total["records"] = text_search.records_total(evidence)
    counts: dict[Any, Any] = cache.setdefault("counts", {})
    until = cache.get("until", math.inf)
    mine, theirs = _values(rows[a]), _values(rows[b])
    host = rows[a].get("host") or None
    same_host = host is not None and host == rows[b].get("host")
    shared = mine.keys() & theirs.keys()
    # the records the two events are of: every value they share is in these at least
    (floor,) = evidence.execute("SELECT count(DISTINCT raw_id) FROM events WHERE event_uid IN (?, ?)",
                                (bytes(ids.parse_cite(a).uid), bytes(ids.parse_cite(b).uid))).fetchone() \
        if shared else (0,)
    found = []
    for key in shared:
        (here, shown), (there, _) = mine[key], theirs[key]
        bound = bool((set(here) | set(there)) & _HOST_BOUND)
        if bound and not same_host:
            continue
        counted = (key, host if bound else None)
        held = counts.get(counted)
        if held is None and time.monotonic() < until:
            if isinstance(key, tuple):                                  # the host
                held = text_search.Held(text_search.records_on_host(evidence, shown), True)
            else:
                columns = _NAMING_NUMBERS if isinstance(key, int) else _naming_columns()
                held = text_search.records_holding(evidence, shown, columns=columns, cap=COUNT_CAP,
                                                   host=host if bound else None)
            if held.why != "error":                   # one the index refused is asked again by the next map
                counts[counted] = held
        records, whole, why = held or text_search.Held(None, False, "budget")
        if records is not None and records < floor:   # the value's own records not among those counted
            records, whole, why = floor, False, why if why == "cap" else "index"
        found.append({"value": shown if isinstance(shown, str) else str(shown), "field": ", ".join(here),
                      "other_field": ", ".join(there), "records": records, "whole": whole, "why": why})
    found.sort(key=lambda t: (*_rank(t), t["field"], t["value"]))
    return {"compared": True, "shared": found[:TIES_SHOWN], "more": max(0, len(found) - TIES_SHOWN),
            "total": total["records"], "count_cap": COUNT_CAP}


def _latest_decisions(analysis: Any) -> dict[tuple[str, str], tuple[str, str]]:
    """(target kind, id) -> (decision, approval uid) of its latest approval that is not revoked."""
    revoked = {r[0] for r in analysis.execute(
        "SELECT json_extract(digest_input, '$.proposal.revokes') FROM approvals WHERE decision = 'revoke'") if r[0]}
    out: dict[tuple[str, str], tuple[str, str]] = {}
    for kind, target, decision, uid in analysis.execute(
            "SELECT target_kind, target_id, decision, approval_uid FROM approvals ORDER BY seq"):
        if decision == "revoke":
            out.pop((kind, target), None)
        elif uid not in revoked:
            out[(kind, target)] = (decision, uid)
    return out


def adopted_steps(evidence: Any, analysis: Any) -> set[str]:
    """The kill chain steps adopted as the board says it: written by a person, or the step or its whole chain
    adopted by an approval in force (not revoked, its evidence unchanged). The map, the attack flow, the
    report's checklist and the attack areas count by this one rule. (They read the latest decision of the
    step alone: an adoption gone stale was one, a chain adopted whole was none of its steps.)"""
    rows = analysis.execute("SELECT s.step_uid, c.chain_uid, s.origin FROM chain_steps s JOIN causal_chains c "
                            "ON c.chain_id = s.chain_id").fetchall()
    states = digest.states_of(evidence, analysis, [("chain_step", uid) for uid, _, _ in rows]
                              + [("chain", chain) for _, chain, _ in rows])

    def live(kind: str, uid: str) -> bool:
        state = states.get((kind, uid))
        return state is not None and state["decision"] == "adopt" and not state["stale"]
    return {uid for uid, chain, origin in rows if origin == "human" or live("chain_step", uid) or live("chain", chain)}


def version(analysis: Any, evidence: Any = None) -> str:
    """A token that changes whenever something the map shows changes (the screen polls it, E5). The
    evidence side counts too: a host's time zone moves points off the undated lane (E9)."""
    ev = "" if evidence is None else ".".join(str(v) for v in evidence.execute(
        "SELECT (SELECT value FROM meta WHERE key = 'generation'), "
        "(SELECT coalesce(max(rev), 0) || '.' || count(finished_at) FROM interp_revisions), "
        "(SELECT count(*) FROM streams WHERE sealed = 1)").fetchone())
    parts = analysis.execute(
        "SELECT (SELECT coalesce(max(step_id), 0) FROM explore_steps), (SELECT coalesce(max(seq), 0) FROM approvals), "
        "(SELECT coalesce(max(updated_at), '') FROM inv_hypotheses), (SELECT count(*) FROM inv_hypotheses), "
        "(SELECT coalesce(sum(rev), 0) || '.' || count(*) FROM chain_steps), "
        "(SELECT coalesce(sum(rev), 0) || '.' || count(*) FROM chain_links), "
        "(SELECT coalesce(sum(rev), 0) || '.' || count(*) FROM pins), "
        "(SELECT coalesce(max(updated_at), '') || '.' || count(*) FROM actors), (SELECT count(*) FROM actor_members), "
        "(SELECT coalesce(max(updated_at), '') FROM focus_state), (SELECT count(*) FROM review_notes)").fetchone()
    return ":".join([*(str(p) for p in parts), ev])


def build(evidence: Any, analysis: Any, *, compare: bool = True) -> dict[str, Any]:
    """The map. ``compare`` False: the links' events are not compared (``ties``), for a reader that does not
    show them (the flow, a report, a seal), so it does not wait on the counting."""
    latest = _latest_decisions(analysis)
    decisions = {k: v[0] for k, v in latest.items()}

    def item(kind: str, uid: str) -> dict[str, Any]:
        """A record behind a point or line, with the approval a person would revoke."""
        found = latest.get((kind, uid))
        return {"kind": kind, "id": uid, "decision": found[0] if found else None,
                "approval_uid": found[1] if found else None}
    points: dict[str, dict[str, Any]] = {}
    lines: list[dict[str, Any]] = []
    first_seen: dict[str, int] = {}

    def point(ref: str, kind: str, seen: int | None = None, **fields: Any) -> dict[str, Any]:
        found = points.get(ref)
        if found is None:
            # no label given, or none to give (``label=None``): the reference is its name
            found = points[ref] = {"id": ref, "kind": kind, "label": fields.pop("label", None) or ref, "state": "ai",
                                   "order": None, "time": None, "star": False, "actors": [], "evidence_count": 0,
                                   "why": {}, "steps": []}
        found.update({k: v for k, v in fields.items() if v is not None})
        if seen is not None and ref not in first_seen:
            first_seen[ref] = seen
        return found

    # 1. the AI's steps: the clues it started from are points; what it found joins them when it is a point
    steps = analysis.execute("SELECT step_id, tool_name, from_refs, because, found_refs, found_count, dead_end "
                             "FROM explore_steps ORDER BY step_id").fetchall()
    hosts = store_query.host_names(evidence)
    # A step of a chain and a pin are the record they cite: named as where a look started (``step:stp_...``),
    # they are that record's point, not a point of their own with an ID for a name.
    cited = {f"step:{uid}": cite for uid, cite in analysis.execute("SELECT step_uid, cite FROM chain_steps")}
    cited.update((f"pin:{uid}", cite) for uid, cite in analysis.execute("SELECT pin_uid, cite FROM pins"))
    # A chain cites no one record: it is a point of its own, by the name a person reads it under.
    chains = {f"chain:{uid}": _short(name) for uid, name in analysis.execute("SELECT chain_uid, name FROM causal_chains")}

    def refs(text: str | None) -> list[str]:
        return list(dict.fromkeys(cited.get(ref) or canonical(ref, hosts) for ref in _json(text)))
    starts = {ref for row in steps for ref in refs(row[2])}
    # The same way gone again is one line that says how often: a look from one record to another with one
    # tool for one reason, and a look that found nothing from the same records for one reason (whatever the
    # tool: seven searches for the same thing were seven crosses beside each other).
    ways: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    ends: dict[tuple[tuple[str, ...], str], dict[str, Any]] = {}

    def way(source: str, target: str, tool: str, because: str | None, state: str, step_id: int) -> None:
        key = (source, target, tool, _plain(because))
        line = ways.get(key)
        if line is None:
            line = ways[key] = {"from": source, "to": target, "kind": "explore", "tool": tool, "because": because,
                                "state": state, "step": step_id, "count": 0}
            lines.append(line)
        line["count"] += 1
    for step_id, tool, from_text, because, found_text, count, dead in steps:
        froms, found = refs(from_text), refs(found_text)
        for ref in froms:
            point(ref, "evidence" if _kind(ref) in EVIDENCE_KINDS else "entity", step_id,
                  label=chains.get(ref) or GONE.get(_kind(ref)))["steps"].append(step_id)
        made = [r for r in found if _kind(r) == "hyp" or r in starts]
        for ref in made:
            point(ref, "hypothesis" if _kind(ref) == "hyp" else (
                "evidence" if _kind(ref) in EVIDENCE_KINDS else "entity"), step_id)
            if _kind(ref) == "hyp" and because:
                points[ref]["why"].setdefault("considered", because)
        for source in froms:
            for target in made:
                if target != source:
                    way(source, target, tool, because, "ai", step_id)
        if dead and froms:
            said = _plain(because) or _plain(tool)        # a reason of spaces alone is none: the tool names it
            key = (tuple(sorted(froms)), said)
            end = ends.get(key)
            if end is None:
                # named by the first look of them: the point is the same one as more looks join it
                ref = f"dead:{step_id}"
                end = ends[key] = point(ref, "dead_end", step_id, label=_short(said), state="closed")
                end.update(step_ids=[], tools={})
                end["ways"] = [{"from": source, "to": ref, "kind": "explore", "tool": tool, "because": because,
                                "state": "closed", "step": step_id, "count": 0} for source in froms]
                lines.extend(end["ways"])
            end["step_ids"].append(step_id)
            end["tools"][tool] = end["tools"].get(tool, 0) + 1
            for line in end["ways"]:
                line["count"] += 1
        if froms and not dead and count and not made:
            for source in froms:
                points[source]["evidence_count"] += count
    for end in ends.values():
        tools = [{"tool": tool, "count": n} for tool, n in sorted(end["tools"].items(), key=lambda kv: -kv[1])]
        for line in end.pop("ways"):
            line["tools"] = tools
        end.update(tools=tools, repeat_count=len(end["step_ids"]), steps=list(end["step_ids"]))

    # 2. hypotheses: open, supported by the AI, dropped, or accepted by a person
    # What a point stands for in the case (``claim``): the step of a kill chain, the hypothesis or the pin
    # it is, in the words written of it. How the AI came to the point is beside it, not in its place.
    for uid, title, statement, status, reason, parent in analysis.execute(
            "SELECT h.hypothesis_uid, h.title, h.statement, h.status, h.status_reason, p.hypothesis_uid "
            "FROM inv_hypotheses h LEFT JOIN inv_hypotheses p ON p.hypothesis_id = h.parent_id ORDER BY h.hypothesis_id"):
        ref = f"hyp:{uid}"
        found = point(ref, "hypothesis", label=_short(title))
        found.setdefault("items", []).append(item("hypothesis", uid))
        found["claim"] = {"source": "hypothesis", "summary": title, "detail": statement, "technique": None,
                          "stage": None, "status": status, "basis": [reason] if reason else [],
                          "citations": {"supports": 0, "refutes": 0, "cites": []}}
        decision = decisions.get(("hypothesis", uid))
        found["state"] = ("adopted" if decision == "accept" else "closed" if decision == "reject" or status in (
            "refuted", "inconclusive") else "ai" if status == "supported" else "hypothesis")
        if status in ("refuted", "inconclusive") and reason:
            found["why"]["closed"] = reason
        if parent:
            lines.append({"from": f"hyp:{parent}", "to": ref, "kind": "hypothesis", "state": found["state"]})
    for target_id, cite_key, stance in analysis.execute(
            "SELECT target_id, cite, stance FROM inv_citations WHERE target_kind = 'hypothesis'"):
        ref = f"hyp:{target_id}"
        if ref in points:
            point(cite_key, "evidence")
            lines.append({"from": cite_key, "to": ref, "kind": "hypothesis", "stance": stance,
                          "state": points[ref]["state"]})
            # a point a look made of a uid no hypothesis has (a citation left behind) has no claim to count in
            claim = points[ref].get("claim")
            if claim is None:
                continue
            cited_by = claim["citations"]
            if stance in ("supports", "refutes"):
                cited_by[stance] += 1
            if len(cited_by["cites"]) < CLAIM_CITES and cite_key not in cited_by["cites"]:
                cited_by["cites"].append(cite_key)

    # 3. the board: pins and chain steps are evidence points; chain links are lines with a basis
    for uid, cite_key, title, note, tag, origin in analysis.execute(
            "SELECT pin_uid, cite, title, note, tag, origin FROM pins ORDER BY pin_id"):
        found = point(cite_key, "evidence", label=_short(title))
        if origin == "human" or decisions.get(("pin", uid)) == "adopt":
            found["state"] = "adopted"
        found.setdefault("items", []).append(item("pin", uid))
        found.setdefault("claim", {"source": "pin", "summary": title, "detail": note, "technique": None, "stage": None,
                                   "tag": tag, "basis": [], "citations": {"cites": [cite_key]}})
    step_of: dict[str, str] = {}
    band_rows: list[tuple[str, str, str | None, str]] = []
    taken = adopted_steps(evidence, analysis)
    for uid, cite_key, title, summary, technique, stage, origin in analysis.execute(
            "SELECT step_uid, cite, title, summary, technique, stage, origin FROM chain_steps ORDER BY chain_id, position"):
        found = point(cite_key, "evidence", label=_short(title))
        adopted = uid in taken
        if adopted:
            found["state"] = "adopted"
        found.setdefault("items", []).append(item("chain_step", uid))
        step_of[uid] = cite_key
        band_rows.append((uid, cite_key, stage_of(stage) or stage_of(title), "adopted" if adopted else "ai"))
        if found.get("claim", {}).get("source") != "chain_step":      # the first step of the record; over its pin
            found["claim"] = {"source": "chain_step", "summary": title, "detail": summary, "technique": technique,
                              "stage": stage_of(stage) or stage_of(title) or stage, "basis": [],
                              "citations": {"cites": [cite_key]}}
    tie_cache = _tie_cache(evidence) if compare else None
    tied_links = 0
    for uid, source, target, basis, rationale, origin in analysis.execute(
            "SELECT l.link_uid, f.step_uid, t.step_uid, l.basis, l.rationale, l.origin FROM chain_links l "
            "JOIN chain_steps f ON f.step_id = l.from_step_id JOIN chain_steps t ON t.step_id = l.to_step_id"):
        adopted = origin == "human" or decisions.get(("chain_link", uid)) == "adopt"
        lines.append({"from": step_of[source], "to": step_of[target], "kind": "chain", "link": uid, "basis": basis,
                      "because": rationale, "state": "adopted" if adopted else "ai", "item": item("chain_link", uid)})
        for end in (step_of[source], step_of[target]):                # how the step is tied to the ones beside it
            tied = points[end]["claim"]["basis"]
            if basis and basis not in tied:
                tied.append(basis)
        # what the link says and what the two records hold alike, on both steps' claims (the screen's "핵심 근거")
        alike = ({"compared": False, "why": "not_asked"} if tie_cache is None
                 else ties(evidence, step_of[source], step_of[target], cache=tie_cache) if tied_links < TIED_LINKS_MAX
                 else {"compared": False, "why": "too_many_links", "links_max": TIED_LINKS_MAX})
        tied_links += 1
        for end, other, way in ((step_of[source], step_of[target], "next"), (step_of[target], step_of[source], "previous")):
            points[end]["claim"].setdefault("links", []).append(
                {"way": way, "other": other, "basis": basis, "because": rationale,
                 "state": "adopted" if adopted else "ai", "ties": alike})

    # 4. time: evidence points carry their own; the rest take the time of the points next to them
    undated: list[str] = []
    for ref, found in points.items():
        if found["kind"] != "evidence":
            continue
        time = _evidence_time(evidence, ref)
        if time is None:
            found["missing"] = True
            continue
        found["time"] = time
        if found["label"] == ref:
            found["label"] = time["label"]
        if time["ts_us"] is not None:
            found["order"] = time["ts_us"]
        elif time["tz_conf"] == "ambiguous":
            undated.append(ref)
    neighbours: dict[str, set[str]] = defaultdict(set)
    for line in lines:
        neighbours[line["from"]].add(line["to"])
        neighbours[line["to"]].add(line["from"])
    for _ in range(3):   # a hypothesis next to an entity next to evidence: a few rounds reach it
        for ref, found in points.items():
            if found["order"] is None and ref not in undated:
                near = [points[n]["order"] for n in neighbours[ref] if n in points and points[n]["order"] is not None]
                if near:
                    found["order"] = min(near)

    # 5. attackers, and the observation points (the first clue of each connected part)
    listed = actors_mod.listing(analysis)
    for actor in listed:
        decision = decisions.get(("actor", actor["actor_uid"]))
        actor["state"] = "adopted" if decision == "adopt" else "ai"
        actor["item"] = item("actor", actor["actor_uid"])
        if decision == "adopt":
            state = digest.state_of(evidence, analysis, "actor", actor["actor_uid"])
            actor["stale"] = bool(state and state["stale"])
        for member in actor["members"]:
            refs = [member, step_of.get(member[5:])] if member.startswith("step:") else [member]
            for ref in refs:
                if ref in points and actor["actor_uid"] not in points[ref]["actors"]:
                    points[ref]["actors"].append(actor["actor_uid"])
    parent = {ref: ref for ref in points}

    def root(ref: str) -> str:
        while parent[ref] != ref:
            parent[ref] = parent[parent[ref]]
            ref = parent[ref]
        return ref
    for line in lines:
        if line["from"] in parent and line["to"] in parent:
            parent[root(line["from"])] = root(line["to"])
    parts: dict[str, list[str]] = defaultdict(list)
    for ref in points:
        if points[ref]["kind"] != "dead_end":
            parts[root(ref)].append(ref)
    for members in parts.values():
        seen = [r for r in members if r in first_seen]
        star = min(seen, key=lambda r: first_seen[r]) if seen else min(
            members, key=lambda r: (points[r]["order"] is None, points[r]["order"] or 0, r))
        points[star]["star"] = True

    # 6. the kill chain band of each attacker (and one of points no attacker holds)
    bands: dict[str | None, list[dict[str, Any]]] = defaultdict(list)
    for uid, cite_key, stage, state in band_rows:
        owners = points[cite_key]["actors"] or [None]
        for owner in owners:
            bands[owner].append({"stage": stage, "step": uid, "ref": cite_key, "state": state,
                                 "order": points[cite_key]["order"]})
    return {
        "points": list(points.values()),
        "lines": lines,
        "actors": listed,
        "bands": [{"actor": owner, "stages": sorted(rows, key=lambda r: (r["order"] is None, r["order"] or 0))}
                  for owner, rows in bands.items()],
        "stages": list(STAGES),
        "undated": undated,
        "version": version(analysis, evidence),
    }


def record(evidence: Any, analysis: Any, *, found: dict[str, Any] | None = None) -> dict[str, Any]:
    """What a person has fixed of the investigation, in canonical order: the adopted points, the adopted
    lines between them, the adopted attackers, and the evidence behind the points (its stream). A report
    seal stores this and its hash (Phase E, E10a); when it changes after the seal, the seal is stale.
    ``found``: the map built in the same reading, when the caller has it."""
    found = build(evidence, analysis, compare=False) if found is None else found
    points = sorted(({"id": p["id"], "kind": p["kind"], "label": p["label"], "order": p["order"],
                      "actors": sorted(p["actors"])} for p in found["points"] if p["state"] == "adopted"),
                    key=lambda p: (p["order"] is None, p["order"] or 0, p["id"]))
    kept = {p["id"] for p in points}
    lines = sorted(({"from": l["from"], "to": l["to"], "basis": l.get("basis")} for l in found["lines"]
                    if l["kind"] == "chain" and l["state"] == "adopted" and l["from"] in kept and l["to"] in kept),
                   key=lambda l: (l["from"], l["to"]))
    actors = sorted(({"actor_uid": a["actor_uid"], "name": a["name"], "members": sorted(a["members"])}
                     for a in found["actors"] if a["state"] == "adopted"), key=lambda a: a["actor_uid"])
    evidence_rows = []
    for p in points:
        if p["kind"] != "evidence" or not p["id"].startswith("ev:"):
            continue
        row = store_query.get_event(evidence, p["id"])
        if row is not None:
            evidence_rows.append({"cite": p["id"], "stream": row.get("stream"), "host": row.get("host") or None,
                                  "ts_us": row.get("ts_us"), "tz_conf": row.get("tz_conf")})
    bands = [{"actor": b["actor"], "stages": [{"stage": c["stage"], "ref": c["ref"], "order": c["order"]}
                                               for c in b["stages"] if c["state"] == "adopted"]}
             for b in found["bands"]]
    bands = sorted((b for b in bands if b["stages"]), key=lambda b: b["actor"] or "")
    latest = _latest_decisions(analysis)
    iocs = sorted(({"type": t, "value": v, "cite": c} for uid, t, v, c, origin in analysis.execute(
        "SELECT annotation_uid, ioc_type, ioc_value, cite, origin FROM annotations WHERE ioc_type IS NOT NULL")
        if origin == "human" or latest.get(("annotation", uid), ("",))[0] == "adopt"),
        key=lambda i: (i["type"], i["value"], i["cite"] or ""))
    return {"points": points, "lines": lines, "actors": actors, "evidence": evidence_rows, "bands": bands,
            "iocs": iocs}
