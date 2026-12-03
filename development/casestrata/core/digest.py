"""What a person sees and approves: the digest input (design spec 10.4), its value, and staleness (10.6).

``digest_input`` is built from the current state of the case for one target and one decision:

    {"v": 1,
     "target": {"kind", "id", "rev", "body_sha256"},
     "decision",
     "citations": [{"cite", "rev", "stance"}],          # rev: the event's interp_rev now, None if gone
     "checks": [{"expectation", "run", "result"}],       # the latest run of each expectation
     "units": [{"unit", "basis", "streams", "worst", "warnings", "manifests"}],
     "policy_hash", "norm_hash"}

The scope is the evidence the target cites, the checks it refers to and the log units that evidence
belongs to. Nothing from the rest of the case goes in, so a new import into an unrelated log unit
leaves every approval as it was (10.6).

The screen that asks for a judgment draws from ``review()`` and sends back ``view_digest``; the
approval compares it with a digest recomputed inside its write transaction (10.5). An approval is
stale when the digest of its target, recomputed now, differs from the one it sealed.

The gaps of a log unit go into the input as sums the store computes for each kind of gap (``gap_sums``:
how many, the first start and the last end, how many have each end, and the sum of the starts and of
the ends, each modulo a prime), not as the list of every gap (patch 4: a unit of 50,000 gaps was read,
sorted and written out for every judgment). A gap added, taken away or moved changes them. An approval
made before holds the list in its input and is recomputed in that form (``_lists_gaps``): none goes
stale by the change of form. ``states_of`` gives the judgments of many targets in one reading of the
approvals.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections.abc import Iterable, Mapping
from typing import Any

from casestrata.core import ids
from casestrata.core import policy as policy_mod
from casestrata.core import seal as seal_mod
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.seal import DIGEST_VERSION, canonical, digest_of

STATE_ORDER = ("completed", "partial", "rebuilding", "running", "pending", "cancelled", "failed", "blocked",
               "parser_missing", "unsupported")
REVIEW_KINDS = ("hypothesis", "expectation")
BOARD_KINDS = ("pin", "annotation", "chain", "chain_step", "chain_link")
JOB_KINDS = ("evidence_root", "source_manifest", "ingest_request", "reinterpretation")
PROPOSAL_KINDS = ("allowlist", *JOB_KINDS)


def _sha(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _keep(bodies: dict[str, Any] | None, body: Any) -> str:
    """The hash of a target's body; the body itself is kept for the screen that asks (``review``)."""
    if bodies is not None:
        bodies["body"] = body
    return _sha(body)


def _missing(kind: str, target_id: str) -> CaseStrataError:
    return CaseStrataError("E_NOT_FOUND", f"그런 {kind}이(가) 없습니다", {"target_id": str(target_id)[:80]})


def _json(text: str | None) -> Any:
    """Stored JSON for a digest: floats (scores computed by the engine) become their repr, since the
    canonical form takes integers only."""
    return None if text is None else _no_floats(json.loads(text))


def _no_floats(value: Any) -> Any:
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, dict):
        return {k: _no_floats(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_no_floats(v) for v in value]
    return value


# --- targets -------------------------------------------------------------------------------------

def _citations(analysis: sqlite3.Connection, targets: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    out = []
    for kind, target_id in targets:
        out += analysis.execute("SELECT cite, stance FROM inv_citations WHERE target_kind = ? AND target_id = ? "
                                "ORDER BY citation_id", (kind, target_id)).fetchall()
    return out


def _target(evidence: sqlite3.Connection, analysis: sqlite3.Connection, kind: str, target_id: str,
            proposal: Mapping[str, Any] | None, bodies: dict[str, Any] | None = None,
            record: Mapping[str, Any] | None = None
            ) -> tuple[dict[str, Any], list[tuple[str, str]], list[dict[str, Any]]]:
    """(target block, citations as (cite, stance), checks)."""
    checks: list[dict[str, Any]] = []
    if kind == "hypothesis":
        row = analysis.execute("SELECT h.hypothesis_id, h.rev, h.title, h.statement, h.status, h.status_reason, "
                               "p.hypothesis_uid FROM inv_hypotheses h LEFT JOIN inv_hypotheses p "
                               "ON p.hypothesis_id = h.parent_id WHERE h.hypothesis_uid = ?", (target_id,)).fetchone()
        if row is None:
            raise _missing(kind, target_id)
        hid, rev, title, statement, status, reason, parent = row
        expectations = [r[0] for r in analysis.execute(
            "SELECT expectation_uid FROM inv_expectations WHERE hypothesis_id = ? ORDER BY expectation_id", (hid,))]
        cites = _citations(analysis, [("hypothesis", target_id)] + [("expectation", e) for e in expectations])
        checks = [_latest_run(analysis, e) for e in expectations]
        body = {"title": title, "statement": statement, "status": status, "status_reason": reason, "parent": parent,
                "expectations": expectations}
        return {"kind": kind, "id": target_id, "rev": rev, "body_sha256": _keep(bodies, body)}, cites, checks
    if kind == "expectation":
        row = analysis.execute("SELECT description, polarity, template_id, params_json, predicate_json "
                               "FROM inv_expectations WHERE expectation_uid = ?", (target_id,)).fetchone()
        if row is None:
            raise _missing(kind, target_id)
        body = {"description": row[0], "polarity": row[1], "template_id": row[2], "params": _json(row[3]),
                "predicate": _json(row[4])}
        return ({"kind": kind, "id": target_id, "rev": 1, "body_sha256": _keep(bodies, body)},
                _citations(analysis, [("expectation", target_id)]), [_latest_run(analysis, target_id)])
    if kind == "candidate":
        row = evidence.execute("SELECT kind, target, why, score FROM candidates WHERE candidate_uid = ?",
                               (target_id,)).fetchone()
        if row is None:
            raise _missing(kind, target_id)
        score = None if row[3] is None else round(row[3] * 1_000_000)
        body = {"kind": row[0], "target": row[1], "why": _json(row[2]), "score_micro": score}
        cites = [(row[1], "context")] if _is_cite(row[1]) else []
        return {"kind": kind, "id": target_id, "rev": 0, "body_sha256": _keep(bodies, body)}, cites, checks
    if kind == "pin":
        row = analysis.execute("SELECT rev, cite, title, tag, note FROM pins WHERE pin_uid = ?", (target_id,)).fetchone()
        if row is None:
            raise _missing(kind, target_id)
        body = {"cite": row[1], "title": row[2], "tag": row[3], "note": row[4]}
        return {"kind": kind, "id": target_id, "rev": row[0], "body_sha256": _keep(bodies, body)}, [(row[1], "supports")], checks
    if kind == "annotation":
        row = analysis.execute("SELECT cite, kind, tag, comment, ioc_type, ioc_value FROM annotations "
                               "WHERE annotation_uid = ?", (target_id,)).fetchone()
        if row is None:
            raise _missing(kind, target_id)
        body = dict(zip(("cite", "kind", "tag", "comment", "ioc_type", "ioc_value"), row))
        return {"kind": kind, "id": target_id, "rev": 1, "body_sha256": _keep(bodies, body)}, [(row[0], "context")], checks
    if kind == "chain":
        row = analysis.execute("SELECT chain_id, rev, name, description FROM causal_chains WHERE chain_uid = ?",
                               (target_id,)).fetchone()
        if row is None:
            raise _missing(kind, target_id)
        steps = analysis.execute("SELECT step_uid, rev, cite FROM chain_steps WHERE chain_id = ? ORDER BY position, "
                                 "step_id", (row[0],)).fetchall()
        links = analysis.execute("SELECT link_uid, rev FROM chain_links WHERE chain_id = ? ORDER BY link_id",
                                 (row[0],)).fetchall()
        body = {"name": row[2], "description": row[3], "steps": [[s[0], s[1]] for s in steps],
                "links": [[l[0], l[1]] for l in links]}
        return ({"kind": kind, "id": target_id, "rev": row[1], "body_sha256": _keep(bodies, body)},
                [(s[2], "supports") for s in steps], checks)
    if kind == "chain_step":
        row = analysis.execute("SELECT s.rev, s.position, s.stage, s.cite, s.title, s.summary, c.chain_uid, "
                               "s.technique FROM chain_steps s JOIN causal_chains c ON c.chain_id = s.chain_id "
                               "WHERE s.step_uid = ?", (target_id,)).fetchone()
        if row is None:
            raise _missing(kind, target_id)
        body = dict(zip(("position", "stage", "cite", "title", "summary", "chain"), row[1:7]))
        if row[7] is not None:   # a step with no technique hashes as before: approvals made before it was a column stand
            body["technique"] = row[7]
        return {"kind": kind, "id": target_id, "rev": row[0], "body_sha256": _keep(bodies, body)}, [(row[3], "supports")], checks
    if kind == "chain_link":
        row = analysis.execute("SELECT l.rev, f.step_uid, f.cite, t.step_uid, t.cite, l.basis, l.rationale "
                               "FROM chain_links l JOIN chain_steps f ON f.step_id = l.from_step_id "
                               "JOIN chain_steps t ON t.step_id = l.to_step_id WHERE l.link_uid = ?",
                               (target_id,)).fetchone()
        if row is None:
            raise _missing(kind, target_id)
        body = {"from": row[1], "to": row[3], "basis": row[5], "rationale": row[6]}
        return ({"kind": kind, "id": target_id, "rev": row[0], "body_sha256": _keep(bodies, body)},
                [(row[2], "supports"), (row[4], "supports")], checks)
    if kind == "review_note":
        from casestrata.core import review_notes
        notes = (proposal or {}).get("notes")
        revokes = (proposal or {}).get("revokes")
        if notes is None and isinstance(revokes, str):
            # a revoke names the approval it takes back; the notes are the ones that approval handled
            row = analysis.execute("SELECT json_extract(digest_input, '$.proposal.notes') FROM approvals "
                                   "WHERE approval_uid = ? AND target_kind = 'review_note' AND target_id = ?",
                                   (revokes, target_id)).fetchone()
            notes = json.loads(row[0]) if row and row[0] else None
        if not isinstance(notes, list) or not notes:
            raise CaseStrataError("E_INVALID_PARAMS", "의견 처리 승인에는 의견 목록이 있어야 합니다", {"field": "proposal"})
        if review_notes.batch_target(notes)[0] != target_id:
            raise CaseStrataError("E_INVALID_PARAMS", "대상 ID가 이 의견들을 가리키지 않습니다", {"field": "target_id"})
        body = {"notes": review_notes.bodies(analysis, notes)}
        return {"kind": kind, "id": target_id, "rev": 0, "body_sha256": _keep(bodies, body)}, [], checks
    if kind == "actor":
        row = analysis.execute("SELECT actor_id, rev FROM actors WHERE actor_uid = ?", (target_id,)).fetchone()
        if row is None:
            raise _missing(kind, target_id)
        members = [r[0] for r in analysis.execute("SELECT ref FROM actor_members WHERE actor_id = ? ORDER BY ref",
                                                  (row[0],))]
        body = {"members": members}   # the name and colour are labels: renaming does not unseat an adoption
        return ({"kind": kind, "id": target_id, "rev": row[1], "body_sha256": _keep(bodies, body)},
                [(m, "context") for m in members if _is_cite(m)], checks)
    if kind in PROPOSAL_KINDS:
        if proposal is None:
            raise CaseStrataError("E_INVALID_PARAMS", f"{kind} 승인에는 승인하는 내용이 있어야 합니다",
                                  {"field": "proposal"})
        cites = [(c, "context") for c in proposal.get("cites", ()) if isinstance(c, str)] if kind == "allowlist" else []
        return {"kind": kind, "id": target_id, "rev": 0, "body_sha256": _keep(bodies, proposal)}, cites, checks
    if kind == "report":
        if proposal is None or not isinstance(proposal.get("snapshot_sha256"), str):
            raise CaseStrataError("E_INVALID_PARAMS", "보고서 봉인에는 스냅숏이 있어야 합니다", {"field": "proposal"})
        from casestrata.core import map as map_mod
        # the investigation record as it is now: an adoption revoked after the seal makes the seal stale
        # (E10a). ``record``: the one the caller made in this same state of the case, for the report's body
        record = _sha(map_mod.record(evidence, analysis) if record is None else record)
        body = {"snapshot_sha256": proposal["snapshot_sha256"], "chain_head": proposal.get("chain_head"),
                "record_sha256": record}
        return {"kind": kind, "id": target_id, "rev": 0, "body_sha256": proposal["snapshot_sha256"],
                "chain_head": proposal.get("chain_head")}, [], [{"report": _keep(bodies, body), "record": record}]
    raise CaseStrataError("E_INVALID_PARAMS", "이 대상은 승인할 수 없습니다", {"target_kind": str(kind)[:40]})


def _is_cite(text: Any) -> bool:
    return isinstance(text, str) and text.split(":", 1)[0] in ("ev", "fs", "usn")


def _latest_run(analysis: sqlite3.Connection, expectation_uid: str) -> dict[str, Any]:
    row = analysis.execute("SELECT r.run_id, r.result FROM inv_expectation_runs r JOIN inv_expectations e "
                           "ON e.expectation_id = r.expectation_id WHERE e.expectation_uid = ? "
                           "ORDER BY r.run_id DESC LIMIT 1", (expectation_uid,)).fetchone()
    return {"expectation": expectation_uid, "run": row[0] if row else None, "result": row[1] if row else None}


# --- evidence and units --------------------------------------------------------------------------

def _resolve(evidence: sqlite3.Connection, cite: str) -> tuple[int | None, int | None, int | None]:
    """(interp_rev, stream_id, unit_id) of visible evidence; Nones when it is gone."""
    try:
        parsed = ids.parse_cite(cite)
    except CaseStrataError:
        return None, None, None
    if parsed.kind == "ev":
        row = evidence.execute("SELECT e.interp_rev, e.stream_id, e.unit_id FROM events e JOIN streams s "
                               "ON s.stream_id = e.stream_id WHERE e.event_uid = ? AND s.sealed = 1",
                               (parsed.uid,)).fetchone()
        return (row[0], row[1], row[2]) if row else (None, None, None)
    if parsed.kind in ("fs", "usn"):
        table, column = ("fs_rows", "fs_uid") if parsed.kind == "fs" else ("usn_rows", "usn_uid")
        row = evidence.execute(f"SELECT x.stream_id FROM {table} t JOIN fs_sources x ON x.fs_source_id = t.fs_source_id "
                               f"JOIN streams s ON s.stream_id = x.stream_id WHERE t.{column} = ? AND s.sealed = 1",
                               (parsed.uid,)).fetchone()
        return (0, row[0], None) if row else (None, None, None)
    return None, None, None


def _stream_block(evidence: sqlite3.Connection, stream_ids: Iterable[int]) -> tuple[list[str], str, list[list[Any]]]:
    streams, states, warnings = [], [], []
    for stream_id in sorted(set(stream_ids)):
        row = evidence.execute("SELECT stream_uid, state FROM streams WHERE stream_id = ?", (stream_id,)).fetchone()
        if row is None:
            continue
        cite = ids.format_cite("st", bytes(row[0])) if row[0] is not None else f"stream#{stream_id}"
        streams.append(cite)
        states.append(row[1])
        warnings += [[cite, *w] for w in evidence.execute(
            "SELECT kind, severity, reason, count FROM ingest_warnings WHERE stream_id = ? ORDER BY kind, reason",
            (stream_id,))]
    worst = max(states, key=lambda s: STATE_ORDER.index(s) if s in STATE_ORDER else len(STATE_ORDER), default="none")
    return sorted(streams), worst, sorted(warnings)


def _units(evidence: sqlite3.Connection, resolved: list[tuple[int | None, int | None, int | None]]) -> list[dict]:
    units: dict[str, dict[str, Any]] = {}
    for _rev, stream_id, unit_id in resolved:
        if stream_id is None:
            continue
        if unit_id is None:   # file-system rows: the stream is the unit
            row = evidence.execute("SELECT s.origin, h.name, x.kind, x.scope FROM streams s JOIN fs_sources x "
                                   "ON x.stream_id = s.stream_id JOIN hosts h ON h.host_id = x.host_id "
                                   "WHERE s.stream_id = ?", (stream_id,)).fetchone()
            if row is None:
                continue
            name = f"{row[1]}/{row[2]}/{stream_id}/{row[3]}"
            if name not in units:
                streams, worst, warnings = _stream_block(evidence, [stream_id])
                units[name] = {"unit": name, "basis": "observed" if row[0] == "original" else "none",
                               "streams": streams, "worst": worst, "warnings": warnings, "manifests": []}
            continue
        row = evidence.execute("SELECT h.name, u.artifact, u.channel, u.scope, u.coverage_basis FROM log_units u "
                               "JOIN hosts h ON h.host_id = u.host_id WHERE u.unit_id = ?", (unit_id,)).fetchone()
        name = "/".join(str(v) for v in row[:4])
        if name in units:
            continue
        members = evidence.execute("SELECT stream_id, manifest_id FROM unit_streams WHERE unit_id = ?",
                                   (unit_id,)).fetchall()
        manifests = sorted({m[0] for m in evidence.execute(
            f"SELECT approval_uid FROM source_manifests WHERE manifest_id IN "
            f"({','.join('?' * len(members))})", [m[1] for m in members]).fetchall()}) if members else []
        streams, worst, warnings = _stream_block(evidence, [m[0] for m in members])
        units[name] = {"unit": name, "basis": row[4], "streams": streams, "worst": worst, "warnings": warnings,
                       "manifests": manifests}
    return [units[k] for k in sorted(units)]


def _norm_hash(evidence: sqlite3.Connection, stream_ids: set[int]) -> str:
    if not stream_ids:
        return ""
    marks = ",".join("?" * len(stream_ids))
    found = evidence.execute(f"SELECT DISTINCT i.norm_hash FROM imports i JOIN import_streams s "
                             f"ON s.import_id = i.import_id WHERE s.stream_id IN ({marks})", sorted(stream_ids)).fetchall()
    revs = []
    for norm, scope in evidence.execute("SELECT norm_hash, scope_json FROM interp_revisions WHERE kind = 'renormalize'"):
        try:
            reach = json.loads(scope).get("stream_ids")
        except (ValueError, AttributeError):
            reach = None
        if reach is None or stream_ids & set(reach):   # the whole case, or these streams
            revs.append((norm,))
    return ",".join(sorted({bytes(r[0]).hex() for r in found + revs}))


# --- public --------------------------------------------------------------------------------------

# The gaps of a unit as a digest holds them: of each kind how many there are, where the first begins and
# the last ends, how many have a start and an end, and the sums of their starts and ends (each taken modulo
# a prime, so that the sum of fifty thousand of them stays a number SQLite adds). A gap added, taken away
# or moved changes them. A log cut out of a busy one had fifty thousand gaps: each was read, sorted and
# hashed for every judgment that rests on the unit, at every look at whether it is stale.
GAP_SUMS = ("SELECT kind, count(*), min(start_us), max(end_us), count(start_us), count(end_us), "
            "coalesce(sum(start_us % 1000000007), 0), coalesce(sum(end_us % 998244353), 0) "
            "FROM unit_gaps WHERE unit_id = ? GROUP BY kind ORDER BY kind")


def _judged(evidence: sqlite3.Connection, analysis: sqlite3.Connection, checks: list[dict[str, Any]],
            policy: policy_mod.Policy, gap_lists: bool = False
            ) -> tuple[list[tuple[int | None, int | None, int | None]], list[dict[str, Any]]]:
    """The log units the expectations of ``checks`` are judged on: as ``_resolve`` gives evidence (one
    entry per stream of each unit), and each with the span and the gaps an absence check goes by.

    A check that found nothing cites nothing, so without these an accepted "none there" would stand
    whatever is read into that very log afterwards (10.6). The span and the gaps are there because a
    zone given to the host moves them without adding a stream, and the same check may then answer
    another way.

    The gaps are summed by the database (``gap_sums``, ``GAP_SUMS``). ``gap_lists``: every gap listed
    (``gaps``), as an approval sealed before patch 4 holds them; it is made that way again when that
    approval is looked at, and stands as it was."""
    from casestrata.core import expect

    behind: list[tuple[int | None, int | None, int | None]] = []
    spans: dict[int, dict[str, Any]] = {}
    for check in checks:
        row = analysis.execute("SELECT template_id, params_json, predicate_json FROM inv_expectations "
                               "WHERE expectation_uid = ?", (check.get("expectation"),)).fetchone()
        if row is None:
            continue
        units = expect.judged_units(evidence, row[0], json.loads(row[1] or "{}"),
                                    json.loads(row[2]) if row[2] else None, policy)
        for unit_id in units:
            if unit_id in spans:
                continue
            behind += [(0, stream_id, unit_id) for (stream_id,) in evidence.execute(
                "SELECT stream_id FROM unit_streams WHERE unit_id = ? ORDER BY stream_id", (unit_id,))]
            host, artifact, channel, scope, first, last = evidence.execute(
                "SELECT h.name, u.artifact, u.channel, u.scope, u.first_us, u.last_us FROM log_units u "
                "JOIN hosts h ON h.host_id = u.host_id WHERE u.unit_id = ?", (unit_id,)).fetchone()
            span = {"unit": f"{host}/{artifact}/{channel}/{scope}", "first_us": first, "last_us": last}
            if gap_lists:
                span["gaps"] = sorted(([kind, start, end] for kind, start, end in evidence.execute(
                    "SELECT kind, start_us, end_us FROM unit_gaps WHERE unit_id = ?", (unit_id,))),
                    key=lambda g: (g[0], g[1] is None, g[1] or 0, g[2] is None, g[2] or 0))
            else:
                span["gap_sums"] = [list(row) for row in evidence.execute(GAP_SUMS, (unit_id,))]
            spans[unit_id] = span
    return behind, sorted(spans.values(), key=lambda s: s["unit"])


def digest_input(evidence: sqlite3.Connection, analysis: sqlite3.Connection, target_kind: str, target_id: str,
                 decision: str, *, proposal: Mapping[str, Any] | None = None,
                 policy: policy_mod.Policy | None = None, bodies: dict[str, Any] | None = None,
                 judged_units: bool = True, gap_lists: bool = False,
                 record: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """``judged_units=False`` builds the input as it was before the units an expectation is judged on
    were part of it, and ``gap_lists`` as it was while every gap of those units was listed in it
    (``is_stale`` uses them for the approvals sealed then, which stand as they were). ``record``: the
    investigation record of this state of the case, when the caller has made it (a report's seal)."""
    policy = policy or policy_mod.builtin()
    target, cites, checks = _target(evidence, analysis, target_kind, target_id, proposal, bodies, record)
    resolved = [_resolve(evidence, cite) for cite, _stance in cites]
    citations = sorted(({"cite": cite, "rev": r[0], "stance": stance} for (cite, stance), r in zip(cites, resolved)),
                       key=lambda c: (c["cite"], c["stance"]))
    judged = (_judged(evidence, analysis, checks, policy, gap_lists)
              if judged_units and target_kind in REVIEW_KINDS else None)
    behind = resolved + (judged[0] if judged else [])
    out = {"v": DIGEST_VERSION, "target": target, "decision": decision, "citations": citations,
           "checks": checks, "units": _units(evidence, behind), "policy_hash": policy.policy_hash.hex(),
           "norm_hash": _norm_hash(evidence, {r[1] for r in behind if r[1] is not None})}
    if judged is not None:
        out["judged"] = judged[1]
    if proposal is not None:
        out["proposal"] = dict(proposal)
    return out


def view_digest(digest: Mapping[str, Any]) -> str:
    return digest_of(digest).hex()


def review(evidence: sqlite3.Connection, analysis: sqlite3.Connection, target_kind: str, target_id: str,
           decision: str, *, proposal: Mapping[str, Any] | None = None,
           record: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """What the judgment screen draws (10.5 step 1): the digest input, its value, the body of the target
    whose hash is in it (``target_body``: the screen draws the target from this, not from an earlier
    read) and the state now. All of it is read in one snapshot of each database."""
    bodies: dict[str, Any] = {}
    with reading(evidence), reading(analysis):
        body = digest_input(evidence, analysis, target_kind, target_id, decision, proposal=proposal, bodies=bodies,
                            record=record)
        state = state_of(evidence, analysis, target_kind, target_id)
    return {"digest_input": body, "view_digest": view_digest(body), "target_body": bodies.get("body"),
            "orphans": [c["cite"] for c in body["citations"] if c["rev"] is None], "state": state}


def _proposal_of(text: str) -> Mapping[str, Any] | None:
    try:
        return json.loads(text).get("proposal")
    except (ValueError, AttributeError):
        return None


def is_stale(evidence: sqlite3.Connection, analysis: sqlite3.Connection, row: Mapping[str, Any]) -> bool:
    """Whether the target, as it is now, differs from what the approval sealed (10.6)."""
    # a report seal is stale when the investigation record it fixed has changed since (Phase E, E10a)
    if row["target_kind"] == "seal_key" or row["decision"] in ("revoke", "rekey"):
        return False
    if row["target_kind"] == "report" and not _seals_record(row["digest_input"]):
        return False   # sealed before Phase E: it fixed the snapshot only, and the snapshot is kept as sealed
    try:
        body = digest_input(evidence, analysis, row["target_kind"], row["target_id"], row["decision"],
                            proposal=_proposal_of(row["digest_input"]),
                            judged_units=_sealed_with(row["digest_input"], "judged"),
                            gap_lists=_lists_gaps(row["digest_input"]))
    except CaseStrataError:
        return True   # the target is gone
    if any(c["rev"] is None for c in body["citations"]):
        return True   # an orphan citation
    if digest_of(body) != bytes(row["sealed_digest"]):
        return True
    return row["target_kind"] == "report" and _rests_on_stale(evidence, analysis, row)


def _sealed_with(text: str, key: str) -> bool:
    """Whether the input an approval sealed has ``key`` (a part added to the input later is left out
    when an approval sealed before it is looked at again: that approval stands as it was)."""
    try:
        return key in json.loads(text)
    except (ValueError, TypeError):
        return False


def _lists_gaps(text: str) -> bool:
    """Whether the input an approval sealed lists every gap of the units it is judged on (``gaps``), as
    it did before patch 4, and not their sums."""
    try:
        return any(isinstance(unit, dict) and "gaps" in unit for unit in json.loads(text).get("judged") or ())
    except (ValueError, TypeError, AttributeError):
        return False


def _rests_on_stale(evidence: sqlite3.Connection, analysis: sqlite3.Connection, row: Mapping[str, Any]) -> bool:
    """Whether a judgment a sealed report rests on is no longer the one it was sealed with: taken
    back, made anew, or stale. Sealing refuses a report with a stale judgment under it
    (``decide.seal_report``); one that goes stale after the seal makes the seal stale the same way."""
    from casestrata.core import report

    sha = (_proposal_of(row["digest_input"]) or {}).get("snapshot_sha256")
    try:
        sealed = report.snapshot(analysis, sha)["approvals"]
    except (CaseStrataError, KeyError, TypeError, ValueError):
        return True   # the body this seal names is gone or does not match its hash: it seals no report now
    for item in sealed:
        now = state_of(evidence, analysis, item.get("kind"), item.get("id"))
        if now is None or now["approval_uid"] != item.get("approval_uid") or now["stale"]:
            return True
    return False


def _seals_record(text: str) -> bool:
    """Whether a report seal also fixed the investigation record (``checks[].record``, Phase E)."""
    try:
        return any(isinstance(c, dict) and "record" in c for c in json.loads(text)["checks"])
    except (ValueError, KeyError, TypeError):
        return False


def _rows_for(analysis: sqlite3.Connection, target_kind: str, target_id: str) -> list[dict[str, Any]]:
    cur = analysis.execute("SELECT seq, approval_uid, target_kind, target_id, decision, note, digest_input, "
                           "sealed_digest, approved_at FROM approvals WHERE target_kind = ? AND target_id = ? "
                           "ORDER BY seq", (target_kind, target_id))
    names = [d[0] for d in cur.description]
    return [dict(zip(names, r)) for r in cur.fetchall()]


def state_of(evidence: sqlite3.Connection, analysis: sqlite3.Connection, target_kind: str,
             target_id: str) -> dict[str, Any] | None:
    """The approval in force for a target: its latest row, with whether it is stale. After a
    revocation the target has no judgment: an older approval of it does not come back into force
    (``reasoning.REVOKED`` and the map's record go by the same rule)."""
    rows = _rows_for(analysis, target_kind, target_id)
    if not rows or rows[-1]["decision"] == "revoke":
        return None
    last = rows[-1]
    return {"approval_uid": last["approval_uid"], "seq": last["seq"], "decision": last["decision"],
            "note": last["note"], "approved_at": last["approved_at"], "stale": is_stale(evidence, analysis, last)}


TARGETS_AT_ONCE = 500     # targets of one kind whose latest approvals one statement reads


def states_of(evidence: sqlite3.Connection, analysis: sqlite3.Connection,
              targets: Iterable[tuple[str, str]]) -> dict[tuple[str, str], dict[str, Any] | None]:
    """``state_of`` for many targets, by (kind, id), in one state of both databases. The latest approvals
    are read ``TARGETS_AT_ONCE`` targets of a kind a statement: a page of two hundred candidates nobody
    judged was two hundred statements that found nothing. Whether an approval is stale is worked out for
    those that have one."""
    asked = list(dict.fromkeys((str(kind), str(uid)) for kind, uid in targets))
    out: dict[tuple[str, str], dict[str, Any] | None] = dict.fromkeys(asked)
    by_kind: dict[str, list[str]] = {}
    for kind, uid in asked:
        by_kind.setdefault(kind, []).append(uid)
    with reading(evidence), reading(analysis):
        for kind, uids in by_kind.items():
            for start in range(0, len(uids), TARGETS_AT_ONCE):
                part = uids[start:start + TARGETS_AT_ONCE]
                cur = analysis.execute(
                    "SELECT a.seq, a.approval_uid, a.target_kind, a.target_id, a.decision, a.note, a.digest_input, "
                    "a.sealed_digest, a.approved_at FROM approvals a WHERE a.target_kind = ? AND a.target_id IN "
                    f"({','.join('?' * len(part))}) AND a.seq = (SELECT max(seq) FROM approvals "
                    "WHERE target_kind = a.target_kind AND target_id = a.target_id)", (kind, *part))
                names = [d[0] for d in cur.description]
                for values in cur.fetchall():
                    last = dict(zip(names, values))
                    if last["decision"] == "revoke":
                        continue
                    out[(kind, last["target_id"])] = {
                        "approval_uid": last["approval_uid"], "seq": last["seq"], "decision": last["decision"],
                        "note": last["note"], "approved_at": last["approved_at"],
                        "stale": is_stale(evidence, analysis, last)}
    return out


def _revokes(text: str) -> str | None:
    try:
        return json.loads(text)["proposal"]["revokes"]
    except (ValueError, KeyError, TypeError):
        return None


def confirmed(evidence: sqlite3.Connection, analysis: sqlite3.Connection, target_kind: str, target_id: str) -> bool:
    """A target a person adopted or accepted, and whose approval is not stale (10.9 ``confirmed``)."""
    found = state_of(evidence, analysis, target_kind, target_id)
    return found is not None and found["decision"] in ("adopt", "accept") and not found["stale"]


def _same_path(asked: Any, registered: str) -> bool:
    """The path a person approved and the path the engine registered (which it resolved: junctions,
    8.3 names, the extended prefix), compared by what they point at."""
    if not isinstance(asked, str) or not isinstance(registered, str):
        return False

    def norm(text: str) -> str:
        if text.startswith("\\\\?\\UNC\\"):
            text = "\\\\" + text[8:]
        elif text.startswith("\\\\?\\"):
            text = text[4:]
        try:
            text = os.path.realpath(text)
        except OSError:
            pass
        return os.path.normcase(os.path.normpath(text))
    return norm(asked) == norm(registered)


def verify_seals(evidence: sqlite3.Connection, analysis: sqlite3.Connection, ring: Mapping[int, bytes], *,
                 expected_head: str | None = None) -> dict[str, Any]:
    """``casestrata verify-seals`` (10.3): each row ``valid``, ``stale``, ``forged`` or
    ``unverifiable_key``; the chain head and, given the one written down, whether it is still there;
    and the evidence roots and declarations whose approval is not in the chain."""
    with reading(evidence), reading(analysis):
        found = seal_mod.verify_chain(analysis, ring, expected_head=expected_head)
        by_uid = {r["approval_uid"]: r for r in seal_mod.rows(analysis)}
        out_rows = []
        for check in found["rows"]:
            status = check.status
            if status == "valid" and is_stale(evidence, analysis, by_uid[check.approval_uid]):
                status = "stale"
            out_rows.append({"seq": check.seq, "approval_uid": check.approval_uid, "target_kind": check.target_kind,
                             "target_id": check.target_id, "decision": check.decision, "status": status,
                             "reason": check.reason})
        status = {r["approval_uid"]: r["status"] for r in out_rows}
        revoked = {_revokes(r["digest_input"]) for r in by_uid.values() if r["decision"] == "revoke"}

        def refused(uid: str, label: str, path: str, declared: Mapping[str, Any] | None) -> str | None:
            """Why a root (or, with ``declared``, a declaration) does not rest on an approval of the
            chain; None when it does."""
            row = by_uid.get(uid)
            if row is None:
                return "no_such_approval"
            if status[uid] == "forged":
                return "forged"
            if uid in revoked or row["decision"] != "authorize":
                return "not_an_authorization"
            if row["target_kind"] == "source_manifest":
                # A declaration a person approved by itself, for a root registered before: the approval
                # names the root by its label and carries the declaration. A root does not rest on it.
                alone = _proposal_of(row["digest_input"]) or {}
                if declared is None:
                    return "not_an_authorization"
                if row["target_id"] != label or alone.get("label", label) != label:
                    return "another_target"
                if not _declared(alone.get("manifest"), declared):
                    return "declaration_not_approved"
                return "unverifiable_key" if status[uid] == "unverifiable_key" else None
            if row["target_kind"] != "evidence_root":
                return "not_an_authorization"
            proposal = _proposal_of(row["digest_input"]) or {}
            if proposal.get("type") == "register_root" and isinstance(proposal.get("params"), Mapping):
                # an AI's root request a person authorized (Phase E, E7): the approval names the request
                if row["target_id"] != proposal.get("job_uid"):
                    return "another_target"
                proposal = proposal["params"]
            elif row["target_id"] != label:
                return "another_target"
            if proposal.get("label") != label or not _same_path(proposal.get("path"), path):
                return "another_root"
            # A declaration is registered with its root, under the root's approval (engine
            # ``_register_root``). Naming that approval is not enough: the declaration has to be the
            # one the person saw and signed, or anyone who can write the table declares what they like.
            if declared is not None and not _declared(proposal.get("manifest"), declared):
                return "declaration_not_approved"
            if status[uid] == "unverifiable_key":
                return "unverifiable_key"
            return None

        listed: list[tuple[str, str, str, str, Mapping[str, Any] | None]] = [
            ("evidence_root", label, path, uid, None) for label, path, uid in evidence.execute(
                "SELECT label, registered_path, approval_uid FROM evidence_roots ORDER BY root_id")]
        cur = evidence.execute(
            "SELECT r.label, r.registered_path, m.approval_uid, m.rel_path, m.product, m.query_text, m.window_from_us, "
            "m.window_to_us, m.hosts_json, m.filter_kind, m.exported_at, m.exported_by FROM source_manifests m "
            "JOIN evidence_roots r ON r.root_id = m.root_id ORDER BY m.manifest_id")
        names = [d[0] for d in cur.description]
        listed += [("source_manifest", row[0], row[1], row[2], dict(zip(names, row))) for row in cur.fetchall()]
        unapproved, unverifiable = [], []
        for kind, label, path, uid, declared in listed:
            why = refused(uid, label, path, declared)
            if why is not None:
                (unverifiable if why == "unverifiable_key" else unapproved).append(
                    {"kind": kind, "label": label, "approval_uid": uid, "reason": why})
    forged = any(r["status"] == "forged" for r in out_rows)
    # A root or a declaration no approval stands behind is evidence put in outside the chain: the seals
    # are not intact with one. What rests on a key that was not opened (a lost passphrase) is listed
    # apart: it is not shown to be wrong, it could not be checked.
    return {"rows": out_rows, "head": found["head"], "expected_head_found": found.get("expected_head_found"),
            "unapproved": unapproved, "unverifiable": unverifiable,
            "intact": not forged and not unapproved and found.get("expected_head_found", True) is not False}


def _declared(approved: Any, row: Mapping[str, Any]) -> bool:
    """Whether a stored declaration is the one an approval carries (``coverage.declare`` writes the
    approved one as it is, the host names trimmed and the path with forward slashes)."""
    if not isinstance(approved, Mapping) or not isinstance(approved.get("hosts"), list):
        return False
    try:
        hosts = json.loads(row["hosts_json"])
    except ValueError:
        return False
    rel = str(approved.get("rel_path") or "").replace("\\", "/").strip("/")
    return ([h.strip() if isinstance(h, str) else h for h in approved["hosts"]] == hosts and rel == row["rel_path"]
            and all(approved.get(key) == row[key] for key in ("product", "filter_kind", "window_from_us", "window_to_us",
                                                              "query_text", "exported_at", "exported_by")))
