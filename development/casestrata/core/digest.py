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
            proposal: Mapping[str, Any] | None,
            bodies: dict[str, Any] | None = None) -> tuple[dict[str, Any], list[tuple[str, str]], list[dict[str, Any]]]:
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
        # the investigation record as it is now: an adoption revoked after the seal makes the seal stale (E10a)
        record = _sha(map_mod.record(evidence, analysis))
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

def digest_input(evidence: sqlite3.Connection, analysis: sqlite3.Connection, target_kind: str, target_id: str,
                 decision: str, *, proposal: Mapping[str, Any] | None = None,
                 policy: policy_mod.Policy | None = None, bodies: dict[str, Any] | None = None) -> dict[str, Any]:
    policy = policy or policy_mod.builtin()
    target, cites, checks = _target(evidence, analysis, target_kind, target_id, proposal, bodies)
    resolved = [_resolve(evidence, cite) for cite, _stance in cites]
    citations = sorted(({"cite": cite, "rev": r[0], "stance": stance} for (cite, stance), r in zip(cites, resolved)),
                       key=lambda c: (c["cite"], c["stance"]))
    out = {"v": DIGEST_VERSION, "target": target, "decision": decision, "citations": citations,
           "checks": checks, "units": _units(evidence, resolved), "policy_hash": policy.policy_hash.hex(),
           "norm_hash": _norm_hash(evidence, {r[1] for r in resolved if r[1] is not None})}
    if proposal is not None:
        out["proposal"] = dict(proposal)
    return out


def view_digest(digest: Mapping[str, Any]) -> str:
    return digest_of(digest).hex()


def review(evidence: sqlite3.Connection, analysis: sqlite3.Connection, target_kind: str, target_id: str,
           decision: str, *, proposal: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """What the judgment screen draws (10.5 step 1): the digest input, its value, the body of the target
    whose hash is in it (``target_body``: the screen draws the target from this, not from an earlier
    read) and the state now. All of it is read in one snapshot of each database."""
    bodies: dict[str, Any] = {}
    with reading(evidence), reading(analysis):
        body = digest_input(evidence, analysis, target_kind, target_id, decision, proposal=proposal, bodies=bodies)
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
                            proposal=_proposal_of(row["digest_input"]))
    except CaseStrataError:
        return True   # the target is gone
    if any(c["rev"] is None for c in body["citations"]):
        return True   # an orphan citation
    return digest_of(body) != bytes(row["sealed_digest"])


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
    """The approval in force for a target: the latest one not revoked, with whether it is stale."""
    rows = _rows_for(analysis, target_kind, target_id)
    revoked = {_revokes(r["digest_input"]) for r in rows if r["decision"] == "revoke"}
    live = [r for r in rows if r["decision"] != "revoke" and r["approval_uid"] not in revoked]
    if not live:
        return None
    last = live[-1]
    return {"approval_uid": last["approval_uid"], "seq": last["seq"], "decision": last["decision"],
            "note": last["note"], "approved_at": last["approved_at"], "stale": is_stale(evidence, analysis, last)}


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
        valid = {r["approval_uid"] for r in out_rows if r["status"] in ("valid", "stale")}
        revoked = {_revokes(r["digest_input"]) for r in by_uid.values() if r["decision"] == "revoke"}

        def granted(uid: str, label: str, path: str) -> bool:
            row = by_uid.get(uid)
            if row is None or uid not in valid or uid in revoked or row["decision"] != "authorize":
                return False
            if row["target_kind"] != "evidence_root":
                return False
            proposal = _proposal_of(row["digest_input"]) or {}
            if proposal.get("type") == "register_root" and isinstance(proposal.get("params"), Mapping):
                # an AI's root request a person authorized (Phase E, E7): the approval names the request
                if row["target_id"] != proposal.get("job_uid"):
                    return False
                proposal = proposal["params"]
            elif row["target_id"] != label:
                return False
            return proposal.get("label") == label and _same_path(proposal.get("path"), path)

        unapproved = [{"kind": kind, "label": label, "approval_uid": uid} for kind, label, path, uid in evidence.execute(
            "SELECT 'evidence_root', label, registered_path, approval_uid FROM evidence_roots UNION ALL "
            "SELECT 'source_manifest', r.label, r.registered_path, m.approval_uid FROM source_manifests m "
            "JOIN evidence_roots r ON r.root_id = m.root_id").fetchall() if not granted(uid, label, path)]
    forged = any(r["status"] == "forged" for r in out_rows)
    return {"rows": out_rows, "head": found["head"], "expected_head_found": found.get("expected_head_found"),
            "unapproved": unapproved,
            "intact": not forged and found.get("expected_head_found", True) is not False}
