"""The person's judgments (design spec 10.3, 10.5; architecture 3).

Every human judgment goes through ``approve``: inside one ``BEGIN IMMEDIATE`` on the analysis
database it recomputes the digest of what is being approved, compares it with the ``view_digest``
the screen was drawn from (``E_DIGEST_MISMATCH`` when they differ), appends the signed approval and
writes what the approval enables (the review row, the candidate handling, the adoption copy, the
allowlist entry). A grant of a waiting job or a new evidence root is signed here too, and the viewer
then lets the job into the queue with that approval's ID.

Only the viewer's human handlers and the CLI import this module (it calls ``seal.sign``).
"""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from casestrata.core import control, digest, seal, timeliner
from casestrata.core import policy as policy_mod
from casestrata.core.connect import immediate, reading
from casestrata.core.errors import CaseStrataError

DECISIONS: dict[str, tuple[str, ...]] = {
    "hypothesis": ("accept", "reject", "needs_more", "revoke"),
    "expectation": ("accept", "reject", "needs_more", "revoke"),
    "candidate": ("accept", "unrelated", "needs_more", "revoke"),
    "pin": ("adopt", "revoke"),
    "annotation": ("adopt", "revoke"),
    "chain": ("adopt", "revoke"),
    "chain_step": ("adopt", "revoke"),
    "chain_link": ("adopt", "revoke"),
    "actor": ("adopt", "revoke"),
    "review_note": ("apply", "dismiss", "revoke"),
    "allowlist": ("accept", "revoke"),
    "evidence_root": ("authorize", "reject"),
    "source_manifest": ("authorize",),
    "ingest_request": ("authorize", "reject"),
    "reinterpretation": ("authorize", "reject", "revoke"),
}
GRANTS = ("evidence_root", "source_manifest", "ingest_request", "reinterpretation")
CANDIDATE_DECISION = {"accept": "linked", "unrelated": "unrelated", "needs_more": "more"}
BOARD_TABLES = {"pin": ("pins", "pin_uid"), "annotation": ("annotations", "annotation_uid"),
                "chain": ("causal_chains", "chain_uid"), "chain_step": ("chain_steps", "step_uid"),
                "chain_link": ("chain_links", "link_uid")}
NOTE_MAX = 4000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


def _note(note: Any, required: bool) -> str | None:
    if note is None or (isinstance(note, str) and not note.strip()):
        if required:
            raise _invalid("이 판정에는 이유가 필요합니다", field="note")
        return None
    if not isinstance(note, str) or len(note) > NOTE_MAX or "\x00" in note:
        raise _invalid(f"메모는 {NOTE_MAX}자 이하의 텍스트입니다", field="note")
    return note


def _check(target_kind: Any, decision: Any) -> None:
    allowed = DECISIONS.get(target_kind) if isinstance(target_kind, str) else None
    if allowed is None:
        raise _invalid("이 대상은 여기서 판정할 수 없습니다", target_kind=str(target_kind)[:40])
    if decision not in allowed:
        raise _invalid(f"decision은 {', '.join(allowed)} 가운데 하나입니다", field="decision")


def _apply(analysis: sqlite3.Connection, approval: seal.Approval, target_kind: str, target_id: str, decision: str,
           note: str | None, proposal: Mapping[str, Any] | None, revoked: Mapping[str, Any] | None) -> None:
    now = _now()
    if target_kind in ("hypothesis", "expectation") and decision != "revoke":
        analysis.execute("INSERT INTO inv_reviews (approval_uid, target_kind, target_id, verdict, note, created_at) "
                         "VALUES (?, ?, ?, ?, ?, ?)", (approval.approval_uid, target_kind, target_id, decision, note, now))
    elif target_kind == "candidate" and decision != "revoke":
        linked = (proposal or {}).get("linked_to")
        analysis.execute("INSERT INTO candidate_reviews (approval_uid, candidate_uid, decision, reason, linked_to, "
                         "created_at) VALUES (?, ?, ?, ?, ?, ?)",
                         (approval.approval_uid, target_id, CANDIDATE_DECISION[decision], note,
                          linked if isinstance(linked, str) else None, now))
    elif target_kind in BOARD_TABLES:
        table, column = BOARD_TABLES[target_kind]
        if decision == "adopt":
            analysis.execute(f"UPDATE {table} SET adopted_by = ?, adopted_at = ? WHERE {column} = ?",
                             (seal.APPROVER, now, target_id))
        elif revoked is not None and revoked["decision"] == "adopt":
            analysis.execute(f"UPDATE {table} SET adopted_by = NULL, adopted_at = NULL WHERE {column} = ?", (target_id,))
    elif target_kind == "reinterpretation" and isinstance((proposal or {}).get("identity_mapping"), Mapping):
        # A person ties an on-premises identity to a cloud one (FR-03). It is a reinterpretation of who
        # is who, so it is that kind of approval; target_id is "identity:<onprem>=<cloud>".
        if decision == "revoke" and revoked is not None:
            analysis.execute("DELETE FROM case_memory WHERE entry_type = 'identity_mapping' AND approval_uid = ?",
                             (revoked["approval_uid"],))
        elif decision == "authorize":
            body = dict(proposal["identity_mapping"])
            analysis.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, "
                             "created_at) VALUES ('identity_mapping', ?, ?, ?, 'human', ?, ?) "
                             "ON CONFLICT (entry_type, key_text) DO UPDATE SET value_json = excluded.value_json, "
                             "note = excluded.note, origin = 'human', approval_uid = excluded.approval_uid",
                             (target_id.removeprefix("identity:"), json.dumps(body, ensure_ascii=False, sort_keys=True),
                              note, approval.approval_uid, now))
    elif target_kind == "allowlist":
        if decision == "accept":
            value = (proposal or {}).get("value", {})
            analysis.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, "
                             "created_at) VALUES ('allowlist', ?, ?, ?, 'human', ?, ?) "
                             "ON CONFLICT (entry_type, key_text) DO UPDATE SET value_json = excluded.value_json, "
                             "note = excluded.note, origin = 'human', approval_uid = excluded.approval_uid",
                             (target_id, json.dumps(value, ensure_ascii=False, sort_keys=True), note,
                              approval.approval_uid, now))
        elif revoked is not None:
            analysis.execute("DELETE FROM case_memory WHERE entry_type = 'allowlist' AND key_text = ? "
                             "AND approval_uid = ?", (target_id, revoked["approval_uid"]))


def approve(evidence: sqlite3.Connection, analysis: sqlite3.Connection, key: seal.Key, *, target_kind: str,
            target_id: str, decision: str, view_digest: Any, note: Any = None,
            proposal: Mapping[str, Any] | None = None, policy: policy_mod.Policy | None = None) -> seal.Approval:
    """One human judgment, signed, with what it enables, in one transaction (10.5)."""
    _check(target_kind, decision)
    if not isinstance(target_id, str) or not target_id or len(target_id) > 300:
        raise _invalid("target_id는 300자 이하의 텍스트입니다", field="target_id")
    if not isinstance(view_digest, str):
        raise _invalid("승인에는 화면이 받은 다이제스트(If-Match)가 있어야 합니다", field="view_digest")
    if proposal is not None and not isinstance(proposal, Mapping):
        raise _invalid("proposal은 객체입니다", field="proposal")
    note = _note(note, required=decision in ("unrelated", "reject", "revoke"))
    policy = policy or policy_mod.builtin()
    with immediate(analysis), reading(evidence):
        revoked = None
        if decision == "revoke":
            revoked = digest.state_of(evidence, analysis, target_kind, target_id)
            uid = (proposal or {}).get("revokes")
            if revoked is None or revoked["approval_uid"] != uid:
                raise _invalid("철회는 이 대상에 지금 걸린 승인을 가리켜야 합니다", field="proposal.revokes")
        body = digest.digest_input(evidence, analysis, target_kind, target_id, decision, proposal=proposal,
                                   policy=policy)
        now_digest = digest.view_digest(body)
        if now_digest != view_digest.strip('"'):
            raise CaseStrataError("E_DIGEST_MISMATCH", detail={"view_digest": now_digest})
        approval = seal.sign(analysis, key, target_kind=target_kind, target_id=target_id, decision=decision,
                             digest_input=body, policy_hash=policy.policy_hash, note=note)
        _apply(analysis, approval, target_kind, target_id, decision, note, proposal, revoked)
    return approval


# --- grants: jobs and evidence roots -------------------------------------------------------------

def mapping_proposal(onprem: Any, cloud: Any) -> tuple[str, dict[str, Any]]:
    """(target_id, proposal) of an identity mapping (FR-03)."""
    if not isinstance(onprem, str) or not onprem.strip() or not isinstance(cloud, str) or not cloud.strip():
        raise _invalid("매핑에는 온프레미스 계정과 클라우드 계정이 있어야 합니다")
    return f"identity:{onprem}={cloud}", {"identity_mapping": {"onprem": onprem, "cloud": cloud}}


def job_kind(job: control.Job) -> str:
    if job.type == "register_root":
        return "evidence_root"
    if job.type in ("reinterpret", "reparse"):
        return "reinterpretation"
    return "ingest_request"


def job_proposal(job: control.Job) -> dict[str, Any]:
    return {"job_uid": job.job_uid, "type": job.type, "params": job.params, "requested_by": job.requested_by}


def grant_job(control_conn: sqlite3.Connection, evidence: sqlite3.Connection, analysis: sqlite3.Connection,
              key: seal.Key, job_uid: str, decision: str, view_digest: Any, *, note: Any = None) -> control.Job:
    """A person lets a waiting AI request into the queue, or turns it down. The approval is signed
    first; the job then carries its ID (``jobs.approval_uid``)."""
    job = control.get(control_conn, job_uid)
    if job.state != "awaiting_human":
        raise _invalid("작업이 사람을 기다리고 있지 않습니다", state=job.state)
    approval = approve(evidence, analysis, key, target_kind=job_kind(job), target_id=job.job_uid, decision=decision,
                       view_digest=view_digest, note=note, proposal=job_proposal(job))
    if decision == "authorize":
        return control.authorize(control_conn, job.job_uid, approval.approval_uid)
    return control.reject(control_conn, job.job_uid, approval.approval_uid)


def root_proposal(path: Any, label: Any, *, query_export: bool = False,
                  manifest: Mapping[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(path, str) or not path or not isinstance(label, str) or not label:
        raise _invalid("증거 루트에는 경로와 라벨이 있어야 합니다")
    out: dict[str, Any] = {"path": path, "label": label,
                           "source_class": "query_export" if query_export else "collection"}
    if manifest is not None:
        out["manifest"] = dict(manifest)
    return out


def register_root(control_conn: sqlite3.Connection, evidence: sqlite3.Connection, analysis: sqlite3.Connection,
                  key: seal.Key, proposal: Mapping[str, Any], view_digest: Any) -> tuple[seal.Approval, control.Job]:
    """A person registers an evidence root: the signed approval, then the engine's request."""
    approval = approve(evidence, analysis, key, target_kind="evidence_root", target_id=proposal["label"],
                       decision="authorize", view_digest=view_digest, proposal=proposal)
    job = control.request(control_conn, "register_root", dict(proposal), requested_by="human",
                          approval_uid=approval.approval_uid)
    return approval, job


def tz_proposal(host: Any, zone: Any, year: Any = None) -> tuple[str, dict[str, Any]]:
    """(target id, proposal) of a person's time zone for a host (Phase E, E9), with the year of its
    times written without one when the person gives it (``timeliner.user_zone``)."""
    if not isinstance(host, str) or not host or not isinstance(zone, str) or not zone:
        raise _invalid("호스트와 IANA 시간대 이름이 필요합니다")
    proposal: dict[str, Any] = {"kind": "user_tz", "host": host, "tz": zone}
    if year is not None:
        if not isinstance(year, int) or isinstance(year, bool) or not timeliner.YEAR_MIN <= year <= timeliner.YEAR_MAX:
            raise _invalid(f"연도는 {timeliner.YEAR_MIN}~{timeliner.YEAR_MAX} 사이의 정수입니다", field="year")
        proposal["year"] = year
    return f"tz:{host}", proposal


def set_host_tz(control_conn: sqlite3.Connection, evidence: sqlite3.Connection, analysis: sqlite3.Connection,
                key: seal.Key, host: Any, zone: Any, view_digest: Any, year: Any = None
                ) -> tuple[seal.Approval, control.Job]:
    """The signed approval, then the engine's request to read that host's events again with the zone."""
    target, proposal = tz_proposal(host, zone, year)
    approval = approve(evidence, analysis, key, target_kind="reinterpretation", target_id=target,
                       decision="authorize", view_digest=view_digest, proposal=proposal)
    job = control.request(control_conn, "reinterpret", proposal, requested_by="human",
                          approval_uid=approval.approval_uid)
    return approval, job


# --- sealing the report --------------------------------------------------------------------------

def report_review(evidence: sqlite3.Connection, analysis: sqlite3.Connection, template_id: str = "kisa"
                  ) -> dict[str, Any]:
    """What the seal screen draws: the body as it would be sealed, its hash and the digest to send back."""
    from casestrata.core import report

    with reading(evidence), reading(analysis):
        body = report.build(evidence, analysis, template_id)
        sha = report.snapshot_sha(body)
        found = digest.review(evidence, analysis, "report", template_id, "seal",
                              proposal={"snapshot_sha256": sha, "chain_head": body["chain_head"]})
    return {"body": body, "snapshot_sha256": sha, **found,
            "stale": [a for a in body["approvals"] if a["stale"]],
            "checklist": report.checklist(body),
            "checklist_note": "부정 주장은 낱말로 찾은 것이다. 자동 탐지는 보조 수단이고, 봉인 전에 사람이 본문을 확인한다"}


def seal_report(evidence: sqlite3.Connection, analysis: sqlite3.Connection, key: seal.Key, view_digest: Any, *,
                template_id: str = "kisa", policy: policy_mod.Policy | None = None) -> tuple[seal.Approval, str]:
    """Seal the report (10.7): store the body as it is now and sign it, in one transaction. A stale
    approval among those the report rests on is E_SEAL_STALE; a body that changed since the screen
    was drawn is E_DIGEST_MISMATCH."""
    import zstandard

    from casestrata.core import report

    if not isinstance(view_digest, str):
        raise _invalid("봉인에는 화면이 받은 다이제스트(If-Match)가 있어야 합니다", field="view_digest")
    policy = policy or policy_mod.builtin()
    with immediate(analysis), reading(evidence):
        body = report.build(evidence, analysis, template_id)
        stale = [a for a in body["approvals"] if a["stale"]]
        if stale:
            raise CaseStrataError("E_SEAL_STALE", detail={"stale": stale[:20]})
        sha = report.snapshot_sha(body)
        proposal = {"snapshot_sha256": sha, "chain_head": body["chain_head"]}
        made = digest.digest_input(evidence, analysis, "report", template_id, "seal", proposal=proposal, policy=policy)
        now_digest = digest.view_digest(made)
        if now_digest != view_digest.strip('"'):
            raise CaseStrataError("E_DIGEST_MISMATCH", detail={"view_digest": now_digest})
        data = zstandard.ZstdCompressor(level=10).compress(seal.canonical(body))
        analysis.execute("INSERT OR IGNORE INTO report_snapshots (template_id, sha256, codec, body, renderer_version, "
                         "generation, created_at) VALUES (?, ?, 2, ?, ?, ?, ?)",
                         (template_id, bytes.fromhex(sha), data, report.RENDERER_VERSION, body["generation"], _now()))
        approval = seal.sign(analysis, key, target_kind="report", target_id=template_id, decision="seal",
                             digest_input=made, policy_hash=policy.policy_hash)
    return approval, sha
