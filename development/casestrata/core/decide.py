"""The person's judgments (design spec 10.3, 10.5; architecture 3).

Every human judgment goes through ``approve``: inside one ``BEGIN IMMEDIATE`` on the analysis
database it recomputes the digest of what is being approved, compares it with the ``view_digest``
the screen was drawn from (``E_DIGEST_MISMATCH`` when they differ), appends the signed approval and
writes what the approval enables (the review row, the candidate handling, the adoption copy, the
allowlist entry). A grant of a waiting job or a new evidence root is signed here too, and the viewer
then lets the job into the queue with that approval's ID.

The sealing of a report is the one judgment whose body is not built inside that transaction (patch 4):
the body of a large case takes seconds to build and to write out, and every other writer of the case
waited. ``seal_report`` builds, hashes and compresses it in a reading of both databases, then takes the
write lock and signs only when neither database was written to in between (``PRAGMA data_version``);
when one was, it builds again, and after ``SEAL_TRIES`` builds does it under the lock as before.

Only the viewer's human handlers and the CLI import this module (it calls ``seal.sign``).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable, Mapping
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
SANDBOXES = ("process_only", "docker")      # the isolations a tool run is approved with (ingest/tools.py SANDBOXES)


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
            proposal: Mapping[str, Any] | None = None, policy: policy_mod.Policy | None = None,
            then: Callable[[seal.Approval], None] | None = None) -> seal.Approval:
    """One human judgment, signed, with what it enables, in one transaction (10.5). ``then``: what else the
    approval enables, written in the same transaction (a TI answer's rows, enrichment.py): it fails with it."""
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
        if then is not None:
            then(approval)
    return approval


def holds(evidence: sqlite3.Connection, analysis: sqlite3.Connection, key: seal.Key, *, target_kind: str,
          target_id: str, decision: str, view_digest: Any, proposal: Mapping[str, Any] | None = None,
          policy: policy_mod.Policy | None = None) -> None:
    """What ``approve`` checks before it signs, read only, nothing written: the key is still the case's, and the
    digest the person was shown is that of what would be signed now. For a step that must not run before the
    approval holds (a sample written to the folder a person named, patch 9). ``approve`` checks it all again in
    the transaction it signs in. Not for a revocation."""
    _check(target_kind, decision)
    if decision == "revoke":
        raise _invalid("철회는 미리 확인하지 않습니다", field="decision")
    if not isinstance(view_digest, str):
        raise _invalid("승인에는 화면이 받은 다이제스트(If-Match)가 있어야 합니다", field="view_digest")
    if proposal is not None and not isinstance(proposal, Mapping):
        raise _invalid("proposal은 객체입니다", field="proposal")
    policy = policy or policy_mod.builtin()
    with reading(analysis), reading(evidence):
        seal.check_key(analysis, key)
        body = digest.digest_input(evidence, analysis, target_kind, target_id, decision, proposal=proposal,
                                   policy=policy)
        now_digest = digest.view_digest(body)
    if now_digest != view_digest.strip('"'):
        raise CaseStrataError("E_DIGEST_MISMATCH", detail={"view_digest": now_digest})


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


def tool_run(job: control.Job) -> bool:
    """Whether the job runs an external tool (an ``ingest`` job that names one)."""
    return job.type == "ingest" and isinstance((job.params or {}).get("tool"), str)


def bound_params(job: control.Job) -> dict[str, Any] | None:
    """The params a person signs, and the job then runs with. A tool run that names no isolation gets the one
    this process would show (``CASESTRATA_TOOL_SANDBOX``, or ``process_only``): what the person saw is what is
    signed and what the engine runs, wherever the engine starts (patch 7-1). An isolation setting that is no
    known one is ``invalid``, which is never approved."""
    params = job.params
    if not tool_run(job) or "sandbox" in (params or {}):
        return params
    from casestrata.core.ingest import tools
    return {**(params or {}), "sandbox": tools.default_sandbox(strict=False)}


def job_proposal(job: control.Job) -> dict[str, Any]:
    return {"job_uid": job.job_uid, "type": job.type, "params": bound_params(job), "requested_by": job.requested_by}


def grant_job(control_conn: sqlite3.Connection, evidence: sqlite3.Connection, analysis: sqlite3.Connection,
              key: seal.Key, job_uid: str, decision: str, view_digest: Any, *, note: Any = None) -> control.Job:
    """A person lets a waiting AI request into the queue, or turns it down. The approval is signed
    first; the job then carries its ID (``jobs.approval_uid``), and a tool run the isolation that was signed."""
    job = control.get(control_conn, job_uid)
    if job.state != "awaiting_human":
        raise _invalid("작업이 사람을 기다리고 있지 않습니다", state=job.state)
    proposal = job_proposal(job)
    if decision == "authorize" and tool_run(job) and proposal["params"].get("sandbox") not in SANDBOXES:
        raise _invalid("격리 설정(CASESTRATA_TOOL_SANDBOX)이 process_only나 docker가 아니어서 승인할 수 없습니다",
                       sandbox=str(proposal["params"].get("sandbox"))[:40])
    approval = approve(evidence, analysis, key, target_kind=job_kind(job), target_id=job.job_uid, decision=decision,
                       view_digest=view_digest, note=note, proposal=proposal)
    if decision == "authorize":
        return control.authorize(control_conn, job.job_uid, approval.approval_uid,
                                 params=proposal["params"] if proposal["params"] != job.params else None)
    return control.reject(control_conn, job.job_uid, approval.approval_uid)


def root_proposal(path: Any, label: Any, *, query_export: bool = False,
                  manifest: Mapping[str, Any] | None = None, ingest: bool = False) -> dict[str, Any]:
    """What a person signs to register a root. ``ingest``: and to have it read at once (the engine asks for
    the ingest when it has registered the root); it is part of what is signed."""
    if not isinstance(path, str) or not path or not isinstance(label, str) or not label:
        raise _invalid("증거 루트에는 경로와 라벨이 있어야 합니다")
    out: dict[str, Any] = {"path": path, "label": label,
                           "source_class": "query_export" if query_export else "collection"}
    if manifest is not None:
        out["manifest"] = dict(manifest)
    if ingest:
        out["ingest"] = True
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

def _seal_proposal(sha: str, body: Mapping[str, Any]) -> dict[str, Any]:
    """What a seal signs: the snapshot's hash and the chain head, and the mismatches of the citations a person let
    stand with their reasons when there are any (patch 9-3; a seal without them signs what it did)."""
    proposal = {"snapshot_sha256": sha, "chain_head": body["chain_head"]}
    if body.get("citation_acks"):
        proposal["ack_checks"] = body["citation_acks"]
    return proposal


def report_review(evidence: sqlite3.Connection, analysis: sqlite3.Connection, template_id: str = "kisa", *,
                  ack_checks: Any = None) -> dict[str, Any]:
    """What the seal screen draws: the body as it would be sealed, its hash and the digest to send back.
    ``ack_checks``: the mismatches of the citations a person lets stand, with their reasons; they are in the body
    sealed, so in its hash (patch 9-3). ``unacked``: those still to be let stand or put right."""
    from casestrata.core import report

    kept: dict[str, Any] = {}
    with reading(evidence), reading(analysis):
        body = report.build(evidence, analysis, template_id, keep=kept)
        unacked = report.apply_acks(body, ack_checks)
        gaps = report.submission_gaps(analysis, body)
        sha = report.snapshot_sha(body)
        # the investigation record is made once for the body and its digest (it was made again for each)
        found = digest.review(evidence, analysis, "report", template_id, "seal",
                              proposal=_seal_proposal(sha, body),
                              record=kept.get("record"))
    return {"body": body, "snapshot_sha256": sha, **found,
            "stale": [a for a in body["approvals"] if a["stale"]],
            "checklist": report.checklist(body), "citation_checks": body.get("citation_checks", []),
            "unacked": unacked, "submission_gaps": gaps,
            "checklist_note": "부정 주장은 낱말로 찾은 것이다. 자동 탐지는 보조 수단이고, 봉인 전에 사람이 본문을 확인한다"}


def report_preview(evidence: sqlite3.Connection, analysis: sqlite3.Connection, template_id: str = "kisa", *,
                   ack_checks: Any = None) -> dict[str, Any]:
    """What the seal screen is sent: all of ``report_review`` but the body, and of the body what a person
    looks at before sealing (the chain head, each section's version and length, the locked section and the
    impact list as their counts and twenty rows). The body of a real case was 6 MB, sent at every opening
    of the dialog for the hash under it. The hash and the digest are of the whole body all the same."""
    from casestrata.core import docx, impact, report

    seen = report_review(evidence, analysis, template_id, ack_checks=ack_checks)
    body = seen.pop("body")
    return {**seen, "chain_head": body["chain_head"], "generation": body["generation"], "template": body["template"],
            "sections": [{"id": s["id"], "title": s["title"], "version": s["version"], "origin": s["origin"],
                          "chars": len(s["body"] or "")} for s in body["sections"]],
            "locked": report.locked_brief(body["locked"]),
            "impact": impact.page_of(body["impact"], docx.LISTED),
            "citations": len(body["citations"])}


SEAL_TRIES = 3     # times a report is built again outside the lock when the case changed meanwhile


def _marks(evidence: sqlite3.Connection, analysis: sqlite3.Connection) -> tuple[int, int]:
    """What changes whenever another connection commits to either database (``PRAGMA data_version``), as
    the transactions open on them see it."""
    return (evidence.execute("PRAGMA data_version").fetchone()[0],
            analysis.execute("PRAGMA data_version").fetchone()[0])


def record_custody(evidence: sqlite3.Connection, analysis: sqlite3.Connection, key: seal.Key, view_digest: Any,
                   entry: Any) -> dict[str, Any]:
    """A person records who took or handed over what, when, with the receipt (patch 9-3): the approval and the line
    of the case's memory (``report.CUSTODY``) in one go. The cover of a report made since lists it. Here and not in
    ``report``: it signs, and what an AI reaches (``mcp_server`` imports ``report``) never does."""
    from casestrata.core import report
    target, proposal = report.custody_proposal(entry)
    checked = {k: v for k, v in proposal.items() if k != "kind"}

    def record(approval: seal.Approval) -> None:
        # a line of its own for each record, the same taking over written twice included (``case_memory`` keeps one
        # line of a key)
        analysis.execute("INSERT INTO case_memory (entry_type, key_text, value_json, note, origin, approval_uid, "
                         "created_at) VALUES (?, ?, ?, NULL, 'human', ?, ?)",
                         (report.CUSTODY, f"{target}:{approval.approval_uid}",
                          json.dumps(checked, ensure_ascii=False, sort_keys=True),
                          approval.approval_uid, datetime.now(timezone.utc).isoformat(timespec="seconds")))

    approval = approve(evidence, analysis, key, target_kind="ingest_request", target_id=target,
                       decision="authorize", view_digest=view_digest, proposal=proposal, then=record)
    return {**checked, "approval_uid": approval.approval_uid}


def seal_report(evidence: sqlite3.Connection, analysis: sqlite3.Connection, key: seal.Key, view_digest: Any, *,
                template_id: str = "kisa", policy: policy_mod.Policy | None = None,
                ack_checks: Any = None, submission: bool = False) -> tuple[seal.Approval, str]:
    """Seal the report (10.7): store the body as it is now and sign it. A stale approval among those the
    report rests on is E_SEAL_STALE; a body that changed since the screen was drawn is E_DIGEST_MISMATCH.

    The body is built, checked, hashed and compressed in a read of both databases, before the write lock
    of the analysis is taken: on a real case that is seconds, and every other write of the case (a pin, a
    judgment, an AI's record) waited behind it. Inside the lock only what cannot be done before it is
    done: that neither database changed since that read (``_marks``), the row of the snapshot and the
    signature. When something did change the report is built again (``SEAL_TRIES`` times at most outside
    the lock, then inside it, as it always was): what is signed is the case as it is at the signature.

    Patch 9-3: a mismatch of the citations (a success cited beside "it did not succeed", a machine, an address or a
    time beside the wrong event) seals only when a person let it stand with a reason (``ack_checks``, each
    ``{section, line, code, reason}``): the reasons go into the body (``citation_acks``) and every rendering says
    them; one not let stand is E_CITATION_MISMATCH. ``submission``: a seal for handing the report in, refused
    (E_INCOMPLETE_SUBMISSION) while the cover is the case's draft or still says ``(확인 필요)``, a section says "no
    trace" without its checks, or a copy let out is still to be put right (``report.submission_gaps``)."""
    import zstandard

    from casestrata.core import report

    if not isinstance(view_digest, str):
        raise _invalid("봉인에는 화면이 받은 다이제스트(If-Match)가 있어야 합니다", field="view_digest")
    policy = policy or policy_mod.builtin()

    def prepared() -> tuple[str, dict[str, Any], bytes, int]:
        """(hash, digest input, compressed body, generation) of the report as the open transactions see it."""
        kept: dict[str, Any] = {}
        body = report.build(evidence, analysis, template_id, keep=kept)
        stale = [a for a in body["approvals"] if a["stale"]]
        if stale:
            raise CaseStrataError("E_SEAL_STALE", detail={"stale": stale[:20]})
        # A report that cites evidence which is not there is not sealed. What else the machine found
        # of its citations (a machine, an address or a time beside the wrong event) is fixed in the
        # body for its reader: it is found by wording, and the person who seals decides on it.
        missing = report.missing_citations(body.get("citation_checks", []))
        if missing:
            raise CaseStrataError("E_CITE_NOT_FOUND", "본문이 인용한 증거가 없습니다", {"cites": missing[:20]})
        unacked = report.apply_acks(body, ack_checks)
        if unacked:
            raise CaseStrataError("E_CITATION_MISMATCH", "해소되지 않은 인용 불일치가 있어 봉인할 수 없습니다",
                                  {"mismatches": unacked[:20], "count": len(unacked)})
        if submission:
            gaps = report.submission_gaps(analysis, body)
            if gaps:
                raise CaseStrataError("E_INCOMPLETE_SUBMISSION", "제출용 봉인 전에 표지의 미확인 항목을 모두 채워야 합니다",
                                      {"missing": gaps[:20], "count": len(gaps)})
        raw = seal.canonical(body)
        sha = hashlib.sha256(raw).hexdigest()           # ``report.snapshot_sha`` of the body, of the bytes stored
        proposal = _seal_proposal(sha, body)
        made = digest.digest_input(evidence, analysis, "report", template_id, "seal", proposal=proposal,
                                   policy=policy, record=kept.get("record"))
        now_digest = digest.view_digest(made)
        if now_digest != view_digest.strip('"'):
            raise CaseStrataError("E_DIGEST_MISMATCH", detail={"view_digest": now_digest})
        return sha, made, zstandard.ZstdCompressor(level=10).compress(raw), body["generation"]

    def signed(sha: str, made: dict[str, Any], data: bytes, generation: int) -> seal.Approval:
        analysis.execute("INSERT OR IGNORE INTO report_snapshots (template_id, sha256, codec, body, renderer_version, "
                         "generation, created_at) VALUES (?, ?, 2, ?, ?, ?, ?)",
                         (template_id, bytes.fromhex(sha), data, report.RENDERER_VERSION, generation, _now()))
        return seal.sign(analysis, key, target_kind="report", target_id=template_id, decision="seal",
                         digest_input=made, policy_hash=policy.policy_hash)

    for _ in range(SEAL_TRIES):
        with reading(evidence), reading(analysis):
            marks = _marks(evidence, analysis)
            ready = prepared()
        with immediate(analysis), reading(evidence):
            if _marks(evidence, analysis) == marks:
                return signed(*ready), ready[0]
    with immediate(analysis), reading(evidence):        # the case would not stand still: as it was done before
        ready = prepared()
        return signed(*ready), ready[0]
