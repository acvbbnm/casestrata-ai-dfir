"""The AI's cross-review of a person's conclusions (Phase E, E8, docs/design/PRODUCT_FLOW_AND_UI.md step 5).

Before the case is closed the AI reads what the person adopted and says what looks missing, weak or at
odds with the evidence. Each note is kept as written (``review_notes`` is append only). The person
applies a note (and goes to fix what it names) or dismisses it, one or many at a time; either is an
approval (target kind ``review_note``, the note IDs in the proposal), so dismissing fifty notes is one
signed row and deleting it later shows in ``verify-seals``.
"""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from casestrata.core.connect import immediate
from casestrata.core.errors import CaseStrataError

KINDS = ("missing_candidate", "weak_link", "contradiction", "other")
BODY_MAX = 4000
CITES_MAX = 20
BATCH_MAX = 500
CITE_RE = re.compile(r"(ev|fs|usn):[0-9a-f]{8,64}")
REF_RE = re.compile(r"[a-z_]{2,12}:\S.{0,279}", re.S)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail)


def add(analysis: sqlite3.Connection, kind: str, body: str, *, target_ref: str | None = None,
        cites: Iterable[str] = (), session_id: str | None = None) -> str:
    if kind not in KINDS:
        raise _invalid(f"kind는 {KINDS} 가운데 하나입니다", field="kind")
    if not isinstance(body, str) or not body.strip() or len(body) > BODY_MAX:
        raise _invalid(f"body는 1~{BODY_MAX}자 텍스트입니다", field="body")
    if target_ref is not None and (not isinstance(target_ref, str) or not REF_RE.fullmatch(target_ref)):
        raise _invalid("target_ref는 <종류>:<값> 꼴입니다", field="target_ref")
    cites = list(cites)
    if len(cites) > CITES_MAX or not all(isinstance(c, str) and CITE_RE.fullmatch(c) for c in cites):
        raise _invalid(f"cites는 인용 키(ev:/fs:/usn:) {CITES_MAX}개까지입니다", field="cites")
    uid = f"rvn_{secrets.token_hex(8)}"
    with immediate(analysis):
        analysis.execute("INSERT INTO review_notes (note_uid, session_id, target_ref, kind, body, cites, created_at) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?)", (uid, session_id, target_ref, kind, body.strip(),
                                                         json.dumps(cites), _now()))
    return uid


def batch_target(note_uids: Iterable[str]) -> tuple[str, dict[str, Any]]:
    """(target id, proposal) of an approval over these notes: the id names the set, the proposal lists it."""
    uids = sorted(set(note_uids))
    if not uids or len(uids) > BATCH_MAX or not all(isinstance(u, str) and u.startswith("rvn_") for u in uids):
        raise _invalid(f"의견 ID를 1~{BATCH_MAX}개 주세요", field="notes")
    if len(uids) == 1:
        return uids[0], {"notes": uids}
    import hashlib
    return f"rvn_set_{hashlib.sha256(' '.join(uids).encode()).hexdigest()[:16]}", {"notes": uids}


def bodies(analysis: sqlite3.Connection, note_uids: Iterable[str]) -> list[list[str]]:
    """[uid, kind, body, target_ref] of each note, for the approval's digest; E_NOT_FOUND for a missing one."""
    uids = sorted(set(note_uids))
    rows = {r[0]: [r[0], r[1], r[2], r[3] or ""] for r in analysis.execute(
        f"SELECT note_uid, kind, body, target_ref FROM review_notes WHERE note_uid IN ({','.join('?' * len(uids))})",
        uids)} if uids else {}
    missing = [u for u in uids if u not in rows]
    if missing:
        raise CaseStrataError("E_NOT_FOUND", "그런 교차 검토 의견이 없습니다", {"notes": missing[:5]})
    return [rows[u] for u in uids]


def listing(analysis: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every note with how a person handled it: the approval in force over it. The approval in force
    for a target is its latest row, and after a revocation it has none (``digest.state_of``: an older
    approval of the same target does not come back), so what this lists can be revoked by naming it."""
    latest: dict[str, tuple] = {}   # target -> its latest row
    for row in analysis.execute(
            "SELECT approval_uid, target_id, decision, digest_input, approved_at FROM approvals "
            "WHERE target_kind = 'review_note' ORDER BY seq"):
        latest.pop(row[1], None)   # so that the order of the dict is the order of the rows in force
        latest[row[1]] = row
    handled: dict[str, dict[str, Any]] = {}
    for uid, target, decision, text, at in latest.values():
        if decision == "revoke":
            continue
        try:
            notes = json.loads(text).get("proposal", {}).get("notes", [])
        except (ValueError, AttributeError):
            continue
        for note in notes:
            # target_id: what a revoke names, one note's ID or the set's (batch_target)
            handled[note] = {"decision": decision, "approval_uid": uid, "target_id": target, "at": at,
                             "batch": len(notes)}
    rows = analysis.execute("SELECT note_uid, session_id, target_ref, kind, body, cites, created_at FROM review_notes "
                            "ORDER BY note_id").fetchall()
    return [{"note_uid": r[0], "session_id": r[1], "target_ref": r[2], "kind": r[3], "body": r[4],
             "cites": json.loads(r[5]), "created_at": r[6], "handled": handled.get(r[0])} for r in rows]
