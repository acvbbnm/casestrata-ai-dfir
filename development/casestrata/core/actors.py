"""Attackers (Phase E, docs/design/PRODUCT_FLOW_AND_UI.md 2.A): which points of the investigation map
belong to which attacker.

The split is a reading of the evidence, not a fact: the AI proposes an attacker and the points it
thinks are theirs (``origin='ai'``); a person adopts it through the approval chain (target kind
``actor``). What an adoption covers is the member list at that moment, so adding or removing a member
afterwards makes the adoption stale (``digest``). The name and the colour are a person's labels and do
not.

A member is a ref of the map: a citation key (``ev:``/``fs:``/``usn:``), or a record of the analysis
database (``step:``, ``pin:``, ``hyp:``, ``chain:``). One point may belong to two attackers (a C2
server both used).
"""
from __future__ import annotations

import re
import secrets
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from casestrata.core.connect import immediate
from casestrata.core.errors import CaseStrataError

ORIGINS = ("ai", "human")
COLORS = 10              # slots: five colours (app.css --actor-0 .. 4), slots 5-9 reuse them dotted
NAME_MAX = 80
RATIONALE_MAX = 2000
MEMBERS_MAX = 500
MEMBER_RE = re.compile(r"(ev|fs|usn|step|pin|hyp|chain|ip|account|host|process|hash|domain|file):\S.{0,279}", re.S)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail)


def _text(value: Any, name: str, limit: int, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise _invalid(f"{name}은(는) 1~{limit}자 텍스트입니다", field=name)
    return value.strip()


def _members(refs: Any) -> list[str]:
    if not isinstance(refs, (list, tuple)) or not all(isinstance(r, str) for r in refs):
        raise _invalid("members는 참조 목록입니다", field="members")
    bad = [r[:40] for r in refs if not MEMBER_RE.fullmatch(r)]
    if bad:
        raise _invalid("구성원은 <종류>:<값> 꼴입니다(ev:, step:, pin:, hyp:, ip:, account:, host: 등)",
                       field="members", refs=bad[:5])
    found = list(dict.fromkeys(refs))
    if len(found) > MEMBERS_MAX:
        raise _invalid(f"구성원은 한 번에 {MEMBERS_MAX}개까지입니다", field="members")
    return found


def _actor_id(analysis: sqlite3.Connection, uid: Any) -> int:
    row = analysis.execute("SELECT actor_id FROM actors WHERE actor_uid = ?", (uid,)).fetchone() \
        if isinstance(uid, str) else None
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 공격자가 없습니다", {"actor_uid": str(uid)[:80]})
    return row[0]


def propose(analysis: sqlite3.Connection, name: str, members: Iterable[str] = (), *, rationale: str | None = None,
            origin: str = "ai") -> str:
    """A new attacker with its first members. Its colour is the next palette slot."""
    name = _text(name, "name", NAME_MAX)
    rationale = _text(rationale, "rationale", RATIONALE_MAX, required=False)
    refs = _members(list(members))
    if origin not in ORIGINS:
        raise _invalid("origin은 ai나 human입니다", field="origin")
    uid = f"act_{secrets.token_hex(8)}"
    with immediate(analysis):
        count = analysis.execute("SELECT count(*) FROM actors").fetchone()[0]
        actor_id = analysis.execute(
            "INSERT INTO actors (actor_uid, name, color, rationale, origin, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)", (uid, name, count % COLORS, rationale, origin, _now(), _now())).lastrowid
        analysis.executemany("INSERT INTO actor_members (actor_id, ref, origin, created_at) VALUES (?, ?, ?, ?)",
                             [(actor_id, ref, origin, _now()) for ref in refs])
    return uid


def assign(analysis: sqlite3.Connection, uid: str, add: Iterable[str] = (), remove: Iterable[str] = (), *,
           origin: str = "ai") -> int:
    """Add and remove members; the attacker's ``rev`` after (it rises when the members change).

    The AI does not change the members of an attacker a person made: nothing would show that a
    person's own grouping changed. One it proposed and a person adopted it may change, and the adoption
    is then stale (function spec FUNC-024): the person sees it and looks again."""
    add = _members(list(add) if isinstance(add, (list, tuple)) else add)
    remove = _members(list(remove) if isinstance(remove, (list, tuple)) else remove)
    if not add and not remove:
        raise _invalid("더하거나 뺄 구성원을 주세요", field="members")
    both = sorted(set(add) & set(remove))
    if both:
        raise _invalid("같은 구성원을 더하면서 뺄 수 없습니다", field="members", refs=[r[:40] for r in both[:5]])
    if origin not in ORIGINS:
        raise _invalid("origin은 ai나 human입니다", field="origin")
    with immediate(analysis):
        actor_id = _actor_id(analysis, uid)
        if origin == "ai":
            made_by = analysis.execute("SELECT origin FROM actors WHERE actor_id = ?", (actor_id,)).fetchone()[0]
            if made_by == "human":
                raise CaseStrataError("E_HUMAN_ONLY", "사람이 만든 공격자의 구성원은 사람만 바꿉니다")
        changed = 0
        for ref in add:
            changed += analysis.execute("INSERT OR IGNORE INTO actor_members (actor_id, ref, origin, created_at) "
                                        "VALUES (?, ?, ?, ?)", (actor_id, ref, origin, _now())).rowcount
        for ref in remove:
            changed += analysis.execute("DELETE FROM actor_members WHERE actor_id = ? AND ref = ?",
                                        (actor_id, ref)).rowcount
        if changed:
            analysis.execute("UPDATE actors SET rev = rev + 1, updated_at = ? WHERE actor_id = ?", (_now(), actor_id))
        return analysis.execute("SELECT rev FROM actors WHERE actor_id = ?", (actor_id,)).fetchone()[0]


def label(analysis: sqlite3.Connection, uid: str, *, name: str | None = None, color: int | None = None) -> None:
    """A person's name and colour for an attacker (no new revision: the adoption is of the members)."""
    if name is None and color is None:
        raise _invalid("이름이나 색을 주세요")
    if name is not None:
        name = _text(name, "name", NAME_MAX)
    if color is not None and (not isinstance(color, int) or isinstance(color, bool) or not 0 <= color < COLORS):
        raise _invalid(f"color는 색 슬롯 0~{COLORS - 1}입니다", field="color")
    with immediate(analysis):
        actor_id = _actor_id(analysis, uid)
        analysis.execute("UPDATE actors SET name = coalesce(?, name), color = coalesce(?, color), updated_at = ? "
                         "WHERE actor_id = ?", (name, color, _now(), actor_id))


def members_of(analysis: sqlite3.Connection, actor_id: int) -> list[str]:
    return [r[0] for r in analysis.execute("SELECT ref FROM actor_members WHERE actor_id = ? ORDER BY ref",
                                           (actor_id,))]


def listing(analysis: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every attacker with its members (the adoption state is the approval chain's: see ``digest``)."""
    rows = analysis.execute("SELECT actor_id, actor_uid, name, color, rationale, rev, origin, created_at "
                            "FROM actors ORDER BY actor_id").fetchall()
    return [{"actor_uid": r[1], "name": r[2], "color": r[3], "rationale": r[4], "rev": r[5], "origin": r[6],
             "created_at": r[7], "members": members_of(analysis, r[0])} for r in rows]
