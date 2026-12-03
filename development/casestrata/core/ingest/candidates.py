"""The engine's remaining candidates (docs/spec/05_DESIGN_SPEC.md 7.3: ``candidates`` is a table the engine
derives from the evidence, in the evidence database).

At the end of an import, from the evidence alone:

    detection     the records one rule matched on one machine (target ``rule:<uid>@<host>``)
    timestomp     a file whose $SI creation time is before its $FN one
    ran_unlogged  a program a Prefetch file says ran without a process creation record, while those
                  were being kept (the absence template says ``absent``)
    log_gap       a log unit cleared, stopped or missing records
    export_only   an event an export holds inside the record range of the original that lacks it (9.5)

Whether a candidate is explained (cited in the reasoning, linked or set aside by a person) is not
the engine's to know: it is worked out when the candidates are read, from the analysis database
(``core/analysis/candidates.py``). A candidate no longer found is made inactive, not removed: a
person may have looked at it.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from casestrata.core import expect
from casestrata.core.analysis import contradictions, host_form
from casestrata.core.connect import immediate
from casestrata.core.store import query as store_query

KINDS = ("detection", "timestomp", "ran_unlogged", "log_gap", "export_only")
CITES_KEPT = 10


def candidate_uid(kind: str, target: str) -> str:
    return "cand_" + hashlib.sha256(f"{kind}\n{target}".encode()).hexdigest()[:24]


def found(conn: sqlite3.Connection) -> list[tuple[str, str, dict[str, Any], float | None]]:
    """(kind, target, why, score) of every candidate the evidence holds now."""
    out: list[tuple[str, str, dict[str, Any], float | None]] = []
    rules = store_query.rules_info(conn)
    detected = store_query.scan(conn, {"detected": True}, budget=60.0, include_rules=True)
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in detected.rows:
        for uid in row.get("rules") or ():
            key = (uid, host_form(row.get("host")))
            entry = groups.setdefault(key, {"rule_uid": uid, "host": key[1], "count": 0, "cites": [],
                                            "title": rules[uid].title if uid in rules else uid,
                                            "level": rules[uid].level if uid in rules else None})
            entry["count"] += 1
            if len(entry["cites"]) < CITES_KEPT:
                entry["cites"].append(row["cite"])
    for (uid, host), why in sorted(groups.items()):
        out.append(("detection", f"rule:{uid}@{host}", why, None))
    found_contra = contradictions.detect(conn, budget=60.0)
    for item in found_contra.items:
        if item.kind in ("timestomp", "ran_unlogged", "log_gap"):
            # a record that marks it names it; otherwise all of what it is (a lost chunk has no time,
            # and two of them on one machine are two candidates, not one)
            target = item.cites[0] if item.cites else f"{item.kind}:" + hashlib.sha256(json.dumps(
                {"host": item.host, **item.detail}, sort_keys=True, default=str).encode()).hexdigest()[:24]
            out.append((item.kind, target, {"host": item.host, "cites": item.cites, **item.detail}, None))
    for note in found_contra.notes:
        # what the analysis could not get to is a candidate as well: the rest is not gone
        kind = {"timestomp_cut": "timestomp", "ran_unlogged_cut": "ran_unlogged"}.get(note.get("code"))
        if kind:
            out.append((kind, "cut", {"cites": [], **note}, None))
        elif note.get("code") == "scan_incomplete":
            out.append(("ran_unlogged", "scan_incomplete", {"cites": [], **note}, None))
    for item in expect.export_only(conn).items:
        out.append(("export_only", item.cite, {"host": item.host, "artifact": item.artifact, "channel": item.channel,
                                                "record_id": item.record_id, "cites": [item.cite],
                                                "observed_range": list(item.observed_range)}, None))
    if not detected.scan.complete:
        out.append(("detection", "scan_incomplete", {"cites": [], "rows_considered": detected.scan.rows_considered,
                                                      "stopped_by": detected.scan.stopped_by}, None))
    unique: dict[tuple[str, str], tuple[str, str, dict[str, Any], float | None]] = {}
    for item in out:
        unique.setdefault((item[0], item[1]), item)
    out = list(unique.values())
    return out


def refresh(conn: sqlite3.Connection) -> int:
    """Bring ``candidates`` up to date with the evidence; how many are active."""
    items = found(conn)
    with immediate(conn):
        now = int(conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0])
        seen = set()
        for kind, target, why, score in items:
            seen.add((kind, target))
            conn.execute(
                "INSERT INTO candidates (candidate_uid, kind, target, why, score, first_seen_gen, computed_gen, active) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 1) ON CONFLICT (kind, target) DO UPDATE SET why = excluded.why, "
                "score = excluded.score, computed_gen = excluded.computed_gen, active = 1",
                (candidate_uid(kind, target), kind, target, json.dumps(why, ensure_ascii=False, sort_keys=True), score,
                 now, now))
        # A kind whose reading was stopped by its time looked at nothing: what the reading before it found is
        # not gone. (The time-stomping candidates were put away, and the line saying the reading was cut was
        # all that was left of them.)
        unread = {kind for kind, target, why, _ in items if target == "cut" and why.get("stopped_by") == "time_budget"}
        for kind, target in conn.execute("SELECT kind, target FROM candidates WHERE active = 1").fetchall():
            if (kind, target) not in seen and kind not in unread:
                conn.execute("UPDATE candidates SET active = 0, computed_gen = ? WHERE kind = ? AND target = ?",
                             (now, kind, target))
        # the ones kept from the reading before count (this reading's alone were said)
        return conn.execute("SELECT count(*) FROM candidates WHERE active = 1").fetchone()[0]
