"""Detections: rule matches stored as rows (docs/spec/05_DESIGN_SPEC.md 6.5, 7.1 derived tables).

``ensure()`` writes the rule set the engine runs with into ``rulesets`` and ``rules`` (once per set:
its hash is unique) and gives each rule's ``rule_id``. Workers match records as they normalize them;
the writer stores what they matched for the first event of each record (``detections``), in the
transaction of the batch, and removes it with the stream's rows when a stream is given up.

``rescan()`` is the ``rescan_rules`` job: detections are derived rows, so it deletes them and matches
every stored event again with the current rule set, a batch at a time. ``derive_runs`` keeps how many
events were scanned of how many, so a scan that stopped half way says so.

An event no rule is for (by its artifact, event code, channel and event type) is counted and left:
its record is not read back from what the case keeps. The engine gives ``rescan()`` a guard
(``ruleguard.Guard``), and the rules are then evaluated in a process of its own that is ended when an
answer does not come: an event whose evaluation did not end is given up and named in the result.
"""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from casestrata.core import rules as rule_engine
from casestrata.core.connect import immediate
from casestrata.core.ingest import renormalize
from casestrata.core.parsers import ParseContext, registry

BATCH = 5_000
GIVEN_UP_SHOWN = 50      # the events given up that a result names
ASK = 200                # events evaluated between two calls of ``tick`` (a guard waits up to its limit for each)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure(conn: sqlite3.Connection, ruleset: rule_engine.Ruleset) -> dict[str, int]:
    """The rule_id of each rule of ``ruleset``, its rows written if they were not there."""
    with immediate(conn):
        row = conn.execute("SELECT ruleset_id FROM rulesets WHERE sha256 = ?", (ruleset.sha256,)).fetchone()
        if row is None:
            ruleset_id = conn.execute("INSERT INTO rulesets (source, license, sha256, loaded_at) VALUES (?, ?, ?, ?)",
                                      (ruleset.source, ruleset.license, ruleset.sha256, _now())).lastrowid
            conn.executemany(
                "INSERT INTO rules (ruleset_id, rule_uid, title, level, author, state, skip_reason, tags) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [(ruleset_id, r.uid, r.title, r.level, r.author, "active" if r.active else "skipped", r.skip_reason,
                  json.dumps(list(r.tags)) if r.tags else None) for r in ruleset.rules])
        else:
            ruleset_id = row[0]
            # the set this engine runs: the one the screens count as active and skipped (query.rules_summary)
            conn.execute("UPDATE rulesets SET loaded_at = ? WHERE ruleset_id = ?", (_now(), ruleset_id))
        return dict(conn.execute("SELECT rule_uid, rule_id FROM rules WHERE ruleset_id = ? AND state = 'active'",
                                 (ruleset_id,)))


def counts(conn: sqlite3.Connection, ruleset: rule_engine.Ruleset) -> dict[str, int]:
    """How many rules of the set are active and how many skipped: shown together, always (6.5)."""
    return {"active": len(ruleset.active), "skipped": len(ruleset.rules) - len(ruleset.active)}


def rescan(conn: sqlite3.Connection, ruleset: rule_engine.Ruleset, rule_ids: Mapping[str, int],
           tick: Callable[[], None] = lambda: None, parsers: Sequence[Any] = registry.PARSERS,
           guard: Any = None) -> dict[str, Any]:
    """Match every stored event again, as the worker matched it when it was read: on the standard
    fields, and on the record as its parser read it where that can be had again. ``tick`` is called
    between batches (a job that is asked to stop raises from it); the run then stays ``running``
    with what it had scanned.

    With ``guard`` the rules are evaluated by it (``guard.explain(views)``: for each view what
    ``Ruleset.explain`` gives, or None for one that did not end); without, here."""
    with immediate(conn):
        generation = int(conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0])
        total = conn.execute("SELECT count(*) FROM events WHERE stream_id IN "
                             "(SELECT stream_id FROM streams WHERE sealed = 1)").fetchone()[0]
        derive = conn.execute("INSERT INTO derive_runs (kind, generation, input_sha256, state, rows_total, started_at) "
                              "VALUES ('rules', ?, ?, 'running', ?, ?)",
                              (generation, ruleset.sha256, total, _now())).lastrowid
        conn.execute("DELETE FROM detections")
    scanned = found = 0
    after = 0
    given_up: list[int] = []
    readers: dict[str | None, Any] = {}
    while True:
        tick()
        rows = conn.execute(
            "SELECT e.event_id, e.raw_id, e.artifact, coalesce(u.channel, ''), e.event_code, e.lane, h.name, e.attrs, "
            "e.event_type, e.outcome, e.actor_account, e.target_account, e.logon_type, e.session_id, e.src_ip, "
            "e.src_port, e.dst_ip, e.dst_port, e.domain, e.process_name, e.process_path, e.command_line, e.pid, "
            "e.parent_pid, e.parent_name, e.file_path, e.file_hash, e.registry_key, s.parser, s.lineage "
            "FROM events e JOIN streams s ON s.stream_id = e.stream_id AND s.sealed = 1 "
            "LEFT JOIN log_units u ON u.unit_id = e.unit_id LEFT JOIN hosts h ON h.host_id = e.host_id "
            "WHERE e.event_id > ? ORDER BY e.event_id LIMIT ?", (after, BATCH)).fetchall()
        if not rows:
            break
        hits = []
        asked: list[tuple[int, dict[str, Any]]] = []
        seen_raw: set[int] = set()
        for row in rows:
            event_id, raw_id, artifact, channel, code, lane, host, attrs = row[:8]
            after = event_id
            scanned += 1
            if raw_id in seen_raw:  # one detection per record, on its first event
                continue
            seen_raw.add(raw_id)
            columns = dict(zip(COLUMNS, row[8:8 + len(COLUMNS)]))
            columns = {k: v for k, v in columns.items() if v is not None}
            try:
                extra = json.loads(attrs) if attrs else {}
            except ValueError:
                extra = {}
            view = rule_engine.view_of(artifact, channel, code, lane, columns, extra, host)
            if not ruleset.candidates(view):
                continue        # no rule is for an event of this place: its record is not read back
            parser_name, lineage = row[-2:]
            if parser_name not in readers:
                found_parser = registry.get(parser_name, parsers) if parser_name else None
                readers[parser_name] = found_parser if getattr(found_parser, "fields_of", None) is not None else None
            if readers[parser_name] is not None:
                raw = renormalize.fields_of(conn, raw_id, readers[parser_name],
                                            ParseContext(lineage, registry.stream_name(lineage)))
                if raw is not None:
                    view[rule_engine.RAW] = raw
            asked.append((event_id, view))
        answers: list[Any] = []
        for start in range(0, len(asked), ASK):
            if start:
                tick()      # between two questions: a stop that was asked for is heard within one of them
            part = [view for _, view in asked[start:start + ASK]]
            answers += [ruleset.explain(view) for view in part] if guard is None else guard.explain(part)
        for (event_id, _), matched in zip(asked, answers):
            if matched is None:     # its evaluation did not end: said, not passed over
                given_up.append(event_id)
                continue
            for uid, fields in matched:
                if uid in rule_ids:
                    hits.append((rule_ids[uid], event_id, json.dumps(list(fields)) if fields else None))
        with immediate(conn):
            conn.executemany("INSERT OR IGNORE INTO detections (rule_id, event_id, matched) VALUES (?, ?, ?)", hits)
            conn.execute("UPDATE derive_runs SET rows_scanned = ? WHERE derive_id = ?", (scanned, derive))
        found += len(hits)
    with immediate(conn):
        conn.execute("UPDATE derive_runs SET state = 'finished', rows_scanned = ?, finished_at = ? WHERE derive_id = ?",
                     (scanned, _now(), derive))
    done: dict[str, Any] = {"derive_id": derive, "scanned": scanned, "total": total, "detections": found,
                            "given_up": len(given_up), **counts(conn, ruleset)}
    if given_up:
        done["given_up_events"] = given_up[:GIVEN_UP_SHOWN]
    return done


COLUMNS = ("event_type", "outcome", "actor_account", "target_account", "logon_type", "session_id", "src_ip",
           "src_port", "dst_ip", "dst_port", "domain", "process_name", "process_path", "command_line", "pid",
           "parent_pid", "parent_name", "file_path", "file_hash", "registry_key")
