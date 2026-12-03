"""Renormalize: the interpretation of stored events again, from their raw records, with the mappings
the engine runs now (docs/spec/05_DESIGN_SPEC.md 4.2, 6.2: ``renormalize``).

An event's identity never changes (event_uid, stream, raw record, record_ref, ts_field: the schema's
trigger refuses it), so a citation or an approval that names an event keeps naming the same event.
What changes are its interpretation columns: the normalized columns, ``attrs``, summary, lane, the
kind of its time and the time itself, and ``interp_rev``, which points at the ``interp_revisions``
row of this run (kind ``renormalize``, with the ``norm_hash`` applied).

- The fields of a record are read again from its raw record by the parser that read it
  (``Parser.fields_of``). A parser that cannot (a CSV row needs its header) leaves its streams as
  they are and they are counted as ``unsupported``; so do the records it cannot read again.
- A time the new mapping no longer gives, or can only give without a zone where the stored one had
  a basis (a zone from the host, a year from the file), is left as it is: the context of the first
  reading (a year hint, a zone) is not all kept, and a renormalization never makes a time worse.
- The host and the log unit stay. When the new mapping would give a record another host or channel,
  that is counted (``unit_changes``), not done: moving events between log units is a reparse.
- The rules are matched again on what changed, and the record's detections replaced.
"""
from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from casestrata.core import frames, normalize, worker
from casestrata.core import rules as rule_engine
from casestrata.core.connect import immediate
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import gaps
from casestrata.core.ingest.fsrows import KINDS as FS_KINDS
from casestrata.core.parsers import ParseContext, Parser, RawRecord, registry
from casestrata.core.store import rawstore

COLUMNS = tuple(sorted(normalize.COLUMNS))
ASK = 200                # records of one stream read again between two calls of ``tick``


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def fields_of(conn: sqlite3.Connection, raw_id: int, parser: Any, context: ParseContext) -> Mapping[str, Any] | None:
    """The record as its parser read it, from what the case keeps of it; None when it cannot be had
    again (a record that does not read). For the rescan of the rules, which matches a rule's field
    against the record's own value as the worker did when it was read."""
    try:
        codec, payload, dictionary = conn.execute(
            "SELECT r.codec, r.payload, d.dict FROM records_raw r LEFT JOIN codec_dicts d ON d.dict_id = r.dict_id "
            "WHERE r.raw_id = ?", (raw_id,)).fetchone()
        found = parser.fields_of(rawstore.decode(codec, payload, dictionary), context)
    except Exception:  # noqa: BLE001  what was kept does not read: the rule sees the standard fields alone
        return None
    return found if isinstance(found, Mapping) else None


def run(conn: sqlite3.Connection, normalizer: normalize.Normalizer, ruleset: rule_engine.Ruleset,
        rule_ids: Mapping[str, int], *, stream_ids: Sequence[int] | None = None, approval_uid: str | None = None,
        parsers: Sequence[Parser] = registry.PARSERS, tick: Callable[[], None] = lambda: None) -> dict[str, Any]:
    """Renormalize the sealed streams given (all of them by default); what was done."""
    where = "s.sealed = 1 AND s.duplicate_of IS NULL AND s.parser IS NOT NULL"
    args: list[Any] = []
    if stream_ids is not None:
        wanted = [int(i) for i in stream_ids]
        where += " AND s.stream_id IN (%s)" % ",".join("?" * len(wanted)) if wanted else " AND 0"
        args += wanted
    streams = conn.execute(f"SELECT s.stream_id, s.lineage, s.parser, s.origin, s.artifact_guess FROM streams s "
                           f"WHERE {where} ORDER BY s.stream_id", args).fetchall()
    with immediate(conn):
        rev = conn.execute(
            "INSERT INTO interp_revisions (kind, scope_json, params_json, norm_hash, approval_uid, started_at) "
            "VALUES ('renormalize', ?, ?, ?, ?, ?)",
            (json.dumps({"stream_ids": stream_ids if stream_ids is None else list(stream_ids)}),
             json.dumps({"norm_hash": normalizer.norm_hash.hex(), "rules": ruleset.sha256.hex()}),
             normalizer.norm_hash, approval_uid, _now())).lastrowid
    zones = {name: (tz, basis) for name, tz, basis in conn.execute(
        "SELECT name, tz_name, tz_basis FROM hosts WHERE tz_name IS NOT NULL AND tz_basis IS NOT NULL")}
    done = {"rev": rev, "streams": 0, "events_changed": 0, "unsupported_streams": 0, "unread_records": 0,
            "times_kept": 0, "unit_changes": 0}
    read_again: list[int] = []
    try:
        for stream_id, lineage, parser_name, origin, artifact in streams:
            tick()
            parser = registry.get(parser_name, parsers)
            if parser is None or artifact in FS_KINDS or getattr(parser, "fields_of", None) is None:
                done["unsupported_streams"] += 1
                continue
            request = frames.Request(parser.name, lineage, b"\x00" * 32, 0, None, origin, artifact or "", zones, None,
                                     normalizer.norm_hash.hex(), (), "")   # the rules are matched below, not by a worker
            normalizing = worker._Normalizing(request, parser, normalizer)
            normalizing.ruleset = ruleset      # the engine's own, with the folders a person named: not loaded again
            context = ParseContext(lineage, registry.stream_name(lineage))
            _stream(conn, stream_id, parser, normalizing, context, rev, rule_ids, done, tick)
            done["streams"] += 1
            read_again.append(stream_id)
    except BaseException:
        # Stopped half way (a stop that was asked for, rules that could not be asked): each stream read
        # again is rewritten already, in its own transaction. What rests on those events as they were
        # is stale all the same, and the revision says how many changed without saying it finished.
        if read_again:
            # The stop is what goes up, not a database that fails here too (``immediate`` gives a wait
            # that ran out as E_BUSY_RETRY). The generation then stays where it was: only the engine
            # writes this database, so that is another program holding it.
            with contextlib.suppress(sqlite3.Error, CaseStrataError):
                _settle(conn, rev, read_again, done, whole=False)
        raise
    _settle(conn, rev, read_again, done, whole=True)
    return done


def _settle(conn: sqlite3.Connection, rev: int, read_again: Sequence[int], done: Mapping[str, Any], *,
            whole: bool) -> None:
    """After the streams were read again: the spans and gaps follow, the revision is closed (only when
    the run came to its end) and the generation goes up."""
    with immediate(conn):
        # The times and the attributes of these streams' events may have changed, and the spans and
        # gaps of their log units are made of them (a gap is told by an event's code and attributes).
        hosts: set[int] = set()
        for start in range(0, len(read_again), 500):
            part = read_again[start:start + 500]
            hosts |= {h for (h,) in conn.execute(
                "SELECT DISTINCT u.host_id FROM unit_streams us JOIN log_units u ON u.unit_id = us.unit_id "
                f"WHERE us.stream_id IN ({','.join('?' * len(part))})", part)}
        for host_id in sorted(hosts):
            gaps.follow(conn, host_id)
        conn.execute("UPDATE interp_revisions SET rows_changed = ?, finished_at = ? WHERE rev = ?",
                     (done["events_changed"], _now() if whole else None, rev))
        # What was approved or derived on the events as they were is stale now (4.3, 10.6).
        conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'")


def _stream(conn: sqlite3.Connection, stream_id: int, parser: Any, normalizing: Any, context: ParseContext,
            rev: int, rule_ids: Mapping[str, int], done: dict[str, int], tick: Callable[[], None] = lambda: None) -> None:
    """One stream read again and rewritten, in one transaction at its end. ``tick`` is called every
    ``ASK`` records: a stop it raises is before that transaction, and leaves the stream as it was."""
    rows = conn.execute(
        "SELECT e.event_id, e.raw_id, e.record_ref, e.ts_field, e.tz_basis, r.payload, coalesce(h.name, ''), "
        "coalesce(u.channel, ''), e.ts_naive_us, r.codec, d.dict FROM events e JOIN records_raw r ON r.raw_id = e.raw_id "
        "LEFT JOIN codec_dicts d ON d.dict_id = r.dict_id "
        "LEFT JOIN hosts h ON h.host_id = e.host_id LEFT JOIN log_units u ON u.unit_id = e.unit_id "
        "WHERE e.stream_id = ? ORDER BY e.raw_id, e.event_id", (stream_id,)).fetchall()
    by_raw: dict[int, list[tuple]] = {}
    for row in rows:
        by_raw.setdefault(row[1], []).append(row)
    updates, detected, cleared = [], [], []
    for read, (raw_id, events) in enumerate(by_raw.items()):
        if read and read % ASK == 0:
            tick()
        payload = rawstore.decode(events[0][9], events[0][5], events[0][10])
        fields = parser.fields_of(payload, context)
        if fields is None:
            done["unread_records"] += 1
            continue
        record = normalizing(RawRecord(events[0][2], fields, payload))
        norm = record.norm
        if (norm.host or "") != events[0][6] or (norm.channel or "") != events[0][7]:
            done["unit_changes"] += 1
        times = {t.ts_field: t for t in norm.times}
        attrs = json.dumps(dict(norm.attrs), ensure_ascii=False, sort_keys=True) if norm.attrs else None
        columns = [norm.columns.get(name) for name in COLUMNS]
        for event_id, _, _, ts_field, old_basis, _, _, _, old_naive, *_ in events:
            t = times.get(ts_field)
            # Not worse than before: a basis it had, or a wall clock it had (a year from the file) and
            # would lose now that the year hint of the first reading is not there.
            keep = t is None or (t.tz_basis == "unknown" and (old_basis != "unknown"
                                                              or (old_naive is not None and t.ts_naive_us is None)))
            if keep:
                done["times_kept"] += 1
            updates.append((keep, t, norm.lane, norm.summary, attrs, columns, rev, event_id))
        first = events[0][0]
        cleared.append((first,))
        rested = norm.matched or ((),) * len(norm.rules)
        detected += [(rule_ids[u], first, json.dumps(list(fields)) if fields else None)
                     for u, fields in zip(norm.rules, rested) if u in rule_ids]
    sets = ", ".join(f"{c} = ?" for c in COLUMNS)
    with immediate(conn):
        for keep, t, lane, summary, attrs, columns, rev_, event_id in updates:
            if keep:
                changed = conn.execute(f"UPDATE events SET lane = ?, summary = ?, attrs = ?, {sets}, interp_rev = ? "
                                       "WHERE event_id = ?", (lane, summary, attrs, *columns, rev_, event_id)).rowcount
            else:
                changed = conn.execute(
                    f"UPDATE events SET lane = ?, summary = ?, attrs = ?, {sets}, time_kind = ?, ts_us = ?, "
                    "ts_naive_us = ?, ts_unc_us = ?, tz_basis = ?, tz_conf = ?, interp_rev = ? WHERE event_id = ?",
                    (lane, summary, attrs, *columns, t.time_kind, t.ts_us, t.ts_naive_us, t.ts_unc_us, t.tz_basis,
                     t.tz_conf, rev_, event_id)).rowcount
            done["events_changed"] += changed
        conn.executemany("DELETE FROM detections WHERE event_id = ?", cleared)
        conn.executemany("INSERT OR IGNORE INTO detections (rule_id, event_id, matched) VALUES (?, ?, ?)", detected)

