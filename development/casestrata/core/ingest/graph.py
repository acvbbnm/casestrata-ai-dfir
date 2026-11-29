"""The relationship graph (Phase E, E11; data model 4, ``nodes``/``edges``/``edge_events``).

Derived from the sealed events and rebuilt whole each time (the derived tables can be dropped and made
again; ``derive_runs`` keeps the input generation). Points are hosts, accounts, addresses and
processes; lines are what the events say directly, so every line is ``direct_reference`` and keeps the
events it came from (at most ``EVENTS_PER_EDGE`` of them, the earliest):

- ``logon``: an account logged on to a host. Only records that are a successful logon on the host
  that wrote them count (``LOGON_CODES``); a failure, a logoff or another event of the
  authentication lane does not;
- ``logon_from``: an address such a logon came from;
- ``explicit_credentials``: a host where credentials were given for another machine (4648 is written
  on the machine the logon goes out from, ``TargetServerName`` is where it goes);
- ``flow``: an address talked to another one;
- ``exec``: a process ran on a host. Only execution evidence counts (the mappings' ``evidence``): a
  ShimCache or Amcache entry names a program that was on the host, not one that ran there.

Only the engine writes it (the evidence database's one writer).
"""
from __future__ import annotations

import sqlite3
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from casestrata.core import normalize
from casestrata.core.connect import immediate

BATCH = 5000
EVENTS_PER_EDGE = 1000
LOGON_CODES = {"4624", "4778", "1149", "ssh_accepted"}   # successes, written on the host logged on to
EXPLICIT = "4648"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _key(kind: str, value: str) -> str:
    value = value.strip()
    return value.lower() if kind in ("host", "account", "process") else value


def derive(conn: sqlite3.Connection, tick: Callable[[], None] = lambda: None) -> dict[str, Any]:
    with immediate(conn):
        generation = int(conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0])
        total = conn.execute("SELECT count(*) FROM events WHERE stream_id IN "
                             "(SELECT stream_id FROM streams WHERE sealed = 1)").fetchone()[0]
        derive_id = conn.execute("INSERT INTO derive_runs (kind, generation, state, rows_total, started_at) "
                                 "VALUES ('graph', ?, 'running', ?, ?)", (generation, total, _now())).lastrowid
    nodes: dict[tuple[str, str], str] = {}
    edges: dict[tuple[tuple[str, str], tuple[str, str], str], list[Any]] = {}

    def node(kind: str, value: Any) -> tuple[str, str] | None:
        if not isinstance(value, str) or not value.strip() or value.strip() in ("-", "::1", "127.0.0.1"):
            return None
        found = (kind, _key(kind, value))
        nodes.setdefault(found, value.strip())
        return found

    def edge(src: tuple[str, str] | None, dst: tuple[str, str] | None, kind: str, event_id: int, ts: Any) -> None:
        if src is None or dst is None or src == dst:
            return
        row = edges.setdefault((src, dst, kind), [ts, ts, 0, []])
        if ts is not None:
            row[0] = ts if row[0] is None else min(row[0], ts)
            row[1] = ts if row[1] is None else max(row[1], ts)
        row[2] += 1
        if len(row[3]) < EVENTS_PER_EDGE:
            row[3].append(event_id)

    ran = set(normalize.default().event_types("execution"))
    after = scanned = 0
    while True:
        tick()
        rows = conn.execute(
            "SELECT e.event_id, e.ts_us, coalesce(h.name, ''), e.event_code, e.lane, e.outcome, e.target_account, "
            "e.src_ip, e.dst_ip, e.process_name, e.domain, e.event_type FROM events e JOIN streams s "
            "ON s.stream_id = e.stream_id AND s.sealed = 1 LEFT JOIN hosts h ON h.host_id = e.host_id "
            "WHERE e.event_id > ? ORDER BY e.event_id LIMIT ?", (after, BATCH)).fetchall()
        if not rows:
            break
        for event_id, ts, host, code, lane, outcome, target, src_ip, dst_ip, process, domain, event_type in rows:
            after = event_id
            scanned += 1
            at = node("host", host)
            if code in LOGON_CODES and outcome != "failure":
                if at is not None:
                    edge(node("account", target), at, "logon", event_id, ts)
                    edge(node("ip", src_ip), at, "logon_from", event_id, ts)
            elif code == EXPLICIT:
                edge(at, node("host", domain) or node("ip", dst_ip), "explicit_credentials", event_id, ts)
            elif src_ip and dst_ip:
                edge(node("ip", src_ip), node("ip", dst_ip), "flow", event_id, ts)
            if process and at is not None and event_type in ran:
                edge(at, node("process", process), "exec", event_id, ts)
    with immediate(conn):
        conn.execute("DELETE FROM edge_events")
        conn.execute("DELETE FROM edges")
        conn.execute("DELETE FROM nodes")
        ids = {}
        for (kind, key), display in sorted(nodes.items()):
            ids[(kind, key)] = conn.execute("INSERT INTO nodes (kind, key, display) VALUES (?, ?, ?)",
                                            (kind, key, display)).lastrowid
        for (src, dst, kind), (first, last, count, events) in sorted(edges.items()):
            edge_id = conn.execute("INSERT INTO edges (src, dst, type, basis, first_us, last_us, event_count) "
                                   "VALUES (?, ?, ?, 'direct_reference', ?, ?, ?)",
                                   (ids[src], ids[dst], kind, first, last, count)).lastrowid
            conn.executemany("INSERT INTO edge_events (edge_id, event_id) VALUES (?, ?)",
                             [(edge_id, e) for e in events])
        conn.execute("UPDATE derive_runs SET state = 'finished', rows_scanned = ?, finished_at = ? WHERE derive_id = ?",
                     (scanned, _now(), derive_id))
    return {"derive_id": derive_id, "scanned": scanned, "nodes": len(nodes), "edges": len(edges)}
