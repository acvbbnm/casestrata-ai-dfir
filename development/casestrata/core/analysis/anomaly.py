"""What stands out (Evidence Atlas ``anomaly.py`` on the query layer).

Simple, explainable scores over the events in scope, each with the features that made it:

    rare_program       a program seen on one machine only, a few times, in the case
    obfuscated_command a command line long and of high entropy, or with an encoded PowerShell argument
    rare_destination   a public address only one machine talked to, a few times
    beaconing          connections from one machine to one address at near-regular intervals

Evidence Atlas also ran an isolation forest over every entity; its output could not be traced back to a reason a
person could check, so it is not carried over. A score is a ranking for a person, not a detection.

Programs and command lines are read from execution evidence only (the mappings' ``evidence``), not
from a lane: a ShimCache or Amcache entry names a program that was on the machine, not one that ran,
and hundreds of them would each be a "rare program" (docs/design/PHASE_F_PLAN.md F0).
"""
from __future__ import annotations

import math
import re
import statistics
import time
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from casestrata.core import normalize
from casestrata.core.analysis import host_form, is_public, result
from casestrata.core.query import AnalysisResult, Filter, Reader, params_sha256
from casestrata.core.store import query as q

SECOND = 1_000_000
CITES_KEPT = 5              # the records a line names
_ENCODED =re.compile(r"(?:^|\s)-(?:e|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", re.I)


@dataclass
class Anomaly:
    kind: str
    score: float
    host: str
    value: str
    cites: list[str]
    features: dict[str, Any] = field(default_factory=dict)
    first_us: int | None = None     # the span of the records it was scored on
    last_us: int | None = None


def _span(rows) -> tuple[int | None, int | None]:
    times = [r["ts_us"] for r in rows if r.get("ts_us") is not None]
    return (min(times), max(times)) if times else (None, None)


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def beaconing_score(times: list[int]) -> float:
    """1 for perfectly regular intervals, towards 0 as they spread (coefficient of variation)."""
    if len(times) < 5:
        return 0.0
    gaps = [b - a for a, b in zip(times, times[1:]) if b > a]
    if len(gaps) < 4:
        return 0.0
    mean = statistics.fmean(gaps)
    return max(0.0, 1.0 - statistics.pstdev(gaps) / mean) if mean > 0 else 0.0


def detect(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *, min_score: float = 0.5,
           limit: int = 50, budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Anomaly]:
    base = Filter.of(flt).canonical()
    ran = normalize.default().event_types("execution")
    # the caller's event types narrow it further; none of them execution evidence leaves nothing to read
    # (an event type no mapping names, so the scan still reports its coverage)
    wanted = [t for t in base.get("event_types") or ran if t in ran]
    deadline = time.monotonic() + budget

    def left() -> float:                # the analysis has one budget: each reading has what is left of it
        return max(0.0, deadline - time.monotonic())
    ran_here = {**base, "lanes": [], "event_types": wanted or ["-"]}
    processes = q.scan(conn, ran_here, budget=left())
    network = q.scan(conn, {**base, "lanes": ["network"]}, budget=left())
    # What is rare is counted by the database over every row, not over the rows a scan handed out: a
    # program the two hundred thousand rows read held twice was "rare" whatever the rest of the case held.
    rare_programs = q.rare_values(conn, ran_here, "process_name", same_host=host_form, lower=True, limit=limit,
                                  budget=left())
    rare_places = q.rare_values(conn, {**base, "lanes": ["network"]}, "dst_ip", same_host=host_form, keep=is_public,
                                by_count=False, limit=limit, budget=left())
    found: list[Anomaly] = []
    more = 0                            # the rare values there are beyond those handed out

    # A command that stands out, once for a machine: how many times it ran there, and the first runs to
    # look at. As it was every run was a line: a task that starts the same encoded command every five
    # minutes took all the places of the list (patch 3-1).
    commands: dict[tuple[str, str], list] = {}
    for row in processes.rows:
        command = str(row.get("command_line") or "")
        if command:
            commands.setdefault((host_form(row.get("host")), command), []).append(row)
    for (host, command), rows in commands.items():
        score, features = 0.0, {}
        h = entropy(command)
        if len(command) >= 80 and h >= 4.5:
            score, features = min(1.0, (h - 4.0) / 2.0), {"entropy": round(h, 2), "length": len(command)}
        if _ENCODED.search(command):
            score, features = max(score, 0.9), {**features, "encoded_argument": True}
        if score:
            # the rows come in time order, those without a time last: the first of them are shown
            found.append(Anomaly("obfuscated_command", round(score, 3), host, command[:300],
                                 [r["cite"] for r in rows[:CITES_KEPT]], {**features, "count": len(rows)}, *_span(rows)))
    for kind, rare in (("rare_program", rare_programs), ("rare_destination", rare_places)):
        for item in rare.items:
            score = round(0.6 + 0.1 * (3 - item.count), 3) if kind == "rare_program" else 0.6
            found.append(Anomaly(kind, score, item.host, item.value, list(item.cites),
                                 {"machines": 1, "times": item.count}, item.first_us, item.last_us))
        more += sum(n["found"] - n["listed"] for n in rare.notes if n.get("code") == "listed_top")

    by_dst: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    for row in network.rows:
        dst = row.get("dst_ip")
        if dst and is_public(dst):
            by_dst[str(dst)][host_form(row.get("host"))].append(row)
    for dst, hosts in by_dst.items():
        for host, rows in hosts.items():
            times = sorted(r["ts_us"] for r in rows if r.get("ts_us") is not None)
            score = beaconing_score(times)
            if score >= 0.8:
                gaps = [b - a for a, b in zip(times, times[1:])]
                found.append(Anomaly("beaconing", round(score, 3), host, dst, [r["cite"] for r in rows][:5],
                                     {"connections": len(times), "interval_s": round(statistics.fmean(gaps) / SECOND, 1)},
                                     times[0], times[-1]))
    picked = sorted((a for a in found if a.score >= min_score), key=lambda a: (-a.score, a.kind, a.value))[:limit]
    notes = [{"code": "ranking_only", "detail": "점수는 사람이 볼 순서이지 탐지가 아니다"}]
    if len(found) + more > len(picked):
        notes.append({"code": "listed_top", "listed": len(picked), "found": len(found) + more})
    return result(picked, [processes, network, rare_programs, rare_places],
                  params_sha256(kind="anomaly", filter=base, min_score=min_score, limit=limit), notes)
