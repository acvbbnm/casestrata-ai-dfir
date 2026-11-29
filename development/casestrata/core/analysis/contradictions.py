"""Where the evidence disagrees with itself (Evidence Atlas ``contradictions.py`` on the query layer).

    timestomp       a file whose $STANDARD_INFORMATION creation time is before its $FILE_NAME one
                    (``si_lt_fn``); with zero sub-seconds as well it is the usual mark of a tool
    log_gap         a log unit cleared, stopped or missing records (the gaps of 9.1)
    ran_unlogged    a program a Prefetch file says ran, at a time process creation was being logged on
                    that machine, without a process creation record of it near that time: the server
                    template's judgment (9.3) is ``absent``. ``unverifiable`` is no contradiction and is
                    counted, not listed
    export_only     an event an export holds inside the record range of the original that lacks it (9.5)

Each is a candidate for a person to look at. None of them is a finding on its own.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from casestrata.core import coverage, expect
from casestrata.core.analysis import host_form, result
from casestrata.core.query import AnalysisResult, Filter, Reader, params_sha256
from casestrata.core.store import query as q

SECOND = 1_000_000
PROCESS_TEMPLATES = ("win_process_creation", "sysmon_process_create")
RAN_WINDOW_US = 60 * SECOND       # around a Prefetch run time
RAN_CHECKS = 200                  # Prefetch run times judged at most


@dataclass
class Contradiction:
    kind: str
    host: str
    cites: list[str]
    detail: dict[str, Any] = field(default_factory=dict)
    ts_us: int | None = None


def detect(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *,
           budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Contradiction]:
    base = Filter.of(flt)
    found: list[Contradiction] = []
    notes: list[dict[str, Any]] = []
    scans = []

    # timestomping
    cursor, seen = None, 0
    while True:
        page = q.select_files(conn, {"hosts": list(base.hosts), "stomped": True}, cursor=cursor, limit=1000)
        for row in page.rows:
            seen += 1
            found.append(Contradiction("timestomp", row["host"], [row["cite"]], {
                "name": row["name"], "path": row["path"], "si_created_us": row["si_created_us"],
                "fn_created_us": row["fn_created_us"], "usec_zero": bool(row["usec_zero"]),
                "strength": "strong" if row["usec_zero"] else "weak"}, row["si_created_us"]))
        cursor = page.next_cursor
        if not page.has_more or cursor is None or seen >= 10_000:
            if page.has_more:
                notes.append({"code": "timestomp_cut", "listed": seen, "total": page.total,
                              "detail": "시각 조작 후보가 많아 앞의 1만 건만 적었다"})
            break

    # gaps
    for gap in coverage.gaps(conn, base):
        if gap.coverage_basis != "observed":
            continue
        found.append(Contradiction("log_gap", gap.host, [gap.evidence] if gap.evidence else [],
                                   {"gap": gap.kind, "artifact": gap.artifact, "channel": gap.channel,
                                    "start_us": gap.start_us, "end_us": gap.end_us, "detail": gap.detail},
                                   gap.start_us if gap.start_us is not None else gap.end_us))

    # a program that ran without a process creation record while those were being kept
    runs = q.scan(conn, {**base.canonical(), "artifacts": ["prefetch"]}, budget=budget)
    scans.append(runs)
    judged = unverifiable = 0
    for row in runs.rows:
        if judged >= RAN_CHECKS:
            notes.append({"code": "ran_unlogged_cut", "judged": judged, "detail": "Prefetch 실행 시각은 앞의 200건만 판정했다"})
            break
        if row.get("ts_us") is None or not row.get("host") or not row.get("process_name"):
            continue
        params = {"host": row["host"], "from_us": row["ts_us"] - RAN_WINDOW_US, "to_us": row["ts_us"] + RAN_WINDOW_US,
                  "process": row["process_name"]}
        verdicts = [expect.evaluate(conn, template, params) for template in PROCESS_TEMPLATES]
        judged += 1
        if any(v.result == "present" for v in verdicts):
            continue
        absent = [v for v in verdicts if v.result == "absent"]
        if absent:
            found.append(Contradiction("ran_unlogged", host_form(row["host"]), [row["cite"]], {
                "process_name": row["process_name"], "templates": [v.template_id for v in absent],
                "policy_hash": absent[0].policy_hash, "window": list(absent[0].window)}, row["ts_us"]))
        else:
            unverifiable += 1
    if unverifiable:
        notes.append({"code": "ran_unverifiable", "runs": unverifiable,
                      "detail": "프로세스 생성 기록이 남는 설정인지 확인할 수 없는 실행은 모순으로 보지 않았다"})

    # what only an export holds
    for item in expect.export_only(conn).items:
        if base.hosts and item.host.lower() not in {h.lower() for h in base.hosts}:
            continue
        found.append(Contradiction("export_only", item.host, [item.cite], {
            "artifact": item.artifact, "channel": item.channel, "record_id": item.record_id,
            "observed_range": list(item.observed_range)}, item.ts_us))
    found.sort(key=lambda c: (c.ts_us is None, c.ts_us or 0, c.kind))
    return result(found, scans, params_sha256(kind="contradictions", filter=base.canonical()), notes)
