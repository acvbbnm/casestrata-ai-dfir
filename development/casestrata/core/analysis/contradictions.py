"""Where the evidence disagrees with itself (Evidence Atlas ``contradictions.py`` on the query layer).

    timestomp       a file whose $STANDARD_INFORMATION creation time is not its $FILE_NAME one, made apart
                    from any bulk creation of files (an installed system is made of files whose $SI is
                    before their $FN) or with a creation no package gives (wiped, after the name, out of
                    any disk's time), outside the folders a system keeps its packages in; with zero
                    sub-seconds as well it is the usual mark of a tool (``stomp_reasons``)
    log_gap         a log unit cleared, stopped or missing records (the gaps of 9.1)
    ran_unlogged    a program a Prefetch file says ran, at a time process creation was being logged on
                    that machine, without a process creation record of it near that time: the server
                    template's judgment (9.3) is ``absent``. ``unverifiable`` is no contradiction and is
                    counted, not listed
    export_only     an event an export holds inside the record range of the original that lacks it (9.5)

Each is a candidate for a person to look at. None of them is a finding on its own.
"""
from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from casestrata.core import coverage, expect
from casestrata.core.analysis import host_form, result
from casestrata.core.query import AnalysisResult, Filter, Reader, params_sha256
from casestrata.core.store import query as q

SECOND = 1_000_000
PROCESS_TEMPLATES = ("win_process_creation", "sysmon_process_create")
RAN_WINDOW_US = 60 * SECOND       # around a Prefetch run time
MINUTE_US = 60 * SECOND
RAN_CHECKS = 200                  # Prefetch runs given the judgment of a template at most: the newest that could be "not there"
STOMPS_LISTED = 10_000            # files whose times disagree listed at most
STOMP_NOISE_ROOM = 2_000          # read beyond those, for the ones that turn out to be of a system's package folders
EXPORTS_LISTED = 10_000           # records only an export holds listed at most
# Files made on one disk in the minute of a file's $FN creation and the minutes beside it: past this many it
# was a bulk creation (an image laid down, a package unpacked), and the file is no candidate unless its
# creation is one no package gives (si_created_missing, si_after_fn, si_out_of_range). On the case this was
# measured on the files made apart were 16 at 500 and 314 at 1,000 (an installer's run); an attacker's kit
# of some hundred files stays under it.
STOMP_BULK = 500
# Where a system keeps and unpacks its packages (lower case, backslashes): a file there has the times of its
# package wherever it was made.
STOMP_NOISE = ("windows\\winsxs\\", "windows\\servicing\\", "windows\\assembly\\", "windows\\installer\\",
               "windows\\system32\\catroot\\", "windows\\system32\\catroot2\\", "windows\\globalization\\",
               "windows\\fonts\\", "windows\\boot\\", "boot\\", "recovery\\", "$extend\\", "program files\\windowsapps\\")
# What runs, or carries what runs
STOMP_EXEC = (".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".hta", ".msi", ".scr",
              ".com", ".pif", ".py", ".zip", ".rar", ".7z", ".lnk")
# Where a user writes, a tool is staged or something is made to start again
STOMP_USER = ("users\\", "programdata\\", "temp\\", "public\\", "windows\\tasks\\", "windows\\system32\\tasks\\",
              "perflogs\\")
STOMP_FROM_US = 788_918_400 * SECOND      # 1995-01-01: no file of a disk that is read was made before it
YEAR_US = 366 * 24 * 3600 * SECOND


def _whole_second(row: Mapping[str, Any]) -> bool:
    created = row.get("si_created_us")
    return bool(row.get("usec_zero")) or (created is not None and created % SECOND == 0)


def stomp_reasons(row: Mapping[str, Any], now_us: int | None = None) -> list[str]:
    """Why a file whose creation times disagree (made apart from any bulk creation, or with one of the
    first three marks) is a candidate: the marks it has, the one that says most first. Empty for a file of
    a system's package folders.

        si_created_missing  the $SI creation was wiped (a FILETIME of 0)
        si_out_of_range     the $SI creation is before 1995 or more than a year from now
        si_after_fn         the $SI creation is after the $FN one (set forward after the name was written)
        usec_zero_exec      whole seconds, and a file that runs (or an archive, a shortcut)
        user_path_exec      such a file where a user writes or a tool is staged
        root_exec           such a file at the top of the disk, in no folder
        usec_zero           whole seconds, any other file
        si_before_fn        none of those: the $SI creation is before the $FN one, on a file made by itself
    """
    whole = row.get("path")
    path = str(whole or row.get("name") or "").replace("/", "\\").lower()
    if path.startswith(STOMP_NOISE):
        return []
    created, named = row.get("si_created_us"), row.get("fn_created_us")
    now_us = int(time.time() * SECOND) if now_us is None else now_us
    runs = path.endswith(STOMP_EXEC)
    staged = path.startswith(STOMP_USER) or "\\temp\\" in path or "recycle.bin" in path
    # In no folder. A row whose path is not known (a name alone) is not known to be there: it was said to be
    # "in a folder a user writes to", as a file at the top of a disk was.
    top = bool(whole) and "\\" not in path
    out = []
    if created is None:
        out.append("si_created_missing")
    elif not STOMP_FROM_US <= created <= now_us + YEAR_US:
        out.append("si_out_of_range")
    if created is not None and named is not None and created > named:
        out.append("si_after_fn")
    if runs and _whole_second(row):
        out.append("usec_zero_exec")
    if runs and staged:
        out.append("user_path_exec")
    if runs and top:
        out.append("root_exec")
    if not runs and _whole_second(row):
        out.append("usec_zero")
    return out or ["si_before_fn"]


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

    # timestomping: the files whose creation times disagree that no bulk creation laid down, whatever the
    # machine, outside the folders a system keeps its packages in. (Every file whose $SI creation is before
    # its $FN one was a candidate: 195,662 of the 237,136 files of two Windows disks, the newest ten
    # thousand of them listed and the one file a person had stamped not among those.)
    # A wiped creation, one after the name or one out of any disk's time is no package's: a candidate made
    # among hundreds of files as well (it was let go with them).
    now_us = int(time.time() * SECOND)
    apart = q.stomped_apart(conn, base.hosts, bulk=STOMP_BULK, limit=STOMPS_LISTED + STOMP_NOISE_ROOM, budget=budget,
                            within=(STOMP_FROM_US, now_us + YEAR_US))
    marked = [(row, why) for row in apart.rows if (why := stomp_reasons(row, now_us))]
    for row, why in marked[:STOMPS_LISTED]:
        found.append(Contradiction("timestomp", row["host"], [row["cite"]], {
            "name": row["name"], "path": row["path"], "si_created_us": row["si_created_us"],
            "fn_created_us": row["fn_created_us"], "si_modified_us": row["si_modified_us"],
            "fn_modified_us": row["fn_modified_us"], "usec_zero": bool(row["usec_zero"]),
            "strength": "strong" if _whole_second(row) else "weak", "reason": why[0], "reasons": why,
            "made_near": row["made_near"]}, row["si_created_us"]))
    if not apart.complete:
        notes.append({"code": "timestomp_cut", "listed": 0, "total": None, "stopped_by": "time_budget",
                      "detail": "시각 조작 후보를 시간 안에 가려내지 못했다($MFT 행을 끝까지 읽지 못함)"})
    elif len(marked) > STOMPS_LISTED or apart.apart > len(apart.rows):
        total = apart.apart - (len(apart.rows) - len(marked))
        notes.append({"code": "timestomp_cut", "listed": min(len(marked), STOMPS_LISTED), "total": total,
                      "stopped_by": "limit",
                      "detail": f"시각 조작 후보 {total}건 가운데 $SI 생성 시각이 늦은 {min(len(marked), STOMPS_LISTED)}건을 적었다"})

    # gaps
    for gap in coverage.gaps(conn, base):
        if gap.coverage_basis != "observed":
            continue
        found.append(Contradiction("log_gap", gap.host, [gap.evidence] if gap.evidence else [],
                                   {"gap": gap.kind, "artifact": gap.artifact, "channel": gap.channel,
                                    "start_us": gap.start_us, "end_us": gap.end_us, "detail": gap.detail},
                                   gap.start_us if gap.start_us is not None else gap.end_us))

    # A program that ran without a process creation record while those were being kept.
    # The runs a Prefetch file gives, the newest first, one for a machine, a program and a minute (a
    # program started twice in a minute is asked about once). What a machine's logs can say at all is
    # looked at once for the machine (expect.ground), and the records of all the programs are read
    # together (expect.recorded). Only a run that has no record and could be judged "not there" gets
    # the judgment of the template, RAN_CHECKS of them at most. As it was every run was two judgments,
    # the first two hundred in time order whatever they were.
    runs = q.scan(conn, {**base.canonical(), "artifacts": ["prefetch"]}, budget=budget)
    scans.append(runs)
    asked: dict[tuple[str, str, int], Mapping[str, Any]] = {}
    for row in sorted((r for r in runs.rows if r.get("ts_us") is not None and r.get("host") and r.get("process_name")),
                      key=lambda r: (-r["ts_us"], r["cite"])):
        asked.setdefault((row["host"].lower(), str(row["process_name"]).lower(), row["ts_us"] // MINUTE_US), row)
    rows = list(asked.values())
    params = [{"host": row["host"], "from_us": row["ts_us"] - RAN_WINDOW_US, "to_us": row["ts_us"] + RAN_WINDOW_US,
               "process": row["process_name"]} for row in rows]
    there = {template: expect.recorded(conn, template, params, budget=budget) for template in PROCESS_TEMPLATES} \
        if rows else {}
    grounds: dict[tuple[str, str], expect.Ground] = {}
    judged = unverifiable = left = 0
    for index, row in enumerate(rows):
        if any(there[template][index] for template in PROCESS_TEMPLATES):
            continue                                    # a record of it is there
        open_to = []                                    # the templates whose judgment is not known without making it
        for template in PROCESS_TEMPLATES:
            key = (template, row["host"].lower())
            if key not in grounds:
                grounds[key] = expect.ground(conn, template, row["host"])
            if there[template][index] is None or grounds[key].may_be_absent(params[index]["from_us"],
                                                                            params[index]["to_us"]):
                open_to.append(template)
        if not open_to:
            unverifiable += 1
            continue
        if judged >= RAN_CHECKS:
            left += 1
            continue
        verdicts = [expect.evaluate(conn, template, params[index]) for template in open_to]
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
    if left:
        notes.append({"code": "ran_unlogged_cut", "judged": judged, "left": left,
                      "detail": f"기록이 없을 수 있는 Prefetch 실행 가운데 최근 {judged}건만 판정했다(남은 것 {left}건)"})
    if unverifiable:
        notes.append({"code": "ran_unverifiable", "runs": unverifiable,
                      "detail": "프로세스 생성 기록이 남는 설정인지 확인할 수 없는 실행은 모순으로 보지 않았다"})

    # what only an export holds, of the machines and the time asked about
    exports = expect.export_only(conn, hosts=base.hosts, from_us=base.from_us, to_us=base.to_us, budget=budget,
                                 limit=EXPORTS_LISTED)
    for item in exports.items:
        found.append(Contradiction("export_only", item.host, [item.cite], {
            "artifact": item.artifact, "channel": item.channel, "record_id": item.record_id,
            "observed_range": list(item.observed_range)}, item.ts_us))
    if not exports.scan.complete:
        notes.append({"code": "export_only_cut", "listed": len(exports.items), "stopped_by": exports.scan.stopped_by,
                      "detail": "원본에 없는 반출 기록은 여기까지만 봤다"})
    found.sort(key=lambda c: (c.ts_us is None, c.ts_us or 0, c.kind))
    out = result(found, scans, params_sha256(kind="contradictions", filter=base.canonical()), notes)
    # The files' table is read under its own time and is none of ``scans``: stopped, the result has not looked
    # at everything, whatever its scans say. (It said ``complete`` beside a line saying the reading was cut,
    # and the brief, which reads only ``scan``, said nothing.)
    if not apart.complete and out.scan.complete:
        out = replace(out, scan=replace(out.scan, complete=False, stopped_by="time_budget"))
    return out
