"""What else in the case speaks to one event (Evidence Atlas ``corroboration.py`` on the query layer).

For an event, the other records of the same machine near its time that name the same program, the
same file or the same logon session. Each is graded:

    independent   another artifact read from the original evidence (a Prefetch run for a 4688, an
                  $MFT row of the file)
    same_source   another record of the same artifact, or of the same log: it can be wrong with it
    copy          an export or a tool's output of the same original: never an independent second
                  source (a rule kept from Evidence Atlas: "원본과 내보내기 사본을 독립 근거로 세지 않는다")

Being near in time and naming the same thing is all that is shown; it is not proof of one act.

Each support carries the evidence class of its event (the mappings' ``evidence``). A ShimCache or
Amcache entry near a process start names the same program but says only that the file was there,
and its time is the file's, not a run's; when every support of an execution is of that kind, a note
says so (``presence_only``), so that "two artifacts agree" is not read as "it ran twice over".
"""
from __future__ import annotations

import ntpath
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from casestrata.core import normalize
from casestrata.core.analysis import host_form, result
from casestrata.core.errors import CaseStrataError
from casestrata.core.query import AnalysisResult, Reader, params_sha256
from casestrata.core.store import query as q

SECOND = 1_000_000


@dataclass(frozen=True)
class Support:
    cite: str
    artifact: str
    origin: str
    relation: str               # same_program | same_file | same_session
    grade: str                  # independent | same_source | copy
    ts_us: int | None
    summary: str | None
    evidence: str | None = None   # what its event shows (normalize.EVIDENCE); presence for an $MFT row


def _names(row: Mapping[str, Any]) -> tuple[str, str]:
    program = str(row.get("process_name") or "").lower()
    path = str(row.get("file_path") or row.get("process_path") or "")
    return program, ntpath.basename(path).lower() if path else ""


def corroborate(conn: Reader, cite: str, *, window_seconds: int = 300,
                budget: float = q.SCAN_BUDGET_S) -> AnalysisResult[Support]:
    event = q.get_event(conn, cite)
    if event is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 이벤트가 없습니다", {"cite": cite})
    if event.get("ts_us") is None:
        raise CaseStrataError("E_INVALID_PARAMS", "시각을 모르는 이벤트는 주변을 찾아볼 수 없습니다")
    norm = normalize.default()
    window = max(1, int(window_seconds)) * SECOND
    around = {"hosts": [event["host"]] if event.get("host") else [], "from_us": event["ts_us"] - window,
              "to_us": event["ts_us"] + window + 1}
    program, file_name = _names(event)
    scans, items = [], []
    targets = []
    if program:
        targets.append(("same_program", {**around, "processes": [program]}))
    if event.get("session_id"):
        targets.append(("same_session", {**around, "sessions": [event["session_id"]]}))
    seen = {cite}
    for relation, flt in targets:
        found = q.scan(conn, flt, budget=budget)
        scans.append(found)
        for row in found.rows:
            if row["cite"] in seen:
                continue
            seen.add(row["cite"])
            items.append(Support(row["cite"], row["artifact"], row["origin"], relation, _grade(event, row),
                                 row.get("ts_us"), row.get("summary"), norm.evidence_of(row.get("event_type"))))
    notes = []
    if file_name:
        page = q.select_files(conn, {"hosts": [host_form(event["host"])] if event.get("host") else [],
                                     "names": [file_name]}, limit=50)
        for row in page.rows:
            items.append(Support(row["cite"], "mft", "original", "same_file", "independent", row.get("si_created_us"),
                                 row.get("path") or row.get("name"), "presence"))
        if page.has_more:
            notes.append({"code": "files_cut", "detail": "같은 이름의 파일은 앞의 50건만 보았다", "total": page.total})
    if not scans:
        notes.append({"code": "nothing_to_match", "detail": "이 이벤트에는 프로그램, 세션, 파일 이름이 없다"})
        scans.append(q.scan(conn, around, budget=1.0, rows=1))   # for the coverage of the neighbourhood
    if items and all(s.grade == "copy" for s in items):
        notes.append({"code": "copies_only", "detail": "같은 원본의 사본(내보내기·도구 산출물)만 있다: 독립된 두 번째 근거가 아니다"})
    independent = [s for s in items if s.grade == "independent"]
    if norm.evidence_of(event.get("event_type")) == "execution" and independent and \
            all(s.evidence == "presence" for s in independent):    # a connection or a logon of it is no presence
        notes.append({"code": "presence_only", "detail": "독립 근거는 파일이 있었다는 기록(ShimCache, Amcache, $MFT 등)뿐이다: "
                                                         "실행을 한 번 더 보여 주지 않는다"})
    items.sort(key=lambda s: ({"independent": 0, "same_source": 1, "copy": 2}[s.grade], s.ts_us or 0))
    return result(items, scans, params_sha256(kind="corroborate", cite=cite, window=window_seconds), notes)


def _grade(event: Mapping[str, Any], other: Mapping[str, Any]) -> str:
    if other["origin"] != "original" or event["origin"] != "original":
        same_record = (other.get("event_code") == event.get("event_code") and other.get("channel") == event.get("channel")
                       and (other.get("attrs") or {}).get("record_id") == (event.get("attrs") or {}).get("record_id"))
        if same_record or other["artifact"] == event["artifact"] or other["origin"] != "original":
            return "copy"
    if other["artifact"] == event["artifact"]:
        return "same_source"
    return "independent"


def independent_families(supports: tuple[Support, ...]) -> set[str]:
    """The artifacts that support independently (for the triage brief's corroborated tier)."""
    return {s.artifact for s in supports if s.grade == "independent"}
