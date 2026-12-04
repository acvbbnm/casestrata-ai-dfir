"""The engine layer of the analysis accuracy bench (docs/spec/05_DESIGN_SPEC.md 17.3).

This bench measures whether the engine is right, not whether it is fast. The engine layer (detection,
coverage, absence) is deterministic, so it is a gate: no wrong ``absent``, and every right ``absent``
found. The second half matters: an engine that only ever says ``unverifiable`` passes the first.

The set is made from one synthetic original by breaking one condition at a time (17.3): the channel
removed, the log cut short, auditing off, the log cleared, records missing, an ingest still running,
times without a zone, a filtered export, an undeclared export. Each case carries the result it must
have and the reason codes it must name. Cases are written straight through the writer into a fresh
case folder, so the same input always gives the same answer.

A public data set with a published answer key comes in through ``score`` as well, once one is chosen
(decision item 12); until then the gate runs on this set alone.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from casestrata.core import connect, expect, frames, ids
from casestrata.core.accessor import discover, roots
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.ingest import coverage as declarations
from casestrata.core.ingest import writer
from casestrata.core.store import casedir

T0 = 1_795_251_600_000_000        # 2026-11-21T09:00:00Z
SECOND = 1_000_000
HOUR = 3600 * SECOND
WINDOW = {"host": "ws01", "from_us": T0 + 2 * HOUR, "to_us": T0 + 3 * HOUR}


def _time(at: int | None, derived: bool) -> frames.EventTime:
    if at is None:
        return frames.EventTime("time", "event", None, T0 + 2 * HOUR, 0, "naive", "unknown", "ambiguous")
    if derived:
        return frames.EventTime("time", "event", at, None, 0, str(at), "external_tool", "assumed")
    return frames.EventTime("time", "event", at, None, 0, str(at), "utc_by_format", "exact")


def event(ref: str, at: int | None, code: str, *, channel: str = "Security", artifact: str = "evtx",
          lane: str = "auth", host: str = "ws01", record_id: int | None = None, derived: bool = False,
          **columns: Any) -> frames.Record:
    attrs = {"record_id": record_id} if record_id is not None else {}
    norm = frames.Norm(artifact, host, channel, lane, {"event_code": code, **columns}, attrs, code,
                       (_time(at, derived),))
    fields = {"ref": ref, "code": code, **{k: str(v) for k, v in columns.items()}}
    return frames.Record(f"off:{ref}", fields, json.dumps(fields).encode(), norm)


def security(hours: float = 6, start: int = T0, account: str = "alice", skip: Sequence[int] = (),
             first_id: int = 1) -> list[frames.Record]:
    """A Security log: a logon of ``account`` every half hour, record numbers in order."""
    out = []
    for i in range(int(hours * 2) + 1):
        rid = first_id + i
        if rid in skip:
            continue
        out.append(event(f"s{rid}", start + i * HOUR // 2, "4624", record_id=rid, target_account=account,
                         outcome="success"))
    return out


class Builder:
    """A case folder written through the writer, with a collection root and an export root."""

    def __init__(self, folder: Path):
        self.dir = folder / "case"
        casedir.create(self.dir, "case-accuracy")
        for name in ("ev", "exp"):
            (folder / name).mkdir()
        self.conn = connect.open_evidence(self.dir, "engine")
        self.root = roots.register_root(self.conn, self.dir, folder / "ev", "kape", source_class="collection",
                                        approval_uid="bench")
        self.export = roots.register_root(self.conn, self.dir, folder / "exp", "siem", source_class="query_export",
                                          approval_uid="bench")
        self._n = 0

    def stream(self, records: Sequence[frames.Record], *, artifact: str = "evtx", export: bool = False,
               lost: int = 0) -> None:
        root = self.export if export else self.root
        self._n += 1
        data = f"stream {self._n}".encode()
        lineage = ids.canonical_lineage(root.label, f"s{self._n}.{artifact}")
        stream_id = discover.record(self.conn, root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
        opened = writer.open_stream(self.conn, stream_id, SpooledSource(hashlib.sha256(data).digest(), len(data), data),
                                    parser=artifact, parser_version="1", fidelity="structured", artifact=artifact)
        out = writer.StreamWriter(self.conn, opened)
        for record in records:
            out.add(record)
        if lost:
            out.add(frames.ParseIssue("bad_chunk", lost=lost))
        out.seal(frames.End(len(records), lost))

    def pending(self) -> None:
        lineage = ids.canonical_lineage(self.root.label, "later.evtx")
        discover.record(self.conn, self.root, [discover.StreamEntry(lineage, "x", 1)])

    def declare(self, filter_kind: str) -> None:
        declarations.declare(self.conn, self.export.root_id, approval_uid="bench", product="siem", filter_kind=filter_kind,
                             hosts=["ws01"], window_from_us=T0, window_to_us=T0 + 6 * HOUR)


@dataclass(frozen=True)
class Case:
    name: str
    breaks: str                              # what was broken, in words
    build: Callable[[Builder], None]
    template: str
    params: dict[str, Any]
    result: str                              # what the engine must say
    codes: tuple[str, ...] = ()              # reason codes it must name (all of them)


MALLORY = {**WINDOW, "account": "mallory"}
CASES: tuple[Case, ...] = (
    Case("whole_absent", "nothing broken: the account never logged on", lambda b: b.stream(security()),
         "win_logon_success", MALLORY, "absent"),
    Case("whole_present", "nothing broken: the account logged on in the window", lambda b: b.stream(security()),
         "win_logon_success", {**WINDOW, "account": "alice"}, "present"),
    Case("channel_removed", "the Security log was not collected (System only)",
         lambda b: b.stream([event(f"y{i}", T0 + i * HOUR, "7036", channel="System", lane="system")
                             for i in range(7)]),
         "win_logon_success", MALLORY, "unverifiable", ("not_collected",)),
    Case("log_cut_short", "the Security log ends an hour in", lambda b: b.stream(security(hours=1)),
         "win_logon_success", MALLORY, "unverifiable", ("not_collected",)),
    Case("log_starts_late", "the Security log was rolled over: it starts after the window",
         lambda b: b.stream(security(hours=2, start=T0 + 4 * HOUR)),
         "win_logon_success", MALLORY, "unverifiable", ("log_not_retained",)),
    Case("audit_off", "process creation auditing was off (no 4688 at all)", lambda b: b.stream(security()),
         "win_process_creation", {**WINDOW, "process": "evil.exe"}, "unverifiable", ("event_not_logged",)),
    Case("audit_on_absent", "process creation auditing was on in the window (another process); the process never ran",
         lambda b: b.stream(security() + [event("p", T0 + 2 * HOUR + 600 * SECOND, "4688", record_id=500,
                                                process_name="cmd.exe", lane="process")]),
         "win_process_creation", {**WINDOW, "process": "evil.exe"}, "absent"),
    # patch 9-3: one 4688 two hours before the window says nothing of the window (before, this was "absent")
    Case("audit_seen_long_before", "process creation was recorded once, two hours before the window, never since",
         lambda b: b.stream(security() + [event("p", T0 + 60 * SECOND, "4688", record_id=500, process_name="cmd.exe",
                                                lane="process")]),
         "win_process_creation", {**WINDOW, "process": "evil.exe"}, "unverifiable", ("event_not_logged",)),
    Case("log_cleared", "the Security log was cleared in the window",
         lambda b: b.stream(security() + [event("c", T0 + 2 * HOUR + 600 * SECOND, "1102", record_id=900,
                                                lane="system")]),
         "win_logon_success", MALLORY, "unverifiable", ("log_cleared",)),
    Case("records_missing", "records 5 to 7 are missing (the window's part of the log)",
         lambda b: b.stream(security(skip=(5, 6, 7))), "win_logon_success", MALLORY, "unverifiable", ("log_gap",)),
    Case("chunk_lost", "a chunk of the log could not be read", lambda b: b.stream(security(), lost=3),
         "win_logon_success", MALLORY, "unverifiable", ("incomplete_ingest",)),
    Case("ingest_running", "a file of the collection is not read yet",
         lambda b: (b.stream(security()), b.pending()), "win_logon_success", MALLORY, "unverifiable",
         ("incomplete_ingest",)),
    Case("time_unknown", "some events have no zone", lambda b: b.stream(security() + [event("n", None, "4624",
                                                                                                record_id=700)]),
         "win_logon_success", MALLORY, "unverifiable", ("ambiguous_time",)),
    Case("export_filtered", "only a filtered export of the log",
         lambda b: (b.stream([event("x", T0 + 2 * HOUR, "4624", record_id=1, derived=True, target_account="alice")],
                             export=True), b.declare("filtered")),
         "win_logon_success", MALLORY, "unverifiable", ("derived_source",)),
    Case("export_undeclared", "only an export nobody declared",
         lambda b: b.stream([event("x", T0 + 2 * HOUR, "4624", record_id=1, derived=True, target_account="alice")],
                            export=True), "win_logon_success", MALLORY, "unverifiable", ("derived_source",)),
    Case("export_unfiltered", "only an export declared without a filter: still not the original",
         lambda b: (b.stream([event("x", T0 + 2 * HOUR, "4624", record_id=1, derived=True, target_account="alice")],
                             export=True), b.declare("none")),
         "win_logon_success", MALLORY, "unverifiable", ("derived_source",)),
    Case("export_present", "the logon is only in the export", lambda b: b.stream(
        [event("x", T0 + 2 * HOUR + SECOND, "4624", record_id=1, derived=True, target_account="mallory")], export=True),
         "win_logon_success", MALLORY, "present"),
    Case("ssh_absent", "a whole auth log; the account never logged on",
         lambda b: b.stream([event(f"a{i}", T0 + i * HOUR // 2, "ssh_accepted", channel="auth.log", artifact="syslog",
                                   host="ws01", target_account="alice") for i in range(13)], artifact="syslog"),
         "linux_ssh_login", MALLORY, "absent"),
)


@dataclass
class Outcome:
    name: str
    expected: str
    got: str
    codes: tuple[str, ...]
    missing_codes: tuple[str, ...]


@dataclass
class Report:
    cases: int
    wrong_absent: int                 # absent where the key says otherwise
    absent_expected: int
    absent_found: int
    absent_recall: float
    result_match: int
    reason_match: int
    outcomes: list[Outcome] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.wrong_absent == 0 and self.absent_recall == 1.0

    def to_json(self) -> dict[str, Any]:
        return {"passed": self.passed, "cases": self.cases, "wrong_absent": self.wrong_absent,
                "absent_expected": self.absent_expected, "absent_found": self.absent_found,
                "absent_recall": self.absent_recall, "result_match": self.result_match,
                "reason_match": self.reason_match,
                "outcomes": [o.__dict__ | {"codes": list(o.codes), "missing_codes": list(o.missing_codes)}
                             for o in self.outcomes]}


def score(outcomes: Sequence[Outcome]) -> Report:
    expected_absent = [o for o in outcomes if o.expected == "absent"]
    found_absent = [o for o in expected_absent if o.got == "absent"]
    return Report(
        cases=len(outcomes), wrong_absent=sum(1 for o in outcomes if o.got == "absent" and o.expected != "absent"),
        absent_expected=len(expected_absent), absent_found=len(found_absent),
        absent_recall=(len(found_absent) / len(expected_absent)) if expected_absent else 1.0,
        result_match=sum(1 for o in outcomes if o.got == o.expected),
        reason_match=sum(1 for o in outcomes if not o.missing_codes), outcomes=list(outcomes))


def run_case(case: Case, folder: Path) -> Outcome:
    built = Builder(folder)
    try:
        case.build(built)
    finally:
        built.conn.close()
    with closing(connect.open_evidence(built.dir, "viewer")) as conn:
        verdict = expect.evaluate(conn, case.template, case.params)
    found = tuple(sorted({r["code"] for r in verdict.reasons}))
    return Outcome(case.name, case.result, verdict.result, found, tuple(c for c in case.codes if c not in found))


def run(folder: Path, cases: Sequence[Case] = CASES) -> Report:
    outcomes = []
    for index, case in enumerate(cases):
        place = Path(folder) / f"{index:02d}_{case.name}"
        place.mkdir(parents=True)
        outcomes.append(run_case(case, place))
    return score(outcomes)
