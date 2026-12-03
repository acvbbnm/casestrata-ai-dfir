"""Cases written straight through the writer, for the tests of what reads them (query, coverage,
absence). In-process and quick: no engine, no worker."""
from __future__ import annotations

import hashlib
import json
from contextlib import closing
from pathlib import Path

from casestrata.core import connect, frames, ids
from casestrata.core.accessor import discover, roots
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.ingest import writer
from casestrata.core.store import casedir

T0 = 1_795_251_600_000_000   # 2026-11-21T09:00:00Z
SECOND = 1_000_000


def utc(at: int, field: str = "Event.System.TimeCreated.SystemTime", derived: bool = False) -> frames.EventTime:
    if derived:  # a derived stream's time is what the tool or product says (5.10)
        return frames.EventTime(field, "event", at, None, 0, str(at), "external_tool", "assumed")
    return frames.EventTime(field, "event", at, None, 0, str(at), "utc_by_format", "exact")


def naive(at: int) -> frames.EventTime:
    return frames.EventTime("time", "event", None, at, 0, str(at), "unknown", "ambiguous")


def rec(ref: str, *, at: int | None = T0, host: str | None = "ws01", channel: str = "Security",
        artifact: str = "evtx", lane: str = "auth", columns: dict | None = None, attrs: dict | None = None,
        summary: str | None = "logon", fields: dict | None = None, naive_at: int | None = None,
        derived: bool = False, rules: tuple[str, ...] = ()) -> frames.Record:
    columns = {"event_code": "4624", "outcome": "success"} if columns is None else columns
    attrs = {} if attrs is None else attrs
    fields = {"ref": ref} if fields is None else fields
    time = utc(at, derived=derived) if at is not None else naive(naive_at if naive_at is not None else T0)
    norm = frames.Norm(artifact, host, channel, lane, columns, attrs, summary, (time,), rules=tuple(rules))
    return frames.Record(f"off:{ref}", fields, json.dumps(fields, ensure_ascii=False).encode(), norm)


class Case:
    """A case folder with one collection root and, on demand, an export root."""

    def __init__(self, base: Path):
        self.dir = base / "case"
        casedir.create(self.dir, "case-0001")
        (base / "ev").mkdir()
        (base / "exp").mkdir()
        self.conn = connect.open_evidence(self.dir, "engine")
        self.root = roots.register_root(self.conn, self.dir, base / "ev", "kape", source_class="collection",
                                        approval_uid="apr_1")
        self._export = None
        self._base = base
        self._n = 0
        self.rule_ids: dict[str, int] = {}

    def rules(self, *specs: tuple[str, str, str]) -> dict[str, int]:
        """Rules (uid, title, level) of one ruleset, for the detections of later streams."""
        with connect.immediate(self.conn):
            ruleset = self.conn.execute("INSERT INTO rulesets (source, license, sha256, loaded_at) VALUES "
                                        "('test', 'MIT', randomblob(32), 'now')").lastrowid
            for uid, title, level in specs:
                self.rule_ids[uid] = self.conn.execute(
                    "INSERT INTO rules (ruleset_id, rule_uid, title, level, state) VALUES (?, ?, ?, ?, 'active')",
                    (ruleset, uid, title, level)).lastrowid
        return self.rule_ids

    @property
    def export_root(self):
        if self._export is None:
            self._export = roots.register_root(self.conn, self.dir, self._base / "exp", "siem",
                                               source_class="query_export", approval_uid="apr_2")
        return self._export

    def open(self, artifact: str = "evtx", *, root=None, origin: str = "original", name: str | None = None):
        root = root or self.root
        self._n += 1
        data = f"stream {self._n}".encode()
        lineage = ids.canonical_lineage(root.label, name or f"s{self._n}.{artifact}")
        stream_id = discover.record(self.conn, root, [discover.StreamEntry(lineage, "x", len(data))])[0].stream_id
        source = SpooledSource(hashlib.sha256(data).digest(), len(data), data)
        opened = writer.open_stream(self.conn, stream_id, source, parser=artifact, parser_version="1",
                                    fidelity="structured", artifact=artifact, origin=origin)
        return writer.StreamWriter(self.conn, opened, self.rule_ids)

    def stream(self, records, *, artifact: str = "evtx", lost: int = 0, seal: bool = True, **options):
        out = self.open(artifact, **options)
        records = list(records)
        for record in records:
            out.add(record)
        if lost:
            out.add(frames.ParseIssue("bad_chunk", lost=lost))
        if seal:
            out.seal(frames.End(len(records), lost))
        return out

    def pending(self, name: str = "later.evtx") -> int:
        lineage = ids.canonical_lineage(self.root.label, name)
        return discover.record(self.conn, self.root, [discover.StreamEntry(lineage, "x", 1)])[0].stream_id

    def close(self):
        self.conn.close()


def reader(case: Case):
    return closing(connect.open_evidence(case.dir, "viewer"))


def approve_roots(case: Case, key) -> None:
    """Sign, as a person does, the approval of every root of the case that names one nobody signed.

    The fixture registers its root with a made-up approval id, which is enough for what most tests
    look at. A case as a person makes it has the approval in its chain, and ``verify-seals`` and the
    check of a package hold a root to that: a test about either calls this first."""
    from contextlib import closing

    from casestrata.core import decide, digest

    made = {}
    with closing(connect.open_analysis(case.dir, "viewer")) as analysis, reader(case) as evidence:
        signed = {row[0] for row in analysis.execute("SELECT approval_uid FROM approvals")}
        for label, path, uid, source_class in evidence.execute(
                "SELECT label, registered_path, approval_uid, source_class FROM evidence_roots ORDER BY root_id").fetchall():
            if uid in signed:
                continue
            proposal = decide.root_proposal(path, label, query_export=source_class == "query_export")
            seen = digest.review(evidence, analysis, "evidence_root", label, "authorize", proposal=proposal)["view_digest"]
            made[label] = decide.approve(evidence, analysis, key, target_kind="evidence_root", target_id=label,
                                         decision="authorize", view_digest=seen, proposal=proposal).approval_uid
    with connect.immediate(case.conn):
        for label, uid in made.items():
            case.conn.execute("UPDATE evidence_roots SET approval_uid = ? WHERE label = ?", (uid, label))
