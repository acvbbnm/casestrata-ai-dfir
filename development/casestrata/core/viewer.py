"""The viewer's HTTP API for a case (architecture 4.2; design spec 10).

Bound to 127.0.0.1 only. A request whose ``Host`` is not ``127.0.0.1:<port>`` or ``localhost:<port>``
is refused (DNS rebinding); a request that changes anything must also come from the viewer's own
``Origin``. ``GET /`` hands out no token or cookie.

Every path that returns evidence rows answers with the envelope (``rows``, ``total``, ``total_kind``,
``scan_complete``, ``has_more``, ``next_cursor``, ``excluded``, ``completeness``, ``coverage``,
``generation``, ``generation_changed``) or an ``AnalysisResult``; errors are the catalog body with its
HTTP status. Raw records come one at a time (``/api/raw/<cite>``).

The person's writes need the unlock session (``X-CS-Unlock``): board items, hypotheses, report
sections, saved searches, judgments (``POST /api/approvals`` with ``If-Match: "<view_digest>"``),
the impact list export. Sealing the report and grants (evidence roots, waiting AI requests) take the
passphrase again in the body. The one write without a session is the person's slot of the shared view.

A screen is answered from one reading of each database and with what it shows (patch 4): the judgments
of a page's rows are read together (``digest.states_of``), the impact list and the locked section of the
report come counted and a page at a time, the screen that seals gets what it shows of the report and not
its body (``/api/report/preview``), and the ledger a person takes out is sent in pieces as it is read
(``Streamed``, chunked).
"""
from __future__ import annotations

import argparse
import dataclasses
from datetime import datetime, timezone
import json
import mimetypes
import os
import re
import sqlite3
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from casestrata.core import actors as actors_mod
from casestrata.core import map as map_mod
from casestrata.core import flow
from casestrata.core import review_notes
from casestrata.core.docx import UNNAMED_ACTOR
from casestrata.core import sample_export, scope
from casestrata.core import attack_areas, chaincheck
from casestrata.core import (board, connect, control, coverage, decide, digest, enrichment, expect, ids, impact,
                             raw_view, reasoning, report, seal, stix, unlock, workspace)
from casestrata.core.accessor import roots as roots_mod
from casestrata.core.ingest import tools as tools_mod
from casestrata.core.analysis import (anomaly, candidates, contradictions, corroboration, crossref, lateral, timeline,
                                      triage)
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError, from_sqlite
from casestrata.core.query import Filter
from casestrata.core.query import search as text_search
from casestrata.core.store import query as store_query

STATIC = Path(__file__).resolve().parent / "static"
BODY_MAX = 256 * 1024
LARGE_BODY = frozenset({"/api/enrich/import/check", "/api/enrich/import"})
ENGINE_QUIET = 30.0    # seconds without a sign of life before jobs that wait have no engine
ENGINE_GONE = 180.0    # ... before a job that runs has none (a live engine is silent in a long step)
UNLOCK_HEADER = "X-CS-Unlock"
KEPT = 4               # the answers of one kind kept for the next time they are asked for (App._keep)


@dataclasses.dataclass(frozen=True)
class Download:
    """A file the person saves (an export). Sent with ``Content-Disposition: attachment``."""
    filename: str
    content_type: str
    data: bytes


@dataclasses.dataclass(frozen=True)
class Streamed:
    """A file the person saves that is sent piece by piece as it is written out (``Transfer-Encoding:
    chunked``): the ledger of a report has a line for every candidate and every stream nobody read, and
    was made whole as text and again as bytes before the first of it was sent. ``chunks()`` gives the
    pieces anew each time it is called."""
    filename: str
    content_type: str
    chunks: Callable[[], Iterator[bytes]]

    @property
    def data(self) -> bytes:
        return b"".join(self.chunks())


LEDGER_ROWS = 2000     # the lines of a ledger in one piece


@dataclasses.dataclass(frozen=True)
class Page:
    """A rendered page from a sealed snapshot (no script; its own CSP)."""
    content_type: str
    data: bytes


def _tool_proposal(ev: sqlite3.Connection, job: control.Job) -> dict[str, Any] | None:
    """What a person approving a tool run sees of it (Sprint 2B Pillar 1): the tool, the stream it would read (its
    name, lineage and the first 12 digits of its SHA-256), why it was asked for, and how it would be kept apart
    (the job's own isolation, or the engine's default). None when the job is no tool run."""
    params = job.params or {}
    if job.type != "ingest" or not isinstance(params.get("tool"), str):
        return None
    asked = params.get("sandbox")
    mode = asked if asked in tools_mod.SANDBOXES else tools_mod.default_sandbox(strict=False)
    out: dict[str, Any] = {"tool": params["tool"], "reason": params.get("reason"), "requested_by": job.requested_by,
                           "sandbox": mode, "isolation": tools_mod.CONTAINER if mode == tools_mod.DOCKER else mode,
                           "stream": None}
    try:
        cite = ids.parse_cite(params.get("stream"))
    except (CaseStrataError, ValueError, TypeError):
        return out
    row = ev.execute("SELECT lineage, sha256, byte_size, parser, state FROM streams WHERE stream_uid = ?",
                     (cite.uid,)).fetchone() if cite.kind == "st" else None
    if row is not None:
        lineage, sha256, size, parser, state = row
        out["stream"] = {"cite": params.get("stream"), "name": re.split(r"[/!]", lineage)[-1], "lineage": lineage,
                         "sha256_12": bytes(sha256).hex()[:12] if sha256 is not None else None, "byte_size": size,
                         "parser": parser, "state": state}
    return out


def _plain(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {k: _plain(v) for k, v in dataclasses.asdict(value).items()}
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


class Query:
    """The query string of a request, read with checks."""

    def __init__(self, raw: str):
        self._values = {k: v[-1] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def text(self, name: str, default: str | None = None) -> str | None:
        return self._values.get(name, default)

    def number(self, name: str, default: int | None = None) -> int | None:
        value = self._values.get(name)
        if value in (None, ""):
            return default
        try:
            return int(value)
        except ValueError as exc:
            raise _invalid(f"{name}은(는) 숫자입니다", field=name) from exc

    def flag(self, name: str) -> bool:
        return self._values.get(name, "").lower() in ("1", "true", "yes")

    def json(self, name: str) -> Any:
        value = self._values.get(name)
        if value in (None, ""):
            return None
        try:
            return json.loads(value)
        except ValueError as exc:
            raise _invalid(f"{name}은(는) JSON입니다", field=name) from exc

    def items(self, name: str) -> tuple[str, ...]:
        value = self._values.get(name)
        return tuple(v for v in (value or "").split(",") if v)


class Body:
    """A JSON request body, read with checks."""

    def __init__(self, value: Any):
        if value is None:
            value = {}
        if not isinstance(value, dict):
            raise _invalid("본문은 JSON 객체입니다")
        self._value = value

    def get(self, name: str, default: Any = None) -> Any:
        return self._value.get(name, default)

    def text(self, name: str, required: bool = True) -> str | None:
        value = self._value.get(name)
        if value is None and not required:
            return None
        if not isinstance(value, str):
            raise _invalid(f"{name}은(는) 텍스트입니다", field=name)
        return value

    def object(self, name: str) -> dict[str, Any] | None:
        value = self._value.get(name)
        if value is not None and not isinstance(value, dict):
            raise _invalid(f"{name}은(는) 객체입니다", field=name)
        return value


@dataclasses.dataclass
class Request:
    method: str
    path: str
    query: Query
    body: Any
    headers: Mapping[str, str]

    @property
    def token(self) -> str | None:
        return self.headers.get(UNLOCK_HEADER)

    @property
    def if_match(self) -> str | None:
        value = self.headers.get("If-Match")
        return value.strip().strip('"') if isinstance(value, str) else None


class App:
    """The routes of one case. Connections are opened per request."""

    def __init__(self, case_dir: str | Path, *, kdf_params: dict[str, int] | None = None):
        self.case_dir = connect.check_case_dir(case_dir)
        self.port = 0
        self.gate = unlock.Unlocker(lambda: connect.open_analysis(self.case_dir, "viewer"), kdf_params=kdf_params)
        self._kept: dict[str, dict[str, Any]] = {}       # answers that take long to make (``_keep``)
        self._kept_lock = threading.Lock()
        self.keeper: Any = None                           # engine_keeper.EngineKeeper of ``viewer --engine``
        self._agents: Any = None                          # agent_runner.AgentRunner, made when first asked for
        self._agents_lock = threading.Lock()
        self.routes: dict[tuple[str, str], Callable[..., Any]] = {
            ("GET", "/api/overview"): self.overview,
            ("GET", "/api/ingest"): self.ingest,
            ("GET", "/api/streams"): lambda ev, an, q: store_query.streams_page(
                ev, states=q.items("state"), parsers=q.items("parser"), offset=q.number("offset", 0),
                limit=q.number("limit")),
            ("GET", "/api/hosts"): lambda ev, an, q: {"hosts": store_query.hosts_info(ev)},
            ("GET", "/api/rules"): lambda ev, an, q: {"rules": store_query.rules_info(ev),
                                                      "summary": store_query.rules_summary(ev)},
            ("GET", "/api/coverage/units"): lambda ev, an, q: coverage.measure(ev, Filter.of(q.json("filter"))),
            # the jumps of one unit as stretches (coverage.STRETCHES at most); ``recorded`` is how many gaps
            # the list stands for
            ("GET", "/api/coverage/gaps"): self.gaps,
            ("GET", "/api/coverage/requests"): lambda ev, an, q: expect.collection_requests(ev, an),
            ("GET", "/api/coverage/scope"): lambda ev, an, q: scope.measure(ev),
            ("GET", "/api/coverage/recheck"): lambda ev, an, q: expect.recheck_candidates(ev, an),
            ("GET", "/api/events"): lambda ev, an, q: store_query.select_events(
                ev, q.json("filter"), cursor=q.text("cursor"), limit=q.number("limit")),
            ("GET", "/api/search"): lambda ev, an, q: text_search.search(
                ev, q.text("text") or "", q.text("mode", "word"), q.json("filter"), cursor=q.text("cursor"),
                limit=q.number("limit")),
            ("GET", "/api/files"): lambda ev, an, q: store_query.select_files(
                ev, q.json("filter"), cursor=q.text("cursor"), limit=q.number("limit")),
            ("GET", "/api/lanes"): lambda ev, an, q: timeline.lanes(
                ev, q.json("filter"), bucket_us=q.number("bucket_us", timeline.HOUR), by_host=q.flag("by_host")),
            ("GET", "/api/counts"): lambda ev, an, q: store_query.group_counts(
                ev, q.json("filter"), q.items("by"), bucket_us=q.number("bucket_us")),
            ("GET", "/api/crossref"): lambda ev, an, q: crossref.cross_reference(
                ev, q.text("key_type") or "", q.text("value") or "", q.json("filter")),
            ("GET", "/api/lateral"): self.lateral,
            ("GET", "/api/hybrid"): lambda ev, an, q: lateral.hybrid_pivot(
                ev, q.json("filter"), window_minutes=q.number("window_minutes", 30),
                identity_mappings=reasoning.approved_mappings(an), allowlist=reasoning.approved_allowlist(an)),
            ("GET", "/api/contradictions"): lambda ev, an, q: contradictions.detect(ev, q.json("filter")),
            ("GET", "/api/anomalies"): self.anomalies,
            ("GET", "/api/triage"): self.brief,
            ("GET", "/api/candidates"): self.candidates,
            ("GET", "/api/reasoning/tree"): self.reasoning_tree,
            ("GET", "/api/focus"): lambda ev, an, q: {"human": reasoning.read_focus(an, "human"),
                                                      "ai": reasoning.read_focus(an, "ai")},
            ("GET", "/api/board"): self.board,
            ("GET", "/api/actors"): self.actors,
            ("GET", "/api/map"): lambda ev, an, q: map_mod.build(ev, an),
            ("GET", "/api/flow"): lambda ev, an, q: flow.build(ev, an),
            ("GET", "/api/changes"): lambda ev, an, q: {"version": map_mod.version(an, ev), "pid": os.getpid(),
                                                         "case_uid": connect.read_format(ev, "evidence")[1]},
            ("GET", "/api/review_notes"): lambda ev, an, q: {"notes": review_notes.listing(an)},
            ("GET", "/api/graph/near"): lambda ev, an, q: store_query.graph_near(
                ev, q.text("kind") or "", q.text("value") or "", limit=q.number("limit") or 50),
            ("GET", "/api/memory"): lambda ev, an, q: {"entries": reasoning.case_memory(an, q.text("type"))},
            ("GET", "/api/report"): lambda ev, an, q: {"sections": report.sections(an, q.text("template", "kisa")),
                                                       # the counts and twenty of each part, counted by the
                                                       # database; all of it is the ledger below
                                                       "locked": report.locked_summary(ev, an),
                                                       "snapshots": report.snapshots(an),
                                                       "citation_checks": report.checks_of(
                                                           ev, an, q.text("template", "kisa"))},
            ("GET", "/api/report/ledger.csv"): lambda ev, an, q: self._ledger_csv(
                report.locked_section(ev, an), ("# generation", store_query.generation(ev)), "now"),
            ("GET", "/api/report/history"): lambda ev, an, q: {"versions": report.history(
                an, q.text("template", "kisa"), q.text("section") or "")},
            # what the seal screen draws: the hash and the digest of the whole body, and of the body its counts
            ("GET", "/api/report/preview"): lambda ev, an, q: decide.report_preview(ev, an, q.text("template", "kisa"),
                                                                                    ack_checks=q.json("ack_checks")),
            # the receipt of a seal, to keep outside the case folder (patch 9-3)
            ("GET", "/api/report/receipt"): lambda ev, an, q: Download(
                "seal_receipt.json", "application/json; charset=utf-8",
                json.dumps(report.seal_receipt(ev, an, q.text("sha256", False) or None), ensure_ascii=False,
                           indent=1).encode()),
            ("GET", "/api/custody"): self.custody,
            # a page of the list (the export, POST /api/export/impact, is the whole)
            ("GET", "/api/scope/impact"): lambda ev, an, q: impact.listing(ev, an, limit=q.number("limit"),
                                                                           offset=q.number("offset", 0)),
            ("GET", "/api/export/stix"): self.stix,
            ("GET", "/api/seal/head"): lambda ev, an, q: seal.head(an),
            ("GET", "/api/mission"): self.mission,
            ("GET", "/api/findings"): lambda ev, an, q: {"findings": _rows(an, (
                "SELECT finding_uid, source_tool, target_name, target_path, target_sha256, finding_type, severity, "
                "summary, iocs_json, origin, created_at FROM static_findings ORDER BY finding_id"))},
            # The areas of an attack, and the kill chains checked: both derived when asked for. The tables an
            # agent loop once filled (``coverage_matrix``, ``audit_reports``) are not read any more.
            ("GET", "/api/coverage/matrix"): lambda ev, an, q: {
                "areas": attack_areas.build(ev, an), "chains": chaincheck.verify(ev, an)["chains"],
                "recorded": chaincheck.recorded(an, 20), "triage": store_query.triage_scope(ev)["images"]},
            # what a person gave when the case was made on the home page (workspace.py): the evidence folder
            ("GET", "/api/app"): lambda ev, an, q: {"app": workspace.read_app(self.case_dir),
                                                    "roots": len(roots_mod.list_roots(ev))},
            ("GET", "/api/tool_runs"): self.tool_runs,
            ("GET", "/api/enrich"): self.enrich,
            ("GET", "/api/org_scope"): self.org_scope,
            # a copy of one original for a disassembler (Sprint 3): what would be let out, where to, and its digest
            ("GET", "/api/sample"): lambda ev, an, q: sample_export.review(ev, an, q.text("stream"), q.text("out"),
                                                                           self.case_dir),
        }
        self.prefixed: dict[tuple[str, str], Callable[..., Any]] = {
            ("GET", "/api/event/"): lambda ev, an, q, rest: {"row": self._found(store_query.get_event(ev, rest))},
            ("GET", "/api/file/"): lambda ev, an, q, rest: {"row": self._found(store_query.get_file(ev, rest))},
            ("GET", "/api/raw/"): lambda ev, an, q, rest: raw_view.raw(ev, rest, q.number("limit"),
                                                                        q.number("offset", 0)),
            ("GET", "/api/corroborate/"): lambda ev, an, q, rest: corroboration.corroborate(
                ev, rest, window_seconds=q.number("window_seconds", 300)),
            ("GET", "/api/review/"): self.review,
            ("GET", "/api/report/snapshot/"): self.snapshot_page,
        }
        # The person's writes: (method, path) -> handler(request, key) after the session check.
        self.human: dict[tuple[str, str], Callable[..., Any]] = {
            ("POST", "/api/approvals"): self.approve,
            ("POST", "/api/hypotheses"): self.new_hypothesis,
            ("POST", "/api/board/pins"): self.new_pin,
            ("POST", "/api/board/annotations"): self.new_annotation,
            ("POST", "/api/board/chains"): self.new_chain,
            ("POST", "/api/board/steps"): self.new_step,
            ("POST", "/api/board/links"): self.new_link,
            ("POST", "/api/board/refs"): self.new_ref,
            ("PUT", "/api/board/edit"): self.edit_item,
            ("POST", "/api/actors"): self.write_actor,
            ("PUT", "/api/actors/label"): self.label_actor,
            ("POST", "/api/saved"): self.save_search,
            ("POST", "/api/rules/rescan"): self.rescan_rules,
            ("POST", "/api/report/section"): self.save_section,
            ("POST", "/api/export/impact"): self.export_impact,
            ("POST", "/api/export/requests"): self.export_requests,
            ("POST", "/api/tools/run"): self.run_tool,
            ("POST", "/api/enrich/import/check"): self.enrich_check,
        }

    # --- reads -------------------------------------------------------------------------------

    @staticmethod
    def _found(row: Any) -> Any:
        if row is None:
            raise CaseStrataError("E_NOT_FOUND", "그런 이벤트가 없습니다")
        return row

    def overview(self, ev, an, q) -> dict[str, Any]:
        cover = coverage.measure(ev)
        with closing(connect.open_control(self.case_dir)) as ctl:
            waiting = len(control.list_jobs(ctl, states=("awaiting_human",)))
            engine = self._engine(ctl)
            inflight = [mark.lineage for mark in control.list_inflight(ctl)]
        with reading(ev):   # a $MFT or a $J among the evidence: a case of cloud logs alone has none
            file_sources = ev.execute("SELECT count(*) FROM fs_sources").fetchone()[0]
        return {**store_query.overview(ev), "hosts": store_query.hosts_info(ev), "completeness": cover.completeness,
                "file_sources": file_sources,
                "reasons": cover.reasons, "unclassified": cover.unclassified, "units": cover.units,
                "awaiting_human": waiting, "unlock": self.gate.status(), "not_counted": coverage.not_counted(cover),
                "engine": engine, "progress": {**store_query.progress(ev), "reading": inflight[:8]}}

    def brief(self, ev, an, q) -> Any:
        """The triage brief, kept while what it is made from is the same. On a case of two million events
        it takes ten seconds and more, and the screen asked for it again at every return to its tab. What it
        is made from: the evidence (the generation, which every sealed stream moves, and the ledger of the
        streams, which says what is still unread), what was derived from it (matching the rules again
        writes the detections anew and moves neither of those), the filter, the pins a person holds and
        the identities a person mapped. A brief that stopped at its time budget is kept as well, saying so
        (on a million cloud events one analysis stops there at every look, and not kept the brief took
        its fifteen seconds at every return): a person who wants it worked out again asks for that
        (``fresh``), and what that makes is the one kept. Only the key is read in one read transaction:
        the brief takes its seconds outside of it, as its analyses read page by page."""
        flt = q.json("filter")
        pins = sorted(reasoning.human_pins(an))
        mappings = sorted(reasoning.approved_mappings(an))
        with reading(ev):
            ledger = ev.execute("SELECT state, sealed, origin, count(*) FROM streams GROUP BY 1, 2, 3 "
                                "ORDER BY 1, 2, 3").fetchall()
            derived = ev.execute("SELECT derive_id, kind, state, rows_scanned FROM derive_runs "
                                 "ORDER BY derive_id DESC LIMIT 4").fetchall()
            detected = ev.execute("SELECT count(*), coalesce(max(detection_id), 0) FROM detections").fetchone()
            key = json.dumps([store_query.generation(ev), ledger, derived, detected, flt, pins, mappings],
                             sort_keys=True, default=str)
        return self._keep("triage", key,
                          lambda: _plain(triage.brief(ev, flt, pins=pins, identity_mappings=mappings)),
                          again=q.flag("fresh"))

    def _keep(self, name: str, key: str, make: Callable[[], Any], again: bool = False) -> Any:
        """``make()`` for ``key``, or what it gave before for the same key: the last ``KEPT`` of a name.
        Asked for ``again``, it is made whatever is kept, and takes the place of that."""
        with self._kept_lock:
            kept = self._kept.setdefault(name, {})
            if key in kept and not again:
                kept[key] = kept.pop(key)                  # the one asked for last is let go last
                return kept[key]
        made = make()
        with self._kept_lock:
            kept = self._kept.setdefault(name, {})
            kept.pop(key, None)
            kept[key] = made
            while len(kept) > KEPT:
                kept.pop(next(iter(kept)))
        return made

    def ingest(self, ev, an, q) -> dict[str, Any]:
        """The engine and how far the reading has come, alone: what the tools screen asks for every few
        seconds while an ingest runs (the overview measures the coverage as well)."""
        with closing(connect.open_control(self.case_dir)) as ctl:
            engine = self._engine(ctl)
            reading = [mark.lineage for mark in control.list_inflight(ctl)]
        return {"engine": engine, "progress": {**store_query.progress(ev), "reading": reading[:8]}}

    def _engine(self, ctl, raw: bool = False) -> dict[str, Any]:
        """Whether an engine is there for the jobs that wait. An engine says it is alive every few seconds
        (``engine_state.heartbeat_at``); ``needed`` is true when jobs are queued and none was heard from
        for ``ENGINE_QUIET`` seconds, or a job runs and none was heard from for ``ENGINE_GONE`` (a live
        engine is silent for a while in a long step; one that died is silent for good)."""
        state = control.engine_state(ctl)
        queued = len(control.list_jobs(ctl, states=("queued",), limit=200))
        running = len(control.list_jobs(ctl, states=("running",), limit=200))
        age: float | None = None
        if state is not None:
            try:
                # the engine writes it in UTC with its zone (control._now); one without a zone is not read
                heard = datetime.fromisoformat(state.heartbeat_at.replace("Z", "+00:00"))
                age = max(0.0, (datetime.now(timezone.utc) - heard).total_seconds())
            except (ValueError, TypeError):
                age = None
        alive = age is not None and age <= ENGINE_QUIET
        needed = (queued > 0 and not alive) or (running > 0 and (age is None or age > ENGINE_GONE))
        out = {"alive": alive, "age_s": None if age is None else round(age, 1), "queued": queued, "running": running,
               "needed": needed, "command": f'casestrata engine "{self.case_dir}"'}    # quoted: a path may hold spaces
        if self.keeper is not None and not raw:
            # This viewer starts the engine itself: a person is asked to run one only when the last one it
            # started ended with an error and the work still waits.
            out.update(self.keeper.state())
            out["needed"] = needed and not out["managed_running"] and out["managed_last_exit"] not in (None, 0)
        return out

    def engine_needed(self) -> bool:
        """Whether jobs wait for an engine and none is heard from (what ``engine_keeper`` looks at)."""
        with closing(connect.open_control(self.case_dir)) as ctl:
            return bool(self._engine(ctl, raw=True)["needed"])

    def tool_runs(self, ev, an, q) -> dict[str, Any]:
        """The runs of external tools, the newest first, with how each was kept apart from this PC
        (``process_only`` or ``container_ro_netnone``), and the adapters a person can ask for."""
        rows = _rows(ev, ("SELECT r.tool_run_id, r.job_uid, r.tool, r.tool_version, r.args_json AS args, r.exit_code, "
                          "r.started_at, r.finished_at, i.lineage AS input_lineage, o.state AS output_state, "
                          "o.events_emitted AS output_events FROM external_tool_runs r "
                          "JOIN streams i ON i.stream_id = r.input_stream_id "
                          "LEFT JOIN streams o ON o.stream_id = r.output_stream_id "
                          "ORDER BY r.tool_run_id DESC LIMIT 200"))
        for row in rows:
            row["sandbox"] = tools_mod.isolation_of(row.pop("args"))
        return {"runs": rows, "adapters": tools_mod.adapters_view(), "sandbox": tools_mod.default_sandbox(strict=False)}

    def run_tool(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        """A person asks for an external tool to be run on one original stream (as ``casestrata tool``)."""
        b = Body(req.body)
        found = tools_mod.adapter(b.get("tool"))
        sandbox = tools_mod.sandbox_mode(b.get("sandbox"))
        # by its key or its lineage, as at the command line; refused here as the engine would refuse it
        row = tools_mod.target(ev, found, b.text("stream"))
        params: dict[str, Any] = {"root_id": row[1], "tool": found.name, "stream": ids.format_cite("st", bytes(row[8]))}
        if b.get("sandbox") is not None:
            params["sandbox"] = sandbox
        with closing(connect.open_control(self.case_dir)) as ctl:
            job = control.request(ctl, "ingest", params, requested_by="human")
        return {"job": job}

    def enrich(self, ev, an, q) -> dict[str, Any]:
        """The TI bridge (enrichment.py): what a request would carry out of the case now and what was kept in,
        the digest a person approves it on, the requests that left and the answers taken in."""
        planned = enrichment.plan(ev, an)
        review = None
        if planned["items"]:
            target, proposal = enrichment.export_proposal(planned)
            review = {"target_id": target, "view_digest": digest.review(ev, an, "ingest_request", target, "authorize",
                                                                        proposal=proposal)["view_digest"]}
        with reading(an):
            exports = [{"request_sha256": k, "count": json.loads(v).get("count"), "approval_uid": a, "exported_at": c}
                       for k, v, a, c in an.execute(
                           "SELECT key_text, value_json, approval_uid, created_at FROM case_memory WHERE entry_type = ? "
                           "ORDER BY memory_id DESC LIMIT 50", (enrichment.EXPORTED,))]
        return {"plan": {k: v for k, v in planned.items() if k != "items_sha256"}, "review": review,
                "exports": exports, "results": enrichment.results(an), "kinds": list(enrichment.KINDS)}

    @staticmethod
    def custody(ev, an, q) -> dict[str, Any]:
        """The records of who took or handed the evidence over (patch 9-3); with ``proposal`` (one as JSON), what a
        person would sign to record it and the digest it is signed on."""
        with reading(an):
            records = [{**json.loads(v), "approval_uid": a} for v, a in an.execute(
                "SELECT value_json, approval_uid FROM case_memory WHERE entry_type = ? AND approval_uid IS NOT NULL "
                "ORDER BY memory_id", (report.CUSTODY,))]
            unresolved = report.unresolved_reconciles(an)
        out: dict[str, Any] = {"records": records, "unresolved_reconciles": unresolved, "review": None}
        asked = q.json("proposal")
        if asked is not None:
            target, proposal = report.custody_proposal(asked)
            out["review"] = {"target_id": target, "proposal": proposal,
                             "view_digest": digest.review(ev, an, "ingest_request", target, "authorize",
                                                          proposal=proposal)["view_digest"]}
        return out

    @staticmethod
    def org_scope(ev, an, q) -> dict[str, Any]:
        """What the organisation owns as declared now (patch 9-3); with ``proposal`` (a declaration as JSON), what
        a person would sign to declare it instead and the digest it is signed on."""
        out: dict[str, Any] = {"scope": enrichment.load_org_scope(an), "review": None}
        asked = q.json("proposal")
        if asked is not None:
            target, proposal = enrichment.org_scope_proposal(asked)
            out["review"] = {"target_id": target, "proposal": proposal,
                             "view_digest": digest.review(ev, an, "ingest_request", target, "authorize",
                                                          proposal=proposal)["view_digest"]}
        return out

    def enrich_check(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        """A TI answer as the person picked it: checked, counted, and the digest it is taken in on."""
        read = enrichment.read_response(ev, an, Body(req.body).text("response").encode("utf-8"))
        target, proposal = enrichment.import_proposal(read)
        return {"summary": proposal, "results": read["results"][:50],
                "view_digest": digest.review(ev, an, "ingest_request", target, "authorize",
                                             proposal=proposal)["view_digest"]}

    def enrich_grant(self, req: Request) -> Any:
        """The two crossings of the TI bridge, each with the passphrase again: the request out (as a file to
        save), the answer in."""
        b = Body(req.body)
        key = self._reauth(req)
        with closing(connect.open_evidence(self.case_dir, "viewer")) as ev, \
                closing(connect.open_analysis(self.case_dir, "viewer")) as an:
            if req.path == "/api/enrich/export":
                _approval, data = enrichment.export(ev, an, key, req.if_match)
                return Download("enrichment_req.json", "application/json; charset=utf-8", data)
            approval, count = enrichment.import_results(ev, an, key, b.text("response").encode("utf-8"), req.if_match)
            return _plain({"approval": approval, "count": count})

    def sample_grant(self, req: Request) -> Any:
        """A copy of one original let out to a folder the person names (sample_export), with the passphrase."""
        b = Body(req.body)
        key = self._reauth(req)
        with closing(connect.open_evidence(self.case_dir, "viewer")) as ev, \
                closing(connect.open_analysis(self.case_dir, "viewer")) as an:
            return sample_export.extract(self.case_dir, ev, an, key, req.if_match, b.get("stream"), b.get("out"))

    @property
    def agents(self) -> Any:
        with self._agents_lock:
            if self._agents is None:
                from casestrata.core import agent_runner
                self._agents = agent_runner.AgentRunner(self.case_dir)
            return self._agents

    def lateral(self, ev, an, q) -> dict[str, Any]:
        found = lateral.lateral_movement(ev, q.json("filter"))
        kept = lateral.chains_within(found.items)
        return {"result": found, "chains": kept.items, "chains_truncated": kept.truncated}

    def candidates(self, ev, an, q) -> dict[str, Any]:
        """A page of the remaining candidates, each with the person's handling in force and whether it is
        stale, and the counts of all of them (a real case had ten thousand: the answer was 6 MB and the
        handling of every one was worked out)."""
        with reading(ev), reading(an):       # the page and its judgments of one state, the judgments read together
            found = candidates.page(ev, an, kinds=q.items("kinds"), states=q.items("states"),
                                    limit=q.number("limit"), offset=q.number("offset", 0))
            states = digest.states_of(ev, an, [("candidate", item["candidate_uid"]) for item in found["items"]])
        for item in found["items"]:
            item["judgment"] = states[("candidate", item["candidate_uid"])]
        return found

    def gaps(self, ev, an, q) -> dict[str, Any]:
        """The gaps of the units a filter touches and how many were recorded, of one state of the evidence."""
        flt = Filter.of(q.json("filter"))
        with reading(ev):
            return {"gaps": coverage.gaps(ev, flt), "recorded": coverage.gaps_recorded(ev, flt)}

    def anomalies(self, ev, an, q) -> dict[str, Any]:
        """What stands out, without what a person registered as normal for this case
        (allowlist key ``anomaly:<kind>:<value>``); how many were left out is said."""
        found = anomaly.detect(ev, q.json("filter")).to_json()
        allowed = set(reasoning.approved_allowlist(an))
        kept = [a for a in found["items"] if f"anomaly:{a['kind']}:{a['value']}" not in allowed]
        if len(kept) != len(found["items"]):
            found["notes"] = [*found["notes"], {"code": "allowlisted", "count": len(found["items"]) - len(kept)}]
        found["items"] = kept
        return found

    def stix(self, ev, an, q) -> Download:
        bundle = stix.bundle(ev, an)
        bundle.pop("untrusted_evidence", None)   # a file for others: the bundle itself, nothing of this viewer's
        return Download("iocs.stix.json", "application/json; charset=utf-8",
                        json.dumps(bundle, ensure_ascii=False, indent=1).encode())

    def reasoning_tree(self, ev, an, q) -> dict[str, Any]:
        with reading(ev), reading(an):       # the tree and its judgments of one state, the judgments read together
            roots = reasoning.tree(an)
            held: list[tuple[dict[str, Any], str, str]] = []

            def walk(nodes: list[dict[str, Any]]) -> None:
                for node in nodes:
                    held.append((node, "hypothesis", node["hypothesis_uid"]))
                    held.extend((exp, "expectation", exp["expectation_uid"]) for exp in node["expectations"])
                    walk(node["children"])

            walk(roots)
            states = digest.states_of(ev, an, [(kind, uid) for _, kind, uid in held])
        for item, kind, uid in held:
            item["judgment"] = states[(kind, uid)]
        return {"tree": roots}

    def board(self, ev, an, q) -> dict[str, Any]:
        with reading(ev), reading(an):       # the board and its judgments of one state, the judgments read together
            found = board.listing(an)
            held = [(pin, "pin", pin["pin_uid"]) for pin in found["pins"]]
            held += [(note, "annotation", note["annotation_uid"]) for note in found["annotations"]]
            for chain in found["chains"]:
                held.append((chain, "chain", chain["chain_uid"]))
                held += [(step, "chain_step", step["step_uid"]) for step in chain["steps"]]
                held += [(item, "chain_link", item["link_uid"]) for item in chain["links"]]
            states = digest.states_of(ev, an, [(kind, uid) for _, kind, uid in held])
        for item, kind, uid in held:
            item["judgment"] = states[(kind, uid)]
        return found

    def mission(self, ev, an, q) -> dict[str, Any]:
        after = q.number("after", 0)
        limit = min(max(q.number("limit", 200), 1), 1000)
        # the newest calls (before ``before`` when given), oldest first within the page
        before = q.number("before")
        runs = _rows(an, ("SELECT run_id, session_id, actor, tool_name, params_json, generation, total, total_kind, "
                          "scan_complete, error_code, started_at, finished_at FROM tool_runs WHERE run_id > ? "
                          "AND run_id < ? ORDER BY run_id DESC LIMIT ?", (after, before or 2 ** 62, limit)))[::-1]
        counted = an.execute("SELECT count(*), sum(actor = 'ai'), sum(actor = 'ai' AND total = 0) "
                             "FROM tool_runs").fetchone()
        sessions = _rows(an, ("SELECT session_id, client, transport, started_at, ended_at FROM agent_sessions "
                              "ORDER BY started_at",))
        with closing(connect.open_control(self.case_dir)) as ctl:
            jobs = [_plain(j) for j in control.list_jobs(ctl, limit=200)]
        return {"runs": runs, "sessions": sessions, "jobs": jobs, "total": counted[0], "ai_total": counted[1] or 0,
                "ai_zero": counted[2] or 0, "older_before": runs[0]["run_id"] if len(runs) == limit else None}

    def review(self, ev, an, q, rest: str) -> dict[str, Any]:
        kind, _, target = rest.partition("/")
        decision = q.text("decision") or ""
        if kind == "job":
            with closing(connect.open_control(self.case_dir)) as ctl:
                job = control.get(ctl, target)
            decisions = q.items("decisions") or (decision,)
            with reading(ev), reading(an):
                reviews = {d: digest.review(ev, an, decide.job_kind(job), job.job_uid, d,
                                            proposal=decide.job_proposal(job)) for d in decisions}
                proposed = _tool_proposal(ev, job)
            return {**reviews[decisions[0]], "reviews": reviews, "job": _plain(job), "tool_run": proposed}
        decisions = q.items("decisions")
        if decisions:   # every choice of the screen from one state, so switching choice shows nothing unseen
            with reading(ev), reading(an):
                return {"reviews": {d: digest.review(ev, an, kind, target, d, proposal=q.json("proposal"))
                                    for d in decisions}}
        return digest.review(ev, an, kind, target, decision, proposal=q.json("proposal"))

    def snapshot_page(self, ev, an, q, rest: str) -> Any:
        body = report.snapshot(an, rest)
        kind = q.text("format", "json")
        if kind in ("html", "md", "docx"):
            # the seal of this body: the Word file is stamped with it, and a cover filled from the case names it
            row = an.execute("SELECT approval_uid, seq FROM approvals WHERE target_kind = 'report' AND decision = 'seal' "
                             "AND json_extract(digest_input, '$.proposal.snapshot_sha256') = ? ORDER BY seq DESC",
                             (rest,)).fetchone()
            seal_info = {"approval_uid": row[0] if row else None, "seq": row[1] if row else None, "sha256": rest}
        if kind == "html":
            return Page("text/html; charset=utf-8", report.render_html(body, seal_info).encode())
        if kind == "md":
            return Download(f"report-{rest[:12]}.md", "text/markdown; charset=utf-8",
                            report.render_markdown(body, seal_info).encode())
        if kind == "docx":   # the skeleton to finish in Word or Hangul, stamped with its seal (E10b)
            from casestrata.core import docx
            return Download(f"report-{rest[:12]}.docx",
                            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                            docx.report(body, seal_info))
        if kind in ("timeline.csv", "ioc.csv", "impact.csv", "ledger.csv"):
            return self._snapshot_csv(body, rest, kind)
        return {"body": body, "sha256": rest}

    @staticmethod
    def _ledger_csv(locked: Mapping[str, Any], first: tuple[str, Any], name: str) -> Streamed:
        """Every row of a report's locked section (what could not be confirmed, what nobody handled):
        the whole that the report itself only counts and samples. ``first``: the line that says of what
        it is (a sealed snapshot's hash, or the generation of the evidence now). Written out and sent
        ``LEDGER_ROWS`` lines at a time."""
        import csv
        import io
        from itertools import islice

        from casestrata.core import docx

        def chunks() -> Iterator[bytes]:
            out = io.StringIO()
            writer = csv.writer(out, lineterminator=chr(10))
            writer.writerow(first)
            writer.writerow(docx.LEDGER_HEAD)
            yield (chr(0xFEFF) + out.getvalue()).encode()
            rows = docx.locked_ledger(locked)
            while True:
                part = list(islice(rows, LEDGER_ROWS))
                if not part:
                    return
                out = io.StringIO()
                # a cell that would start a formula is made text
                csv.writer(out, lineterminator=chr(10)).writerows(impact.safe_cells(part))
                yield out.getvalue().encode()

        return Streamed(f"{docx.LEDGER}-{name}.csv", "text/csv; charset=utf-8", chunks)

    def _snapshot_csv(self, body: Mapping[str, Any], sha: str, kind: str) -> Any:
        import csv
        import io

        if kind == "ledger.csv":
            return App._ledger_csv(body.get("locked") or {}, ("# snapshot_sha256", sha), sha[:12])
        record = body.get("record") or {}
        actors = {a["actor_uid"]: a["name"] for a in record.get("actors", [])}
        points = {p["id"]: p for p in record.get("points", [])}
        if kind == "timeline.csv":
            head = ("ts_us", "host", "cite", "label", "actors", "stream")
            # an attacker not adopted is not in the record: named as the DOCX names it (docx.py)
            rows = [[e.get("ts_us"), e.get("host"), e["cite"], points.get(e["cite"], {}).get("label"),
                     "; ".join(dict.fromkeys(actors.get(a, UNNAMED_ACTOR)
                                             for a in points.get(e["cite"], {}).get("actors", []))), e.get("stream")]
                    for e in record.get("evidence", [])]
        elif kind == "ioc.csv":
            head = ("type", "value", "cite")
            rows = [[i["type"], i["value"], i.get("cite")] for i in record.get("iocs", [])]
        else:
            head = ("grade", "kind", "value", "roles")
            rows = [[i["grade"], i["kind"], i["value"], "; ".join(i["roles"])] for i in body.get("impact", [])]
        out = io.StringIO()
        writer = csv.writer(out, lineterminator=chr(10))
        writer.writerow(("# snapshot_sha256", sha))
        writer.writerow(head)
        writer.writerows(impact.safe_cells(rows))   # a cell that would start a formula is made text
        return Download(f"{kind.split('.')[0]}-{sha[:12]}.csv", "text/csv; charset=utf-8",
                        (chr(0xFEFF) + out.getvalue()).encode())

    # --- the person's writes ------------------------------------------------------------------

    def approve(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        if b.get("target_kind") in decide.GRANTS:   # roots, declarations, requests, reinterpretations (10.2)
            raise CaseStrataError("E_REAUTH_REQUIRED", "허가는 암호구를 다시 받습니다: POST /api/approvals/grant")
        approval = decide.approve(ev, an, key, target_kind=b.text("target_kind"), target_id=b.text("target_id"),
                                  decision=b.text("decision"), view_digest=req.if_match, note=b.get("note"),
                                  proposal=b.object("proposal"))
        return {"approval": approval}

    def new_hypothesis(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        return {"hypothesis_uid": reasoning.open_hypothesis(an, b.text("title"), b.text("statement"),
                                                            parent_uid=b.text("parent_uid", False), origin="human")}

    def new_pin(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        return {"pin_uid": board.pin(an, ev, b.text("cite"), b.text("title"), tag=b.text("tag", False),
                                     note=b.text("note", False), origin="human")}

    def new_annotation(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        return {"annotation_uid": board.annotate(an, ev, b.text("cite"), b.text("kind"), comment=b.text("comment", False),
                                                 tag=b.text("tag", False), ioc_type=b.text("ioc_type", False),
                                                 ioc_value=b.text("ioc_value", False), author="human", origin="human")}

    def new_chain(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        return {"chain_uid": board.chain(an, b.text("name"), description=b.text("description", False), origin="human")}

    def new_step(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        return {"step_uid": board.add_step(an, ev, b.text("chain_uid"), b.text("cite"), b.text("title"),
                                           stage=b.text("stage", False), summary=b.text("summary", False),
                                           technique=b.text("technique", False), origin="human")}

    def new_link(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        return {"link_uid": board.link(an, b.text("chain_uid"), b.text("from_step"), b.text("to_step"), b.text("basis"),
                                       b.text("rationale"), origin="human")}

    def new_ref(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        board.refer(an, b.text("step_uid"), b.text("target_kind"), b.text("target_id"), note=b.text("note", False),
                    origin="human")
        return {"saved": True}

    def actors(self, ev, an, q: Query) -> dict[str, Any]:
        with reading(ev), reading(an):       # the attackers and their judgments of one state, read together
            found = actors_mod.listing(an)
            states = digest.states_of(ev, an, [("actor", actor["actor_uid"]) for actor in found])
        for actor in found:
            state = states[("actor", actor["actor_uid"])]
            actor["judgment"] = None if state is None else {"decision": state["decision"], "stale": state["stale"]}
        return {"actors": found}

    def write_actor(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        """A person's attacker: a new one (name and members), or members added to and removed from one."""
        b = Body(req.body)
        uid = b.text("actor_uid", False)
        if uid is None:
            return {"actor_uid": actors_mod.propose(an, b.text("name"), b.get("add") or [],
                                                    rationale=b.text("rationale", False), origin="human")}
        return {"actor_uid": uid, "rev": actors_mod.assign(an, uid, b.get("add") or [], b.get("remove") or [],
                                                           origin="human")}

    def label_actor(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        actors_mod.label(an, b.text("actor_uid"), name=b.text("name", False), color=b.get("color"))
        return {"labelled": True}

    def edit_item(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        return {"rev": board.edit(an, b.text("kind"), b.text("uid"), b.object("fields") or {}, origin="human")}

    def save_search(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        return {"search_id": board.save_search(an, b.text("name"), b.object("params") or {})}

    def rescan_rules(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        """A person asks for the detections again, with the rules the engine runs now (a folder of
        rules given to the engine after the evidence was read). Detections are derived rows and no
        judgment rests on the request, so it needs no passphrase again; one that already waits or
        runs is the one that is given back."""
        with closing(connect.open_control(self.case_dir)) as ctl:
            waiting = [job for job in control.list_jobs(ctl, states=("queued", "running"))
                       if job.type == "rescan_rules"]
            if waiting:
                return {"job": waiting[0], "already": True}
            return {"job": control.request(ctl, "rescan_rules", {}, requested_by="human"), "already": False}

    def save_section(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        claims = b.get("negative_claims") or []
        if not isinstance(claims, list):
            raise _invalid("negative_claims는 목록입니다", field="negative_claims")
        text = b.text("body")
        checks = report.check_citations(ev, [{"id": b.text("section_id"), "body": text}])
        missing = report.missing_citations(checks)
        if missing:   # a key that names no evidence: a typing mistake, or evidence that is gone
            raise CaseStrataError("E_CITE_NOT_FOUND", "본문이 인용한 증거가 없습니다", {"cites": missing[:20]})
        return {"version": report.save_section(an, b.text("template", False) or "kisa", b.text("section_id"),
                                               text, origin="human", author="human", negative_claims=claims),
                "citation_checks": checks}

    def export_impact(self, req: Request, key: seal.Key, ev, an) -> Download:
        b = Body(req.body)
        found = impact.build(ev, an)
        if b.get("format", "csv") == "json":
            return Download("impact.json", "application/json; charset=utf-8", impact.to_json(found).encode())
        return Download("impact.csv", "text/csv; charset=utf-8", ("﻿" + impact.to_csv(found)).encode())

    def export_requests(self, req: Request, key: seal.Key, ev, an) -> Download:
        """The collection requests as CSV for whoever collects next (10.8: no cell starts a formula)."""
        import csv
        import io

        # every reference and file of a line: the screen and the tool list the first of them, and a file a
        # copy log names that the collection lacks is in no other list
        found = expect.collection_requests(ev, an, listed=None)
        # Sprint 2B: how each line can be answered, after the columns there were (a reader of the old file keeps them)
        columns = ("code", "action", "request", "host", "artifact", "channel", "scope", "from_us", "to_us", "refs",
                   "refs_total", "paths", "paths_total", "hypotheses", "resolution_class", "suggested_tools",
                   "target_streams")
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(columns)
        writer.writerows(impact.safe_cells([[getattr(item, c) for c in columns] for item in found.items]))
        return Download("collection_requests.csv", "text/csv; charset=utf-8", ("﻿" + out.getvalue()).encode())

    def _reauth(self, req: Request) -> seal.Key:
        return self.gate.reauth(req.token, Body(req.body).get("passphrase"))

    def session(self, req: Request) -> tuple[int, Any]:
        """Unlocking, locking, setting and changing the passphrase."""
        b = Body(req.body)
        if req.path == "/api/setup":
            return 200, self.gate.setup(b.get("passphrase"))
        if req.path == "/api/unlock":
            return 200, self.gate.unlock(b.get("passphrase"))
        if req.path == "/api/lock":
            self.gate.lock()
            return 200, {"locked": True}
        if req.path == "/api/rekey":
            return 200, self.gate.rekey(req.token, b.get("passphrase"), b.get("new_passphrase"))
        raise CaseStrataError("E_NOT_FOUND", "그런 경로가 없습니다")

    def grants(self, req: Request) -> tuple[int, Any]:
        """Sealing the report, registering a root and authorizing a waiting job: the passphrase again."""
        b = Body(req.body)
        key = self._reauth(req)
        with closing(connect.open_evidence(self.case_dir, "viewer")) as ev, \
                closing(connect.open_analysis(self.case_dir, "viewer")) as an:
            if req.path == "/api/approvals/grant":
                if b.get("target_kind") not in decide.GRANTS:
                    raise _invalid("이 경로는 허가용입니다", field="target_kind")
                approval = decide.approve(ev, an, key, target_kind=b.text("target_kind"), target_id=b.text("target_id"),
                                          decision=b.text("decision"), view_digest=req.if_match, note=b.get("note"),
                                          proposal=b.object("proposal"))
                return 200, {"approval": approval}
            if req.path == "/api/report/seal":
                # patch 9-3: the mismatches of the citations let stand with a reason, and a seal for submission
                approval, sha = decide.seal_report(ev, an, key, req.if_match,
                                                   template_id=b.text("template", False) or "kisa",
                                                   ack_checks=b.get("ack_checks"), submission=b.get("submission") is True)
                return 200, {"approval": approval, "snapshot_sha256": sha,
                             "receipt": report.seal_receipt(ev, an, sha)}
            if req.path == "/api/org_scope":     # what the organisation owns (patch 9-3): the declaration signed
                return 200, enrichment.declare_org_scope(ev, an, key, req.if_match, b.object("scope"))
            if req.path == "/api/custody":       # who took or handed the evidence over (patch 9-3)
                return 200, decide.record_custody(ev, an, key, req.if_match, b.object("custody"))
            with closing(connect.open_control(self.case_dir)) as ctl:
                if req.path == "/api/host_tz":   # a host's zone: the undated lane of the map (E9)
                    approval, job = decide.set_host_tz(ctl, ev, an, key, b.get("host"), b.get("tz"), req.if_match,
                                                       year=b.get("year"))
                    return 200, {"approval": approval, "job": job}
                if req.path == "/api/roots":
                    # ``ingest``: "register and read it", signed as one (the engine asks for the ingest itself)
                    proposal = decide.root_proposal(b.get("path"), b.get("label"),
                                                    query_export=bool(b.get("query_export")),
                                                    manifest=b.object("manifest"), ingest=b.get("ingest") is True)
                    approval, job = decide.register_root(ctl, ev, an, key, proposal, req.if_match)
                    return 200, {"approval": approval, "job": job}
                if req.path.startswith("/api/jobs/") and req.path.endswith("/authorize"):
                    job_uid = unquote(req.path[len("/api/jobs/"):-len("/authorize")])
                    job = decide.grant_job(ctl, ev, an, key, job_uid, b.text("decision"), req.if_match,
                                           note=b.get("note"))
                    return 200, {"job": job}
        raise CaseStrataError("E_NOT_FOUND", "그런 경로가 없습니다")

    def answer(self, method: str, path: str, raw_query: str, body: Any = None,
               headers: Mapping[str, str] | None = None) -> tuple[int, Any]:
        req = Request(method, path, Query(raw_query), body, headers or {})
        try:
            if method == "GET" and path == "/api/unlock":
                return 200, self.gate.status()
            if method == "GET" and path == "/api/seal/verify":
                key = self.gate.key(req.token)
                with closing(connect.open_evidence(self.case_dir, "viewer")) as ev, \
                        closing(connect.open_analysis(self.case_dir, "viewer")) as an:
                    return 200, _plain(digest.verify_seals(ev, an, seal.keyring_from(an, key),
                                                           expected_head=req.query.text("head")))
            if method == "POST" and path in ("/api/setup", "/api/unlock", "/api/lock", "/api/rekey"):
                return self.session(req)
            # An AI agent this viewer starts for the case, cut off from the web (agent_runner): asked by the
            # person, who has unlocked; what it does goes through its own MCP server, as any AI's does.
            if (method, path) == ("GET", "/api/agent"):
                return 200, self.agents.status()
            if (method, path) in (("POST", "/api/agent/run"), ("POST", "/api/agent/stop")):
                self.gate.key(req.token)
                if (method, path) == ("POST", "/api/agent/stop"):
                    return 200, self.agents.stop()
                b = Body(body)
                # IDA Pro's MCP beside the case's, read-only (Sprint 3): only when the person asks for it here
                return 200, self.agents.start(b.get("agent"), b.get("question"), resume=b.get("resume") is not False,
                                              allow_ida=b.get("allow_ida") is True)
            if (method, path) in (("POST", "/api/enrich/export"), ("POST", "/api/enrich/import")):
                return 200, self.enrich_grant(req)
            if (method, path) == ("POST", "/api/sample/extract"):
                return 200, self.sample_grant(req)
            if method == "POST" and (path in ("/api/report/seal", "/api/roots", "/api/approvals/grant", "/api/host_tz",
                                              "/api/org_scope", "/api/custody") or
                                     (path.startswith("/api/jobs/") and path.endswith("/authorize"))):
                status, out = self.grants(req)
                return status, _plain(out)
            if (method, path) == ("PUT", "/api/focus"):
                b = Body(body)
                if not isinstance(b.get("payload"), dict):
                    raise _invalid("본문은 {payload: {...}} 꼴입니다")
                with closing(connect.open_analysis(self.case_dir, "viewer")) as an:
                    reasoning.write_focus(an, "human", b.get("payload"))
                return 200, {"saved": True}
            if (method, path) in self.human:
                key = self.gate.key(req.token)
                with closing(connect.open_evidence(self.case_dir, "viewer")) as ev, \
                        closing(connect.open_analysis(self.case_dir, "viewer")) as an:
                    result = self.human[(method, path)](req, key, ev, an)
                return 200, result if isinstance(result, (Download, Page, Streamed)) else _plain(result)
            handler = self.routes.get((method, path))
            rest = None
            if handler is None:
                for (m, prefix), found in self.prefixed.items():
                    if m == method and path.startswith(prefix) and len(path) > len(prefix):
                        handler, rest = found, unquote(path[len(prefix):])
                        break
            if handler is None:
                raise CaseStrataError("E_NOT_FOUND", "그런 경로가 없습니다", {"path": path[:200]})
            with closing(connect.open_evidence(self.case_dir, "viewer")) as ev, \
                    closing(connect.open_analysis(self.case_dir, "viewer")) as an:
                result = handler(ev, an, req.query) if rest is None else handler(ev, an, req.query, rest)
            if isinstance(result, (Download, Page, Streamed)):
                return 200, result
            out = _plain(result.to_json() if hasattr(result, "to_json") else result)
            if isinstance(out, dict):
                out.setdefault("untrusted_evidence", True)
            return 200, out
        except CaseStrataError as exc:
            return exc.to_http()
        except (TypeError, ValueError, AttributeError, KeyError) as exc:
            return CaseStrataError("E_INVALID_PARAMS", "이 경로가 받을 수 없는 값이 있습니다",
                                   {"error": type(exc).__name__}).to_http()
        except sqlite3.Error as exc:
            found = from_sqlite(exc)
            if found is not None:
                return found.to_http()
            return 500, {"code": "internal", "message": "internal error", "retryable": False,
                         "detail": {"error": type(exc).__name__}}


def _rows(conn: sqlite3.Connection, sql_args: str | tuple) -> list[dict[str, Any]]:
    """Rows as objects; ``*_json`` columns parsed. ``sql_args`` is the SQL, or (SQL, parameters)."""
    cur = conn.execute(sql_args) if isinstance(sql_args, str) else conn.execute(*sql_args)
    names = [d[0] for d in cur.description]
    out = []
    for values in cur.fetchall():
        row = dict(zip(names, values))
        for name in [n for n in row if n.endswith("_json")]:
            row[name.removesuffix("_json")] = json.loads(row.pop(name)) if row[name] else None
        out.append(row)
    return out


_STATIC_NAME = re.compile(r"[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*")


def static_file(path: str) -> Path | None:
    """The file of the viewer's own pages that a request path names, or None.

    The name is judged as text before the file system is asked anything. On Windows a backslash, a
    drive letter or two slashes at the start make a path of another place, and resolving one that
    names a share has the machine call out to it. None of the viewer's files has such a name: theirs
    are letters, digits, ``_``, ``-`` and ``.`` between single slashes."""
    name = "index.html" if path in ("", "/") else path[1:] if path.startswith("/") else path
    # a part that is all dots, or ends in one: Windows drops the dot and opens the file without it
    if not _STATIC_NAME.fullmatch(name) or any(part.endswith(".") for part in name.split("/")):
        return None
    target = STATIC / name
    return target if target.is_file() else None


class Handler(BaseHTTPRequestHandler):
    server_version = "CaseStrata"
    # The connection stays open behind an answer, and the client closes it (every answer says its length).
    # Answering as HTTP/1.0 closed it behind every answer; on the machine of the alpha test the end of an
    # answer over 64 KB was then lost on the loopback now and then, and the browser had the candidates
    # after 19 seconds, cut short. An idle connection ends at ``timeout``.
    protocol_version = "HTTP/1.1"
    app: App
    # Seconds a connection may say nothing (set on the socket). Every connection has a thread: without
    # a limit, clients that connect and send nothing keep theirs for as long as they like.
    timeout = 30.0

    def log_message(self, format: str, *args: Any) -> None:   # no request log on the console
        return

    def _host_ok(self) -> bool:
        host = self.headers.get("Host", "")
        port = self.server.server_address[1]
        return host in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _origin_ok(self) -> bool:
        port = self.server.server_address[1]
        return self.headers.get("Origin") in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def _send(self, status: int, body: Any, content_type: str = "application/json; charset=utf-8") -> None:
        extra: dict[str, str] = {}
        csp = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if isinstance(body, Streamed):
            return self._send_pieces(status, body, csp)
        if isinstance(body, Download):
            content_type, data = body.content_type, body.data
            extra["Content-Disposition"] = f"attachment; filename*=UTF-8''{quote(body.filename)}"
        elif isinstance(body, Page):
            content_type, data = body.content_type, body.data
            csp = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'"
        else:
            data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", csp)
        for name, value in extra.items():
            self.send_header(name, value)
        if self.close_connection:   # the client asked for it, or its body was not read: said, so that it does not wait
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _send_pieces(self, status: int, body: Streamed, csp: str) -> None:
        """A file sent as it is written out: each piece with its length before it, and an empty one at the
        end (HTTP/1.1 chunked), so the connection stays the client's for its next request. A fault in the
        middle leaves the file cut short and closes the connection: the client sees that it did not end."""
        self.send_response(status)
        self.send_header("Content-Type", body.content_type)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(body.filename)}")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        try:
            for piece in body.chunks():
                if piece:
                    self.wfile.write(f"{len(piece):X}\r\n".encode() + piece + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        except Exception:      # the client went away, or a row could not be written: nothing more can be said on it
            self.close_connection = True

    def _refuse(self, status: HTTPStatus, why: str) -> None:
        self._send(*CaseStrataError("E_ORIGIN_REJECTED", why).to_http())

    def _error(self, code: str, why: str) -> None:
        self._send(*CaseStrataError(code, why).to_http())

    def _headers(self) -> dict[str, str]:
        return {name: self.headers.get(name) for name in (UNLOCK_HEADER, "If-Match") if self.headers.get(name)}

    def do_GET(self) -> None:
        if not self._host_ok():
            return self._refuse(HTTPStatus.FORBIDDEN, "Host is not the viewer's own")
        parts = urlsplit(self.path)
        if parts.path.startswith("/api/"):
            status, body = self.app.answer("GET", parts.path, parts.query, headers=self._headers())
            return self._send(status, body)
        target = static_file(parts.path)
        if target is None:
            return self._error("E_NOT_FOUND", "no such file")
        kind = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if kind.startswith("text/") or kind in ("application/javascript", "text/javascript"):
            kind += "; charset=utf-8"
        return self._send(200, target.read_bytes(), kind)

    def _write(self, method: str) -> None:
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = -1
        # a TI answer file is carried in its body, as JSON text (escaped, it may grow to twice its size)
        limit = 2 * enrichment.RESPONSE_MAX if urlsplit(self.path).path in LARGE_BODY else BODY_MAX
        if not 0 <= size <= limit:
            self.close_connection = True   # a body not read must not be taken for the next request
            return self._error("E_INVALID_PARAMS", f"the body is 0 to {limit} bytes")
        data = self.rfile.read(size)   # read before any refusal, so the client is not cut off mid-send
        if not self._host_ok() or not self._origin_ok():
            return self._refuse(HTTPStatus.FORBIDDEN, "a change comes from the viewer's own page")
        try:
            body = json.loads(data or b"null")
        except ValueError:
            return self._error("E_INVALID_PARAMS", "the body is JSON")
        parts = urlsplit(self.path)
        status, out = self.app.answer(method, parts.path, parts.query, body, headers=self._headers())
        return self._send(status, out)

    def do_PUT(self) -> None:
        self._write("PUT")

    def do_POST(self) -> None:
        self._write("POST")

    def do_DELETE(self) -> None:
        self._write("DELETE")


def serve(case_dir: str | Path, port: int = 0, *, kdf_params: dict[str, int] | None = None,
          engine: bool = False) -> ThreadingHTTPServer:
    """A running viewer on 127.0.0.1 (``port`` 0: any free one). Stop it with ``shutdown()``. ``engine``:
    the viewer starts the case's engine when jobs wait for one (``engine_keeper``); ``server.app.keeper``
    stops it."""
    app = App(case_dir, kdf_params=kdf_params)
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.app = app            # type: ignore[attr-defined]
    app.port = server.server_address[1]
    if engine:
        from casestrata.core import engine_keeper
        app.keeper = engine_keeper.EngineKeeper(app.case_dir, app.engine_needed,
                                                workspace.read_app(app.case_dir).get("rules", ()))
        app.keeper.start()
    threading.Thread(target=server.serve_forever, name="casestrata-viewer", daemon=True).start()
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CaseStrata viewer")
    parser.add_argument("case_dir")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--engine", action="store_true", help="run the case's engine when jobs wait for one")
    args = parser.parse_args(argv)
    from casestrata.core import launch

    server = serve(args.case_dir, args.port, engine=args.engine)
    print(f"http://127.0.0.1:{server.server_address[1]}/", flush=True)
    launch.write_state(args.case_dir, server.server_address[1])   # the MCP server finds it here (E7)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()
    finally:
        launch.clear_state(args.case_dir)
        app = server.app        # type: ignore[attr-defined]
        if app.keeper is not None:
            app.keeper.stop()
        if app._agents is not None:
            app._agents.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
