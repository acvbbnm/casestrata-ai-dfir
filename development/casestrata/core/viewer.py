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
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import mimetypes
import os
import sqlite3
import threading
from collections.abc import Callable, Mapping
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
from casestrata.core import scope
from casestrata.core import (board, connect, control, coverage, decide, digest, expect, impact, raw_view, reasoning,
                             report, seal, stix, unlock)
from casestrata.core.analysis import (anomaly, candidates, contradictions, corroboration, crossref, lateral, timeline,
                                      triage)
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError, from_sqlite
from casestrata.core.query import Filter
from casestrata.core.query import search as text_search
from casestrata.core.store import query as store_query

STATIC = Path(__file__).resolve().parent / "static"
BODY_MAX = 256 * 1024
UNLOCK_HEADER = "X-CS-Unlock"


@dataclasses.dataclass(frozen=True)
class Download:
    """A file the person saves (an export). Sent with ``Content-Disposition: attachment``."""
    filename: str
    content_type: str
    data: bytes


@dataclasses.dataclass(frozen=True)
class Page:
    """A rendered page from a sealed snapshot (no script; its own CSP)."""
    content_type: str
    data: bytes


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
        self.routes: dict[tuple[str, str], Callable[..., Any]] = {
            ("GET", "/api/overview"): self.overview,
            ("GET", "/api/streams"): lambda ev, an, q: store_query.streams_page(
                ev, states=q.items("state"), offset=q.number("offset", 0), limit=q.number("limit")),
            ("GET", "/api/hosts"): lambda ev, an, q: {"hosts": store_query.hosts_info(ev)},
            ("GET", "/api/rules"): lambda ev, an, q: {"rules": store_query.rules_info(ev)},
            ("GET", "/api/coverage/units"): lambda ev, an, q: coverage.measure(ev, Filter.of(q.json("filter"))),
            ("GET", "/api/coverage/gaps"): lambda ev, an, q: {"gaps": coverage.gaps(ev, Filter.of(q.json("filter")))},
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
            ("GET", "/api/triage"): lambda ev, an, q: triage.brief(
                ev, q.json("filter"), pins=reasoning.human_pins(an), identity_mappings=reasoning.approved_mappings(an)),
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
                                                       "locked": report.locked_section(ev, an),
                                                       "snapshots": report.snapshots(an)},
            ("GET", "/api/report/history"): lambda ev, an, q: {"versions": report.history(
                an, q.text("template", "kisa"), q.text("section") or "")},
            ("GET", "/api/report/preview"): lambda ev, an, q: decide.report_review(ev, an, q.text("template", "kisa")),
            ("GET", "/api/scope/impact"): lambda ev, an, q: impact.build(ev, an),
            ("GET", "/api/export/stix"): self.stix,
            ("GET", "/api/seal/head"): lambda ev, an, q: seal.head(an),
            ("GET", "/api/mission"): self.mission,
            ("GET", "/api/findings"): lambda ev, an, q: {"findings": _rows(an, (
                "SELECT finding_uid, source_tool, target_name, target_path, target_sha256, finding_type, severity, "
                "summary, iocs_json, origin, created_at FROM static_findings ORDER BY finding_id"))},
            ("GET", "/api/coverage/matrix"): lambda ev, an, q: {"domains": _rows(an, (
                "SELECT domain, status, cites_json, note, origin, updated_at FROM coverage_matrix ORDER BY domain")),
                "audits": _rows(an, ("SELECT audit_id, chain_uid, verdict, blockers_json, warnings_json, generation, "
                                     "created_at FROM audit_reports ORDER BY audit_id DESC LIMIT 20"))},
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
            ("POST", "/api/report/section"): self.save_section,
            ("POST", "/api/export/impact"): self.export_impact,
            ("POST", "/api/export/requests"): self.export_requests,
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
        return {**store_query.overview(ev), "hosts": store_query.hosts_info(ev), "completeness": cover.completeness,
                "reasons": cover.reasons, "unclassified": cover.unclassified, "units": cover.units,
                "awaiting_human": waiting, "unlock": self.gate.status(), "not_counted": coverage.not_counted(cover)}

    def lateral(self, ev, an, q) -> dict[str, Any]:
        found = lateral.lateral_movement(ev, q.json("filter"))
        return {"result": found, "chains": lateral.chains(found.items)}

    def candidates(self, ev, an, q) -> dict[str, Any]:
        """The remaining candidates, each with the person's handling in force and whether it is stale."""
        found = candidates.list_candidates(ev, an, kinds=q.items("kinds"), states=q.items("states")).to_json()
        for item in found["items"]:
            item["judgment"] = digest.state_of(ev, an, "candidate", item["candidate_uid"])
        return found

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
        roots = reasoning.tree(an)

        def judged(nodes: list[dict[str, Any]]) -> None:
            for node in nodes:
                node["judgment"] = digest.state_of(ev, an, "hypothesis", node["hypothesis_uid"])
                for exp in node["expectations"]:
                    exp["judgment"] = digest.state_of(ev, an, "expectation", exp["expectation_uid"])
                judged(node["children"])

        judged(roots)
        return {"tree": roots}

    def board(self, ev, an, q) -> dict[str, Any]:
        found = board.listing(an)
        for pin in found["pins"]:
            pin["judgment"] = digest.state_of(ev, an, "pin", pin["pin_uid"])
        for note in found["annotations"]:
            note["judgment"] = digest.state_of(ev, an, "annotation", note["annotation_uid"])
        for chain in found["chains"]:
            chain["judgment"] = digest.state_of(ev, an, "chain", chain["chain_uid"])
            for step in chain["steps"]:
                step["judgment"] = digest.state_of(ev, an, "chain_step", step["step_uid"])
            for item in chain["links"]:
                item["judgment"] = digest.state_of(ev, an, "chain_link", item["link_uid"])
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
            return {**reviews[decisions[0]], "reviews": reviews, "job": _plain(job)}
        decisions = q.items("decisions")
        if decisions:   # every choice of the screen from one state, so switching choice shows nothing unseen
            with reading(ev), reading(an):
                return {"reviews": {d: digest.review(ev, an, kind, target, d, proposal=q.json("proposal"))
                                    for d in decisions}}
        return digest.review(ev, an, kind, target, decision, proposal=q.json("proposal"))

    def snapshot_page(self, ev, an, q, rest: str) -> Any:
        body = report.snapshot(an, rest)
        kind = q.text("format", "json")
        if kind == "html":
            return Page("text/html; charset=utf-8", report.render_html(body).encode())
        if kind == "md":
            return Download(f"report-{rest[:12]}.md", "text/markdown; charset=utf-8",
                            report.render_markdown(body).encode())
        if kind == "docx":   # the skeleton to finish in Word or Hangul, stamped with its seal (E10b)
            from casestrata.core import docx
            row = an.execute("SELECT approval_uid, seq FROM approvals WHERE target_kind = 'report' AND decision = 'seal' "
                             "AND json_extract(digest_input, '$.proposal.snapshot_sha256') = ? ORDER BY seq DESC",
                             (rest,)).fetchone()
            seal_info = {"approval_uid": row[0] if row else None, "seq": row[1] if row else None, "sha256": rest}
            return Download(f"report-{rest[:12]}.docx",
                            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                            docx.report(body, seal_info))
        if kind in ("timeline.csv", "ioc.csv", "impact.csv"):
            return self._snapshot_csv(body, rest, kind)
        return {"body": body, "sha256": rest}

    def _snapshot_csv(self, body: Mapping[str, Any], sha: str, kind: str) -> Any:
        import csv
        import io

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
        found = actors_mod.listing(an)
        for actor in found:
            state = digest.state_of(ev, an, "actor", actor["actor_uid"])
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

    def save_section(self, req: Request, key: seal.Key, ev, an) -> dict[str, Any]:
        b = Body(req.body)
        claims = b.get("negative_claims") or []
        if not isinstance(claims, list):
            raise _invalid("negative_claims는 목록입니다", field="negative_claims")
        return {"version": report.save_section(an, b.text("template", False) or "kisa", b.text("section_id"),
                                               b.text("body"), origin="human", author="human",
                                               negative_claims=claims)}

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

        found = expect.collection_requests(ev, an)
        columns = ("code", "action", "request", "host", "artifact", "channel", "scope", "from_us", "to_us", "refs",
                   "paths", "hypotheses")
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
                approval, sha = decide.seal_report(ev, an, key, req.if_match,
                                                   template_id=b.text("template", False) or "kisa")
                return 200, {"approval": approval, "snapshot_sha256": sha}
            with closing(connect.open_control(self.case_dir)) as ctl:
                if req.path == "/api/host_tz":   # a host's zone: the undated lane of the map (E9)
                    approval, job = decide.set_host_tz(ctl, ev, an, key, b.get("host"), b.get("tz"), req.if_match,
                                                       year=b.get("year"))
                    return 200, {"approval": approval, "job": job}
                if req.path == "/api/roots":
                    proposal = decide.root_proposal(b.get("path"), b.get("label"),
                                                    query_export=bool(b.get("query_export")),
                                                    manifest=b.object("manifest"))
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
            if method == "POST" and (path in ("/api/report/seal", "/api/roots", "/api/approvals/grant", "/api/host_tz") or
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
                return 200, result if isinstance(result, (Download, Page)) else _plain(result)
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
            if isinstance(result, (Download, Page)):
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


class Handler(BaseHTTPRequestHandler):
    server_version = "CaseStrata"
    app: App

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
        self.end_headers()
        self.wfile.write(data)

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
        name = "index.html" if parts.path in ("", "/") else parts.path.lstrip("/")
        target = (STATIC / name).resolve()
        if STATIC.resolve() not in target.parents or not target.is_file():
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
        if not 0 <= size <= BODY_MAX:
            self.close_connection = True   # a body not read must not be taken for the next request
            return self._error("E_INVALID_PARAMS", f"the body is 0 to {BODY_MAX} bytes")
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


def serve(case_dir: str | Path, port: int = 0, *, kdf_params: dict[str, int] | None = None) -> ThreadingHTTPServer:
    """A running viewer on 127.0.0.1 (``port`` 0: any free one). Stop it with ``shutdown()``."""
    app = App(case_dir, kdf_params=kdf_params)
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    app.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, name="casestrata-viewer", daemon=True).start()
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CaseStrata viewer")
    parser.add_argument("case_dir")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args(argv)
    from casestrata.core import launch

    server = serve(args.case_dir, args.port)
    print(f"http://127.0.0.1:{server.server_address[1]}/", flush=True)
    launch.write_state(args.case_dir, server.server_address[1])   # the MCP server finds it here (E7)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()
    finally:
        launch.clear_state(args.case_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
