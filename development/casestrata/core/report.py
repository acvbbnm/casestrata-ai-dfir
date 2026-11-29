"""The incident report: sections, the locked section, the snapshot body and its rendering (design
spec 10.7, 9.4; architecture 3, "보고서 절 작성").

- A section is saved as a new version (``report_sections`` is append-only). The AI writes drafts,
  the person edits; nobody writes the locked section ``auto_gaps_candidates``, which is computed
  when the report is built (log gaps, unverifiable checks, gaps written down, unhandled candidates).
- A "no trace" claim of a section names the ``absent`` runs it rests on (``negative_claims``); a run
  that is not ``absent`` is refused (9.4).
- ``build`` gives the whole report as one canonical body: every section, the locked section as
  computed now, the impact list, the citations, ``generation`` and the approval chain head. Sealing
  stores that body in ``report_snapshots`` (``decide.seal_report``). HTML and Markdown are rendered
  from the body alone, deterministically: no time of rendering goes into them.
"""
from __future__ import annotations

import html
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from functools import cache
from pathlib import Path
from typing import Any

from casestrata.core import coverage, digest, impact, seal
from casestrata.core.connect import immediate, reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query

TEMPLATES = Path(__file__).resolve().parent / "report_templates"
LOCKED = "auto_gaps_candidates"
RENDERER_VERSION = "casestrata-report/1"
BODY_MAX = 200_000
CITE = re.compile(r"\b(?:ev|fs|usn):[0-9a-f]{32}\b")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


@cache
def template(template_id: str = "kisa") -> dict[str, Any]:
    if not isinstance(template_id, str) or not re.fullmatch(r"[a-z0-9_]{1,40}", template_id):
        raise _invalid("그런 보고서 양식이 없습니다", template_id=str(template_id)[:40])
    path = TEMPLATES / f"{template_id}.json"
    if not path.is_file():
        raise CaseStrataError("E_NOT_FOUND", "그런 보고서 양식이 없습니다", {"template_id": template_id})
    return json.loads(path.read_text(encoding="utf-8"))


def _section(template_id: str, section_id: Any) -> dict[str, Any]:
    if section_id == LOCKED:
        raise CaseStrataError("E_LOCKED_SECTION", detail={"section_id": LOCKED})
    for section in template(template_id)["sections"]:
        if section["id"] == section_id:
            if section.get("locked") in (True, "True"):
                raise CaseStrataError("E_LOCKED_SECTION", detail={"section_id": section_id})
            return section
    raise _invalid("양식에 그런 절이 없습니다", section_id=str(section_id)[:40])


def save_section(analysis: Any, template_id: str, section_id: str, body: Any, *, origin: str,
                 author: str, negative_claims: Sequence[int] = ()) -> int:
    """A new version of a section; its number."""
    section = _section(template_id, section_id)
    if origin not in ("ai", "human"):
        raise _invalid("origin은 ai나 human입니다")
    if not isinstance(body, str) or len(body) > BODY_MAX or "\x00" in body:
        raise _invalid(f"body는 {BODY_MAX}자 이하의 텍스트입니다", field="body")
    claims = list(negative_claims)
    if not all(isinstance(c, int) and not isinstance(c, bool) for c in claims):
        raise _invalid("negative_claims는 기대 증거 검사 실행 ID입니다", field="negative_claims")
    with immediate(analysis):
        for run_id in claims:
            row = analysis.execute("SELECT result FROM inv_expectation_runs WHERE run_id = ?", (run_id,)).fetchone()
            if row is None or row[0] != "absent":
                raise CaseStrataError("E_ABSENT_POLICY", "'흔적 없음' 주장은 부재 판정 검사 결과를 근거로 해야 합니다",
                                      {"run_id": run_id, "result": row[0] if row else None})
        version = analysis.execute("SELECT coalesce(max(version), 0) + 1 FROM report_sections WHERE template_id = ? "
                                   "AND section_id = ?", (template_id, section_id)).fetchone()[0]
        analysis.execute("INSERT INTO report_sections (template_id, section_id, version, title, body, "
                         "negative_claims_json, origin, author, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (template_id, section_id, version, section["title"], body, json.dumps(claims), origin,
                          author, _now()))
    return version


def sections(analysis: Any, template_id: str = "kisa") -> list[dict[str, Any]]:
    """Every section of the template with its ``latest`` version and its ``active`` one: the latest
    version a person saved, or the latest AI draft while no person has saved one. An AI draft written
    after a person's version waits as ``pending_ai`` and does not become the body (Evidence Atlas audit P0-1)."""
    out = []
    with reading(analysis):
        for section in template(template_id)["sections"]:
            rows = analysis.execute("SELECT version, body, negative_claims_json, origin, author, created_at "
                                    "FROM report_sections WHERE template_id = ? AND section_id = ? ORDER BY version",
                                    (template_id, section["id"])).fetchall()
            made = [{"version": r[0], "body": r[1], "negative_claims": json.loads(r[2]), "origin": r[3],
                     "author": r[4], "created_at": r[5], "versions": len(rows)} for r in rows]
            human = [m for m in made if m["origin"] == "human"]
            active = human[-1] if human else (made[-1] if made else None)
            latest = made[-1] if made else None
            out.append({"id": section["id"], "title": section["title"], "mode": section.get("mode"),
                        "locked": section["id"] == LOCKED, "description": section.get("description"),
                        "placeholder": section.get("placeholder"), "latest": latest, "active": active,
                        "pending_ai": latest if latest is not None and active is not latest else None})
    return out


def history(analysis: Any, template_id: str, section_id: str) -> list[dict[str, Any]]:
    with reading(analysis):
        cur = analysis.execute("SELECT version, body, origin, author, created_at FROM report_sections "
                               "WHERE template_id = ? AND section_id = ? ORDER BY version", (template_id, section_id))
        return [dict(zip(("version", "body", "origin", "author", "created_at"), r)) for r in cur.fetchall()]


def locked_section(evidence: Any, analysis: Any) -> dict[str, Any]:
    """``auto_gaps_candidates`` as of now: what could not be confirmed and what is left unhandled."""
    with reading(evidence), reading(analysis):
        log_gaps = [{"unit": f"{g.host}/{g.artifact}/{g.channel}/{g.scope}", "kind": g.kind, "start_us": g.start_us,
                     "end_us": g.end_us, "evidence": g.evidence} for g in coverage.gaps(evidence)]
        written = [dict(zip(("hypothesis", "description", "reason", "origin"), r)) for r in analysis.execute(
            "SELECT h.hypothesis_uid, g.description, g.reason, g.origin FROM inv_gaps g LEFT JOIN inv_hypotheses h "
            "ON h.hypothesis_id = g.hypothesis_id ORDER BY g.gap_id")]
        unverifiable = [{"expectation": r[0], "description": r[1], "reasons": json.loads(r[2])} for r in analysis.execute(
            "SELECT x.expectation_uid, x.description, r.reasons_json FROM inv_expectations x JOIN inv_expectation_runs r "
            "ON r.run_id = (SELECT max(run_id) FROM inv_expectation_runs WHERE expectation_id = x.expectation_id) "
            "WHERE r.result = 'unverifiable' ORDER BY x.expectation_id")]
        handled = {uid for (uid,) in analysis.execute(
            "SELECT candidate_uid FROM candidate_reviews WHERE approval_uid NOT IN (SELECT json_extract(digest_input, "
            "'$.proposal.revokes') FROM approvals WHERE decision = 'revoke' AND "
            "json_extract(digest_input, '$.proposal.revokes') IS NOT NULL)")}
        open_candidates = [{"candidate": c.candidate_uid, "kind": c.kind, "target": c.target}
                           for c in store_query.candidates_of(evidence).items if c.candidate_uid not in handled]
        incomplete = list(store_query.incomplete_streams(evidence).items)
    return {"log_gaps": log_gaps, "written_gaps": written, "unverifiable_checks": unverifiable,
            "unhandled_candidates": open_candidates, "incomplete_sources": incomplete}


def build(evidence: Any, analysis: Any, template_id: str = "kisa") -> dict[str, Any]:
    """The whole report as one canonical body (what a seal stores)."""
    with reading(evidence), reading(analysis):
        made = sections(analysis, template_id)
        body_sections = [{"id": s["id"], "title": s["title"],
                          "version": s["active"]["version"] if s["active"] else 0,
                          "origin": s["active"]["origin"] if s["active"] else None,
                          "body": s["active"]["body"] if s["active"] else "",
                          "negative_claims": s["active"]["negative_claims"] if s["active"] else []}
                         for s in made if s["id"] != LOCKED]
        cites = sorted({c for s in body_sections for c in CITE.findall(s["body"])})
        approvals = []
        for kind, table, column in (("chain", "causal_chains", "chain_uid"), ("hypothesis", "inv_hypotheses",
                                                                             "hypothesis_uid"),
                                    ("chain_step", "chain_steps", "step_uid"), ("chain_link", "chain_links", "link_uid"),
                                    ("pin", "pins", "pin_uid"), ("actor", "actors", "actor_uid")):
            for (uid,) in analysis.execute(f"SELECT {column} FROM {table} ORDER BY 1"):
                state = digest.state_of(evidence, analysis, kind, uid)
                if state is not None:
                    approvals.append({"kind": kind, "id": uid, **{k: state[k] for k in ("approval_uid", "decision",
                                                                                          "stale")}})
        out = {"v": 1, "template": {"id": template_id, "version": template(template_id).get("version"),
                                    "name": template(template_id)["name"]},
               "sections": body_sections, "locked": locked_section(evidence, analysis),
               "impact": impact.build(evidence, analysis)["items"], "citations": cites, "approvals": approvals,
               "generation": store_query.generation(evidence), "chain_head": seal.head(analysis),
               "renderer": RENDERER_VERSION}
        from casestrata.core import map as map_mod
        out["record"] = map_mod.record(evidence, analysis)   # what the seal fixes (Phase E, E10a)
    return _ints(out)


def _ints(value: Any) -> Any:
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, dict):
        return {k: _ints(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_ints(v) for v in value]
    if isinstance(value, set):
        return sorted(_ints(v) for v in value)
    return value


NEGATIVE = re.compile(r"(흔적|기록|증거|이벤트|로그)[^.\n]{0,12}(없|않)|발견되지 않|확인되지 않|존재하지 않|"
                      r"\bno (evidence|trace|sign)|\bnot (found|observed|present)\b", re.IGNORECASE)


def checklist(body: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What a person checks before sealing (9.4): sections that say "no trace" without naming the
    ``absent`` checks they rest on. The detection is by wording and is only an aid."""
    out = []
    for section in body["sections"]:
        text = section.get("body") or ""
        hits = [m.group(0) for m in NEGATIVE.finditer(text)]
        if hits and not section.get("negative_claims"):
            out.append({"section": section["id"], "title": section["title"], "phrases": hits[:5],
                        "code": "negative_claim_without_check"})
    return out


def snapshot_sha(body: Mapping[str, Any]) -> str:
    return seal.digest_of(body).hex()


def snapshots(analysis: Any) -> list[dict[str, Any]]:
    with reading(analysis):
        cur = analysis.execute("SELECT snapshot_id, template_id, sha256, renderer_version, generation, created_at "
                               "FROM report_snapshots ORDER BY snapshot_id")
        return [{"snapshot_id": r[0], "template_id": r[1], "sha256": bytes(r[2]).hex(), "renderer": r[3],
                 "generation": r[4], "created_at": r[5]} for r in cur.fetchall()]


def snapshot(analysis: Any, sha256: str) -> dict[str, Any]:
    """A sealed body, checked against its hash."""
    try:
        key = bytes.fromhex(sha256)
    except (TypeError, ValueError) as exc:
        raise _invalid("sha256은 16진수입니다") from exc
    row = analysis.execute("SELECT codec, body FROM report_snapshots WHERE sha256 = ?", (key,)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 스냅숏이 없습니다")
    data = bytes(row[1])
    if row[0] == 2:
        import zstandard
        data = zstandard.ZstdDecompressor().decompress(data)
    elif row[0] == 1:
        import zlib
        data = zlib.decompress(data)
    body = json.loads(data)
    if seal.digest_of(body) != key:
        raise CaseStrataError("E_SEAL_CHAIN", "스냅숏이 해시와 맞지 않습니다", {"sha256": sha256})
    return body


# --- rendering (from the body alone) ------------------------------------------------------------

def _us(value: Any) -> str:
    if not isinstance(value, int):
        return "-"
    return datetime.fromtimestamp(value / 1_000_000, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _title(body: Mapping[str, Any]) -> str:
    """The report's title as sealed (not the template file as it is now)."""
    return str(body["template"].get("name") or body["template"]["id"])


def render_markdown(body: Mapping[str, Any]) -> str:
    lines = [f"# {_title(body)}", "",
             f"- generation: {body['generation']}", f"- 승인 체인 머리: {body['chain_head']['seq']}:"
             f"{body['chain_head']['mac']}", f"- 렌더러: {body['renderer']}", ""]
    for section in body["sections"]:
        lines += [f"## {section['title']}", "", section["body"] or "(비어 있음)", ""]
    locked = body["locked"]
    lines += ["## 확인 불가 · 미처리 후보 (자동 고정)", ""]
    for gap in locked["log_gaps"]:
        lines.append(f"- 로그 공백 {gap['unit']} {gap['kind']} {_us(gap['start_us'])} ~ {_us(gap['end_us'])}")
    for gap in locked["written_gaps"]:
        lines.append(f"- 확인 불가({gap['reason']}): {gap['description']}")
    for check in locked["unverifiable_checks"]:
        lines.append(f"- 판정 불가 검사 {check['expectation']}: {check['description']}")
    for cand in locked["unhandled_candidates"]:
        lines.append(f"- 미처리 후보 {cand['candidate']} ({cand['kind']}): {cand['target']}")
    for src in locked.get("incomplete_sources", []):
        lines.append(f"- 미완 출처 {src['lineage']} ({src['state']})")
    if not any(locked.values()):
        lines.append("- 없음")
    lines += ["", "## 영향 범위", ""]
    for item in body["impact"]:
        lines.append(f"- [{item['grade']}] {item['kind']} {item['value']} ({', '.join(item['roles'])})")
    lines += ["", "## 인용", ""] + [f"- {c}" for c in body["citations"]]
    return "\n".join(lines) + "\n"


def render_html(body: Mapping[str, Any]) -> str:
    """Evidence strings are escaped text; the page has no script (10.8)."""
    esc = html.escape
    parts = ["<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\">",
             "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
             f"<title>{esc(_title(body))}</title>",
             "<style>body{font-family:Pretendard,'Malgun Gothic',system-ui,sans-serif;max-width:860px;margin:40px auto;"
             "padding:0 16px;color:#1c1d1f;line-height:1.65}h1{font-size:22px}h2{font-size:17px;margin-top:32px;"
             "border-bottom:1px solid #d9dbe0;padding-bottom:6px}pre{white-space:pre-wrap;font-family:inherit}"
             "table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #d9dbe0;padding:4px 6px;"
             "text-align:left;vertical-align:top}.meta{color:#5b5f66;font-size:13px}</style></head><body>",
             f"<h1>{esc(_title(body))}</h1>",
             f"<p class=\"meta\">generation {body['generation']} · 승인 체인 머리 {body['chain_head']['seq']}:"
             f"{esc(body['chain_head']['mac'])} · {esc(body['renderer'])}</p>"]
    for section in body["sections"]:
        parts.append(f"<h2>{esc(section['title'])}</h2><pre>{esc(section['body'] or '(비어 있음)')}</pre>")
    locked = body["locked"]
    parts.append("<h2>확인 불가 · 미처리 후보 (자동 고정)</h2><table><tr><th>구분</th><th>내용</th></tr>")
    rows = ([("로그 공백", f"{g['unit']} {g['kind']} {_us(g['start_us'])} ~ {_us(g['end_us'])}") for g in locked["log_gaps"]]
            + [(f"확인 불가({g['reason']})", g["description"]) for g in locked["written_gaps"]]
            + [("판정 불가 검사", f"{c['expectation']}: {c['description']}") for c in locked["unverifiable_checks"]]
            + [("미처리 후보", f"{c['candidate']} ({c['kind']}): {c['target']}") for c in locked["unhandled_candidates"]]
            + [("미완 출처", f"{c['lineage']} ({c['state']})") for c in locked.get("incomplete_sources", [])])
    parts += [f"<tr><td>{esc(a)}</td><td>{esc(str(b))}</td></tr>" for a, b in rows] or ["<tr><td colspan=2>없음</td></tr>"]
    parts.append("</table><h2>영향 범위</h2><table><tr><th>등급</th><th>종류</th><th>값</th><th>역할</th></tr>")
    parts += [f"<tr><td>{esc(i['grade'])}</td><td>{esc(i['kind'])}</td><td>{esc(i['value'])}</td>"
              f"<td>{esc(', '.join(i['roles']))}</td></tr>" for i in body["impact"]]
    parts.append("</table><h2>인용</h2><ul>" + "".join(f"<li>{esc(c)}</li>" for c in body["citations"]) + "</ul>")
    parts.append("</body></html>")
    return "".join(parts)
