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
- The screen and the AI get the locked section counted and its first rows (``locked_summary``, patch
  4): the candidates and the files not read whole are counted by the store, by kind and by reason, and
  ``LISTED`` of each kind read. It equals ``locked_brief`` of the section ``build`` computes, which
  reads every row: that one is for the body that is sealed.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from functools import cache
from pathlib import Path
from typing import Any

from casestrata.core import coverage, digest, docx, impact, reasoning, seal
from casestrata.core.connect import immediate, reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query

TEMPLATES = Path(__file__).resolve().parent / "report_templates"
LOCKED = "auto_gaps_candidates"
RENDERER_VERSION = "casestrata-report/1"
BODY_MAX = 200_000
# A key where it stands in a text, whatever is written against it: "ev:<key>에서" is the key and a
# particle. (``\b`` takes a Korean letter for part of the word, and such a key was not seen: one that
# names no evidence went into a report unchecked.) Only ASCII letters, digits and "_" make it another word.
CITE = re.compile(r"(?<![0-9A-Za-z_])(?:ev|fs|usn):[0-9a-f]{32}(?![0-9A-Za-z_])")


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
        written, unverifiable = _written(analysis)
        handled = {uid for (uid,) in analysis.execute(
            f"SELECT candidate_uid FROM candidate_reviews WHERE approval_uid NOT IN ({reasoning.REVOKED})")}
        open_candidates = [{"candidate": c.candidate_uid, "kind": c.kind, "target": c.target}
                           for c in store_query.candidates_of(evidence).items if c.candidate_uid not in handled]
        incomplete = list(store_query.incomplete_streams(evidence).items)
    return {"log_gaps": log_gaps, "written_gaps": written, "unverifiable_checks": unverifiable,
            "unhandled_candidates": open_candidates, "incomplete_sources": incomplete}


def locked_brief(locked: Mapping[str, Any]) -> dict[str, Any]:
    """The locked section as a screen and an AI read it: of each part how many there are (``totals``),
    how many of each kind (``by``), and ``listed`` of them picked across the kinds. The whole is what
    a seal fixes and what the ledger lists (``docx.locked_ledger``); a real case had 11,226 candidates
    here, and a screen that made a row for each did not open."""
    out: dict[str, Any] = {"totals": {}, "by": {}, "listed": docx.LISTED}
    for key, _, of in docx.LOCKED_PARTS:
        rows = locked.get(key) or []
        out[key] = docx.picked(rows, of)
        out["totals"][key] = len(rows)
        out["by"][key] = [[kind, n] for kind, n in docx.counted(rows, of)]
    return out


def _written(analysis: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The gaps written down and the checks that could not be made: the two parts of the locked section
    that are of the analysis (what people and the AI wrote)."""
    written = [dict(zip(("hypothesis", "description", "reason", "origin"), r)) for r in analysis.execute(
        "SELECT h.hypothesis_uid, g.description, g.reason, g.origin FROM inv_gaps g LEFT JOIN inv_hypotheses h "
        "ON h.hypothesis_id = g.hypothesis_id ORDER BY g.gap_id")]
    unverifiable = [{"expectation": r[0], "description": r[1], "reasons": json.loads(r[2])} for r in analysis.execute(
        "SELECT x.expectation_uid, x.description, r.reasons_json FROM inv_expectations x JOIN inv_expectation_runs r "
        "ON r.run_id = (SELECT max(run_id) FROM inv_expectation_runs WHERE expectation_id = x.expectation_id) "
        "WHERE r.result = 'unverifiable' ORDER BY x.expectation_id")]
    return written, unverifiable


def locked_summary(evidence: Any, analysis: Any) -> dict[str, Any]:
    """What ``locked_brief(locked_section(...))`` gives, without making the section: the candidates nobody
    handled and the sources not read to the end are counted by the database, and of each the rows listed
    are the first of each kind (``store_query.candidates_counted``, ``incomplete_counted``). The screen of
    the report and the AI ask for this at every look; a seal and the ledger make the whole.

    The gaps of the logs are listed as the section lists them (``coverage.gaps``: the jumps of a unit as
    twenty stretches at most), since how many they are is a count of those stretches."""
    with reading(evidence), reading(analysis):
        log_gaps = [{"unit": f"{g.host}/{g.artifact}/{g.channel}/{g.scope}", "kind": g.kind, "start_us": g.start_us,
                     "end_us": g.end_us, "evidence": g.evidence} for g in coverage.gaps(evidence)]
        written, unverifiable = _written(analysis)
        out = locked_brief({"log_gaps": log_gaps, "written_gaps": written, "unverifiable_checks": unverifiable})
        handled = [uid for (uid,) in analysis.execute(
            f"SELECT DISTINCT candidate_uid FROM candidate_reviews WHERE approval_uid NOT IN ({reasoning.REVOKED})")]
        counted = {"unhandled_candidates": store_query.candidates_counted(evidence, skip=handled, listed=docx.LISTED),
                   "incomplete_sources": store_query.incomplete_counted(evidence, docx.source_kind,
                                                                        listed=docx.LISTED)}
    for key, found in counted.items():
        out[key] = list(found["listed"])
        out["totals"][key] = found["total"]
        out["by"][key] = [[kind, n] for kind, n in found["by"]]
    return out


def build(evidence: Any, analysis: Any, template_id: str = "kisa", *, keep: dict[str, Any] | None = None
          ) -> dict[str, Any]:
    """The whole report as one canonical body (what a seal stores). ``keep``: given a dict, the
    investigation record as it was made for the body is left in it (``record``), for the digest of the
    seal that is made in the same state of the case (``digest.digest_input(record=...)``)."""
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
        # Every kind of judgment a report rests on. An absence a person accepted (an expectation) and an
        # IOC a person adopted (an annotation) are among them: left out, a report was sealed on a stale
        # "not there" and stayed valid when the judgment under it went stale.
        for kind, table, column in (("chain", "causal_chains", "chain_uid"), ("hypothesis", "inv_hypotheses",
                                                                             "hypothesis_uid"),
                                    ("expectation", "inv_expectations", "expectation_uid"),
                                    ("chain_step", "chain_steps", "step_uid"), ("chain_link", "chain_links", "link_uid"),
                                    ("pin", "pins", "pin_uid"), ("annotation", "annotations", "annotation_uid"),
                                    ("actor", "actors", "actor_uid")):
            uids = [uid for (uid,) in analysis.execute(f"SELECT {column} FROM {table} ORDER BY 1")]
            states = digest.states_of(evidence, analysis, [(kind, uid) for uid in uids])   # read together
            for uid in uids:
                state = states[(kind, uid)]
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
        if keep is not None:
            keep["record"] = out["record"]
        # what a machine found of the citations in the text: fixed with the report, for its reader
        out["citation_checks"] = check_citations(evidence, body_sections)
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


# --- the citations in the text, checked by machine --------------------------------------------------------

# Korean particles follow a value without a blank ("srv02에", "UTC에"): what ends a value is told in
# ASCII, since a Hangul letter is a word character to ``\w`` and ``\b``.
_WORD = "A-Za-z0-9_"
_IPV4 = re.compile(rf"(?<![{_WORD}.])(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?![{_WORD}]|\.\d)")
# a time the text says is UTC: only such a one can be held against the event's. A time written
# without its zone may be the analyst's local time, and one written "UTC+9" is said to be another
# zone's: both are left alone. "(UTC)" in brackets is UTC.
_UTC_TIME = re.compile(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*\(?\s*"
                       rf"(?:Z(?![{_WORD}])|UTC(?![{_WORD}]|\s*[+\-\u2212]\s*\d)|\+00:?00(?!\d))")
TIME_SLACK_US = 90 * 1_000_000        # how far from the time written an event may be and still be the one meant
MINUTE_US = 60 * 1_000_000            # a time written to the minute is any time in that minute
CHECKS_MAX = 500                      # the mismatches listed; a key that is not there is always listed
NOT_LISTED = "checks_not_listed"


def check_citations(evidence: Any, sections: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """What a machine can hold against the evidence of the citations written in the sections' text.

        cite_not_found   the key names no evidence that is there and visible
        host_mismatch    the line names machines of the case, and none is the cited event's
        ip_mismatch      the line gives addresses, the cited events have addresses, and none is the same
        time_mismatch    the line gives a time it says is UTC, and no cited event is within 90 seconds
                         of it (of the minute, when the time is written to the minute)

    A line is held against all the events it cites together: one that names two machines and cites
    an event of each is in order. What the text says in other words (an account, what happened) is
    not checked: this finds a citation put beside the wrong fact, not a wrong reading of the right
    one. Each entry names the section, the line and what was written and what the evidence has.

    Every key that is not there is listed, however many: a report is not sealed with one. Of the
    mismatches the first ``CHECKS_MAX`` are listed, and a last entry (``checks_not_listed``) counts
    the rest."""
    out: list[dict[str, Any]] = []
    listed = unlisted = 0
    with reading(evidence):
        # the pattern of each machine's name, made once (it was made for every line that cites)
        hosts = [(h, re.compile(rf"(?<![{_WORD}.-]){re.escape(h)}(?![{_WORD}-])", re.IGNORECASE))
                 for h in sorted(store_query.hosts_info(evidence), key=len, reverse=True)]
        # every key the text cites, looked up together: a key was two statements wherever it stood
        keys = list(dict.fromkeys(cite for section in sections
                                  for cite in CITE.findall(str(section.get("body") or ""))))
        there = store_query.cited_of(evidence, keys)
        rows = store_query.events_of(evidence, (key for key in keys if key in there and key.startswith("ev:")))
        events: dict[str, Any] = {key: (rows.get(key, {}) if key in there else None) for key in keys}
        for section in sections:
            for number, line in enumerate(str(section.get("body") or "").splitlines(), 1):
                cites = list(dict.fromkeys(CITE.findall(line)))
                if not cites:
                    continue
                found = []
                for cite in cites:
                    if events[cite] is None:
                        out.append({"section": section.get("id"), "line": number, "cite": cite, "code": "cite_not_found"})
                    elif events[cite]:
                        found.append(events[cite])
                if not found:
                    continue
                rest = CITE.sub(" ", line)

                def said(code: str, written: list[str], has: list[str]) -> None:
                    nonlocal listed, unlisted
                    if listed >= CHECKS_MAX:
                        unlisted += 1
                        return
                    listed += 1
                    out.append({"section": section.get("id"), "line": number, "cites": [e["cite"] for e in found],
                                "code": code, "written": written[:6], "evidence": has[:6]})

                named = [h for h, pattern in hosts if pattern.search(rest)]
                of_events = sorted({e["host"].lower() for e in found if e.get("host")})
                if named and of_events and not {h.lower() for h in named} & set(of_events):
                    said("host_mismatch", named, of_events)
                written = sorted(set(_IPV4.findall(rest)))
                has = sorted({str(e[k]) for e in found for k in ("src_ip", "dst_ip") if e.get(k)})
                if written and has and not set(written) & set(has):
                    said("ip_mismatch", written, has)
                times = []
                for hit in _UTC_TIME.finditer(rest):
                    try:
                        year, month, day, hour, minute, second = (int(part or 0) for part in hit.groups())
                        at = int(datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).timestamp())
                    except ValueError:
                        continue
                    # written to the minute: any time in it; written to the second: that second
                    times.append((at * 1_000_000, (MINUTE_US if hit.group(6) is None else 1_000_000) - 1))
                stamps = [e["ts_us"] for e in found if e.get("ts_us") is not None]
                if times and stamps and not any(-TIME_SLACK_US <= stamp - t <= TIME_SLACK_US + width
                                                for t, width in times for stamp in stamps):
                    said("time_mismatch", [_us(t) for t, _ in times], [_us(s) for s in stamps])
    if unlisted:
        out.append({"section": None, "line": 0, "code": NOT_LISTED, "count": unlisted})
    return out


def checks_of(evidence: Any, analysis: Any, template_id: str = "kisa") -> list[dict[str, Any]]:
    """The checks of the report as it stands: of the body each section would go into a seal with."""
    return check_citations(evidence, [{"id": s["id"], "body": s["active"]["body"]}
                                      for s in sections(analysis, template_id) if s["active"] and not s["locked"]])


def missing_citations(checks: Sequence[Mapping[str, Any]]) -> list[str]:
    return sorted({c["cite"] for c in checks if c["code"] == "cite_not_found"})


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
    import zlib

    import zstandard

    data = bytes(row[1])
    try:
        if row[0] == 2:
            data = zstandard.ZstdDecompressor().decompress(data)
        elif row[0] == 1:
            data = zlib.decompress(data)
        body = json.loads(data)
    except (zstandard.ZstdError, zlib.error, ValueError) as exc:   # a stored body that was written over
        raise CaseStrataError("E_SEAL_CHAIN", "스냅숏을 풀 수 없습니다", {"sha256": sha256}) from exc
    # A seal stores the canonical bytes of its body, and the hash is of those bytes: the bytes that were
    # stored are held to it as they are. (The body was made canonical again to be hashed, at every look
    # at a report of megabytes.) Only a body stored in another form is made canonical to be checked.
    if hashlib.sha256(data).digest() != key and seal.digest_of(body) != key:
        raise CaseStrataError("E_SEAL_CHAIN", "스냅숏이 해시와 맞지 않습니다", {"sha256": sha256})
    return body


# --- rendering (from the body alone) ------------------------------------------------------------

def _us(value: Any) -> str:
    return docx.utc_text(value, " UTC", missing="-")


def _title(body: Mapping[str, Any]) -> str:
    """The report's title as sealed (not the template file as it is now)."""
    return str(body["template"].get("name") or body["template"]["id"])


def _cell(text: Any) -> str:
    """Text in a cell of a Markdown table: a bar or a line break in it would end the cell."""
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(body: Mapping[str, Any]) -> str:
    lines = [f"# {_title(body)}", "",
             f"- generation: {body['generation']}", f"- 승인 체인 머리: {body['chain_head']['seq']}:"
             f"{body['chain_head']['mac']}", f"- 렌더러: {body['renderer']}", ""]
    for section in body["sections"]:
        lines += [f"## {section['title']}", "", section["body"] or "(비어 있음)", ""]
    locked = body["locked"]
    lines += ["## 확인 불가 · 미처리 후보 (자동 고정)", ""]
    listed = docx.locked_rows(locked, _us)
    if listed:
        # the counts of each kind, then twenty of a long part: the whole is the ledger (docx.locked_ledger)
        lines += [docx.locked_note(locked), "", "| 구분 | 유형·사유 | 건수 |", "|---|---|---:|"]
        lines += [f"| {part} | {_cell(kind)} | {n:,} |" for part, kind, n in docx.locked_counts(locked)]
        lines += [""] + [f"- {part} {what}" for part, what in listed]
    else:
        lines.append("- 없음")
    lines += ["", "## 영향 범위", ""]
    if docx.impact_note(body["impact"]):     # a long list: the counts, then those listed (docx.impact_listed)
        lines += [docx.impact_note(body["impact"]), "", "| 등급 | 종류 | 건수 |", "|---|---|---:|"]
        lines += [f"| {grade} | {_cell(kind)} | {n:,} |" for grade, kind, n in docx.impact_counts(body["impact"])] + [""]
    for item in docx.impact_listed(body["impact"]):
        lines.append(f"- [{item['grade']}] {item['kind']} {item['value']} ({', '.join(item['roles'])})")
    lines += ["", "## 인용", ""] + [f"- {c}" for c in body["citations"]]
    if body.get("citation_checks"):
        lines += ["", f"## {docx.CITATION_CHECKS}", ""]
        lines += [f"- {where} {code}: 본문 {written} / 증거 {has}"
                  for where, code, written, has in docx.citation_rows(body["citation_checks"])]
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
    parts.append("<h2>확인 불가 · 미처리 후보 (자동 고정)</h2>")
    rows = docx.locked_rows(locked, _us)
    if rows:   # the counts of each kind, then twenty of a long part; the link is this snapshot's ledger
        parts.append(f"<p class=\"meta\">{esc(docx.locked_note(locked))} "
                     f"<a href=\"?format={docx.LEDGER}.csv\">원장 CSV 내려받기</a></p>"
                     "<table><tr><th>구분</th><th>유형·사유</th><th>건수</th></tr>")
        parts += [f"<tr><td>{esc(a)}</td><td>{esc(b)}</td><td>{n:,}</td></tr>" for a, b, n in docx.locked_counts(locked)]
        parts.append("</table>")
    parts.append("<table><tr><th>구분</th><th>내용</th></tr>")
    parts += [f"<tr><td>{esc(a)}</td><td>{esc(str(b))}</td></tr>" for a, b in rows] or ["<tr><td colspan=2>없음</td></tr>"]
    parts.append("</table><h2>영향 범위</h2>")
    if docx.impact_note(body["impact"]):     # a long list: the counts, then those listed; the link is this snapshot's CSV
        parts.append(f"<p class=\"meta\">{esc(docx.impact_note(body['impact']))} "
                     f"<a href=\"?format={docx.IMPACT}.csv\">영향 범위 CSV 내려받기</a></p>"
                     "<table><tr><th>등급</th><th>종류</th><th>건수</th></tr>")
        parts += [f"<tr><td>{esc(a)}</td><td>{esc(b)}</td><td>{n:,}</td></tr>" for a, b, n in docx.impact_counts(body["impact"])]
        parts.append("</table>")
    parts.append("<table><tr><th>등급</th><th>종류</th><th>값</th><th>역할</th></tr>")
    parts += [f"<tr><td>{esc(i['grade'])}</td><td>{esc(i['kind'])}</td><td>{esc(i['value'])}</td>"
              f"<td>{esc(', '.join(i['roles']))}</td></tr>" for i in docx.impact_listed(body["impact"])]
    parts.append("</table><h2>인용</h2><ul>" + "".join(f"<li>{esc(c)}</li>" for c in body["citations"]) + "</ul>")
    if body.get("citation_checks"):      # what a machine found of the citations, in every rendering alike
        parts.append(f"<h2>{esc(docx.CITATION_CHECKS)}</h2><table><tr><th>자리</th><th>종류</th><th>본문</th><th>증거</th></tr>")
        parts += [f"<tr><td>{esc(a)}</td><td>{esc(b)}</td><td>{esc(c)}</td><td>{esc(d)}</td></tr>"
                  for a, b, c, d in docx.citation_rows(body["citation_checks"])]
        parts.append("</table>")
    parts.append("</body></html>")
    return "".join(parts)
