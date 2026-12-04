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

from casestrata.core import coverage, digest, docx, ids, impact, reasoning, seal
from casestrata.core.connect import immediate, read_format, reading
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
        found = map_mod.build(evidence, analysis, compare=False)
        out["record"] = map_mod.record(evidence, analysis, found=found)   # what the seal fixes (Phase E, E10a)
        if keep is not None:
            keep["record"] = out["record"]
        # The kill chains by name with their techniques, and every step in time order for the timeline a
        # person has not written: in the body, not the record, so a seal made before them stays as it was.
        # what a person declared of the tenants (patch 9-3), read where nothing signs (rule 3 of the import
        # boundaries: enrichment.py signs, and what the MCP server reaches never does)
        from casestrata.core import ti_rows
        declared = ti_rows.declared_org_scope(analysis)
        tenant = tenant_of(out["impact"], evidence=evidence,
                           org_scope={"tenant_domains": (declared[0].get("tenant_domains") or {}) if declared else {}})
        out["kill_chains"], out["timeline"] = kill_chain_steps(evidence, analysis, found, tenant)
        for item in out["impact"]:
            shown = tenant_label(item["value"], tenant) if item["kind"] == "host" else item["value"]
            if shown != item["value"]:
                item["display"] = shown
        # a tenant among the hosts, named or not: the note on cloud addresses goes with the report (patch 6-1).
        # In the body, so that a snapshot sealed before reads as it did
        out["cloud_hosts"] = docx.cloud_impact(out["impact"])
        # what a machine found of the citations in the text: fixed with the report, for its reader
        out["citation_checks"] = check_citations(evidence, body_sections)
        # what the evidence has of each event cited, beside its key in every rendering (patch 9-3): a reader holds
        # the text against it. Only in a body that cites one: a snapshot sealed before has none and reads as it did
        events = [c for c in cites if c.startswith("ev:")]
        if events:
            rows = store_query.events_of(evidence, events)
            # the time with what it rests on (its kind, the zone's basis and how sure, its width, the wall clock
            # when no zone is known): a time assumed or a last-seen time is not fixed as the UTC time of the event
            out["cited_facts"] = {c: {k: rows[c].get(k) for k in CITED_FACT_KEYS}
                                  for c in events if c in rows}
        out["tool_runs"] = tool_runs(evidence)   # the external tools run on copies, and how each was kept apart
        # the TI answers a person took in (Sprint 2B): reference beside the evidence, in the body so that a
        # snapshot sealed before them reads as it did; a case with none has a body of the form it had before
        from casestrata.core import ti_rows       # reading only: enrichment.py signs (rule 3 of the import boundaries)
        looked, answers = ti_rows.report_table(analysis)
        if looked:
            out["ti_enrichment"] = looked
        if answers > len(looked):     # only when cut: a body of every answer has the form it had (patch 9-1)
            out["ti_enrichment_total"] = answers
        # what was found of samples by reading them (Sprint 3): an appendix only when there is one, so that a
        # snapshot sealed before reads as it did and a case with none has the body it had
        from casestrata.core import static_findings
        read_statically = static_findings.report_rows(analysis)
        if read_statically:
            out["static_findings"] = read_statically
        # the cover nobody wrote, filled from the case (Sprint 3); a cover a person or the AI wrote is theirs
        cover = cover_facts(evidence, analysis, body_sections, out["impact"])
        if cover is not None:
            out["cover"] = cover
    return _ints(out)


COVER = "cover"


def _utc(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    # the core writes these with their offset; a time without one is not guessed at (the timeliner alone does that)
    return moment.astimezone(timezone.utc) if moment.tzinfo else None


# a cover with the fields of a KISA notification (patch 9-1, form 2); one without ``form`` is older. Form 3 (patch
# 9-3): the custody says what the tool registered apart from what a person recorded of a taking or handing over
COVER_FORM = 3
CUSTODY_MAX = 20        # of the custody history, the entries a cover lists; ``custody_total`` counts them all


def cover_facts(evidence: Any, analysis: Any, body_sections: Sequence[Mapping[str, Any]],
                impact_items: Sequence[Mapping[str, Any]] = ()) -> dict[str, Any] | None:
    """What the cover can say of the case when nobody wrote it: the case's ID and folder, when it was last
    read or decided on (the last import finished or the last approval, UTC), and how many original streams
    were read. Only facts of the case's databases: the body stays the same for the same case, as a seal
    needs (no time of building goes in). The seal's number is not known yet: the rendering adds it.

    And of what a KISA notification asks (patch 9-1, ``form``): the hosts of the impact list (``affected_systems``)
    and the custody of the evidence as the case keeps it (``custody``): each evidence root taken in, with the
    approval that registered it, and each sample let out, with where it went. The organisation, the reporter, the
    contact, when the incident was noticed and its type are a person's to write: the cover leaves them to confirm."""
    written = next((s for s in body_sections if s["id"] == COVER), None)
    if written is None or str(written["body"] or "").strip():
        return None
    folder = next((Path(row[2]).parent.name for row in evidence.execute("PRAGMA database_list")
                   if row[1] == "main" and row[2]), None)
    times = [_utc(t) for (t,) in evidence.execute("SELECT max(finished_at) FROM imports") if t] + \
        [_utc(t) for (t,) in analysis.execute("SELECT max(approved_at) FROM approvals") if t]
    latest = max((t for t in times if t is not None), default=None)
    (originals,) = evidence.execute("SELECT count(*) FROM streams WHERE origin = 'original' "
                                    "AND state IN ('completed', 'partial')").fetchone()
    custody = [{"what": "evidence_root", "label": label, "at": at, "approval_uid": uid} for label, at, uid in
               evidence.execute("SELECT label, registered_at, approval_uid FROM evidence_roots ORDER BY root_id")]
    for value, at, uid in analysis.execute("SELECT value_json, created_at, approval_uid FROM case_memory "
                                           "WHERE entry_type = 'sample_export' ORDER BY memory_id"):
        sent = json.loads(value)
        custody.append({"what": "sample_export", "file": sent.get("file"), "destination": sent.get("destination"),
                        "at": at, "approval_uid": uid})
    # a copy let out before that could not be put back (patch 9-3): first, so that no limit of the list hides it.
    # One a record of custody has since put right is not unsettled; the record itself is among ``records``.
    open_keys = set(unresolved_reconciles(analysis))
    unsettled = []
    for key, value, at in analysis.execute("SELECT key_text, value_json, created_at FROM case_memory WHERE "
                                           "entry_type = 'sample_export_reconcile' ORDER BY memory_id"):
        if key not in open_keys:
            continue
        left = json.loads(value)
        unsettled.append({"what": "sample_export_reconcile", "stream": left.get("stream"),
                          "destination": left.get("destination"), "at": at,
                          "restore_failed": len(left.get("restore_failed") or ())})
    # who took or handed the evidence over, as a person recorded it (patch 9-3): before what the tool registered
    records = [{"what": CUSTODY, **{k: v for k, v in json.loads(value).items()}, "approval_uid": uid}
               for value, uid in analysis.execute("SELECT value_json, approval_uid FROM case_memory WHERE entry_type = ? "
                                                  "AND approval_uid IS NOT NULL ORDER BY memory_id", (CUSTODY,))]
    custody = unsettled + records + custody
    hosts = {str(item["value"]).lower() for item in impact_items if item.get("kind") == "host"}
    return {"case_id": read_format(evidence, "evidence")[1], "case_folder": folder,
            "analysis_utc": latest.strftime("%Y-%m-%d %H:%M:%S UTC") if latest else None,
            "original_streams": originals, "form": COVER_FORM, "affected_systems": len(hosts),
            "custody": custody[:CUSTODY_MAX], "custody_total": len(custody), "custody_records": len(records)}


def tool_runs(evidence) -> list[dict[str, Any]]:
    """The rows of ``external_tool_runs`` as a report gives them: the tool, what it said its version is, how
    it was kept apart (``args_json`` ``sandbox``; a row from before Sprint 2A ran as a process), the stream
    it read and the stream it wrote, by their keys."""
    out = []
    for tool, version, args, code, src, dst in evidence.execute(
            "SELECT r.tool, r.tool_version, r.args_json, r.exit_code, i.stream_uid, o.stream_uid "
            "FROM external_tool_runs r JOIN streams i ON i.stream_id = r.input_stream_id "
            "LEFT JOIN streams o ON o.stream_id = r.output_stream_id ORDER BY r.tool_run_id"):
        try:
            said = json.loads(args)
        except (TypeError, ValueError):
            said = None
        sandbox = said.get("sandbox") if isinstance(said, dict) else None
        out.append({"tool": tool, "version": version, "exit_code": code,
                    "sandbox": sandbox if sandbox in ("process_only", "container_ro_netnone") else "process_only",
                    "input": ids.format_cite("st", bytes(src)) if src is not None else None,
                    "output": ids.format_cite("st", bytes(dst)) if dst is not None else None})
    return out


GUID = docx.GUID


TENANT_ACCOUNTS_MIN = 2       # accounts of one domain it takes to name a tenant by a domain of its own


GUEST_TYPES = ("guest", "external")     # ``attrs.user_type`` of an account that is not the tenant's own member


def tenant_of(items: Sequence[Mapping[str, Any]], *, evidence: Any = None,
              org_scope: Mapping[str, Any] | None = None) -> str | None:
    """The domain written beside a tenant's GUID (a cloud case's host, which a reader does not know by sight), when
    one tenant's GUID is among the hosts of the impact list, and only on a ground that the domain is the tenant's:

    1. a person declared it (``org_scope.tenant_domains``, ``enrichment.load_org_scope``);
    2. every account of the list is of one ``*.onmicrosoft.com`` domain and one is a guest's UPN
       (``kim_partner.example#EXT#@contoso.onmicrosoft.com``), which the inviting tenant mints under its own domain;
    3. every account of the list is of one domain, and the case (``evidence``) says it is the tenant's: the host of
       the GUID has a full name under it (``hosts.fqdn``), or at least ``TENANT_ACCOUNTS_MIN`` accounts of it act in
       the tenant's events with no mark of a guest (``#EXT#``, a local part ``guest``, ``attrs.user_type`` Guest or
       External).

    Two accounts of one domain alone are no ground (patch 9-3): two guests of one partner (``a@partner.example``,
    ``b@partner.example``) named the victim's tenant by the partner's domain. Without the case, nothing but a
    declaration or a minted UPN names it. An attacker's own tenant (an outside ``*.onmicrosoft.com``) and two
    tenants leave the GUIDs as they are (patch 9). A snapshot sealed before keeps the name it has (``display``):
    this is asked when a report is made, never when one is drawn."""
    accounts = {str(i["value"]).lower() for i in items if i["kind"] == "account" and "@" in str(i["value"])}
    domains = {account.rsplit("@", 1)[1] for account in accounts}
    tenants = {str(i["value"]).lower() for i in items if i["kind"] == "host" and GUID.fullmatch(str(i["value"]))}
    if len(tenants) != 1:
        return None
    tenant = next(iter(tenants))
    declared = (org_scope or {}).get("tenant_domains") or {}
    if tenant.strip("{}") in declared:
        return str(declared[tenant.strip("{}")])
    if len(domains) != 1:
        return None
    domain = next(iter(domains))
    if domain.endswith(".onmicrosoft.com") and any("#ext#@" in account for account in accounts):
        return domain
    if evidence is None:
        return None
    return domain if _tenant_holds(evidence, tenant, domain) else None


def _tenant_holds(evidence: Any, tenant: str, domain: str) -> bool:
    """Whether the case says ``domain`` is the tenant's: the GUID's host has a full name under it, or members of it
    (accounts with no mark of a guest) act in the tenant's events, ``TENANT_ACCOUNTS_MIN`` of them at least."""
    row = evidence.execute("SELECT host_id, fqdn FROM hosts WHERE lower(name) = ?", (tenant,)).fetchone()
    if row is None:
        return False
    host_id, fqdn = row
    fqdn = str(fqdn or "").lower().rstrip(".")
    if fqdn and (fqdn == domain or fqdn.endswith("." + domain)):
        return True
    pattern = "%@" + domain.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    guests: set[str] = set()
    seen: set[str] = set()
    for actor, target, kind in evidence.execute(
            "SELECT actor_account, target_account, CASE WHEN json_valid(attrs) THEN "
            "lower(json_extract(attrs, '$.user_type')) END FROM events WHERE host_id = ? AND "
            "(actor_account LIKE ? ESCAPE '\\' OR target_account LIKE ? ESCAPE '\\') LIMIT 100000",
            (host_id, pattern, pattern)):
        for account in (actor, target):
            account = str(account or "").lower()
            if not account.endswith("@" + domain):
                continue
            seen.add(account)
            if kind in GUEST_TYPES:
                guests.add(account)
    members = {a for a in seen - guests if "#ext#" not in a and not a.startswith("guest@")}
    return len(members) >= TENANT_ACCOUNTS_MIN


def tenant_label(host: Any, tenant: str | None) -> Any:
    """``<GUID> (<domain>)`` for a host that is a tenant's GUID; any other host as it is."""
    if tenant and isinstance(host, str) and GUID.fullmatch(host):
        return f"{host} ({tenant})"
    return host


def kill_chain_steps(evidence: Any, analysis: Any, found: Mapping[str, Any], tenant: str | None = None
                     ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(the chains with their adopted steps, every step in time order). A step: its chain's name, its
    tactic and ATT&CK technique, its title, the time and host of the record it cites, its attackers, and
    whether a person adopted it (the board's rule, ``map.adopted_steps``). The seal's report had the
    steps of one attacker in one table whatever chain they were of, with no technique (2026-12-03)."""
    from casestrata.core import map as map_mod
    points = {p["id"]: p for p in found["points"]}
    taken = map_mod.adopted_steps(evidence, analysis)
    chains: dict[str, dict[str, Any]] = {}
    timeline: list[dict[str, Any]] = []
    for uid, cite, title, summary, stage, technique, chain_uid, name in analysis.execute(
            "SELECT s.step_uid, s.cite, s.title, s.summary, s.stage, s.technique, c.chain_uid, c.name "
            "FROM chain_steps s JOIN causal_chains c ON c.chain_id = s.chain_id "
            "ORDER BY c.chain_id, s.position, s.step_id"):
        point = points.get(cite) or {}
        time = point.get("time") or {}
        row = {"step": uid, "chain": chain_uid, "chain_name": name, "cite": cite, "title": title,
               "summary": summary, "stage": map_mod.stage_of(stage) or map_mod.stage_of(title),
               "technique": technique, "ts_us": time.get("ts_us"), "host": time.get("host"),
               "where": tenant_label(time.get("host"), tenant), "actors": sorted(point.get("actors") or []),
               "adopted": uid in taken}
        timeline.append(row)
        if row["adopted"]:
            chains.setdefault(chain_uid, {"chain": chain_uid, "name": name, "steps": []})["steps"].append(row)
    timeline.sort(key=lambda r: (r["ts_us"] is None, r["ts_us"] or 0, r["chain"], r["step"]))
    return list(chains.values()), timeline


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
# what a body fixes of each event cited (patch 9-3), its time with what the time rests on among it
CITED_FACT_KEYS = ("ts_us", "ts_naive_us", "ts_unc_us", "time_kind", "tz_basis", "tz_conf", "host", "channel",
                   "event_type", "event_code", "outcome")
# what a line says of how a thing ended: it succeeded, or it failed, was blocked or was denied. English words whole
# (not "unsuccessful", "failover", "blockchain"); a word said not to have happened ("성공하지 못했다", "차단되지
# 않고", "not denied", "never blocked", "성공한 것이 아니다") says neither
_SUCCESS = re.compile(r"성공|\b(?:succeed(?:ed|s)?|success(?:ful(?:ly)?)?)\b", re.IGNORECASE)
_FAILURE = re.compile(r"실패|차단|거부|\b(?:fail(?:ed|s|ure|ures)?|block(?:ed|s)?|den(?:y|ied|ies)|refus(?:e|ed|al))\b",
                      re.IGNORECASE)
_NOT_BEFORE = re.compile(r"(?:\bnot|\bnever|\bno|n't|\bwithout)\s+(?:\w+\s+)?$", re.IGNORECASE)
# a Korean word is said not to have happened by what follows it in its clause: "-지(는/도) 않/못" (성공하지는
# 않았다, 차단당하지 않았다, 성공적이지 않았다, 실패로 끝나지 않았다), "못" (성공은 못 했다), "없" (실패 없이),
# "아니" (성공한 것이 아니다, 차단이 아니라, 실패는 아님, 성공이 아닌: patch 9-2, a false polarity_mismatch before)
_NOT_AFTER = re.compile(r"(?:지\s*[는도]?|진)\s*(?:않|못)|(?:^|\s|[은는도])\s*못(?:\s|했|하)|(?:^|\s)안\s|없|아니|아님|아닌")
_CLAUSE = re.compile(r"[.,;:()\n]")
# a word's clause also ends at the first word that ends in a joining ending ("차단되어 / 로그인하지 못했다",
# "실패해서 / 못 들어갔다", "차단했으나 / 피해는 없었다", "실패 후 / 접속 못 함"): a negation past it is another verb's.
# Not before a helping verb, which carries the word's own negation on ("차단되어 있지 않았다", "실패해 본 적 없다")
_LINKED = re.compile(r"(?:어|아|여|해|돼|고)(?=\s)(?!\s+(?:있(?:지|진|었|던|는|다)|주(?:지|진|었)|줬|보(?:지|진|았)|봤"
                     r"|본\s*(?:적|일)|두(?:지|진|었)|뒀|놓(?:지|진|았|은)|버리[지진]|버렸|내[지진]|냈))"
                     r"|(?:서|으나|지만|는데|며|면|후|뒤|다)(?=\s)")
_NOT_REACH = 12          # characters of the clause after a word in which its negation is looked for


# a clause that does not say how a thing ended but asks or supposes it (patch 9-3): "성공 여부는 미확인이다",
# "실패했을 가능성", "차단 시", "if it failed". Its words say neither: a line that holds such a clause was taken
# for one that said it succeeded
# "의심" only as what the clause says ("성공이 의심된다"), not as a word of a name ("의심 계정이 로그온에 성공했다").
# "-는지", "-을지" ask whether ("성공했는지 확인되지 않았다", "실패했을지 모른다"): the negation after them is of the
# knowing, not of the word, which was read flipped (the re-review of patch 9-3, a false polarity_mismatch that blocked
# the seal). "-지 않", "-지 못" are another "지" and stay negations.
_UNCERTAIN = re.compile(r"여부|미확인|불명|불분명|불확실|확인\s*필요|알\s*수\s*없|모른|모름|추정|가능성|"
                        r"의심(?:된다|됨|되며|되나|스럽다)|[는을]지(?!\s*(?:[는도]\s*)?(?:않|못|말))|"
                        r"\b(?:whether|unknown|unconfirmed|unclear|possible|suspected|if)\b", re.IGNORECASE)
# a word that is the condition of its clause, "로그온 실패 시 계정이 잠긴다", "차단된 경우 잠긴다", "성공하면",
# "실패했으면": the marker after the word, in its clause. What comes after the marker is said ("접속 시 인증에
# 성공했다" says it succeeded), "14시", "당시" are no marker (the review of patch 9-3: "14시 05분 … 성공했다" said
# nothing), and "경우" counted ("성공한 경우가 세 번 있었다") is none either
_CONDITION_AFTER = re.compile(r"\s시(?=\s|$)|경우(?:에(?:는|도|만)?)?(?=\s|$)|(?:[하되이라]|[었았였했됐]으)면(?=\s|$)|"
                              r"다면(?=\s|$)")


def _negated(line: str, hit: re.Match[str]) -> bool:
    """Whether the word ``hit`` is said not to have happened, in its own clause."""
    after = _CLAUSE.split(line[hit.end():hit.end() + _NOT_REACH], 1)[0]
    linked = _LINKED.search(line, hit.end())           # the whole line, so the helping verb past the reach is seen
    after = after[:linked.end() - hit.end()] if linked and linked.end() - hit.end() < len(after) else after
    return bool(_NOT_BEFORE.search(line[max(0, hit.start() - 24):hit.start()]) or _NOT_AFTER.search(after))


def _clause_polarity(line: str) -> tuple[str, str] | None:
    """(what the line says of how a thing ended, the word it says it with): ``success`` or ``failure``, or None
    when it says neither or both (patch 9-3). Each word of either kind is one of three:

        uncertain  its clause asks or supposes (``_UNCERTAIN``): it says nothing
        flipped    it is said not to have happened: it says the other ("성공한 것은 아니다" says it failed,
                   "차단되지 않았다" says it went through). It was dropped, and a citation of a success
                   beside "it did not succeed" went unseen
        direct     otherwise: it says what it is

    A word said directly goes before one flipped: "실패가 아닌 차단이었다" says it was blocked (the "not A but B" of
    a correction), "차단되지 않고 접속에 성공했다" that it went through. A line that says both directly
    ("1차 실패 후 2차 성공") says neither."""
    direct: dict[str, str] = {}
    flipped: dict[str, str] = {}
    for pattern, kind, other in ((_SUCCESS, "success", "failure"), (_FAILURE, "failure", "success")):
        for hit in pattern.finditer(line):
            start = max((m.end() for m in _CLAUSE.finditer(line, 0, hit.start())), default=0)
            end = _CLAUSE.search(line, hit.end())
            if _UNCERTAIN.search(line[start:end.start() if end else len(line)]) or \
                    _CONDITION_AFTER.search(line[hit.end():end.start() if end else len(line)]):
                continue
            if _negated(line, hit):
                flipped.setdefault(other, hit.group(0))
            else:
                direct.setdefault(kind, hit.group(0))
    claims = direct or flipped
    return next(iter(claims.items())) if len(claims) == 1 else None
NOT_LISTED = "checks_not_listed"


def check_citations(evidence: Any, sections: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """What a machine can hold against the evidence of the citations written in the sections' text.

        cite_not_found   the key names no evidence that is there and visible
        host_mismatch    the line names machines of the case, and none is the cited event's
        ip_mismatch      the line gives addresses, the cited events have addresses, and none is the same
        time_mismatch    the line gives a time it says is UTC, and no cited event is within 90 seconds
                         of it (of the minute, when the time is written to the minute)
        polarity_mismatch  the line says it succeeded (or failed, was blocked or denied), and not the
                         other, and every cited event with an outcome ended the other way (patch 9-1)

    Each mismatch carries the cited events' ``event_type`` and ``outcome`` (``events``), so that a reader
    sees what the evidence says beside what was written.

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
                                "code": code, "written": written[:6], "evidence": has[:6],
                                "events": [{"cite": e["cite"], "event_type": e.get("event_type"),
                                            "outcome": e.get("outcome")} for e in found[:6]]})

                # what the line says happened, held against how the cited events ended (patch 9-1): only a line
                # that says one of the two, beside events that all ended the other way
                ended = {e.get("outcome") for e in found} & {"success", "failure"}
                claim = _clause_polarity(rest)
                if claim is not None and len(ended) == 1 and claim[0] not in ended:
                    said("polarity_mismatch", [claim[1]], sorted(ended))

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


# --- what a seal asks of a person (patch 9-3) ---------------------------------------------------------------------

MISMATCHES = ("polarity_mismatch", "host_mismatch", "ip_mismatch", "time_mismatch")
ACK_REASON_MIN, ACK_REASON_MAX = 4, 1000


def _line_number(value: Any) -> int | None:
    try:
        return int(value) if not isinstance(value, bool) else None
    except (TypeError, ValueError):
        return None


def apply_acks(body: dict[str, Any], ack_checks: Any) -> list[dict[str, Any]]:
    """The mismatches of the citations (``MISMATCHES``) a person has not let stand: each one names its section,
    line and kind, and a reason of ``ACK_REASON_MIN`` characters or more lets it stand. The ones let stand go into
    the body (``citation_acks``), so that the sealed report says them with their reasons; a mismatch past the ones
    listed (``checks_not_listed``) cannot be let stand one by one and is always among those returned."""
    wanted: dict[tuple[str, int | None, str], str] = {}
    if ack_checks is not None and (not isinstance(ack_checks, Sequence) or isinstance(ack_checks, (str, bytes))):
        raise _invalid("ack_checks는 {section, line, code, reason}의 목록입니다", field="ack_checks")
    for given in ack_checks or ():
        reason = given.get("reason") if isinstance(given, Mapping) else None
        if not isinstance(reason, str) or not ACK_REASON_MIN <= len(reason.strip()) <= ACK_REASON_MAX:
            raise _invalid(f"인용 불일치 확인 사유는 {ACK_REASON_MIN}~{ACK_REASON_MAX}자입니다", field="ack_checks")
        wanted[(str(given.get("section")), _line_number(given.get("line")), str(given.get("code")))] = reason.strip()
    acks, unacked = [], []
    for check in body.get("citation_checks") or ():
        if check.get("code") == NOT_LISTED:
            unacked.append({"section": None, "line": 0, "code": NOT_LISTED, "count": check.get("count")})
            continue
        if check.get("code") not in MISMATCHES:
            continue
        where = {"section": check.get("section"), "line": check.get("line"), "code": check["code"]}
        reason = wanted.get((str(check.get("section")), _line_number(check.get("line")), check["code"]))
        if reason is None:
            unacked.append({**where, "cites": check.get("cites"), "written": check.get("written"),
                            "evidence": check.get("evidence")})
        else:
            acks.append({**where, "reason": reason})
    if acks:
        body["citation_acks"] = acks
    return unacked


CUSTODY = "custody_record"                     # case_memory: a person's record of who took or handed what over
CUSTODY_ACTIONS = ("acquired", "handed_over")
RECONCILE = "sample_export_reconcile"          # case_memory: a copy let out before that was not put back
COVER_ASKED = ("기관명", "신고자", "연락처", "사고 인지 일시", "사고 유형")


def unresolved_reconciles(analysis: Any) -> list[str]:
    """The keys of the copies let out before that could not be put back (``sample_export.RECONCILE``) and that no
    record of custody names since (``custody_record`` whose ``target`` is that key): the hand-over folder and the
    ledger are still to be put right."""
    keys = [k for (k,) in analysis.execute("SELECT key_text FROM case_memory WHERE entry_type = ? ORDER BY memory_id",
                                          (RECONCILE,))]
    named = {json.loads(v).get("target") for (v,) in analysis.execute(
        "SELECT value_json FROM case_memory WHERE entry_type = ? AND approval_uid IS NOT NULL", (CUSTODY,))}
    return [k for k in keys if k not in named]


def submission_gaps(analysis: Any, body: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What keeps a report from being sealed for submission (``decide.seal_report(submission=True)``): a cover the
    case filled (the organisation, the reporter and the rest left to confirm) or a written one that still says
    ``(확인 필요)``; a section that says "no trace" without the checks it rests on (``checklist``); a copy let out
    before that is still to be put right (``unresolved_reconciles``)."""
    gaps: list[dict[str, Any]] = []
    if isinstance(body.get("cover"), Mapping):
        gaps.append({"what": "cover_auto", "fields": list(COVER_ASKED)})
    else:
        written = next((s for s in body["sections"] if s["id"] == COVER), None)
        if written is not None and docx.TO_CONFIRM in str(written.get("body") or ""):
            gaps.append({"what": "cover_to_confirm"})
    gaps += [{"what": item["code"], "section": item["section"]} for item in checklist(body)]
    gaps += [{"what": RECONCILE, "key": key} for key in unresolved_reconciles(analysis)]
    return gaps


def _text_of(value: Any, field: str, most: int, required: bool = True) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip() and not required):
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > most or \
            any(ord(c) < 0x20 and c not in "\n\t" for c in value):
        raise _invalid(f"{field}는 {most}자 이하의 텍스트입니다", field=field)
    return value.strip()


def custody_checked(entry: Any) -> dict[str, Any]:
    """A record of custody as it is kept: ``action`` (acquired, handed_over), ``target`` (a root's label or a
    sample's approval), ``at`` (a time with its zone, kept in UTC), ``handed_by``, ``received_by``, and
    ``receipt_ref`` and ``note`` when given."""
    if not isinstance(entry, Mapping) or set(entry) - {"action", "target", "at", "handed_by", "received_by",
                                                       "receipt_ref", "note"}:
        raise _invalid("인수인계 기록은 action, target, at, handed_by, received_by, receipt_ref, note입니다",
                       field="custody")
    if entry.get("action") not in CUSTODY_ACTIONS:
        raise _invalid("action은 acquired 또는 handed_over입니다", field="action")
    at = _text_of(entry.get("at"), "at", 40)
    try:
        moment = datetime.fromisoformat(str(at).replace("Z", "+00:00"))
    except ValueError:
        moment = None
    if moment is None or moment.tzinfo is None:
        raise _invalid("at은 시간대가 있는 ISO 8601 시각입니다(예: 2026-12-04T09:00:00+09:00)", field="at")
    out = {"action": entry["action"], "target": _text_of(entry.get("target"), "target", 300),
           "at": moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "handed_by": _text_of(entry.get("handed_by"), "handed_by", 200),
           "received_by": _text_of(entry.get("received_by"), "received_by", 200)}
    for name, most in (("receipt_ref", 200), ("note", 2000)):
        value = _text_of(entry.get(name), name, most, required=False)
        if value is not None:
            out[name] = value
    return out


def custody_proposal(entry: Any) -> tuple[str, dict[str, Any]]:
    """(target_id, proposal) a person signs to record one taking or handing over of the evidence."""
    checked = custody_checked(entry)
    return f"{CUSTODY}:{hashlib.sha256(seal.canonical(checked)).hexdigest()}", {"kind": CUSTODY, **checked}


# --- a receipt of a seal, kept outside the case (patch 9-3) -----------------------------------------------------

RECEIPT_V = 1
RECEIPT_FIELDS = ("v", "case_id", "template_id", "snapshot_sha256", "approval_uid", "chain_head", "sealed_at")


def _receipt_sha(fields: Mapping[str, Any]) -> str:
    return hashlib.sha256(seal.canonical({k: fields.get(k) for k in RECEIPT_FIELDS})).hexdigest()


def seal_receipt(evidence: Any, analysis: Any, snapshot_sha256: str | None = None) -> dict[str, Any]:
    """The receipt of a seal (the latest, or that of ``snapshot_sha256``): the case, the snapshot's hash, the
    approval that sealed it and where it stands in the chain (its ``seq`` and ``mac``), with the hash of all of
    these. Kept outside the case folder, it shows a case put back to before the seal (``check_receipt``)."""
    with reading(evidence), reading(analysis):
        asked = "AND json_extract(digest_input, '$.proposal.snapshot_sha256') = ? " if snapshot_sha256 else ""
        row = analysis.execute("SELECT approval_uid, seq, mac, approved_at, target_id, "
                               "json_extract(digest_input, '$.proposal.snapshot_sha256') FROM approvals "
                               f"WHERE target_kind = 'report' AND decision = 'seal' {asked}ORDER BY seq DESC LIMIT 1",
                               (snapshot_sha256,) if snapshot_sha256 else ()).fetchone()
        if row is None:
            raise CaseStrataError("E_NOT_FOUND", "그런 봉인이 없습니다")
        fields = {"v": RECEIPT_V, "case_id": read_format(evidence, "evidence")[1], "template_id": row[4],
                  "snapshot_sha256": row[5], "approval_uid": row[0],
                  "chain_head": {"seq": row[1], "mac": bytes(row[2]).hex()}, "sealed_at": row[3]}
    return {**fields, "receipt_sha256": _receipt_sha(fields)}


def check_receipt(evidence: Any, analysis: Any, receipt: Any) -> dict[str, Any]:
    """A receipt held against the case as it is now: the receipt is whole (``receipt_ok``), of this case
    (``case_ok``), its approval is in the chain where it says (``expected_head_found``: not, after the analysis
    database was put back to before the seal) and its snapshot is there and whole (``receipt_snapshot_ok``)."""
    if not isinstance(receipt, Mapping) or set(receipt) != {*RECEIPT_FIELDS, "receipt_sha256"} or \
            not isinstance(receipt.get("chain_head"), Mapping):
        return {"receipt_ok": False, "case_ok": False, "expected_head_found": False, "receipt_snapshot_ok": False,
                "intact": False, "reason": "not_a_receipt"}
    out: dict[str, Any] = {"receipt_ok": _receipt_sha(receipt) == receipt.get("receipt_sha256")}
    with reading(evidence), reading(analysis):
        out["case_ok"] = read_format(evidence, "evidence")[1] == receipt["case_id"]
        head = receipt["chain_head"]
        row = analysis.execute("SELECT approval_uid, mac, target_kind, decision, "
                               "json_extract(digest_input, '$.proposal.snapshot_sha256') FROM approvals WHERE seq = ?",
                               (head.get("seq") if isinstance(head.get("seq"), int) else -1,)).fetchone()
        out["expected_head_found"] = row is not None and bytes(row[1]).hex() == str(head.get("mac")).lower() and \
            row[0] == receipt["approval_uid"]
        try:
            snapshot(analysis, str(receipt["snapshot_sha256"]))
            out["receipt_snapshot_ok"] = bool(row) and tuple(row[2:]) == ("report", "seal", receipt["snapshot_sha256"])
        except CaseStrataError:
            out["receipt_snapshot_ok"] = False
    out["intact"] = all(out[k] for k in ("receipt_ok", "case_ok", "expected_head_found", "receipt_snapshot_ok"))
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


def render_markdown(body: Mapping[str, Any], seal: Mapping[str, Any] | None = None) -> str:
    """``seal``: the approval that sealed the body (``seq``), for a cover filled from the case."""
    lines = [f"# {_title(body)}", "",
             f"- generation: {body['generation']}", f"- 승인 체인 머리: {body['chain_head']['seq']}:"
             f"{body['chain_head']['mac']}", f"- 렌더러: {body['renderer']}", ""]
    for section in body["sections"]:
        if docx.drafts_cover(section, body):
            lines += [f"## {section['title']}", "", docx.COVER_NOTE, "", "| " + " | ".join(docx.COVER_HEAD) + " |",
                      "|---|---|"]
            lines += [f"| {_cell(a)} | {_cell(b)} |" for a, b in docx.cover_rows(body, seal)] + [""]
            continue
        drafted = docx.timeline_rows(body) if docx.drafts_timeline(section) else []
        if drafted:   # a timeline nobody wrote: the kill chain steps in time order, said to be a draft
            lines += [f"## {section['title']}", "", docx.TIMELINE_NOTE, "",
                      "| " + " | ".join(docx.TIMELINE_HEAD) + " |", "|---|---|---|---|---|"]
            lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in drafted] + [""]
            continue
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
        lines.append(f"- [{item['grade']}] {item['kind']} {docx.impact_value(item)} ({', '.join(item['roles'])})")
    if docx.cloud_impact(body["impact"], body):
        lines += ["", docx.CLOUD_IP_NOTE]
    lines += ["", "## 인용", ""] + [f"- {c}" for c in docx.cited_lines(body)]
    if body.get("citation_checks"):
        lines += ["", f"## {docx.CITATION_CHECKS}", ""]
        lines += [f"- {where} {code}: 본문 {written} / 증거 {has}"
                  for where, code, written, has in docx.citation_rows(body["citation_checks"])]
    if docx.ack_rows(body):
        lines += ["", f"## {docx.CITATION_ACKS}", ""]
        lines += [f"- {where} {code}: {reason}" for where, code, reason in docx.ack_rows(body)]
    ran = docx.tool_run_rows(body)
    if ran:
        lines += ["", f"## {docx.TOOL_RUNS}", "", docx.TOOL_RUNS_NOTE, "",
                  "| " + " | ".join(docx.TOOL_RUNS_HEAD) + " |", "|---|---|---|---|---|---:|"]
        lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in ran]
    looked = docx.ti_rows(body)
    if looked:
        lines += ["", f"## {docx.TI}", "", docx.TI_NOTE, "",
                  "| " + " | ".join(docx.TI_HEAD) + " |", "|---|---|---|---|---:|---|"]
        lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in looked]
        if docx.ti_cut(body):
            lines += ["", docx.ti_cut(body)]
    read_statically = docx.static_rows(body)
    if read_statically:
        lines += ["", f"## {docx.STATIC}", "", docx.STATIC_NOTE, "",
                  "| " + " | ".join(docx.STATIC_HEAD) + " |", "|---|---|---|---|---|---|---|---|"]
        lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in read_statically]
    return "\n".join(lines) + "\n"


def render_html(body: Mapping[str, Any], seal: Mapping[str, Any] | None = None) -> str:
    """Evidence strings are escaped text; the page has no script (10.8). ``seal`` as ``render_markdown``."""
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
        if docx.drafts_cover(section, body):
            parts.append(f"<h2>{esc(section['title'])}</h2><p class=\"meta\">{esc(docx.COVER_NOTE)}</p><table><tr>"
                         + "".join(f"<th>{esc(h)}</th>" for h in docx.COVER_HEAD) + "</tr>")
            parts += [f"<tr><td>{esc(a)}</td><td>{esc(b)}</td></tr>" for a, b in docx.cover_rows(body, seal)]
            parts.append("</table>")
            continue
        drafted = docx.timeline_rows(body) if docx.drafts_timeline(section) else []
        if drafted:
            parts.append(f"<h2>{esc(section['title'])}</h2><p class=\"meta\">{esc(docx.TIMELINE_NOTE)}</p><table><tr>"
                         + "".join(f"<th>{esc(h)}</th>" for h in docx.TIMELINE_HEAD) + "</tr>")
            parts += ["<tr>" + "".join(f"<td>{esc(str(c))}</td>" for c in row) + "</tr>" for row in drafted]
            parts.append("</table>")
            continue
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
    parts += [f"<tr><td>{esc(i['grade'])}</td><td>{esc(i['kind'])}</td><td>{esc(str(docx.impact_value(i)))}</td>"
              f"<td>{esc(', '.join(i['roles']))}</td></tr>" for i in docx.impact_listed(body["impact"])]
    parts.append("</table>")
    if docx.cloud_impact(body["impact"], body):
        parts.append(f"<p class=\"meta\">{esc(docx.CLOUD_IP_NOTE)}</p>")
    parts.append("<h2>인용</h2><ul>" + "".join(f"<li>{esc(c)}</li>" for c in docx.cited_lines(body)) + "</ul>")
    if body.get("citation_checks"):      # what a machine found of the citations, in every rendering alike
        parts.append(f"<h2>{esc(docx.CITATION_CHECKS)}</h2><table><tr><th>자리</th><th>종류</th><th>본문</th><th>증거</th></tr>")
        parts += [f"<tr><td>{esc(a)}</td><td>{esc(b)}</td><td>{esc(c)}</td><td>{esc(d)}</td></tr>"
                  for a, b, c, d in docx.citation_rows(body["citation_checks"])]
        parts.append("</table>")
    if docx.ack_rows(body):              # the mismatches a person let stand, and why
        parts.append(f"<h2>{esc(docx.CITATION_ACKS)}</h2><table><tr><th>자리</th><th>종류</th><th>확인 사유</th></tr>")
        parts += [f"<tr><td>{esc(a)}</td><td>{esc(b)}</td><td>{esc(c)}</td></tr>" for a, b, c in docx.ack_rows(body)]
        parts.append("</table>")
    ran = docx.tool_run_rows(body)
    if ran:
        parts.append(f"<h2>{esc(docx.TOOL_RUNS)}</h2><p class=\"meta\">{esc(docx.TOOL_RUNS_NOTE)}</p><table><tr>"
                     + "".join(f"<th>{esc(h)}</th>" for h in docx.TOOL_RUNS_HEAD) + "</tr>")
        parts += ["<tr>" + "".join(f"<td>{esc(c)}</td>" for c in row) + "</tr>" for row in ran]
        parts.append("</table>")
    looked = docx.ti_rows(body)
    if looked:          # the provider's words are text here: no link of theirs is followed from a report
        parts.append(f"<h2>{esc(docx.TI)}</h2><p class=\"meta\">{esc(docx.TI_NOTE)}</p><table><tr>"
                     + "".join(f"<th>{esc(h)}</th>" for h in docx.TI_HEAD) + "</tr>")
        parts += ["<tr>" + "".join(f"<td>{esc(c)}</td>" for c in row) + "</tr>" for row in looked]
        parts.append("</table>")
        if docx.ti_cut(body):
            parts.append(f"<p class=\"meta\">{esc(docx.ti_cut(body))}</p>")
    read_statically = docx.static_rows(body)
    if read_statically:     # an analyzer's and an AI's words: text, escaped
        parts.append(f"<h2>{esc(docx.STATIC)}</h2><p class=\"meta\">{esc(docx.STATIC_NOTE)}</p><table><tr>"
                     + "".join(f"<th>{esc(h)}</th>" for h in docx.STATIC_HEAD) + "</tr>")
        parts += ["<tr>" + "".join(f"<td>{esc(c)}</td>" for c in row) + "</tr>" for row in read_statically]
        parts.append("</table>")
    parts.append("</body></html>")
    return "".join(parts)
