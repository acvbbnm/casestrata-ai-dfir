"""The AI layer of the analysis accuracy bench (design spec 17.3). Reported, with no pass mark.

An AI works a case through MCP; this scores what it left in the analysis database against an answer
key. The model is not deterministic, so the same case is run N times (default 5) and each metric is
given as mean and variance, with the model (``agent_sessions.client``) and the tool-call count.

Answer key (JSON)::

    {"facts": [{"id": "f1", "host": "ws01", "entity": "kim", "action": "4624",
                "at_us": 1795251600000000, "tolerance_s": 120}]}

- key-fact recall: facts matched by an event the AI cited (on a hypothesis, an expectation or a
  chain step) whose host, entity (an account or process field) and action (event code or lane) agree,
  and whose time is within the tolerance;
- rejected citation attempts: ``cite`` / ``draft_step`` / ``draft_pin`` calls refused with E_CITE_NOT_FOUND,
  over all such calls (the server enforces that a citation exists, 17.3);
- citation fit: AI citations whose event matches some fact of the key, over all AI citations;
- unsupported claims: AI hypotheses with no ``supports`` citation (on it or its expectations), over all
  AI hypotheses. Whether a citation really supports its sentence is for a person to grade on a sample.
"""
from __future__ import annotations

import json
import statistics
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from casestrata.core import connect
from casestrata.core.store import query as store_query

CITING_TOOLS = ("cite", "draft_pin", "draft_step")
ENTITY_FIELDS = ("actor_account", "target_account", "process_name", "parent_name", "src_ip", "dst_ip", "file_hash")


@dataclass(frozen=True)
class RunScore:
    case: str
    model: str
    tool_calls: int
    key_fact_recall: float | None
    rejected_citation_rate: float | None
    citation_fit: float | None
    unsupported_claim_rate: float | None
    facts_found: tuple[str, ...]


def _ratio(part: int, whole: int) -> float | None:
    return None if whole == 0 else part / whole


def _matches(row: Mapping[str, Any], fact: Mapping[str, Any]) -> bool:
    if fact.get("host") and str(row.get("host", "")).lower() != str(fact["host"]).lower():
        return False
    entity = str(fact.get("entity", "")).lower()
    if entity and not any(entity == str(row.get(f, "")).lower() for f in ENTITY_FIELDS):
        return False
    action = str(fact.get("action", "")).lower()
    if action and action not in (str(row.get("event_code", "")).lower(), str(row.get("lane", "")).lower()):
        return False
    at = fact.get("at_us")
    if at is not None:
        if row.get("ts_us") is None:
            return False
        if abs(row["ts_us"] - int(at)) > int(fact.get("tolerance_s", 60)) * 1_000_000:
            return False
    return True


def score_run(case_dir: str | Path, key: Mapping[str, Any]) -> RunScore:
    facts = list(key.get("facts", ()))
    with closing(connect.open_evidence(case_dir, "viewer")) as ev, \
            closing(connect.open_analysis(case_dir, "engine")) as an:
        model = ", ".join(sorted({c for (c,) in an.execute("SELECT client FROM agent_sessions")})) or "unknown"
        calls = an.execute("SELECT tool_name, error_code FROM tool_runs WHERE actor = 'ai'").fetchall()
        cites = [c for (c,) in an.execute("SELECT cite FROM inv_citations WHERE origin = 'ai'")]
        cites += [c for (c,) in an.execute("SELECT cite FROM chain_steps WHERE origin = 'ai'")]
        hyps = an.execute("SELECT hypothesis_id, hypothesis_uid FROM inv_hypotheses WHERE origin = 'ai'").fetchall()
        supported = 0
        for hid, uid in hyps:
            exps = [e for (e,) in an.execute("SELECT expectation_uid FROM inv_expectations WHERE hypothesis_id = ?", (hid,))]
            targets = [("hypothesis", uid)] + [("expectation", e) for e in exps]
            if any(an.execute("SELECT 1 FROM inv_citations WHERE target_kind = ? AND target_id = ? AND "
                              "stance = 'supports'", t).fetchone() for t in targets):
                supported += 1
        rows = {}
        for cite in set(cites):
            if cite.startswith("ev:"):
                row = store_query.get_event(ev, cite)
                if row is not None:
                    rows[cite] = row
    found = sorted({f.get("id", str(i)) for i, f in enumerate(facts) if any(_matches(r, f) for r in rows.values())})
    fitting = sum(1 for c in cites if c in rows and any(_matches(rows[c], f) for f in facts))
    citing = [c for c in calls if c[0] in CITING_TOOLS]
    rejected = sum(1 for c in citing if c[1] == "E_CITE_NOT_FOUND")
    return RunScore(str(case_dir), model, len(calls), _ratio(len(found), len(facts)), _ratio(rejected, len(citing)),
                    _ratio(fitting, len(cites)), _ratio(len(hyps) - supported, len(hyps)), tuple(found))


def summarize(runs: Sequence[RunScore]) -> dict[str, Any]:
    """Mean and variance of each metric over the runs (no pass mark: tracked release to release)."""
    out: dict[str, Any] = {"runs": [asdict(r) for r in runs], "n": len(runs),
                           "models": sorted({r.model for r in runs}),
                           "tool_calls_mean": statistics.fmean([r.tool_calls for r in runs]) if runs else None}
    for name in ("key_fact_recall", "rejected_citation_rate", "citation_fit", "unsupported_claim_rate"):
        values = [getattr(r, name) for r in runs if getattr(r, name) is not None]
        out[name] = {"mean": statistics.fmean(values) if values else None,
                     "variance": statistics.pvariance(values) if len(values) > 1 else 0.0 if values else None,
                     "measured_runs": len(values)}
    return out


def load_key(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
