"""The TI answers a person took in, as the case keeps them (``case_memory``, ``entry_type='ti_enrichment'``).

Reading only. Taking an answer in, and the request that went out, are in ``enrichment.py``, which signs; the report
reads here so that what the MCP server reaches (``report``) never reaches a signature (rule 3 of
``tests/test_import_boundaries.py``).
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from casestrata.core.connect import reading

ENTRY = "ti_enrichment"          # case_memory: one row of an answer
ORG_SCOPE, OWNED_ASSETS = "org_scope", "owned_assets"     # case_memory: what the organisation owns (patch 9-3)


def declared_org_scope(analysis: sqlite3.Connection | None) -> tuple[dict[str, Any], str, str] | None:
    """(the declaration as it was signed, its approval, when) of what a person last declared the organisation owns,
    or None. ``enrichment.load_org_scope`` checks it; the report reads the tenants' domains of it from here."""
    if analysis is None:
        return None
    with reading(analysis):
        # each declaration is a line of its own (``owned_assets:<approval>``): the last signed is in force
        row = analysis.execute("SELECT value_json, approval_uid, created_at FROM case_memory WHERE entry_type = ? "
                               "AND approval_uid IS NOT NULL ORDER BY memory_id DESC LIMIT 1", (ORG_SCOPE,)).fetchone()
    return None if row is None else (json.loads(row[0]), row[1], row[2])
VERDICTS = ("malicious", "suspicious", "harmless", "undetected", "unknown")
REPORT_ROWS = 100


def results(analysis: sqlite3.Connection) -> list[dict[str, Any]]:
    """The answers taken in, each with the approval it came in under: the malicious and suspicious first."""
    order = {v: i for i, v in enumerate(VERDICTS)}
    with reading(analysis):
        rows = [{**json.loads(v), "approval_uid": a} for v, a in analysis.execute(
            "SELECT value_json, approval_uid FROM case_memory WHERE entry_type = ? AND approval_uid IS NOT NULL "
            "ORDER BY memory_id", (ENTRY,))]
    return sorted(rows, key=lambda r: (order.get(r.get("verdict"), len(order)), r["kind"], r["value"], r["provider"]))


def report_rows(analysis: sqlite3.Connection) -> list[dict[str, Any]]:
    """What a report gives of them (``report.build``): the first ``REPORT_ROWS``, without the free text."""
    return report_table(analysis)[0]


def report_table(analysis: sqlite3.Connection) -> tuple[list[dict[str, Any]], int]:
    """``report_rows`` and how many answers there are in all: a table cut at ``REPORT_ROWS`` says so (patch 9-1)."""
    every = results(analysis)
    return [{k: r.get(k) for k in ("kind", "value", "provider", "verdict", "score", "queried_at")}
            for r in every[:REPORT_ROWS]], len(every)
