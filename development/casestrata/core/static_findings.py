"""What an AI or a person found by looking at a sample statically (Sprint 3, Pillar 2): a row of the analysis
database's ``static_findings``, anchored to the file it is about by its SHA-256.

    record(...)   one finding: the file (a stream of the ledger by its key, or a SHA-256 the ledger or the
                  case's files know), the analyzer (``ANALYZERS``), a summary, and what it names: C2
                  indicators, ATT&CK techniques, functions, and the evidence it rests on (cites that exist)
    listing(...)  the findings, oldest first (the screen)
    report_rows   the first of them, cut to a table (the report's appendix ``static_findings``)

The evidence database is not written. A finding is a reading of a sample, not evidence: it is shown as the
analyzer's and the origin's (``ai`` or ``human``), and what it names is held to sizes here.
"""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from casestrata.core import ids
from casestrata.core.connect import immediate
from casestrata.core.errors import CaseStrataError

ANALYZERS = ("static_triage", "capa", "ida_pro", "yara")
SEVERITIES = ("info", "low", "medium", "high", "critical")
SUMMARY_MAX = 2000
ITEM_MAX = 300              # characters of one indicator, technique or function
ITEMS_MAX = 100             # of each list
CITES_MAX = 20
SHA256 = re.compile(r"[0-9a-f]{64}")
TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _items(value: Any, field: str, pattern: re.Pattern[str] | None = None) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str) or not isinstance(value, Iterable):
        raise _invalid(f"{field}는 문자열 목록입니다", field=field)
    out = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > ITEM_MAX or "\x00" in item:
            raise _invalid(f"{field}의 항목은 {ITEM_MAX}자 이하의 문자열입니다", field=field)
        if pattern is not None and not pattern.fullmatch(item.strip()):
            raise _invalid(f"{field}의 항목은 ATT&CK 기법 ID(T1059, T1059.001)입니다", field=field)
        if item.strip() not in out:
            out.append(item.strip())
    if len(out) > ITEMS_MAX:
        raise _invalid(f"{field}는 {ITEMS_MAX}개까지입니다", field=field)
    return out


def _target(evidence: sqlite3.Connection, stream_uid: Any, sha256: Any) -> tuple[str, str | None, str | None]:
    """(sha256, name, lineage) of the file a finding is about. A stream by its key gives all three; a SHA-256
    alone must be one the case knows (a stream's, or a file hash among its events)."""
    if stream_uid is None and sha256 is None:
        raise _invalid("대상은 stream_uid(st:...)나 sha256으로 지정합니다", field="stream_uid")
    if sha256 is not None and (not isinstance(sha256, str) or not SHA256.fullmatch(sha256.strip().lower())):
        raise _invalid("sha256은 64자리 16진수입니다", field="sha256")
    wanted = sha256.strip().lower() if isinstance(sha256, str) else None
    if stream_uid is not None:
        try:
            cite = ids.parse_cite(stream_uid) if isinstance(stream_uid, str) else None
        except CaseStrataError:
            cite = None
        if cite is None or cite.kind != "st":
            raise _invalid("stream_uid는 st: 인용 키입니다", field="stream_uid")
        row = evidence.execute("SELECT sha256, lineage FROM streams WHERE stream_uid = ?", (cite.uid,)).fetchone()
        if row is None or row[0] is None:
            raise CaseStrataError("E_NOT_FOUND", "그런 스트림이 없습니다", {"stream_uid": stream_uid[:80]})
        found = bytes(row[0]).hex()
        if wanted is not None and wanted != found:
            raise _invalid("sha256이 그 스트림의 해시와 다릅니다", field="sha256")
        lineage = row[1]
        return found, unquote(lineage.rsplit("!", 1)[-1].rsplit("/", 1)[-1]), lineage
    assert wanted is not None
    row = evidence.execute("SELECT lineage FROM streams WHERE sha256 = ? ORDER BY stream_id LIMIT 1",
                           (bytes.fromhex(wanted),)).fetchone()
    if row is not None:
        return wanted, unquote(row[0].rsplit("!", 1)[-1].rsplit("/", 1)[-1]), row[0]
    known = evidence.execute("SELECT 1 FROM events WHERE file_hash IN (?, ?) LIMIT 1",
                             (wanted, wanted.upper())).fetchone()
    if known is None:
        raise CaseStrataError("E_NOT_FOUND", "사건이 모르는 해시입니다(원장이나 이벤트의 파일 해시에 없다)",
                              {"sha256": wanted, "reason": "not_in_case"})
    return wanted, None, None


def record(evidence: sqlite3.Connection, analysis: sqlite3.Connection, *, analyzer: Any, summary: Any,
           stream_uid: Any = None, sha256: Any = None, c2_indicators: Any = None, techniques: Any = None,
           functions: Any = None, cites: Any = None, severity: Any = None, origin: str = "ai",
           session_id: str | None = None) -> str:
    """One finding about a sample. The cites must exist now (``E_CITE_NOT_FOUND``)."""
    from casestrata.core.store import query as store_query
    if analyzer not in ANALYZERS:
        raise _invalid(f"analyzer는 {list(ANALYZERS)} 가운데 하나입니다", field="analyzer")
    if not isinstance(summary, str) or not summary.strip() or len(summary) > SUMMARY_MAX:
        raise _invalid(f"summary는 1~{SUMMARY_MAX}자 텍스트입니다", field="summary")
    if severity is not None and severity not in SEVERITIES:
        raise _invalid(f"severity는 {list(SEVERITIES)} 가운데 하나입니다", field="severity")
    if origin not in ("ai", "human"):
        raise _invalid("origin은 ai나 human입니다", field="origin")
    indicators = _items(c2_indicators, "c2_indicators")
    found_techniques = _items(techniques, "techniques", TECHNIQUE)
    found_functions = _items(functions, "functions")
    keys = _items(cites, "cites")
    if len(keys) > CITES_MAX:
        raise _invalid(f"cites는 {CITES_MAX}개까지입니다", field="cites")
    checked = [store_query.cited(evidence, key).cite for key in keys]
    target_sha, name, lineage = _target(evidence, stream_uid, sha256)
    uid = f"sf_{secrets.token_hex(8)}"
    details = {"techniques": found_techniques, "functions": found_functions, "cites": checked,
               "stream_uid": stream_uid if isinstance(stream_uid, str) else None, "session_id": session_id}
    with immediate(analysis):
        analysis.execute("INSERT INTO static_findings (finding_uid, source_tool, target_name, target_path, target_sha256, "
                         "finding_type, severity, summary, iocs_json, details_json, origin, created_at) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (uid, analyzer, name, lineage, target_sha, "static_analysis", severity, summary.strip(),
                          json.dumps(indicators, ensure_ascii=False),
                          json.dumps(details, ensure_ascii=False, sort_keys=True), origin, _now()))
    return uid


REPORT_ROWS = 100           # findings a report gives
REPORT_SUMMARY = 500        # characters of a summary a report gives
REPORT_ITEMS = 10           # indicators and techniques of one finding a report gives


def report_rows(analysis: sqlite3.Connection) -> list[dict[str, Any]]:
    """What a report gives of the findings (``report.build``): the first ``REPORT_ROWS``, each cut to what a
    table holds. The functions and the cites stay on the screen."""
    return [{"analyzer": f["analyzer"], "target_name": f["target_name"], "sha256": f["sha256"],
             "severity": f["severity"], "summary": f["summary"][:REPORT_SUMMARY],
             "c2_indicators": f["c2_indicators"][:REPORT_ITEMS], "techniques": f["techniques"][:REPORT_ITEMS],
             "origin": f["origin"]} for f in listing(analysis)[:REPORT_ROWS]]


def listing(analysis: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every finding, oldest first, its lists read back."""
    out = []
    for row in analysis.execute("SELECT finding_uid, source_tool, target_name, target_path, target_sha256, finding_type, "
                                "severity, summary, iocs_json, details_json, origin, created_at FROM static_findings "
                                "ORDER BY finding_id"):
        details = json.loads(row[9]) if row[9] else {}
        out.append({"finding_uid": row[0], "analyzer": row[1], "target_name": row[2], "target_path": row[3],
                    "sha256": row[4], "finding_type": row[5], "severity": row[6], "summary": row[7],
                    "c2_indicators": json.loads(row[8]) if row[8] else [],
                    "techniques": details.get("techniques", []), "functions": details.get("functions", []),
                    "cites": details.get("cites", []), "origin": row[10], "created_at": row[11]})
    return out
