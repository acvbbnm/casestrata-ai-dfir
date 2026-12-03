"""The analyses over the evidence, on the query layer.

Every analysis takes an evidence connection, reads it only through ``core.store.query`` (never SQL
of its own, never the raw store: architecture 2.2, rule 1) and returns an ``AnalysisResult``: what it
found, how much of the evidence it looked at (``scan``), whether that evidence was read whole
(``completeness``), and what it cannot vouch for (``notes``). An analysis lists connections and
candidates; it never decides that two records are one act, and nothing here is a human judgment.

Each is the Evidence Atlas module of the same name written again on the query layer.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from casestrata.core.query import AnalysisResult, ScanReport
from casestrata.core.store.query import Scanned

_ARN = re.compile(r"^arn:aws[\w-]*:(?:iam|sts)::\d{12}:(?:user|assumed-role|role|federated-user)/(.+)$", re.I)
_EMPTY = {"", "-", "n/a", "na", "none", "null", "(unknown)", "unknown"}


def account_form(value: Any) -> tuple[str, str]:
    """(full form, bare name) of an account, lower case: ``CORP\\alice`` -> (corp\\alice, alice),
    ``alice@corp.com`` -> (alice@corp.com, alice), an IAM ARN -> (the ARN, the last name)."""
    text = str(value or "").strip()
    if text.lower() in _EMPTY:
        return "", ""
    full = text.lower()
    match = _ARN.match(text)
    if match:
        return full, match[1].split("/")[-1].lower()
    if "\\" in text:
        return full, text.rsplit("\\", 1)[1].lower()
    if "@" in text:
        return full, text.split("@", 1)[0].lower()
    return full, full


def host_form(value: Any) -> str:
    """The short name of a host, lower case (``WS01.corp.local`` -> ``ws01``). An address stays whole.
    A machine account's name is its machine's (``WS01$`` -> ``ws01``)."""
    text = str(value or "").strip().lower()
    if not text or text in _EMPTY:
        return ""
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        return text.split(".", 1)[0].rstrip("$")


def ip_of(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(value or "").strip().strip("[]"))
    except ValueError:
        return None


def is_private(value: Any) -> bool:
    ip = ip_of(value)
    return bool(ip and (ip.is_private or ip.is_link_local) and not ip.is_loopback)


def is_public(value: Any) -> bool:
    ip = ip_of(value)
    return bool(ip and ip.is_global)


def is_remote(value: Any) -> bool:
    """An address another machine could have used: not empty, not loopback, not unspecified."""
    ip = ip_of(value)
    return bool(ip and not ip.is_loopback and not ip.is_unspecified)


def stop_of(stops: Iterable[str]) -> str:
    """Why several scans stopped, in one word: the time budget when any of them ran out of time (asked
    again, it may get further; a row budget stops at the same row every time), else the first reason."""
    stops = list(stops)
    return "time_budget" if "time_budget" in stops else stops[0] if stops else "end"


def merged(scans: Sequence[Scanned]) -> tuple[ScanReport, str, tuple[Any, ...], int]:
    """One report for several scans: complete only when all were; the worst completeness."""
    considered = sum(s.scan.rows_considered for s in scans)
    total = sum(s.scan.rows_total for s in scans)
    complete = all(s.scan.complete for s in scans)
    stopped = stop_of(s.scan.stopped_by for s in scans if not s.scan.complete)
    order = {"incomplete": 0, "unknown": 1, "complete": 2}
    worst = min((s.completeness for s in scans), key=lambda c: order.get(c, 1), default="unknown")
    units: dict[tuple, Any] = {}
    for s in scans:
        for unit in s.coverage:
            units[(unit.host, unit.artifact, unit.channel, unit.scope)] = unit
    generation = max((s.generation for s in scans), default=0)
    return ScanReport(considered, total, complete, False, stopped), worst, tuple(units.values()), generation


def result(items: Iterable[Any], scans: Sequence[Scanned], params: str,
           notes: Iterable[Mapping[str, Any]] = (), *, stopped: str | None = None) -> AnalysisResult:
    """``stopped``: why the analysis itself stopped before it had looked at all its scans read (its time
    was up while it put the rows together). The result is then not complete, whatever the scans say."""
    report, completeness, coverage, generation = merged(scans)
    if stopped and report.complete:
        report = ScanReport(report.rows_considered, report.rows_total, False, report.sampled, stopped)
    notes = list(notes)
    if not report.complete:
        notes.append({"code": "scan_incomplete", "stopped_by": report.stopped_by,
                      "rows_considered": report.rows_considered, "rows_total": report.rows_total})
    return AnalysisResult(tuple(items), report, completeness, coverage, generation, params, tuple(notes))
