"""What to look at, by the kind of evidence a case holds (Sprint 2B Pillar 3): four packs in the shape of Google's
DFIQ (Scenario > Facet > Question > Approach), one per domain: windows, linux, cloud, network.

A pack says which entries of the artifact table (core/normalize/artifacts.yaml) make it a case's (``applies``): a
pack is given only when the case holds a stream of one of them. A facet names the entries it relies on and, when an
adapter of core/ingest/tools.py answers it, the adapter (``tools``). ``facets`` gives the facets of the domains the
case has, each with what the case has of it (``coverage_hint``):

    interpreted   an entry it relies on was read into records that can be cited
    A_local_cli   an adapter can be run here to read what it needs (a collection request of class A names it)
    partial       an entry is there but was not read into such records (not interpreted, lost, unsupported)
    missing       none of the entries it relies on is in the case

The packs are questions for the AI to work through beside what a person said the case is about (the second track):
nothing here decides anything or reads anything but what the scope and the collection requests already say.
"""
from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).parent
DOMAINS = ("windows", "linux", "cloud", "network")
INTERPRETED = "interpreted"
LOCAL = "A_local_cli"
PARTIAL = "partial"
MISSING = "missing"


class DfiqError(ValueError):
    def __init__(self, file: str, problem: str):
        super().__init__(f"{file}: {problem}")
        self.file, self.problem = file, problem


@dataclass(frozen=True)
class Question:
    id: str
    text: str
    approaches: tuple[str, ...]


@dataclass(frozen=True)
class Facet:
    domain: str
    scenario: str
    id: str
    title: str
    artifacts: tuple[str, ...]
    tools: tuple[str, ...]
    questions: tuple[Question, ...]


@dataclass(frozen=True)
class Pack:
    domain: str
    title: str
    applies: tuple[str, ...]
    facets: tuple[Facet, ...]


def _texts(file: str, where: str, value: Any, *, empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or (not value and not empty) or \
            not all(isinstance(v, str) and v.strip() for v in value):
        raise DfiqError(file, f"{where} is a list of text")
    return tuple(value)


def _text(file: str, where: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DfiqError(file, f"{where} is text")
    return value


def _pack(domain: str, data: Any, known: frozenset[str], adapters: frozenset[str]) -> Pack:
    file = f"{domain}.yaml"
    if not isinstance(data, dict) or data.get("schema") != 1 or data.get("domain") != domain:
        raise DfiqError(file, f"schema: 1 and domain: {domain}")
    applies = _texts(file, "applies", data.get("applies"))
    facets: list[Facet] = []
    seen: set[str] = set()
    scenarios = data.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        raise DfiqError(file, "scenarios is a list")
    for scenario in scenarios:
        if not isinstance(scenario, dict):
            raise DfiqError(file, "a scenario is a mapping")
        title = _text(file, "scenario title", scenario.get("title"))
        for facet in scenario.get("facets") or ():
            if not isinstance(facet, dict):
                raise DfiqError(file, "a facet is a mapping")
            fid = _text(file, "facet id", facet.get("id"))
            artifacts = _texts(file, f"{fid} artifacts", facet.get("artifacts"))
            tools = _texts(file, f"{fid} tools", facet.get("tools", []), empty=True)
            questions = []
            for question in facet.get("questions") or ():
                qid = _text(file, "question id", question.get("id") if isinstance(question, dict) else None)
                questions.append(Question(qid, _text(file, f"{qid} text", question.get("text")),
                                          _texts(file, f"{qid} approaches", question.get("approaches"))))
                seen_id = qid
                if seen_id in seen:
                    raise DfiqError(file, f"{seen_id} is named twice")
                seen.add(seen_id)
            if fid in seen or not questions:
                raise DfiqError(file, f"{fid}: a facet of its own name with questions")
            seen.add(fid)
            facets.append(Facet(domain, title, fid, _text(file, f"{fid} title", facet.get("title")), artifacts, tools,
                                tuple(questions)))
    unknown = sorted({a for a in applies if a not in known} |
                     {a for facet in facets for a in facet.artifacts if a not in known})
    if unknown:
        raise DfiqError(file, f"no such entries of the artifact table: {unknown}")
    strange = sorted({t for facet in facets for t in facet.tools if t not in adapters})
    if strange:
        raise DfiqError(file, f"no such adapters: {strange}")
    return Pack(domain, _text(file, "title", data.get("title")), applies, tuple(facets))


@lru_cache(maxsize=1)
def packs() -> tuple[Pack, ...]:
    from casestrata.core.ingest.tools import ADAPTERS
    from casestrata.core.normalize import artifacts
    known = frozenset(entry.id for entry in artifacts.table().entries)
    out = []
    for domain in DOMAINS:
        with (HERE / f"{domain}.yaml").open(encoding="utf-8") as handle:
            out.append(_pack(domain, yaml.safe_load(handle), known, frozenset(ADAPTERS)))
    return tuple(out)


def _seen(held: Any) -> dict[str, set[str]]:
    """Of each entry of the artifact table: the statuses its items have on the hosts of the case where it has files."""
    out: dict[str, set[str]] = {}
    for host in held.hosts:
        for item in host.items:
            if item.streams:
                out.setdefault(item.id, set()).add(item.status)
    return out


def _by_host(held: Any) -> dict[str, dict[str, set[str]]]:
    """``_seen`` of each host by itself: of each entry, the statuses its items have on that host."""
    out: dict[str, dict[str, set[str]]] = {}
    for host in held.hosts:
        for item in host.items:
            if item.streams:
                out.setdefault(host.host, {}).setdefault(item.id, set()).add(item.status)
    return out


def hint(facet: Facet, seen: Mapping[str, set[str]], local: Sequence[Any],
         hosts: Mapping[str, Mapping[str, set[str]]] | None = None, case_hosts: int | None = None) -> dict[str, Any]:
    """What the case has of a facet: ``coverage_hint`` with the entries behind it and the adapters that can be run.

    ``hosts``: the hosts of the facet's domain, each with what it has (``_by_host``). The facet is ``interpreted``
    only when every one of them has it read: one host of fifty read was ``interpreted`` and hid the other forty-nine
    (patch 9-3), and is ``partial`` now. ``interpreted_hosts`` of ``pack_hosts`` (``total_hosts``, its old name, kept)
    say how many; ``case_hosts``: every host the case has, given when known, which may be more than the domain's."""
    present = {aid: sorted(seen[aid]) for aid in facet.artifacts if aid in seen}
    lines = [r for r in local if r.artifact in facet.artifacts or set(r.suggested_tools) & set(facet.tools)]
    tools = sorted({t for r in lines for t in r.suggested_tools})
    targets = sorted({cite for r in lines for cite in r.target_streams})
    if lines and (facet.tools and set(tools) & set(facet.tools) or
                  not any(INTERPRETED in statuses for statuses in present.values())):
        value = LOCAL
    elif any(INTERPRETED in statuses for statuses in present.values()):
        value = INTERPRETED
    elif present:
        value = PARTIAL
    else:
        value = MISSING
    out = {"coverage_hint": value, "artifacts_seen": present,
           "artifacts_missing": [aid for aid in facet.artifacts if aid not in seen],
           "local_tools": tools, "target_streams": targets[:20]}
    if hosts is not None:
        out["interpreted_hosts"] = sum(1 for has in hosts.values()
                                       if any(INTERPRETED in has.get(aid, ()) for aid in facet.artifacts))
        out["total_hosts"] = out["pack_hosts"] = len(hosts)
        if value == INTERPRETED and out["interpreted_hosts"] < len(hosts):
            out["coverage_hint"] = PARTIAL
    if case_hosts is not None:
        out["case_hosts"] = case_hosts
    return out


def facets(evidence: sqlite3.Connection, analysis: sqlite3.Connection | None = None, *,
           domain: str | None = None) -> dict[str, Any]:
    """The facets of the domains the case has (optionally of one of them), each with its ``coverage_hint``."""
    from casestrata.core import expect
    from casestrata.core import scope as scope_mod
    from casestrata.core.connect import reading
    if domain is not None and domain not in DOMAINS:
        from casestrata.core.errors import CaseStrataError
        raise CaseStrataError("E_INVALID_PARAMS", f"domain은 {list(DOMAINS)} 가운데 하나입니다", {"argument": "domain"})
    with reading(evidence):
        held = scope_mod.measure(evidence)
        # host 0 is the row of what no host was found for, not a host of the case
        case_hosts = evidence.execute("SELECT count(*) FROM hosts WHERE host_id <> 0").fetchone()[0]
    seen, by_host = _seen(held), _by_host(held)
    local = [r for r in expect.collection_requests(evidence, analysis).items if r.resolution_class == expect.LOCAL_CLI]
    applied, skipped, out = [], [], []
    for pack in packs():
        if not any(aid in seen for aid in pack.applies):
            skipped.append(pack.domain)
            continue
        applied.append(pack.domain)
        if domain is not None and pack.domain != domain:
            continue
        # the hosts of the domain: those that hold any of what makes a case one of it
        hosts = {name: has for name, has in by_host.items() if any(aid in has for aid in pack.applies)}
        for facet in pack.facets:
            out.append({"domain": pack.domain, "scenario": facet.scenario, "facet": facet.id, "title": facet.title,
                        **hint(facet, seen, local, hosts, case_hosts),
                        "questions": [{"id": q.id, "text": q.text, "approaches": list(q.approaches)}
                                      for q in facet.questions]})
    return {"domains": applied, "not_in_case": skipped, "facets": out,
            "note": "제보 단서와 따로, 적재된 증거 종류의 점검 축이다. coverage_hint가 A_local_cli면 target_streams로 "
                    "propose_tool_run을, missing이면 추측하지 말고 mark_gap과 collection_requests로 남긴다. "
                    "interpreted는 pack_hosts 모두에서 해석됐을 때만이고, 일부만이면 partial이다. pack_hosts는 해당 팩 "
                    "증거가 적재된 호스트 수이며 조직 전체 자산대장 수와 다를 수 있다(case_hosts는 사건의 호스트 전체)"}
