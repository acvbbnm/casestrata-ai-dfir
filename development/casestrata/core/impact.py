"""The impact list for containment (design spec 10.9).

The hosts, accounts, IP addresses and file hashes that appear in the evidence of the investigation
board, for the person who isolates and blocks. No new table: it is computed from the causal chain
steps and the pins and from the normalized columns of the evidence they cite.

- ``confirmed``: from a target a person adopted or accepted whose approval is not stale (the step,
  or its chain; the pin). ``suspected``: from AI drafts, targets not adopted or stale, and remaining
  candidates. A value on both sides is ``confirmed``.
- Each item carries its kind, value, role (the column it came from), grade, citations, first and
  last observed time with the worst ``tz_conf``, the chains and pins it came from, and whether its
  evidence is derived sources only.
- The file header says what the list means and carries ``generation``, the approval chain head and
  ``sealed: false``. What to isolate or block is for the person who receives it.
- CSV cells that begin with ``=``, ``+``, ``-``, ``@``, a tab or a carriage return get a leading
  apostrophe (formula injection: account names and command lines are strings an attacker chose).
- The evidence the board cites is read a batch at a time (``store_query.events_of``, ``files_of``)
  and the judgments of its targets in one reading (``digest.states_of``), not a statement for each
  citation (patch 4). The screen and the AI get the list a page at a time with what it holds counted
  (``listing``: ``LIMIT_DEFAULT`` items, each with its first ``REFS_LISTED`` citations and how many it
  has); the file a person takes out (CSV, JSON) and the report hold the whole list.
"""
from __future__ import annotations

import csv
import io
import json
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from casestrata.core import digest, seal
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query

MEANING = ("이 목록은 사람이 채택한 근거와 아직 채택하지 않은 초안·후보에 등장한 대상이다. "
           "무엇을 격리하거나 차단할지는 받는 사람이 정한다.")
EVENT_ROLES = (("host", "host"), ("actor_account", "account"), ("target_account", "account"), ("src_ip", "ip"),
               ("dst_ip", "ip"), ("file_hash", "file_hash"))
TZ_ORDER = ("exact", "derived", "assumed", "ambiguous")
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
CSV_FIELDS = ("grade", "kind", "value", "roles", "first_us", "last_us", "tz_conf", "derived_only", "cites", "sources")
LIMIT_DEFAULT = 200     # the items of a page a screen or an AI is given
LIMIT_MAX = 1000
REFS_LISTED = 20        # the citations and the sources of an item in such a page


def _sources(evidence: sqlite3.Connection, analysis: sqlite3.Connection) -> list[tuple[str, str, bool]]:
    """(cite, source label, confirmed) for every board item and candidate that names evidence. The
    judgments of the chains, steps and pins are read together (``digest.states_of``)."""
    chains = analysis.execute("SELECT chain_id, chain_uid FROM causal_chains ORDER BY chain_id").fetchall()
    uid_of = dict(chains)
    steps = analysis.execute("SELECT chain_id, step_uid, cite FROM chain_steps ORDER BY chain_id, position, "
                             "step_id").fetchall()
    pins = analysis.execute("SELECT pin_uid, cite FROM pins ORDER BY pin_id").fetchall()
    states = digest.states_of(evidence, analysis, [*(("chain", uid) for _, uid in chains),
                                                   *(("chain_step", uid) for _, uid, _ in steps),
                                                   *(("pin", uid) for uid, _ in pins)])

    def ok(kind: str, uid: str) -> bool:
        found = states.get((kind, uid))
        return found is not None and found["decision"] in ("adopt", "accept") and not found["stale"]

    out: list[tuple[str, str, bool]] = []
    for chain_id, step_uid, cite in steps:
        chain_uid = uid_of[chain_id]
        out.append((cite, f"chain:{chain_uid}/{step_uid}", ok("chain", chain_uid) or ok("chain_step", step_uid)))
    out += [(cite, f"pin:{pin_uid}", ok("pin", pin_uid)) for pin_uid, cite in pins]
    for candidate_uid, target in evidence.execute("SELECT candidate_uid, target FROM candidates WHERE active = 1 "
                                                   "ORDER BY candidate_id"):
        if isinstance(target, str) and target.split(":", 1)[0] in ("ev", "fs"):
            out.append((target, f"candidate:{candidate_uid}", False))
    return out


def _values(events: Mapping[str, Any], files: Mapping[str, Any],
            cite: str) -> tuple[list[tuple[str, str, str]], dict[str, Any] | None]:
    """(kind, value, role) found in the cited evidence, and the row's time and origin. ``events`` and
    ``files``: the rows of every citation of the list, read before (``store_query.events_of``)."""
    if not isinstance(cite, str):
        return [], None
    if cite.startswith("ev:"):
        row = events.get(cite)
        if row is None:
            return [], None
        found = [(kind, str(row[column]), column) for column, kind in EVENT_ROLES if row.get(column) not in (None, "")]
        return found, {"ts_us": row.get("ts_us"), "tz_conf": row.get("tz_conf"), "origin": row.get("origin")}
    if cite.startswith("fs:"):
        row = files.get(cite)
        if row is None:
            return [], None
        found = [("host", row["host"], "host")] if row.get("host") else []
        found.append(("file_path", row.get("path") or row["name"], "path"))
        conf = "exact" if row.get("origin") == "original" else "assumed"   # a tool's export says the time (5.10)
        return found, {"ts_us": row.get("si_created_us"), "tz_conf": conf, "origin": row.get("origin")}
    return [], None


def build(evidence: sqlite3.Connection, analysis: sqlite3.Connection) -> dict[str, Any]:
    """The whole list. The evidence its sources cite is read ``store_query.KEYS_AT_ONCE`` citations a
    statement: ten thousand candidates were ten thousand lookups, each with the rules that fired on it."""
    with reading(evidence), reading(analysis):
        sources = _sources(evidence, analysis)
        events = store_query.events_of(evidence, (cite for cite, _, _ in sources))
        files = store_query.files_of(evidence, (cite for cite, _, _ in sources))
        items: dict[tuple[str, str], dict[str, Any]] = {}
        for cite, label, ok in sources:
            found, meta = _values(events, files, cite)
            for kind, value, role in found:
                item = items.setdefault((kind, value), {
                    "kind": kind, "value": value, "roles": set(), "grade": "suspected", "cites": set(),
                    "sources": set(), "first_us": None, "last_us": None, "tz_conf": "exact", "origins": set()})
                item["roles"].add(role)
                item["cites"].add(cite)
                item["sources"].add(label)
                if ok:
                    item["grade"] = "confirmed"
                at = meta.get("ts_us") if meta else None
                if at is not None:
                    item["first_us"] = at if item["first_us"] is None else min(item["first_us"], at)
                    item["last_us"] = at if item["last_us"] is None else max(item["last_us"], at)
                conf = (meta or {}).get("tz_conf") or "ambiguous"
                if TZ_ORDER.index(conf) > TZ_ORDER.index(item["tz_conf"]):
                    item["tz_conf"] = conf
                item["origins"].add((meta or {}).get("origin"))
        generation = store_query.generation(evidence)
        head = seal.head(analysis)
    rows = []
    for item in sorted(items.values(), key=lambda i: (i["grade"] != "confirmed", i["kind"], i["value"])):
        origins = item.pop("origins")
        rows.append({**item, "roles": sorted(item["roles"]), "cites": sorted(item["cites"]),
                     "sources": sorted(item["sources"]), "derived_only": "original" not in origins})
    return {"header": {"meaning": MEANING, "generation": generation, "chain_head": head, "sealed": False},
            "items": rows, "untrusted_evidence": True}


def counts(items: Sequence[Mapping[str, Any]]) -> list[list[Any]]:
    """[grade, kind, how many] of a list, the confirmed first."""
    found: dict[tuple[str, str], int] = {}
    for item in items:
        key = (str(item["grade"]), str(item["kind"]))
        found[key] = found.get(key, 0) + 1
    return [[grade, kind, n] for (grade, kind), n in sorted(found.items(),
                                                           key=lambda e: (e[0][0] != "confirmed", -e[1], e[0][1]))]


def page_of(items: Sequence[Mapping[str, Any]], limit: int | None = None, offset: int = 0, *,
            refs: int | None = REFS_LISTED) -> dict[str, Any]:
    """``limit`` items of a list from ``offset``, with how many there are (``total``) and of which grade
    and kind (``counts``). Of the citations and sources of an item the first ``refs`` are given and how many
    there are (``cites_total``, ``sources_total``): a host of a real case was cited by nine thousand
    candidates, and the list was 4.5 MB at every look. The export is the whole (``build``)."""
    limit = LIMIT_DEFAULT if limit is None else limit
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= LIMIT_MAX:
        raise CaseStrataError("E_INVALID_PARAMS", f"limit은 1~{LIMIT_MAX}입니다", {"field": "limit"})
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise CaseStrataError("E_INVALID_PARAMS", "offset은 개수입니다", {"field": "offset"})
    shown = []
    for item in items[offset:offset + limit]:
        made = dict(item)
        if refs is not None:
            for name in ("cites", "sources"):
                made[f"{name}_total"] = len(item.get(name) or ())
                made[name] = list(item.get(name) or ())[:refs]
        shown.append(made)
    return {"items": shown, "total": len(items), "limit": limit, "offset": offset,
            "has_more": offset + len(shown) < len(items), "counts": counts(items)}


def listing(evidence: sqlite3.Connection, analysis: sqlite3.Connection, *, limit: int | None = None,
            offset: int = 0, refs: int | None = REFS_LISTED) -> dict[str, Any]:
    """A page of the list (``page_of``) under its header: what a screen and an AI are given."""
    limit = LIMIT_DEFAULT if limit is None else limit
    page_of((), limit, offset)                      # the limits are refused before the list is made
    found = build(evidence, analysis)
    return {"header": found["header"], **page_of(found["items"], limit, offset, refs=refs), "untrusted_evidence": True}


def _cell(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        value = ";".join(str(v) for v in value)
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_START) else text


def to_csv(found: Mapping[str, Any]) -> str:
    out = io.StringIO()
    header = found["header"]
    out.write(f"# {header['meaning']}\n")
    out.write(f"# generation={header['generation']} chain_head={header['chain_head']['seq']}:"
              f"{header['chain_head']['mac']} sealed={str(header['sealed']).lower()}\n")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CSV_FIELDS)
    for item in found["items"]:
        writer.writerow([_cell(item.get(name)) for name in CSV_FIELDS])
    return out.getvalue()


def to_json(found: Mapping[str, Any]) -> str:
    return json.dumps(found, ensure_ascii=False, sort_keys=True, indent=1)


def safe_cells(rows: Iterable[Iterable[Any]]) -> list[list[str]]:
    """The formula guard for other CSV files this package writes (the collection requests)."""
    return [[_cell(v) for v in row] for row in rows]
