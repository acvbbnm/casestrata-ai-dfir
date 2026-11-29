"""Declarations of derived sources and the coverage basis of their log units (docs/spec/05_DESIGN_SPEC.md
5.10).

What an export was filtered by cannot be seen in the file. A human says it: the product, the query,
the window, the hosts, whether a filter was applied (``none``, ``filtered``, ``unknown``), who exported
it and when. ``declare()`` adds that to ``source_manifests``, which only grows: a correction is a new
row and the latest row for a place is the one that counts. A declaration covers the files of its root
under ``rel_path`` (the root itself when empty); the most specific one wins.

A derived log unit is ``declared`` when every stream in it is covered by a declaration that says no
filter was applied, and ``none`` otherwise. ``refresh()`` puts that right for the units it is given
(all derived units by default); the writer calls it when a stream is sealed, ``declare()`` after a new
declaration. A unit observed in the original never becomes either (the schema's trigger refuses it).

A file next to the export (``<name>.manifest.yaml``) is never a declaration by itself: anyone who
could write the evidence folder could have written it (T1, T3). It can only fill the human's form.
"""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from typing import Any

from casestrata.core.errors import CaseStrataError

FILTERS = ("none", "filtered", "unknown")
TEXT_MAX = 100_000


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


def _text(value: Any, what: str, required: bool = False) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > TEXT_MAX or "\x00" in value:
        raise _invalid(f"{what}은(는) 텍스트여야 합니다", field=what)
    return value


def _rel(value: Any) -> str:
    rel = _text(value or "", "rel_path") or ""
    rel = rel.replace("\\", "/").strip("/")
    if any(part in ("", ".", "..") for part in rel.split("/")) and rel:
        raise _invalid("rel_path는 루트 아래 경로를 조각 목록으로 줍니다", rel_path=rel)
    return rel


KEYS = ("product", "filter_kind", "hosts", "window_from_us", "window_to_us", "query_text", "exported_at",
        "exported_by", "rel_path")


def validate(manifest: Any) -> dict[str, Any]:
    """The declaration as ``declare`` takes it, or E_INVALID_PARAMS: checked before anything is written,
    so that a root is not registered with a declaration that will be refused."""
    if not isinstance(manifest, dict):
        raise _invalid("선언은 객체입니다")
    unknown = sorted(set(manifest) - set(KEYS))
    if unknown:
        raise _invalid("선언에 모르는 키가 있습니다", key=unknown[0])
    if "product" not in manifest or "filter_kind" not in manifest or "hosts" not in manifest:
        raise _invalid("선언에는 제품, 필터, 호스트가 있어야 합니다")
    _checked(**manifest)
    return dict(manifest)


def _checked(*, product: Any, filter_kind: Any, hosts: Any, window_from_us: Any = None, window_to_us: Any = None,
             query_text: Any = None, exported_at: Any = None, exported_by: Any = None, rel_path: Any = "") -> tuple:
    product = _text(product, "product", required=True)
    if filter_kind not in FILTERS:
        raise _invalid("filter_kind는 none, filtered, unknown 가운데 하나입니다", filter_kind=str(filter_kind))
    if not isinstance(hosts, (list, tuple)) or not hosts or not all(isinstance(h, str) and h.strip() for h in hosts):
        raise _invalid("hosts는 호스트 이름 목록이나 ['*']입니다")
    for name, value in (("window_from_us", window_from_us), ("window_to_us", window_to_us)):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise _invalid(f"{name}은(는) epoch부터의 마이크로초입니다", field=name)
    if filter_kind == "none" and (window_from_us is None or window_to_us is None):
        raise _invalid("필터 없음은 내보내기가 다루는 기간과 함께 선언합니다")
    if window_from_us is not None and window_to_us is not None and window_from_us > window_to_us:
        raise _invalid("기간의 끝이 시작보다 앞입니다")
    return (product, filter_kind, list(hosts), window_from_us, window_to_us, _text(query_text, "query_text"),
            _text(exported_at, "exported_at"), _text(exported_by, "exported_by"), _rel(rel_path))


def declare(conn: sqlite3.Connection, root_id: int, *, approval_uid: str, **manifest: Any) -> int:
    """Record a human's declaration of an export (the keys of ``KEYS``); the manifest_id. Inside its
    own transaction on ``conn`` (the engine's). Raises E_INVALID_PARAMS, E_NOT_FOUND for an unknown root."""
    from casestrata.core.connect import immediate

    validate(manifest)
    product, filter_kind, hosts, window_from_us, window_to_us, query_text, exported_at, exported_by, rel = \
        _checked(**manifest)
    if not isinstance(approval_uid, str) or not approval_uid.strip():
        raise _invalid("선언은 그것을 허락한 승인과 함께 기록합니다")
    with immediate(conn):
        if conn.execute("SELECT 1 FROM evidence_roots WHERE root_id = ?", (root_id,)).fetchone() is None:
            raise CaseStrataError("E_NOT_FOUND", "그런 증거 루트가 없습니다", {"root_id": root_id})
        manifest_id = conn.execute(
            "INSERT INTO source_manifests (root_id, rel_path, product, query_text, window_from_us, window_to_us, "
            "hosts_json, filter_kind, exported_at, exported_by, approval_uid, registered_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (root_id, rel, product, query_text, window_from_us, window_to_us,
             json.dumps([h.strip() for h in hosts], ensure_ascii=False), filter_kind, exported_at, exported_by,
             approval_uid, datetime.now(timezone.utc).isoformat(timespec="seconds"))).lastrowid
        refresh(conn)
        # What was approved on these units' grounds is stale now (10.6).
        conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'")
    return manifest_id


def _relative(lineage: str) -> tuple[str, str]:
    """(root label, path below the root) of a lineage; a member's path is its archive's."""
    head = lineage.split("!", 1)[0]
    label, _, rel = head[len("root:"):].partition("/")
    return label, rel


def effective(conn: sqlite3.Connection, stream_id: int) -> tuple | None:
    """The declaration that covers a stream: the most specific place, then the latest row."""
    row = conn.execute("SELECT s.root_id, s.lineage FROM streams s WHERE s.stream_id = ?", (stream_id,)).fetchone()
    if row is None:
        return None
    root_id, lineage = row
    _, rel = _relative(lineage)
    best = None
    for found in conn.execute("SELECT manifest_id, rel_path, filter_kind FROM source_manifests WHERE root_id = ? "
                              "ORDER BY manifest_id", (root_id,)):
        place = found[1]
        if place == "" or rel == place or rel.startswith(place + "/"):
            if best is None or len(place) >= len(best[1]):
                best = found
    return best


def basis_of(conn: sqlite3.Connection, stream_ids: Iterable[int]) -> str:
    """``declared`` when every stream is covered by a declaration of no filter, else ``none``."""
    ids = list(stream_ids)
    if not ids:
        return "none"
    for stream_id in ids:
        found = effective(conn, stream_id)
        if found is None or found[2] != "none":
            return "none"
    return "declared"


def refresh(conn: sqlite3.Connection, unit_ids: Iterable[int] | None = None) -> int:
    """Set the basis of derived log units from their streams' declarations; how many changed.
    Inside the caller's transaction."""
    if unit_ids is None:
        units = [u for (u,) in conn.execute("SELECT unit_id FROM log_units WHERE coverage_basis <> 'observed'")]
    else:
        wanted = list(unit_ids)
        units = [u for (u,) in conn.execute(
            "SELECT unit_id FROM log_units WHERE coverage_basis <> 'observed' AND unit_id IN (%s)"
            % ",".join("?" * len(wanted)), wanted)] if wanted else []
    changed = 0
    for unit in units:
        streams = [s for (s,) in conn.execute("SELECT stream_id FROM unit_streams WHERE unit_id = ?", (unit,))]
        for stream_id in streams:  # which declaration applies to each stream now (unit_streams.manifest_id)
            found = effective(conn, stream_id)
            conn.execute("UPDATE unit_streams SET manifest_id = ? WHERE unit_id = ? AND stream_id = ? "
                         "AND manifest_id IS NOT ?", (found[0] if found else None, unit, stream_id,
                                                      found[0] if found else None))
        basis = basis_of(conn, streams)
        changed += conn.execute("UPDATE log_units SET coverage_basis = ? WHERE unit_id = ? AND coverage_basis <> ?",
                                (basis, unit, basis)).rowcount
    return changed
