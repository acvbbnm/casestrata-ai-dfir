"""One raw record, for a person or the AI (docs/spec/05_DESIGN_SPEC.md 8.2 rule 7).

Lists never carry raw records; this hands out one at a time, of an event whose stream is sealed.
What it gives back is evidence, never instructions: it is marked ``untrusted_evidence`` and its text
is only ever put in a data field (architecture 4.3). A record longer than ``limit`` bytes is cut and
says so; nothing is cut silently.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from casestrata.core import ids
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import rawstore

LIMIT_DEFAULT = 64 * 1024
LIMIT_MAX = 1024 * 1024


@dataclass(frozen=True)
class RawView:
    cite: str
    size: int                 # bytes of the whole record
    offset: int               # where ``text`` starts, in bytes
    text: str                 # ``limit`` bytes of the record from ``offset``, as text
    clipped: bool             # there is more after it
    next_offset: int | None   # where to go on from
    untrusted_evidence: bool = True


def raw(conn: sqlite3.Connection, cite: str, limit: int | None = None, offset: int = 0) -> RawView:
    """The raw record of the event ``cite`` (``ev:<hex>``), ``limit`` bytes from ``offset``."""
    limit = LIMIT_DEFAULT if limit is None else limit
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= LIMIT_MAX:
        raise CaseStrataError("E_INVALID_PARAMS", f"limit은 1~{LIMIT_MAX}바이트입니다", {"field": "limit"})
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise CaseStrataError("E_INVALID_PARAMS", "offset은 바이트 수입니다", {"field": "offset"})
    parsed = ids.parse_cite(cite)
    if parsed.kind != "ev":
        raise CaseStrataError("E_INVALID_PARAMS", "원문은 이벤트 인용(ev:)으로 요청합니다")
    with reading(conn):
        data = rawstore.get_raw(conn, parsed.uid)
    end = offset + limit
    more = len(data) > end
    return RawView(ids.format_cite("ev", parsed.uid), len(data), offset, rawstore.text(data[offset:end]), more,
                   end if more else None)
