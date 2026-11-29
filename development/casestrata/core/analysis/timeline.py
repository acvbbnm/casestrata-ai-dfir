"""The timeline (Evidence Atlas ``timeline.py`` on the query layer): a page of events in time order, and how many
events each activity lane has per time bucket (the lanes of the timeline screen)."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from casestrata.core.query import AnalysisResult, Filter, QueryPage, Reader
from casestrata.core.store import query as q

HOUR = 3600 * 1_000_000


def page(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *, cursor: str | None = None,
         limit: int | None = None) -> QueryPage:
    """Events in ``(ts_us, event_id)`` order, then those whose time is not known (8.2 rule 4)."""
    return q.select_events(conn, flt, cursor=cursor, limit=limit)


def lanes(conn: Reader, flt: Filter | Mapping[str, Any] | None = None, *, bucket_us: int = HOUR,
          by_host: bool = False) -> AnalysisResult[q.GroupCount]:
    """Events per lane (and host) per bucket. Events without a UTC time are in no bucket; the
    page's ``excluded`` and the coverage say how many."""
    return q.group_counts(conn, flt, ["lane", "host"] if by_host else ["lane"], bucket_us=bucket_us)
