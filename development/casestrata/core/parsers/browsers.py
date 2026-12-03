"""Browser history and Windows Timeline (docs/spec/05_DESIGN_SPEC.md 6.1.1, F5), read through
``sqlite_evidence`` (a copy of the database, read only).

    chromium_history   Chrome, Edge, Brave, Opera ``History``: each visit (urls, visits; WebKit times,
                       microseconds since 1601) and each download (downloads, its URL chain)
    firefox_places     Firefox ``places.sqlite``: each visit (moz_historyvisits; microseconds since
                       1970) and each download (moz_annos ``downloads/destinationFileURI``)
    activities_cache   Windows Timeline ``ActivitiesCache.db``: each activity, its application and
                       what it shows (Activity; seconds since 1970)

A database's ``-wal`` and ``-journal`` are read with it (``companions``); as streams of their own they
are claimed here and give no records (``database_companion``, info). A record is a row; its raw record
is the row's JSON. The user is the profile folder the database is in; the browser, its folder.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.sqlite_evidence import COMPANIONS, MAGIC, DatabaseError, columns, opened, rows

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

ROWS_MAX = 2_000_000


def _user(lineage: str) -> str | None:
    hit = re.search(r"/(?:users|home)/([^/]+)/", lineage.replace("\\", "/").lower())
    return hit[1] if hit else None


def _browser(lineage: str) -> str:
    low = lineage.replace("\\", "/").lower()
    for mark, name in (("/microsoft/edge", "edge"), ("/bravesoftware", "brave"), ("/brave-browser", "brave"),
                       ("/opera", "opera"), ("/chromium", "chromium"), ("/google/chrome", "chrome"), ("/mozilla/firefox", "firefox")):
        if mark in low:
            return name
    return "chromium"


class _Database:
    origin = "original"
    fidelity = "structured"
    base: tuple[str, ...] = ()

    def companions(self, name: str) -> dict[str, str]:
        return {} if name.lower().endswith(COMPANIONS) else {suffix: name + suffix for suffix in COMPANIONS}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def _companion(self, head: bytes, name: str) -> float:
        low = name.lower()
        return 0.9 if any(low == b + suffix for b in self.base for suffix in COMPANIONS) else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        if ctx.name.lower().endswith(COMPANIONS):
            yield ParseIssue("database_companion", severity="info")
            return
        if src.head(16) != MAGIC:
            yield ParseIssue("not_sqlite", "db:0", lost=1)
            return
        context = {"user": _user(ctx.lineage), "browser": _browser(ctx.lineage)}
        try:
            with opened(src, ctx.companions) as conn:
                count = 0
                for ref, fields in self._rows(conn, context):
                    count += 1
                    if count > ROWS_MAX:
                        yield ParseIssue("too_many_rows", ref, severity="degraded", lost=1, sample=f"more than {ROWS_MAX}")
                        return
                    fields = {k: v for k, v in fields.items() if v is not None}
                    yield RawRecord(ref, fields, orjson.dumps(fields))
        except DatabaseError as exc:   # a damaged or not-quite-SQLite file: what was read stays
            yield ParseIssue("database_unreadable", "db:0", lost=1, sample=str(exc)[:200])

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        raise NotImplementedError


class ChromiumHistoryParser(_Database):
    name = "chromium_history"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("browser",)
    base = ("history",)

    def sniff(self, head: bytes, name: str) -> float:
        if name.lower() == "history" and head[:16] == MAGIC:
            return 0.9
        return self._companion(head, name)

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        if columns(conn, "visits") and columns(conn, "urls"):
            for row in rows(conn, "SELECT v.id AS id, v.visit_time AS visit_time, u.url AS url, u.title AS title, "
                                  "v.transition AS transition, v.from_visit AS from_visit FROM visits v "
                                  "JOIN urls u ON u.id = v.url ORDER BY v.id"):
                yield f"visit:{row['id']}", {"kind": "visit", **context, **row,
                                             "transition_core": (row["transition"] or 0) & 0xFF}
        have = columns(conn, "downloads")
        if not have:
            return
        wanted = [c for c in ("id", "target_path", "current_path", "start_time", "end_time", "received_bytes",
                              "total_bytes", "state", "danger_type", "opened", "referrer", "tab_url", "mime_type")
                  if c in have]
        chains = columns(conn, "downloads_url_chains")
        for row in rows(conn, f"SELECT {', '.join(wanted)} FROM downloads ORDER BY id"):
            if chains:
                row["url"] = next((r["url"] for r in rows(conn, "SELECT url FROM downloads_url_chains WHERE id = ? "
                                                              "ORDER BY chain_index DESC LIMIT 1", (row["id"],))), None)
            yield f"download:{row['id']}", {"kind": "download", **context, **row}


class FirefoxPlacesParser(_Database):
    name = "firefox_places"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("browser",)
    base = ("places.sqlite",)

    def sniff(self, head: bytes, name: str) -> float:
        if name.lower() == "places.sqlite" and head[:16] == MAGIC:
            return 0.9
        return self._companion(head, name)

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        context = {**context, "browser": "firefox"}
        if columns(conn, "moz_historyvisits") and columns(conn, "moz_places"):
            for row in rows(conn, "SELECT v.id AS id, v.visit_date AS visit_date, p.url AS url, p.title AS title, "
                                  "v.visit_type AS transition, v.from_visit AS from_visit FROM moz_historyvisits v "
                                  "JOIN moz_places p ON p.id = v.place_id ORDER BY v.id"):
                yield f"visit:{row['id']}", {"kind": "visit", **context, **row}
        if columns(conn, "moz_annos") and columns(conn, "moz_anno_attributes"):
            for row in rows(conn, "SELECT a.id AS id, p.url AS url, a.content AS target, a.dateAdded AS date_added "
                                  "FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id "
                                  "JOIN moz_places p ON p.id = a.place_id WHERE n.name = 'downloads/destinationFileURI' "
                                  "ORDER BY a.id"):
                target = row.pop("target") or ""
                row["target_path"] = re.sub(r"^file:///", "", target)
                yield f"download:{row['id']}", {"kind": "download", **context, **row}


class ActivitiesCacheParser(_Database):
    name = "activities_cache"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("timeline",)
    base = ("activitiescache.db",)

    def sniff(self, head: bytes, name: str) -> float:
        if name.lower() == "activitiescache.db" and head[:16] == MAGIC:
            return 0.9
        return self._companion(head, name)

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        have = columns(conn, "Activity")
        if not have:
            return
        wanted = [c for c in ("Id", "AppId", "ActivityType", "StartTime", "EndTime", "LastModifiedTime", "Payload",
                              "PlatformDeviceId", "ClipboardPayload") if c in have]
        for n, row in enumerate(rows(conn, f"SELECT {', '.join(wanted)} FROM Activity")):
            fields: dict[str, Any] = {"kind": "activity", "user": context["user"], "activity_type": row.get("ActivityType"),
                                      "start": row.get("StartTime"), "end": row.get("EndTime"),
                                      "modified": row.get("LastModifiedTime"), "device": row.get("PlatformDeviceId")}
            try:
                apps = orjson.loads(row.get("AppId") or "[]")
                fields["application"] = next((a.get("application") for a in apps if isinstance(a, dict)
                                              and a.get("platform") in ("windows_win32", "x_exe_path", "packageId")), None) \
                    or next((a.get("application") for a in apps if isinstance(a, dict)), None)
            except (orjson.JSONDecodeError, TypeError, AttributeError):
                fields["application"] = row.get("AppId")
            try:
                payload = orjson.loads(row.get("Payload") or "{}")
                if isinstance(payload, dict):
                    fields["display"] = payload.get("displayText") or payload.get("appDisplayName")
                    fields["description"] = payload.get("description")
            except orjson.JSONDecodeError:
                pass
            yield f"activity:{row.get('Id') or n}", fields
