"""More browser databases and the Windows notification database (design spec 6.1.1, F11; decision 25:
credential stores are read like any other evidence, their encrypted values kept as written, as hex).

    chromium_cookies   Chromium ``Cookies`` (cookies: host_key, name, path, creation_utc, last_access_utc,
                       expires_utc, encrypted_value; WebKit times)
    chromium_logins    Chromium ``Login Data`` (logins: origin_url, action_url, username_value,
                       password_value, date_created, date_last_used, times_used; WebKit times)
    chromium_webdata   Chromium ``Web Data`` (autofill: name, value, date_created, date_last_used, count in
                       seconds since 1970; credit_cards: name_on_card, expiration, card_number_encrypted)
    firefox_cookies    Firefox ``cookies.sqlite`` (moz_cookies; microseconds since 1970)
    firefox_forms      Firefox ``formhistory.sqlite`` (moz_formhistory: fieldname, value, timesUsed,
                       firstUsed, lastUsed; microseconds since 1970)
    firefox_logins     Firefox ``logins.json`` (logins: hostname, formSubmitURL, encryptedUsername,
                       encryptedPassword, timeCreated, timeLastUsed, timesUsed; milliseconds since 1970)
    safari_history     Safari ``History.db`` (history_items, history_visits: visit_time in seconds since
                       2001, written here as microseconds since 1970 to read as Firefox's)
    windows_notifications  ``wpndatabase.db`` (Notification: HandlerId, Type, Payload, ArrivalTime and
                       ExpiryTime as FILETIMEs; NotificationHandler: PrimaryId, the application)
"""
from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.browsers import _Database, _user
from casestrata.core.parsers.sqlite_evidence import MAGIC, columns, rows

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

COCOA = 978_307_200          # 2001-01-01 in seconds since 1970


def _plain(row: dict[str, Any]) -> dict[str, Any]:
    return {k: (v.hex() if isinstance(v, (bytes, bytearray, memoryview)) else v) for k, v in row.items()}


def _select(conn: Any, table: str, wanted: tuple[str, ...]) -> str | None:
    have = columns(conn, table)
    names = [c for c in wanted if c in have]
    return f"SELECT {', '.join(names)} FROM {table}" if names else None


class _Named(_Database):
    file = ""

    def sniff(self, head: bytes, name: str) -> float:
        if name.lower() == self.file and head[:16] == MAGIC:
            return 0.9
        return self._companion(head, name)


class ChromiumCookiesParser(_Named):
    name = "chromium_cookies"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("browser",)
    base = ("cookies",)
    file = "cookies"

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        query = _select(conn, "cookies", ("rowid", "host_key", "name", "path", "creation_utc", "last_access_utc", "expires_utc",
                                          "is_secure", "is_httponly", "value", "encrypted_value"))
        for i, row in enumerate(rows(conn, query) if query else ()):
            yield f"cookie:{i}", {"kind": "cookie", **context, **_plain(row)}


class ChromiumLoginsParser(_Named):
    name = "chromium_logins"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("browser",)
    base = ("login data",)
    file = "login data"

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        query = _select(conn, "logins", ("origin_url", "action_url", "username_value", "password_value", "date_created",
                                         "date_last_used", "date_password_modified", "times_used", "signon_realm"))
        for i, row in enumerate(rows(conn, query) if query else ()):
            yield f"login:{i}", {"kind": "login", **context, **_plain(row)}


class ChromiumWebDataParser(_Named):
    name = "chromium_webdata"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("browser",)
    base = ("web data",)
    file = "web data"

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        query = _select(conn, "autofill", ("name", "value", "date_created", "date_last_used", "count"))
        for i, row in enumerate(rows(conn, query) if query else ()):
            yield f"autofill:{i}", {"kind": "autofill", **context, **_plain(row)}
        query = _select(conn, "credit_cards", ("guid", "name_on_card", "expiration_month", "expiration_year",
                                               "card_number_encrypted", "date_modified", "use_count", "use_date", "origin"))
        for i, row in enumerate(rows(conn, query) if query else ()):
            yield f"card:{i}", {"kind": "credit_card", **context, **_plain(row)}


class FirefoxCookiesParser(_Named):
    name = "firefox_cookies"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("browser",)
    base = ("cookies.sqlite",)
    file = "cookies.sqlite"

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        context = {**context, "browser": "firefox"}
        query = _select(conn, "moz_cookies", ("id", "host", "name", "path", "value", "creationTime", "lastAccessed", "expiry",
                                              "isSecure", "isHttpOnly"))
        for i, row in enumerate(rows(conn, query) if query else ()):
            yield f"cookie:{i}", {"kind": "cookie", **context, **_plain(row)}


class FirefoxFormsParser(_Named):
    name = "firefox_forms"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("browser",)
    base = ("formhistory.sqlite",)
    file = "formhistory.sqlite"

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        context = {**context, "browser": "firefox"}
        query = _select(conn, "moz_formhistory", ("id", "fieldname", "value", "timesUsed", "firstUsed", "lastUsed"))
        for i, row in enumerate(rows(conn, query) if query else ()):
            yield f"form:{i}", {"kind": "form_history", **context, **_plain(row)}


class SafariHistoryParser(_Named):
    name = "safari_history"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("browser",)
    base = ("history.db",)
    file = "history.db"

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        context = {**context, "browser": "safari"}
        if not (columns(conn, "history_visits") and columns(conn, "history_items")):
            return
        for row in rows(conn, "SELECT v.id AS id, v.visit_time AS visit_time, v.title AS title, i.url AS url, "
                              "i.visit_count AS visit_count FROM history_visits v JOIN history_items i "
                              "ON i.id = v.history_item ORDER BY v.id"):
            when = row.pop("visit_time")
            if isinstance(when, (int, float)):
                row["visit_date"] = int(round((when + COCOA) * 1_000_000))
            yield f"visit:{row['id']}", {"kind": "visit", **context, **row}


class NotificationsParser(_Named):
    name = "windows_notifications"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("windows_notifications",)
    base = ("wpndatabase.db",)
    file = "wpndatabase.db"

    def _rows(self, conn: Any, context: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
        apps = {}
        if columns(conn, "NotificationHandler"):
            apps = {r["Id"]: r.get("PrimaryId") for r in rows(conn, "SELECT Id, PrimaryId FROM NotificationHandler")}
        have = columns(conn, "Notification")
        query = _select(conn, "Notification", ("Id", "HandlerId", "Type", "ArrivalTime", "ExpiryTime"))
        if query and "Payload" in have:      # the payload is XML in a BLOB: read as text, not as hex
            query = query.replace(" FROM Notification", ", CAST(Payload AS TEXT) AS Payload FROM Notification")
        for row in rows(conn, query) if query else ():
            text = row.get("Payload")
            yield f"notification:{row['Id']}", {"kind": "notification", "user": context["user"],
                                                "app": apps.get(row.get("HandlerId")), "type": row.get("Type"),
                                                "payload": text[:4000] if isinstance(text, str) else None,
                                                "arrival": row.get("ArrivalTime"), "expiry": row.get("ExpiryTime")}


class FirefoxLoginsParser:
    """``logins.json``: one JSON document; a login a record."""
    name = "firefox_logins"
    path_bound = True   # reads the path of its stream: the same bytes elsewhere are other records
    version = "1"
    artifacts = ("browser",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower() == "logins.json" and b'"logins"' in head else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            data = handle.read(64 * 2**20)
        try:
            document = orjson.loads(data)
        except orjson.JSONDecodeError:
            yield ParseIssue("not_json", "file:0", lost=1)
            return
        logins = document.get("logins") if isinstance(document, dict) else None
        for i, login in enumerate(logins if isinstance(logins, list) else []):
            if not isinstance(login, dict):
                continue
            fields = {"kind": "login", "browser": "firefox", "user": _user(ctx.lineage), "origin_url": login.get("hostname"),
                      "action_url": login.get("formSubmitURL"), "username_encrypted": login.get("encryptedUsername"),
                      "password_value": login.get("encryptedPassword"), "date_created_ms": login.get("timeCreated"),
                      "date_last_used_ms": login.get("timeLastUsed"), "times_used": login.get("timesUsed")}
            fields = {k: v for k, v in fields.items() if v is not None}
            yield RawRecord(f"login:{i}", fields, orjson.dumps(fields))
