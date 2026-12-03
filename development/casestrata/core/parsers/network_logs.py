"""Zeek and Suricata logs, in pure Python (docs/spec/05_DESIGN_SPEC.md 6.1). Lines are records as
``lines.py`` says.

Zeek (artifact ``zeek``) writes TSV with a header (``#separator``, ``#path``, ``#fields`` ...) or,
with its JSON writer, one object per line. A data line's fields are named by the header (or are the
object's keys, dots and all: ``id.orig_h``); ``-`` is no value and ``(empty)`` an empty one. ``_path``
is the log (conn, dns, http, ssl, files ...): from ``#path``, the object, or the file's name. Header
lines make no record (``lines.SKIP``): they say how to read the rest.

Suricata (artifact ``suricata``) writes EVE JSON: one object per line with ``timestamp`` and
``event_type`` (alert, dns, http, tls, flow ...). The object is the record's fields as it is.
"""
from __future__ import annotations

from typing import Any

import orjson

from casestrata.core.parsers import ParseContext
from casestrata.core.parsers.lines import SKIP, LineParser, head_lines

UNSET, EMPTY = "-", "(empty)"


def _json_object(text: str) -> dict[str, Any] | None:
    try:
        value = orjson.loads(text)
    except orjson.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _path_of(name: str) -> str:
    return name.split(".", 1)[0].lower() or "zeek"


class ZeekParser(LineParser):
    name = "zeek"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("zeek",)

    def sniff(self, head: bytes, name: str) -> float:
        if head.startswith(b"#separator"):
            return 0.9
        lines = head_lines(head, 3)
        first = _json_object(lines[0]) if lines else None
        if first is not None and "ts" in first and ("uid" in first or "id.orig_h" in first or "_path" in first):
            return 0.8
        return 0.0

    def start(self, ctx: ParseContext) -> dict[str, Any]:
        return {"separator": "\t", "fields": None, "path": _path_of(ctx.name), "set": ",", "unset": UNSET,
                "empty": EMPTY}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """Only a JSON line says its own field names; a TSV line needs the header (renormalize)."""
        return super().fields_of(raw, ctx) if raw.lstrip().startswith(b"{") else None

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        if text.startswith("#"):
            return self._header(text, state)
        if text.startswith("{"):
            value = _json_object(text)
            if value is None:
                return None
            value.setdefault("_path", state["path"])
            return value
        if state["fields"] is None:
            return None
        values = text.split(state["separator"])
        if len(values) != len(state["fields"]):
            return None
        out: dict[str, Any] = {"_path": state["path"]}
        for key, value in zip(state["fields"], values):
            out[key] = None if value == state["unset"] else ("" if value == state["empty"] else value)
        return out

    @staticmethod
    def _header(text: str, state: dict[str, Any]) -> Any:
        if text.startswith("#separator "):
            raw = text.split(" ", 1)[1]
            try:
                state["separator"] = raw.encode("ascii").decode("unicode_escape") or "\t"
            except (UnicodeError, ValueError):
                pass
        else:
            parts = text[1:].split(state["separator"])
            key, rest = parts[0], parts[1:]
            if key == "fields":
                state["fields"] = rest
            elif key == "path" and rest:
                state["path"] = rest[0]
            elif key == "unset_field" and rest:
                state["unset"] = rest[0]
            elif key == "empty_field" and rest:
                state["empty"] = rest[0]
        return SKIP  # a header describes the lines; it is no record of the log


class SuricataParser(LineParser):
    name = "suricata"
    version = "1"
    artifacts = ("suricata",)

    def sniff(self, head: bytes, name: str) -> float:
        lines = head_lines(head, 3)
        first = _json_object(lines[0]) if lines else None
        return 0.85 if first is not None and "event_type" in first and "timestamp" in first else 0.0

    def line(self, text: str, ctx: ParseContext, state: dict[str, Any]) -> dict[str, Any] | None:
        return _json_object(text)
