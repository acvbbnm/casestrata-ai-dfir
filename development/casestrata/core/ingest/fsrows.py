"""Rows of ``fs_rows`` and ``usn_rows`` from the records of a $MFT or $J stream
(docs/spec/05_DESIGN_SPEC.md 7.2 "파일시스템").

The records of these streams are not events. The writer hands them here, the stream gets one
``fs_sources`` row, and each record becomes one file-system row. What the worker sent is checked
field by field like any normalized form (``ValueError`` for what cannot be a row), and the FILETIME
integers become microseconds through the Timeliner, the one place times are read.

Computed when the row is written (so that a timestomping search is an index lookup):

    si_lt_fn    $STANDARD_INFORMATION created or modified earlier than the same time of $FILE_NAME.
                $SI is what user-mode tools can set; $FN is written by the kernel.
    usec_zero   $SI created or modified on a whole second (no 100 ns digits): what tools that set
                times by hand tend to leave

A time the Timeliner cannot read leaves its column NULL, and the row a warning (``bad_time:<field>``).
A USN record needs its time (``ts_us`` is NOT NULL): one without a readable time is not written and
its warning is ``degraded``.
"""
from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from casestrata.core import ids, timeliner

KINDS = {"mft": "mft", "usn": "usn"}  # artifact -> fs_sources.kind
SCOPES = {"original": "live", "tool_output": "tool", "query_export": "export"}
NAME_MAX = 32 * 1024
PATH_MAX = 64 * 1024
TIMES = ("created", "modified", "changed", "accessed")
U64 = (1 << 64) - 1
I64 = (1 << 63) - 1
_VOLUME = re.compile(r"[A-Za-z]")
_PARTITION = re.compile(r"p[1-9][0-9]{0,3}")
_ATTR_KEYS = ("si_flags", "hard_links", "namespace", "short_name")

INSERT_FS = ("INSERT INTO fs_rows (fs_uid, fs_source_id, entry, sequence, ordinal, parent_entry, parent_sequence, "
             "name, path, in_use, is_dir, size, si_created_us, si_modified_us, si_changed_us, si_accessed_us, "
             "fn_created_us, fn_modified_us, fn_changed_us, fn_accessed_us, si_lt_fn, usec_zero, attrs) "
             "VALUES (" + ", ".join("?" * 23) + ")")
INSERT_USN = ("INSERT INTO usn_rows (usn_uid, fs_source_id, usn, ts_us, entry, sequence, parent_entry, "
              "parent_sequence, name, reason_mask, attr_mask) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")


def _int(fields: Any, key: str, top: int = I64, *, empty: bool = False) -> int | None:
    value = fields.get(key)
    if value is None and empty:
        return None
    if type(value) is not int or not 0 <= value <= top:
        raise ValueError(f"{key} is not a number of this kind")
    return value


def _text(fields: Any, key: str, most: int, *, empty: bool = False) -> str | None:
    value = fields.get(key)
    if value is None and empty:
        return None
    if not isinstance(value, str) or len(value) > most:
        raise ValueError(f"{key} is not a name")
    return value


def _bool(fields: Any, key: str) -> bool:
    value = fields.get(key)
    if type(value) is not bool:
        raise ValueError(f"{key} is not true or false")
    return value


def _filetimes(fields: Any, key: str) -> list[int | None]:
    value = fields.get(key)
    if value is None:
        return [None] * 4
    if not isinstance(value, list) or len(value) != 4 or any(v is not None and (type(v) is not int or not 0 < v <= U64)
                                                              for v in value):
        raise ValueError(f"{key} is not four FILETIMEs")
    return value


def volume(lineage: str) -> str | None:
    """The drive letter a KAPE-style copy puts the file under (``.../C/$MFT``, ``.../C/$Extend/$J``), in the
    innermost container (a ZIP's ``kape.zip!C/$MFT``); the partition of a disk image (``disk.E01!p2/$MFT``
    is ``p2``, F18)."""
    inner = lineage.rsplit("!", 1)
    parts = inner[-1].split("/")[:-1]
    if parts and parts[-1].lower() == "$extend":
        parts = parts[:-1]
    if not parts:
        return None
    if len(inner) == 2 and len(parts) == 1 and _PARTITION.fullmatch(parts[0]):
        return parts[0]
    return parts[-1].upper() if _VOLUME.fullmatch(parts[-1]) else None


class Rows:
    """The rows of one stream. ``take`` raises ``ValueError`` for a record that cannot be a row."""

    def __init__(self, stream_uid: bytes, artifact: str, origin: str) -> None:
        self.kind = KINDS[artifact]
        self._uid = stream_uid
        self._context = timeliner.TimeContext(origin)
        self.notes: list[tuple[str, str, str]] = []  # (reason, record_ref, severity) for the writer's warnings

    def _time(self, raw: int | None, field: str, ref: str) -> int | None:
        if raw is None:
            return None
        try:
            return timeliner.resolve(raw, self._context, "filetime").ts_us
        except timeliner.TimeError:
            self.notes.append((f"bad_time:{field}", ref, "info"))
            return None

    def take(self, ref: str, fields: Any) -> tuple | None:
        """The row of one record, without its fs_source_id (the writer puts it first). None for a
        USN record without a time."""
        if not isinstance(fields, dict):
            raise ValueError("the fields are not a record of this stream")
        return self._fs(ref, fields) if self.kind == "mft" else self._usn(ref, fields)

    def _fs(self, ref: str, f: dict) -> tuple:
        entry, sequence = _int(f, "entry", (1 << 48) - 1), _int(f, "sequence", 0xFFFF)
        ordinal = _int(f, "ordinal", 1023)
        si, fn = _filetimes(f, "si"), _filetimes(f, "fn")
        si_us = [self._time(v, f"si_{name}", ref) for v, name in zip(si, TIMES)]
        fn_us = [self._time(v, f"fn_{name}", ref) for v, name in zip(fn, TIMES)]
        si_lt_fn = any(s is not None and n is not None and s < n for s, n in zip(si_us[:2], fn_us[:2]))
        usec_zero = any(v is not None and v % 10_000_000 == 0 for v in si[:2])
        attrs = {}
        for key in _ATTR_KEYS:
            value = f.get(key)
            if value is None:
                continue
            if key in ("si_flags", "hard_links"):
                attrs[key] = _int(f, key, U64)
            else:
                attrs[key] = _text(f, key, NAME_MAX)
        return (ids.fs_uid(self._uid, entry, sequence, ordinal), entry, sequence, ordinal,
                _int(f, "parent_entry", (1 << 48) - 1, empty=True), _int(f, "parent_sequence", 0xFFFF, empty=True),
                _text(f, "name", NAME_MAX), _text(f, "path", PATH_MAX, empty=True),
                int(_bool(f, "in_use")), int(_bool(f, "is_dir")), _int(f, "size", I64, empty=True),
                *si_us, *fn_us, int(si_lt_fn), int(usec_zero),
                json.dumps(attrs, ensure_ascii=False, sort_keys=True) if attrs else None)

    def _usn(self, ref: str, f: dict) -> tuple | None:
        usn = _int(f, "usn")
        ts = _int(f, "ts", U64, empty=True)
        if _int(f, "major", 3) not in (2, 3):
            raise ValueError("major is not 2 or 3")
        row = (ids.usn_uid(self._uid, usn), usn, None, _int(f, "entry", (1 << 48) - 1),
               _int(f, "sequence", 0xFFFF), _int(f, "parent_entry", (1 << 48) - 1, empty=True),
               _int(f, "parent_sequence", 0xFFFF, empty=True), _text(f, "name", NAME_MAX, empty=True),
               _int(f, "reason", 0xFFFFFFFF), _int(f, "attr", 0xFFFFFFFF, empty=True))
        try:
            ts_us = timeliner.resolve(ts, self._context, "filetime").ts_us if ts else None
        except timeliner.TimeError:
            ts_us = None
        if ts_us is None:
            self.notes.append(("bad_time:ts", ref, "degraded"))
            return None
        return row[:2] + (ts_us,) + row[3:]


def source_id(conn: sqlite3.Connection, stream_id: int, kind: str, lineage: str, origin: str) -> int:
    """The fs_sources row of the stream, made if it is not there. Inside the caller's transaction."""
    row = conn.execute("SELECT fs_source_id FROM fs_sources WHERE stream_id = ?", (stream_id,)).fetchone()
    if row:
        return row[0]
    basis = "utc_by_format" if origin == "original" else "external_tool"
    return conn.execute("INSERT INTO fs_sources (stream_id, kind, volume, scope, tz_basis) VALUES (?, ?, ?, ?, ?)",
                        (stream_id, kind, volume(lineage), SCOPES[origin], basis)).lastrowid


def clear(conn: sqlite3.Connection, stream_id: int, limit: int) -> int:
    """Remove up to ``limit`` file-system rows of an unsealed stream; how many. Its fs_sources row
    goes once no row is left. Inside the caller's transaction: the caller repeats until fewer than
    ``limit`` are removed, a transaction at a time."""
    row = conn.execute("SELECT fs_source_id FROM fs_sources WHERE stream_id = ?", (stream_id,)).fetchone()
    if row is None:
        return 0
    source = row[0]
    removed = conn.execute("DELETE FROM fs_rows WHERE fs_id IN (SELECT fs_id FROM fs_rows WHERE fs_source_id = ? "
                           "LIMIT ?)", (source, limit)).rowcount
    if removed < limit:
        removed += conn.execute("DELETE FROM usn_rows WHERE usn_id IN (SELECT usn_id FROM usn_rows WHERE "
                                "fs_source_id = ? LIMIT ?)", (source, limit - removed)).rowcount
    if removed < limit:
        conn.execute("DELETE FROM fs_sources WHERE fs_source_id = ?", (source,))
    return removed
