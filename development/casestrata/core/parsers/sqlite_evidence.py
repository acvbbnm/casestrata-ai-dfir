"""Evidence that is a SQLite database itself: browser history, Windows Timeline (docs/spec/05_DESIGN_SPEC.md
6.1.1, decision 18, docs/decisions/003-evidence-sqlite.md).

The one module of the parsers allowed ``sqlite3`` (the import-boundary test names it). It never opens
the evidence or the spool: the bytes the worker was handed, and the database's ``-wal`` and
``-journal`` beside them, are copied to a folder of the worker's own, and that copy is opened. So a
write-ahead log is read as SQLite would read it, and whatever SQLite leaves behind (``-shm``, a
checkpoint) lands in that folder, which is removed afterwards. On the copy, ``PRAGMA query_only`` and
an authorizer that allows reading and nothing else (no write, no ``ATTACH``, no ``PRAGMA``, no
extension) stand between a query and the file: a parser asks for rows, and a database made to do
more than give rows cannot.
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

MAGIC = b"SQLite format 3\x00"
COMPANIONS = ("-wal", "-journal")
DatabaseError = sqlite3.DatabaseError   # what a damaged database raises: parsers catch it by this name
READING = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}


def _only_reading(action: int, *_: Any) -> int:
    return sqlite3.SQLITE_OK if action in READING else sqlite3.SQLITE_DENY


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def _copy(src: SpooledSource, path: str) -> None:
    if src.path is not None:
        shutil.copyfile(src.path, path)
        return
    with open(path, "wb") as out:
        out.write(src.data or b"")


@contextmanager
def opened(src: SpooledSource, companions: Mapping[str, SpooledSource]) -> Iterator[sqlite3.Connection]:
    """A read-only connection to a copy of ``src`` and its ``-wal`` / ``-journal`` (``companions``
    keyed by those suffixes)."""
    folder = tempfile.mkdtemp(prefix="cs-sqlite-")
    conn = None
    try:
        path = os.path.join(folder, "evidence.db")
        _copy(src, path)
        for suffix in COMPANIONS:
            if suffix in companions:
                _copy(companions[suffix], path + suffix)
        conn = sqlite3.connect(path, isolation_level=None)
        # A TEXT value that is not UTF-8 (a damaged page, a title written by anything) would end the whole
        # query with OperationalError: it is decoded with U+FFFD in its place instead, and the rows go on.
        conn.text_factory = _text
        conn.execute("PRAGMA query_only = 1")
        conn.execute("PRAGMA trusted_schema = 0")
        conn.set_authorizer(_only_reading)
        yield conn
    finally:
        if conn is not None:
            conn.close()
        shutil.rmtree(folder, ignore_errors=True)


def columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """The columns ``table`` has (versions of a browser add and drop some), or none when it is missing."""
    known = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if table not in known:
        return set()
    cursor = conn.execute(f'SELECT * FROM "{table}" LIMIT 0')
    return {d[0] for d in cursor.description}


def rows(conn: sqlite3.Connection, sql: str, args: tuple = ()) -> Iterator[dict[str, Any]]:
    cursor = conn.execute(sql, args)
    names = [d[0] for d in cursor.description]
    for row in cursor:
        yield {n: (v.hex() if isinstance(v, (bytes, bytearray)) else v) for n, v in zip(names, row)}
