"""Schema DDL of the three per-case databases.

evidence.sqlite  written by the engine only; viewer and MCP open it read-only
analysis.sqlite  written by the viewer (human) and MCP (AI)
control.sqlite   job queue and engine state

The .sql files next to this module are the single source: the spec appendix
(docs/spec/05a_SCHEMA_DDL.md) and the ERD figures are generated from them by
scripts/build_spec_docs.py, and tests/test_core_schema.py executes them.
"""
from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator, Mapping
from importlib import resources

COMMENT_RE = re.compile(r"--[^\n]*|/\*.*?\*/", re.S)
DATABASES = ("evidence", "analysis", "control")
SCHEMA_VERSION = 9
# Format marker kept in meta.schema_family. The control DB is a queue without a meta table;
# its version lives in PRAGMA user_version, which create() stamps on all three.
FAMILIES = {"evidence": "casestrata2.evidence", "analysis": "casestrata2.analysis"}

# The guards in the DDL assume these settings on every connection; the connection factory applies them.
# foreign_keys: SQLite does not enforce REFERENCES without it.
# recursive_triggers: INSERT OR REPLACE deletes the old row without firing UPDATE triggers, and it
# fires DELETE triggers only with this setting. Without it REPLACE rewrites rows the schema calls immutable.
REQUIRED_PRAGMAS = ("foreign_keys=ON", "recursive_triggers=ON")


def ddl(name: str) -> str:
    """Return the DDL script of one database."""
    if name not in DATABASES:
        raise ValueError(f"unknown database: {name!r}")
    return resources.files(__package__).joinpath(f"{name}.sql").read_text(encoding="utf-8")


def strip_comments(sql: str) -> str:
    return COMMENT_RE.sub(" ", sql)


def statements(script: str) -> Iterator[str]:
    """Split a script into single statements.

    A trigger body or a string literal contains semicolons, so every ';' is only a candidate end:
    SQLite's own tokenizer (complete_statement) decides. Two statements on one line come out as two.
    """
    start = 0
    for match in re.finditer(";", script):
        candidate = script[start:match.end()]
        if sqlite3.complete_statement(candidate):
            if strip_comments(candidate).strip(" \t\r\n;"):
                yield candidate
            start = match.end()
    if strip_comments(script[start:]).strip():
        raise ValueError("schema script ends inside a statement")


def create(conn: sqlite3.Connection, name: str, meta: Mapping[str, str] | None = None) -> None:
    """Create every table, index and trigger of one database and stamp its format, or nothing at all.

    executescript() commits after each statement, so a failure half way (an SQLite build without
    FTS5, a killed process) would leave a partial schema that cannot be created again. The format
    stamp (meta.schema_family, meta.schema_version, user_version) and the caller's ``meta`` rows go
    into the same transaction, so a database either opens as a complete CaseStrata database or does not exist.
    """
    if conn.in_transaction:
        raise sqlite3.ProgrammingError("schema.create() needs a connection outside a transaction")
    rows = dict(meta or {})
    if name in FAMILIES:
        if rows.keys() & {"schema_family", "schema_version"}:
            raise ValueError("schema_family and schema_version are stamped by schema.create()")
        rows.update(schema_family=FAMILIES[name], schema_version=str(SCHEMA_VERSION))
    elif rows:
        raise ValueError(f"the {name} database has no meta table")
    conn.execute("BEGIN IMMEDIATE")
    try:
        for statement in statements(ddl(name)):
            conn.execute(statement)
        if rows:
            conn.executemany("INSERT INTO meta(key, value) VALUES (?, ?)", sorted(rows.items()))
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION:d}")
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
