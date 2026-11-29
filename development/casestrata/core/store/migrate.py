"""Migration runner (docs/spec/05_DESIGN_SPEC.md chapter 15).

Brings the three databases of a case from an older schema version to the one this executable
supports. The analysis database holds human judgments and cannot be rebuilt, so it is copied to
``backups/`` before it is touched. Each database is migrated in one transaction: it ends up
either at the new version or exactly as it was.

The caller makes sure that no engine, viewer or MCP process has the case open (the engine lock
arrives with Phase A). An Evidence Atlas database is refused, not converted.
"""
from __future__ import annotations

import os
import re
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path

from casestrata.core import connect
from casestrata.core.errors import CaseStrataError, from_sqlite
from casestrata.core.store import schema

BASE_VERSION = 1  # what the DDL in schema/ created before any migration existed
ORDER = ("analysis", "evidence", "control")
_NAME_RE = re.compile(r"(\d{4})_[a-z0-9_]+\.sql")
_HEADER_RE = re.compile(r"-- db: (\w+)\s*")
_KEYWORD_RE = re.compile(r"\s*([A-Za-z]+)")
# A COMMIT inside a file would end the runner's transaction half way; a PRAGMA could switch off a guard.
# This list only gives an early, readable error when the files are loaded. What actually stops such a
# statement is the connection: connect.migration_statements() refuses transaction control, ATTACH and a
# PRAGMA that sets a value, however they are spelled.
_FORBIDDEN = frozenset({"BEGIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE", "PRAGMA", "ATTACH",
                        "DETACH", "VACUUM"})


def _first_keyword(statement: str) -> str:
    match = _KEYWORD_RE.match(schema.strip_comments(statement))
    return match[1].upper() if match else ""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    database: str
    sql: str


@dataclass(frozen=True)
class Applied:
    database: str
    from_version: int
    to_version: int
    backup: Path | None


def load(source: Traversable | Path | None = None, *, after: int = BASE_VERSION) -> tuple[Migration, ...]:
    """Read and validate the migration files. A gap or a duplicate number is a packaging error.

    The files must be numbered ``after + 1`` onwards. The packaged set starts after the base schema;
    tests pass the current version so their own files continue from wherever the package is.
    """
    source = resources.files(__package__).joinpath("migrations") if source is None else source
    found = []
    for entry in source.iterdir():
        if not entry.name.endswith(".sql"):
            continue
        match = _NAME_RE.fullmatch(entry.name)
        if match is None:
            raise ValueError(f"migration file name must be NNNN_<lower_snake>.sql: {entry.name}")
        text = entry.read_text(encoding="utf-8")
        header = _HEADER_RE.fullmatch(text.split("\n", 1)[0])
        if header is None or header[1] not in schema.DATABASES:
            raise ValueError(f"{entry.name}: first line must be '-- db: <evidence|analysis|control>'")
        for statement in schema.statements(text):  # ends inside a statement -> ValueError now, not in a case
            keyword = _first_keyword(statement)
            if keyword in _FORBIDDEN:
                raise ValueError(f"{entry.name}: {keyword} is not allowed in a migration (the runner owns the "
                                 "transaction and the connection settings)")
        found.append(Migration(int(match[1]), entry.name, header[1], text))
    found.sort(key=lambda m: m.version)
    expected = list(range(after + 1, after + 1 + len(found)))
    if [m.version for m in found] != expected:
        raise ValueError(f"migration numbers must be {expected or 'empty'}, found {[m.name for m in found]}")
    return tuple(found)


def versions(case_dir: str | os.PathLike[str]) -> dict[str, int]:
    """Schema version of each database. Raises E_SCHEMA_UNSUPPORTED for anything that is not a CaseStrata database."""
    out = {}
    for name in schema.DATABASES:
        with closing(connect.open_admin(case_dir, name)) as conn:
            out[name] = connect.read_format(conn, name)[0]
    return out


def _backup_path(folder: Path, version: int) -> Path:
    folder.mkdir(exist_ok=True)
    index = 0
    while True:
        path = folder / (f"analysis.v{version}.sqlite" if index == 0 else f"analysis.v{version}.{index}.sqlite")
        if not path.exists():
            return path
        index += 1


def _apply(conn: sqlite3.Connection, name: str, pending: Iterable[Migration], target: int) -> None:
    # A table rebuild (create new, copy, drop old, rename) only works with enforcement off;
    # the check before COMMIT makes up for it. The pragma is a no-op inside a transaction.
    conn.execute("PRAGMA foreign_keys=OFF")
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            with connect.migration_statements(conn):
                for migration in pending:
                    if migration.database != name:
                        continue
                    for statement in schema.statements(migration.sql):
                        conn.execute(statement)
            broken = conn.execute("PRAGMA foreign_key_check").fetchall()
            if broken:
                raise sqlite3.IntegrityError(f"migration left {len(broken)} dangling foreign keys in {name}")
            if name in schema.FAMILIES:
                conn.execute("UPDATE meta SET value = ? WHERE key = 'schema_version'", (str(target),))
            conn.execute(f"PRAGMA user_version = {target:d}")
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    except sqlite3.OperationalError as exc:
        raise from_sqlite(exc) or exc
    finally:
        conn.execute("PRAGMA foreign_keys=ON")


def migrate(case_dir: str | os.PathLike[str], *, migrations: tuple[Migration, ...] | None = None) -> list[Applied]:
    """Migrate a case to ``schema.SCHEMA_VERSION``. Returns what was done; empty when already current.

    ``migrations`` replaces the packaged files in tests; the target version is then the last one given.
    """
    packaged = migrations is None
    migrations = load() if packaged else migrations
    target = migrations[-1].version if migrations and not packaged else schema.SCHEMA_VERSION
    if packaged and target != BASE_VERSION + len(migrations):
        raise RuntimeError(f"SCHEMA_VERSION is {target} but the package holds {len(migrations)} migrations")
    folder = connect.check_case_dir(case_dir)
    current = versions(folder)  # every database is checked before any of them changes
    newer = {name: version for name, version in current.items() if version > target}
    if newer:
        raise CaseStrataError("E_SCHEMA_UNSUPPORTED", "DB 스키마가 이 실행 파일보다 새것입니다",
                              {"found": newer, "supported": target, "action": "upgrade"})
    done = []
    for name in ORDER:
        if current[name] == target:
            continue
        with closing(connect.open_admin(folder, name)) as conn:
            backup = None
            if name == "analysis":
                backup = _backup_path(folder / "backups", current[name])
                connect.backup(conn, backup)
            _apply(conn, name, [m for m in migrations if m.version > current[name]], target)
        done.append(Applied(name, current[name], target, backup))
    return done
