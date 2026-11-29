"""Connection factory of the core (docs/spec/05_DESIGN_SPEC.md 3.2, 3.3).

The only module that calls ``sqlite3.connect``. A connection from here has the settings its
role needs already applied, and no SQL statement can switch them off afterwards:

    evidence.sqlite  engine: read-write.       viewer, mcp: read-only
    analysis.sqlite  engine: read-only.        viewer: read-write.  mcp: AI ledger tables only
    control.sqlite   read-write for everyone (a queue, not evidence)

The guard is against SQL, that is against bugs in handlers. Python code holding the connection
could still call ``set_authorizer`` or ``open_admin``; tests/test_import_boundaries.py pins the
modules that do. A process that opens the files some other way gets none of this. The design
treats that as the same class as editing the files directly (threat T3) and detects it elsewhere.
"""
from __future__ import annotations

import os
import re
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path, PurePosixPath, PureWindowsPath

from casestrata.core.errors import CaseStrataError, from_sqlite
from casestrata.core.store import schema

MIN_SQLITE = (3, 43, 0)  # contentless_delete FTS5 tables need 3.43
ROLES = ("engine", "viewer", "mcp")

# The tables the MCP process may write in analysis.sqlite: the "쓰는 주체" column of
# docs/spec/03_ERD_DATA_MODEL.md chapter 4 (tests/test_core_connect.py compares the two).
# Everything else there is a human judgment or its key material: meta, seal_keys, approvals,
# inv_reviews, candidate_reviews, report_snapshots, saved_searches.
# Row-level limits (the AI slot of focus_state, drafts only, allowlist entries need an approval)
# belong to the schema CHECKs and the MCP handlers; this is the table-level floor under them.
MCP_WRITABLE = frozenset({
    "agent_sessions", "tool_runs", "focus_state",
    "inv_hypotheses", "inv_expectations", "inv_expectation_runs", "inv_citations",
    "inv_decisions", "inv_gaps", "inv_checks", "candidate_proposals",
    "pins", "annotations", "causal_chains", "chain_steps", "chain_links", "chain_step_refs",
    "case_memory", "report_sections", "static_findings", "coverage_matrix", "audit_reports",
    "explore_steps", "actors", "actor_members", "review_notes",
})

# Settings that are part of a guard or of the durability contract. Reading them stays allowed.
LOCKED_PRAGMAS = frozenset({
    "foreign_keys", "recursive_triggers", "query_only", "ignore_check_constraints", "writable_schema",
    "trusted_schema", "journal_mode", "synchronous", "locking_mode", "schema_version", "user_version",
    "application_id",
})

_WRITES = frozenset({sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE})
_MAIN_DDL = frozenset({
    sqlite3.SQLITE_CREATE_INDEX, sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_CREATE_TRIGGER,
    sqlite3.SQLITE_CREATE_VIEW, sqlite3.SQLITE_CREATE_VTABLE, sqlite3.SQLITE_DROP_INDEX,
    sqlite3.SQLITE_DROP_TABLE, sqlite3.SQLITE_DROP_TRIGGER, sqlite3.SQLITE_DROP_VIEW,
    sqlite3.SQLITE_DROP_VTABLE, sqlite3.SQLITE_ALTER_TABLE,
})
_SCHEMA_TABLES = frozenset({"sqlite_master", "sqlite_schema"})

_SYNC_FOLDER_RE = re.compile(r"(onedrive( - .+)?|dropbox|google ?drive|icloud ?drive)", re.I)
_SYNC_ENV = ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")
_LOCAL_DEVICE_RE = re.compile(r"\\\\[?.]\\[A-Za-z]:")
_NETWORK_FS = frozenset({"nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ncpfs", "afs", "fuse.sshfs", "fuse.rclone"})
_DRIVE_REMOTE = 4

_sqlite_checked = False


# --- startup check ---------------------------------------------------------------------------

def missing_features(conn: sqlite3.Connection) -> list[str]:
    missing = []
    for name, probe in (("FTS5", "CREATE VIRTUAL TABLE temp.casestrata_probe USING fts5(x, content='', "
                                 "contentless_delete=1)"),
                        ("JSON", "SELECT json_valid('{}'), json_array_length('[]')")):
        try:
            conn.execute(probe)
        except sqlite3.Error:
            missing.append(name)
    return missing


def check_sqlite(version: tuple[int, ...] | None = None, conn: sqlite3.Connection | None = None) -> None:
    """Refuse to run on an SQLite that cannot hold the schema. The arguments exist for tests."""
    global _sqlite_checked
    probing_real_library = version is None and conn is None
    if probing_real_library and _sqlite_checked:
        return
    version = sqlite3.sqlite_version_info if version is None else version
    if tuple(version) < MIN_SQLITE:
        raise CaseStrataError("E_UNSUPPORTED_SQLITE", "SQLite 3.43 이상이 필요합니다",
                              {"found": ".".join(map(str, version)), "required": "3.43.0"})
    if conn is None:
        with closing(sqlite3.connect(":memory:")) as probe:
            missing = missing_features(probe)
    else:
        missing = missing_features(conn)
    if missing:
        raise CaseStrataError("E_UNSUPPORTED_SQLITE", "이 SQLite 빌드에는 필요한 기능이 없습니다",
                              {"missing": missing})
    if probing_real_library:
        _sqlite_checked = True


# --- case folder location --------------------------------------------------------------------

def _under(path: PureWindowsPath | PurePosixPath, root: PureWindowsPath | PurePosixPath) -> bool:
    return path == root or root in path.parents


def _sync_reason(path: PureWindowsPath | PurePosixPath, environ: Mapping[str, str]) -> str | None:
    fold = type(path)(str(path).casefold())
    for name in _SYNC_ENV:
        root = environ.get(name)
        if root and _under(fold, type(path)(root.casefold())):
            return f"inside the synced folder named by %{name}%"
    for part in path.parts[1:] if path.anchor else path.parts:
        if _SYNC_FOLDER_RE.fullmatch(part):
            return f"inside a synced folder ({part})"
    return None


def windows_path_reason(path: PureWindowsPath, environ: Mapping[str, str],
                        drive_type: Callable[[str], int]) -> str | None:
    """Why a Windows path cannot hold a case, or None. WAL needs a local shared-memory file."""
    drive = path.drive
    if drive.startswith("\\\\") and not _LOCAL_DEVICE_RE.fullmatch(drive):
        return "UNC path"
    if len(drive) == 2 and drive_type(drive + "\\") == _DRIVE_REMOTE:
        return "network drive"
    return _sync_reason(path, environ)


def posix_path_reason(path: PurePosixPath, environ: Mapping[str, str], mounts: str) -> str | None:
    """Same for POSIX. ``mounts`` is the text of /proc/mounts."""
    best, fstype = None, ""
    for line in mounts.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        point = PurePosixPath(fields[1].replace("\\040", " "))
        if _under(path, point) and (best is None or len(point.parts) > len(best.parts)):
            best, fstype = point, fields[2]
    if fstype in _NETWORK_FS:
        return f"network file system ({fstype})"
    return _sync_reason(path, environ)


def _drive_type(root: str) -> int:
    import ctypes

    return ctypes.windll.kernel32.GetDriveTypeW(root)


def _read_mounts() -> str:
    try:
        return Path("/proc/mounts").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def check_case_dir(case_dir: str | os.PathLike[str]) -> Path:
    """Return the absolute case folder, or raise E_DB_PATH_UNSAFE.

    Both the path as given and the path after following links are checked: a junction into a
    synced folder is as unsafe as the synced folder itself.
    """
    text = os.path.abspath(case_dir)
    if _LOCAL_DEVICE_RE.match(text):  # \\?\C:\case is C:\case; a file: URI cannot carry the prefix
        text = text[4:]
    given = Path(text)
    for candidate in dict.fromkeys((given, given.resolve())):
        if os.name == "nt":
            reason = windows_path_reason(PureWindowsPath(candidate), os.environ, _drive_type)
        else:
            reason = posix_path_reason(PurePosixPath(candidate), os.environ, _read_mounts())
        if reason:
            raise CaseStrataError("E_DB_PATH_UNSAFE", f"사건 폴더가 로컬 디스크에 있지 않습니다: {reason}",
                                  {"path": str(candidate), "reason": reason})
    return given


# --- format ----------------------------------------------------------------------------------

def read_format(conn: sqlite3.Connection, name: str) -> tuple[int, str | None]:
    """(schema version, case_uid) of an open database, or E_SCHEMA_UNSUPPORTED if it is not a CaseStrata file."""
    def unsupported(message: str, **detail: object) -> CaseStrataError:
        return CaseStrataError("E_SCHEMA_UNSUPPORTED", message, {"database": name, **detail})

    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if name not in schema.FAMILIES:
            if conn.execute("SELECT count(*) FROM sqlite_master WHERE name = 'jobs'").fetchone()[0] != 1:
                raise unsupported("CaseStrata 제어 DB가 아닙니다")
            return version, None
        # The column is TEXT, but SQLite stores whatever it is given: anything that is not text is not ours.
        meta = {key: value for key, value in conn.execute("SELECT key, value FROM meta")
                if isinstance(key, str) and isinstance(value, str)}
    except sqlite3.DatabaseError as exc:
        raise from_sqlite(exc) or unsupported(
            "지금 형식의 CaseStrata DB가 아닙니다(이전 설계로 만든 사건은 원본에서 다시 적재합니다)") from exc
    family = meta.get("schema_family")
    if family != schema.FAMILIES[name]:
        raise unsupported("이 종류의 CaseStrata DB가 아닙니다", found_family=family)
    stamped = meta.get("schema_version", "")
    if not (stamped.isascii() and stamped.isdigit() and int(stamped) == version):
        raise unsupported("schema_version과 user_version이 다릅니다", meta=stamped, user_version=version)
    if not meta.get("case_uid"):
        raise unsupported("DB에 case_uid가 없습니다")
    return version, meta["case_uid"]


def _check_format(conn: sqlite3.Connection, name: str, expect_case_uid: str | None) -> None:
    version, case_uid = read_format(conn, name)
    if version != schema.SCHEMA_VERSION:
        newer = version > schema.SCHEMA_VERSION
        raise CaseStrataError(
            "E_SCHEMA_UNSUPPORTED",
            "DB 스키마가 이 실행 파일보다 새것입니다" if newer else "DB 스키마를 마이그레이션해야 합니다",
            {"database": name, "found": version, "supported": schema.SCHEMA_VERSION,
             "action": "upgrade" if newer else "migrate"})
    if expect_case_uid is not None and case_uid != expect_case_uid:
        raise CaseStrataError("E_CASE_MISMATCH", detail={"database": name, "expected": expect_case_uid,
                                                           "found": case_uid})


# --- connections -----------------------------------------------------------------------------

def _authorizer(writable: frozenset[str] | None, *, analyze: bool = False) -> Callable[..., int]:
    """Statement-compile-time guard of a role connection.

    - guard settings cannot be changed any more (LOCKED_PRAGMAS),
    - no table, index, trigger or view of the case database is created, dropped or altered, so the
      immutability triggers stay (schema changes go through open_admin and the migration runner),
    - an attached database is read, never written,
    - ``writable`` limits the tables of the main database (None: all of them).
    ``analyze`` lets ANALYZE create its own sqlite_stat tables; the engine needs that.
    """
    def check(action: int, arg1: str | None, arg2: str | None, database: str | None, _source: str | None) -> int:
        if action == sqlite3.SQLITE_PRAGMA:
            locked = arg2 is not None and (arg1 or "").lower() in LOCKED_PRAGMAS
            return sqlite3.SQLITE_DENY if locked else sqlite3.SQLITE_OK
        if action in _WRITES:
            if database == "temp":
                return sqlite3.SQLITE_OK
            if database != "main":
                return sqlite3.SQLITE_DENY
            if arg1 in _SCHEMA_TABLES:  # only ever written as a side effect of DDL, which is gated below
                return sqlite3.SQLITE_OK if analyze else sqlite3.SQLITE_DENY
            if writable is not None and arg1 not in writable:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        if action in _MAIN_DDL:
            statistics = analyze and database == "main" and (arg1 or "").startswith("sqlite_stat")
            return sqlite3.SQLITE_OK if statistics else sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    return check


class _Connection(sqlite3.Connection):
    """A connection that knows whether it carries a statement guard.

    sqlite3 cannot be asked which authorizer is installed, so the factory writes it down here.
    migration_statements() reads it and refuses to touch a guarded connection.
    """
    guard: Callable[..., int] | None = None


def _connect(case_dir: str | os.PathLike[str], name: str, *, mode: str, synchronous: str, timeout_ms: int,
             check: Callable[[sqlite3.Connection], None] | None, guard: Callable[..., int] | None = None,
             cache_kib: int | None = None) -> sqlite3.Connection:
    check_sqlite()
    path = check_case_dir(case_dir) / f"{name}.sqlite"
    if mode != "rwc" and not path.is_file():
        raise CaseStrataError("E_NOT_FOUND", "사건 DB가 없습니다", {"path": str(path)})

    def open_as(open_mode: str) -> sqlite3.Connection:
        try:
            # uri=True is also what lets a later ATTACH 'file:...?mode=ro' be read as a URI.
            opened = sqlite3.connect(f"{path.as_uri()}?mode={open_mode}", uri=True, isolation_level=None,
                                     timeout=timeout_ms / 1000, factory=_Connection)
        except sqlite3.Error as exc:
            raise from_sqlite(exc) or exc
        try:
            opened.execute(f"PRAGMA busy_timeout={timeout_ms:d}")
            if open_mode == "ro":
                opened.execute("PRAGMA query_only=ON")
        except BaseException:
            opened.close()
            raise
        return opened

    if check is not None and mode != "ro":
        # A file that is not ours must stay as it was. Even an idle read-write connection changes a
        # WAL database when it closes (it checkpoints), so the format is looked at read-only first.
        with closing(open_as("ro")) as probe:
            check(probe)
    conn = open_as(mode)
    try:
        if check is not None and mode == "ro":
            check(conn)
        if mode != "ro":
            journal = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if journal.lower() != "wal":
                raise CaseStrataError("E_DB_PATH_UNSAFE", "파일 시스템이 WAL 모드를 거부했습니다",
                                      {"path": str(path), "journal_mode": journal})
            conn.execute(f"PRAGMA synchronous={synchronous}")
        for pragma in schema.REQUIRED_PRAGMAS:
            conn.execute(f"PRAGMA {pragma}")
        if cache_kib:
            conn.execute(f"PRAGMA cache_size=-{cache_kib:d}")
        if guard is not None:
            conn.set_authorizer(guard)
            conn.guard = guard
    except BaseException as exc:
        conn.close()
        if isinstance(exc, sqlite3.DatabaseError):
            raise from_sqlite(exc) or exc
        raise
    return conn


def _role(role: str) -> str:
    if role not in ROLES:
        raise ValueError(f"unknown role: {role!r}")
    return role


def open_evidence(case_dir: str | os.PathLike[str], role: str, *,
                  expect_case_uid: str | None = None) -> sqlite3.Connection:
    def check(conn: sqlite3.Connection) -> None:
        _check_format(conn, "evidence", expect_case_uid)

    if _role(role) == "engine":
        return _connect(case_dir, "evidence", mode="rw", synchronous="NORMAL", timeout_ms=30000, check=check,
                        guard=_authorizer(None, analyze=True), cache_kib=262144)
    return _connect(case_dir, "evidence", mode="ro", synchronous="", timeout_ms=5000, check=check,
                    guard=_authorizer(frozenset()))


def open_analysis(case_dir: str | os.PathLike[str], role: str, *,
                  expect_case_uid: str | None = None) -> sqlite3.Connection:
    """Writes on this connection go through ``immediate()``."""
    def check(conn: sqlite3.Connection) -> None:
        _check_format(conn, "analysis", expect_case_uid)

    if _role(role) == "engine":
        return _connect(case_dir, "analysis", mode="ro", synchronous="", timeout_ms=5000, check=check,
                        guard=_authorizer(frozenset()))
    return _connect(case_dir, "analysis", mode="rw", synchronous="FULL", timeout_ms=5000, check=check,
                    guard=_authorizer(MCP_WRITABLE if role == "mcp" else None))


def open_control(case_dir: str | os.PathLike[str]) -> sqlite3.Connection:
    return _connect(case_dir, "control", mode="rw", synchronous="NORMAL", timeout_ms=5000,
                    check=lambda conn: _check_format(conn, "control", None),
                    guard=_authorizer(None))


def open_admin(case_dir: str | os.PathLike[str], name: str, *, create: bool = False) -> sqlite3.Connection:
    """Unrestricted connection, for creating a case and for migrations only.

    An existing file must be a CaseStrata database of this kind (any schema version); a new file must not exist yet.
    """
    if name not in schema.DATABASES:
        raise ValueError(f"unknown database: {name!r}")
    if create and (Path(os.path.abspath(case_dir)) / f"{name}.sqlite").exists():
        raise FileExistsError(f"{name}.sqlite already exists")
    return _connect(case_dir, name, mode="rwc" if create else "rw", timeout_ms=30000,
                    synchronous="FULL" if name == "analysis" else "NORMAL",
                    check=None if create else lambda conn: read_format(conn, name) and None)


@contextmanager
def immediate(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Write transaction. Takes the write lock at BEGIN, so it waits for busy_timeout instead of
    failing at the first write (a read transaction that upgrades ignores the timeout)."""
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as exc:
        raise from_sqlite(exc) or exc
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


@contextmanager
def reading(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Read transaction: what is read inside sees one state of the database (WAL snapshot). Nested
    in a transaction already open, it is that one. Keep it to one page (design spec 8.2 rule 9): a
    long read keeps the WAL from being checkpointed."""
    if conn.in_transaction:
        yield conn
        return
    conn.execute("BEGIN")
    try:
        yield conn
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")


def backup(conn: sqlite3.Connection, dest: Path) -> None:
    """Copy a live database, including what is still in its WAL, into a new single file."""
    if dest.exists():
        raise FileExistsError(dest)
    try:
        with closing(sqlite3.connect(dest, isolation_level=None)) as target:
            conn.backup(target)
            verdict = target.execute("PRAGMA integrity_check").fetchone()[0]
        if verdict != "ok":
            raise sqlite3.DatabaseError(f"backup failed its integrity check: {verdict}")
    except BaseException:
        # A half-written copy must not sit there looking like a backup.
        for leftover in (dest, dest.with_name(dest.name + "-wal"), dest.with_name(dest.name + "-shm"),
                         dest.with_name(dest.name + "-journal")):
            leftover.unlink(missing_ok=True)
        raise


# Statements a migration file must not run: they would end the runner's transaction, switch off a
# guard, or reach another file. Enforced on the connection, so spelling tricks do not matter.
_MIGRATION_DENIED = frozenset({sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH,
                               sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SAVEPOINT})
# A PRAGMA that takes an argument without changing a setting. SQLite runs it by itself: ALTER TABLE
# ADD COLUMN looks at the existing rows with quick_check('<table>') when the new column has a CHECK.
_MIGRATION_CHECKS = frozenset({"quick_check"})


def _migration_guard(action: int, arg1: str | None, arg2: str | None, *_: object) -> int:
    if action == sqlite3.SQLITE_PRAGMA:
        # A setting is changed by giving the PRAGMA a value, and that is what is refused. A PRAGMA
        # without one changes no setting, and SQLite needs some of them for ordinary statements
        # (FTS5 reads data_version on every write and query of its table).
        harmless = arg2 is None or (arg1 or "").lower() in _MIGRATION_CHECKS
        return sqlite3.SQLITE_OK if harmless else sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_DENY if action in _MIGRATION_DENIED else sqlite3.SQLITE_OK


@contextmanager
def migration_statements(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """While this is active, the admin connection refuses ATTACH, transaction control and any PRAGMA
    that sets a value.

    Only for a connection from open_admin(). A role connection is refused: leaving this block removes
    the authorizer, which would take the role's guard with it.
    """
    if getattr(conn, "guard", None) is not None:
        raise ValueError("migration statements run on an admin connection, not on a role connection")
    conn.set_authorizer(_migration_guard)
    try:
        yield conn
    finally:
        conn.set_authorizer(None)
