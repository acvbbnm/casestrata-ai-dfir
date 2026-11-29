"""Connection factory and case folder creation (docs/spec/05_DESIGN_SPEC.md 3.1 to 3.3).

Every case lives in pytest's temporary folder. Raw ``sqlite3.connect`` calls in this file build
the broken or foreign files the factory has to refuse.
"""
from __future__ import annotations

import os
import re
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from casestrata.core import connect
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import casedir, schema

NOW = "2026-11-27T00:00:00Z"
CASE_UID = "case-0001"
SPEC_DIR = Path(__file__).resolve().parents[1] / "docs" / "spec"
HYPOTHESIS = "insert into inv_hypotheses values(?,?,null,null,'t','s',1,'open',null,'ai',?,?)"
SEAL_KEY = "insert into seal_keys values(1,'scrypt','{}',x'00',x'00',?,null)"
APPROVAL = ("insert into approvals values(?,?,1,'hypothesis','t1',?,null,1,'{}',x'00',x'00','analyst',?,"
            "x'00',x'01')")
JOB = ("insert into jobs(job_uid,type,params_json,requested_by,approval_uid,state,created_at)"
       " values(?,'ingest','{}','human','apr_1','queued',?)")


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    assert casedir.create(folder, CASE_UID) == CASE_UID
    return folder


def code_of(call, *args, **kwargs) -> CaseStrataError:
    with pytest.raises(CaseStrataError) as caught:
        call(*args, **kwargs)
    return caught.value


def denied(conn: sqlite3.Connection, sql: str, args=()) -> None:
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
        conn.execute(sql, args)


def pragma(conn: sqlite3.Connection, name: str):
    return conn.execute(f"pragma {name}").fetchone()[0]


def openers(case: Path) -> dict[str, sqlite3.Connection]:
    return {
        "evidence/engine": connect.open_evidence(case, "engine"),
        "evidence/viewer": connect.open_evidence(case, "viewer"),
        "evidence/mcp": connect.open_evidence(case, "mcp"),
        "analysis/engine": connect.open_analysis(case, "engine"),
        "analysis/viewer": connect.open_analysis(case, "viewer"),
        "analysis/mcp": connect.open_analysis(case, "mcp"),
        "control": connect.open_control(case),
    }


@pytest.fixture
def conns(case):
    opened = openers(case)
    yield opened
    for conn in opened.values():
        conn.close()


# --- case folder ---------------------------------------------------------------------------------

def test_create_makes_three_databases_with_one_case_uid(case):
    assert {p.name for p in case.iterdir()} >= {"evidence.sqlite", "analysis.sqlite", "control.sqlite",
                                                "spool", "exports"}
    with closing(connect.open_evidence(case, "viewer")) as evidence, \
            closing(connect.open_analysis(case, "viewer")) as analysis, \
            closing(connect.open_control(case)) as control:
        assert dict(evidence.execute("select key, value from meta")) == {
            "case_uid": CASE_UID, "generation": "0", "schema_family": "casestrata2.evidence",
            "schema_version": str(schema.SCHEMA_VERSION)}
        assert dict(analysis.execute("select key, value from meta")) == {
            "case_uid": CASE_UID, "schema_family": "casestrata2.analysis",
            "schema_version": str(schema.SCHEMA_VERSION)}
        assert [pragma(c, "user_version") for c in (evidence, analysis, control)] == [schema.SCHEMA_VERSION] * 3


def test_case_uid_is_random_when_not_given(tmp_path):
    first, second = casedir.create(tmp_path / "a"), casedir.create(tmp_path / "b")
    assert first != second and re.fullmatch(r"[0-9a-f]{32}", first)


def test_create_refuses_a_folder_that_already_holds_a_case(case):
    error = code_of(casedir.create, case)
    assert error.code == "E_INVALID_PARAMS" and error.detail["existing"] == ["evidence", "analysis", "control"]


@pytest.mark.parametrize("uid", ["", "has space", "../x", "a" * 65, "-lead", 12])
def test_create_refuses_a_malformed_case_uid(tmp_path, uid):
    assert code_of(casedir.create, tmp_path / "case", uid).code == "E_INVALID_PARAMS"
    assert not (tmp_path / "case").exists()


def test_failed_create_leaves_no_database_behind(tmp_path, monkeypatch):
    real = schema.create

    def fail_on_control(conn, name, meta=None):
        if name == "control":
            raise sqlite3.OperationalError("disk I/O error")
        real(conn, name, meta)

    monkeypatch.setattr(schema, "create", fail_on_control)
    with pytest.raises(sqlite3.OperationalError):
        casedir.create(tmp_path / "case", CASE_UID)
    assert [p.name for p in (tmp_path / "case").iterdir()] == []
    monkeypatch.undo()
    assert casedir.create(tmp_path / "case", CASE_UID) == CASE_UID


def test_schema_create_stamps_the_format_in_the_same_transaction(tmp_path):
    conn = sqlite3.connect(tmp_path / "e.sqlite", isolation_level=None)
    with pytest.raises(ValueError, match="stamped"):
        schema.create(conn, "evidence", {"schema_version": "9"})
    with pytest.raises(ValueError, match="no meta table"):
        schema.create(conn, "control", {"case_uid": "x"})
    with pytest.raises(sqlite3.IntegrityError):  # duplicate key in meta: the DDL before it rolls back too
        schema.create(conn, "evidence", {"case_uid": None})
    assert conn.execute("select count(*) from sqlite_master").fetchone()[0] == 0
    assert pragma(conn, "user_version") == 0
    conn.close()


# --- settings per connection kind ----------------------------------------------------------------

def test_settings_follow_the_spec_table(conns):
    wal, normal, full = "wal", 1, 2
    expected = {
        # journal, synchronous (None: read-only, not ours to set), cache_size, busy_timeout, query_only
        "evidence/engine": (wal, normal, -262144, 30000, 0),
        "evidence/viewer": (wal, None, None, 5000, 1),
        "evidence/mcp": (wal, None, None, 5000, 1),
        "analysis/engine": (wal, None, None, 5000, 1),
        "analysis/viewer": (wal, full, None, 5000, 0),
        "analysis/mcp": (wal, full, None, 5000, 0),
        "control": (wal, normal, None, 5000, 0),
    }
    for key, (journal, synchronous, cache, timeout, query_only) in expected.items():
        conn = conns[key]
        assert pragma(conn, "journal_mode") == journal, key
        assert pragma(conn, "foreign_keys") == 1, key
        assert pragma(conn, "recursive_triggers") == 1, key
        assert pragma(conn, "busy_timeout") == timeout, key
        assert pragma(conn, "query_only") == query_only, key
        if synchronous is not None:
            assert pragma(conn, "synchronous") == synchronous, key
        if cache is not None:
            assert pragma(conn, "cache_size") == cache, key
        assert conn.isolation_level is None, key  # explicit transactions only


def test_spec_table_lists_the_settings_the_factory_applies():
    text = (SPEC_DIR / "05_DESIGN_SPEC.md").read_text(encoding="utf-8")
    table = text.split("### 3.3 연결 팩토리", 1)[1].split("\n- ", 1)[0]
    rows = {line.split("|")[1].strip(): line for line in table.splitlines() if line.startswith("| 증거") or
            line.startswith("| 분석") or line.startswith("| 제어")}
    assert set(rows) == {"증거 DB, 엔진", "증거 DB, 뷰어·MCP", "분석 DB", "제어 DB"}
    for row in rows.values():
        for required in schema.REQUIRED_PRAGMAS:
            assert f"`{required}`" in row
    assert "`cache_size=-262144`" in rows["증거 DB, 엔진"] and "`busy_timeout=30000`" in rows["증거 DB, 엔진"]
    assert "`synchronous=NORMAL`" in rows["증거 DB, 엔진"] and "`synchronous=FULL`" in rows["분석 DB"]
    assert "`mode=ro`" in rows["증거 DB, 뷰어·MCP"] and "`query_only=ON`" in rows["증거 DB, 뷰어·MCP"]


@pytest.mark.parametrize("role", ["", "admin", "ENGINE", None])
def test_unknown_role_is_a_programming_error(case, role):
    with pytest.raises(ValueError):
        connect.open_evidence(case, role)
    with pytest.raises(ValueError):
        connect.open_analysis(case, role)


# --- guards --------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(connect.LOCKED_PRAGMAS - {"journal_mode", "locking_mode", "synchronous"}))
def test_guard_settings_cannot_be_switched_off_afterwards(conns, name):
    for key, conn in conns.items():
        before = pragma(conn, name)
        denied(conn, f"pragma {name}=0")
        denied(conn, f"pragma main.{name}(1)")
        assert pragma(conn, name) == before, key


def test_journal_and_durability_settings_are_locked_too(conns):
    for conn in conns.values():
        before = pragma(conn, "journal_mode"), pragma(conn, "synchronous")
        for statement in ("pragma journal_mode=delete", "pragma synchronous=off", "pragma locking_mode=exclusive"):
            denied(conn, statement)
        assert (pragma(conn, "journal_mode"), pragma(conn, "synchronous")) == before


def test_the_migration_block_cannot_be_used_to_take_a_role_guard_off(case, conns):
    """Leaving migration_statements() removes the authorizer, so it only accepts an admin connection."""
    for key, conn in conns.items():
        with pytest.raises(ValueError, match="admin connection"):
            with connect.migration_statements(conn):
                pass
        denied(conn, "pragma recursive_triggers=off")
        denied(conn, "create table zz(x)")
        assert pragma(conn, "recursive_triggers") == 1, key
    denied(conns["analysis/mcp"], "update meta set value='other' where key='case_uid'")
    with closing(connect.open_admin(case, "analysis")) as admin:
        with connect.migration_statements(admin):
            denied(admin, "pragma recursive_triggers=off")
        admin.execute("pragma recursive_triggers=on")  # the admin connection is unrestricted again afterwards


def test_replace_cannot_rewrite_a_judgment_on_a_factory_connection(conns):
    viewer = conns["analysis/viewer"]
    viewer.execute(SEAL_KEY, (NOW,))
    viewer.execute(APPROVAL, (1, "apr_1", "accept", NOW))
    with pytest.raises(sqlite3.IntegrityError, match="E_IMMUTABLE approvals"):
        viewer.execute("insert or replace into approvals values(2,'apr_1',1,'hypothesis','t1','reject',null,1,"
                       "'{}',x'00',x'00','analyst',?,x'00',x'01')", (NOW,))
    assert viewer.execute("select decision from approvals").fetchall() == [("accept",)]


def test_no_role_connection_changes_the_schema(case, conns):
    triggers = {"evidence": "streams_no_delete", "analysis": "approvals_no_update"}
    for key, conn in conns.items():
        table = "jobs" if key == "control" else "meta"
        column = "state" if key == "control" else "value"
        denied(conn, "create table zz(x)")
        denied(conn, f"create index zz on {table}({column})")
        denied(conn, f"create trigger zz after insert on {table} begin select 1; end")
        denied(conn, f"create view zz as select * from {table}")
        denied(conn, f"alter table {table} add column zz")
        denied(conn, f"alter table {table} rename to zz")
        denied(conn, f"drop table {table}")
        if key != "control":
            denied(conn, f"drop trigger {triggers[key.split('/')[0]]}")
    for name in schema.DATABASES:
        with closing(connect.open_admin(case, name)) as admin:
            objects = {row[0] for row in admin.execute("select name from sqlite_master")}
        assert "zz" not in objects and ("jobs" if name == "control" else "meta") in objects
        assert name == "control" or triggers[name] in objects


def test_engine_can_gather_statistics_but_nothing_else_in_the_schema(conns):
    engine = conns["evidence/engine"]
    engine.execute("analyze")
    assert engine.execute("select count(*) from sqlite_master where name='sqlite_stat1'").fetchone()[0] == 1
    index = engine.execute("select name from sqlite_master where type='index' and tbl_name='events'"
                           " and sql is not null").fetchone()[0]
    denied(engine, f"drop index {index}")
    for key in ("analysis/viewer", "analysis/mcp", "control"):
        denied(conns[key], "analyze")


def test_viewer_and_mcp_cannot_write_evidence(conns):
    for key in ("evidence/viewer", "evidence/mcp", "analysis/engine"):
        conn = conns[key]
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("update meta set value='x' where key='case_uid'")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("insert into meta values('x','y')")
        assert conn.execute("select value from meta where key='case_uid'").fetchone()[0] == CASE_UID


def test_a_read_only_connection_cannot_write_through_an_attached_database(case, conns):
    reader = conns["evidence/mcp"]
    reader.execute(f"attach '{(case / 'analysis.sqlite').as_uri()}?mode=rw' as an")
    with pytest.raises(sqlite3.DatabaseError):
        reader.execute("update an.meta set value='x' where key='case_uid'")
    assert conns["analysis/viewer"].execute("select value from meta where key='case_uid'").fetchone()[0] == CASE_UID


def test_analysis_connection_reads_attached_evidence_and_never_writes_it(case, conns):
    conns["evidence/engine"].execute("update meta set value='7' where key='generation'")
    evidence_uri = (case / "evidence.sqlite").as_uri()
    for key, mode in (("analysis/viewer", "ro"), ("analysis/mcp", "ro"), ("analysis/viewer", "rw")):
        conn = conns[key]
        conn.execute(f"attach '{evidence_uri}?mode={mode}' as ev")  # the URI form needs uri=True
        assert conn.execute("select value from ev.meta where key='generation'").fetchone()[0] == "7"
        denied(conn, "update ev.meta set value='8' where key='generation'")
        denied(conn, "delete from ev.streams")
        conn.execute("detach ev")
    assert conns["evidence/viewer"].execute("select value from meta where key='generation'").fetchone()[0] == "7"


def writers_in_the_data_model() -> dict[str, str]:
    """Table -> text of the "쓰는 주체" column in chapter 4 of the data model document."""
    chapter = (SPEC_DIR / "03_ERD_DATA_MODEL.md").read_text(encoding="utf-8")
    chapter = chapter.split("\n## 4. ", 1)[1].split("\n## 5. ", 1)[0]
    out = {}
    for line in chapter.splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) >= 5 and re.fullmatch(r"`\w+`", cells[1]):
            out[cells[1].strip("`")] = cells[3]
    return out


def test_mcp_writable_tables_are_the_ones_the_data_model_gives_to_mcp(case):
    writers = writers_in_the_data_model()
    with closing(connect.open_analysis(case, "viewer")) as conn:
        tables = {row[0] for row in conn.execute("select name from sqlite_master where type='table'")}
    assert set(writers) == tables
    documented = {table for table, who in writers.items() if "MCP" in who or "검사기" in who}
    assert documented == connect.MCP_WRITABLE
    assert tables - connect.MCP_WRITABLE == {"meta", "seal_keys", "approvals", "inv_reviews", "candidate_reviews",
                                             "report_snapshots", "saved_searches"}


def test_mcp_writes_the_ai_ledger_and_nothing_a_human_decides(conns):
    mcp, viewer = conns["analysis/mcp"], conns["analysis/viewer"]
    mcp.execute(HYPOTHESIS, (1, "h1", NOW, NOW))
    mcp.execute("update inv_hypotheses set title='t2' where hypothesis_id=1")
    mcp.execute("insert into causal_chains(chain_id,chain_uid,name,origin,created_at,updated_at)"
                " values(1,'c1','n','ai',?,?)", (NOW, NOW))
    mcp.execute("delete from causal_chains where chain_id=1")

    viewer.execute(SEAL_KEY, (NOW,))
    viewer.execute(APPROVAL, (1, "apr_1", "accept", NOW))
    denied(mcp, SEAL_KEY, (NOW,))
    denied(mcp, APPROVAL, (2, "apr_2", "accept", NOW))
    denied(mcp, "update approvals set decision='reject'")
    denied(mcp, "delete from approvals")
    denied(mcp, "insert into inv_reviews default values")
    denied(mcp, "delete from inv_reviews")
    denied(mcp, "insert into candidate_reviews(approval_uid,candidate_uid,decision,reason,created_at)"
                " values('apr_1','cand_1','linked',null,?)", (NOW,))
    denied(mcp, "insert into report_snapshots default values")
    denied(mcp, "insert into saved_searches default values")
    denied(mcp, "update meta set value='other' where key='case_uid'")
    denied(mcp, "delete from seal_keys")
    assert viewer.execute("select count(*) from approvals").fetchone()[0] == 1


def test_mcp_cannot_reach_a_human_table_through_a_trigger_of_its_own(conns):
    mcp, viewer = conns["analysis/mcp"], conns["analysis/viewer"]
    viewer.execute(SEAL_KEY, (NOW,))
    # A trigger on a table of the case database cannot even be created ...
    denied(mcp, "create temp trigger on_ledger after insert on inv_hypotheses begin select 1; end")
    # ... and one on the connection's own temp table is created, but its body is checked when it fires.
    mcp.execute("create temp table scratch(x)")
    mcp.execute("create temp trigger sneak after insert on scratch begin delete from seal_keys; end")
    mcp.execute("create temp trigger rewrite after insert on scratch"
                " begin update meta set value='other' where key='case_uid'; end")
    denied(mcp, "insert into scratch values(1)")
    assert mcp.execute("select count(*) from scratch").fetchone()[0] == 0
    assert viewer.execute("select count(*) from seal_keys").fetchone()[0] == 1
    assert viewer.execute("select value from meta where key='case_uid'").fetchone()[0] == CASE_UID
    # The same trigger writing a table MCP may write is fine: the guard is about the table, not the trigger.
    mcp.execute("drop trigger sneak")
    mcp.execute("drop trigger rewrite")
    mcp.execute("create temp trigger note after insert on scratch"
                " begin insert into inv_hypotheses values(9,'h9',null,null,'t','s',1,'open',null,'ai','n','n'); end")
    mcp.execute("insert into scratch values(1)")
    assert viewer.execute("select hypothesis_uid from inv_hypotheses").fetchall() == [("h9",)]


def test_control_queue_is_writable_by_every_process(conns):
    control = conns["control"]
    with connect.immediate(control):
        control.execute(JOB, ("job_1", NOW))
    assert control.execute("select state from jobs").fetchall() == [("queued",)]


# --- refusing files that are not ours --------------------------------------------------------------

def test_missing_database_is_not_found_and_is_not_created(tmp_path):
    (tmp_path / "empty").mkdir()
    for call, args in ((connect.open_evidence, ("engine",)), (connect.open_analysis, ("viewer",)),
                       (connect.open_control, ())):
        assert code_of(call, tmp_path / "empty", *args).code == "E_NOT_FOUND"
    assert list((tmp_path / "empty").iterdir()) == []
    with pytest.raises(CaseStrataError):
        connect.open_admin(tmp_path / "empty", "analysis")
    with pytest.raises(ValueError):
        connect.open_admin(tmp_path / "empty", "report")


def test_atlas_database_is_refused_and_left_exactly_as_it_was(tmp_path):
    folder = tmp_path / "v1"
    folder.mkdir()
    for name in ("evidence", "analysis", "control"):
        with closing(sqlite3.connect(folder / f"{name}.sqlite")) as v1:
            v1.execute("create table events(id integer primary key, raw_json text)")
            v1.execute("create table meta(k text, v text)")
            v1.commit()
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    for call, args in ((connect.open_evidence, ("engine",)), (connect.open_evidence, ("viewer",)),
                       (connect.open_analysis, ("viewer",)), (connect.open_analysis, ("mcp",)),
                       (connect.open_control, ()), (connect.open_admin, ("evidence",)),
                       (connect.open_admin, ("control",))):
        error = code_of(call, folder, *args)
        assert error.code == "E_SCHEMA_UNSUPPORTED", call.__name__
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == before  # not even switched to WAL


def test_atlas_database_left_by_a_crash_is_refused_without_being_checkpointed(tmp_path):
    """Evidence Atlas ran in WAL mode. After a crash the committed rows sit in the -wal file, and a read-write
    connection that merely opens and closes would fold them into the main file."""
    live, crashed = tmp_path / "live", tmp_path / "crashed"
    live.mkdir()
    crashed.mkdir()
    for name in schema.DATABASES:
        writer = sqlite3.connect(live / f"{name}.sqlite", isolation_level=None)
        writer.execute("pragma journal_mode=wal")
        writer.execute("create table events(id integer primary key, raw_json text)")
        writer.executemany("insert into events(raw_json) values(?)", [("x" * 500,)] * 200)
        for suffix in ("", "-wal"):  # copied while the writer still holds them: what a killed process leaves
            (crashed / f"{name}.sqlite{suffix}").write_bytes((live / f"{name}.sqlite{suffix}").read_bytes())
        writer.close()
    before = {p.name: p.read_bytes() for p in crashed.iterdir()}
    assert all(len(before[f"{name}.sqlite-wal"]) > 100_000 for name in schema.DATABASES)
    for call, args in ((connect.open_evidence, ("engine",)), (connect.open_evidence, ("viewer",)),
                       (connect.open_analysis, ("viewer",)), (connect.open_analysis, ("mcp",)),
                       (connect.open_analysis, ("engine",)), (connect.open_control, ()),
                       (connect.open_admin, ("evidence",)), (connect.open_admin, ("analysis",)),
                       (connect.open_admin, ("control",))):
        assert code_of(call, crashed, *args).code == "E_SCHEMA_UNSUPPORTED", (call.__name__, args)
    after = {p.name: p.read_bytes() for p in crashed.iterdir() if not p.name.endswith("-shm")}
    assert after == before  # main files and -wal files byte for byte; only a -shm index may have appeared


def test_meta_values_that_are_not_text_are_not_ours(case):
    with closing(connect.open_admin(case, "evidence")) as admin:
        admin.execute("update meta set value=x'00ff' where key='schema_family'")
    error = code_of(connect.open_evidence, case, "viewer")
    assert error.code == "E_SCHEMA_UNSUPPORTED" and error.detail["found_family"] is None
    with closing(connect.open_admin(case, "analysis")) as admin:
        admin.execute("update meta set value=x'6361' where key='case_uid'")
    assert code_of(connect.open_analysis, case, "viewer", expect_case_uid=CASE_UID).code == "E_SCHEMA_UNSUPPORTED"
    error.body() and error.to_mcp()  # the body is serialisable


def test_a_file_that_is_not_a_database_is_refused_untouched(tmp_path):
    folder = tmp_path / "junk"
    folder.mkdir()
    (folder / "evidence.sqlite").write_bytes(b"MZ\x90\x00 not sqlite at all " * 64)
    before = (folder / "evidence.sqlite").read_bytes()
    assert code_of(connect.open_evidence, folder, "engine").code == "E_SCHEMA_UNSUPPORTED"
    assert code_of(connect.open_evidence, folder, "mcp").code == "E_SCHEMA_UNSUPPORTED"
    assert (folder / "evidence.sqlite").read_bytes() == before
    assert [p.name for p in folder.iterdir()] == ["evidence.sqlite"]


def test_databases_of_the_wrong_kind_are_refused(case, tmp_path):
    swapped = tmp_path / "swapped"
    swapped.mkdir()
    (swapped / "evidence.sqlite").write_bytes((case / "analysis.sqlite").read_bytes())
    (swapped / "analysis.sqlite").write_bytes((case / "evidence.sqlite").read_bytes())
    (swapped / "control.sqlite").write_bytes((case / "analysis.sqlite").read_bytes())
    error = code_of(connect.open_evidence, swapped, "viewer")
    assert error.code == "E_SCHEMA_UNSUPPORTED" and error.detail["found_family"] == "casestrata2.analysis"
    assert code_of(connect.open_analysis, swapped, "viewer").code == "E_SCHEMA_UNSUPPORTED"
    assert code_of(connect.open_control, swapped).code == "E_SCHEMA_UNSUPPORTED"


def set_version(case: Path, name: str, version: int) -> None:
    with closing(connect.open_admin(case, name)) as admin:
        if name in schema.FAMILIES:
            admin.execute("update meta set value=? where key='schema_version'", (str(version),))
        admin.execute(f"pragma user_version={version}")


@pytest.mark.parametrize("name,call,args", [("evidence", connect.open_evidence, ("viewer",)),
                                            ("analysis", connect.open_analysis, ("mcp",)),
                                            ("control", connect.open_control, ())])
def test_other_schema_versions_are_refused_with_the_action_to_take(case, name, call, args):
    set_version(case, name, schema.SCHEMA_VERSION + 1)
    error = code_of(call, case, *args)
    assert error.code == "E_SCHEMA_UNSUPPORTED"
    assert error.detail == {"database": name, "found": schema.SCHEMA_VERSION + 1,
                            "supported": schema.SCHEMA_VERSION, "action": "upgrade"}
    set_version(case, name, 0)
    assert code_of(call, case, *args).detail["action"] == "migrate"


def test_half_stamped_databases_are_refused(case):
    """meta.schema_version and user_version are stamped together. A file where they differ was not
    written by us in one piece, whichever of the two happens to be the current number."""
    with closing(connect.open_admin(case, "evidence")) as admin:
        # user_version stays current, so nothing but the comparison of the two can refuse this.
        admin.execute("update meta set value=? where key='schema_version'", (str(schema.SCHEMA_VERSION + 1),))
    error = code_of(connect.open_evidence, case, "engine")
    assert error.code == "E_SCHEMA_UNSUPPORTED" and "다릅니다" in error.message
    assert error.detail["meta"] == str(schema.SCHEMA_VERSION + 1)
    assert error.detail["user_version"] == schema.SCHEMA_VERSION
    assert code_of(connect.open_admin, case, "evidence").code == "E_SCHEMA_UNSUPPORTED"  # no way in to "repair" it
    with closing(connect.open_admin(case, "analysis")) as admin:
        admin.execute("delete from meta where key='case_uid'")
    error = code_of(connect.open_analysis, case, "viewer")
    assert error.code == "E_SCHEMA_UNSUPPORTED" and "case_uid" in error.message


def test_case_uid_is_compared_when_the_caller_expects_one(case):
    for call, role in ((connect.open_evidence, "engine"), (connect.open_evidence, "mcp"),
                       (connect.open_analysis, "engine"), (connect.open_analysis, "viewer")):
        call(case, role, expect_case_uid=CASE_UID).close()
        error = code_of(call, case, role, expect_case_uid="case-0002")
        assert error.code == "E_CASE_MISMATCH"
        assert error.detail["expected"] == "case-0002" and error.detail["found"] == CASE_UID


# --- SQLite build ----------------------------------------------------------------------------------

def test_old_sqlite_is_refused():
    error = code_of(connect.check_sqlite, (3, 42, 0))
    assert error.code == "E_UNSUPPORTED_SQLITE" and error.detail == {"found": "3.42.0", "required": "3.43.0"}
    connect.check_sqlite((3, 43, 0))
    connect.check_sqlite()


def test_sqlite_without_fts5_or_json_is_refused():
    class Crippled:
        def __init__(self, missing):
            self.missing = missing

        def execute(self, sql):
            if any(word in sql for word in self.missing):
                raise sqlite3.OperationalError("no such module")

    error = code_of(connect.check_sqlite, (3, 50, 0), Crippled(["fts5"]))
    assert error.code == "E_UNSUPPORTED_SQLITE" and error.detail == {"missing": ["FTS5"]}
    assert code_of(connect.check_sqlite, (3, 50, 0), Crippled(["fts5", "json"])).detail == {"missing": ["FTS5", "JSON"]}
    connect.check_sqlite((3, 50, 0), Crippled([]))


def test_startup_check_runs_before_any_database_is_opened(case, monkeypatch):
    monkeypatch.setattr(connect, "_sqlite_checked", False)
    monkeypatch.setattr(connect, "MIN_SQLITE", (99, 0, 0))
    assert code_of(connect.open_evidence, case, "viewer").code == "E_UNSUPPORTED_SQLITE"
    assert code_of(connect.open_control, case).code == "E_UNSUPPORTED_SQLITE"


# --- where a case may live ---------------------------------------------------------------------------

LOCAL, REMOTE = 3, 4


def drive_types(**kinds):
    return lambda root: kinds.get(root[0].lower(), LOCAL)


@pytest.mark.parametrize("path,reason", [
    (r"\\fileserver\cases\a", "UNC path"),
    (r"\\?\UNC\fileserver\cases\a", "UNC path"),
    (r"\\192.168.0.5\c$\cases\a", "UNC path"),
    (r"Z:\cases\a", "network drive"),
    (r"C:\Users\kim\OneDrive\cases\a", "synced folder (OneDrive)"),
    (r"C:\Users\kim\OneDrive - Contoso\cases\a", "synced folder (OneDrive - Contoso)"),
    (r"C:\Users\kim\Dropbox\cases\a", "synced folder (Dropbox)"),
    (r"D:\Google Drive\cases\a", "synced folder (Google Drive)"),
    (r"D:\sync\work\cases\a", "%OneDriveCommercial%"),
    (r"d:\SYNC\WORK", "%OneDriveCommercial%"),
])
def test_windows_paths_that_cannot_hold_a_case(path, reason):
    env = {"OneDriveCommercial": r"D:\Sync\Work"}
    assert reason in connect.windows_path_reason(PureWindowsPath(path), env, drive_types(z=REMOTE))


@pytest.mark.parametrize("path", [
    r"C:\dev\cases\a\work", r"\\?\C:\dev\cases\a", r"D:\sync\workshop\a", r"C:\onedrive-notes\a",
    r"C:\Users\kim\Documents\Dropbox export\a",
])
def test_local_windows_paths_are_accepted(path):
    env = {"OneDriveCommercial": r"D:\Sync\Work", "OneDrive": ""}
    assert connect.windows_path_reason(PureWindowsPath(path), env, drive_types(z=REMOTE)) is None


MOUNTS = """\
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
tmpfs /run tmpfs rw 0 0
nas:/export /mnt/nas nfs4 rw,vers=4.2 0 0
/dev/sdb1 /mnt/nas/local\\040disk ext4 rw 0 0
//srv/share /mnt/smb cifs rw 0 0
"""


@pytest.mark.parametrize("path,reason", [
    ("/mnt/nas/cases/a", "network file system (nfs4)"),
    ("/mnt/smb", "network file system (cifs)"),
    ("/home/kim/Dropbox/cases/a", "synced folder (Dropbox)"),
    ("/home/kim/cases/a", None),
    ("/mnt/nas/local disk/cases/a", None),  # a local disk mounted below a network mount wins
    ("/mnt/nasty/a", None),
])
def test_posix_paths(path, reason):
    assert connect.posix_path_reason(PurePosixPath(path), {}, MOUNTS) == (
        f"inside a {reason}" if reason and reason.startswith("synced") else reason)


def test_unsafe_case_folder_is_refused_by_every_entry_point(case, monkeypatch):
    monkeypatch.setenv("OneDrive", str(case.parent))
    for call, args in ((connect.open_evidence, ("engine",)), (connect.open_analysis, ("viewer",)),
                       (connect.open_control, ()), (connect.open_admin, ("analysis",)),
                       (casedir.create, ())):
        error = code_of(call, case, *args)
        assert error.code == "E_DB_PATH_UNSAFE" and "OneDrive" in error.detail["reason"]
    assert not (case.parent / "new").exists()
    assert code_of(casedir.create, case.parent / "new").code == "E_DB_PATH_UNSAFE"
    assert not (case.parent / "new").exists()


def link_folder(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            pytest.skip("cannot create a symlink here")
        # A junction needs no privilege, and it is what this kind of redirect usually is on Windows.
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


def test_a_link_into_a_synced_folder_is_followed(tmp_path, monkeypatch):
    synced, link = tmp_path / "synced", tmp_path / "link"
    synced.mkdir()
    link_folder(link, synced)
    assert connect.check_case_dir(link / "case") == link / "case"  # a link as such is fine
    monkeypatch.setenv("OneDrive", str(synced))
    error = code_of(connect.check_case_dir, link / "case")
    assert error.code == "E_DB_PATH_UNSAFE" and error.detail["path"] == str(synced / "case")
    assert code_of(casedir.create, link / "case").code == "E_DB_PATH_UNSAFE"
    assert list(synced.iterdir()) == []


@pytest.mark.skipif(os.name != "nt", reason="the \\\\?\\ prefix is a Windows path form")
def test_extended_length_prefix_is_accepted_and_means_the_same_folder(tmp_path):
    prefixed = "\\\\?\\" + str(tmp_path / "case")
    assert connect.check_case_dir(prefixed) == tmp_path / "case"
    assert casedir.create(prefixed, CASE_UID) == CASE_UID
    for path in (prefixed, tmp_path / "case"):
        with closing(connect.open_evidence(path, "viewer", expect_case_uid=CASE_UID)) as conn:
            assert conn.execute("select value from meta where key='generation'").fetchone()[0] == "0"
    assert code_of(connect.check_case_dir, "\\\\?\\UNC\\server\\share\\case").code == "E_DB_PATH_UNSAFE"


# --- write transactions and backup -------------------------------------------------------------------

def test_immediate_commits_or_rolls_back_as_a_whole(conns):
    viewer, reader = conns["analysis/viewer"], conns["analysis/engine"]
    with connect.immediate(viewer):
        viewer.execute(HYPOTHESIS, (1, "h1", NOW, NOW))
    with pytest.raises(RuntimeError):
        with connect.immediate(viewer):
            viewer.execute(HYPOTHESIS, (2, "h2", NOW, NOW))
            raise RuntimeError("handler failed")
    assert not viewer.in_transaction
    assert reader.execute("select hypothesis_uid from inv_hypotheses").fetchall() == [("h1",)]


def test_a_second_writer_gets_busy_retry_instead_of_a_raw_error(conns):
    viewer, mcp = conns["analysis/viewer"], conns["analysis/mcp"]
    mcp.execute("pragma busy_timeout=0")
    with connect.immediate(viewer):
        viewer.execute(HYPOTHESIS, (1, "h1", NOW, NOW))
        error = code_of(connect.immediate(mcp).__enter__)
        assert error.code == "E_BUSY_RETRY" and error.retryable is True
    with connect.immediate(mcp):
        mcp.execute(HYPOTHESIS, (2, "h2", NOW, NOW))


def test_backup_holds_what_is_still_in_the_wal(case, tmp_path, conns):
    viewer = conns["analysis/viewer"]
    viewer.execute(HYPOTHESIS, (1, "h1", NOW, NOW))  # committed, but only in analysis.sqlite-wal so far
    assert (case / "analysis.sqlite-wal").stat().st_size > 0
    dest = tmp_path / "copy.sqlite"
    connect.backup(viewer, dest)
    with closing(sqlite3.connect(dest)) as copy:
        assert copy.execute("select hypothesis_uid from inv_hypotheses").fetchall() == [("h1",)]
        assert copy.execute("select value from meta where key='case_uid'").fetchone()[0] == CASE_UID
    with pytest.raises(FileExistsError):
        connect.backup(viewer, dest)
    assert dest.exists()  # refusing to overwrite does not remove what was there


def test_a_backup_that_fails_half_way_leaves_no_file(tmp_path):
    class DiskFull:
        def backup(self, target):
            target.execute("create table copied_so_far(x)")
            raise sqlite3.OperationalError("database or disk is full")

    dest = tmp_path / "backups" / "analysis.v1.sqlite"
    dest.parent.mkdir()
    with pytest.raises(sqlite3.OperationalError, match="disk is full"):
        connect.backup(DiskFull(), dest)
    assert list(dest.parent.iterdir()) == []
