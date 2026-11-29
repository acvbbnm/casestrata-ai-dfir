"""Migration runner (docs/spec/05_DESIGN_SPEC.md chapter 15).

The runner is exercised with migration files written into pytest's temporary folder. They are
numbered from the version after the packaged one, so these tests keep working when real
migrations are added. The packaged set is checked for consistency with ``SCHEMA_VERSION``.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import casedir, migrate, schema

NOW = "2026-11-27T00:00:00Z"
CASE_UID = "case-0001"
V0 = schema.SCHEMA_VERSION      # what casedir.create() makes
V1, V2 = V0 + 1, V0 + 2         # the two versions the test migrations lead to
HYPOTHESIS = "insert into inv_hypotheses values(1,'h1',null,null,'t','s',1,'open',null,'ai',?,?)"
SNAPSHOT = ("insert into report_snapshots(template_id,sha256,codec,body,renderer_version,generation,created_at)"
            " values('kisa',x'00',0,?,'1',1,?)")

ADD_ANALYSIS_COLUMN = "-- db: analysis\nALTER TABLE inv_hypotheses ADD COLUMN triage_note TEXT;\n"
ADD_EVIDENCE_TABLE = ("-- db: evidence\nCREATE TABLE stream_notes (\n  stream_id INTEGER PRIMARY KEY"
                      " REFERENCES streams(stream_id),\n  note TEXT NOT NULL\n);\n"
                      "CREATE TRIGGER stream_notes_no_update BEFORE UPDATE ON stream_notes\nBEGIN\n"
                      "  SELECT RAISE(ABORT, 'E_IMMUTABLE stream note');\nEND;\n")


@pytest.fixture
def case(tmp_path) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, CASE_UID)
    with closing(connect.open_analysis(folder, "viewer")) as conn:
        conn.execute(HYPOTHESIS, (NOW, NOW))
    return folder


def write(tmp_path: Path, files: dict[str, str]) -> Path:
    """``{n}`` in a file name is the version number counted from the packaged one: {1} is the next."""
    folder = tmp_path / "migrations"
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        numbered = name.format(*[f"{V0 + offset:04d}" for offset in range(4)])
        (folder / numbered).write_text(text, encoding="utf-8")
    return folder


def load(tmp_path: Path, files: dict[str, str]) -> tuple[migrate.Migration, ...]:
    return migrate.load(write(tmp_path, files), after=V0)


def two_steps(tmp_path: Path) -> tuple[migrate.Migration, ...]:
    return load(tmp_path, {"{1}_add_triage_note.sql": ADD_ANALYSIS_COLUMN,
                           "{2}_add_stream_notes.sql": ADD_EVIDENCE_TABLE})


def columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [row[1] for row in conn.execute(f"pragma table_info({table})")]


def at(version: int) -> dict[str, int]:
    return dict.fromkeys(schema.DATABASES, version)


# --- the packaged set --------------------------------------------------------------------------

def test_packaged_migrations_match_the_schema_version():
    packaged = migrate.load()
    assert [m.version for m in packaged] == list(range(migrate.BASE_VERSION + 1, schema.SCHEMA_VERSION + 1))
    assert schema.SCHEMA_VERSION == migrate.BASE_VERSION + len(packaged)


def schema_of(folder: Path) -> dict[str, list[tuple]]:
    """Every table, index and trigger of the three databases, as SQLite keeps them."""
    out = {}
    for name in schema.DATABASES:
        with closing(connect.open_admin(folder, name)) as conn:
            out[name] = conn.execute("select type, name, tbl_name, sql from sqlite_master order by type, name").fetchall()
    return out


def test_a_case_from_the_first_schema_migrates_to_what_a_new_case_is(tmp_path, monkeypatch):
    """The packaged migrations and schema/*.sql must tell the same story: a case made from the DDL
    as it was at version 1 (migrations/baseline) and migrated has the schema of a case made today."""
    baseline = Path(migrate.__file__).parent / "migrations" / "baseline"
    old = tmp_path / "old"
    with monkeypatch.context() as patch:
        patch.setattr(schema, "SCHEMA_VERSION", migrate.BASE_VERSION)
        patch.setattr(schema, "ddl", lambda name: (baseline / f"{name}.sql").read_text(encoding="utf-8"))
        casedir.create(old, CASE_UID)
    new = tmp_path / "new"
    casedir.create(new, CASE_UID)
    assert migrate.versions(old) == at(migrate.BASE_VERSION)
    assert schema_of(old) != schema_of(new)  # the baseline really is the older schema

    done = migrate.migrate(old)
    assert [(step.database, step.from_version, step.to_version) for step in done] == [
        (name, migrate.BASE_VERSION, schema.SCHEMA_VERSION) for name in migrate.ORDER]
    assert migrate.versions(old) == at(schema.SCHEMA_VERSION) == migrate.versions(new)
    assert schema_of(old) == schema_of(new)
    with closing(connect.open_evidence(old, "engine", expect_case_uid=CASE_UID)) as conn:
        plan = conn.execute("explain query plan select stream_id from streams where sha256 = x'00'").fetchall()
        assert "streams_sha256" in plan[0][3]


def test_the_packaged_target_must_agree_with_the_packaged_files(case, monkeypatch):
    monkeypatch.setattr(schema, "SCHEMA_VERSION", schema.SCHEMA_VERSION + 1)  # raised without adding a file
    with pytest.raises(RuntimeError, match="SCHEMA_VERSION"):
        migrate.migrate(case)
    assert not (case / "backups").exists()


def test_a_current_case_needs_nothing(case):
    assert migrate.versions(case) == at(V0)
    assert migrate.migrate(case) == []
    assert migrate.migrate(case, migrations=()) == []
    assert not (case / "backups").exists()


# --- applying ----------------------------------------------------------------------------------

def test_migrations_apply_in_order_and_every_database_ends_on_the_same_version(case, tmp_path, monkeypatch):
    done = migrate.migrate(case, migrations=two_steps(tmp_path))
    assert [(a.database, a.from_version, a.to_version) for a in done] == [
        ("analysis", V0, V2), ("evidence", V0, V2), ("control", V0, V2)]
    assert migrate.versions(case) == at(V2)

    monkeypatch.setattr(schema, "SCHEMA_VERSION", V2)  # as if this executable shipped those two files
    with closing(connect.open_analysis(case, "viewer", expect_case_uid=CASE_UID)) as analysis:
        assert "triage_note" in columns(analysis, "inv_hypotheses")
        assert analysis.execute("select hypothesis_uid, triage_note from inv_hypotheses").fetchall() == [("h1", None)]
        assert analysis.execute("select value from meta where key='schema_version'").fetchone()[0] == str(V2)
    with closing(connect.open_evidence(case, "engine")) as evidence:
        assert columns(evidence, "stream_notes") == ["stream_id", "note"]
        assert evidence.execute("select count(*) from sqlite_master where name='stream_notes_no_update'"
                                ).fetchone()[0] == 1
    connect.open_control(case).close()
    assert migrate.migrate(case, migrations=two_steps(tmp_path)) == []


def test_a_column_with_a_check_can_be_added_and_existing_rows_are_checked(case, tmp_path, monkeypatch):
    """SQLite verifies the rows already there with ``PRAGMA quick_check('<table>')`` of its own. The
    runner's connection refuses PRAGMAs a file sets, and must not take this one for one of them."""
    broken = load(tmp_path / "broken", {
        "{1}_bad_default.sql": "-- db: analysis\nALTER TABLE inv_hypotheses ADD COLUMN level INTEGER"
                               " NOT NULL DEFAULT 5 CHECK (level < 3);\n"})
    with pytest.raises(sqlite3.DatabaseError, match="CHECK constraint failed"):
        migrate.migrate(case, migrations=broken)
    assert migrate.versions(case) == at(V0)

    added = load(tmp_path / "added", {
        "{1}_add_pinned.sql": "-- db: analysis\nALTER TABLE inv_hypotheses ADD COLUMN pinned INTEGER"
                              " NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1));\n"})
    migrate.migrate(case, migrations=added)
    assert migrate.versions(case) == at(V1)
    monkeypatch.setattr(schema, "SCHEMA_VERSION", V1)
    with closing(connect.open_analysis(case, "viewer")) as analysis:
        assert analysis.execute("select hypothesis_uid, pinned from inv_hypotheses").fetchall() == [("h1", 0)]
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            analysis.execute("update inv_hypotheses set pinned=2")


def test_a_migration_can_write_and_query_full_text_tables(case, tmp_path, monkeypatch):
    """FTS5 reads ``PRAGMA data_version`` by itself on every write and query of its table."""
    files = {"{1}_note_search.sql": (
        "-- db: evidence\n"
        "CREATE VIRTUAL TABLE note_fts USING fts5(text);\n"
        "INSERT INTO note_fts(rowid, text) VALUES (1, 'first note');\n"
        "INSERT INTO note_fts(rowid, text) VALUES (2, 'second note');\n"
        "CREATE TABLE note_hits AS SELECT rowid AS id FROM note_fts WHERE note_fts MATCH 'second';\n"
        "INSERT INTO raw_fts(raw_fts) VALUES('optimize');\n"
        "INSERT INTO raw_fts(raw_fts, rank) VALUES('merge', 16);\n")}
    migrate.migrate(case, migrations=load(tmp_path, files))
    assert migrate.versions(case) == at(V1)
    monkeypatch.setattr(schema, "SCHEMA_VERSION", V1)
    with closing(connect.open_evidence(case, "viewer")) as evidence:
        assert evidence.execute("select id from note_hits").fetchall() == [(2,)]
        assert evidence.execute("select rowid from note_fts where note_fts match 'note' order by rowid"
                                ).fetchall() == [(1,), (2,)]


def test_analysis_is_backed_up_before_it_changes_and_the_backup_is_the_old_database(case, tmp_path):
    done = {a.database: a for a in migrate.migrate(case, migrations=two_steps(tmp_path))}
    backup = done["analysis"].backup
    assert backup == case / "backups" / f"analysis.v{V0}.sqlite"
    assert done["evidence"].backup is None and done["control"].backup is None
    with closing(sqlite3.connect(backup)) as old:
        assert "triage_note" not in columns(old, "inv_hypotheses")
        assert old.execute("select hypothesis_uid from inv_hypotheses").fetchall() == [("h1",)]
        assert dict(old.execute("select key, value from meta"))["schema_version"] == str(V0)
        assert old.execute("pragma user_version").fetchone()[0] == V0
        assert old.execute("pragma integrity_check").fetchone()[0] == "ok"


def test_an_earlier_backup_is_never_overwritten(case, tmp_path):
    (case / "backups").mkdir()
    (case / "backups" / f"analysis.v{V0}.sqlite").write_bytes(b"kept")
    done = migrate.migrate(case, migrations=two_steps(tmp_path))
    assert done[0].backup == case / "backups" / f"analysis.v{V0}.1.sqlite"
    assert (case / "backups" / f"analysis.v{V0}.sqlite").read_bytes() == b"kept"


def test_a_failing_migration_leaves_the_database_exactly_at_the_old_version(case, tmp_path):
    broken = load(tmp_path, {
        "{1}_half_done.sql": "-- db: analysis\nALTER TABLE inv_hypotheses ADD COLUMN triage_note TEXT;\n"
                             "ALTER TABLE no_such_table ADD COLUMN x TEXT;\n"})
    with pytest.raises(sqlite3.OperationalError, match="no_such_table"):
        migrate.migrate(case, migrations=broken)
    assert migrate.versions(case) == at(V0)
    with closing(connect.open_analysis(case, "viewer")) as analysis:
        assert "triage_note" not in columns(analysis, "inv_hypotheses")
        assert analysis.execute("select count(*) from inv_hypotheses").fetchone()[0] == 1
        assert analysis.execute("pragma foreign_keys").fetchone()[0] == 1


def test_a_migration_that_leaves_dangling_references_is_rolled_back(case, tmp_path):
    with closing(connect.open_analysis(case, "viewer")) as analysis:
        analysis.execute("insert into inv_expectations values(1,'e1',1,'free-form','expect_absent',null,'{}',"
                         "'{\"q\":1}','ai',?)", (NOW,))
    dangling = load(tmp_path, {"{1}_drop_parent_rows.sql": "-- db: analysis\nDELETE FROM inv_hypotheses;\n"})
    with pytest.raises(sqlite3.IntegrityError, match="dangling foreign keys"):
        migrate.migrate(case, migrations=dangling)
    assert migrate.versions(case)["analysis"] == V0
    with closing(connect.open_analysis(case, "viewer")) as analysis:
        assert analysis.execute("select count(*) from inv_hypotheses").fetchone()[0] == 1


def test_a_run_that_stopped_between_databases_resumes(case, tmp_path):
    steps = two_steps(tmp_path)
    with closing(connect.open_admin(case, "analysis")) as admin:
        migrate._apply(admin, "analysis", steps, V2)
    assert migrate.versions(case) == {"evidence": V0, "analysis": V2, "control": V0}
    done = migrate.migrate(case, migrations=steps)
    assert [a.database for a in done] == ["evidence", "control"]
    assert migrate.versions(case) == at(V2)
    assert not (case / "backups").exists()  # analysis was already done, so nothing of it changed


def test_migration_waits_for_a_writer_and_reports_busy(case, tmp_path, monkeypatch):
    real = connect._connect

    def impatient(*args, **kwargs):
        kwargs["timeout_ms"] = 0
        return real(*args, **kwargs)

    monkeypatch.setattr(connect, "_connect", impatient)
    with closing(sqlite3.connect(case / "analysis.sqlite", isolation_level=None)) as holder:
        holder.execute("begin immediate")
        with pytest.raises(CaseStrataError) as caught:
            migrate.migrate(case, migrations=two_steps(tmp_path))
        holder.execute("rollback")
    assert caught.value.code == "E_BUSY_RETRY"
    assert migrate.versions(case) == at(V0)


# --- refusing --------------------------------------------------------------------------------------

def test_a_case_newer_than_the_executable_is_refused_before_anything_changes(case, tmp_path):
    migrate.migrate(case, migrations=two_steps(tmp_path))
    backups = sorted(p.name for p in (case / "backups").iterdir())
    with pytest.raises(CaseStrataError) as caught:
        migrate.migrate(case)  # the packaged set stops at SCHEMA_VERSION, the case is two versions ahead
    assert caught.value.code == "E_SCHEMA_UNSUPPORTED" and caught.value.detail["action"] == "upgrade"
    assert caught.value.detail["found"] == at(V2)
    assert sorted(p.name for p in (case / "backups").iterdir()) == backups


def test_one_newer_database_blocks_the_others(case, tmp_path):
    with closing(connect.open_admin(case, "evidence")) as admin:
        admin.execute("update meta set value=? where key='schema_version'", (str(V2 + 5),))
        admin.execute(f"pragma user_version={V2 + 5}")
    with pytest.raises(CaseStrataError) as caught:
        migrate.migrate(case, migrations=two_steps(tmp_path))
    assert caught.value.detail["found"] == {"evidence": V2 + 5}
    assert migrate.versions(case) == {"evidence": V2 + 5, "analysis": V0, "control": V0}
    assert not (case / "backups").exists()


def test_an_atlas_case_is_refused_not_converted(tmp_path):
    folder = tmp_path / "v1"
    folder.mkdir()
    for name in schema.DATABASES:
        with closing(sqlite3.connect(folder / f"{name}.sqlite")) as v1:
            v1.execute("create table events(id integer primary key, raw_json text)")
            v1.commit()
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    with pytest.raises(CaseStrataError) as caught:
        migrate.migrate(folder, migrations=two_steps(tmp_path))
    assert caught.value.code == "E_SCHEMA_UNSUPPORTED"
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == before


# --- what a migration file may contain -------------------------------------------------------------

@pytest.mark.parametrize("files,message", [
    ({"{2}_skips_one.sql": ADD_ANALYSIS_COLUMN}, "migration numbers"),
    ({"{1}_a.sql": ADD_ANALYSIS_COLUMN, "{3}_b.sql": ADD_EVIDENCE_TABLE}, "migration numbers"),
    ({"{0}_rewrites_current.sql": ADD_ANALYSIS_COLUMN}, "migration numbers"),
    ({"2_short.sql": ADD_ANALYSIS_COLUMN}, "file name"),
    ({"{1}_Upper.sql": ADD_ANALYSIS_COLUMN}, "file name"),
    ({"{1}_no_header.sql": "ALTER TABLE inv_hypotheses ADD COLUMN x TEXT;\n"}, "first line"),
    ({"{1}_unknown_db.sql": "-- db: reports\nSELECT 1;\n"}, "first line"),
    ({"{1}_unfinished.sql": "-- db: analysis\nALTER TABLE inv_hypotheses ADD COLUMN x TEXT\n"}, "inside a statement"),
    ({"{1}_commits.sql": ADD_ANALYSIS_COLUMN + "COMMIT;\nDELETE FROM inv_hypotheses;\n"}, "COMMIT is not allowed"),
    ({"{1}_same_line.sql": "-- db: analysis\nSELECT 1; COMMIT;\n"}, "COMMIT is not allowed"),
    ({"{1}_empty_first.sql": "-- db: analysis\n;COMMIT;\n"}, "COMMIT is not allowed"),
    ({"{1}_own_tx.sql": "-- db: analysis\n-- wraps itself\nbegin immediate;\nSELECT 1;\n"}, "BEGIN is not allowed"),
    ({"{1}_pragma.sql": "-- db: analysis\n/* off */ pragma recursive_triggers=OFF;\n"}, "PRAGMA is not allowed"),
    ({"{1}_quoted.sql": "-- db: analysis\nPRAGMA\"recursive_triggers\"=OFF;\n"}, "PRAGMA is not allowed"),
    ({"{1}_bracket.sql": "-- db: analysis\nPRAGMA[writable_schema]=ON;\n"}, "PRAGMA is not allowed"),
    ({"{1}_attach.sql": "-- db: evidence\nATTACH'other.sqlite'AS o;\n"}, "ATTACH is not allowed"),
    ({"{1}_savepoint.sql": "-- db: evidence\nSAVEPOINT\"a\";\n"}, "SAVEPOINT is not allowed"),
])
def test_malformed_migration_sets_are_refused_when_loading(tmp_path, files, message):
    with pytest.raises(ValueError, match=message):
        load(tmp_path, files)


def test_other_files_in_the_migrations_folder_are_ignored(tmp_path):
    loaded = load(tmp_path, {"__init__.py": "", "README.md": "notes", "{1}_add_triage_note.sql": ADD_ANALYSIS_COLUMN})
    assert [(m.version, m.database) for m in loaded] == [(V1, "analysis")]
    (tmp_path / "empty").mkdir()
    assert load(tmp_path / "empty", {}) == ()


def test_statements_come_out_one_by_one():
    script = ("-- header; with a semicolon\nCREATE TABLE a(x TEXT DEFAULT 'p;q'); CREATE TABLE b(y);\n"
              "CREATE TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; SELECT 2; END;\n;\n-- trailing note\n")
    found = [" ".join(schema.strip_comments(s).split()) for s in schema.statements(script)]
    assert found == ["CREATE TABLE a(x TEXT DEFAULT 'p;q');", "CREATE TABLE b(y);",
                     "CREATE TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; SELECT 2; END;"]
    with pytest.raises(ValueError, match="inside a statement"):
        list(schema.statements("CREATE TABLE a(x);\nCREATE TABLE b(y)"))


@pytest.mark.parametrize("sql,what", [
    ("PRAGMA recursive_triggers=OFF;", "the delete guard"),
    ("PRAGMA\"foreign_keys\"=ON;", "a setting"),
    ("PRAGMA writable_schema(1);", "a setting given in brackets"),
    ("PRAGMA main.ignore_check_constraints=1;", "the CHECK constraints"),
    ("DETACH main;", "a database"),
    ("ATTACH ':memory:' AS other;", "another database"),
    ("COMMIT;", "the runner's transaction"),
    ("SAVEPOINT a;", "a nested transaction"),
])
def test_the_connection_itself_refuses_what_a_migration_must_not_run(case, sql, what):
    """Files that slipped past load() (here: handed over directly) still cannot run these statements."""
    with closing(connect.open_analysis(case, "viewer")) as viewer:
        viewer.execute(SNAPSHOT, (b"\x01", NOW))
    sneaky = (migrate.Migration(V1, "direct.sql", "analysis",
                                sql + "\nINSERT OR REPLACE INTO report_snapshots(snapshot_id,template_id,sha256,"
                                      "codec,body,renderer_version,generation,created_at)"
                                      " VALUES(1,'kisa',x'00',0,x'FF','1',1,'later');\n"),)
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
        migrate.migrate(case, migrations=sneaky)
    assert migrate.versions(case) == at(V0)
    with closing(connect.open_analysis(case, "viewer")) as viewer:
        assert viewer.execute("select hex(body) from report_snapshots").fetchall() == [("01",)]
        assert viewer.execute("pragma recursive_triggers").fetchone()[0] == 1


def test_an_append_only_row_survives_a_migration_that_tries_replace(case):
    with closing(connect.open_analysis(case, "viewer")) as viewer:
        viewer.execute(SNAPSHOT, (b"\x01", NOW))
    replace = (migrate.Migration(V1, "direct.sql", "analysis",
                                 "INSERT OR REPLACE INTO report_snapshots(snapshot_id,template_id,sha256,codec,body,"
                                 "renderer_version,generation,created_at) VALUES(1,'kisa',x'00',0,x'FF','1',1,'x');\n"),)
    with pytest.raises(sqlite3.IntegrityError, match="E_IMMUTABLE report snapshot"):
        migrate.migrate(case, migrations=replace)
    assert migrate.versions(case) == at(V0)


def test_the_approval_chain_survives_the_version_3_rebuild_byte_for_byte(tmp_path, monkeypatch):
    """0003 rebuilds ``approvals`` to widen its CHECKs; a chain signed before still verifies after."""
    from casestrata.core import seal
    baseline = Path(migrate.__file__).parent / "migrations" / "baseline"
    old = tmp_path / "old"
    with monkeypatch.context() as patch:
        patch.setattr(schema, "SCHEMA_VERSION", migrate.BASE_VERSION)
        patch.setattr(schema, "ddl", lambda name: (baseline / f"{name}.sql").read_text(encoding="utf-8"))
        casedir.create(old, CASE_UID)
    with closing(connect.open_admin(old, "analysis")) as an:
        with connect.immediate(an):
            key = seal.create_key(an, "correct horse battery", params={"n": 2 ** 14, "r": 8, "p": 1})
        for i in range(3):
            with connect.immediate(an):
                seal.sign(an, key, target_kind="pin", target_id=f"pin_{i}", decision="adopt",
                          digest_input={"n": i}, policy_hash=b"\0" * 32)
        before = an.execute("select * from approvals order by seq").fetchall()
    migrate.migrate(old)
    with closing(connect.open_analysis(old, "viewer", expect_case_uid=CASE_UID)) as an:
        assert an.execute("select * from approvals order by seq").fetchall() == before
        found = seal.verify_chain(an, seal.keyring(an, "correct horse battery"))
        assert {row.status for row in found["rows"]} == {"valid"}
        with pytest.raises(sqlite3.DatabaseError):
            an.execute("delete from approvals")
