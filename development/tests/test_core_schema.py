"""Schema guards of the core (docs/spec/05_DESIGN_SPEC.md 7.5).

Executes the three DDL scripts and checks that the database itself refuses the
writes the design forbids. Everything runs in pytest's temporary folder.
"""
from __future__ import annotations

import importlib.util
import sqlite3
import sys
from pathlib import Path

import pytest

from casestrata.core.store import schema

NOW = "2026-11-27T00:00:00Z"
UTC_US = 1_790_000_000_000_000
INSERT_EVENT = (
    "insert into events(event_id,event_uid,stream_id,unit_id,raw_id,record_ref,ts_field,ts_us,ts_naive_us,"
    "time_kind,tz_basis,tz_conf,artifact,lane) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)
INSERT_RUN = (
    "insert into inv_expectation_runs(expectation_id,result,reasons_json,hits_total,scan_complete,coverage_basis,"
    "coverage_json,policy_hash,policy_origin,generation,checked_at) values(?,?,?,?,?,?,'{}',x'00','builtin',1,?)"
)
REASON = '[{"code":"not_collected","cond":"a","host":"ws01","artifact":"evtx","channel":"Security"}]'


def open_db(path, name: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path / f"{name}.sqlite", isolation_level=None)
    conn.execute("pragma journal_mode=wal")
    for pragma in schema.REQUIRED_PRAGMAS:  # what the connection factory applies to every connection
        conn.execute(f"pragma {pragma}")
    schema.create(conn, name)
    return conn


def blocked(conn: sqlite3.Connection, sql: str, args=(), match: str = "") -> None:
    with pytest.raises(sqlite3.Error, match=match):
        conn.execute(sql, args)


def event(event_id: int, uid: bytes, stream_id: int, ts_us, ts_naive_us, basis: str, conf: str) -> tuple:
    return (event_id, uid * 16, stream_id, 1, 1, f"rec:{event_id}", "TimeCreated", ts_us, ts_naive_us,
            "event", basis, conf, "evtx", "auth")


@pytest.fixture
def evidence(tmp_path):
    """Evidence DB with one registered root, one running stream and one raw record."""
    conn = open_db(tmp_path, "evidence")
    conn.execute("insert into evidence_roots(root_id,label,kind,registered_path,approval_uid,registered_at)"
                 " values(1,'kape_ws01','dir','C:/cases/x/original','apr_1',?)", (NOW,))
    conn.execute("insert into imports values(1,1,'job_1','2.0.0',x'00','running',?,null)", (NOW,))
    conn.execute("insert into streams(stream_id,root_id,lineage,state,discovered_at)"
                 " values(1,1,'root:kape_ws01/Security.evtx','pending',?)", (NOW,))
    conn.execute("insert into log_units(unit_id,host_id,artifact,channel) values(1,0,'evtx','Security')")
    conn.execute("insert into records_raw values(1,0,null,x'7b7d')")
    yield conn
    conn.close()


def start_stream(conn: sqlite3.Connection) -> None:
    conn.execute("update streams set state='running', stream_uid=x'aa', sha256=x'bb', byte_size=10 where stream_id=1")


def seal_stream(conn: sqlite3.Connection) -> None:
    conn.execute("update streams set state='completed', sealed=1 where stream_id=1")


@pytest.fixture
def analysis(tmp_path):
    conn = open_db(tmp_path, "analysis")
    conn.execute("insert into seal_keys values(1,'scrypt','{}',x'00',x'00',?,null)", (NOW,))
    yield conn
    conn.close()


def approve(conn: sqlite3.Connection, seq: int, kind: str = "hypothesis", decision: str = "accept") -> str:
    uid = f"apr_{seq}"
    conn.execute("insert into approvals values(?,?,1,?,'t1',?,null,1,'{}',x'00',x'00','analyst',?,x'00',x'01')",
                 (seq, uid, kind, decision, NOW))
    return uid


@pytest.mark.parametrize("name,tables", [("evidence", 28), ("analysis", 33), ("control", 4)])
def test_table_counts(tmp_path, name, tables):
    conn = open_db(tmp_path, name)
    n = conn.execute("select count(*) from sqlite_master where type='table'"
                     " and name not like 'sqlite_%' and name not like 'raw_fts_%'").fetchone()[0]
    conn.close()
    assert n == tables


@pytest.mark.parametrize("name,deletable", [
    ("evidence", {"events", "records_raw", "fs_sources", "nodes", "edges", "rules", "rulesets"}),
    ("analysis", {"causal_chains", "chain_steps"}),
])
def test_fk_children_of_deletable_parents_are_indexed(tmp_path, name, deletable):
    """Deleting a parent row scans every unindexed child table (5.7: 97.6 s versus 0.9 s)."""
    conn = open_db(tmp_path, name)
    missing = []
    tables = [r[0] for r in conn.execute("select name from sqlite_master where type='table' and name not like 'raw_fts%'")]
    for table in tables:
        leading = {conn.execute(f"pragma index_info('{ix[1]}')").fetchone()[2]
                   for ix in conn.execute(f"pragma index_list('{table}')")}
        leading |= {col[1] for col in conn.execute(f"pragma table_info('{table}')") if col[5] == 1}
        for fk in conn.execute(f"pragma foreign_key_list('{table}')"):
            if fk[2] in deletable and fk[3] not in leading:
                missing.append(f"{table}.{fk[3]} -> {fk[2]}")
    conn.close()
    assert missing == []


@pytest.fixture
def build_spec_docs():
    script = Path(__file__).resolve().parent.parent / "scripts" / "build_spec_docs.py"
    spec = importlib.util.spec_from_file_location("build_spec_docs", script)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolves annotations through sys.modules
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.modules.pop(spec.name, None)


def test_spec_appendix_and_figures_match_the_schema(build_spec_docs):
    """docs/spec/05a_SCHEMA_DDL.md and the ERD figures are generated from the .sql files."""
    assert build_spec_docs.main(["--check"]) == 0, "run: py -3.13 scripts/build_spec_docs.py"


@pytest.mark.parametrize("text", [
    "| h1 | h2 |\n|---|---|\n| 1 | 2 |\n\n| 3 | 4 |\n",       # a table row after a blank line
    "![alt](diagrams/erd_control.svg) trailing text\n",          # an image line with text after it
    "| not a table\n> quote\n- item\n  continued\n1. one\n",
])
def test_markdown_converter_always_terminates(build_spec_docs, text):
    body, _ = build_spec_docs.md_to_html(text, build_spec_docs.SPEC)
    assert body


def test_stream_sealing(evidence):
    blocked(evidence, "update streams set state='completed', sealed=1 where stream_id=1", match="CHECK")
    start_stream(evidence)
    blocked(evidence, "update streams set sealed=1 where stream_id=1", match="CHECK")
    seal_stream(evidence)
    blocked(evidence, "update streams set sha256=x'cc' where stream_id=1", match="E_IMMUTABLE stream identity")
    blocked(evidence, "update streams set origin='tool_output' where stream_id=1", match="E_IMMUTABLE stream origin")


def test_time_columns_reject_naive_utc(evidence):
    start_stream(evidence)
    blocked(evidence, INSERT_EVENT, event(2, b"\x02", 1, 5, None, "unknown", "ambiguous"), match="CHECK")
    blocked(evidence, INSERT_EVENT, event(2, b"\x02", 1, 5, None, "unknown", "assumed"), match="CHECK")
    evidence.execute(INSERT_EVENT, event(2, b"\x02", 1, None, 5, "unknown", "ambiguous"))
    assert evidence.execute("select ts_us, ts_naive_us from events where event_id=2").fetchone() == (None, 5)


def test_event_identity_and_raw_are_frozen_but_interpretation_is_not(evidence):
    start_stream(evidence)
    evidence.execute(INSERT_EVENT, event(1, b"\x01", 1, UTC_US, None, "utc_by_format", "exact"))
    blocked(evidence, INSERT_EVENT, event(3, b"\x03", 99, 5, None, "utc_by_format", "exact"), match="FOREIGN KEY")
    blocked(evidence, INSERT_EVENT, event(3, b"\x01", 1, 5, None, "utc_by_format", "exact"), match="UNIQUE")
    blocked(evidence, "update events set record_ref='x' where event_id=1", match="E_IMMUTABLE event identity")
    blocked(evidence, "update records_raw set payload=x'00' where raw_id=1", match="E_IMMUTABLE raw payload")
    evidence.execute("update events set ts_us=ts_us+32400000000, tz_basis='user_override', tz_conf='derived',"
                     " interp_rev=1 where event_id=1")
    assert evidence.execute("select interp_rev from events where event_id=1").fetchone()[0] == 1


def test_rows_of_a_sealed_stream_cannot_be_deleted(evidence):
    start_stream(evidence)
    evidence.execute(INSERT_EVENT, event(1, b"\x01", 1, UTC_US, None, "utc_by_format", "exact"))
    evidence.execute(INSERT_EVENT, event(2, b"\x02", 1, UTC_US, None, "utc_by_format", "exact"))
    evidence.execute("insert into raw_fts(rowid, text) values(1, 'kerberos corp user001')")
    evidence.execute("delete from events where event_id=2")  # crash cleanup of an unsealed stream
    evidence.execute("delete from raw_fts where rowid=1")  # contentless FTS row delete (SQLite >= 3.43)
    seal_stream(evidence)
    blocked(evidence, "delete from events where event_id=1", match="E_IMMUTABLE sealed stream")


def test_derived_sources_never_feed_observed_log_units(evidence):
    evidence.execute("insert into evidence_roots(root_id,label,kind,registered_path,approval_uid,registered_at,"
                     "source_class) values(2,'siem_export','file','C:/cases/x/original/siem.jsonl','apr_2',?,"
                     "'query_export')", (NOW,))
    evidence.execute("insert into streams(stream_id,root_id,lineage,origin,state,discovered_at)"
                     " values(2,2,'root:siem_export/siem.jsonl','query_export','pending',?)", (NOW,))
    evidence.execute("insert into log_units(unit_id,host_id,artifact,channel,scope,coverage_basis)"
                     " values(2,0,'evtx','Security','export','none')")
    blocked(evidence, "insert into unit_streams(unit_id,stream_id) values(1,2)", match="E_ABSENT_POLICY")
    blocked(evidence, "insert into unit_streams(unit_id,stream_id) values(2,1)", match="E_ABSENT_POLICY")
    evidence.execute("insert into unit_streams(unit_id,stream_id) values(2,2)")
    blocked(evidence, "update log_units set coverage_basis='observed' where unit_id=2", match="E_ABSENT_POLICY")

    manifest = ("insert into source_manifests(root_id,product,window_from_us,window_to_us,hosts_json,filter_kind,"
                "approval_uid,registered_at) values(2,'siem 9.x',?,?,'[\"*\"]',?,'apr_3',?)")
    blocked(evidence, manifest, (None, None, "none", NOW), match="CHECK")
    evidence.execute(manifest, (UTC_US, UTC_US + 86_400_000_000, "none", NOW))
    evidence.execute("update log_units set coverage_basis='declared' where unit_id=2")
    blocked(evidence, "update source_manifests set filter_kind='filtered' where manifest_id=1", match="E_IMMUTABLE")
    blocked(evidence, "delete from source_manifests where manifest_id=1", match="E_IMMUTABLE")


def test_viewer_and_mcp_connections_cannot_write_evidence(tmp_path, evidence, analysis):
    start_stream(evidence)
    evidence.execute(INSERT_EVENT, event(1, b"\x01", 1, UTC_US, None, "utc_by_format", "exact"))
    path = (tmp_path / "evidence.sqlite").as_posix()
    reader = sqlite3.connect(f"file:{path}?mode=ro", uri=True, isolation_level=None)
    evidence.execute("begin immediate")
    evidence.execute("insert into records_raw values(2,0,null,x'7b7d')")
    assert reader.execute("select count(*) from events").fetchone()[0] == 1  # readers are not blocked by the writer
    blocked(reader, "insert into meta values('x','y')", match="readonly")
    evidence.execute("commit")
    reader.close()

    # A citation is validated through a read-only ATTACH. The URI form is only honoured on a
    # connection that was itself opened with uri=True, so the connection factory must do that.
    writer = sqlite3.connect(f"file:{(tmp_path / 'analysis.sqlite').as_posix()}", uri=True, isolation_level=None)
    writer.execute(f"attach 'file:{path}?mode=ro' as ev")
    hit = writer.execute("select count(*) from ev.events where event_uid=?", (b"\x01" * 16,)).fetchone()[0]
    assert hit == 1
    blocked(writer, "delete from ev.meta", match="readonly")
    writer.close()


def test_approval_chain_is_gapless_and_append_only(analysis):
    blocked(analysis, "insert into approvals values(2,'apr_2',1,'hypothesis','h1','accept',null,1,'{}',x'00',x'00',"
                      "'analyst',?,x'00',x'01')", (NOW,), match="E_SEAL_CHAIN")
    approve(analysis, 1)
    blocked(analysis, "update approvals set decision='reject' where seq=1", match="E_IMMUTABLE approvals")
    blocked(analysis, "delete from approvals where seq=1", match="E_IMMUTABLE approvals")


def test_absent_needs_a_server_template_an_observed_unit_and_a_complete_scan(analysis):
    analysis.execute("insert into inv_hypotheses values(1,'h1',null,null,'t','s',1,'open',null,'ai',?,?)", (NOW, NOW))
    analysis.execute("insert into inv_expectations values(1,'e1',1,'free-form','expect_absent',null,'{}',"
                     "'{\"q\":1}','ai',?)", (NOW,))
    analysis.execute("insert into inv_expectations values(2,'e2',1,'templated','expect_absent','logon_success',"
                     "'{}',null,'ai',?)", (NOW,))
    derived = ('[{"code":"derived_source","cond":"a","host":"ws01","artifact":"evtx","channel":"Security",'
               '"declared":{"filter":"none"},"hits":0}]')
    blocked(analysis, INSERT_RUN, (1, "absent", "[]", 0, 1, "observed", NOW), match="E_ABSENT_POLICY")
    blocked(analysis, INSERT_RUN, (2, "absent", "[]", 0, 0, "observed", NOW), match="CHECK")
    blocked(analysis, INSERT_RUN, (2, "absent", "[]", 0, 1, "declared", NOW), match="CHECK")
    blocked(analysis, INSERT_RUN, (1, "unverifiable", "[]", 0, 1, "observed", NOW), match="CHECK")
    blocked(analysis, INSERT_RUN, (1, "unverifiable", "log was not collected", 0, 1, "observed", NOW), match="CHECK")
    analysis.execute(INSERT_RUN, (1, "unverifiable", REASON, 0, 1, "observed", NOW))
    analysis.execute(INSERT_RUN, (2, "unverifiable", derived, 0, 1, "declared", NOW))
    analysis.execute(INSERT_RUN, (2, "absent", "[]", 0, 1, "observed", NOW))
    blocked(analysis, "update inv_expectation_runs set result='present' where run_id=1", match="E_IMMUTABLE")
    blocked(analysis, "update inv_expectations set description='x' where expectation_id=1", match="E_IMMUTABLE")


def test_citations_use_deterministic_keys(analysis):
    cite = ("insert into inv_citations(target_kind,target_id,cite,cite_rev,stance,origin,created_at)"
            " values('hypothesis','h1',?,0,'supports','ai',?)")
    blocked(analysis, cite, ("row 42", NOW), match="CHECK")
    analysis.execute(cite, ("ev:" + "5b" * 16, NOW))
    pin = ("insert into pins(pin_uid,cite,cite_rev,title,origin,created_at,updated_at)"
           " values('p1',?,0,'pin','ai',?,?)")
    blocked(analysis, pin, ("42", NOW, NOW), match="CHECK")
    analysis.execute(pin, ("fs:" + "0a" * 16, NOW, NOW))


def test_human_judgments_need_an_approval_row(analysis):
    review = ("insert into candidate_reviews(approval_uid,candidate_uid,decision,reason,created_at)"
              " values(?,'cand_1',?,?,?)")
    blocked(analysis, review, ("apr_missing", "linked", None, NOW), match="FOREIGN KEY")
    uid = approve(analysis, 1, "candidate", "unrelated")
    blocked(analysis, review, (uid, "unrelated", "", NOW), match="CHECK")
    blocked(analysis, review, (uid, "unrelated", None, NOW), match="CHECK")
    analysis.execute(review, (uid, "unrelated", "known admin script", NOW))

    verdict = ("insert into inv_reviews(approval_uid,target_kind,target_id,verdict,created_at)"
               " values(?,'hypothesis','h1','accept',?)")
    blocked(analysis, verdict, ("apr_missing", NOW), match="FOREIGN KEY")
    blocked(analysis, verdict, (None, NOW), match="NOT NULL")
    analysis.execute(verdict, (approve(analysis, 2), NOW))
    blocked(analysis, verdict, ("apr_2", NOW), match="UNIQUE")  # one approval decides one thing

    memory = ("insert into case_memory(entry_type,key_text,value_json,origin,approval_uid,created_at)"
              " values(?,?,'{}',?,?,?)")
    blocked(analysis, memory, ("allowlist", "psexec.exe", "ai", None, NOW), match="CHECK")
    analysis.execute(memory, ("crown_jewel", "dc01", "ai", None, NOW))
    analysis.execute(memory, ("allowlist", "psexec.exe", "human", approve(analysis, 3, "allowlist", "authorize"), NOW))


def test_chain_links_need_a_basis_and_board_rows_cascade(analysis):
    analysis.execute("insert into causal_chains(chain_id,chain_uid,name,origin,created_at,updated_at)"
                     " values(1,'c1','chain','ai',?,?)", (NOW, NOW))
    step = ("insert into chain_steps(step_id,step_uid,chain_id,position,cite,cite_rev,title,origin)"
            " values(?,?,1,?,?,0,'step','ai')")
    analysis.execute(step, (1, "s1", 1, "ev:" + "01" * 16))
    analysis.execute(step, (2, "s2", 2, "ev:" + "02" * 16))
    link = ("insert into chain_links(link_uid,chain_id,from_step_id,to_step_id,basis,rationale,origin)"
            " values(?,1,?,?,?,?,'ai')")
    blocked(analysis, link, ("l1", 1, 2, "guess", "because"), match="CHECK")
    blocked(analysis, link, ("l1", 1, 2, "temporal_hypothesis", ""), match="CHECK")
    blocked(analysis, link, ("l1", 1, 1, "temporal_hypothesis", "because"), match="CHECK")
    analysis.execute(link, ("l1", 1, 2, "temporal_hypothesis", "30 seconds apart on the same host"))
    analysis.execute("delete from causal_chains where chain_id=1")
    assert analysis.execute("select count(*) from chain_steps").fetchone()[0] == 0
    assert analysis.execute("select count(*) from chain_links").fetchone()[0] == 0


def test_report_sections_are_versioned_and_the_locked_section_is_never_stored(analysis):
    section = ("insert into report_sections(template_id,section_id,version,title,body,origin,author,created_at)"
               " values('kisa',?,?,'t','b','ai','ai',?)")
    blocked(analysis, section, ("auto_gaps_candidates", 1, NOW), match="CHECK")
    analysis.execute(section, ("timeline", 1, NOW))
    blocked(analysis, section, ("timeline", 1, NOW), match="UNIQUE")
    blocked(analysis, "update report_sections set body='x'", match="E_IMMUTABLE")
    blocked(analysis, "delete from report_sections", match="E_IMMUTABLE")
    blocked(analysis, "insert into static_findings(finding_uid,source_tool,target_sha256,finding_type,summary,"
                      "origin,created_at) values('f1','ida','abc','string','s','ai',?)", (NOW,), match="CHECK")


def test_ai_jobs_that_change_evidence_wait_for_a_human(tmp_path):
    control = open_db(tmp_path, "control")
    job = "insert into jobs(job_uid,type,params_json,requested_by,approval_uid,state,created_at) values(?,?,'{}',?,?,?,?)"
    blocked(control, job, ("j1", "ingest", "ai", None, "queued", NOW), match="CHECK")
    control.execute(job, ("j1", "ingest", "ai", None, "awaiting_human", NOW))
    control.execute(job, ("j2", "rescan_rules", "ai", None, "queued", NOW))
    control.execute(job, ("j3", "ingest", "human", None, "queued", NOW))
    control.close()


def test_create_is_all_or_nothing(tmp_path, monkeypatch):
    conn = sqlite3.connect(tmp_path / "broken.sqlite", isolation_level=None)
    good = schema.ddl("control")
    monkeypatch.setattr(schema, "ddl", lambda name: good + "\nCREATE TABLE broken (x INTEGER REFERENCES);\n")
    with pytest.raises(sqlite3.Error):
        schema.create(conn, "control")
    assert conn.execute("select count(*) from sqlite_master").fetchone()[0] == 0
    monkeypatch.undo()
    schema.create(conn, "control")  # the same connection can create the schema afterwards
    assert conn.execute("select count(*) from sqlite_master where type='table'").fetchone()[0] == 4
    conn.close()


def test_time_columns_hold_either_a_utc_or_a_naive_value(evidence):
    start_stream(evidence)
    blocked(evidence, INSERT_EVENT, event(2, b"\x02", 1, 5, 5, "utc_by_format", "exact"), match="CHECK")
    blocked(evidence, INSERT_EVENT, event(2, b"\x02", 1, 5, None, "utc_by_format", "ambiguous"), match="CHECK")
    blocked(evidence, INSERT_EVENT, event(2, b"\x02", 1, None, 5, "utc_by_format", "exact"), match="CHECK")


def test_replace_cannot_rewrite_sealed_evidence(evidence):
    """INSERT OR REPLACE deletes the old row and skips UPDATE triggers; the DELETE triggers stop it."""
    start_stream(evidence)
    row = event(1, b"\x01", 1, UTC_US, None, "utc_by_format", "exact")
    evidence.execute(INSERT_EVENT, row)
    seal_stream(evidence)
    blocked(evidence, "insert or replace into records_raw values(1,0,null,x'ffff')", match="E_IMMUTABLE raw payload")
    blocked(evidence, "insert or replace into streams(stream_id,stream_uid,root_id,lineage,sha256,state,sealed,"
                      "discovered_at) values(1,x'aa',1,'root:kape_ws01/Security.evtx',x'cc','completed',1,?)",
            (NOW,), match="E_IMMUTABLE stream ledger row")
    blocked(evidence, INSERT_EVENT.replace("insert into", "insert or replace into"),
            row[:5] + ("rec:CHANGED",) + row[6:], match="E_IMMUTABLE sealed stream")
    blocked(evidence, "delete from streams where stream_id=1", match="E_IMMUTABLE stream ledger row")
    blocked(evidence, "delete from records_raw where raw_id=1", match="E_IMMUTABLE raw payload")
    assert evidence.execute("select hex(payload) from records_raw where raw_id=1").fetchone()[0] == "7B7D"
    assert evidence.execute("select hex(s.sha256), e.record_ref from streams s join events e using(stream_id)"
                            ).fetchone() == ("BB", "rec:1")


def test_derived_streams_cannot_reach_observed_units_through_updates(evidence):
    evidence.execute("insert into streams(stream_id,root_id,lineage,origin,state,discovered_at)"
                     " values(2,1,'root:kape_ws01/hayabusa.csv','tool_output','pending',?)", (NOW,))
    evidence.execute("insert into log_units(unit_id,host_id,artifact,channel,scope,coverage_basis)"
                     " values(2,0,'evtx','Security','tool','none')")
    evidence.execute("insert into unit_streams(unit_id,stream_id) values(2,2)")
    blocked(evidence, "update unit_streams set unit_id=1 where stream_id=2", match="E_ABSENT_POLICY")
    evidence.execute("insert into unit_streams(unit_id,stream_id) values(1,1)")
    blocked(evidence, "update unit_streams set stream_id=2 where unit_id=1", match="E_ABSENT_POLICY")
    # the unit itself cannot change sides either, in both directions
    for basis in ("declared", "none"):
        blocked(evidence, f"update log_units set coverage_basis='{basis}' where unit_id=1",
                match="E_ABSENT_POLICY observed and derived")
    blocked(evidence, "update log_units set coverage_basis='observed' where unit_id=2",
            match="E_ABSENT_POLICY observed and derived")
    evidence.execute("update log_units set coverage_basis='declared' where unit_id=2")  # derived to derived is fine
    # an unsealed stream that already feeds a unit cannot be relabelled as a derived source either
    blocked(evidence, "update streams set origin='query_export' where stream_id=1", match="E_IMMUTABLE stream origin")
    blocked(evidence, "delete from log_units where unit_id=1", match="E_ABSENT_POLICY log unit has streams")
    blocked(evidence, "insert or replace into log_units(unit_id,host_id,artifact,channel,scope,coverage_basis)"
                      " values(2,0,'evtx','Security','tool','observed')", match="E_ABSENT_POLICY log unit has streams")


def test_filesystem_rows_follow_the_event_rules(evidence):
    start_stream(evidence)
    evidence.execute("insert into fs_sources values(1,1,'mft',0,'C:','live','utc_by_format')")
    evidence.execute("insert into fs_rows(fs_id,fs_uid,fs_source_id,entry,sequence,name,in_use,is_dir)"
                     " values(1,x'01',1,5,1,'a.txt',1,0),(2,x'02',1,6,1,'b.txt',1,0)")
    evidence.execute("insert into usn_rows(usn_id,usn_uid,fs_source_id,usn,ts_us,entry,sequence,reason_mask)"
                     " values(1,x'01',1,100,?,5,1,2),(2,x'02',1,200,?,6,1,2)", (UTC_US, UTC_US))
    blocked(evidence, "update fs_rows set entry=9 where fs_id=1", match="E_IMMUTABLE fs row identity")
    blocked(evidence, "update usn_rows set usn=9 where usn_id=1", match="E_IMMUTABLE usn row identity")
    evidence.execute("update fs_rows set path='/a.txt' where fs_id=1")  # derived columns stay writable
    evidence.execute("delete from fs_rows where fs_id=2")  # cleanup before sealing
    evidence.execute("delete from usn_rows where usn_id=2")
    seal_stream(evidence)
    blocked(evidence, "delete from fs_rows where fs_id=1", match="E_IMMUTABLE sealed stream")
    blocked(evidence, "delete from usn_rows where usn_id=1", match="E_IMMUTABLE sealed stream")


def test_skipped_rules_carry_a_reason(evidence):
    evidence.execute("insert into rulesets values(1,'user folder','DRL-1.1',x'01',?)", (NOW,))
    rule = "insert into rules(ruleset_id,rule_uid,title,state,skip_reason) values(1,?,'t',?,?)"
    blocked(evidence, rule, ("r1", "skipped", None), match="CHECK")
    evidence.execute(rule, ("r1", "skipped", "unmapped_field:IntegrityLevel"))
    evidence.execute(rule, ("r2", "active", None))


APPEND_ONLY = {
    "inv_decisions": ("insert into inv_decisions(question,options_json,chosen,rationale,origin,created_at)"
                      " values('q','[]','a','r','ai',?)"),
    "inv_gaps": ("insert into inv_gaps(description,reason,coverage_json,origin,created_at)"
                 " values('d','not_collected','{}','ai',?)"),
    "inv_checks": ("insert into inv_checks(target_kind,target_id,check_kind,result,origin,generation,created_at)"
                   " values('chain','c1','verify_chain','pass','system',1,?)"),
    "candidate_proposals": "insert into candidate_proposals(candidate_uid,proposal,created_at) values('c','p',?)",
    "audit_reports": ("insert into audit_reports(verdict,passed_checks_json,blockers_json,warnings_json,generation,"
                      "created_at) values('pass','[]','[]','[]',1,?)"),
    "report_snapshots": ("insert into report_snapshots(template_id,sha256,codec,body,renderer_version,generation,"
                         "created_at) values('kisa',x'01',0,x'7b7d','1',1,?)"),
}


@pytest.mark.parametrize("table", sorted(APPEND_ONLY))
def test_append_only_tables_refuse_update_delete_and_replace(analysis, table):
    analysis.execute(APPEND_ONLY[table], (NOW,))
    blocked(analysis, f"update {table} set created_at=created_at", match="E_IMMUTABLE")
    blocked(analysis, f"delete from {table}", match="E_IMMUTABLE")
    blocked(analysis, f"insert or replace into {table} select * from {table}", match="E_IMMUTABLE")
    assert analysis.execute(f"select count(*) from {table}").fetchone()[0] == 1


def test_replace_cannot_drop_or_rewrite_judgments(analysis):
    approve(analysis, 1)
    approve(analysis, 2)
    # a new seq that collides on approval_uid would silently delete seq 1
    blocked(analysis, "insert or replace into approvals values(3,'apr_1',1,'hypothesis','t1','reject',null,1,'{}',"
                      "x'00',x'00','analyst',?,x'00',x'01')", (NOW,), match="E_IMMUTABLE approvals")
    assert [r[0] for r in analysis.execute("select seq from approvals order by seq")] == [1, 2]

    analysis.execute("insert into inv_hypotheses values(1,'h1',null,null,'t','s',1,'open',null,'ai',?,?)", (NOW, NOW))
    expectation = "insert into inv_expectations values(?,?,1,'d','expect_absent',?,'{}',?,'ai',?)"
    blocked(analysis, expectation, (1, "e1", None, None, NOW), match="CHECK")  # neither template nor predicate
    analysis.execute(expectation, (1, "e1", "logon_success", None, NOW))
    analysis.execute(INSERT_RUN, (1, "unverifiable", REASON, 0, 1, "observed", NOW))
    blocked(analysis, "insert or replace into inv_expectation_runs select run_id,expectation_id,'present',"
                      "reasons_json,hits_total,scan_complete,coverage_basis,coverage_json,policy_hash,policy_origin,"
                      "generation,checked_at from inv_expectation_runs", match="E_IMMUTABLE expectation run")
    blocked(analysis, "delete from inv_expectation_runs", match="E_IMMUTABLE expectation run")
    blocked(analysis, "delete from inv_expectations", match="E_IMMUTABLE expectation definition")

    section = ("insert or replace into report_sections(template_id,section_id,version,title,body,origin,author,"
               "created_at) values('kisa','timeline',1,'t',?,'ai','ai',?)")
    analysis.execute(section, ("first", NOW))
    blocked(analysis, section, ("rewritten", NOW), match="E_IMMUTABLE report section version")
    assert analysis.execute("select body from report_sections").fetchone()[0] == "first"


def test_every_identity_column_is_frozen(evidence):
    """One assertion per column, so dropping a column from a trigger's list fails a test."""
    start_stream(evidence)
    evidence.execute(INSERT_EVENT, event(1, b"\x01", 1, UTC_US, None, "utc_by_format", "exact"))
    evidence.execute("insert into fs_sources values(1,1,'mft',0,'C:','live','utc_by_format')")
    evidence.execute("insert into fs_rows(fs_id,fs_uid,fs_source_id,entry,sequence,name,in_use,is_dir)"
                     " values(1,x'01',1,5,1,'a.txt',1,0)")
    evidence.execute("insert into usn_rows(usn_id,usn_uid,fs_source_id,usn,ts_us,entry,sequence,reason_mask)"
                     " values(1,x'01',1,100,?,5,1,2)", (UTC_US,))
    frozen = {
        "streams": {"stream_uid": "x'ab'", "root_id": "1", "lineage": "'root:other'", "sha256": "x'cc'",
                    "byte_size": "11"},
        "events": {"event_uid": "x'09'", "stream_id": "1", "raw_id": "1", "record_ref": "'x'", "ts_field": "'x'",
                   "ts_raw": "'x'"},
        "fs_sources": {"fs_source_id": "1", "stream_id": "1"},
        "fs_rows": {"fs_uid": "x'09'", "fs_source_id": "1", "entry": "9", "sequence": "9", "ordinal": "9"},
        "usn_rows": {"usn_uid": "x'09'", "fs_source_id": "1", "usn": "9"},
    }
    for table, columns in frozen.items():
        for column, value in columns.items():
            blocked(evidence, f"update {table} set {column}={value}", match="E_IMMUTABLE")


def test_filesystem_rows_cannot_be_detached_from_a_sealed_stream(evidence):
    start_stream(evidence)
    evidence.execute("insert into streams(stream_id,root_id,lineage,state,discovered_at)"
                     " values(2,1,'root:kape_ws01/other','pending',?)", (NOW,))
    evidence.execute("insert into fs_sources values(1,1,'mft',0,'C:','live','utc_by_format')")
    evidence.execute("insert into fs_rows(fs_id,fs_uid,fs_source_id,entry,sequence,name,in_use,is_dir)"
                     " values(1,x'01',1,5,1,'a.txt',1,0)")
    seal_stream(evidence)
    blocked(evidence, "update fs_sources set stream_id=2 where fs_source_id=1", match="E_IMMUTABLE fs source")
    blocked(evidence, "insert or replace into fs_sources values(1,2,'mft',0,'C:','live','utc_by_format')",
            match="E_IMMUTABLE sealed stream")
    blocked(evidence, "delete from fs_rows", match="E_IMMUTABLE sealed stream")


def test_each_term_of_the_compound_checks(evidence, analysis):
    # sealing needs both the uid and the hash
    evidence.execute("update streams set state='completed', stream_uid=x'aa' where stream_id=1")
    blocked(evidence, "update streams set sealed=1 where stream_id=1", match="CHECK")
    evidence.execute("insert into streams(stream_id,root_id,lineage,sha256,state,discovered_at)"
                     " values(3,1,'root:kape_ws01/x',x'bb','completed',?)", (NOW,))
    blocked(evidence, "update streams set sealed=1 where stream_id=3", match="CHECK")
    # an unfiltered-export declaration needs an ordered window
    blocked(evidence, "insert into source_manifests(root_id,product,window_from_us,window_to_us,hosts_json,"
                      "filter_kind,approval_uid,registered_at) values(1,'siem',9,1,'[]','none','apr_9',?)",
            (NOW,), match="CHECK")
    # absent needs zero hits; reasons must be an array; an IOC needs both its type and its value
    analysis.execute("insert into inv_hypotheses values(1,'h1',null,null,'t','s',1,'open',null,'ai',?,?)", (NOW, NOW))
    analysis.execute("insert into inv_expectations values(1,'e1',1,'d','expect_absent','logon_success','{}',null,"
                     "'ai',?)", (NOW,))
    blocked(analysis, INSERT_RUN, (1, "absent", "[]", 3, 1, "observed", NOW), match="CHECK")
    blocked(analysis, INSERT_RUN, (1, "present", "{}", 1, 1, "observed", NOW), match="CHECK")
    note = ("insert into annotations(annotation_uid,cite,kind,ioc_type,ioc_value,author,origin,created_at)"
            " values('a9',?,'ioc',?,?,'analyst','human',?)")
    blocked(analysis, note, ("ev:" + "0a" * 16, None, "203.0.113.7", NOW), match="CHECK")


def test_board_rows_keep_the_citation_and_ioc_shape(analysis):
    note = ("insert into annotations(annotation_uid,cite,kind,ioc_type,ioc_value,author,origin,created_at)"
            " values(?,?,?,?,?,'analyst','human',?)")
    blocked(analysis, note, ("a1", "record 7", "comment", None, None, NOW), match="CHECK")
    blocked(analysis, note, ("a1", "ev:" + "0a" * 16, "ioc", "ipv4", None, NOW), match="CHECK")
    analysis.execute(note, ("a1", "ev:" + "0a" * 16, "ioc", "ipv4", "203.0.113.7", NOW))
    analysis.execute("insert into causal_chains(chain_id,chain_uid,name,origin,created_at,updated_at)"
                     " values(1,'c1','chain','ai',?,?)", (NOW, NOW))
    blocked(analysis, "insert into chain_steps(step_uid,chain_id,position,cite,cite_rev,title,origin)"
                      " values('s1',1,1,'row 42',0,'step','ai')", match="CHECK")
