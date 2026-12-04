"""Absence, its reasons, rechecks, collection requests and export-only candidates
(docs/spec/05_DESIGN_SPEC.md 9.2 to 9.6)."""
import json
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, expect, policy
from casestrata.core.ingest import candidates, coverage as declarations, writer
from query_case import SECOND, T0, Case, reader, rec

HOUR = 3600 * SECOND
WINDOW = {"host": "ws01", "from_us": T0 + 2 * HOUR, "to_us": T0 + 3 * HOUR}


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def logons(start=T0, hours=6, every=HOUR // 2, account="alice", rid=1, **kw):
    """Security logons of ``account`` every half hour from ``start``, with record numbers in order."""
    out = []
    for i in range(int(hours * HOUR // every) + 1):
        out.append(rec(f"l{rid + i}", at=start + i * every, attrs={"record_id": rid + i},
                       columns={"event_code": "4624", "outcome": "success", "target_account": account}, **kw))
    return out


def judged(case, template="win_logon_success", **params):
    with reader(case) as conn:
        return expect.evaluate(conn, template, {**WINDOW, **params})


def codes(verdict):
    return sorted({r["code"] for r in verdict.reasons})


# --- the policy -----------------------------------------------------------------------------------

def test_the_builtin_policy_loads_with_a_source_for_every_template_and_an_action_for_every_reason():
    found = policy.builtin()
    assert found.origin == "builtin" and len(found.policy_hash) == 32
    assert {"win_logon_success", "win_process_creation", "linux_ssh_login"} <= set(found.templates)
    assert all(t.source for t in found.templates.values())
    assert set(found.actions) == set(policy.REASONS)


def test_a_quiet_change_to_the_policy_shows_as_another_hash_and_line_endings_do_not(tmp_path):
    folder = tmp_path / "p"
    shutil.copytree(policy.HERE, folder, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    assert policy.load(folder).policy_hash == policy.builtin().policy_hash
    head = folder / "policy.yaml"
    head.write_bytes(head.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert policy.load(folder).policy_hash == policy.builtin().policy_hash
    head.write_bytes(head.read_bytes().replace(b"120000000", b"999000000"))
    assert policy.load(folder, origin="custom").policy_hash != policy.builtin().policy_hash


@pytest.mark.parametrize("change, problem", [
    ({"source": ""}, "source"),
    ({"predicate": {"nope": ["1"]}}, "not a predicate field"),
    ({"predicate": {"event_code": "$missing"}}, "not one of its parameters"),
    ({"logged_by_default": False, "logging_evidence": []}, "needs logging_evidence"),
    ({"params": {"window": "time_range"}}, "one host"),
])
def test_a_template_that_cannot_be_judged_is_refused(tmp_path, change, problem):
    folder = tmp_path / "p"
    shutil.copytree(policy.HERE, folder, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    import yaml
    body = {"schema": 1, "templates": [{
        "id": "t", "title": "t", "source": "doc", "unit": {"artifact": "evtx", "channel": "Security"},
        "predicate": {"event_code": ["1"]}, "params": {"host": "host", "window": "time_range"},
        "logged_by_default": True, **change}]}
    (folder / "expectations" / "zz.yaml").write_text(yaml.safe_dump(body), encoding="utf-8")
    with pytest.raises(policy.PolicyError) as found:
        policy.load(folder)
    assert problem in str(found.value)


# --- the six conditions ---------------------------------------------------------------------------

def test_absent_when_the_unit_is_whole_and_nothing_matches(case):
    case.stream(logons())
    found = judged(case, account="mallory")
    assert (found.result, found.reasons, found.hits_total, found.scan_complete, found.coverage_basis) == \
        ("absent", (), 0, True, "observed")
    assert found.widened[0] < WINDOW["from_us"] and found.predicate["targets"] == ["mallory"]


def test_present_when_it_matches_in_the_window(case):
    case.stream(logons())
    found = judged(case, account="alice")
    assert found.result == "present" and found.hits_total == 2 and found.reasons == ()  # 2h and 2h30; 3h is out



def test_the_window_the_template_names_can_be_given_as_one_parameter(case):
    case.stream(logons())
    window = {"from_us": WINDOW["from_us"], "to_us": WINDOW["to_us"]}
    with reader(case) as conn:
        as_object = expect.evaluate(conn, "win_logon_success", {"host": "ws01", "window": window, "account": "alice"})
        as_list = expect.evaluate(conn, "win_logon_success",
                                  {"host": "ws01", "window": list(window.values()), "account": "alice"})
        with pytest.raises(expect.CaseStrataError) as both:
            expect.evaluate(conn, "win_logon_success", {**WINDOW, "window": window, "account": "alice"})
        with pytest.raises(expect.CaseStrataError) as unknown:
            expect.evaluate(conn, "win_logon_success", {**WINDOW, "acount": "alice"})
    assert as_object.result == as_list.result == "present" and as_object.window == as_list.window
    assert both.value.code == "E_INVALID_PARAMS"
    assert "account" in unknown.value.detail["allowed"] and "window" in unknown.value.detail["allowed"]


def test_a_program_named_without_its_extension_is_the_program(case):
    case.stream([rec(f"p{i}", at=T0 + i * HOUR // 2, lane="process", attrs={"record_id": i + 1},
                     columns={"event_code": "4688", "process_name": "sdclt.exe"}) for i in range(13)])
    with reader(case) as conn:
        bare = expect.evaluate(conn, "win_process_creation", {**WINDOW, "process": "sdclt"})
        named = expect.evaluate(conn, "win_process_creation", {**WINDOW, "process": "sdclt.exe"})
    assert bare.result == named.result == "present" and bare.hits_total == named.hits_total == 2

def test_an_event_off_by_default_is_not_absent_without_a_sign_it_was_logged(case):
    case.stream(logons())
    assert codes(judged(case, "win_process_creation")) == ["event_not_logged"]
    # a 4688 two hours before the window says nothing of it (patch 9-3: before, this was "absent")
    case.stream([rec("p", at=T0, columns={"event_code": "4688"}, attrs={"record_id": 100})])
    old = judged(case, "win_process_creation", process="evil.exe")
    assert old.result == "unverifiable" and codes(old) == ["event_not_logged"]
    assert old.reasons[0]["why"] == "logging_not_confirmed_for_window" and old.reasons[0]["last_seen_us"] == T0
    # one of another process in the window: the auditing was on there
    case.stream([rec("q", at=T0 + 2 * HOUR + 30 * 60 * SECOND, columns={"event_code": "4688", "process_name": "svchost.exe"},
                     attrs={"record_id": 101})])
    found = judged(case, "win_process_creation", process="evil.exe")
    assert found.result == "absent" and found.logging_basis[0]["proof"] == "in_window"


def test_a_sign_of_logging_after_the_window_does_not_count(case):
    case.stream(logons())
    case.stream([rec("p", at=T0 + 5 * HOUR, columns={"event_code": "4688"}, attrs={"record_id": 100})])
    assert codes(judged(case, "win_process_creation", process="evil.exe")) == ["event_not_logged"]


def test_a_gap_across_the_window_makes_it_unverifiable_and_names_the_gap(case):
    events = [e for e in logons() if e.norm.attrs["record_id"] not in (5, 6, 7)]
    case.stream(events)
    found = judged(case, account="mallory")
    assert found.result == "unverifiable" and codes(found) == ["log_gap"]
    (reason,) = found.reasons
    assert reason["cond"] == "b" and reason["ref"].startswith("ev:") and reason["gap"] == "record_id_jump"


def test_a_cleared_log_is_said_as_such(case):
    case.stream(logons() + [rec("c", at=T0 + 2 * HOUR + 60 * SECOND, columns={"event_code": "1102"},
                                attrs={"record_id": 1000})])
    assert "log_cleared" in codes(judged(case, account="mallory"))


def test_what_is_still_being_read_or_was_lost_keeps_it_from_absent(case):
    case.stream(logons())
    case.pending()
    assert codes(judged(case, account="mallory")) == ["incomplete_ingest"]


def test_a_partial_stream_keeps_it_from_absent(case):
    case.stream(logons(), lost=1)
    assert {"incomplete_ingest", "log_gap"} <= set(codes(judged(case, account="mallory")))


def test_a_failed_stream_of_the_kind_on_no_known_host_keeps_it_from_absent(case):
    case.stream(logons())
    out = case.open("evtx")
    writer.abandon(case.conn, out._stream.stream_id, "failed", "worker_died")
    assert codes(judged(case, account="mallory")) == ["incomplete_ingest"]


def test_times_without_a_basis_near_the_window_keep_it_from_absent(case):
    case.stream(logons() + [rec("n", at=None, naive_at=T0 + 2 * HOUR, attrs={"record_id": 500})])
    assert codes(judged(case, account="mallory")) == ["ambiguous_time"]


def test_a_match_just_outside_the_window_is_neither_present_nor_absent(case):
    case.stream(logons() + [rec("m", at=WINDOW["to_us"] + 30 * SECOND, attrs={"record_id": 900},
                                columns={"event_code": "4624", "target_account": "mallory"})])
    found = judged(case, account="mallory")
    assert found.result == "unverifiable" and found.reasons[-1]["near_window"] == 1


@pytest.mark.parametrize("window, code", [
    ({"host": "ws09"}, "not_collected"),
    ({"from_us": T0 + 10 * HOUR, "to_us": T0 + 11 * HOUR}, "not_collected"),
    ({"from_us": T0 - 3 * HOUR, "to_us": T0 - 2 * HOUR}, "log_not_retained"),
])
def test_a_window_the_collection_does_not_cover_is_not_absent(case, window, code):
    case.stream(logons())
    assert code in codes(judged(case, account="mallory", **window))


def test_an_export_alone_is_never_absent_and_says_what_was_declared(case):
    case.stream([rec("x", at=T0 + 2 * HOUR + SECOND, derived=True, attrs={"record_id": 1})], root=case.export_root)
    declarations.declare(case.conn, case.export_root.root_id, approval_uid="apr_3", product="siem 1.0",
                         filter_kind="none", hosts=["ws01"], window_from_us=T0, window_to_us=T0 + 6 * HOUR)
    found = judged(case, account="mallory")
    assert found.result == "unverifiable" and codes(found) == ["derived_source"]
    assert found.reasons[0]["declared"][0]["filter_kind"] == "none" and found.reasons[0]["hits"] == 0
    assert found.coverage_basis == "declared"


def test_an_export_with_a_match_is_present_on_a_derived_basis(case):
    case.stream([rec("x", at=T0 + 2 * HOUR + SECOND, derived=True, attrs={"record_id": 1},
                     columns={"event_code": "4624", "target_account": "mallory"})], root=case.export_root)
    found = judged(case, account="mallory")
    assert found.result == "present" and found.coverage_basis == "none"


# --- running checks into the analysis database ----------------------------------------------------

def expectation(case, uid="exp1", template="win_logon_success", params=None, predicate=None):
    params = {**WINDOW, "account": "mallory"} if params is None else params
    with closing(connect.open_analysis(case.dir, "viewer")) as conn, connect.immediate(conn):
        if conn.execute("SELECT 1 FROM inv_hypotheses WHERE hypothesis_uid = 'hyp1'").fetchone() is None:
            conn.execute("INSERT INTO inv_hypotheses (hypothesis_uid, title, statement, status, origin, created_at, "
                         "updated_at) VALUES ('hyp1', 't', 's', 'open', 'ai', 'now', 'now')")
        conn.execute("INSERT INTO inv_expectations (expectation_uid, hypothesis_id, description, polarity, template_id, "
                     "params_json, predicate_json, origin, created_at) VALUES (?, 1, 'd', 'expect_absent', ?, ?, ?, "
                     "'ai', 'now')", (uid, template, json.dumps(params), json.dumps(predicate) if predicate else None))
    return uid


def checked(case, uid):
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        return expect.check_expected(ev, an, uid)


def test_a_check_is_kept_and_a_recheck_adds_to_it(case):
    case.stream(logons())
    uid = expectation(case)
    first, second = checked(case, uid), checked(case, uid)
    assert first.verdict.result == second.verdict.result == "absent" and second.run_id > first.run_id
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        rows = an.execute("SELECT result, coverage_basis, policy_origin FROM inv_expectation_runs").fetchall()
    assert rows == [("absent", "observed", "builtin")] * 2


def test_a_free_predicate_is_never_absent(case):
    case.stream(logons())
    uid = expectation(case, template=None, predicate={"hosts": ["ws01"], "event_codes": ["4625"]})
    run = checked(case, uid)
    assert run.verdict.result == "unverifiable" and codes(run.verdict) == ["free_predicate"]
    with closing(connect.open_analysis(case.dir, "viewer")) as an, pytest.raises(sqlite3.DatabaseError):
        with connect.immediate(an):
            an.execute("INSERT INTO inv_expectation_runs (expectation_id, result, reasons_json, hits_total, "
                       "scan_complete, coverage_basis, coverage_json, policy_hash, policy_origin, generation, "
                       "checked_at) VALUES (1, 'absent', '[]', 0, 1, 'observed', '{}', x'00', 'builtin', 1, 'now')")


def test_new_evidence_lists_what_may_have_changed_without_running_it(case):
    case.stream(logons())
    uid = expectation(case)
    other = expectation(case, "exp2", params={**WINDOW, "host": "web01", "account": "x"})

    def listed():
        with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
            return {r.expectation_uid: r.why for r in expect.recheck_candidates(ev, an).items}
    assert listed() == {uid: "never_checked", other: "never_checked"}
    checked(case, uid), checked(case, other)
    assert listed() == {}
    case.stream([rec("x", host="ws01", at=T0 + 9 * HOUR, attrs={"record_id": 99})])
    assert listed() == {uid: "units_changed"}
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        assert an.execute("SELECT count(*) FROM inv_expectation_runs").fetchone()[0] == 2  # nothing ran by itself


def test_collection_requests_join_reasons_gaps_and_unread_streams_and_name_who_waits(case):
    events = [e for e in logons() if e.norm.attrs["record_id"] not in (5, 6, 7)]
    case.stream(events)
    out = case.open("evtx", name="broken.evtx")
    writer.abandon(case.conn, out._stream.stream_id, "failed", "worker_died")
    uid = expectation(case)
    checked(case, uid)
    with reader(case) as ev, closing(connect.open_analysis(case.dir, "viewer")) as an:
        found = expect.collection_requests(ev, an)
    by_code = {}
    for line in found.items:
        by_code.setdefault(line.code, []).append(line)
    gap = by_code["log_gap"]
    assert len(gap) == 1 and set(gap[0].sources) == {"expectation", "gap"} and gap[0].hypotheses == ("hyp1",)
    assert gap[0].action == "other_source" and gap[0].refs[0].startswith("ev:")
    lost = by_code["incomplete_ingest"]
    assert any(p.endswith("broken.evtx") for line in lost for p in line.paths)
    assert found.scan.complete and found.generation > 0


# --- what an export has and the original lacks ----------------------------------------------------

def test_an_event_only_the_export_has_inside_the_original_range_is_a_candidate(case):
    case.stream([e for e in logons() if e.norm.attrs["record_id"] != 3])
    case.stream([rec("x3", at=T0 + HOUR, derived=True, attrs={"record_id": 3}),
                 rec("x99", at=T0 + HOUR, derived=True, attrs={"record_id": 99}),
                 rec("x4", at=T0 + HOUR, derived=True, attrs={"record_id": 4})], root=case.export_root)
    with reader(case) as conn:
        found = expect.export_only(conn)
    assert [(i.record_id, i.observed_range) for i in found.items] == [(3, (1, 13))]
    candidates.refresh(case.conn)
    candidates.refresh(case.conn)   # twice: the same row, not two
    assert case.conn.execute("SELECT kind, target, active FROM candidates WHERE kind = 'export_only'").fetchall() == [
        ("export_only", found.items[0].cite, 1)]
