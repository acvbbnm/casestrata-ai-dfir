"""Regression tests for the time and absence defects closed in the 2026-12 hardening (Phase 1-3)."""
from __future__ import annotations

import json
from contextlib import closing

import pytest

from casestrata.core import connect, expect, frames, timeliner
from casestrata.core import scope as scope_mod
from casestrata.core.ingest import gaps
from query_case import SECOND, T0, Case, reader, rec

HOUR = 3600 * SECOND
KST = 9 * HOUR


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def host_id(case, name="ws01"):
    return case.conn.execute("SELECT host_id FROM hosts WHERE name = ?", (name,)).fetchone()[0]


def revision(case, kind="user_tz_override"):
    return case.conn.execute(
        "INSERT INTO interp_revisions (kind, scope_json, params_json, norm_hash, approval_uid, started_at) "
        "VALUES (?, '{}', '{}', x'00', 'apr_test', 'now')", (kind,)).lastrowid


def zone(case, name, previous=None, year=None):
    """As the engine gives a host a person's zone: the times, then what is made of them."""
    with connect.immediate(case.conn):
        done = timeliner.user_zone(case.conn, host_id(case), name, revision(case), year, previous=previous)
        gaps.follow(case.conn, host_id(case))
    return done


def spans(case):
    return (case.conn.execute("SELECT first_us, last_us FROM log_units ORDER BY unit_id").fetchall(),
            case.conn.execute("SELECT first_us, last_us FROM unit_streams ORDER BY unit_id, stream_id").fetchall())


def logons(start=T0, hours=6, account="alice", rid=1, **kw):
    return [rec(f"l{rid + i}", at=start + i * HOUR // 2, attrs={"record_id": rid + i},
                columns={"event_code": "4624", "outcome": "success", "target_account": account}, **kw)
            for i in range(hours * 2 + 1)]


def judged(case, template="win_logon_success", **params):
    with reader(case) as conn:
        return expect.evaluate(conn, template, {"host": "ws01", "from_us": T0 + 2 * HOUR, "to_us": T0 + 3 * HOUR,
                                                **params})


def codes(verdict):
    return sorted({r["code"] for r in verdict.reasons})


# --- the span of a unit and its gaps follow the times ------------------------------------------------

def test_the_span_of_a_log_unit_follows_its_times_when_a_person_gives_the_zone(case):
    case.stream([rec("1", at=None, naive_at=T0), rec("2", at=None, naive_at=T0 + HOUR)])
    assert spans(case) == ([(None, None)], [(None, None)])       # no zone yet: no instant
    assert zone(case, "Asia/Seoul") == (2, 0)
    assert spans(case) == ([(T0 - KST, T0 - KST + HOUR)], [(T0 - KST, T0 - KST + HOUR)])
    assert zone(case, "UTC", previous="Asia/Seoul") == (2, 0)    # another zone: the span moves with the times
    assert spans(case) == ([(T0, T0 + HOUR)], [(T0, T0 + HOUR)])


def test_the_span_of_a_log_unit_follows_its_times_when_the_hosts_own_zone_is_found(case):
    case.stream([rec("1", at=None, naive_at=T0), rec("2", at=None, naive_at=T0 + HOUR)])
    with connect.immediate(case.conn):
        assert timeliner.resolve_time(case.conn, host_id(case), "Asia/Seoul", "host_config",
                                      revision(case, "host_tz_resolved")) == 2
        gaps.follow(case.conn, host_id(case))
    assert spans(case) == ([(T0 - KST, T0 - KST + HOUR)], [(T0 - KST, T0 - KST + HOUR)])


def test_the_engine_makes_the_spans_follow_when_a_person_gives_a_hosts_zone(tmp_path):
    from test_core_host_tz import AUTH, give_zone, make_case

    folder = make_case(tmp_path, AUTH + AUTH.replace(b"09:00:00", b"10:30:00"), mtime=1_795_300_000)
    with closing(connect.open_evidence(folder, "viewer")) as ev:
        assert ev.execute("SELECT first_us, last_us FROM log_units").fetchall() == [(None, None)]
    give_zone(folder, "web01", "Asia/Seoul")
    with closing(connect.open_evidence(folder, "viewer")) as ev:
        low, high = ev.execute("SELECT min(ts_us), max(ts_us) FROM events").fetchone()
        assert low is not None and high - low == 90 * 60 * SECOND
        assert ev.execute("SELECT first_us, last_us FROM log_units").fetchall() == [(low, high)]
        assert ev.execute("SELECT first_us, last_us FROM unit_streams").fetchall() == [(low, high)]


def test_the_gaps_of_a_log_unit_follow_its_times(case):
    case.stream([rec("1", at=None, naive_at=T0, attrs={"record_id": 1}),
                 rec("2", at=None, naive_at=T0 + HOUR, attrs={"record_id": 5}),          # records 2 to 4 are missing
                 rec("3", at=None, naive_at=T0 + 2 * HOUR, attrs={"record_id": 6},
                     columns={"event_code": "1102"})])                                   # the log was cleared
    gaps = "SELECT kind, start_us, end_us FROM unit_gaps ORDER BY kind"
    assert case.conn.execute(gaps).fetchall() == [("log_cleared", None, None), ("record_id_jump", None, None)]
    zone(case, "Asia/Seoul")
    assert case.conn.execute(gaps).fetchall() == [("log_cleared", None, T0 - KST + 2 * HOUR),
                                                  ("record_id_jump", T0 - KST, T0 - KST + HOUR)]


def test_a_time_written_without_a_year_and_never_dated_is_dated_by_the_year_a_person_gives(case):
    def bare(ref, text):   # a BSD syslog time with no date of its file to go by: no instant, no wall clock
        norm = frames.Norm("syslog", "ws01", "auth", "auth", {"event_code": "sshd"}, {}, "ssh",
                           (frames.EventTime("time", "event", None, None, 0, text, "unknown", "ambiguous"),))
        return frames.Record(f"off:{ref}", {"ref": ref}, json.dumps({"ref": ref}).encode(), norm)

    case.stream([bare("1", "Dec 31 23:59:00"), bare("2", "Jan  1 00:01:00")], artifact="syslog")
    assert zone(case, "UTC") == (0, 2)                      # a zone alone does not date them
    assert zone(case, "UTC", previous="UTC", year=2025) == (2, 0)
    times = [r[0] for r in case.conn.execute("SELECT ts_us FROM events ORDER BY event_id")]
    assert times == [1_767_225_540_000_000, 1_767_225_660_000_000]   # 2025-12-31T23:59Z, then 2026-01-01T00:01Z
    # the second line's year was told from the order of the lines: a guess, and said so
    assert case.conn.execute("SELECT DISTINCT tz_basis, tz_conf FROM events").fetchall() == [("user_override", "assumed")]


# --- absence ---------------------------------------------------------------------------------------

def test_absent_needs_every_channel_the_template_names(case):
    """Autostart keys are in SOFTWARE and in each NTUSER: one hive that says nothing is not both."""
    keys = [rec(f"k{i}", at=T0 + i * HOUR, artifact="registry", channel="software", lane="system",
                columns={"event_code": "service"}) for i in range(7)]
    case.stream(keys, artifact="registry")
    def missing(verdict):
        return [r.get("why") for r in verdict.reasons if r["code"] == "not_collected" and r.get("channel") == "ntuser"]

    found = judged(case, "win_autorun_set")
    assert found.result == "unverifiable" and missing(found) == ["channel_not_collected"]
    more = [rec(f"n{i}", at=T0 + i * HOUR, artifact="registry", channel="ntuser", lane="system",
                columns={"event_code": "mru"}) for i in range(7)]
    case.stream(more, artifact="registry")
    assert missing(judged(case, "win_autorun_set")) == []


def policy_change(ref, at, changes, subcategory="{0cce922b-69ae-11d9-bed3-505054503030}", rid=None):
    attrs = {"audit_subcategory": subcategory, "audit_changes": changes}
    if rid is not None:
        attrs["record_id"] = rid
    return rec(ref, at=at, attrs=attrs, columns={"event_code": "4719"})


def stopped(case):
    return case.conn.execute("SELECT start_us, end_us FROM unit_gaps WHERE kind = 'logging_stopped' ORDER BY gap_id"
                             ).fetchall()


def test_auditing_taken_away_is_a_gap_until_it_is_given_back_not_until_the_next_event(case):
    events = logons()
    events.insert(3, policy_change("p1", T0 + HOUR + 1, "%%8448, %%8450"))            # success and failure removed
    case.stream(events)
    assert stopped(case) == [(T0 + HOUR + 1, None)]                                    # the next logon ends nothing
    found = judged(case, account="mallory")
    assert found.result == "unverifiable" and "log_gap" in codes(found)


def test_auditing_given_back_ends_the_gap_and_auditing_added_is_none(case):
    events = logons()
    events.insert(3, policy_change("p1", T0 + HOUR + 1, "%%8448"))                     # removed
    events.insert(5, policy_change("p2", T0 + HOUR + 1800 * SECOND + 1, "%%8449",      # of another subcategory
                                   subcategory="{0cce9215-69ae-11d9-bed3-505054503030}"))
    events.insert(6, policy_change("p3", T0 + HOUR + 2400 * SECOND, "%%8449"))         # given back
    case.stream(events)
    assert stopped(case) == [(T0 + HOUR + 1, T0 + HOUR + 2400 * SECOND)]
    assert judged(case, account="mallory").result == "absent"


def test_a_policy_change_that_does_not_say_what_changed_is_a_gap_with_no_end(case):
    events = logons()
    events.insert(3, rec("p1", at=T0 + HOUR + 1, columns={"event_code": "4719"}))      # read before the mapping kept it
    case.stream(events)
    assert stopped(case) == [(T0 + HOUR + 1, None)]


def test_the_event_log_service_stopping_is_a_gap_to_the_next_event_as_before(case):
    events = logons()
    events.insert(3, rec("s1", at=T0 + HOUR + 1, columns={"event_code": "1100"}))
    case.stream(events)
    assert stopped(case) == [(T0 + HOUR + 1, T0 + HOUR + HOUR // 2)]


def test_a_copy_a_tool_made_does_not_stand_for_the_artifact_in_an_absence_check(case):
    name = "C/Windows/Prefetch/CMD.EXE-0BD30981.pf"
    case.stream([rec("1", at=T0, artifact="prefetch", channel="", lane="process", derived=True,
                     columns={"event_code": "prefetch", "process_name": "cmd.exe"})],
                artifact="prefetch", origin="tool_output", name=name)
    with reader(case) as conn:
        assert scope_mod.state(conn, "prefetch", "ws01") is None      # nothing of it was collected as it was
    case.stream([rec("2", at=T0, artifact="prefetch", channel="", lane="process",
                     columns={"event_code": "prefetch", "process_name": "cmd.exe"})],
                artifact="prefetch", name="C/Windows/Prefetch/NOTEPAD.EXE-0BD30982.pf")
    with reader(case) as conn:
        assert scope_mod.state(conn, "prefetch", "ws01") is not None


def test_two_scopes_of_a_channel_that_leave_a_hole_do_not_cover_it(case):
    case.stream(logons(start=T0 + 5 * HOUR, hours=5))            # the live log: from 5h on
    with connect.immediate(case.conn):                           # a shadow copy's log: up to 1h
        unit = case.conn.execute("SELECT host_id FROM log_units").fetchone()[0]
        case.conn.execute("INSERT INTO log_units (host_id, artifact, channel, scope, coverage_basis, first_us, last_us, "
                          "event_count) VALUES (?, 'evtx', 'Security', 'vss1', 'observed', ?, ?, 3)",
                          (unit, T0, T0 + HOUR))
    found = judged(case, account="mallory")                      # the window is 2h to 3h: in neither
    assert found.result == "unverifiable"
    assert {"log_not_retained", "not_collected"} & set(codes(found))


# --- what the reviews of this phase found -------------------------------------------------------------

def bare(ref, text):
    """A BSD syslog time with no date of its file to go by: no instant, no wall clock."""
    norm = frames.Norm("syslog", "ws01", "auth", "auth", {"event_code": "sshd"}, {}, "ssh",
                       (frames.EventTime("time", "event", None, None, 0, text, "unknown", "ambiguous"),))
    return frames.Record(f"off:{ref}", {"ref": ref}, json.dumps({"ref": ref}).encode(), norm)


def test_a_line_out_of_order_at_new_year_does_not_put_the_lines_after_it_a_year_off(case):
    lines = ["Dec 31 23:59:58", "Jan  1 00:00:01", "Dec 31 23:59:59", "Jan  1 00:00:02", "Jan  1 00:05:00"]
    case.stream([bare(str(n), text) for n, text in enumerate(lines)], artifact="syslog")
    assert zone(case, "UTC", year=2025) == (5, 0)
    years = [timeliner.EPOCH + ts * timeliner.US for (ts,) in case.conn.execute("SELECT ts_us FROM events ORDER BY event_id")]
    assert [at.year for at in years] == [2025, 2026, 2025, 2026, 2026]
    assert case.conn.execute("SELECT DISTINCT tz_conf FROM events").fetchall() == [("assumed",)]


def test_a_never_dated_line_its_year_has_no_day_for_stays_without_a_wall_clock(case):
    case.stream([bare("1", "Feb 28 10:00:00"), bare("2", "Feb 29 10:00:00")], artifact="syslog")
    assert zone(case, "UTC", year=2025) == (1, 1)                # 2025 has no 29 February
    found = case.conn.execute("SELECT ts_us IS NULL, ts_naive_us FROM events ORDER BY event_id").fetchall()
    assert found == [(0, None), (1, None)]


def test_success_auditing_taken_away_is_not_given_back_by_failure_auditing(case):
    events = logons()
    events.insert(3, policy_change("p1", T0 + HOUR + 1, "%%8448",                      # success removed
                                   subcategory="{0cce9215-69ae-11d9-bed3-505054503030}"))
    events.insert(5, policy_change("p2", T0 + HOUR + 1800 * SECOND + 1, "%%8451",      # failure added: not what was off
                                   subcategory="{0cce9215-69ae-11d9-bed3-505054503030}"))
    case.stream(events)
    assert stopped(case) == [(T0 + HOUR + 1, None)]
    found = judged(case, account="mallory")
    assert found.result == "unverifiable" and "log_gap" in codes(found)


def test_both_kinds_taken_away_need_both_given_back(case):
    sub = "{0cce9215-69ae-11d9-bed3-505054503030}"
    events = logons()
    events.insert(2, policy_change("p1", T0 + 1800 * SECOND + 1, "%%8448, %%8450", subcategory=sub))
    events.insert(4, policy_change("p2", T0 + HOUR + 1, "%%8451", subcategory=sub))              # failure back
    events.insert(6, policy_change("p3", T0 + HOUR + 1800 * SECOND + 1, "%%8449", subcategory=sub))   # success back
    case.stream(events)
    assert stopped(case) == [(T0 + 1800 * SECOND + 1, T0 + HOUR + 1800 * SECOND + 1)]
    assert judged(case, account="mallory").result == "absent"


def test_the_span_of_a_unit_that_holds_no_events_is_left_as_it_is(case):
    """A $J's unit: its span is that of its usn_rows. Nothing of it is in ``events``."""
    case.stream([rec("1", at=T0)])
    with connect.immediate(case.conn):
        unit = case.conn.execute("INSERT INTO log_units (host_id, artifact, channel, scope, coverage_basis, first_us, "
                                 "last_us, event_count) VALUES (0, 'usn', '', 'live', 'observed', 10, 20, 0)").lastrowid
        stream_id = case.conn.execute("SELECT max(stream_id) FROM streams").fetchone()[0]
        case.conn.execute("INSERT INTO unit_streams (unit_id, stream_id, first_us, last_us, records) "
                          "VALUES (?, ?, 10, 20, 5)", (unit, stream_id))
        gaps.follow(case.conn, 0)
    assert case.conn.execute("SELECT first_us, last_us FROM log_units WHERE unit_id = ?", (unit,)).fetchone() == (10, 20)
    assert case.conn.execute("SELECT first_us, last_us FROM unit_streams WHERE unit_id = ?", (unit,)).fetchone() == (10, 20)


# --- patch 9-2: an account asked for in another spelling than the one stored -------------------------------

@pytest.mark.parametrize(("given", "same"), [
    ("alice", True), ("CORP\\alice", True), ("corp\\ALICE", True), ("corp.local\\alice", True),
    ("alice@corp.local", True), ("OTHER\\alice", False), ("mallory", False), ("CORP\\", False),
])
def test_an_account_is_the_one_stored_whatever_form_it_is_asked_in(given, same):
    assert expect.same_account(given, "corp\\alice") is same


@pytest.mark.parametrize("given", ["alice", "CORP\\alice", "alice@corp.local", "corp.local\\alice"])
def test_a_logon_stored_as_domain_and_user_is_present_when_asked_by_another_form(tmp_path, given):
    from casestrata.core import accuracy as A
    b = A.Builder(tmp_path)
    b.stream(A.security(account="CORP\\alice"))
    b.conn.close()
    with closing(connect.open_evidence(b.dir, "viewer")) as conn:
        verdict = expect.evaluate(conn, "win_logon_success", {**A.WINDOW, "account": given})
    assert verdict.result == "present" and verdict.hits_total > 0
    # what was asked for is shown with the forms it was widened to (9.4)
    assert "corp\\alice" in [v.casefold() for v in verdict.predicate["targets"]]


def test_another_domains_account_of_the_same_name_is_not_taken_for_it(tmp_path):
    from casestrata.core import accuracy as A
    b = A.Builder(tmp_path)
    b.stream(A.security(account="CORP\\alice"))
    b.conn.close()
    with closing(connect.open_evidence(b.dir, "viewer")) as conn:
        verdict = expect.evaluate(conn, "win_logon_success", {**A.WINDOW, "account": "OTHER\\alice"})
    assert verdict.result == "absent" and verdict.predicate["targets"] == ["OTHER\\alice"]


@pytest.mark.parametrize(("given", "stored", "found"), [
    ("CONTOSO\\alice", "ad.contoso.com\\alice", "unsure"),     # a NetBIOS name need not be the first label
    ("alice@contoso.com", "corp\\alice", "unsure"),
    ("DMEVALS\\mscott", "dmevals.local\\mscott", "same"),
    ("corp.local\\alice", "corp.example.com\\alice", None),    # two DNS names: two domains
    ("OTHER\\alice", "corp\\alice", None),                     # two NetBIOS names: two domains
])
def test_a_netbios_and_a_dns_name_of_another_first_label_may_be_one_domain(given, stored, found):
    assert expect.account_match(given, stored) == found


def test_an_absence_does_not_rest_on_a_domain_name_that_may_be_the_one_asked_for(tmp_path):
    from casestrata.core import accuracy as A
    b = A.Builder(tmp_path)
    b.stream(A.security(account="ad.contoso.com\\alice"))
    b.conn.close()
    with closing(connect.open_evidence(b.dir, "viewer")) as conn:
        verdict = expect.evaluate(conn, "win_logon_success", {**A.WINDOW, "account": "CONTOSO\\alice"})
    assert verdict.result == "unverifiable"
    reason = next(r for r in verdict.reasons if r.get("why") == "account_form")
    assert reason["code"] == "scan_incomplete" and reason["accounts"] == ["ad.contoso.com\\alice"]
