"""A person gives a host's time zone from the map's undated lane (Phase E, E9)."""
import os
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, control, decide, digest, map as map_mod, seal
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest.engine import Engine
from casestrata.core.store import casedir

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"


AUTH = b"Nov 21 09:00:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n"


def make_case(tmp_path, auth: bytes, more: dict[str, bytes] | None = None, mtime: float | None = None) -> Path:
    folder = tmp_path / "case"
    casedir.create(folder, "case-0001")
    logs = tmp_path / "ev" / "var" / "log"
    logs.mkdir(parents=True)
    (logs / "auth.log").write_bytes(auth)
    for name, data in (more or {}).items():
        (logs / name).write_bytes(data)
    if mtime is not None:   # the files' date, which gives a time written without a year its year
        for log in logs.iterdir():
            os.utime(log, (mtime, mtime))
    with closing(connect.open_control(folder)) as ctl:
        control.request(ctl, "register_root", {"path": str(tmp_path / "ev"), "label": "kape",
                                               "source_class": "collection"}, requested_by="human", approval_uid="apr_1")
    Engine(folder, workers=1).run(once=True)
    with closing(connect.open_control(folder)) as ctl:
        control.request(ctl, "ingest", {"root_id": 1}, requested_by="human")
    Engine(folder, workers=1).run(once=True)
    with closing(connect.open_analysis(folder, "viewer")) as an, connect.immediate(an):
        seal.create_key(an, PASS, params=FAST)
    return folder


@pytest.fixture
def case(tmp_path) -> Path:
    return make_case(tmp_path, AUTH)


def give_zone(case, host, zone, year=None):
    with closing(connect.open_control(case)) as ctl, closing(connect.open_evidence(case, "viewer")) as ev, \
            closing(connect.open_analysis(case, "viewer")) as an:
        key = seal.open_key(an, PASS)
        target, proposal = decide.tz_proposal(host, zone, year)
        seen = digest.review(ev, an, "reinterpretation", target, "authorize", proposal=proposal)["view_digest"]
        approval, job = decide.set_host_tz(ctl, ev, an, key, host, zone, seen, year=year)
    Engine(case, workers=1).run(once=True)
    return approval, job


def times(case):
    with closing(connect.open_evidence(case, "viewer")) as ev:
        return ev.execute("select ts_us, ts_naive_us, tz_conf, tz_basis from events order by event_id").fetchall()


def test_a_zone_a_person_gives_moves_the_undated_event_onto_the_time_axis(case):
    before = times(case)[0]
    assert before[0] is None and before[2] == "ambiguous"
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        generation = ev.execute("select value from meta where key = 'generation'").fetchone()[0]
        drawn = map_mod.version(an, ev)
    with closing(connect.open_control(case)) as ctl, closing(connect.open_evidence(case, "viewer")) as ev, \
            closing(connect.open_analysis(case, "viewer")) as an:
        key = seal.open_key(an, PASS)
        target, proposal = decide.tz_proposal("web01", "Asia/Seoul")
        seen = digest.review(ev, an, "reinterpretation", target, "authorize", proposal=proposal)["view_digest"]
        approval, job = decide.set_host_tz(ctl, ev, an, key, "web01", "Asia/Seoul", seen)
    assert job.state == "queued" and job.approval_uid == approval.approval_uid
    Engine(case, workers=1).run(once=True)
    ts_us, naive, conf, basis = times(case)[0]
    # the zone is a person's now, but the year of "Nov 21" was the file's date: still a guess, and said
    assert basis == "year_assumed" and conf == "assumed"
    assert naive is None and ts_us == before[1] - 9 * 3600 * 1_000_000   # 09:00 in Seoul is 00:00 UTC
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        # pages read before are stale, and the map's polling sees the moved point
        assert int(ev.execute("select value from meta where key = 'generation'").fetchone()[0]) == int(generation) + 1
        assert map_mod.version(an, ev) != drawn
    with closing(connect.open_evidence(case, "viewer")) as ev:
        assert ev.execute("select tz_name, tz_basis from hosts where name = 'web01'").fetchone() == (
            "Asia/Seoul", "user_override")


def test_a_zone_needs_a_signature_and_a_real_name(case):
    with closing(connect.open_control(case)) as ctl:
        bare = control.request(ctl, "reinterpret", {"kind": "user_tz", "host": "web01", "tz": "Asia/Seoul"},
                               requested_by="human").job_uid
        wrong = control.request(ctl, "reinterpret", {"kind": "user_tz", "host": "web01", "tz": "Mars/Olympus"},
                                requested_by="human", approval_uid="apr_x").job_uid
    Engine(case, workers=1).run(once=True)
    with closing(connect.open_control(case)) as ctl:
        assert control.get(ctl, bare).error_code == "E_HUMAN_ONLY"
        assert control.get(ctl, wrong).error_code == "E_INVALID_PARAMS"
    with pytest.raises(CaseStrataError):
        decide.tz_proposal("", "UTC")


def utc(text):
    from datetime import datetime, timezone
    return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp() * 1_000_000)


def test_the_year_a_person_gives_dates_the_times_written_without_one(tmp_path):
    case = make_case(tmp_path, b"Dec 31 23:59:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n"
                               b"Jan  1 00:00:05 web01 sshd[12]: Accepted password for lee from 203.0.113.7 port 22 ssh2\n"
                               b"2026-11-20T08:00:00 web01 sshd[13]: Accepted password for park from 203.0.113.8 port 22 ssh2\n")
    give_zone(case, "web01", "UTC", year=2005)
    rows = times(case)
    # the first line is in the year given, the next one after New Year in the year after
    assert rows[0] == (utc("2005-12-31T23:59:00"), None, "derived", "user_override")
    assert rows[1] == (utc("2006-01-01T00:00:05"), None, "derived", "user_override")
    # a time written with its year is dated as it was written
    assert rows[2] == (utc("2026-11-20T08:00:00"), None, "derived", "user_override")
    with closing(connect.open_evidence(case, "viewer")) as ev:
        assert ev.execute("select params_json from interp_revisions where kind = 'user_tz_override'").fetchone()[0] == (
            '{"tz": "UTC", "year": 2005}')


def test_a_year_for_several_logs_moves_them_all_by_as_much_and_keeps_their_order(tmp_path):
    # auth.log.1 ran up to New Year and auth.log on from it; the files are dated 10 January 2026, so
    # their years came out 2025 and 2026. The year a person gives is the earliest log's: both move by
    # as much and stay in that order, and the order between them still rests on the files' dates.
    from datetime import datetime, timezone
    case = make_case(tmp_path, b"Jan  3 08:00:00 web01 sshd[12]: Accepted password for lee from 203.0.113.7 port 22 ssh2\n",
                     {"auth.log.1": b"Dec 20 09:00:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n"},
                     mtime=datetime(2026, 1, 10, tzinfo=timezone.utc).timestamp())
    give_zone(case, "web01", "UTC")
    assert sorted(r[0] for r in times(case)) == [utc("2025-12-20T09:00:00"), utc("2026-01-03T08:00:00")]
    give_zone(case, "web01", "UTC", year=2005)
    rows = times(case)
    assert sorted(r[0] for r in rows) == [utc("2005-12-20T09:00:00"), utc("2006-01-03T08:00:00")]
    assert {r[2:] for r in rows} == {("assumed", "user_override")}


def test_a_line_a_few_seconds_out_of_order_is_not_a_year_off(tmp_path):
    # rsyslog mixing sources writes a line or two out of order at a month's end
    from datetime import datetime, timezone
    case = make_case(tmp_path, b"".join(f"{t} web01 sshd[1]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n".encode()
                                        for t in ("Mar 31 23:59:58", "Apr  1 00:00:01", "Mar 31 23:59:59", "Apr  1 00:00:02")),
                     mtime=datetime(2024, 6, 1, tzinfo=timezone.utc).timestamp())
    give_zone(case, "web01", "UTC")
    guessed = [r[0] for r in times(case)]
    give_zone(case, "web01", "UTC", year=2024)   # the year the file's date gave: nothing moves
    assert [r[0] for r in times(case)] == guessed == [utc("2024-03-31T23:59:58"), utc("2024-04-01T00:00:01"),
                                                      utc("2024-03-31T23:59:59"), utc("2024-04-01T00:00:02")]


def test_a_new_zone_moves_every_time_the_host_zone_placed_so_the_host_keeps_one_zone(tmp_path):
    case = make_case(tmp_path, AUTH + b"2026-11-20T08:00:00 web01 sshd[13]: Accepted password for park from 203.0.113.8 port 22 ssh2\n")
    give_zone(case, "web01", "UTC")
    give_zone(case, "web01", "Asia/Seoul", year=2020)
    rows = times(case)
    assert rows[0][0] == utc("2020-11-21T00:00:00")   # 09:00 in Seoul, the year a person's
    assert rows[1][0] == utc("2026-11-19T23:00:00")   # 08:00 in Seoul too, not 08:00 UTC any more
    assert {r[3] for r in rows} == {"user_override"}


def test_a_year_that_takes_a_time_out_of_range_stops_nothing_and_leaves_it_without_a_time(case):
    give_zone(case, "web01", "UTC")
    before = times(case)
    _, job = give_zone(case, "web01", "America/New_York", year=9999)   # 9999-11-21 is fine; see the next
    with closing(connect.open_control(case)) as ctl:
        assert control.get(ctl, job.job_uid).state == "finished"
    dec = make_case(case.parent / "dec", b"Dec 31 23:00:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n")
    give_zone(dec, "web01", "UTC")
    kept = times(dec)
    _, job = give_zone(dec, "web01", "America/New_York", year=9999)   # 31 December 9999 23:00 west of UTC: no instant
    with closing(connect.open_control(dec)) as ctl:
        done = control.get(ctl, job.job_uid)
    assert done.state == "finished" and done.result["events_left"] == 1
    # no instant: no time again, its wall clock kept for the next zone or year
    assert times(dec) == [(None, kept[0][0], "ambiguous", "unknown")] and before[0][0] is not None


def test_a_line_the_new_year_has_no_day_for_goes_back_to_no_time_and_the_next_zone_reads_it_right(tmp_path):
    # 29 February came out 2024 from the file's date; 2023 has none. It is not left placed in UTC while
    # the host's zone becomes Seoul: it has no time again, and UTC given once more puts it back exactly.
    from datetime import datetime, timezone
    case = make_case(tmp_path, b"Feb 29 12:00:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n",
                     mtime=datetime(2024, 6, 1, tzinfo=timezone.utc).timestamp())
    give_zone(case, "web01", "UTC")
    assert times(case)[0][0] == utc("2024-02-29T12:00:00")
    give_zone(case, "web01", "Asia/Seoul", year=2023)
    assert times(case)[0][0] is None and times(case)[0][2:] == ("ambiguous", "unknown")
    give_zone(case, "web01", "UTC")
    assert times(case)[0][0] == utc("2024-02-29T12:00:00")


def test_a_wall_clock_a_daylight_saving_change_skips_is_read_again_from_what_was_written(tmp_path):
    case = make_case(tmp_path, b"2026-03-08T02:30:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n")
    give_zone(case, "web01", "America/New_York")
    assert times(case)[0][2] == "assumed"   # 02:30 that day is not on New York's clocks
    give_zone(case, "web01", "Asia/Seoul")
    assert times(case)[0][0] == utc("2026-03-07T17:30:00") and times(case)[0][2] == "derived"   # 02:30 in Seoul


def test_a_year_given_later_dates_again_what_was_dated_with_a_guessed_year(case):
    give_zone(case, "web01", "UTC")
    assert times(case)[0][2:] == ("assumed", "year_assumed")
    give_zone(case, "web01", "Asia/Seoul", year=2019)
    assert times(case)[0] == (utc("2019-11-21T00:00:00"), None, "derived", "user_override")


@pytest.mark.parametrize("year", [1969, 10000, "2005", True, 2005.0])
def test_a_year_is_a_whole_number_in_range(case, year):
    with pytest.raises(CaseStrataError) as caught:
        decide.tz_proposal("web01", "UTC", year)
    assert caught.value.code == "E_INVALID_PARAMS"
    with closing(connect.open_control(case)) as ctl:
        job = control.request(ctl, "reinterpret", {"kind": "user_tz", "host": "web01", "tz": "UTC", "year": year},
                              requested_by="human", approval_uid="apr_x").job_uid
    Engine(case, workers=1).run(once=True)
    with closing(connect.open_control(case)) as ctl:
        assert control.get(ctl, job).error_code == "E_INVALID_PARAMS"


def test_the_map_says_which_times_were_written_without_a_year(case):
    with closing(connect.open_evidence(case, "viewer")) as ev:
        cite = "ev:" + ev.execute("select hex(event_uid) from events").fetchone()[0].lower()
    give_zone(case, "web01", "UTC")
    with closing(connect.open_evidence(case, "viewer")) as ev:
        guessed = map_mod._evidence_time(ev, cite)
    give_zone(case, "web01", "UTC", year=2019)
    with closing(connect.open_evidence(case, "viewer")) as ev:
        given = map_mod._evidence_time(ev, cite)
    # the record wrote no year: said whether the year was the file's date or a person's
    assert (guessed["no_year"], guessed["tz_basis"]) == (True, "year_assumed")
    assert (given["no_year"], given["tz_basis"], given["tz_conf"]) == (True, "user_override", "derived")
