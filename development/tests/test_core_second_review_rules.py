"""Defects an independent review found in how times are placed and how Sigma rules are evaluated
(2026-12-01): each is made to happen here first, then closed.

- a person's zone for a host moved the times of the host's derived streams too (6.4: a host's zone is
  not a derived stream's)
- ``cidr``: an IPv4 address a log wrote as IPv6 (``::ffff:10.1.2.3``) was in no IPv4 network, so a
  filter for the inside did not take it out
- a number a log wrote in hexadecimal (``0x1a2c``, as Security 4688 writes a process id) was no number
- ``base64offset`` of one byte gave an empty text at one of its three places, and a rule that looks
  for it "anywhere" matched every event
- a condition written ``AND`` / ``OR`` / ``NOT``, or one that names a selection with a hyphen, was skipped
- every part of ``a and b`` was evaluated when the first had already said no
- a pattern that backtracks without end ran in the engine itself in ``rescan_rules``, and the record of
  every event was read back before it was known whether any rule could fit the event
"""
from __future__ import annotations

import json
import os
import sqlite3
import time

import pytest
import yaml

from casestrata.core import connect, normalize, rules, timeliner
from casestrata.core.ingest import detections, renormalize
from query_case import SECOND, T0, Case, rec

NORM = normalize.default()
HOUR = 3600 * SECOND
KST = 9 * HOUR


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def compiled(detection: str, logsource: str = "{product: windows, service: security}"):
    return rules.compile_rule(yaml.safe_load(f"logsource: {logsource}\ndetection: {detection}"),
                              NORM.sigma, frozenset(NORM.fields) | rules.CONTEXT, "t")


def active(detection: str, logsource: str = "{product: windows, service: security}"):
    rule = compiled(detection, logsource)
    assert rule.active, rule.skip_reason
    return rule


def ev(code=4624, **columns):
    return rules.view_of("evtx", "Security", str(code), "auth", columns, {}, "ws01")


# --- a person's zone for a host -------------------------------------------------------------------

def times(case):
    return case.conn.execute("SELECT s.origin, e.ts_us, e.ts_naive_us, e.tz_basis FROM events e JOIN streams s "
                             "ON s.stream_id = e.stream_id ORDER BY e.event_id").fetchall()


def give_zone(case, name, year=None, previous=None):
    with connect.immediate(case.conn):
        host = case.conn.execute("SELECT host_id FROM hosts WHERE name = 'ws01'").fetchone()[0]
        rev = case.conn.execute(
            "INSERT INTO interp_revisions (kind, scope_json, params_json, norm_hash, approval_uid, started_at) "
            "VALUES ('user_tz_override', '{}', '{}', x'00', 'apr_test', 'now')").lastrowid
        return timeliner.user_zone(case.conn, host, name, rev, year, previous=previous)


def test_a_persons_zone_for_a_host_does_not_place_the_times_of_its_derived_streams(case):
    """What a tool or a SIEM wrote without an offset is in the zone that tool was set to, which nobody
    has told: the host's zone is the zone of the host's own logs."""
    case.stream([rec("1", at=None, naive_at=T0)])
    case.stream([rec("2", at=None, naive_at=T0)], origin="tool_output", name="hayabusa.csv")
    assert give_zone(case, "Asia/Seoul") == (1, 0)
    assert times(case) == [("original", T0 - KST, None, "user_override"), ("tool_output", None, T0, "unknown")]
    # and again with another zone: the derived stream's time is still the wall clock it was
    assert give_zone(case, "UTC", previous="Asia/Seoul") == (1, 0)
    assert times(case) == [("original", T0, None, "user_override"), ("tool_output", None, T0, "unknown")]


def test_a_persons_year_does_not_date_the_lines_of_a_derived_stream(case):
    from casestrata.core import frames

    def bare(ref, text):
        norm = frames.Norm("syslog", "ws01", "auth", "auth", {"event_code": "sshd"}, {}, "ssh",
                           (frames.EventTime("time", "event", None, None, 0, text, "unknown", "ambiguous"),))
        return frames.Record(f"off:{ref}", {"ref": ref}, json.dumps({"ref": ref}).encode(), norm)

    case.stream([bare("1", "Dec 31 23:59:00")], artifact="syslog")
    case.stream([bare("2", "Dec 31 23:59:00")], artifact="syslog", name="export.log",
                root=case.export_root)       # under an export root every stream is a query export
    assert give_zone(case, "UTC", year=2025) == (1, 0)
    assert [(origin, ts is not None) for origin, ts, _, _ in times(case)] == [("original", True), ("query_export", False)]


# --- cidr -----------------------------------------------------------------------------------------

INSIDE = "{sel: {EventID: 4624}, inside: {IpAddress|cidr: ['10.0.0.0/8', '192.168.0.0/16']}, condition: sel and not inside}"


@pytest.mark.parametrize(("address", "fires"), [
    ("10.1.2.3", False), ("::ffff:10.1.2.3", False), ("::FFFF:192.168.7.7", False), ("::ffff:0a01:0203", False),
    ("203.0.113.9", True), ("::ffff:203.0.113.9", True), ("2001:db8::1", True), ("not an address", True),
])
def test_an_ipv4_address_written_as_ipv6_is_in_its_ipv4_network(address, fires):
    assert active(INSIDE).matches(ev(src_ip=address)) is fires


def test_an_ipv4_address_is_in_the_ipv6_network_that_is_written_for_it():
    rule = active("{sel: {IpAddress|cidr: '::ffff:10.0.0.0/104'}, condition: sel}")
    assert rule.matches(ev(src_ip="10.1.2.3")) and rule.matches(ev(src_ip="::ffff:10.9.9.9"))
    assert not rule.matches(ev(src_ip="11.1.2.3")) and not rule.matches(ev(src_ip="2001:db8::1"))


# --- numbers a log wrote in hexadecimal --------------------------------------------------------------

@pytest.mark.parametrize(("detection", "pid", "hit"), [
    ("{sel: {ProcessId|gt: 1000}, condition: sel}", "0x1a2c", True),           # 6700
    ("{sel: {ProcessId|gt: 7000}, condition: sel}", "0x1a2c", False),
    ("{sel: {ProcessId|lte: 6700}, condition: sel}", "0X1A2C", True),
    ("{sel: {ProcessId|lt: '0x1a2d'}, condition: sel}", "6700", True),        # the bound in hexadecimal, the log in decimal
    ("{sel: {ProcessId: 6700}, condition: sel}", "0x1a2c", True),
    ("{sel: {ProcessId: '6700'}, condition: sel}", "0x1a2c", True),
    ("{sel: {ProcessId: '0x1A2C'}, condition: sel}", "6700", True),
    ("{sel: {ProcessId: '0x1a2c'}, condition: sel}", "0x00001a2c", True),      # as some logs pad it
    ("{sel: {ProcessId: 6701}, condition: sel}", "0x1a2c", False),
    ("{sel: {ProcessId: 4}, condition: sel}", "0x4", True),
    ("{sel: {ProcessId: 4}, condition: sel}", "4", True),
    ("{sel: {ProcessId: 4}, condition: sel}", "0x", False),                    # not a number: a text like any other
    ("{sel: {ProcessId: 4}, condition: sel}", "04", False),                    # decimal against decimal is as written
    ("{sel: {ProcessId|gt: 1}, condition: sel}", "0xzz", False),
])
def test_a_number_a_log_wrote_in_hexadecimal_is_that_number(detection, pid, hit):
    assert active(detection).matches(ev(code=4688, pid=pid)) is hit


def test_a_text_that_only_looks_like_a_number_is_not_compared_as_one():
    """Only what is written as a hexadecimal number on one side: a hash or a name is a text."""
    rule = active("{sel: {CommandLine: 'cafe'}, condition: sel}")
    assert rule.matches(ev(command_line="CAFE")) and not rule.matches(ev(command_line="0xcafe"))
    assert not active("{sel: {CommandLine|contains: 26}, condition: sel}").matches(ev(command_line="0x1a"))


# --- base64offset ---------------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["A", "''"])
def test_a_value_too_short_to_show_in_base64_at_every_place_is_not_looked_for(value):
    """One byte, read at the second of the three places it can start, fixes no character of the
    base64 text: looked for "anywhere", that is every text."""
    rule = compiled(f"{{sel: {{CommandLine|base64offset|contains: {value}}}, condition: sel}}",
                    "{product: windows, category: process_creation}")
    assert (rule.active, rule.skip_reason) == (False, "unsupported:base64offset_short")


def test_two_bytes_show_at_every_place():
    import base64

    rule = active("{sel: {CommandLine|base64offset|contains: 'IE'}, condition: sel}")
    for lead in ("", "a", "ab"):
        assert rule.matches(ev(command_line="x " + base64.b64encode((lead + "IEX").encode()).decode()))
    assert not rule.matches(ev(command_line="powershell -nop")) and not rule.matches(ev(command_line=""))


# --- conditions -----------------------------------------------------------------------------------

@pytest.mark.parametrize(("detection", "view", "hit"), [
    ("{sel: {EventID: 4624}, f: {LogonType: 3}, condition: sel AND NOT f}", ev(logon_type=10), True),
    ("{sel: {EventID: 4624}, f: {LogonType: 3}, condition: sel AND NOT f}", ev(logon_type=3), False),
    ("{sel: {EventID: 4625}, other: {LogonType: 10}, condition: sel OR other}", ev(logon_type=10), True),
    ("{sel-1: {LogonType: 10}, sel-2: {LogonType: 3}, condition: sel-1 or sel-2}", ev(logon_type=3), True),
    ("{sel-1: {LogonType: 10}, sel-2: {LogonType: 3}, condition: 1 OF sel-*}", ev(logon_type=2), False),
    ("{sel-1: {LogonType: 10}, sel-2: {EventID: 4624}, condition: ALL OF sel-*}", ev(logon_type=10), True),
    ("{sel: {EventID: 4624}, filter-main: {LogonType: 3}, condition: sel and not 1 of filter-*}", ev(logon_type=3), False),
    ("{sel: {EventID: 4624}, _f: {LogonType: 3}, condition: Any Of Them}", ev(logon_type=3), True),
])
def test_a_condition_in_capitals_or_with_a_hyphen_in_a_name_is_read(detection, view, hit):
    assert active(detection).matches(view) is hit


def test_a_selection_named_like_a_word_of_the_condition_in_capitals_is_that_selection():
    rule = active("{NOT: {LogonType: 3}, sel: {EventID: 4624}, condition: sel and NOT}")
    assert rule.matches(ev(logon_type=3)) and not rule.matches(ev(logon_type=10))


def test_the_codes_a_rule_needs_are_read_from_a_condition_in_capitals():
    """What narrows the events a rule is tried on (its ``EventID``) is read from ``sel AND NOT f`` as
    from ``sel and not f``: the same rule, tried on the same events."""
    lower = active("{sel: {EventID: 4624}, f: {LogonType: 3}, condition: sel and not f}")
    upper = active("{sel: {EventID: 4624}, f: {LogonType: 3}, condition: sel AND NOT f}")
    either = active("{sel: {EventID: 4624}, other: {EventID: 4625}, condition: sel OR other}")
    assert upper.codes == lower.codes == frozenset({"4624"})
    assert either.codes is None


class Asked(dict):
    """A view that keeps which of its fields were read."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.read: list[str] = []

    def get(self, key, default=None):
        self.read.append(key)
        return super().get(key, default)


@pytest.mark.parametrize("condition", ["a and b", "all of them", "a and (b or b)", "a and not b"])
def test_what_follows_a_part_that_said_no_is_not_evaluated(condition):
    rule = active(f"{{a: {{CommandLine|contains: zzz}}, b: {{Image|endswith: x}}, condition: {condition}}}",
                  "{product: windows, category: process_creation}")
    view = Asked(rules.view_of("evtx", "Security", "4688", "process", {"event_type": "process_start",
                                                                       "command_line": "whoami", "process_path": "x"}, {}))
    assert rule.matches(view) is False
    assert "command_line" in view.read and "process_path" not in view.read


# --- patterns -------------------------------------------------------------------------------------

@pytest.mark.parametrize("pattern", [
    "(a+)+$", "(a*)*b", "(\\w+\\s?)*$", "(.*)+x", "((ab)+)+c", "(a|b+)+c", "(a{1,40}){1,40}b", "(?:\\d+)*$",
    "^(([a-z])+.)+[A-Z]([a-z])+$",
])
def test_a_pattern_that_tries_every_split_of_a_text_is_not_run(pattern):
    rule = compiled(f"{{sel: {{CommandLine|re: {json.dumps(pattern)}}}, condition: sel}}",
                    "{product: windows, category: process_creation}")
    assert (rule.active, rule.skip_reason) == (False, "unsupported:regex_backtracking")


@pytest.mark.parametrize(("pattern", "text"), [
    ("(?:[a-z0-9-]+\\.)+com$", "a.b.example.com"), ("(\\\\[^\\\\]+)+\\\\cmd\\.exe$", "C:\\Windows\\System32\\cmd.exe"),
    ("^[A-Za-z0-9+/]{20,}={0,2}$", "QUJDREVGR0hJSktMTU5PUFFSU1Q="), ("-e(nc)?\\s+\\S+", "powershell -enc AAAA"),
    ("(a+)++$", "aaaa"), ("(?>a+)+$", "aaaa"), ("(ab){2,5}c", "ababc"),
])
def test_a_pattern_whose_repeats_are_kept_apart_runs(pattern, text):
    rule = active(f"{{sel: {{CommandLine|re: {json.dumps(pattern)}}}, condition: sel}}",
                  "{product: windows, category: process_creation}")
    assert rule.matches(rules.view_of("evtx", "Security", "4688", "process",
                                      {"event_type": "process_start", "command_line": text}, {}))


# --- rescan ---------------------------------------------------------------------------------------

def ruleset_of(tmp_path, *detections_):
    folder = tmp_path / "rules"
    folder.mkdir()
    for number, detection in enumerate(detections_):
        (folder / f"r{number}.yml").write_text(
            f"title: r{number}\nid: second-review-{number}\nlogsource: {{product: windows, service: security}}\n"
            f"detection: {detection}\n", encoding="utf-8")
    return rules.builtin(NORM, [folder]), folder


def logon(ref, code, **data):
    fields = {"Event": {"System": {"Channel": "Security", "EventID": str(code), "Computer": "ws01",
                                   "Provider": {"Name": "Microsoft-Windows-Security-Auditing"},
                                   "TimeCreated": {"SystemTime": "2026-11-21T09:00:00.000000Z"}, "EventRecordID": int(ref)},
                        "EventData": data}}
    n = NORM.apply(fields, "evtx")
    from casestrata.core import frames
    norm = frames.Norm("evtx", "ws01", "Security", n.lane, dict(n.columns), dict(n.attrs), n.summary,
                       (frames.EventTime("Event.System.TimeCreated.SystemTime", "event", T0 + int(ref) * SECOND, None, 0,
                                         "2026-11-21T09:00:00.000000Z", "utc_by_format", "exact"),))
    return frames.Record(f"rec:{ref}", fields, json.dumps(fields).encode(), norm)


def found(case):
    return case.conn.execute("SELECT e.record_ref, r.rule_uid FROM detections d JOIN rules r ON r.rule_id = d.rule_id "
                             "JOIN events e ON e.event_id = d.event_id WHERE r.rule_uid LIKE 'second-review%' "
                             "ORDER BY e.event_id, r.rule_uid").fetchall()


def test_a_rescan_reads_back_the_record_of_an_event_only_when_a_rule_could_fit_it(case, tmp_path, monkeypatch):
    ruleset, _ = ruleset_of(tmp_path, "{sel: {EventID: 4720, TargetUserName|startswith: 'svc'}, condition: sel}")
    filler = logon("1", 4634, TargetUserName="alice")          # a logoff: no rule of the set is for it
    assert not ruleset.candidates(rules.view_of("evtx", "Security", "4634", filler.norm.lane, filler.norm.columns,
                                                filler.norm.attrs, "ws01")), "or the test says nothing"
    case.rule_ids = detections.ensure(case.conn, ruleset)
    case.stream([logon(str(n), 4634, TargetUserName="alice") for n in range(1, 40)]
                + [logon("40", 4720, TargetUserName="svc-backup")], name="Security.evtx")
    read = []
    again = renormalize.fields_of
    monkeypatch.setattr(renormalize, "fields_of", lambda conn, raw_id, *a: read.append(raw_id) or again(conn, raw_id, *a))
    done = detections.rescan(case.conn, ruleset, case.rule_ids)
    assert found(case) == [("rec:40", "second-review-0")] and done["scanned"] == 40
    assert len(read) == 1                       # the one event a rule could fit, not the forty


# The rules process, with an evaluation that does not end for an event that says HANG: what a pattern
# that backtracks does on a text made for it, without depending on how long one takes on this PC.
HANGS = (
    "import importlib.util, sys, time\n"
    "spec = importlib.util.spec_from_file_location(\n"
    "    'casestrata', sys.argv[1] + '/__init__.py', submodule_search_locations=[sys.argv[1]])\n"
    "package = importlib.util.module_from_spec(spec)\n"
    "sys.modules['casestrata'] = package\n"
    "spec.loader.exec_module(package)\n"
    "from casestrata.core import rules\n"
    "from casestrata.core.rules import serve\n"
    "plain = rules.Ruleset.explain\n"
    "def explain(self, view):\n"
    "    while 'HANG' in str(view.get('command_line')):\n"
    "        time.sleep(0.05)\n"
    "    return plain(self, view)\n"
    "rules.Ruleset.explain = explain\n"
    "raise SystemExit(serve._entry())\n"
)


def test_an_evaluation_that_does_not_end_is_given_up_and_the_rescan_goes_on(case, tmp_path):
    """In a process of its own, as a worker parses: the engine waits ``seconds`` for it, ends it, says
    which event it was and goes on with the next."""
    import sys

    from casestrata.core.ingest import ruleguard
    from casestrata.core.rules import serve

    ruleset, folder = ruleset_of(tmp_path, "{sel: {EventID: 4688, CommandLine|contains: 'whoami'}, condition: sel}")
    case.rule_ids = detections.ensure(case.conn, ruleset)
    case.stream([logon("1", 4688, CommandLine="cmd /c whoami"), logon("2", 4688, CommandLine="HANG " * 4),
                 logon("3", 4688, CommandLine="whoami /all"), logon("4", 4624, LogonType="3")], name="Security.evtx")
    with ruleguard.Guard(ruleset, [str(folder)], NORM, cwd=str(case.dir), seconds=3.0,
                         command=lambda: [sys.executable, "-I", "-c", HANGS, serve._PACKAGE]) as guard:
        started = time.monotonic()
        done = detections.rescan(case.conn, ruleset, case.rule_ids, guard=guard)
        took = time.monotonic() - started
    assert found(case) == [("rec:1", "second-review-0"), ("rec:3", "second-review-0")]
    assert done["scanned"] == 4 and done["given_up"] == 1
    given = done["given_up_events"]
    assert [case.conn.execute("SELECT record_ref FROM events WHERE event_id = ?", (e,)).fetchone()[0] for e in given] == ["rec:2"]
    assert took < 60


def test_a_guard_finds_what_the_rules_find_in_the_engine(case, tmp_path):
    from casestrata.core.ingest import ruleguard

    ruleset, folder = ruleset_of(
        tmp_path, "{sel: {EventID: 4624, LogonType: 3}, f: {TargetUserName: 'ANONYMOUS LOGON'}, condition: sel and not f}",
        "{keywords: ['kerberoast'], condition: keywords}")
    case.rule_ids = detections.ensure(case.conn, ruleset)
    case.stream([logon("1", 4624, TargetUserName="ANONYMOUS LOGON", LogonType="3"),
                 logon("2", 4624, TargetUserName="alice", LogonType="3"),
                 logon("3", 4624, TargetUserName="bob", LogonType="10", Note="a Kerberoast attempt")], name="Security.evtx")
    detections.rescan(case.conn, ruleset, case.rule_ids)
    plain = found(case) + case.conn.execute("SELECT matched FROM detections ORDER BY event_id, rule_id").fetchall()
    with ruleguard.Guard(ruleset, [str(folder)], NORM, cwd=str(case.dir)) as guard:
        done = detections.rescan(case.conn, ruleset, case.rule_ids, guard=guard)
    assert found(case) + case.conn.execute("SELECT matched FROM detections ORDER BY event_id, rule_id").fetchall() == plain
    assert [uid for _, uid in found(case)] == ["second-review-0", "second-review-1"] and done["given_up"] == 0


def test_a_guard_refuses_other_rules_than_the_engines(case, tmp_path):
    from casestrata.core.ingest import ruleguard

    ruleset, folder = ruleset_of(tmp_path, "{sel: {EventID: 4624}, condition: sel}")
    (folder / "later.yml").write_text("title: later\nid: second-review-later\nlogsource: {product: windows, service: security}\n"
                                      "detection: {sel: {EventID: 1}, condition: sel}\n", encoding="utf-8")
    with pytest.raises(ruleguard.GuardError):
        with ruleguard.Guard(ruleset, [str(folder)], NORM, cwd=str(case.dir)) as guard:
            guard.explain([ev()])


def test_a_guard_that_cannot_be_started_is_this_jobs_trouble_and_not_the_case_folders(case, tmp_path):
    """An ``OSError`` out of a job is read as the case folder failing, and the engine stops for it."""
    from casestrata.core.ingest import ruleguard

    ruleset, folder = ruleset_of(tmp_path, "{sel: {EventID: 4624}, condition: sel}")
    missing = str(tmp_path / "no such program.exe")
    with pytest.raises(ruleguard.GuardError):
        with ruleguard.Guard(ruleset, [str(folder)], NORM, cwd=str(case.dir), command=lambda: [missing]) as guard:
            guard.explain([ev()])


def test_a_rescan_is_heard_from_between_the_questions_of_one_batch(case, tmp_path, monkeypatch):
    """One batch is thousands of events, and a guard may wait its limit for each question: the sign of
    life and the look at a stop come between the questions, not only between the batches."""
    ruleset, _ = ruleset_of(tmp_path, "{sel: {EventID: 4720}, condition: sel}")
    case.rule_ids = detections.ensure(case.conn, ruleset)
    case.stream([logon(str(n), 4720, TargetUserName=f"svc{n}") for n in range(1, 8)], name="Security.evtx")
    monkeypatch.setattr(detections, "ASK", 2)
    ticks = []
    done = detections.rescan(case.conn, ruleset, case.rule_ids, tick=lambda: ticks.append(1))
    # each 4720 is a hit of the rule here and of the builtin cs-0017-account-created (patch 9-2)
    assert done["detections"] == 2 * 7
    assert len(ticks) == 2 + 3          # before each of the two reads of the table, and between the four questions

    class Stop(Exception):
        pass

    def stop():
        ticks.append(1)
        if len(ticks) == 2:              # the first is before the batch is read: the second is between two questions
            raise Stop
    ticks.clear()
    with pytest.raises(Stop):
        detections.rescan(case.conn, ruleset, case.rule_ids, tick=stop)
    assert found(case) == []             # nothing of a batch that was not finished is written


@pytest.mark.parametrize("stopped_by", ["the rules process", "a stop that was asked for"])
def test_a_renormalize_stopped_half_way_says_that_events_changed(case, tmp_path, stopped_by):
    """The streams it had read again are rewritten, each in its own transaction. Whatever stops it
    after that (the rules that cannot be asked, a stop that was asked for), what rests on those
    events as they were is stale: the generation goes up, the spans follow, and the revision says
    how many events changed without saying it finished."""
    from casestrata.core.ingest import ruleguard

    ruleset, folder = ruleset_of(tmp_path, "{sel: {EventID: 4720}, condition: sel}")
    case.rule_ids = detections.ensure(case.conn, ruleset)
    case.stream([logon(str(n), 4634, TargetUserName="alice") for n in range(1, 4)], name="Security.evtx")
    case.stream([logon("9", 4720, TargetUserName="svc")], name="Security2.evtx")

    def generation():
        return int(case.conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0])

    def revisions():
        return case.conn.execute("SELECT stream_id, interp_rev FROM events ORDER BY event_id").fetchall()
    before, untouched = generation(), revisions()

    class Stop(Exception):
        pass
    if stopped_by == "the rules process":
        # a rule file added after the engine read its rules: the process refuses, at the first event it is asked
        (folder / "later.yml").write_text("title: later\nid: second-review-later\nlogsource: {product: windows, "
                                          "service: security}\ndetection: {sel: {EventID: 1}, condition: sel}\n",
                                          encoding="utf-8")
        with pytest.raises(ruleguard.GuardError):
            with ruleguard.Guard(ruleset, [str(folder)], NORM, cwd=str(case.dir)) as guard:
                renormalize.run(case.conn, NORM, ruleguard.Guarded(guard, ruleset), case.rule_ids)
    else:
        ticks = []

        def tick():
            ticks.append(1)
            if len(ticks) == 2:          # before the second stream
                raise Stop
        with pytest.raises(Stop):
            renormalize.run(case.conn, NORM, ruleset, case.rule_ids, tick=tick)
    after = revisions()
    assert after[:3] != untouched[:3] and after[3:] == untouched[3:]     # the first stream was read again, the second not
    assert generation() == before + 1
    (changed, finished), = case.conn.execute("SELECT rows_changed, finished_at FROM interp_revisions "
                                             "WHERE kind = 'renormalize'").fetchall()
    assert changed == 3 and finished is None


def test_the_stop_of_a_renormalize_is_what_goes_up_when_the_database_cannot_be_written_either(case, tmp_path):
    """The stop finds the first stream rewritten and goes to say so, and the database is held by
    someone else: what goes up is the stop that was asked for, not the wait that ran out (a job that
    was cancelled is ``cancelled``, not ``failed``)."""
    ruleset, _ = ruleset_of(tmp_path, "{sel: {EventID: 4720}, condition: sel}")
    case.rule_ids = detections.ensure(case.conn, ruleset)
    case.stream([logon(str(n), 4634, TargetUserName="alice") for n in range(1, 4)], name="Security.evtx")
    case.stream([logon("9", 4720, TargetUserName="svc")], name="Security2.evtx")
    case.conn.execute("PRAGMA busy_timeout = 300")
    held = []

    class Stop(Exception):
        pass
    ticks = []

    def tick():
        ticks.append(1)
        if len(ticks) == 2:              # before the second stream: the first is rewritten
            other = sqlite3.connect(os.path.join(case.dir, "evidence.sqlite"), isolation_level=None)
            held.append(other)
            other.execute("BEGIN IMMEDIATE")
            raise Stop
    try:
        with pytest.raises(Stop):
            renormalize.run(case.conn, NORM, ruleset, case.rule_ids, tick=tick)
    finally:
        for other in held:
            other.execute("ROLLBACK")
            other.close()


def test_a_renormalize_is_heard_from_inside_a_stream(case, tmp_path, monkeypatch):
    """One stream may be millions of records: the sign of life and the look at a stop come between its
    records, not only before it. A stop inside a stream leaves that stream as it was."""
    ruleset, _ = ruleset_of(tmp_path, "{sel: {EventID: 4720}, condition: sel}")
    case.rule_ids = detections.ensure(case.conn, ruleset)
    case.stream([logon(str(n), 4634, TargetUserName="alice") for n in range(1, 8)], name="Security.evtx")
    monkeypatch.setattr(renormalize, "ASK", 2)
    ticks = []
    done = renormalize.run(case.conn, NORM, ruleset, case.rule_ids, tick=lambda: ticks.append(1))
    assert done["streams"] == 1 and done["events_changed"] == 7
    assert len(ticks) == 1 + 3           # before the stream, and after every two of its seven records

    def state():
        return (case.conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0],
                case.conn.execute("SELECT event_id, interp_rev FROM events ORDER BY event_id").fetchall())

    class Stop(Exception):
        pass

    def stop():
        ticks.append(1)
        if len(ticks) == 2:              # the first is before the stream: the second is inside it
            raise Stop
    ticks.clear()
    before = state()
    with pytest.raises(Stop):
        renormalize.run(case.conn, NORM, ruleset, case.rule_ids, tick=stop)
    assert state() == before             # nothing of a stream that was not read to its end is written


def test_a_renormalize_stopped_before_any_stream_changes_nothing(case, tmp_path):
    ruleset, _ = ruleset_of(tmp_path, "{sel: {EventID: 4720}, condition: sel}")
    case.rule_ids = detections.ensure(case.conn, ruleset)
    case.stream([logon("1", 4634, TargetUserName="alice")], name="Security.evtx")
    before = int(case.conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0])

    class Stop(Exception):
        pass

    def tick():
        raise Stop
    with pytest.raises(Stop):
        renormalize.run(case.conn, NORM, ruleset, case.rule_ids, tick=tick)
    assert int(case.conn.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()[0]) == before
