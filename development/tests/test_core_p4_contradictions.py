"""Patch 4, part 2-2: a program that ran without a record of it (``analysis/contradictions.py``).

As it was every run time a Prefetch file gives was judged by two templates, each a judgment of its own
(the units, the coverage, the gaps, three counts): two hundred runs were four hundred judgments, the
first two hundred in time order whatever they were, and the same program run twice in a minute twice.

Now what a machine's logs can say at all is looked at once for the machine (is process creation
recorded there, from when to when, is anything of the case unread), the records of the programs are
fetched together, and only a run that could be judged "not there" is judged, the newest first.
"""
from __future__ import annotations

import pytest

from casestrata.core import expect
from casestrata.core.analysis import contradictions
from query_case import SECOND, T0, Case, reader, rec

MINUTE = 60 * SECOND


def creations(host: str, program: str, minutes: range, *, code: str = "4688", prefix: str = "c") -> list:
    """Process creation records of ``program`` on ``host``, one at the start of each minute."""
    return [rec(f"{prefix}-{host}-{m}", host=host, at=T0 + m * MINUTE, lane="process", attrs={"record_id": m + 1},
                columns={"event_code": code, "process_name": program}) for m in minutes]


def runs(host: str, program: str, minutes, *, second: int = 30, prefix: str = "pf") -> list:
    """Run times a Prefetch file of ``program`` gives, at ``second`` of each minute."""
    return [rec(f"{prefix}-{host}-{program}-{m}-{second}", host=host, at=T0 + m * MINUTE + second * SECOND,
                artifact="prefetch", channel="", lane="process", columns={"process_name": program.upper()})
            for m in minutes]


def counted(case: Case):
    """(the contradictions of the kind, the notes by code, how many statements were run)."""
    seen: list[str] = []
    with reader(case) as conn:
        conn.set_trace_callback(seen.append)
        found = contradictions.detect(conn)
        conn.set_trace_callback(None)
    return ([c for c in found.items if c.kind == "ran_unlogged"], {n["code"]: n for n in found.notes}, len(seen))


def case_of(tmp_path, name: str, logs: list, prefetch: list) -> Case:
    case = Case(tmp_path / name)
    by_host: dict[str, list] = {}
    for record in logs:
        by_host.setdefault(record.norm.host, []).append(record)
    for host, records in by_host.items():
        case.stream(records, name=f"{host}-Security.evtx")
    if prefetch:
        case.stream(prefetch, artifact="prefetch", name="runs.pf")
    return case


@pytest.mark.parametrize("what", ["recorded", "not_logged", "not_kept"])
def test_the_statements_do_not_grow_with_the_run_times(tmp_path, what):
    """Ten times the run times, the same number of statements: when the runs have their records, when
    the machine does not record process creation, and when its log does not reach back to them."""
    sizes = {}
    for n in (20, 200):
        (tmp_path / str(n)).mkdir()
        if what == "recorded":
            logs = creations("ws01", "tool.exe", range(0, 420))
            prefetch = runs("ws01", "tool.exe", range(100, 100 + n))
        elif what == "not_logged":
            logs = creations("ws01", "tool.exe", range(0, 420), code="4624")     # a Security log, of logons alone
            prefetch = runs("ws01", "tool.exe", range(100, 100 + n))
        else:
            logs = creations("ws01", "cmd.exe", range(300, 420))                 # the log begins five hours in
            prefetch = runs("ws01", "tool.exe", range(10, 10 + n))
        case = case_of(tmp_path, str(n), logs, prefetch)
        found, notes, statements = counted(case)
        case.close()
        assert found == []
        if what != "recorded":
            assert notes["ran_unverifiable"]["runs"] == n
        sizes[n] = statements
    assert sizes[200] <= sizes[20] + 4, sizes


def test_the_newest_runs_are_judged_first_and_a_program_once_a_minute(tmp_path, monkeypatch):
    """Sixty minutes of a program with no record of it, started twice in each minute. One judgment a
    minute, the newest first, and no more than are judged at most: the rest is said."""
    monkeypatch.setattr(contradictions, "RAN_CHECKS", 12)
    logs = creations("ws01", "cmd.exe", range(0, 420))
    prefetch = runs("ws01", "evil.exe", range(100, 160), second=10) + runs("ws01", "evil.exe", range(100, 160), second=40)
    case = case_of(tmp_path, "c", logs, prefetch)
    found, notes, _ = counted(case)
    case.close()
    minutes = sorted((c.ts_us - T0) // MINUTE for c in found)
    assert minutes == list(range(148, 160))                       # the last twelve minutes, each once
    assert all(c.detail["process_name"] == "EVIL.EXE" and c.detail["templates"] == ["win_process_creation"] for c in found)
    cut = notes["ran_unlogged_cut"]
    assert cut["judged"] == 12 and cut["left"] == 48


def test_three_machines_each_by_what_its_own_logs_can_say(tmp_path):
    """One machine records process creation and has no record of the program: a contradiction. One does not
    record it, one has no event log at all: of those nothing can be said, and that is counted."""
    logs = creations("ws01", "cmd.exe", range(0, 300)) + creations("ws02", "cmd.exe", range(0, 300), code="4624")
    prefetch = (runs("ws01", "evil.exe", (100, 110)) + runs("ws01", "cmd.exe", (120,))
                + runs("ws02", "evil.exe", (100, 110, 115)) + runs("srv01", "evil.exe", (100,)))
    case = case_of(tmp_path, "c", logs, prefetch)
    found, notes, _ = counted(case)
    case.close()
    assert sorted((c.host, (c.ts_us - T0) // MINUTE) for c in found) == [("ws01", 100), ("ws01", 110)]
    assert notes["ran_unverifiable"]["runs"] == 4


def test_what_is_found_is_what_a_judgment_of_every_run_finds(tmp_path):
    """The same answer as judging each run by itself, as it was done: recorded runs, runs before the log
    begins, runs in a log that was cleared in between, on machines that record and that do not."""
    logs = (creations("ws01", "cmd.exe", range(60, 300)) + creations("ws01", "tool.exe", range(100, 140), prefix="t")
            + creations("ws02", "cmd.exe", range(0, 300), code="4624"))
    programs = ("evil.exe", "tool.exe", "cmd.exe")
    prefetch = [r for i, program in enumerate(programs) for host in ("ws01", "ws02")
                for r in runs(host, program, range(20 + i, 290, 37))]
    case = case_of(tmp_path, "c", logs, prefetch)
    found, _, _ = counted(case)
    expected = set()
    with reader(case) as conn:
        for record in prefetch:
            at = record.norm.times[0].ts_us
            params = {"host": record.norm.host, "from_us": at - contradictions.RAN_WINDOW_US,
                      "to_us": at + contradictions.RAN_WINDOW_US, "process": record.norm.columns["process_name"]}
            verdicts = [expect.evaluate(conn, template, params) for template in contradictions.PROCESS_TEMPLATES]
            if not any(v.result == "present" for v in verdicts) and any(v.result == "absent" for v in verdicts):
                expected.add((record.norm.host, at))
    case.close()
    assert expected and {(c.host, c.ts_us) for c in found} == expected


def test_an_export_holds_what_the_original_lacks_within_what_is_asked(tmp_path):
    """``export_only`` narrowed by the machines and the time asked for, and cut at a number, in the database."""
    case = Case(tmp_path)
    for host in ("ws01", "ws02", "srv01"):
        case.stream([rec(f"o-{host}-{i}", host=host, at=T0 + i * MINUTE, attrs={"record_id": i * 2}) for i in range(1, 40)],
                    name=f"{host}.evtx")
        case.stream([rec(f"x-{host}-{i}", host=host, at=T0 + i * MINUTE, attrs={"record_id": i}, derived=True)
                     for i in range(2, 60)], root=case.export_root, name=f"{host}-export.evtx")
    seen: list[str] = []
    with reader(case) as conn:
        whole = expect.export_only(conn)
        conn.set_trace_callback(seen.append)
        some = expect.export_only(conn, hosts=["WS02"], from_us=T0 + 10 * MINUTE, to_us=T0 + 20 * MINUTE)
        conn.set_trace_callback(None)
        cut = expect.export_only(conn, limit=5)
    assert {i.host for i in whole.items} == {"ws01", "ws02", "srv01"} and whole.scan.complete
    assert some.items and {i.host for i in some.items} == {"ws02"}
    assert all(T0 + 10 * MINUTE <= i.ts_us < T0 + 20 * MINUTE for i in some.items)
    assert [i.cite for i in some.items] == [i.cite for i in whole.items
                                             if i.host == "ws02" and T0 + 10 * MINUTE <= i.ts_us < T0 + 20 * MINUTE]
    assert len(cut.items) == 5 and not cut.scan.complete and cut.scan.stopped_by == "row_budget"
    reading = [s for s in seen if "record_id" in s]
    assert reading and all(s.count("$.record_id") == 1 for s in reading), reading     # worked out once for a row
    assert not [s for s in reading if "srv01" in s or "ws01" in s]


def test_which_fields_tell_the_runs_apart_is_found_in_one_pass_over_them(tmp_path, monkeypatch):
    """The fields that differ from run to run (the program) were looked for by comparing every run with
    every other: a field all runs share (the event code) was compared for each pair of them, eight
    thousand runs sixty-four million times, and no time budget stops what is not a reading."""
    looked = [0]

    class Counting(dict):
        def get(self, *args):
            looked[0] += 1
            return super().get(*args)

    real = expect._bind

    def bound(template, params):
        host, low, high, fields = real(template, params)
        return host, low, high, Counting(fields)

    monkeypatch.setattr(expect, "_bind", bound)
    case = case_of(tmp_path, "runs", creations("ws01", "evil.exe", range(0, 600, 2)), [])

    def asked(count: int) -> list[dict]:
        return [{"host": "ws01", "from_us": T0 + m * MINUTE - 20 * SECOND, "to_us": T0 + m * MINUTE + 20 * SECOND,
                 "process": "evil.exe" if m % 3 else f"other{m}.exe"} for m in range(count)]

    with reader(case) as conn:
        looked[0] = 0
        few = expect.recorded(conn, "win_process_creation", asked(60))
        for_few = looked[0]
        looked[0] = 0
        many = expect.recorded(conn, "win_process_creation", asked(600))
        for_many = looked[0]
    assert few == many[:60] and many == [bool(m % 3) and m % 2 == 0 for m in range(600)]
    assert 0 < for_many <= 12 * for_few, (for_few, for_many)        # ten times the runs: it was a hundred times the looks
