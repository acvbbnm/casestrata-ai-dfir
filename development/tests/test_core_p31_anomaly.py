"""Patch 3-1, a command that stands out and ran many times (``anomaly.detect``): every run of it was a line
of its own. A scheduled task that starts the same encoded PowerShell every five minutes filled the fifty
places of the list, and the brief's places for anomalies, with one command.

One line for a machine and a command: how many times it ran, when first and last, and five runs to look at.
"""
from __future__ import annotations

import pytest

from casestrata.core.analysis import anomaly
from query_case import SECOND, T0, Case, reader, rec

ENCODED = "powershell.exe -NoP -W Hidden -enc " + "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
OTHER = "powershell.exe -enc " + "VwByAGkAdABlAC0ASABvAHMAdAAgACIAaABlAGwAbABvACIAOwAgAFMAdABhAHIAdAAtAFMAbABlAGUAcAA="


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def started(n: int, host: str, command: str, *, at: int, process: str = "powershell.exe"):
    return rec(f"p{n}", host=host, at=at, lane="process", columns={
        "event_code": "4688", "event_type": "process_start", "process_name": process, "command_line": command})


def obfuscated(found):
    return [a for a in found.items if a.kind == "obfuscated_command"]


def test_a_command_that_ran_many_times_is_one_line_that_says_how_many(case):
    runs = 60
    case.stream([started(n, "ws01", ENCODED, at=T0 + n * 300 * SECOND) for n in range(runs)]
                + [started(100, "ws02", ENCODED, at=T0 + 7 * SECOND),              # the same command on another machine
                   started(101, "ws01", OTHER, at=T0 + 9 * SECOND),                # another command on the same one
                   started(102, "ws03", "whoami /all", at=T0, process="odd-tool.exe")])
    with reader(case) as conn:
        found = anomaly.detect(conn)
    lines = {(a.host, a.value): a for a in obfuscated(found)}
    assert set(lines) == {("ws01", ENCODED), ("ws02", ENCODED), ("ws01", OTHER)}        # it was sixty-two lines
    many = lines[("ws01", ENCODED)]
    assert many.features["count"] == runs and len(many.cites) == 5 and len(set(many.cites)) == 5
    assert (many.first_us, many.last_us) == (T0, T0 + (runs - 1) * 300 * SECOND)
    assert many.features["encoded_argument"] is True and many.score == 0.9
    assert lines[("ws02", ENCODED)].features["count"] == 1 and len(lines[("ws02", ENCODED)].cites) == 1
    # and the list has room for what else stands out: nothing was cut to fit
    assert any(a.kind == "rare_program" and a.value == "odd-tool.exe" for a in found.items)
    assert not any(n["code"] == "listed_top" for n in found.notes)


def test_the_runs_shown_are_the_first_in_time_and_a_run_without_a_time_is_still_counted(case):
    case.stream([started(n, "ws01", ENCODED, at=T0 + (9 - n) * SECOND) for n in range(8)]
                + [rec("u", host="ws01", at=None, lane="process", columns={
                    "event_code": "4688", "event_type": "process_start", "process_name": "powershell.exe",
                    "command_line": ENCODED})])
    with reader(case) as conn:
        (line,) = obfuscated(anomaly.detect(conn))
        first = [row["cite"] for row in sorted(
            (r for r in anomaly.q.scan(conn, {"event_types": ["process_start"]}).rows if r["ts_us"] is not None),
            key=lambda r: r["ts_us"])][:5]
    assert line.features["count"] == 9 and line.cites == first
    assert (line.first_us, line.last_us) == (T0 + 2 * SECOND, T0 + 9 * SECOND)
