"""The third alpha test (2026-12-03), the domain side: what a person is given to judge, and what the map says.

- Time stomping. A case of two Windows disks had 195,662 files whose $SI creation is before their $FN one, of
  237,136: an installed system is made of such files (an image is laid down, a package unpacked, with the
  times the files had where they were built). The candidates were the newest ten thousand of them and a line
  saying the rest was not looked at; the one file of that case whose times a person had set was not among
  them. A candidate is now a file whose creation times disagree and that was not made in a bulk creation
  (hundreds of files on that disk in the minutes around its $FN creation), outside the folders a system
  keeps its packages in.
- The map. A look that found nothing was a point of its own every time: seven of the same search from the
  same record were seven crosses. They are one point that says seven. A point says what it stands for in the
  case (the step of the kill chain, the hypothesis, the pin) beside how the AI came to it.
"""
from __future__ import annotations

import re
import sqlite3
from contextlib import closing, contextmanager

import pytest

from casestrata.core import board, connect, ids
from casestrata.core import map as map_mod
from casestrata.core.analysis import contradictions, triage
from casestrata.core.ingest import candidates
from casestrata.core.mcp_server import Server
from casestrata.core.store import query as q
from query_case import Case, reader

import mft_build as mb
from test_core_map import build, call, cites, session
from test_core_map import case as map_case  # noqa: F401  (a fixture)
from test_core_p4_files import _four, load, plain, traced

INSTALL = 1_600_300_800          # a minute's start: the files of an installation get their $FN creation here
BUILT = 1_377_000_000            # 2013: when the installed files were built
LATER = 1_600_500_000            # after the installation, minutes that hold a file or two
HOUR = 3600


def volume(files: list[tuple]) -> bytes:
    """An $MFT of files by their paths (folders are made as they are named): (path, $SI created, $FN created)
    in seconds, or the four FILETIMEs of either in place of its seconds."""
    entries: dict[int, bytes] = {}
    folders = {"": 5}

    def folder(path: str) -> int:
        if path not in folders:
            parent, _, name = path.rpartition("\\")
            above = folder(parent)
            number = folders[path] = 64 + len(entries)
            entries[number] = mb.entry(number, name, above, is_dir=True, parent_seq=5 if above == 5 else 1)
        return folders[path]
    for path, si, fn in files:
        parent, _, name = path.rpartition("\\")
        above = folder(parent)
        number = 64 + len(entries)
        entries[number] = mb.entry(number, name, above, si=_four(si), fn=_four(fn), parent_seq=5 if above == 5 else 1)
    return mb.volume(entries)


def installed(n: int, folder: str = "Windows\\System32", at: int = INSTALL) -> list[tuple]:
    """``n`` files an installation laid down within half a minute, each built years before (whole seconds:
    a package keeps its times to the second)."""
    return [(f"{folder}\\lib{i:04}.dll", BUILT + i, at + i % 30) for i in range(n)]


def stamps(conn, **more):
    found = contradictions.detect(conn, **more)
    return {c.detail["path"]: c for c in found.items if c.kind == "timestomp"}, found.notes


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


@pytest.fixture
def bulk(monkeypatch):
    monkeypatch.setattr(contradictions, "STOMP_BULK", 50, raising=False)
    return 50


SECRET = "FileShare\\Secret\\Beth_Secret.txt"


def test_what_an_installation_laid_down_is_no_candidate_and_the_file_a_person_stamped_is(case, bulk):
    load(case, "dc01", volume(installed(120) + [(SECRET, LATER, LATER + 4 * HOUR + 0.97)]))
    with reader(case) as conn:
        found, notes = stamps(conn)
        assert set(found) == {SECRET}, sorted(found)
        one = found[SECRET]
        assert one.host == "dc01" and one.cites[0].startswith("fs:")
        assert one.detail["reason"] == "usec_zero" and one.detail["strength"] == "strong"
        assert one.detail["si_created_us"] == LATER * 1_000_000 and one.detail["fn_created_us"] > one.detail["si_created_us"]
        assert "si_modified_us" in one.detail and "fn_modified_us" in one.detail
        assert one.detail["made_near"] == 1                     # the files made on that disk in those minutes
        assert not [n for n in notes if n.get("code") == "timestomp_cut"]
        # every file whose times disagree is still there to be listed, as it was
        assert q.select_files(conn, {"stomped": True}, limit=1).total == 121


def test_why_a_file_is_a_candidate_is_said_by_what_marks_it(case, bulk):
    old = mb.filetime(LATER - 9 * HOUR + 0.5)
    files = installed(120) + [
        ("Windows\\System32\\evil.dll", LATER, LATER + HOUR),                        # whole second, a program
        ("Users\\kim\\AppData\\Local\\Temp\\run.ps1", LATER + 0.5, LATER + 2 * HOUR),   # where a user writes
        ("ProgramData\\notes.txt", LATER + 0.25, LATER + 3 * HOUR),                  # neither: said as weak
        ("old.bin", 315_532_800.5, LATER + 5 * HOUR),                                # 1980: no file of this disk
        # the creation set after the name was written, the modification before it
        ("Windows\\Temp\\ahead.txt", (mb.filetime(LATER + 8 * HOUR + 0.5), old, old, old), LATER + 7 * HOUR),
        # folders a system keeps its packages in: left out wherever the file was made
        ("Windows\\WinSxS\\amd64_x\\pkg.dll", LATER, LATER + 9 * HOUR),
        ("Windows\\servicing\\Packages\\a.cat", LATER, LATER + 10 * HOUR),
        # a copy: made now, with the modification it had where it came from. Not a creation that disagrees
        ("Users\\kim\\Downloads\\copied.exe", (mb.filetime(LATER + 11 * HOUR), old, old, old), LATER + 11 * HOUR),
    ]
    load(case, "ws01", volume(files))
    with reader(case) as conn:
        found, _ = stamps(conn)
        said = {path: (c.detail["reason"], c.detail["strength"]) for path, c in found.items()}
        assert said == {
            "Windows\\System32\\evil.dll": ("usec_zero_exec", "strong"),
            "Users\\kim\\AppData\\Local\\Temp\\run.ps1": ("user_path_exec", "weak"),
            "ProgramData\\notes.txt": ("si_before_fn", "weak"),
            "old.bin": ("si_out_of_range", "weak"),
            "Windows\\Temp\\ahead.txt": ("si_after_fn", "weak"),
        }, said
        assert found["Windows\\System32\\evil.dll"].detail["reasons"] == ["usec_zero_exec"]


def test_a_bulk_creation_is_counted_on_the_disk_it_happened_on_and_over_the_minutes_around(case, bulk):
    """Four machines. The second has one file made in the minute the first was being installed: the
    installation is not its own. The third has fifty files in one minute and one more in the next:
    fifty-one made there in the minutes around each, one over what a handful of files is. The fourth has
    fifty in all, and they are candidates."""
    load(case, "ws01", volume(installed(120)))
    load(case, "ws02", volume([("Tools\\drop.exe", BUILT, INSTALL + 10)]))
    edge = [(f"Data\\f{i:03}.bin", BUILT + i, INSTALL + i) for i in range(bulk)]                  # one minute
    load(case, "ws03", volume(edge + [("Data\\late.bin", BUILT, INSTALL + 61)]))
    load(case, "ws04", volume(edge[:bulk - 1] + [("Data\\late.bin", BUILT, INSTALL + 61)]))       # fifty with it
    with reader(case) as conn:
        found = contradictions.detect(conn)
        by_host: dict[str, set[str]] = {}
        for c in found.items:
            if c.kind == "timestomp":
                by_host.setdefault(c.host, set()).add(c.detail["path"])
        assert by_host.get("ws02") == {"Tools\\drop.exe"} and "ws01" not in by_host and "ws03" not in by_host
        assert len(by_host["ws04"]) == bulk
        only = contradictions.detect(conn, {"hosts": ["ws04"]})
        assert {c.host for c in only.items if c.kind == "timestomp"} == {"ws04"}


def test_the_candidates_are_found_in_one_reading_of_the_table_whatever_its_size(case, bulk):
    load(case, "ws01", volume(installed(120) + [(SECRET, LATER, LATER + 4 * HOUR)]))
    with reader(case) as conn:
        few = traced(conn, lambda: stamps(conn))
    load(case, "ws02", volume(installed(600, "Program Files\\App") + plain(300) + [("x.exe", LATER, LATER + HOUR)]))
    with reader(case) as conn:
        out = []
        many = traced(conn, lambda: out.append(stamps(conn)))
        assert set(out[0][0]) == {SECRET, "x.exe"}
        assert len(many) == len(few) <= 3, (len(few), len(many))
        for statement in many:
            lines = [row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + statement)]
            assert not any("TEMP B-TREE" in line for line in lines), lines


def test_more_candidates_than_are_listed_are_said_with_the_newest_kept(case, bulk, monkeypatch):
    monkeypatch.setattr(contradictions, "STOMPS_LISTED", 3)
    load(case, "ws01", volume([(f"Users\\kim\\f{i}.exe", LATER + i * 600, LATER + 90 * HOUR + i * 600) for i in range(8)]))
    with reader(case) as conn:
        found, notes = stamps(conn)
        assert sorted(found) == ["Users\\kim\\f5.exe", "Users\\kim\\f6.exe", "Users\\kim\\f7.exe"]
        cut = [n for n in notes if n.get("code") == "timestomp_cut"]
        assert cut and (cut[0]["listed"], cut[0]["total"]) == (3, 8)


def test_a_reading_the_time_ran_out_on_says_so_and_names_no_file(case, bulk, monkeypatch):
    load(case, "ws01", volume(installed(120) + [(SECRET, LATER, LATER + 4 * HOUR)]))

    @contextmanager
    def out_of_time(conn, at):
        raise q._Stopped()
        yield
    with reader(case) as conn:
        monkeypatch.setattr(q, "_deadline", out_of_time)
        found, notes = stamps(conn)
        assert not found
        cut = [n for n in notes if n.get("code") == "timestomp_cut"]
        assert cut and cut[0]["stopped_by"] == "time_budget"


def out_of_time(*args, **kwargs):
    """The reading of the table as it ends when its time is up: no file named, and not read to the end."""
    return q.Apart((), 0, 0, False)


def test_a_reading_the_time_ran_out_on_is_no_result_that_looked_at_everything(case, bulk, monkeypatch):
    """The line that says so was there, and the result still said it had read everything: an AI was given
    no candidate and ``complete`` together, and the brief did not say it was cut."""
    load(case, "ws01", volume(installed(120) + [(SECRET, LATER, LATER + 4 * HOUR)]))
    monkeypatch.setattr(contradictions.q, "stomped_apart", out_of_time)
    with reader(case) as conn:
        found = contradictions.detect(conn)
        assert not [c for c in found.items if c.kind == "timestomp"]
        assert not found.scan.complete and found.scan.stopped_by == "time_budget"
        cut = [n for n in found.notes if n.get("code") == "timestomp_cut"]
        assert cut and cut[0]["stopped_by"] == "time_budget"
        brief = triage.brief(conn)
        assert not brief.scan.complete and brief.scan.stopped_by == "time_budget"
        assert [n for n in brief.notes if n.get("code") == "scan_incomplete"]
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        said = call(server, "contradictions")
        assert said["scan"]["complete"] is False and said["scan"]["stopped_by"] == "time_budget"


def test_candidates_found_before_stay_when_a_later_reading_runs_out_of_time(case, bulk, monkeypatch):
    """A reading that was stopped looked at no file: the candidates of the reading before it are not gone.
    (They were put away, and one line saying the reading was cut was all that was left.)"""
    load(case, "dc01", volume(installed(120) + [(SECRET, LATER, LATER + 4 * HOUR)]))
    candidates.refresh(case.conn)
    whole = q.stomped_apart
    active = "SELECT target FROM candidates WHERE kind = 'timestomp' AND active = 1 ORDER BY target"
    before = [row[0] for row in case.conn.execute(active)]
    assert len(before) == 1 and before[0].startswith("fs:")
    monkeypatch.setattr(contradictions.q, "stomped_apart", out_of_time)
    kept = candidates.refresh(case.conn)
    assert [row[0] for row in case.conn.execute(active)] == sorted(["cut", *before])
    # how many are active, the ones kept with them (it said the ones found by this reading alone)
    assert kept == case.conn.execute("SELECT count(*) FROM candidates WHERE active = 1").fetchone()[0]
    monkeypatch.setattr(contradictions.q, "stomped_apart", whole)      # read to the end again: the line goes
    candidates.refresh(case.conn)
    assert [row[0] for row in case.conn.execute(active)] == before


def test_a_creation_time_that_was_wiped_is_a_candidate_listed_after_the_dated_ones(case, bulk, monkeypatch):
    at = mb.filetime(LATER + 0.5)
    files = [(f"Users\\kim\\f{i}.txt", LATER + i * 600 + 0.5, LATER + 90 * HOUR + i * 600) for i in range(3)]
    files.append(("Users\\kim\\wiped.txt", (0, at, at, at), LATER + 95 * HOUR))
    load(case, "ws01", volume(files))
    with reader(case) as conn:
        found, _ = stamps(conn)
        wiped = found["Users\\kim\\wiped.txt"]
        assert wiped.detail["si_created_us"] is None and wiped.detail["reasons"][0] == "si_created_missing"
        # a time that is not there is no place in time: with room for three, the three that have one are kept
        monkeypatch.setattr(contradictions, "STOMPS_LISTED", 3)
        found, notes = stamps(conn)
        assert sorted(found) == ["Users\\kim\\f0.txt", "Users\\kim\\f1.txt", "Users\\kim\\f2.txt"]
        cut = [n for n in notes if n.get("code") == "timestomp_cut"]
        assert cut and (cut[0]["listed"], cut[0]["total"]) == (3, 4)


def test_a_creation_far_ahead_is_out_of_range_and_a_program_at_the_top_of_a_disk_is_said_to_be_there(case, bulk):
    old = mb.filetime(LATER - 9 * HOUR + 0.5)
    files = installed(120) + [
        # 2100, more than a year from now (the modification is before the name was written, as on a file stamped)
        ("Users\\kim\\ahead.txt", (mb.filetime(4_102_444_800.5), old, old, old), LATER + HOUR),
        ("drop.exe", LATER + 0.5, LATER + 3 * HOUR),                           # at the top of the disk
        ("Users\\kim\\tool.exe", LATER + 0.25, LATER + 5 * HOUR),              # where a user writes
    ]
    load(case, "ws01", volume(files))
    with reader(case) as conn:
        found, _ = stamps(conn)
        assert found["Users\\kim\\ahead.txt"].detail["reasons"] == ["si_out_of_range", "si_after_fn"]
        # "a program in a folder a user writes to" was said of a file that is in no folder
        assert found["drop.exe"].detail["reasons"] == ["root_exec"]
        assert found["Users\\kim\\tool.exe"].detail["reasons"] == ["user_path_exec"]
    # a row that has a name and no path is not known to be at the top of anything
    alone = {"name": "a.exe", "path": None, "si_created_us": LATER * 1_000_000 + 5, "fn_created_us": (LATER + HOUR) * 1_000_000 + 5}
    assert contradictions.stomp_reasons(alone) == ["si_before_fn"]


FAR = 4_102_444_800.5            # 2100


def test_a_file_stamped_whole_is_a_candidate_though_no_time_of_it_is_before_its_name(case, bulk):
    """Every $SI time wiped, or every one set after the name was written: no time of $SI is before the same
    time of $FN, and the file was no candidate (only the rows marked so were read). The tests of these
    marks had a modification before the name and did not see it."""
    files = installed(120) + [
        ("Users\\kim\\gone.txt", (0, 0, 0, 0), LATER + HOUR),
        ("Users\\kim\\ahead.txt", (mb.filetime(FAR),) * 4, LATER + 3 * HOUR),
        ("Users\\kim\\later.txt", (mb.filetime(LATER + 9 * HOUR + 0.5),) * 4, LATER + 5 * HOUR),
    ]
    load(case, "ws01", volume(files))
    with reader(case) as conn:
        assert q.select_files(conn, {"stomped": True}, limit=1).total == 120      # none of the three is marked
        found, _ = stamps(conn)
        assert {path: c.detail["reasons"] for path, c in found.items()} == {
            "Users\\kim\\gone.txt": ["si_created_missing"],
            "Users\\kim\\ahead.txt": ["si_out_of_range", "si_after_fn"],
            "Users\\kim\\later.txt": ["si_after_fn"],
        }


def test_a_mark_no_installation_leaves_is_a_candidate_in_the_minute_of_a_bulk_creation(case, bulk):
    """A wiped creation, one set after the name was written or one out of any disk's time is no package's
    time: made among a hundred files it was let go with them. A creation before the name is (an image
    keeps when its files were built), and so are the folders a system keeps its packages in."""
    files = installed(120) + [
        ("Windows\\System32\\gone.dll", (0, 0, 0, 0), INSTALL + 5),
        ("Windows\\System32\\ahead.dll", (mb.filetime(FAR),) * 4, INSTALL + 6),
        ("Windows\\System32\\after.dll", (mb.filetime(INSTALL + 40.5),) * 4, INSTALL + 7),
        ("Windows\\WinSxS\\amd64_y\\after.dll", (mb.filetime(INSTALL + 41.5),) * 4, INSTALL + 8),
    ]
    load(case, "ws01", volume(files))
    with reader(case) as conn:
        found, _ = stamps(conn)
        assert {path: c.detail["reason"] for path, c in found.items()} == {
            "Windows\\System32\\gone.dll": "si_created_missing",
            "Windows\\System32\\ahead.dll": "si_out_of_range",
            "Windows\\System32\\after.dll": "si_after_fn",
        }
        assert all(c.detail["made_near"] > bulk for c in found.values())


def test_a_reading_stopped_while_the_rows_of_the_candidates_are_read_says_so(case, bulk, monkeypatch):
    """The second reading (the rows of the files kept, by their ids) ran under no time: on a case of
    thousands it was the one statement a stopped budget did not stop."""
    load(case, "ws01", volume(installed(120) + [(SECRET, LATER, LATER + 4 * HOUR)]))
    whole, seen = q._deadline, []

    @contextmanager
    def second_stops(conn, at):
        seen.append(at)
        if len(seen) > 1:
            raise q._Stopped()
        with whole(conn, at):
            yield
    monkeypatch.setattr(q, "_deadline", second_stops)
    with reader(case) as conn:
        apart = q.stomped_apart(conn, bulk=bulk, limit=10)
        assert len(seen) == 2 and not apart.complete and not apart.rows


def test_the_engine_keeps_the_few_as_candidates_and_no_line_of_what_it_left(case, bulk):
    load(case, "dc01", volume(installed(120) + [(SECRET, LATER, LATER + 4 * HOUR)]))
    candidates.refresh(case.conn)
    rows = case.conn.execute("SELECT target, why FROM candidates WHERE kind = 'timestomp' AND active = 1").fetchall()
    assert len(rows) == 1 and rows[0][0].startswith("fs:") and '"reason"' in rows[0][1]


# --- the map ----------------------------------------------------------------------------------------------

def looks(case):
    """An AI that asks the same thing of the same record over and over and finds nothing (seven looks: five
    of one tool, two of another, the reason written with other spaces once), once more for another reason,
    and opens one record twice for one reason."""
    found = cites(case)
    priv, rdp = found["kim 특수 권한"], found["kim 원격 로그온"]
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        for n in range(5):
            call(server, "search", text=f"nothing-{n}", because="한 시간 차이를 다른 세션으로 검증", **{"from": [priv]})
        for n in range(2):
            call(server, "query_events", filter={"targets": [f"nobody{n}"]}, because="한 시간  차이를 다른 세션으로 검증 ",
                 **{"from": [priv]})
        call(server, "query_events", filter={"targets": ["ghost"]}, because="공범 계정", **{"from": [priv]})
        call(server, "query_events", filter={"targets": ["kim"]}, because="이 로그온의 계정", **{"from": [rdp]})
        for _ in range(2):
            call(server, "get_event", cite=rdp, because="직전 로그온", **{"from": [priv]})
        for n in range(2):                               # one look from two records, twice: one point, a line from each
            call(server, "search", text=f"between-{n}", because="두 기록 사이", **{"from": [rdp, priv]})
    return priv, rdp


def test_looks_that_found_nothing_for_one_reason_from_one_record_are_one_point(map_case):
    priv, rdp = looks(map_case)
    found = build(map_case)
    dead = sorted((p for p in found["points"] if p["kind"] == "dead_end"), key=lambda p: -p["repeat_count"])
    assert [p["repeat_count"] for p in dead] == [7, 2, 1]
    both = [l for l in found["lines"] if l["to"] == dead[1]["id"]]
    assert {l["from"] for l in both} == {priv, rdp} and [l["count"] for l in both] == [2, 2]
    assert dead[0]["label"] == "한 시간 차이를 다른 세션으로 검증" and dead[0]["state"] == "closed"
    assert dead[0]["tools"] == [{"tool": "search", "count": 5}, {"tool": "query_events", "count": 2}]
    assert len(dead[0]["step_ids"]) == 7 and dead[0]["steps"] == dead[0]["step_ids"]
    to_dead = [l for l in found["lines"] if l["to"] == dead[0]["id"]]
    assert len(to_dead) == 1 and to_dead[0]["from"] == priv and to_dead[0]["count"] == 7
    assert to_dead[0]["tools"] == dead[0]["tools"] and to_dead[0]["state"] == "closed"
    again = build(map_case)                                  # the point is the same one at the next look
    assert {p["id"] for p in again["points"]} == {p["id"] for p in found["points"]}


def test_looks_whose_reason_is_blank_are_named_by_their_tool(map_case):
    """A reason of spaces alone was a reason: the looks were one point named by nothing. (The MCP server
    refuses such a reason now; a record written before it, or by another writer, has one.)"""
    priv = cites(map_case)["kim 특수 권한"]
    with closing(Server(map_case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        for n in range(2):
            call(server, "search", text=f"blank-{n}", because="곧 빈칸", **{"from": [priv]})
    with closing(sqlite3.connect(map_case.dir / "analysis.sqlite")) as raw, raw:
        raw.execute("DROP TRIGGER explore_steps_no_update")
        raw.execute("UPDATE explore_steps SET because = CASE WHEN step_id % 2 THEN '   ' ELSE ' ' END")
    (dead,) = [p for p in build(map_case)["points"] if p["kind"] == "dead_end"]
    assert dead["label"] == "search" and dead["repeat_count"] == 2


def test_a_citation_of_a_hypothesis_the_map_knows_only_from_a_look_is_drawn_without_a_claim(map_case):
    """A look from ``hyp:<uid>`` makes a point of it; a citation of that uid with no hypothesis of it (left
    behind) read the point's claim, which only a hypothesis gives, and the map was an error."""
    priv = cites(map_case)["kim 특수 권한"]
    with closing(Server(map_case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        call(server, "search", text="orphan", because="남은 인용", **{"from": ["hyp:ghost"]})
    with closing(sqlite3.connect(map_case.dir / "analysis.sqlite")) as raw, raw:
        raw.execute("INSERT INTO inv_citations (target_kind, target_id, cite, cite_rev, stance, origin, created_at) "
                    "VALUES ('hypothesis', 'ghost', ?, 1, 'supports', 'ai', '2026-12-03T00:00:00Z')", (priv,))
    found = build(map_case)
    assert [l for l in found["lines"] if l["to"] == "hyp:ghost" and l["kind"] == "hypothesis"]
    assert not next(p for p in found["points"] if p["id"] == "hyp:ghost").get("claim")


def test_a_way_gone_twice_for_one_reason_is_one_line_that_says_twice(map_case):
    priv, rdp = looks(map_case)
    found = build(map_case)
    ways = [l for l in found["lines"] if l["kind"] == "explore" and l["from"] == priv and l["to"] == rdp]
    assert len(ways) == 1 and ways[0]["count"] == 2 and ways[0]["tool"] == "get_event"
    assert all("count" in l for l in found["lines"] if l["kind"] == "explore")


def test_a_point_says_what_it_stands_for_in_the_case(map_case):
    made = session(map_case)
    with closing(Server(map_case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        chain = call(server, "draft_chain", name="흐름 B")["chain_uid"]
        call(server, "draft_step", chain_uid=chain, cite=made["local"], title="로컬 실행", stage="execution",
             summary="현지 시각만 남은 실행 흔적", technique="T1059.001")
        call(server, "cite", target_kind="hypothesis", target_id=made["vpn_h"], cite=made["vpn"], stance="supports")
    with closing(connect.open_analysis(map_case.dir, "mcp")) as an, reader(map_case) as ev:
        board.pin(an, ev, made["priv"], "권한 상승 확인", note="4672가 뒤따른다")
    points = {p["id"]: p for p in build(map_case)["points"]}
    step = points[made["local"]]["claim"]
    assert (step["source"], step["summary"], step["detail"]) == ("chain_step", "로컬 실행", "현지 시각만 남은 실행 흔적")
    assert (step["technique"], step["stage"]) == ("T1059.001", "execution") and step["citations"]["cites"] == [made["local"]]
    linked = points[made["rdp"]]["claim"]
    assert linked["source"] == "chain_step" and set(linked["basis"]) == {"direct_reference", "temporal_hypothesis"}
    hyp = points[f"hyp:{made['vpn_h']}"]["claim"]
    assert (hyp["source"], hyp["summary"], hyp["detail"], hyp["status"]) == ("hypothesis", "VPN 계정 탈취", "VPN으로 들어왔다", "open")
    assert hyp["citations"] == {"supports": 1, "refutes": 0, "cites": [made["vpn"]]}
    dropped = points[f"hyp:{made['phish']}"]["claim"]
    assert dropped["basis"] == ["메일 기록이 없다"] and dropped["status"] == "refuted"
    # the step of a chain comes before the pin of the same record
    assert points[made["priv"]]["claim"]["source"] == "chain_step"
    assert not [p for p in points.values() if p["kind"] == "dead_end" and p.get("claim")]


def test_a_pin_alone_says_its_title_and_its_note(map_case):
    found = cites(map_case)
    with closing(connect.open_analysis(map_case.dir, "mcp")) as an, reader(map_case) as ev:
        board.pin(an, ev, found["kim VPN 로그온"], "VPN 접속", note="외부 주소에서")
    point = next(p for p in build(map_case)["points"] if p["id"] == found["kim VPN 로그온"])
    assert (point["claim"]["source"], point["claim"]["summary"], point["claim"]["detail"]) == ("pin", "VPN 접속", "외부 주소에서")
    assert re.fullmatch(r"ev:[0-9a-f]+", point["id"]) and ids.parse_cite(point["id"]).kind == "ev"


def test_what_a_person_fixed_of_the_map_is_the_same_as_before_the_points_were_merged(map_case):
    """The record a report seal holds (the adopted points and lines) names no dead end and no count."""
    session(map_case)
    looks(map_case)
    with reader(map_case) as ev, closing(connect.open_analysis(map_case.dir, "viewer")) as an:
        kept = map_mod.record(ev, an)
    assert all(set(p) == {"id", "kind", "label", "order", "actors"} for p in kept["points"])
    assert all(set(l) == {"from", "to", "basis"} for l in kept["lines"])
