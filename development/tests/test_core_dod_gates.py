"""The gates of the 2026-12 hardening work order (its Phase 4, "definition of done"), one test each,
in the order's own terms. Each rests on the tests of the phase that closed the defect, named beside
it; this file is where the gates are found together and run as the order words them.

    1  a package with an approval taken out of the middle        test_core_seal_hardening.py
    2  a Word file from input made to break it                   test_core_report_hardening.py
    3  no filter reads the events from end to end                test_core_query_plans.py
    4  a SID joins two names of one account, as normalized       test_core_crossref_lateral_hardening.py
    5  rules as SigmaHQ writes them: hits, misses, the index     test_core_sigma_rules.py
    6  what only a tool said is never "absent"                   test_core_expect.py, test_core_external_tools.py
    7  every test passes, and every script of the screens parses  (the whole suite; the scripts here)
    8  the documents say what the code does                      test_docs_match_code.py
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from xml.etree import ElementTree

import pytest

import test_core_crossref_lateral_hardening as joined
import test_core_query_plans as plans
import test_core_report_hardening as word
import test_core_seal_hardening as sealed
import test_core_sigma_rules as sigma
from casestrata.core import case_export, docx, expect
from casestrata.core.analysis import crossref
from casestrata.core.store import query as q
from query_case import SECOND, T0, Case, approve_roots, reader, rec

REPO = Path(__file__).resolve().parent.parent
HOUR = 3600 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def test_gate_1_a_package_with_a_middle_approval_deleted_and_its_hashes_made_again_is_not_intact(case, tmp_path):
    case.stream([rec("1", at=T0, columns={"event_code": "4624", "outcome": "success", "target_account": "kim"})])
    key = sealed.key_of(case)
    approve_roots(case, key)                                           # the root is approved: row 1 of the chain
    sealed.mappings(case, key, 3)
    package, manifest = sealed.exported(case, tmp_path)
    head = manifest["chain_head"]["mac"]
    assert case_export.verify(package, expected_head=head)["intact"] is True

    def cut(folder):
        with closing(sqlite3.connect(folder / "analysis.sqlite")) as db:
            db.execute("DROP TRIGGER approvals_no_delete")
            db.execute("DELETE FROM approvals WHERE seq = 2")          # a row from the middle
            db.commit()

    changed = package.with_name("cut.zip")
    sealed.repack(package, changed, cut)                               # the manifest's hashes made again
    assert case_export.verify(changed, expected_head=head)["intact"] is False


def test_gate_2_a_word_file_from_a_locked_section_an_unset_time_and_a_noncharacter_still_parses():
    made = word.body()                                                 # body["locked"], and times of 1601
    assert made["locked"]["log_gaps"][0]["start_us"] == -11644473600_000_000
    evil = json.loads('"a\\ufffeb"')
    made["sections"][0]["body"] = evil
    made["locked"]["written_gaps"][0]["description"] = "방화벽 로그를 받지 못했다 " + evil
    data = docx.report(made, word.SEAL)
    import io
    import zipfile
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        root = ElementTree.fromstring(package.read("word/document.xml"))   # the order's own check
    text = word.text_of(root)
    for part in ("확인 불가 · 미처리 후보", "ws01/evtx/Security/", "방화벽 로그를 받지 못했다", "exp_1", "cand_1",
                 "root:kape/a.evtx", "1601-01-01 00:00:00Z"):
        assert part in text, part
    assert chr(0xFFFE) not in text


GATE_3 = [({"actors": ["CORP\\ALICE"]}, "actor_account"), ({"targets": ["corp\\bob"]}, "target_account"),
          ({"processes": ["Cmd.exe"]}, "process_name"), ({"event_types": ["logon"]}, "event_type"),
          ({"lanes": ["auth"]}, "lane"), ({"detected": True}, "detected")]


@pytest.mark.parametrize("flt, what", GATE_3, ids=[what for _, what in GATE_3])
def test_gate_3_no_plan_of_these_filters_scans_the_events(tmp_path, flt, what):
    case = Case(tmp_path)
    try:
        case.rules(("r1", "rule one", "high"))
        case.stream([rec(str(n), at=T0 + n * SECOND, lane="auth" if n % 2 else "process",
                         columns={"event_code": "4624", "event_type": "logon" if n % 2 else "process_create",
                                  "actor_account": "corp\\alice" if n % 3 else "corp\\carol",
                                  "target_account": "corp\\bob" if n % 5 else "corp\\dave",
                                  "process_name": "cmd.exe" if n % 7 else "calc.exe"},
                         rules=("r1",) if n % 11 == 0 else ()) for n in range(400)])
        for statement, lines in plans.page_plans(case, flt):
            details = [detail for _, _, detail in lines]
            assert not any(detail.startswith("SCAN e") or detail.startswith("SCAN events") for detail in details), \
                (what, details, statement)
            assert any(detail.startswith("SEARCH e USING") for detail in details), (what, details)
        with reader(case) as conn:
            assert q.select_events(conn, flt, limit=5).rows           # and it finds what is there
    finally:
        case.close()


def test_gate_4_events_through_the_real_normalizer_are_joined_by_their_sid(case):
    case.stream([joined.real("l1", joined.logon_4624(), "evtx"),
                 joined.real("p1", joined.process_4688("backup_svc", joined.SID), "evtx", at=T0 + 60 * SECOND)])
    with reader(case) as conn:
        found = crossref.cross_reference(conn, "account", "CORP\\alice")
    assert sum(1 for hit in found.items if hit.strength == "mapped") > 0


def test_gate_5_twenty_rules_or_more_as_sigmahq_writes_them_hit_miss_and_are_pruned_by_the_index():
    ruleset = sigma.SET                                                # the rules shipped and tests/sigma_rules
    assert sum(1 for rule in sigma.OURS.values() if rule.active) >= 20
    hits = misses = pruned = 0
    for number, (must, must_not) in sigma.CASES.items():
        uid = sigma.uid(number)
        for view in must:
            assert uid in ruleset.match(view), (number, "missed")
            hits += 1
        for view in must_not:
            assert uid not in ruleset.match(view), (number, "false hit")
            misses += 1
        for view in [*must, *must_not]:
            candidates = {rule.uid for rule in ruleset.candidates(view)}
            every = {rule.uid for rule in ruleset.active if rule.matches(view)}
            assert every <= candidates                                # the index never hides a rule that matches
            pruned += len(candidates) < len(ruleset.active)
    assert hits >= 20 and misses >= 20 and pruned > 0


def logons(account, derived=False):
    """Security logons of ``account`` every half hour for six hours, their record numbers in order: a
    log that covers the window asked about, so that "not there" can be said of it."""
    return [rec(f"l{n}", at=T0 + n * (HOUR // 2), derived=derived, attrs={"record_id": n + 1},
                columns={"event_code": "4624", "outcome": "success", "target_account": account}) for n in range(13)]


def judged(case, account):
    with reader(case) as conn:
        return expect.evaluate(conn, "win_logon_success", {"host": "ws01", "from_us": T0 + 2 * HOUR,
                                                           "to_us": T0 + 3 * HOUR, "account": account})


def test_gate_6_what_only_a_tool_said_is_present_when_it_matches_and_never_absent(tmp_path):
    # The same records twice: once as the original log, once as what a tool made of it. Of the original
    # "nobody logged on" is said (absent): the records are such that it can be. Of the tool's output it is not.
    (tmp_path / "original").mkdir()
    (tmp_path / "tool").mkdir()
    original, tool = Case(tmp_path / "original"), Case(tmp_path / "tool")
    try:
        original.stream(logons("mallory"))
        assert judged(original, "nobody").result == "absent"
        tool.stream(logons("mallory", derived=True), origin="tool_output")     # no original stream at all
        assert judged(tool, "mallory").result == "present"
        missed = judged(tool, "nobody")
        assert missed.result == "unverifiable" and missed.result != "absent"
        assert "derived_source" in {reason["code"] for reason in missed.reasons}
    finally:
        original.close()
        tool.close()


def test_gate_7_every_script_of_the_screens_parses():
    node = shutil.which("node")
    if node is None:
        pytest.skip("needs node to check the scripts")
    scripts = sorted((REPO / "casestrata" / "core" / "static" / "js").rglob("*.js"))
    assert scripts
    for script in scripts:
        done = subprocess.run([node, "--check", str(script)], capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, (script.name, done.stderr[-400:])
