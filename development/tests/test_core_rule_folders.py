"""A folder of rules a person names is read by the engine and by its workers, the fields a match rests
on and the tags of a rule are kept, and a scan of what is stored uses the same rules (hardening Phase
3-2: "the rules of SigmaHQ in a folder, named on the command line or in the settings, load as they are").
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from casestrata.core import cli, frames, normalize, rules
from casestrata.core.ingest import engine as engine_mod
from casestrata.core.ingest.engine import Engine
from test_core_engine import ask_ingest, ask_root, case, job, query, run  # noqa: F401  (case is a fixture)

FOLDER = Path(__file__).parent / "sigma_rules"
SSH = (b"Nov 21 09:00:00 web01 sshd[11]: Failed password for invalid user admin from 203.0.113.7 port 22 ssh2\n"
       b"Nov 21 09:00:05 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n")
KEYWORDS = "7c1d1a10-0301-4c5e-9d11-000000000301"


def loaded(case_dir, tmp_path, **options):
    """A case with one auth.log read by an engine with ``options``; the ingest job as it ended."""
    evidence = tmp_path / "evidence" / "var" / "log"
    evidence.mkdir(parents=True)
    (evidence / "auth.log").write_bytes(SSH)
    ask_root(case_dir, tmp_path / "evidence")
    assert Engine(case_dir, workers=1, **options).run(once=True)
    uid = ask_ingest(case_dir)
    assert Engine(case_dir, workers=1, **options).run(once=True)
    return job(case_dir, uid)


def detections_of(case_dir, like="7c1d1a10-%"):
    """The detections of the rules of the folder (or of those ``like``): rule, the fields of the match, the tags."""
    return query(case_dir, "select r.rule_uid, d.matched, r.tags from detections d join rules r on r.rule_id = d.rule_id "
                           "where r.rule_uid like ? order by d.detection_id", like)


def test_the_rules_of_a_folder_named_to_the_engine_fire_in_its_workers(case, tmp_path):
    assert loaded(case, tmp_path, rules_dirs=[FOLDER]).state == "finished"
    found = detections_of(case)
    assert [uid for uid, _, _ in found] == [KEYWORDS]
    fields, tags = json.loads(found[0][1]), json.loads(found[0][2])
    assert fields and all(isinstance(name, str) for name in fields)          # the field the keyword was in
    assert tags == ["attack.credential-access", "attack.t1110"]
    sets = query(case, "select source, license from rulesets order by ruleset_id")
    assert str(FOLDER) in sets[-1][0] and "licenses of those folders" in sets[-1][1]
    skipped = dict(query(case, "select rule_uid, skip_reason from rules where state = 'skipped'"))
    assert skipped["7c1d1a10-0206-4c5e-9d11-000000000206"] == "unmapped_field:PipeSecurityDescriptor"   # said, not dropped


def test_without_a_folder_only_the_rules_shipped_are_read(case, tmp_path, monkeypatch):
    monkeypatch.delenv(engine_mod.RULES_ENV, raising=False)
    assert loaded(case, tmp_path).state == "finished"
    assert detections_of(case) == []
    assert query(case, "select count(*) from rules where rule_uid like '7c1d1a10-%'") == [(0,)]
    shipped = detections_of(case, "cs-%")                              # the rule shipped fires, and says its fields
    assert [(uid, json.loads(fields)) for uid, fields, _ in shipped] == [
        ("cs-0006-ssh-logon-failed", ["event_type", "outcome"])]


def test_the_folders_of_the_setting_are_read_when_none_is_given(case, tmp_path, monkeypatch):
    monkeypatch.setenv(engine_mod.RULES_ENV, str(FOLDER))
    # as the engine names a folder: by its whole path as it was given, a junction or a link in it not followed
    # (the worker reads the same path; under C:\dev, a junction, the resolved path is another text)
    assert Engine(case).rules_dirs == (os.path.abspath(FOLDER),)
    assert Engine(case, rules_dirs=[]).rules_dirs == ()                      # said to be none: the setting is not read
    assert loaded(case, tmp_path).state == "finished"
    assert [uid for uid, _, _ in detections_of(case)] == [KEYWORDS]


def test_a_scan_of_what_is_stored_uses_the_rules_of_the_folder_and_says_the_fields(case, tmp_path, monkeypatch):
    monkeypatch.delenv(engine_mod.RULES_ENV, raising=False)
    assert loaded(case, tmp_path).state == "finished" and detections_of(case) == []
    from contextlib import closing

    from casestrata.core import connect, control

    with closing(connect.open_control(case)) as conn:
        uid = control.request(conn, "rescan_rules", {}, requested_by="human").job_uid
    assert Engine(case, workers=1, rules_dirs=[FOLDER]).run(once=True)
    assert job(case, uid).state == "finished"
    found = detections_of(case)
    assert [u for u, _, _ in found] == [KEYWORDS] and json.loads(found[0][1])


def test_a_folder_that_is_not_there_keeps_the_engine_from_starting(case, tmp_path):
    from casestrata.core.errors import CaseStrataError

    with pytest.raises(CaseStrataError) as caught:
        Engine(case, rules_dirs=[tmp_path / "nowhere"])
    assert caught.value.code == "E_INVALID_PARAMS"


def test_the_command_line_takes_the_folders():
    args = cli._parser().parse_args(["engine", "CASE", "--once", "--rules", "a", "--rules", "b"])
    assert args.rules == ["a", "b"]
    assert cli._parser().parse_args(["engine", "CASE"]).rules is None       # none given: the setting decides


def test_a_request_carries_the_folders_and_a_record_its_matched_fields():
    request = frames.Request("text", "root:a/x", bytes(32), 3, rules_hash="ab" * 32, rules_dirs=("C:/rules", "D:/more"))
    assert frames.decode(frames.encode(request)[4:]) == request
    norm = frames.Norm("evtx", "ws01", "Security", "auth", {"event_code": "4624"}, {}, "s",
                       (frames.EventTime("t", "event", 1, None, 0, "1", "utc_by_format", "exact"),),
                       rules=("r1", "r2"), matched=(("process_path", "command_line"), ()))
    record = frames.Record("off:0", {"a": 1}, b"raw", norm)
    assert frames.decode(frames.encode(record)[4:]).norm.matched == (("process_path", "command_line"), ())
    with pytest.raises(frames.FrameError):       # one list of fields a rule, or none at all
        frames.encode(frames.Record("off:0", {}, b"raw", frames.Norm(
            "evtx", "ws01", "Security", "auth", {}, {}, "s", norm.times, rules=("r1", "r2"), matched=(("a",),))))


def test_the_rule_set_of_a_folder_is_another_set_than_the_one_shipped():
    norm = normalize.default()
    assert rules.builtin(norm, [FOLDER]).sha256 != rules.builtin(norm).sha256
    assert rules.builtin(norm, [FOLDER]).sha256 == rules.builtin(norm, [str(FOLDER)]).sha256


def test_a_worker_is_asked_for_the_rules_only_for_a_stream_a_rule_can_fit(case, tmp_path, monkeypatch):
    """A worker reads the rules anew for each stream, and a folder of thousands takes a second: a text
    file no rule is written for is parsed without them."""
    from casestrata.core.ingest import supervisor

    asked = {}
    start = supervisor.Supervisor.start

    def spy(self, task):
        asked[task.stream.artifact] = (bool(task.rules_hash), tuple(task.rules_dirs))
        return start(self, task)
    monkeypatch.setattr(supervisor.Supervisor, "start", spy)
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "notes.txt").write_bytes("메모 한 줄\n".encode())
    assert loaded(case, tmp_path, rules_dirs=[FOLDER]).state == "finished"
    assert asked["syslog"] == (True, (os.path.abspath(FOLDER),)) and asked["text"] == (False, ())
    assert engine_mod.rule_artifacts(rules.builtin(normalize.default())) is not None
    assert [uid for uid, _, _ in detections_of(case)] == [KEYWORDS]          # and what a rule fits is found as before
