"""Rules over normalized events, rescan_rules and renormalize (design spec 6.5, 6.2, Phase B bundle B11)."""
import hashlib
import io
import shutil
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, control, frames, normalize, rules, worker
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.frames import Request
from casestrata.core.ingest import detections, renormalize
from casestrata.core.parsers import RawRecord, registry
from casestrata.core.store import casedir
import b7_samples as s7
import b10_samples as s10

NORM = normalize.default()
ALIASES, STANDARD = NORM.sigma, frozenset(NORM.fields) | rules.CONTEXT


def rule(text: str) -> rules.Rule:
    import yaml
    return rules.compile_rule(yaml.safe_load(text), ALIASES, STANDARD, "t")


WIN = "logsource: {product: windows, service: security}\n"


def view(**columns):
    base = {"artifact": "evtx", "channel": "Security", "event_code": columns.pop("event_code", "4624"),
            "lane": "auth", "columns": {}, "attrs": {}}
    return rules.view_of(base["artifact"], columns.pop("channel", base["channel"]), base["event_code"], base["lane"],
                         columns, {})


@pytest.mark.parametrize(("detection", "event", "hit"), [
    ("{sel: {EventID: 4624}, condition: sel}", {}, True),
    ("{sel: {EventID: [4625, 4624]}, condition: sel}", {}, True),
    ("{sel: {TargetUserName: 'ADM*'}, condition: sel}", {"target_account": "admin"}, True),
    ("{sel: {TargetUserName: 'a?min'}, condition: sel}", {"target_account": "admin"}, True),
    ("{sel: {TargetUserName: 'adm'}, condition: sel}", {"target_account": "admin"}, False),
    ("{sel: {CommandLine|contains: 'ENC'}, condition: sel}", {"command_line": "ps -enc x"}, True),
    ("{sel: {CommandLine|startswith: 'ps'}, condition: sel}", {"command_line": "ps -enc x"}, True),
    ("{sel: {CommandLine|endswith: 'x'}, condition: sel}", {"command_line": "ps -enc x"}, True),
    ("{sel: {CommandLine|contains|all: ['ps', 'zz']}, condition: sel}", {"command_line": "ps -enc x"}, False),
    ("{sel: {CommandLine|re: '-e[nc]+ '}, condition: sel}", {"command_line": "ps -enc x"}, True),
    ("{sel: {IpAddress|cidr: '203.0.113.0/24'}, condition: sel}", {"src_ip": "203.0.113.7"}, True),
    ("{sel: {IpAddress|cidr: '10.0.0.0/8'}, condition: sel}", {"src_ip": "not an ip"}, False),
    ("{sel: {IpAddress: null}, condition: sel}", {}, True),
    ("{sel: {EventID: 4624}, f: {TargetUserName: alice}, condition: sel and not f}", {"target_account": "alice"}, False),
    ("{a: {EventID: 1}, b: {EventID: 4624}, condition: 1 of them}", {}, True),
    ("{a: {EventID: 1}, b: {EventID: 4624}, condition: all of them}", {}, False),
    ("{s_1: {EventID: 4624}, s_2: {LogonType: 3}, condition: all of s_*}", {"logon_type": 3}, True),
    ("{a: {EventID: 1}, b: {EventID: 4624}, condition: [a, b]}", {}, True),
    ("{a: [{EventID: 1}, {EventID: 4624}], condition: a}", {}, True),
    ("{a: {EventID: 4624}, b: {LogonType: 3}, condition: (a or b) and not (a and b)}", {"logon_type": 3}, False),
])
def test_a_rule_matches_the_normalized_event(detection, event, hit):
    compiled = rule(f"id: r\ntitle: t\n{WIN}detection: {detection}\n")
    assert compiled.active and compiled.matches(view(**event)) is hit


def test_a_rule_of_another_log_does_not_match():
    compiled = rule(f"id: r\ntitle: t\n{WIN}detection: {{sel: {{EventID: 4624}}, condition: sel}}\n")
    assert not compiled.matches(view(channel="System"))


@pytest.mark.parametrize(("text", "reason"), [
    (f"{WIN}detection: {{sel: {{NoSuchField: 1}}, condition: sel}}", "unmapped_field:NoSuchField"),
    (f"{WIN}detection: {{sel: [[mimikatz]], condition: sel}}", "unsupported:keywords"),   # keywords are texts, not lists
    (f"{WIN}detection: {{sel: {{EventID: 1}}, condition: sel | count() > 5}}", "unsupported:aggregation"),
    (f"{WIN}detection: {{sel: {{CommandLine|expand: x}}, condition: sel}}", "unsupported:modifier:expand"),
    (f"{WIN}detection: {{sel: {{EventID: 1}}, condition: other}}", "unsupported:condition_names:other"),
    (f"{WIN}detection: {{sel: {{CommandLine|re: '('}}, condition: sel}}", "unsupported:bad_value"),
    ("logsource: {product: macos, service: unified}\ndetection: {sel: {EventID: 1}, condition: sel}",
     "unmapped_logsource:macos/unified"),
    ("correlation: {type: event_count}\nlogsource: {product: windows}", "unsupported:correlation"),
])
def test_a_rule_that_cannot_be_evaluated_is_kept_as_skipped_with_its_reason(text, reason):
    compiled = rule(f"id: r\ntitle: t\n{text}\n")
    assert not compiled.active and compiled.skip_reason == reason and not compiled.matches(view())


def test_a_folder_of_rules_has_one_hash_whatever_its_line_endings(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    text = f"id: r1\ntitle: t\n{WIN}detection: {{sel: {{EventID: 1}}, condition: sel}}\n---\nid: r2\ntitle: u\n" \
           f"{WIN}detection: {{sel: {{NoSuchField: 1}}, condition: sel}}\n"
    (tmp_path / "a" / "x.yml").write_bytes(text.encode())
    (tmp_path / "b" / "x.yml").write_bytes(text.replace("\n", "\r\n").encode())
    one = rules.load(tmp_path / "a", ALIASES, STANDARD, source="s", license="l")
    two = rules.load(tmp_path / "b", ALIASES, STANDARD, source="s", license="l")
    assert one.sha256 == two.sha256 and [r.uid for r in one.rules] == ["r1", "r2"]
    assert [r.uid for r in one.active] == ["r1"]
    (tmp_path / "a" / "y.yml").write_bytes(b"id: r1\ntitle: again\n")
    with pytest.raises(rules.RuleError, match="given twice"):
        rules.load(tmp_path / "a", ALIASES, STANDARD, source="s", license="l")


def test_every_builtin_rule_is_active():
    builtin = rules.builtin(NORM)
    assert builtin.rules and [r.uid for r in builtin.rules if not r.active] == []


def served(data: bytes, name: str, rules_hash: str) -> list[RawRecord]:
    parser = registry.choose(data[:4096], name).parser
    out = io.BytesIO()
    worker.serve(Request(parser.name, f"root:x/{name}", hashlib.sha256(data).digest(), len(data), None,
                         origin=parser.origin, artifact=parser.artifacts[0], norm_hash=NORM.norm_hash.hex(),
                         rules_hash=rules_hash),
                 SpooledSource(hashlib.sha256(data).digest(), len(data), data), out)
    return [f for f in frames.read(io.BytesIO(out.getvalue())) if isinstance(f, RawRecord)]


ECS_CLEARED = s10._ecs(event_id="1102", record_id=1300, event_data={"SubjectUserName": "alice"})
SUDO_SHELL = b"Nov 21 09:01:00 web-01 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash\n"


def test_the_worker_names_the_rules_a_record_matched():
    digest = rules.builtin(NORM).sha256.hex()
    assert served(ECS_CLEARED, "x.ndjson", digest)[0].norm.rules == ("cs-0001-security-log-cleared",)
    assert served(s7.SSH_FAILED, "auth.log", digest)[0].norm.rules == ("cs-0006-ssh-logon-failed",)
    assert served(SUDO_SHELL, "auth.log", digest)[0].norm.rules == ("cs-0007-sudo-root-shell",)
    assert served(s7.CT_STOP, "ct.json", digest)[0].norm.rules == ("cs-0008-cloudtrail-stopped",)
    assert served(s7.SSH_FAILED, "auth.log", "")[0].norm.rules == ()  # no rules asked for
    with pytest.raises(worker.Refused, match="other detection rules"):
        served(s7.SSH_FAILED, "auth.log", "ab" * 32)


# --- the engine ------------------------------------------------------------------------------------

def jobs(case, kind: str, params: dict | None = None) -> str:
    with closing(connect.open_control(case)) as conn:
        return control.request(conn, kind, params or {}, requested_by="human", approval_uid="apr_9").job_uid


@pytest.fixture
def ingested(tmp_path):
    from test_core_engine import ingest
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "auth.log").write_bytes(s7.SSH_FAILED + s7.SSH_ACCEPTED + SUDO_SHELL)
    (ev / "security.ndjson").write_bytes(s10.ECS_LOGON + ECS_CLEARED)
    assert ingest(case, ev).state == "finished"
    return case


def found(case) -> list[tuple]:
    from test_core_engine import query
    return query(case, "SELECT r.rule_uid, e.artifact FROM detections d JOIN rules r USING (rule_id) "
                       "JOIN events e USING (event_id) ORDER BY r.rule_uid")


EXPECTED = [("cs-0001-security-log-cleared", "evtx"), ("cs-0006-ssh-logon-failed", "syslog"),
            ("cs-0007-sudo-root-shell", "syslog")]


def test_ingest_stores_what_the_rules_matched_and_a_rescan_finds_it_again(ingested):
    from test_core_engine import job, query, run
    assert found(ingested) == EXPECTED
    # 8 + 15 of F16 + 3 of the first alpha test + 7 of patch 9-2
    assert query(ingested, "SELECT count(*), sum(state = 'active') FROM rules") == [(33, 33)]
    job_uid = jobs(ingested, "rescan_rules")
    assert run(ingested)
    result = job(ingested, job_uid)
    assert result.state == "finished" and result.result["detections"] == 3
    assert (result.result["active"], result.result["skipped"]) == (33, 0)
    assert result.result["scanned"] == result.result["total"] == query(ingested, "SELECT count(*) FROM events")[0][0]
    assert found(ingested) == EXPECTED
    assert query(ingested, "SELECT kind, state, rows_scanned = rows_total FROM derive_runs "
                           "WHERE kind = 'rules'") == [("rules", "finished", 1)]


def identities(case) -> list[tuple]:
    from test_core_engine import query
    return query(case, "SELECT event_uid, stream_id, raw_id, record_ref, ts_field, ts_raw FROM events ORDER BY event_id")


def interpretation(case) -> list[tuple]:
    from test_core_engine import query
    return query(case, "SELECT ts_us, ts_naive_us, tz_basis, tz_conf, event_type, outcome, target_account, src_ip, "
                       "summary, attrs FROM events ORDER BY event_id")


def test_renormalizing_with_the_same_mappings_changes_nothing_but_the_revision(ingested):
    from test_core_engine import job, query, run
    before, values = identities(ingested), interpretation(ingested)
    job_uid = jobs(ingested, "reinterpret", {"kind": "renormalize"})
    assert run(ingested)
    result = job(ingested, job_uid)
    assert result.state == "finished", result.error
    assert result.result["streams"] == 2 and result.result["events_changed"] == len(before)
    assert identities(ingested) == before and interpretation(ingested) == values
    assert query(ingested, "SELECT DISTINCT interp_rev FROM events") == [(result.result["rev"],)]
    assert query(ingested, "SELECT kind, rows_changed, approval_uid FROM interp_revisions WHERE kind = 'renormalize'") \
        == [("renormalize", len(before), "apr_9")]
    assert found(ingested) == EXPECTED


def test_renormalizing_with_a_changed_mapping_keeps_the_identities(ingested, tmp_path):
    from test_core_engine import query
    folder = tmp_path / "rules"
    shutil.copytree(Path(normalize.__file__).parent, folder, ignore=shutil.ignore_patterns("__pycache__", "*.py"))
    mapping = folder / "mappings" / "syslog" / "ssh_failed.yaml"
    mapping.write_text(mapping.read_text(encoding="utf-8").replace("event_type: logon", "event_type: logon_failure"),
                       encoding="utf-8")
    changed = normalize.compile(folder)
    assert changed.norm_hash != NORM.norm_hash
    before = identities(ingested)
    with closing(connect.open_evidence(ingested, "engine")) as conn:
        ruleset = rules.load(rules.BUILTIN, changed.sigma, frozenset(changed.fields) | rules.CONTEXT, source="s",
                             license="l")
        ids = detections.ensure(conn, ruleset)
        done = renormalize.run(conn, changed, ruleset, ids, approval_uid="apr_9")
    assert identities(ingested) == before
    assert query(ingested, "SELECT event_type, outcome FROM events WHERE artifact = 'syslog' ORDER BY event_id") == [
        ("logon_failure", "failure"), ("logon", "success"), ("privileged_command", None)]
    # The rule asked for event_type logon: the failed SSH logon no longer matches it.
    assert ("cs-0006-ssh-logon-failed", "syslog") not in found(ingested)
    assert done["unsupported_streams"] == 0 and done["unread_records"] == 0


@pytest.fixture
def one_record_batches(monkeypatch):
    from casestrata.core.ingest import writer
    monkeypatch.setattr(writer, "BATCH", 1)


def test_matches_in_a_batch_before_the_seal_are_stored_and_the_batches_after_it_read(one_record_batches, ingested):
    # a batch written by add() (not the seal) with a rule match in it: the stream goes on to its end,
    # with a raw record for every record
    from test_core_engine import query
    assert found(ingested) == EXPECTED
    assert query(ingested, "SELECT count(*) FROM records_raw") == query(ingested, "SELECT count(DISTINCT raw_id) FROM events")
