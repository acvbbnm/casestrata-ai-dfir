"""Defects an independent review found in what a person and the AI are shown (2026-12-01): each is
made to happen here first, then closed.

- an answer of the MCP server cut to its budget cut the citation keys in the rows of a list (the
  fields never to be cut were kept only at the top of the answer)
- the detection screen's choice of a rule gave every rule the value ``undefined`` (``r.uid`` where
  the rule has ``rule_uid``): choosing a rule always showed nothing
- the operations manual said the screens show how many rules are active and how many skipped, with
  the reasons, and that a rescan is asked for on a screen. Neither was there, though FR-03.1 asks for
  the first of screen and MCP alike. Both are built now, and held here.
"""
from __future__ import annotations

import dataclasses
import json
import re
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, control, mcp_server, normalize, rules
from casestrata.core.ingest import detections
from casestrata.core.mcp_server import Server
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, rec
from test_core_viewer_human import call as http
from test_core_viewer_human import running, unlocked  # noqa: F401  (``running`` is a fixture)

NORM = normalize.default()
KEY = "ev:" + "0123456789abcdef" * 2
SCREEN = Path(mcp_server.__file__).parent / "static" / "js" / "screens" / "search.js"


# --- the MCP server's budget ----------------------------------------------------------------------

def test_a_citation_key_in_a_row_of_a_list_is_not_cut():
    body = {"cite": KEY, "note": "n" * 5000,
            "items": [{"cite": KEY, "stream": "st:" + "ab" * 16, "hypothesis_uid": "hyp_" + "c" * 40,
                       "text": "t" * 5000, "inner": {"cite": KEY, "more": [{"cite": KEY, "why": "w" * 900}]}}
                      for _ in range(30)]}
    made, clipped = mcp_server._shrunk(body, "result", 4000)
    assert clipped                                               # it was cut, and to the hardest step
    assert len(made["items"][0]["text"]) < 40

    def keys(node):
        if isinstance(node, dict):
            for name, value in node.items():
                if name in mcp_server.NEVER_CUT:
                    yield name, value
                yield from keys(value)
        elif isinstance(node, list):
            for value in node:
                yield from keys(value)
    found = list(keys(made))
    assert len(found) > 10
    assert {value for name, value in found if name == "cite"} == {KEY}
    assert all(not str(value).endswith("…") for _, value in found)
    assert not [path for path in clipped if path.rsplit(".", 1)[-1] in mcp_server.NEVER_CUT]


def test_a_field_a_tool_asks_to_keep_is_kept_wherever_it_is():
    body = {"rows": [{"text": "x" * 900, "payload": {"text": "y" * 900}}]}
    made, _ = mcp_server._shrunk(body, "result", 200, keep=("text",))
    assert made["rows"][0]["text"] == "x" * 900 and made["rows"][0]["payload"]["text"] == "y" * 900


# --- the rules a case ran with ---------------------------------------------------------------------

def ruleset_of(folder: Path, *specs: tuple[str, str]) -> rules.Ruleset:
    folder.mkdir(exist_ok=True)
    for number, (name, detection) in enumerate(specs):
        (folder / f"{name}.yml").write_text(
            f"title: rule {name}\nid: surface-{name}\nlevel: high\nlogsource: {{product: windows, service: security}}\n"
            f"detection: {detection}\n", encoding="utf-8")
    return rules.builtin(NORM, [folder])


SPECS = (("logon", "{sel: {EventID: 4624}, condition: sel}"),
         ("unmapped", "{sel: {NoSuchFieldAnywhere: x}, condition: sel}"),
         ("unmapped2", "{sel: {NoSuchFieldAnywhere: y}, condition: sel}"),
         ("counted", "{sel: {EventID: 4625}, condition: sel | count() > 5}"))


@pytest.fixture
def detected(tmp_path):
    case = Case(tmp_path)
    ruleset = ruleset_of(tmp_path / "rules", *SPECS)
    case.rule_ids = detections.ensure(case.conn, ruleset)
    case.stream([rec("1", at=T0, rules=("surface-logon",)), rec("2", at=T0 + SECOND)])
    yield case, ruleset
    case.close()


def test_the_rules_of_a_case_are_counted_active_and_skipped_with_the_reasons(detected):
    case, ruleset = detected
    found = store_query.rules_summary(case.conn)
    assert (found["active"], found["skipped"]) == (len(ruleset.active), len(ruleset.rules) - len(ruleset.active))
    assert found["skipped"] == 3 and found["ruleset"]["source"] == ruleset.source
    assert found["reasons"] == [
        {"reason": "unmapped_field:NoSuchFieldAnywhere", "count": 2, "example": "surface-unmapped"},
        {"reason": "unsupported:aggregation", "count": 1, "example": "surface-counted"}]
    info = store_query.rules_info(case.conn)
    assert info["surface-unmapped"].skip_reason == "unmapped_field:NoSuchFieldAnywhere"
    assert info["surface-logon"].skip_reason is None and info["surface-logon"].state == "active"


def test_the_rules_counted_are_those_the_engine_last_ran_with(tmp_path):
    case = Case(tmp_path)
    try:
        assert store_query.rules_summary(case.conn) == {"ruleset": None, "active": 0, "skipped": 0, "reasons": [],
                                                        "reasons_more": 0}
        plain = rules.builtin(NORM)
        more = ruleset_of(tmp_path / "rules", *SPECS)
        detections.ensure(case.conn, plain)
        detections.ensure(case.conn, more)
        assert store_query.rules_summary(case.conn)["skipped"] == 3
        with connect.immediate(case.conn):       # an engine started again without the folder, a moment later
            case.conn.execute("UPDATE rulesets SET loaded_at = '2000-01-01T00:00:00+00:00'")
        detections.ensure(case.conn, plain)
        back = store_query.rules_summary(case.conn)
        assert (back["active"], back["skipped"], back["ruleset"]["source"]) == (len(plain.active), 0, plain.source)
    finally:
        case.close()


def test_the_ai_is_told_how_many_rules_ran_and_how_many_did_not(detected):
    case, ruleset = detected
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                       "params": {"clientInfo": {"name": "test", "version": "1"}}})

        def call(name, **arguments):
            reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": name, "arguments": arguments}})
            return json.loads(reply["result"]["content"][0]["text"])
        overview = call("case_overview")
        assert (overview["rules"]["active"], overview["rules"]["skipped"]) == (len(ruleset.active), 3)
        assert overview["rules"]["skipped_for"][0]["reason"] == "unmapped_field:NoSuchFieldAnywhere"
        hits = call("query_events", filter={"detected": True})
        assert len(hits["rows"]) == 1 and (hits["rules"]["active"], hits["rules"]["skipped"]) == (len(ruleset.active), 3)
        named = call("query_events", filter={"rules": ["surface-unmapped"]})
        assert named["rows"] == [] and named["rules"]["skipped"] == 3      # nothing found, and why that says little
        assert "rules" not in call("query_events", filter={"hosts": ["ws01"]})


# --- the detection screen and the viewer ------------------------------------------------------------

def test_the_screen_reads_of_a_rule_what_a_rule_has():
    source = SCREEN.read_text(encoding="utf-8")
    read = set(re.findall(r"\brule\.([A-Za-z_]+)", source))
    fields = {f.name for f in dataclasses.fields(store_query.RuleInfo)}
    assert read and read <= fields, sorted(read - fields)
    assert "rule_uid" in read                                    # the value of a choice is what the events name a rule by
    assert not re.search(r"\(r\)\s*=>\s*\[r\.uid\b", source)
    # the summary's own fields, as ``rules_summary`` gives them
    summary = set(re.findall(r"\bsummary\.([A-Za-z_]+)", source))
    assert {"active", "skipped", "reasons", "ruleset"} <= summary <= {"active", "skipped", "reasons", "ruleset",
                                                                      "reasons_more"}


def test_the_viewer_gives_the_rules_with_their_summary_and_takes_a_persons_rescan(running):  # noqa: F811
    case, port, tmp_path = running
    ruleset = ruleset_of(tmp_path / "rules", *SPECS)
    detections.ensure(case.conn, ruleset)
    status, body, _ = http(port, "GET", "/api/rules")
    assert status == 200 and (body["summary"]["active"], body["summary"]["skipped"]) == (len(ruleset.active), 3)
    assert body["rules"]["surface-logon"]["rule_uid"] == "surface-logon"
    assert body["rules"]["surface-counted"]["skip_reason"] == "unsupported:aggregation"

    status, body, _ = http(port, "POST", "/api/rules/rescan", body={})
    assert (status, body["code"]) == (401, "E_UNLOCK_REQUIRED")          # a person's, in their session
    token = unlocked(port)
    status, body, _ = http(port, "POST", "/api/rules/rescan", body={}, token=token)
    assert status == 200 and body["already"] is False
    first = body["job"]["job_uid"]
    assert (body["job"]["type"], body["job"]["state"], body["job"]["requested_by"]) == ("rescan_rules", "queued", "human")
    status, body, _ = http(port, "POST", "/api/rules/rescan", body={}, token=token)
    assert status == 200 and body["already"] is True and body["job"]["job_uid"] == first    # one waits: not another
    with closing(connect.open_control(case.dir)) as ctl:
        assert [job.type for job in control.list_jobs(ctl)] == ["rescan_rules"]


def test_the_manual_says_of_the_rules_what_the_screens_do():
    manual = (Path(__file__).parent.parent / "docs" / "deliverables" / "12_OPERATIONS_MANUAL.md").read_text(encoding="utf-8")
    screen = SCREEN.read_text(encoding="utf-8")
    assert "활성 ${summary.active}개, 건너뜀 ${summary.skipped}개" in screen and "건너뛴 사유" in screen
    assert "/api/rules/rescan" in screen and "지금 규칙으로 다시 탐지" in screen
    assert "지금 규칙으로 다시 탐지" in manual                      # the button the manual sends a person to is there
    assert "rescan_rules` 작업을 돌린다(도구 화면)" not in manual   # and it is not on the tools screen
