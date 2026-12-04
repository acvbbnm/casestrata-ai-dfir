"""The citations written in a report's text are held against the evidence by machine, when a section
is drafted and when the report is sealed (hardening Phase 3-3): a key that names no evidence, and a
machine, an address or a time written beside an event that is another's.
"""
from __future__ import annotations

from contextlib import closing

import pytest

from casestrata.core import connect, decide, mcp_server, report
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as q
from query_case import SECOND, T0, Case, reader, rec
from test_core_seal_hardening import key_of, viewer_an

# T0 is 2026-11-21T09:00:00Z
GONE = "ev:" + "0" * 32


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("a", at=T0, host="ws01", columns={"event_code": "4624", "outcome": "success", "target_account": "kim",
                                                        "src_ip": "10.0.0.11"}),
                 rec("b", at=T0 + 3600 * SECOND, host="srv02",
                     columns={"event_code": "4624", "outcome": "success", "target_account": "kim", "src_ip": "10.0.0.20"}),
                 rec("c", at=None, host="ws01", columns={"event_code": "4688"})])
    yield made
    made.close()


def cites(case):
    with reader(case) as ev:
        rows = q.scan(ev, {}).rows
    return {(row["host"], row.get("src_ip")): row["cite"] for row in rows}


def checks(case, text):
    with reader(case) as ev:
        return report.check_citations(ev, [{"id": "3_timeline", "body": text}])


def codes(found):
    return [(c["line"], c["code"]) for c in found]


def test_a_line_that_says_what_its_event_says_is_in_order(case):
    a, b = cites(case)[("ws01", "10.0.0.11")], cites(case)[("srv02", "10.0.0.20")]
    text = (f"2026-11-21 09:00 UTC에 10.0.0.11에서 WS01로 로그온했다({a}).\n"
            f"한 시간 뒤 srv02에도 들어갔다 ({b}).\n"
            f"ws01과 srv02 두 장비에 같은 계정이 쓰였다: {a}, {b}\n"
            f"2026-11-21T09:00:30Z ({a})\n"
            "인용 없는 줄의 값은 보지 않는다: 203.0.113.9 dc01\n"
            "203.0.113.9에서 srv02로 2026-11-21 12:00 UTC에 접속했다.\n")
    assert checks(case, text) == []


def test_a_citation_beside_the_wrong_machine_address_or_time_is_found(case):
    a, b = cites(case)[("ws01", "10.0.0.11")], cites(case)[("srv02", "10.0.0.20")]
    found = checks(case, f"srv02에 로그온했다({a}).\n"                              # the event is ws01's
                         f"출발지는 10.0.0.99였다 ({a}).\n"                         # its address is 10.0.0.11
                         f"2026-11-21 11:30 UTC에 일어났다 ({b}).\n"                # the event is of 10:00
                         f"2026-11-21 11:30에 일어났다 ({b}).\n")                   # no zone said: left alone
    assert codes(found) == [(1, "host_mismatch"), (2, "ip_mismatch"), (3, "time_mismatch")]
    assert (found[0]["written"], found[0]["evidence"], found[0]["cites"]) == (["srv02"], ["ws01"], [a])
    assert (found[1]["written"], found[1]["evidence"]) == (["10.0.0.99"], ["10.0.0.11"])
    assert found[2]["evidence"] == ["2026-11-21 10:00:00 UTC"]


def test_what_the_event_does_not_have_is_not_held_against_the_text(case):
    untimed = cites(case)[("ws01", None)]
    assert checks(case, f"2026-11-21 09:00 UTC에 10.0.0.5에서 실행됐다 ({untimed}).") == []     # no time, no address there
    assert codes(checks(case, f"srv02에서 실행됐다 ({untimed}).")) == [(1, "host_mismatch")]


def test_a_key_that_names_no_evidence_is_found(case):
    a = cites(case)[("ws01", "10.0.0.11")]
    found = checks(case, f"첫 줄 ({a})\n둘째 줄 ({GONE})\n")
    assert codes(found) == [(2, "cite_not_found")] and report.missing_citations(found) == [GONE]


def test_a_draft_that_cites_what_is_not_there_is_refused_and_one_that_is_off_is_told(case):
    a = cites(case)[("ws01", "10.0.0.11")]
    server = mcp_server.Server(case.dir)
    try:
        with pytest.raises(CaseStrataError) as caught:
            server._draft_section("3_timeline", f"로그온 ({GONE})", "kisa", ())
        assert caught.value.code == "E_CITE_NOT_FOUND" and caught.value.detail["cites"] == [GONE]
        made = server._draft_section("3_timeline", f"srv02에 로그온했다 ({a})", "kisa", ())
        assert made["version"] == 1 and codes(made["citation_checks"]) == [(1, "host_mismatch")]
        assert server._draft_section("3_timeline", f"ws01에 로그온했다 ({a})", "kisa", ())["citation_checks"] == []
    finally:
        server.close()


def test_a_report_that_cites_what_is_not_there_is_not_sealed_and_what_is_off_is_fixed_in_it(case):
    key = key_of(case)
    a = cites(case)[("ws01", "10.0.0.11")]
    with viewer_an(case) as an, reader(case) as ev:
        report.save_section(an, "kisa", "3_timeline", f"srv02에 로그온했다 ({a}).\n없는 증거 ({GONE})", origin="human",
                            author="human")
        seen = decide.report_review(ev, an)
        assert codes(seen["citation_checks"]) == [(1, "host_mismatch"), (2, "cite_not_found")]
        with pytest.raises(CaseStrataError) as caught:
            decide.seal_report(ev, an, key, seen["view_digest"])
        assert caught.value.code == "E_CITE_NOT_FOUND"
        report.save_section(an, "kisa", "3_timeline", f"srv02에 로그온했다 ({a}).", origin="human", author="human")
        seen = decide.report_review(ev, an)
        # patch 9-3: a mismatch seals only when a person lets it stand with a reason
        with pytest.raises(CaseStrataError) as caught:
            decide.seal_report(ev, an, key, seen["view_digest"])
        assert caught.value.code == "E_CITATION_MISMATCH"
        assert [(m["line"], m["code"]) for m in caught.value.detail["mismatches"]] == [(1, "host_mismatch")]
        acks = [{"section": "3_timeline", "line": 1, "code": "host_mismatch", "reason": "srv02는 ws01의 별칭이다"}]
        seen = decide.report_review(ev, an, ack_checks=acks)
        assert seen["unacked"] == []
        _, sha = decide.seal_report(ev, an, key, seen["view_digest"], ack_checks=acks)
        sealed = report.snapshot(an, sha)
    assert codes(sealed["body"]["citation_checks"] if "body" in sealed else sealed["citation_checks"]) == [(1, "host_mismatch")]
    text = report.render_markdown(sealed["body"] if "body" in sealed else sealed)
    assert "인용 점검" in text and "host_mismatch" in text and "srv02는 ws01의 별칭이다" in text


# --- the review of Phase 3 --------------------------------------------------------------------------

def test_only_a_time_said_to_be_utc_is_held_against_the_event(case):
    a = cites(case)[("ws01", "10.0.0.11")]                      # the event is of 09:00:00 UTC
    assert checks(case, f"2026-11-21 18:00 UTC+9에 로그온했다 ({a}).") == []          # another zone, said so: left alone
    assert checks(case, f"2026-11-21 18:00 UTC+09:00 ({a})\n2026-11-21 18:00 UTC-5 ({a})") == []
    assert checks(case, f"2026-11-21 09:00 (UTC)에 로그온했다 ({a}).") == []
    assert codes(checks(case, f"2026-11-21 23:00 (UTC)에 로그온했다 ({a}).")) == [(1, "time_mismatch")]
    assert codes(checks(case, f"2026-11-21 23:00:00+00:00 ({a})")) == [(1, "time_mismatch")]


def test_a_time_written_to_the_second_is_that_second_and_one_to_the_minute_is_the_minute(case):
    a = cites(case)[("ws01", "10.0.0.11")]                      # 09:00:00
    assert checks(case, f"2026-11-21 08:58 UTC ({a})") == []                     # the minute ends 08:59:00: 60 s before
    assert codes(checks(case, f"2026-11-21 08:57 UTC ({a})")) == [(1, "time_mismatch")]
    assert checks(case, f"2026-11-21 08:58:31 UTC ({a})") == []                  # 89 seconds before
    assert codes(checks(case, f"2026-11-21 08:58:00 UTC ({a})")) == [(1, "time_mismatch")]   # 120 seconds: the second was said


def test_a_key_that_is_not_there_is_listed_however_many_mismatches_come_first(case):
    a = cites(case)[("ws01", "10.0.0.11")]
    text = "".join(f"출발지는 10.9.{n // 250}.{n % 250}였다 ({a}).\n" for n in range(report.CHECKS_MAX + 40))
    found = checks(case, text + f"없는 증거 ({GONE})\n")
    assert report.missing_citations(found) == [GONE]
    assert sum(1 for c in found if c["code"] == "ip_mismatch") == report.CHECKS_MAX
    assert found[-1] == {"section": None, "line": 0, "code": "checks_not_listed", "count": 40}
    key = key_of(case)
    with viewer_an(case) as an, reader(case) as ev:
        report.save_section(an, "kisa", "3_timeline", text + f"없는 증거 ({GONE})\n", origin="human", author="human")
        seen = decide.report_review(ev, an)
        with pytest.raises(CaseStrataError) as caught:
            decide.seal_report(ev, an, key, seen["view_digest"])
        assert caught.value.code == "E_CITE_NOT_FOUND"


def test_every_rendering_shows_what_was_found_of_the_citations(case):
    import io
    import zipfile
    from xml.etree import ElementTree

    from casestrata.core import docx

    key = key_of(case)
    a = cites(case)[("ws01", "10.0.0.11")]
    with viewer_an(case) as an, reader(case) as ev:
        report.save_section(an, "kisa", "3_timeline", f"srv02에 로그온했다 ({a}).", origin="human", author="human")
        assert codes(report.checks_of(ev, an)) == [(1, "host_mismatch")]        # what the report screen shows
        # patch 9-3: the mismatch is let stand by a person with a reason before it seals
        acks = [{"section": "3_timeline", "line": 1, "code": "host_mismatch", "reason": "별칭 확인"}]
        seen = decide.report_review(ev, an, ack_checks=acks)
        _, sha = decide.seal_report(ev, an, key, seen["view_digest"], ack_checks=acks)
        sealed = report.snapshot(an, sha)
    body = sealed["body"] if "body" in sealed else sealed
    for text in (report.render_markdown(body), report.render_html(body)):
        assert "인용 점검 (기계 대조)" in text and "host_mismatch" in text and "srv02" in text and "ws01" in text
    word = docx.report(body, {"approval_uid": "apr_1", "seq": 1, "sha256": sha})
    with zipfile.ZipFile(io.BytesIO(word)) as package:
        root = ElementTree.fromstring(package.read("word/document.xml"))
    said = "\n".join(node.text or "" for node in root.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t"))
    assert "인용 점검 (기계 대조)" in said and "host_mismatch" in said and "3_timeline 1행" in said


def test_a_drafts_answer_is_marked_as_holding_evidence(case):
    a = cites(case)[("ws01", "10.0.0.11")]
    server = mcp_server.Server(case.dir)
    try:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"clientInfo": {"name": "t"}}})
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "draft_report_section", "arguments": {"section_id": "3_timeline", "body": f"srv02에 로그온했다 ({a})"}}})
        import json
        body = json.loads(reply["result"]["content"][0]["text"])
        assert body["untrusted_evidence"] is True and body["citation_checks"][0]["evidence"] == ["ws01"]
    finally:
        server.close()
