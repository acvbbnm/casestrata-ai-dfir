"""Regression tests for the report and DOCX defects closed in the 2026-12 hardening (Phase 1-2)."""
from __future__ import annotations

import io
import json
import zipfile
from xml.etree import ElementTree

import pytest

from casestrata.core import docx, report

FILETIME_ZERO = -11644473600_000_000      # 1601-01-01, what an unset Windows time reads as
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def body(**change):
    made = {
        "v": 1, "template": {"id": "kisa", "version": 1, "name": "침해사고 원인분석 보고서"},
        "sections": [{"id": "1_overview", "title": "개요", "version": 1, "origin": "human", "body": "본문",
                      "negative_claims": []}],
        "locked": {"log_gaps": [{"unit": "ws01/evtx/Security/", "kind": "cleared", "start_us": FILETIME_ZERO,
                                 "end_us": None}],
                   "written_gaps": [{"reason": "not_collected", "description": "방화벽 로그를 받지 못했다"}],
                   "unverifiable_checks": [{"expectation": "exp_1", "description": "로그온 기록", "reasons": []}],
                   "unhandled_candidates": [{"candidate": "cand_1", "kind": "detection", "target": "rule:r1@ws01"}],
                   "incomplete_sources": [{"lineage": "root:kape/a.evtx", "state": "partial"}]},
        "impact": [], "citations": [], "approvals": [], "generation": 3,
        "chain_head": {"seq": 1, "mac": "00" * 32}, "renderer": "casestrata-report-1",
        "record": {"points": [], "lines": [], "actors": [], "bands": [], "iocs": [],
                   "evidence": [{"cite": "ev:" + "ab" * 16, "stream": "st:" + "cd" * 16, "host": "ws01",
                                 "ts_us": FILETIME_ZERO, "tz_conf": "exact"}]},
    }
    made.update(change)
    return made


def document(data: bytes) -> ElementTree.Element:
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        return ElementTree.fromstring(package.read("word/document.xml"))


def text_of(root: ElementTree.Element) -> str:
    return "\n".join(node.text or "" for node in root.iter(f"{W}t"))


SEAL = {"approval_uid": "apr_1", "seq": 1, "sha256": "ef" * 32}


def test_the_word_file_has_the_locked_section_the_other_renderings_have():
    text = text_of(document(docx.report(body(), SEAL)))
    for part in ("확인 불가 · 미처리 후보", "ws01/evtx/Security/", "방화벽 로그를 받지 못했다", "exp_1", "로그온 기록",
                 "cand_1", "rule:r1@ws01", "root:kape/a.evtx"):
        assert part in text, part
    assert "없음" in text_of(document(docx.report(body(locked={
        "log_gaps": [], "written_gaps": [], "unverifiable_checks": [], "unhandled_candidates": [],
        "incomplete_sources": []}), SEAL)))


def test_a_time_before_1970_is_written_and_not_a_crash():
    made = body()
    assert "1601-01-01 00:00:00Z" in text_of(document(docx.report(made, SEAL)))
    assert "1601-01-01 00:00:00 UTC" in report.render_markdown(made)
    assert "1601-01-01 00:00:00 UTC" in report.render_html(made)


@pytest.mark.parametrize("value, shown", [(10 ** 30, "10" + "0" * 29), (-10 ** 30, "-1" + "0" * 30)])
def test_a_time_no_calendar_holds_is_shown_as_the_number_it_is(value, shown):
    assert shown in docx.utc_text(value, "Z")
    assert docx.utc_text(None, "Z", missing="-") == "-" and docx.utc_text(True, "Z", missing="-") == "-"


def test_text_xml_cannot_hold_does_not_break_the_word_file():
    evil = json.loads('"a\\ufffeb\\uffffc\\ud800d\\u0000e\\u000bf"')   # as JSON from the evidence may hold it
    made = body()
    made["sections"][0]["body"] = evil
    made["locked"]["written_gaps"][0]["description"] = evil
    made["record"]["evidence"][0]["host"] = evil
    root = document(docx.report(made, SEAL))            # parses: the package is a Word file still
    text = text_of(root)
    assert "abcd" in text.replace(" ", "") and chr(0xFFFE) not in text and chr(0xFFFF) not in text
