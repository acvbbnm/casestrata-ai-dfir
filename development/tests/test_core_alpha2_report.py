"""The second alpha test (2026-12-02), the report's locked section: a real case had 11,226 candidates
nobody had handled. The screen made a list item for each, and the sealed report was 2.45 MB of Markdown
and 2.25 million characters of HTML, nearly all of it that list.

The section says how many there are of each kind and lists twenty picked across the kinds; a part of
twenty or fewer is listed whole, as before. The whole is the ledger, a CSV of every row, made from the
sealed body (which still holds them all: what the seal fixes did not change).
"""
from __future__ import annotations

import csv
import io

import pytest

from casestrata.core import docx, report, viewer
from casestrata.core.ingest import candidates
from query_case import SECOND, T0, Case, rec
from test_core_report_hardening import SEAL, body, document, text_of
from test_core_viewer import request

KINDS = (("detection", 9000), ("timestomp", 2000), ("ran_unlogged", 226))


def when(us):
    return docx.utc_text(us, " UTC", missing="-")


def many():
    """The locked section of a case like the one of the alpha test."""
    found = [{"candidate": f"cand_{kind}_{n}", "kind": kind, "target": f"{kind}:{n}@ws01"}
             for kind, count in KINDS for n in range(count)]
    sources = [{"stream": f"st:{n:032x}", "lineage": f"root:kape/C/Windows/WinSxS/f{n}.dll", "state": "blocked",
                "reason": "outside_triage"} for n in range(300)] + \
              [{"stream": "st:" + "ff" * 16, "lineage": "root:kape/disk.E01!p2", "state": "blocked", "reason": "unsupported_lvm"},
               {"stream": None, "lineage": "root:kape/cut.pcap", "state": "partial", "reason": None}]
    return {"log_gaps": [{"unit": "ws01/evtx/Security/", "kind": "log_cleared", "start_us": T0, "end_us": T0 + SECOND,
                          "evidence": {}}],
            "written_gaps": [{"hypothesis": None, "reason": "not_collected", "description": "방화벽 로그를 받지 못했다",
                              "origin": "human"}],
            "unverifiable_checks": [], "unhandled_candidates": found, "incomplete_sources": sources}


def test_a_part_is_counted_by_kind_and_twenty_of_it_are_listed():
    locked = many()
    counts = docx.locked_counts(locked)
    assert ("미처리 후보", "규칙 탐지 미연결 (detection)", 9000) in counts
    assert ("미처리 후보", "타임스톰핑 (timestomp)", 2000) in counts and ("미처리 후보", "실행 흔적만 있음 (ran_unlogged)", 226) in counts
    assert ("미완 출처", "막힘 (blocked): outside_triage", 300) in counts and ("미완 출처", "막힘 (blocked): unsupported_lvm", 1) in counts
    assert ("미완 출처", "일부만 읽음 (partial)", 1) in counts and ("로그 공백", "로그 삭제 (log_cleared)", 1) in counts
    assert sum(n for _, _, n in counts) == 11226 + 302 + 2
    rows = docx.locked_rows(locked, when)
    listed = [what for part, what in rows if part == "미처리 후보"]
    assert len(listed) == docx.LISTED + 1                       # twenty and the line that says how many more
    for kind, _ in KINDS:                                       # picked across the kinds, not the first twenty of one
        assert any(f"({kind})" in what for what in listed), kind
    assert "11,206건" in listed[-1] and "원장" in listed[-1]
    sources = [what for part, what in rows if part == "미완 출처"]
    assert len(sources) == docx.LISTED + 1 and any("disk.E01!p2" in what for what in sources)   # the one of its reason
    assert [part for part, _ in rows[:2]] == ["로그 공백", "확인 불가(not_collected)"]


def test_a_part_of_twenty_or_fewer_is_listed_whole():
    locked = many()
    locked["unhandled_candidates"] = locked["unhandled_candidates"][:20]
    listed = [what for part, what in docx.locked_rows(locked, when) if part == "미처리 후보"]
    assert len(listed) == 20 and not any("원장" in what for what in listed)


def test_every_rendering_of_a_sealed_report_stays_small_and_says_where_the_whole_is():
    sealed = body(locked=many())
    markdown, page = report.render_markdown(sealed), report.render_html(sealed)
    word = docx.report(sealed, SEAL)
    assert len(markdown.encode()) < 30_000 and len(page) < 40_000 and len(word) < 60_000
    for text in (markdown, page, text_of(document(word))):
        assert "규칙 탐지 미연결 (detection)" in text and "9,000" in text      # the counts
        assert "cand_detection_0" in text and "cand_detection_5000" not in text
        assert "11,206건" in text and "ledger" in text                         # ... and where the rest is
    assert "?format=ledger.csv" in page
    empty = body(locked={key: [] for key in many()})
    assert "- 없음" in report.render_markdown(empty) and "없음" in report.render_html(empty)


def test_the_ledger_has_every_row_and_no_cell_a_spreadsheet_would_run():
    locked = many()
    locked["unhandled_candidates"].append({"candidate": "cand_x", "kind": "detection", "target": "=cmd|'/c calc'!A1"})
    out = viewer.App._snapshot_csv(None, body(locked=locked), "ab" * 32, "ledger.csv")
    assert out.filename == "ledger-abababababab.csv"
    rows = list(csv.reader(io.StringIO(out.data.decode("utf-8-sig"))))
    assert rows[0] == ["# snapshot_sha256", "ab" * 32]
    assert rows[1] == ["part", "kind", "id", "what", "reason", "start_utc", "end_utc"]
    listed = rows[2:]
    assert len(listed) == 1 + 1 + 11227 + 302
    assert ["unhandled_candidate", "timestomp", "cand_timestomp_1999", "timestomp:1999@ws01", "", "", ""] in listed
    assert ["incomplete_source", "blocked", "st:" + "ff" * 16, "root:kape/disk.E01!p2", "unsupported_lvm", "", ""] in listed
    gap = next(row for row in listed if row[0] == "log_gap")
    assert gap[:3] == ["log_gap", "log_cleared", "ws01/evtx/Security/"] and gap[5].startswith("2026-11-21") and gap[6]
    assert not any(cell.startswith("=") for row in listed for cell in row)


def impacted():
    """The impact list of a case like that one: what a person adopted, and the file of every candidate
    nobody handled (9,999 paths, each a line of every rendering: 1.25 MB of the Markdown)."""
    return [{"grade": "confirmed", "kind": "host", "value": f"dc{n:02}", "roles": ["host"]} for n in range(25)] + \
           [{"grade": "suspected", "kind": "file_path", "value": f"Windows/Temp/f{n}.tmp", "roles": ["path"]} for n in range(9999)] + \
           [{"grade": "suspected", "kind": "ip", "value": f"10.9.8.{n}", "roles": ["src"]} for n in range(5)]


def test_the_impact_of_a_rendering_is_every_confirmed_one_and_twenty_of_the_suspected():
    sealed = body(impact=impacted())
    markdown, page = report.render_markdown(sealed), report.render_html(sealed)
    word = docx.report(sealed, SEAL)
    assert len(markdown.encode()) < 30_000 and len(page) < 40_000 and len(word) < 60_000
    for text in (markdown, page, text_of(document(word))):
        assert all(f"dc{n:02}" in text for n in range(25))                     # what a person adopted: every one
        assert "f0.tmp" in text and "f5000.tmp" not in text
        assert "10.9.8.0" in text                                              # picked across the kinds
        assert "9,999" in text and "10,029" in text and "impact-" in text      # the counts, and where the whole is
    assert "?format=impact.csv" in page
    assert sum(1 for line in markdown.splitlines() if line.startswith("- [suspected]")) == docx.LISTED
    out = viewer.App._snapshot_csv(None, sealed, "ab" * 32, "impact.csv")      # the whole, as it was
    assert len(list(csv.reader(io.StringIO(out.data.decode("utf-8-sig"))))) == 2 + 10029


def test_an_impact_list_with_twenty_suspected_or_fewer_is_listed_whole():
    few = body(impact=impacted()[:25] + impacted()[-5:] + impacted()[25:40])
    markdown, page = report.render_markdown(few), report.render_html(few)
    for text in (markdown, page, text_of(document(docx.report(few, SEAL)))):
        assert "f14.tmp" in text and "10.9.8.4" in text and "impact-" not in text
    assert sum(1 for line in markdown.splitlines() if line.startswith("- [")) == 45
    assert "없음" in text_of(document(docx.report(body(impact=[]), SEAL)))


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def test_the_screen_and_the_ai_get_the_counts_and_twenty_not_the_whole(case):
    case.rules(*((f"r{n:04}", f"rule {n}", "high") for n in range(45)))
    case.stream([rec(str(n), at=T0 + n * SECOND, rules=(f"r{n:04}",)) for n in range(45)])
    candidates.refresh(case.conn)
    server = viewer.serve(case.dir)
    try:
        status, found = request(server.server_address[1], "GET", "/api/report")
        assert status == 200
        locked = found["locked"]
        assert locked["totals"]["unhandled_candidates"] == 45 and len(locked["unhandled_candidates"]) == docx.LISTED
        assert locked["by"]["unhandled_candidates"] == [["detection", 45]] and locked["listed"] == docx.LISTED
        assert set(locked["totals"]) == {"log_gaps", "written_gaps", "unverifiable_checks", "unhandled_candidates",
                                         "incomplete_sources"}
        conn_reply = request(server.server_address[1], "GET", "/api/report/ledger.csv")
    finally:
        server.shutdown()
        server.server_close()
    status, raw = conn_reply
    rows = list(csv.reader(io.StringIO(raw.decode("utf-8-sig") if isinstance(raw, bytes) else raw)))
    assert status == 200 and rows[0][0] == "# generation" and rows[1][0] == "part"
    assert sum(1 for row in rows[2:] if row[0] == "unhandled_candidate") == 45


# --- the same through the viewer and a seal (patch 3-1) -------------------------------------------------
# Some of the tests above hold of any code that lists the rows at all. These go the way a person does: a
# case with more candidates than a part lists, a report sealed over HTTP, and every rendering of that
# snapshot. On the code before the fix every rendering listed every candidate and there was no ledger:
# each of these fails there (run against commit 6dc5a54, docs/PATCHES.md patch 3-1).

def sealed(tmp_path, candidates_n: int):
    """A case with ``candidates_n`` candidates nobody handled, its report sealed over HTTP: the snapshot's
    hash, the sealed body, and each rendering of it."""
    from test_core_viewer_human import FAST, PASS, call, unlocked
    made = Case(tmp_path)
    made.rules(*((f"r{n:04}", f"rule {n}", "high") for n in range(candidates_n)))
    made.stream([rec(str(n), at=T0 + n * SECOND, rules=(f"r{n:04}",)) for n in range(candidates_n)])
    candidates.refresh(made.conn)
    server = viewer.serve(made.dir, kdf_params=FAST)
    port = server.server_address[1]
    try:
        token = unlocked(port)
        assert call(port, "POST", "/api/report/section", token=token,
                    body={"section_id": "1_overview", "body": "개요"})[0] == 200
        preview = call(port, "GET", "/api/report/preview")[1]
        status, reply, _ = call(port, "POST", "/api/report/seal", token=token, match=preview["view_digest"],
                                body={"passphrase": PASS})
        assert status == 200
        sha = reply["snapshot_sha256"]
        got = {kind: call(port, "GET", f"/api/report/snapshot/{sha}?format={kind}") for kind in
               ("json", "md", "html", "docx", "ledger.csv")}
    finally:
        server.shutdown()
        server.server_close()
        made.close()
    assert all(status == 200 for status, _, _ in got.values())
    body = got["json"][1]
    assert body["sha256"] == sha
    texts = {"md": got["md"][1].decode(), "html": got["html"][1].decode(), "docx": text_of(document(got["docx"][1]))}
    return sha, body["body"], texts, got["ledger.csv"][1]


@pytest.mark.parametrize("count, listed, more", [(45, 20, 25), (21, 20, 1), (20, 20, 0), (3, 3, 0)])
def test_every_rendering_of_a_report_sealed_over_http_lists_twenty_at_most(tmp_path, count, listed, more):
    sha, body, texts, _ = sealed(tmp_path, count)
    uids = [c["candidate"] for c in body["locked"]["unhandled_candidates"]]
    assert len(uids) == count == len(set(uids))                              # what the seal fixes is the whole
    shown = {kind: [uid for uid in uids if uid in text] for kind, text in texts.items()}
    for kind, text in texts.items():
        assert len(shown[kind]) == listed, kind                              # twenty at most, in every rendering
        assert shown[kind] == shown["md"], kind                              # ... and the same ones
        assert ("그 밖에" in text) == bool(more), kind
        if more:
            assert f"그 밖에 {more}건" in text and "원장" in text and "규칙 탐지 미연결 (detection)" in text, kind
            assert f"전체 {count:,}건" in text, kind
    markdown = texts["md"]
    assert sum(1 for line in markdown.splitlines() if line.startswith("- 미처리 후보 ")) == listed + bool(more)
    if more:                                                                 # the table of how many of each kind
        assert f"| 미처리 후보 | 규칙 탐지 미연결 (detection) | {count} |" in markdown


@pytest.mark.parametrize("count", [45, 20])
def test_the_ledger_of_a_report_sealed_over_http_has_every_row_whatever_the_renderings_list(tmp_path, count):
    sha, body, _, raw = sealed(tmp_path, count)
    uids = [c["candidate"] for c in body["locked"]["unhandled_candidates"]]
    assert len(uids) == count and isinstance(raw, bytes)                     # a file, not the body again
    ledger = list(csv.reader(io.StringIO(raw.decode("utf-8-sig"))))
    assert ledger[0] == ["# snapshot_sha256", sha] and ledger[1][:3] == ["part", "kind", "id"]
    rows = [row for row in ledger[2:] if row[0] == "unhandled_candidate"]
    assert [row[2] for row in rows] == uids and {row[1] for row in rows} == {"detection"}


def test_what_a_seal_fixes_is_still_the_whole(case):
    """The sealed body holds every row (the ledger is made of it), and the screen's summary is of it."""
    locked = many()
    brief = report.locked_brief(locked)
    assert len(locked["unhandled_candidates"]) == 11226                  # the summary changes nothing of what it sums
    assert brief["totals"] == {"log_gaps": 1, "written_gaps": 1, "unverifiable_checks": 0,
                               "unhandled_candidates": 11226, "incomplete_sources": 302}
    assert brief["by"]["unhandled_candidates"] == [["detection", 9000], ["timestomp", 2000], ["ran_unlogged", 226]]
    assert brief["by"]["incomplete_sources"] == [["blocked: outside_triage", 300], ["blocked: unsupported_lvm", 1], ["partial", 1]]
    assert {c["kind"] for c in brief["unhandled_candidates"]} == {"detection", "timestomp", "ran_unlogged"}
