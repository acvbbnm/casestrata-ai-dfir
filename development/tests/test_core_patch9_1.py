"""Patch 9-1: what the independent forensic review of v2-core left (its sections 2, 4 and 5), each held by a test
written before it was mended.

    1   ``verify-originals`` read a file again without the checks the spool reads it with (the file opened is the one
        looked at); files added under a root, or never read, were a line on stderr and an exit code of 0
    2   a split image with a segment missing in the middle (E01, E03) was read as if it ended at E01, without a word
    3   a facet of a case of many hosts said ``interpreted`` when one host of fifty had it
    4   the triage of a Linux disk left out /var/lib/docker/containers, which the containers facet looks for
    5   giving a zone to a host's times held every event of the host in memory at once
    6   what 7-Zip left behind after it ended with an error was described as a member like any other
    7   a sample's approval and its line in the case's memory were written before the copy was in place: a copy that
        could not be put there left the record of one that was
    8   a citation of a failed logon beside a line that says it succeeded was in order
    9   the TI table of a report stopped at 100 rows without saying so
    10  the cover of a report had no place for what a KISA notification asks
    11  the test of the screens counted files, not what the shell registers
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

import disk_build as d
import test_core_f18_images as f18
from casestrata.core import cli, connect, docx, dfiq, expect, originals, report, sample_export, timeliner, ti_rows
from casestrata.core import scope as scope_mod
from casestrata.core.accessor import triage
from casestrata.core.errors import EXIT_INTEGRITY, EXIT_OK
from casestrata.core.ingest import tools
from query_case import SECOND, T0, Case, reader, rec
from test_core_engine import ingest, query
from test_core_patch9 import _key, _lines, _seven_folder
from test_core_sprint3_static import analysis_rows, cite_of, evidence  # noqa: F401  (evidence is a fixture)
from test_core_engine import case  # noqa: F401  (a fixture)
import test_docs_match_code as docs_match

HERE = Path(__file__).parent
ROOT = HERE.parent


@pytest.fixture
def ledger(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


# --- 1: the originals read again ------------------------------------------------------------------------------------

def _collected(case, tmp_path, *names):
    for number, name in enumerate(names, 1):
        case.stream([rec(f"{name}-1")], name=name)
        path = tmp_path / "ev" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f"stream {number}".encode())


def test_an_original_swapped_for_another_file_between_the_look_and_the_open_is_not_the_one_read(
        ledger, tmp_path, monkeypatch):
    _collected(ledger, tmp_path, "Security.evtx")
    target = tmp_path / "ev" / "Security.evtx"
    twin = tmp_path / "twin.evtx"
    twin.write_bytes(target.read_bytes())          # the same bytes, another file
    real = os.open
    swapped = []

    def opening(path, flags, *args, **kwargs):
        if not swapped and os.path.basename(os.fspath(path)) == "Security.evtx":
            swapped.append(path)
            os.replace(twin, target)                # after the look, before the open
        return real(path, flags, *args, **kwargs)
    monkeypatch.setattr(os, "open", opening)
    with reader(ledger) as evidence:
        found = originals.check(evidence)
    assert swapped
    assert found["counts"]["changed"] == 1 and found["intact"] is False
    assert "another file" in found["changed"][0]["note"]


def test_files_added_under_a_root_are_a_change_of_the_folder_said_on_the_output_and_strict_fails(
        ledger, tmp_path, capsys):
    _collected(ledger, tmp_path, "Security.evtx")
    (tmp_path / "ev" / "later.evtx").write_bytes(b"put there after the read")
    with reader(ledger) as evidence:
        found = originals.check(evidence)
    assert found["intact"] is True and found["composition_changed"] is True
    assert cli.main(["verify-originals", str(ledger.dir)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "원본 폴더 구성 변경" in out and "added=1" in out
    assert cli.main(["verify-originals", "--strict", str(ledger.dir)]) == EXIT_INTEGRITY


def test_a_file_never_read_is_a_change_of_the_folder_as_well(ledger, tmp_path, capsys):
    _collected(ledger, tmp_path, "Security.evtx")
    ledger.pending("later.evtx")
    (tmp_path / "ev" / "later.evtx").write_bytes(b"x")
    with reader(ledger) as evidence:
        found = originals.check(evidence)
    assert found["composition_changed"] is True
    assert cli.main(["verify-originals", "--strict", str(ledger.dir)]) == EXIT_INTEGRITY
    assert "not_read=1" in capsys.readouterr().out


def test_a_folder_as_it_was_read_is_no_change(ledger, tmp_path, capsys):
    _collected(ledger, tmp_path, "Security.evtx")
    with reader(ledger) as evidence:
        assert originals.check(evidence)["composition_changed"] is False
    assert cli.main(["verify-originals", "--strict", str(ledger.dir)]) == EXIT_OK
    assert "원본 폴더 구성 변경" not in capsys.readouterr().out


# --- 2: a segment missing in the middle -----------------------------------------------------------------------------

def _gap_notes(case, image: str) -> list[tuple]:
    (image_id,), = query(case, "SELECT stream_id FROM streams WHERE lineage = ?", image)
    return query(case, "SELECT reason, first_ref FROM ingest_warnings WHERE stream_id = ?", image_id)


def test_a_split_image_in_a_folder_with_its_second_segment_missing_says_so(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    first, _, third = d.e01(f18.DISK, 3)
    (folder / "disk.E01").write_bytes(first)
    (folder / "disk.E03").write_bytes(third)
    assert ingest(case, folder).state == "finished"
    notes = _gap_notes(case, "root:kape/disk.E01")
    assert ("missing_segment", "disk.E02") in notes


def test_a_split_image_in_a_zip_with_its_second_segment_missing_says_so(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    first, _, third = d.e01(f18.DISK, 3)
    with zipfile.ZipFile(folder / "collection.zip", "w", zipfile.ZIP_DEFLATED) as out:
        out.writestr("host/disk.E01", first)
        out.writestr("host/disk.E03", third)
    assert ingest(case, folder).state == "finished"
    notes = _gap_notes(case, "root:kape/collection.zip!host/disk.E01")
    assert ("missing_segment", "disk.E02") in notes


# --- 3: the hosts behind a facet ------------------------------------------------------------------------------------

def _host(name: str, *items: tuple[str, str]) -> SimpleNamespace:
    return SimpleNamespace(host=name, items=tuple(SimpleNamespace(id=i, status=s, streams=1) for i, s in items))


def test_a_facet_of_a_case_of_many_hosts_says_how_many_of_them_have_it(monkeypatch):
    pack = next(p for p in dfiq.packs() if p.domain == "windows")
    facet = next(f for f in pack.facets if any(a not in f.artifacts for a in pack.applies))
    other = next(a for a in pack.applies if a not in facet.artifacts)
    held = SimpleNamespace(hosts=(_host("dc01", (facet.artifacts[0], "interpreted")),
                                  *(_host(f"ws{n:02d}", (other, "interpreted")) for n in range(1, 50))))
    monkeypatch.setattr(scope_mod, "measure", lambda evidence: held)
    monkeypatch.setattr(expect, "collection_requests", lambda evidence, analysis: SimpleNamespace(items=[]))
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE hosts (host_id INTEGER PRIMARY KEY)")      # what facets counts of the case
        # host 0 is the row of what no host was found for (patch 9-3 review: not counted), and 52 hosts
        conn.executemany("INSERT INTO hosts VALUES (?)", [(n,) for n in range(53)])
        found = {f["facet"]: f for f in dfiq.facets(conn, None, domain="windows")["facets"]}
    # patch 9-3: one host of fifty read is partial, no longer interpreted for the case
    assert found[facet.id]["coverage_hint"] == dfiq.PARTIAL
    assert (found[facet.id]["interpreted_hosts"], found[facet.id]["total_hosts"]) == (1, 50)
    assert (found[facet.id]["pack_hosts"], found[facet.id]["case_hosts"]) == (50, 52)


# --- 4: the containers of a Linux disk ------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["var/lib/docker/containers/0a1b/0a1b-json.log",
                                  "var/lib/docker/containers/0a1b/config.v2.json",
                                  "var/log/pods/default_web_1/nginx/0.log", "var/log/containers/web_default_nginx.log"])
def test_the_triage_of_a_linux_disk_keeps_the_logs_of_its_containers(path):
    assert triage.keep_linux(path)


def test_the_rest_of_var_lib_is_still_left_out():
    assert not triage.keep_linux("var/lib/dpkg/status")
    assert not triage.keep_linux("var/lib/docker/overlay2/abc/diff/usr/bin/ls")


# --- 5: a host's zone given in parts --------------------------------------------------------------------------------

class _Counting:
    """A connection that counts the rows each statement gives."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn, self.most = conn, 0

    def execute(self, sql, args=()):
        rows = self.conn.execute(sql, args).fetchall()
        self.most = max(self.most, len(rows))
        return iter(rows)

    def executemany(self, sql, rows):
        return self.conn.executemany(sql, rows)


def test_a_zone_is_given_to_the_times_of_a_host_a_part_at_a_time(monkeypatch):
    monkeypatch.setattr(timeliner, "RESOLVE_CHUNK", 3)
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.executescript("CREATE TABLE streams (stream_id INTEGER PRIMARY KEY, origin TEXT);"
                           "CREATE TABLE events (event_id INTEGER PRIMARY KEY, stream_id INT, host_id INT, ts_us INT, "
                           "ts_naive_us INT, ts_unc_us INT, ts_raw TEXT, tz_basis TEXT, tz_conf TEXT, interp_rev INT);"
                           "INSERT INTO streams VALUES (1, 'original'), (2, 'derived');")
        naive = 1_700_000_000 * 1_000_000
        conn.executemany("INSERT INTO events (stream_id, host_id, ts_naive_us, ts_raw, tz_basis) VALUES (?, ?, ?, ?, ?)",
                         [(1, 7, naive + n, "2023-11-14 22:13:20", "unknown") for n in range(10)]
                         + [(2, 7, naive, "x", "unknown"), (1, 8, naive, "x", "unknown")])
        counting = _Counting(conn)
        assert timeliner.resolve_time(counting, 7, "Asia/Seoul", "host_config", 1) == 10
        assert counting.most <= 3
        assert conn.execute("SELECT count(*) FROM events WHERE tz_basis = 'host_config'").fetchone() == (10,)
        assert conn.execute("SELECT count(*) FROM events WHERE tz_basis = 'unknown'").fetchone() == (2,)


# --- 6: what 7-Zip left after an error ------------------------------------------------------------------------------

def test_the_members_7zip_left_after_an_error_are_marked_as_cut_short(tmp_path):
    work, top = _seven_folder(tmp_path)
    output = work / "7z_manifest.jsonl"
    tools._members([top], output, work, budget=2**30, code=2, said="ERROR: Data Error : docs/report.txt", stopped=None)
    objects = [line for line in _lines(output) if line["kind"] == "object"]
    assert len(objects) == 3
    assert all(line["partial_after_error"] is True and line["partial_reason"] == "exit_code_2" for line in objects)


def test_the_members_of_a_run_that_ended_well_carry_no_mark(tmp_path):
    work, top = _seven_folder(tmp_path)
    output = work / "7z_manifest.jsonl"
    tools._members([top], output, work, budget=2**30, code=0, said="", stopped=None)
    assert not any("partial_after_error" in line for line in _lines(output))


# --- 7: a sample's record only with the copy in place ---------------------------------------------------------------

def _refuse_replace(monkeypatch, suffix: str) -> None:
    real = os.replace

    def replace(src, dst, *args, **kwargs):
        if os.fspath(dst).endswith(suffix):
            raise PermissionError(13, "The process cannot access the file", os.fspath(dst))
        return real(src, dst, *args, **kwargs)
    monkeypatch.setattr(sample_export.os, "replace", replace)


@pytest.mark.parametrize("suffix", [".bin", ".meta.json"])
def test_a_copy_that_could_not_be_put_in_place_leaves_no_record_and_no_file(case, evidence, tmp_path,
                                                                              monkeypatch, suffix):
    named = cite_of(case, "agent.exe")
    out = tmp_path / "samples"
    out.mkdir()
    key = _key(case)
    _refuse_replace(monkeypatch, suffix)
    with closing(connect.open_evidence(case, "viewer")) as ev, \
            closing(connect.open_analysis(case, "viewer")) as an:
        shown = sample_export.review(ev, an, named, str(out))
        with pytest.raises(OSError):
            sample_export.extract(case, ev, an, key, shown["view_digest"], named, str(out))
    assert list(out.iterdir()) == []                                 # no copy, no meta, no part left
    assert analysis_rows(case, "SELECT count(*) FROM case_memory WHERE entry_type = 'sample_export'") == [(0,)]
    assert analysis_rows(case, "SELECT count(*) FROM approvals WHERE target_id = ?",
                         shown["target_id"]) == [(0,)]


def test_a_second_copy_that_could_not_be_put_in_place_leaves_the_first_as_it_was(case, evidence, tmp_path,
                                                                               monkeypatch):
    named = cite_of(case, "agent.exe")
    out = tmp_path / "samples"
    out.mkdir()
    key = _key(case)
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        shown = sample_export.review(ev, an, named, str(out))
        first = sample_export.extract(case, ev, an, key, shown["view_digest"], named, str(out))
    before = {p.name: p.read_bytes() for p in out.iterdir()}
    real = os.replace
    refused = []

    def replace(src, dst, *args, **kwargs):          # an antivirus holds the description once
        if os.fspath(dst).endswith(".meta.json") and not refused:
            refused.append(dst)
            raise PermissionError(13, "The process cannot access the file", os.fspath(dst))
        return real(src, dst, *args, **kwargs)
    monkeypatch.setattr(sample_export.os, "replace", replace)
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        shown = sample_export.review(ev, an, named, str(out))
        with pytest.raises(OSError):
            sample_export.extract(case, ev, an, key, shown["view_digest"], named, str(out))
    assert refused
    assert {p.name: p.read_bytes() for p in out.iterdir()} == before        # the first copy and its description
    assert Path(first["file"]).is_file()
    assert analysis_rows(case, "SELECT count(*) FROM case_memory WHERE entry_type = 'sample_export'") == [(1,)]


def test_a_copy_put_in_place_has_its_record(case, evidence, tmp_path):
    named = cite_of(case, "agent.exe")
    out = tmp_path / "samples"
    out.mkdir()
    key = _key(case)
    with closing(connect.open_evidence(case, "viewer")) as ev, \
            closing(connect.open_analysis(case, "viewer")) as an:
        shown = sample_export.review(ev, an, named, str(out))
        done = sample_export.extract(case, ev, an, key, shown["view_digest"], named, str(out))
    assert Path(done["file"]).is_file() and Path(done["meta"]).is_file()
    assert sorted(p.name for p in out.iterdir()) == sorted([Path(done["file"]).name, Path(done["meta"]).name])
    assert analysis_rows(case, "SELECT count(*) FROM case_memory WHERE entry_type = 'sample_export'") == [(1,)]


# --- 8: what a cited event says of success and failure --------------------------------------------------------------

@pytest.fixture
def logons(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("f", at=T0, host="ws01", columns={"event_code": "4625", "event_type": "logon",
                                                        "outcome": "failure", "target_account": "kim"}),
                 rec("s", at=T0 + SECOND, host="ws01", columns={"event_code": "4624", "event_type": "logon",
                                                                 "outcome": "success", "target_account": "kim"})])
    yield made
    made.close()


def _cites(case) -> dict[str, str]:
    from casestrata.core.store import query as q
    with reader(case) as ev:
        return {row["outcome"]: row["cite"] for row in q.scan(ev, {}).rows}


def _checks(case, text: str) -> list[dict]:
    with reader(case) as ev:
        return report.check_citations(ev, [{"id": "3_timeline", "body": text}])


def test_a_failure_cited_beside_a_line_that_says_it_succeeded_is_a_polarity_mismatch(logons):
    cites = _cites(logons)
    found = _checks(logons, f"kim 계정 로그온에 성공했다({cites['failure']}).")
    hit, = [c for c in found if c["code"] == "polarity_mismatch"]
    assert hit["events"] == [{"cite": cites["failure"], "event_type": "logon", "outcome": "failure"}]
    assert hit["written"] == ["성공"] and hit["evidence"] == ["failure"]


def test_a_success_cited_beside_a_line_that_says_it_was_blocked_is_a_polarity_mismatch(logons):
    cites = _cites(logons)
    found = _checks(logons, f"kim 계정 로그온이 차단됐다({cites['success']}).")
    assert [c["code"] for c in found] == ["polarity_mismatch"]


def test_lines_that_say_what_their_events_say_or_both_are_in_order(logons):
    cites = _cites(logons)
    text = (f"kim 계정 로그온에 실패했다({cites['failure']}).\n"
            f"kim 계정 로그온에 성공했다({cites['success']}).\n"
            f"여러 번 실패한 뒤 성공했다({cites['failure']}, {cites['success']}).\n"
            f"kim 계정 로그온({cites['failure']}).")
    assert _checks(logons, text) == []


@pytest.mark.parametrize("line", ["unsuccessful logon attempt", "로그온에 성공하지 못했다", "로그온에 성공 못 했다",
                                  "login did not succeed", "logon was not successful", "성공적이지 않았다",
                                  "성공은 못 했다", "성공하지도 못했다", "성공하고 있지 않다", "성공해 보지 못했다"])
def test_a_line_that_says_success_did_not_happen_is_no_mismatch_beside_a_failure(logons, line):
    assert _checks(logons, f"kim {line}({_cites(logons)['failure']}).") == []


@pytest.mark.parametrize("line", ["차단되지 않고 실행됐다", "거부되지 않았다", "login was not denied",
                                  "failover cluster 노드에 로그온", "blockchain 지갑 접속", "never blocked",
                                  "실패하지는 않았다", "차단당하지 않았다", "실패로 끝나지 않았다",
                                  # a helping verb carries the word's own negation on ("-어 있지 않다")
                                  "차단되어 있지 않았다", "차단돼 있지 않았다", "차단하고 있지 않았다",
                                  "거부되어 있지 않다", "차단해 주지 않았다", "실패해 본 적 없다",
                                  "차단되어 있지는 않았다", "차단해 두지 않았다", "차단되진 않았다", "차단돼 있진 않았다"])
def test_a_line_that_says_no_failure_happened_is_no_mismatch_beside_a_success(logons, line):
    assert _checks(logons, f"kim {line}({_cites(logons)['success']}).") == []


@pytest.mark.parametrize("line", ["logon failed", "access denied", "로그온 실패", "was blocked by the firewall",
                                  # a negation in the next clause is not the word's own
                                  "방화벽이 차단해 접속하지 못했다", "차단되어 로그인하지 못했다",
                                  "로그온에 실패해 접속하지 못했다", "거부되어 실행되지 않았다", "실패해서 못 들어갔다",
                                  "차단했으나 피해는 없었다", "차단돼 접속 못 함", "실패했지만 피해는 없었다",
                                  "로그온 실패 후 접속 못 함", "차단되고 세션은 없었다",
                                  # the next word only begins like a helping verb (계정, 내부, 보고)
                                  "실패해 계정이 잠기지 않았다", "차단돼 내부로 들어가지 못했다", "차단하고 보고하지 않았다",
                                  "로그온에 실패해 보고서가 없다", "실패하고 계정이 잠기지 않았다"])
def test_a_plain_failure_word_beside_a_success_is_still_a_mismatch(logons, line):
    assert [c["code"] for c in _checks(logons, f"kim {line}({_cites(logons)['success']}).")] == ["polarity_mismatch"]


@pytest.mark.parametrize("line", ["성공했으나 유출은 없었다", "로그온에 성공해 접속하지 않았다", "성공한 뒤 활동 없음"])
def test_a_plain_success_word_beside_a_failure_is_still_a_mismatch(logons, line):
    assert [c["code"] for c in _checks(logons, f"kim {line}({_cites(logons)['failure']}).")] == ["polarity_mismatch"]


def test_a_mismatch_of_another_kind_carries_the_events_it_rests_on(logons):
    cites = _cites(logons)
    hit, = _checks(logons, f"srv99는 아니고 2026-11-21 10:30 UTC에 로그온했다({cites['success']}).")
    assert hit["code"] == "time_mismatch"
    assert hit["events"] == [{"cite": cites["success"], "event_type": "logon", "outcome": "success"}]


def test_the_board_screen_names_the_new_check():
    assert "polarity_mismatch:" in (ROOT / "casestrata/core/static/js/screens/board.js").read_text(encoding="utf-8")


# --- 9: a TI table that does not hold every answer ------------------------------------------------------------------

def _answers(n: int) -> list[dict]:
    return [{"kind": "ip", "value": f"203.0.113.{i % 250}", "provider": "vt", "verdict": "malicious", "score": i,
             "queried_at": "2026-12-04T00:00:00Z", "approval_uid": "apr_x"} for i in range(n)]


def _built(case) -> dict:
    with closing(connect.open_evidence(case, "viewer")) as ev, closing(connect.open_analysis(case, "viewer")) as an:
        return report.build(ev, an)


def test_a_ti_table_cut_at_its_rows_says_how_many_there_are_and_how_many_are_left_out(
        case, evidence, monkeypatch):
    monkeypatch.setattr(ti_rows, "results", lambda analysis: _answers(150))
    body = _built(case)
    assert len(body["ti_enrichment"]) == ti_rows.REPORT_ROWS and body["ti_enrichment_total"] == 150
    said = docx.ti_cut(body)
    assert said == "전체 150건 가운데 100건을 실었다. 50건은 생략했다(악성·의심 판정부터 실었다)."
    assert said in report.render_markdown(body) and said in report.render_html(body)
    with zipfile.ZipFile(__import__("io").BytesIO(docx.report(body, {"seq": 1, "approval_uid": "apr_x",
                                                                       "sha256": "ab" * 32}))) as z:
        assert "50건은 생략했다" in z.read("word/document.xml").decode("utf-8")


def test_a_ti_table_with_every_answer_has_no_word_of_a_cut(case, evidence, monkeypatch):
    monkeypatch.setattr(ti_rows, "results", lambda analysis: _answers(100))
    body = _built(case)
    assert "ti_enrichment_total" not in body and docx.ti_cut(body) is None
    assert "생략했다" not in report.render_markdown(body)


# --- 10: the cover of a KISA notification ---------------------------------------------------------------------------

OLD_COVER = {"case_id": "case-0001", "case_folder": "c", "analysis_utc": "2026-12-01 00:00:00 UTC",
             "original_streams": 2}


def test_the_template_names_what_a_kisa_notification_asks():
    template = report.template("kisa")
    keys = {field["key"] for field in template["cover_fields"]}
    assert {"organization", "reporter", "contact", "recognized_at", "incident_type", "affected_systems",
            "custody"} <= keys
    cover = next(s for s in template["sections"] if s["id"] == "cover")
    for label in ("기관명", "신고자", "연락처", "사고 인지 일시", "사고 유형", "영향 시스템 수", "증거 인수·인계 이력"):
        assert label in cover["placeholder"]


def test_a_cover_nobody_wrote_has_a_row_for_each_field_of_the_notification(case, evidence):
    body = _built(case)
    cover = body["cover"]
    assert cover["form"] == 3 and cover["affected_systems"] == 0      # form 3 since patch 9-3
    assert cover["custody"] == [{"what": "evidence_root", "label": "kape", "at": cover["custody"][0]["at"],
                                 "approval_uid": "apr_1"}]
    rows = dict(docx.cover_rows(body))
    for label in ("기관명", "신고자", "연락처", "사고 인지 일시", "사고 유형"):
        assert rows[label] == docx.TO_CONFIRM
    assert rows["영향 시스템 수"].startswith("0대")
    # patch 9-3: the tool registered the root; nobody recorded a taking over, and the cover says so
    said = rows["증거 인수·인계 이력"]
    assert "도구 등록" in said and "kape" in said and docx.CUSTODY_UNRECORDED in said


def test_a_cover_of_a_body_sealed_before_reads_as_it_did():
    assert docx.cover_rows({"cover": OLD_COVER}, {"seq": 4}) == [
        ("사건", "case-0001 (사건 폴더 c)"), ("분석 시각(UTC, 마지막 적재·승인)", "2026-12-01 00:00:00 UTC"),
        ("적재한 원본 스트림", "2개"), ("봉인 번호", "4"), ("기관(회사) 및 담당자", docx.TO_CONFIRM),
        ("신고자 및 연락처", docx.TO_CONFIRM), ("신고 시각", docx.TO_CONFIRM)]


# --- 11: the screens the shell registers ----------------------------------------------------------------------------

def test_the_screens_are_held_against_what_the_shell_registers():
    shell = (ROOT / "casestrata/core/static/js/main.js").read_text(encoding="utf-8")
    files = {p.stem for p in (ROOT / "casestrata/core/static/js/screens").glob("*.js")}
    assert docs_match.screen_problems(shell, files) == []
    dropped = re.sub(r"\n  search: \{[^\n]*\},", "", shell)                       # a screen file nobody registers
    assert docs_match.screen_problems(dropped, files) != []
    moved_nowhere = shell.replace('mission: ["tools"', 'mission: ["nowhere"')
    assert docs_match.screen_problems(moved_nowhere, files) != []
    assert docs_match.screen_problems(shell, files | {"ghost"}) != []


# --- patch 9-2: "아니다" says a word did not happen too ------------------------------------------------------

@pytest.mark.parametrize("line", ["로그온에 성공한 것이 아니다", "성공이 아니라 시도만 있었다", "성공은 아님",
                                  "성공한 게 아니었다"])
def test_a_success_said_with_anida_not_to_have_happened_is_no_mismatch_beside_a_failure(logons, line):
    assert _checks(logons, f"kim {line}({_cites(logons)['failure']}).") == []


@pytest.mark.parametrize("line", ["차단된 것이 아니다", "실패가 아니었다", "거부가 아니라 허용됐다"])
def test_a_failure_said_with_anida_not_to_have_happened_is_no_mismatch_beside_a_success(logons, line):
    assert _checks(logons, f"kim {line}({_cites(logons)['success']}).") == []


@pytest.mark.parametrize("line", ["성공이 아닌 실패였다", "실패가 아닌 차단이었다"])
def test_the_word_after_anin_is_still_read(logons, line):
    assert _checks(logons, f"kim {line}({_cites(logons)['success']}).")
