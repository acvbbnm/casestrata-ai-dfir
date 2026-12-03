"""Patch 4, part 2-3: the impact list, the report and its seal, the judgments of a page, the digest of a check
and the gaps of a unit do not work in proportion to what the case holds.

A real case had ten thousand candidates and hundreds of thousands of streams nobody could read. What a screen
asks for at every look read every one of them: a statement for each candidate, the whole locked section for
its counts, the whole report for the hash a seal names, and all of it inside the write lock of the seal."""
from __future__ import annotations

import json
import sqlite3
import urllib.request
import zlib
from contextlib import closing

import pytest

from casestrata.core import board, connect, coverage, decide, digest, expect, impact, reasoning, report, seal, viewer
from casestrata.core import policy as policy_mod
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query
from query_case import SECOND, T0, Case, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
HOSTS = ("ws01", "srv02", "dc03")
KINDS = ("detection", "timestomp", "ran_unlogged")


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def analysis_of(case):
    return closing(connect.open_analysis(case.dir, "viewer"))


def key_of(case):
    with analysis_of(case) as an, connect.immediate(an):
        return seal.create_key(an, "correct horse battery", params=FAST)


def traced(conn, work):
    """What ``work`` gave, and the statements ``conn`` ran for it."""
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    try:
        return work(), seen
    finally:
        conn.set_trace_callback(None)


def events(case, count: int, *, start: int = 0) -> list[str]:
    """``count`` events over three machines, each with an address; their citations in order."""
    case.stream([rec(f"e{start + n}", at=T0 + (start + n) * SECOND, host=HOSTS[n % 3],
                     columns={"event_code": "4624", "outcome": "success", "actor_account": f"user{n % 7}",
                              "src_ip": f"203.0.113.{n % 200 + 1}"}) for n in range(count)])
    with reader(case) as ev:
        rows = ev.execute("SELECT event_uid FROM events ORDER BY event_id DESC LIMIT ?", (count,)).fetchall()
    return ["ev:" + bytes(uid).hex() for (uid,) in rows][::-1]


def candidates(case, targets: list[str], *, start: int = 0) -> list[str]:
    uids = [f"cand_{start + n:05d}" for n in range(len(targets))]
    with connect.immediate(case.conn):
        case.conn.executemany(
            "INSERT INTO candidates (candidate_uid, kind, target, why, score, first_seen_gen, computed_gen) "
            "VALUES (?, ?, ?, '{}', 0.5, 1, 1)",
            [(uid, KINDS[(start + n) % 3], target) for n, (uid, target) in enumerate(zip(uids, targets))])
    return uids


def handled(case, key, uid: str) -> None:
    with analysis_of(case) as an, reader(case) as ev:
        view = digest.review(ev, an, "candidate", uid, "unrelated")["view_digest"]
        decide.approve(ev, an, key, target_kind="candidate", target_id=uid, decision="unrelated", view_digest=view,
                       note="정상 작업")


# --- the impact list ------------------------------------------------------------------------------

def test_the_impact_list_reads_the_evidence_of_its_candidates_in_batches(case):
    """N+1 gate: four hundred candidates take the statements forty take."""
    candidates(case, events(case, 40))
    with analysis_of(case) as an, reader(case) as ev:
        few, first = traced(ev, lambda: impact.build(ev, an))
    candidates(case, events(case, 360, start=40), start=40)
    with analysis_of(case) as an, reader(case) as ev:
        many, later = traced(ev, lambda: impact.build(ev, an))
    assert len(later) <= len(first) + 2, (len(first), len(later))
    hosts = {i["value"]: i for i in many["items"] if i["kind"] == "host"}
    assert set(hosts) == set(HOSTS) and all(len(i["cites"]) > 100 for i in hosts.values())
    assert {i["grade"] for i in many["items"]} == {"suspected"}
    assert len([i for i in few["items"] if i["kind"] == "ip"]) == 40
    assert not any("detections" in s for s in later)      # which rules fired is not part of the list


def test_the_impact_list_in_batches_is_the_one_made_a_citation_at_a_time(case):
    cites = events(case, 30)
    candidates(case, cites + ["ev:" + "0" * 32, "not a citation"])
    with analysis_of(case) as an, reader(case) as ev:
        board.pin(an, ev, cites[3], "핀", origin="ai")
        found = impact.build(ev, an)
        one = store_query.get_event(ev, cites[3])
    of_ip = next(i for i in found["items"] if i["kind"] == "ip" and i["value"] == one["src_ip"])
    assert cites[3] in of_ip["cites"] and of_ip["roles"] == ["src_ip"]
    assert of_ip["first_us"] == of_ip["last_us"] == one["ts_us"] and of_ip["derived_only"] is False
    assert any(s.startswith("pin:") for s in of_ip["sources"]) and any(s.startswith("candidate:") for s in of_ip["sources"])


def test_the_impact_list_is_handed_out_a_page_at_a_time(case):
    candidates(case, events(case, 290))          # 7 accounts, 3 machines, 200 addresses
    with analysis_of(case) as an, reader(case) as ev:
        whole = impact.build(ev, an)["items"]
        page = impact.listing(ev, an, limit=10, offset=5)
    assert [(i["kind"], i["value"]) for i in page["items"]] == [(i["kind"], i["value"]) for i in whole[5:15]]
    assert page["total"] == len(whole) and page["has_more"] is True
    assert page["limit"] == 10 and page["offset"] == 5 and page["header"]["sealed"] is False
    assert sum(n for _, _, n in page["counts"]) == len(whole)
    # of an item cited a hundred times the first twenty citations, and how many there are
    with analysis_of(case) as an, reader(case) as ev:
        first = impact.listing(ev, an, limit=impact.LIMIT_MAX)["items"]
    host = next(i for i in first if i["kind"] == "host" and i["value"] == "ws01")
    assert len(host["cites"]) == len(host["sources"]) == impact.REFS_LISTED
    assert host["cites_total"] == host["sources_total"] == 97
    app = viewer.App(case.dir)
    status, body = app.answer("GET", "/api/scope/impact", "")
    assert status == 200 and len(body["items"]) == impact.LIMIT_DEFAULT < body["total"] == len(whole)
    status, body = app.answer("GET", "/api/scope/impact", "limit=7&offset=" + str(len(whole) - 3))
    assert status == 200 and len(body["items"]) == 3 and body["has_more"] is False
    assert app.answer("GET", "/api/scope/impact", "limit=0")[0] == 400


# --- the citations of a report's text ---------------------------------------------------------------

def test_the_citations_of_a_text_are_looked_up_in_batches(case):
    """N+1 gate: three hundred keys cited take the statements thirty take."""
    cites = events(case, 300)

    def text(keys):
        return "\n".join(f"{HOSTS[n % 3]}에서 로그온 {key}" for n, key in enumerate(keys))

    with reader(case) as ev:
        few, first = traced(ev, lambda: report.check_citations(ev, [{"id": "4_detail", "body": text(cites[:30])}]))
        many, later = traced(ev, lambda: report.check_citations(ev, [{"id": "4_detail", "body": text(cites)}]))
    assert few == [] and many == []
    assert len(later) <= len(first) + 2, (len(first), len(later))


def test_a_batch_of_citations_still_finds_the_one_that_is_not_there_and_the_wrong_machine(case):
    cites = events(case, 6)                      # hosts ws01, srv02, dc03, ws01, ...
    gone = "ev:" + "ab" * 16
    body = f"srv02에서 로그온 {cites[0]}\n없는 것 {gone}\ndc03 로그온 {cites[2]} 그리고 {cites[2]}"
    with reader(case) as ev:
        found = report.check_citations(ev, [{"id": "4_detail", "body": body}])
    assert [(c["line"], c["code"]) for c in found] == [(1, "host_mismatch"), (2, "cite_not_found")]
    assert found[0]["cites"] == [cites[0]] and found[0]["evidence"] == ["ws01"] and found[1]["cite"] == gone


# --- the locked section, counted ---------------------------------------------------------------------

def unread(case, count: int) -> None:
    """Streams nobody could read, of three kinds of reason."""
    made = [case.pending(f"blob{n}.bin") for n in range(count)]
    reasons = ("no_parser: 형식을 모른다", "too_large", None)
    with connect.immediate(case.conn):
        for n, stream_id in enumerate(made):
            case.conn.execute("UPDATE streams SET state = ?, state_reason = ? WHERE stream_id = ?",
                              ("unsupported" if n % 4 else "blocked", reasons[n % 3], stream_id))


def test_the_locked_section_is_counted_without_reading_every_candidate_and_stream(case, monkeypatch):
    uids = candidates(case, events(case, 75))
    unread(case, 50)
    key = key_of(case)
    handled(case, key, uids[0])
    handled(case, key, uids[40])
    with analysis_of(case) as an, reader(case) as ev:
        whole = report.locked_brief(report.locked_section(ev, an))
        monkeypatch.setattr(store_query, "candidates_of", lambda *a, **k: pytest.fail("every candidate was read"))
        monkeypatch.setattr(store_query, "incomplete_streams", lambda *a, **k: pytest.fail("every stream was read"))
        counted = report.locked_summary(ev, an)
    assert counted == whole
    assert counted["totals"]["unhandled_candidates"] == 73 and counted["totals"]["incomplete_sources"] == 50
    assert len(counted["unhandled_candidates"]) == len(counted["incomplete_sources"]) == 20
    status, body = viewer.App(case.dir).answer("GET", "/api/report", "")
    assert status == 200 and body["locked"] == json.loads(json.dumps(whole))


def test_a_short_locked_section_is_listed_whole_and_in_its_order(case):
    uids = candidates(case, events(case, 9))
    unread(case, 5)
    with analysis_of(case) as an, reader(case) as ev:
        assert report.locked_summary(ev, an) == report.locked_brief(report.locked_section(ev, an))
        assert [c["candidate"] for c in report.locked_summary(ev, an)["unhandled_candidates"]] == uids


# --- the seal screen and the seal ---------------------------------------------------------------------

def test_the_seal_screen_gets_counts_and_not_the_whole_body(case):
    candidates(case, events(case, 600))
    key = key_of(case)
    status, seen = viewer.App(case.dir).answer("GET", "/api/report/preview", "")
    assert status == 200 and "body" not in seen
    assert len(json.dumps(seen)) < 60_000
    assert seen["locked"]["totals"]["unhandled_candidates"] == 600 and len(seen["locked"]["unhandled_candidates"]) == 20
    assert seen["impact"]["total"] == 210 and len(seen["impact"]["items"]) == 20      # 7 accounts, 3 machines, 200 addresses
    assert "1_overview" in {s["id"] for s in seen["sections"]} and all(s["chars"] == 0 for s in seen["sections"])
    assert seen["stale"] == [] and seen["citation_checks"] == [] and set(seen["chain_head"]) == {"seq", "mac"}
    with analysis_of(case) as an, reader(case) as ev:
        approval, sha = decide.seal_report(ev, an, key, seen["view_digest"])
        assert sha == seen["snapshot_sha256"]
        body = report.snapshot(an, sha)
    assert len(body["locked"]["unhandled_candidates"]) == 600      # what is sealed is the whole, as it was


def test_the_report_is_built_before_the_write_lock_of_the_seal_is_taken(case, monkeypatch):
    candidates(case, events(case, 12))
    key = key_of(case)
    held: list[str] = []
    real = report.build

    def watched(*args, **kwargs):
        other = sqlite3.connect(str(case.dir / "analysis.sqlite"), timeout=0, isolation_level=None)
        try:
            other.execute("BEGIN IMMEDIATE")
            other.execute("ROLLBACK")
            held.append("free")
        except sqlite3.OperationalError:
            held.append("locked")
        finally:
            other.close()
        return real(*args, **kwargs)

    with analysis_of(case) as an, reader(case) as ev:
        view = decide.report_review(ev, an)["view_digest"]
        monkeypatch.setattr(report, "build", watched)
        approval, sha = decide.seal_report(ev, an, key, view)
        assert held and set(held) == {"free"}
        assert report.snapshot(an, sha)["generation"] == store_query.generation(ev)
        assert digest.state_of(ev, an, "report", "kisa")["stale"] is False


def test_what_changes_while_the_report_is_built_is_not_sealed_as_it_was(case, monkeypatch):
    candidates(case, events(case, 12))
    key = key_of(case)
    real = report.build
    calls: list[int] = []

    def changing(*args, **kwargs):
        made = real(*args, **kwargs)
        if not calls:                       # another screen saves a section while this one seals
            with analysis_of(case) as other:
                report.save_section(other, "kisa", "1_overview", "그 사이에 고친 본문", origin="human", author="human")
        calls.append(1)
        return made

    with analysis_of(case) as an, reader(case) as ev:
        view = decide.report_review(ev, an)["view_digest"]
        monkeypatch.setattr(report, "build", changing)
        with pytest.raises(CaseStrataError) as refused:
            decide.seal_report(ev, an, key, view)
        assert refused.value.code == "E_DIGEST_MISMATCH" and len(calls) >= 2
        assert an.execute("SELECT count(*) FROM report_snapshots").fetchone()[0] == 0
        monkeypatch.setattr(report, "build", real)
        approval, sha = decide.seal_report(ev, an, key, decide.report_review(ev, an)["view_digest"])
        sealed = {s["id"]: s["body"] for s in report.snapshot(an, sha)["sections"]}
        assert sealed["1_overview"] == "그 사이에 고친 본문"


def test_a_snapshot_is_checked_by_the_bytes_that_were_stored(case, monkeypatch):
    candidates(case, events(case, 5))
    key = key_of(case)
    with analysis_of(case) as an, reader(case) as ev:
        approval, sha = decide.seal_report(ev, an, key, decide.report_review(ev, an)["view_digest"])
        body = report.snapshot(an, sha)
        # stored before the bytes were the canonical ones: the body is made canonical again and held to its hash
        old = {**body, "renderer": "casestrata-report/0"}
        old_sha = seal.digest_of(old)
        with connect.immediate(an):
            an.execute("INSERT INTO report_snapshots (template_id, sha256, codec, body, renderer_version, generation, "
                       "created_at) VALUES ('kisa', ?, 1, ?, 'casestrata-report/0', 1, 'then')",
                       (old_sha, zlib.compress(json.dumps(old, indent=1).encode())))
            an.execute("INSERT INTO report_snapshots (template_id, sha256, codec, body, renderer_version, generation, "
                       "created_at) VALUES ('kisa', ?, 1, ?, 'casestrata-report/0', 1, 'then')",
                       (b"\x07" * 32, zlib.compress(json.dumps(old, indent=1).encode())))
        assert report.snapshot(an, old_sha.hex()) == old
        with pytest.raises(CaseStrataError) as wrong:
            report.snapshot(an, (b"\x07" * 32).hex())
        assert wrong.value.code == "E_SEAL_CHAIN"
        monkeypatch.setattr(seal, "digest_of", lambda value: pytest.fail("the body was made canonical again"))
        assert report.snapshot(an, sha) == body


# --- the ledger, sent as it is made --------------------------------------------------------------------

def test_the_ledger_is_sent_in_pieces(case):
    candidates(case, events(case, 400))
    unread(case, 30)
    app = viewer.App(case.dir)
    status, found = app.answer("GET", "/api/report/ledger.csv", "")
    assert status == 200 and isinstance(found, viewer.Streamed)
    pieces = list(found.chunks())
    whole = b"".join(pieces)
    assert len(pieces) == 2 and found.data == whole          # the head, then the rows (fewer than LEDGER_ROWS)
    lines = whole.decode("utf-8-sig").splitlines()
    assert lines[0].startswith("# generation,") and lines[1].split(",")[0] == "part" and len(lines) == 2 + 430
    server = viewer.serve(case.dir)
    try:
        port = server.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/report/ledger.csv", timeout=30) as answer:
            assert answer.headers.get("Transfer-Encoding") == "chunked"
            assert "attachment" in answer.headers.get("Content-Disposition", "")
            assert answer.read() == whole
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview", timeout=30) as answer:
            assert json.loads(answer.read())["generation"] >= 1          # the connection's next answer is whole
    finally:
        server.shutdown()


# --- the judgments of a page -----------------------------------------------------------------------------

def test_the_judgments_of_a_page_of_candidates_are_read_together(case):
    """N+1 gate: a page of two hundred takes the statements a page of fifty takes."""
    uids = candidates(case, events(case, 200))
    key = key_of(case)
    handled(case, key, uids[3])
    app = viewer.App(case.dir)
    with analysis_of(case) as an, reader(case) as ev:
        few, first = traced(an, lambda: app.candidates(ev, an, viewer.Query("limit=50")))
        many, later = traced(an, lambda: app.candidates(ev, an, viewer.Query("limit=200")))
    assert len(few["items"]) == 50 and len(many["items"]) == 200
    assert len(later) <= len(first) + 1, (len(first), len(later))
    judged = {i["candidate_uid"]: i["judgment"] for i in many["items"]}
    assert judged[uids[3]]["decision"] == "unrelated" and judged[uids[3]]["stale"] is False
    assert all(j is None for uid, j in judged.items() if uid != uids[3])


def test_the_judgments_of_the_board_are_read_together(case):
    cites = events(case, 60)
    key = key_of(case)
    app = viewer.App(case.dir)
    with analysis_of(case) as an, reader(case) as ev:
        pins = [board.pin(an, ev, cite, f"핀 {n}", origin="human") for n, cite in enumerate(cites[:5])]
        view = digest.review(ev, an, "pin", pins[1], "adopt")["view_digest"]
        decide.approve(ev, an, key, target_kind="pin", target_id=pins[1], decision="adopt", view_digest=view)
        few, first = traced(an, lambda: app.board(ev, an, viewer.Query("")))
        pins += [board.pin(an, ev, cite, f"핀 {n}", origin="human") for n, cite in enumerate(cites[5:], 5)]
        many, later = traced(an, lambda: app.board(ev, an, viewer.Query("")))
        states = digest.states_of(ev, an, [("pin", uid) for uid in pins])
    assert len(many["pins"]) == 60 and len(later) <= len(first) + 1, (len(first), len(later))
    by_uid = {p["pin_uid"]: p["judgment"] for p in many["pins"]}
    assert by_uid[pins[1]]["decision"] == "adopt" and by_uid[pins[1]]["stale"] is False
    assert all(j is None for uid, j in by_uid.items() if uid != pins[1])
    assert states[("pin", pins[1])]["decision"] == "adopt" and states[("pin", pins[7])] is None


def test_a_judgment_taken_back_is_none_in_a_batch_as_it_is_alone(case):
    uids = candidates(case, events(case, 4))
    key = key_of(case)
    handled(case, key, uids[1])
    with analysis_of(case) as an, reader(case) as ev:
        was = digest.state_of(ev, an, "candidate", uids[1])
        view = digest.review(ev, an, "candidate", uids[1], "revoke", proposal={"revokes": was["approval_uid"]})
        decide.approve(ev, an, key, target_kind="candidate", target_id=uids[1], decision="revoke",
                       view_digest=view["view_digest"], note="다시 본다", proposal={"revokes": was["approval_uid"]})
        states = digest.states_of(ev, an, [("candidate", uid) for uid in uids])
        assert states == {("candidate", uid): digest.state_of(ev, an, "candidate", uid) for uid in uids}
        assert states[("candidate", uids[1])] is None


# --- the digest of a check: the gaps of its units, summed ------------------------------------------------------

def checked(case, an, ev, host: str = "ws01") -> str:
    hyp = reasoning.open_hypothesis(an, "로그온", "로그온이 있었다")
    exp = reasoning.add_expectation(an, hyp, "4624", "expect_present", template_id="win_logon_success",
                                    params={"host": host, "from_us": T0 - 3600 * SECOND, "to_us": T0 + 3600 * SECOND})
    expect.check_expected(ev, an, exp)
    return exp


def gaps(case, count: int, *, start: int = 0) -> None:
    unit = case.conn.execute("SELECT min(u.unit_id) FROM log_units u JOIN hosts h ON h.host_id = u.host_id "
                             "WHERE h.name = 'ws01'").fetchone()[0]
    with connect.immediate(case.conn):
        case.conn.executemany("INSERT INTO unit_gaps (unit_id, start_us, end_us, kind) VALUES (?, ?, ?, 'record_id_jump')",
                              [(unit, T0 + (start + n) * SECOND, T0 + (start + n) * SECOND + 500) for n in range(count)])


def test_the_digest_of_a_check_sums_the_gaps_of_its_units(case):
    events(case, 30)
    gaps(case, 3000)
    with analysis_of(case) as an, reader(case) as ev:
        exp = checked(case, an, ev)
        body, seen = traced(ev, lambda: digest.digest_input(ev, an, "expectation", exp, "accept"))
        before = digest.view_digest(body)
    assert body["judged"] and len(json.dumps(body["judged"])) < 2000
    assert all("gaps" not in unit for unit in body["judged"])
    assert not any("FROM unit_gaps WHERE unit_id" in s and "GROUP BY" not in s for s in seen)
    gaps(case, 1, start=5000)                       # one gap more in that log: the judgment rests on another log now
    with analysis_of(case) as an, reader(case) as ev:
        assert digest.view_digest(digest.digest_input(ev, an, "expectation", exp, "accept")) != before


def test_an_approval_sealed_with_every_gap_listed_stands_as_it_was(case):
    events(case, 30)
    gaps(case, 40)
    key = key_of(case)
    policy = policy_mod.builtin()
    with analysis_of(case) as an, reader(case) as ev:
        exp = checked(case, an, ev)
        listed = digest.digest_input(ev, an, "expectation", exp, "accept", gap_lists=True)
        assert len(listed["judged"][0]["gaps"]) == 40 and listed["judged"][0]["gaps"][0][0] == "record_id_jump"
        with connect.immediate(an):
            seal.sign(an, key, target_kind="expectation", target_id=exp, decision="accept", digest_input=listed,
                      policy_hash=policy.policy_hash)
        assert digest.state_of(ev, an, "expectation", exp)["stale"] is False
    gaps(case, 1, start=5000)
    with analysis_of(case) as an, reader(case) as ev:
        assert digest.state_of(ev, an, "expectation", exp)["stale"] is True
        view = digest.review(ev, an, "expectation", exp, "accept")["view_digest"]
        decide.approve(ev, an, key, target_kind="expectation", target_id=exp, decision="accept", view_digest=view)
        assert digest.state_of(ev, an, "expectation", exp)["stale"] is False
    gaps(case, 1, start=6000)
    with analysis_of(case) as an, reader(case) as ev:
        assert digest.state_of(ev, an, "expectation", exp)["stale"] is True


# --- the gaps of a unit -----------------------------------------------------------------------------------

def test_a_stop_of_the_log_service_is_a_restart_by_its_unit_as_the_measure_says(case):
    case.stream([rec("stop", at=T0, columns={"event_code": "1100"}),
                 rec("start", at=T0 + 20 * SECOND, columns={"event_code": "4608"})])
    unit = case.conn.execute("SELECT max(unit_id) FROM log_units").fetchone()[0]
    with connect.immediate(case.conn):       # the stop as a gap that names no event (an import of another tool's)
        case.conn.execute("INSERT INTO unit_gaps (unit_id, start_us, end_us, kind, detail) VALUES (?, ?, NULL, "
                          "'logging_stopped', ?)", (unit, T0, json.dumps({"event_code": "1100"})))
    with reader(case) as ev:
        found, seen = traced(ev, lambda: coverage.gaps(ev))
        measured = coverage.measure(ev)
    unnamed = [g for g in found if g.kind == "logging_stopped" and g.evidence is None]
    assert len(unnamed) == 1 and unnamed[0].detail.get("restart", "").startswith("ev:")
    reasons = {r for u in measured.units for r in u.reasons}
    assert "gap:logging_stopped:restart" in reasons and "gap:logging_stopped" not in reasons
    assert not any("JOIN events m" in s for s in seen)


def test_the_gaps_of_the_screen_are_read_in_one_state_of_the_evidence(case):
    events(case, 30)
    gaps(case, 50)
    app = viewer.App(case.dir)
    with analysis_of(case) as an, reader(case) as ev:
        found, seen = traced(ev, lambda: app.routes[("GET", "/api/coverage/gaps")](ev, an, viewer.Query("")))
    assert found["recorded"] == 50 and len(found["gaps"]) == coverage.STRETCHES
    assert sum(1 for s in seen if s.startswith("BEGIN")) == 1


# --- what to check again ---------------------------------------------------------------------------------

def test_what_to_check_again_is_found_with_one_measure_of_the_case(case):
    """N+1 gate: forty expectations take the statements of the evidence that five take."""
    events(case, 30)
    with analysis_of(case) as an, reader(case) as ev:
        few = [checked(case, an, ev, HOSTS[n % 3]) for n in range(5)]
    events(case, 3, start=100)                  # the generation moves: every result is of an earlier one
    with analysis_of(case) as an, reader(case) as ev:
        found, first = traced(ev, lambda: expect.recheck_candidates(ev, an))
        assert {r.expectation_uid for r in found.items} == set(few)
        many = few + [checked(case, an, ev, HOSTS[n % 3]) for n in range(35)]
    events(case, 3, start=200)
    with analysis_of(case) as an, reader(case) as ev:
        found, later = traced(ev, lambda: expect.recheck_candidates(ev, an))
    assert {r.expectation_uid for r in found.items} == set(many)
    assert len(later) <= len(first) + 1, (len(first), len(later))
