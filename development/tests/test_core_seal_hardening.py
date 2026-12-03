"""Regression tests for the seal, export and judgment defects closed in the 2026-12 hardening (Phase 1-1)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import zipfile
from contextlib import closing

import pytest

from casestrata.core import board, case_export, connect, decide, digest, expect, reasoning, seal
from casestrata.core import map as map_mod
from casestrata.core.accessor import roots
from casestrata.core.ingest import coverage
from casestrata.core.store import casedir
from casestrata.core.store import query as store_query
from query_case import T0, Case, approve_roots, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("1", at=T0, columns={"event_code": "4624", "outcome": "success", "target_account": "kim"})])
    yield made
    made.close()


def viewer_an(case):
    return closing(connect.open_analysis(case.dir, "viewer"))


def key_of(case):
    with viewer_an(case) as an, connect.immediate(an):
        return seal.create_key(an, PASS, params=FAST)


def judge(case, key, kind, uid, decision, **kw):
    with viewer_an(case) as an, reader(case) as ev:
        seen = digest.review(ev, an, kind, uid, decision, proposal=kw.get("proposal"))["view_digest"]
        return decide.approve(ev, an, key, target_kind=kind, target_id=uid, decision=decision, view_digest=seen, **kw)


def ring(case):
    with viewer_an(case) as an:
        return seal.keyring(an, PASS)


def mappings(case, key, count, start=0):
    made = []
    for n in range(start, start + count):
        target, proposal = decide.mapping_proposal(f"user{n}", f"user{n}@corp.example")
        made.append(judge(case, key, "reinterpretation", target, "authorize", proposal=proposal, note="같은 사람"))
    return made


def repack(src, dst, change):
    """A copy of a package whose databases ``change(folder)`` altered, with a manifest that names
    their new hashes: what someone who can edit the ZIP would hand over."""
    work = dst.parent / (dst.stem + "-work")
    work.mkdir()
    with zipfile.ZipFile(src) as package:
        package.extractall(work)
    manifest = json.loads((work / "manifest.json").read_text(encoding="utf-8"))
    change(work)
    for name in manifest["files"]:
        data = (work / name).read_bytes()
        manifest["files"][name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    with zipfile.ZipFile(dst, "w") as out:
        for name in manifest["files"]:
            out.write(work / name, name)
        out.writestr("manifest.json", json.dumps(manifest))
    return manifest


def exported(case, tmp_path):
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    package = out / "case.zip"
    return package, case_export.export(case.dir, package)


# --- the package ------------------------------------------------------------------------------------

def test_a_package_with_an_approval_taken_out_of_the_middle_does_not_verify(case, tmp_path):
    key = key_of(case)
    approve_roots(case, key)       # a case as a person made it: its root is in the chain (row 1)
    mappings(case, key, 3)
    package, manifest = exported(case, tmp_path)
    head = manifest["chain_head"]["mac"]
    assert case_export.verify(package, expected_head=head)["intact"]

    def cut(folder):
        with closing(sqlite3.connect(folder / "analysis.sqlite")) as db:
            db.execute("DROP TRIGGER approvals_no_delete")
            db.execute("DELETE FROM approvals WHERE seq = 2")
            db.commit()

    changed = package.with_name("cut.zip")
    repack(package, changed, cut)
    found = case_export.verify(changed, expected_head=head)   # the head is still the last row's
    assert found["intact"] is False
    assert any("승인 체인" in problem for problem in found["problems"])


def test_a_chain_put_back_together_after_a_cut_shows_with_the_passphrase(case, tmp_path):
    key = key_of(case)
    approve_roots(case, key)       # row 1; the three that follow are rows 2 to 4
    mappings(case, key, 3)
    package, manifest = exported(case, tmp_path)
    head = manifest["chain_head"]["mac"]

    def relink(folder):
        with closing(sqlite3.connect(folder / "analysis.sqlite")) as db:
            db.execute("DROP TRIGGER approvals_no_delete")
            db.execute("DROP TRIGGER approvals_no_update")
            before = db.execute("SELECT mac FROM approvals WHERE seq = 2").fetchone()[0]
            db.execute("DELETE FROM approvals WHERE seq = 3")
            db.execute("UPDATE approvals SET seq = 3, prev_mac = ? WHERE seq = 4", (before,))
            db.commit()

    changed = package.with_name("relinked.zip")
    repack(package, changed, relink)
    without = case_export.verify(changed, expected_head=head)
    assert without["chain"]["checked"] == "structure"     # without the key the rows only hang together
    found = case_export.verify(changed, expected_head=head, passphrase=PASS)
    assert found["chain"]["checked"] == "mac" and found["intact"] is False
    whole = case_export.verify(package, expected_head=head, passphrase=PASS)
    assert whole["intact"] and whole["chain"] == {"checked": "mac", "rows": 4, "forged": 0, "unverifiable": 0,
                                                  "unapproved": 0}


def test_a_package_whose_database_is_damaged_does_not_verify(case, tmp_path):
    key_of(case)
    package, _manifest = exported(case, tmp_path)

    def damage(folder):
        path = folder / "control.sqlite"
        data = bytearray(path.read_bytes())
        page = int.from_bytes(data[16:18], "big") or 65536
        assert len(data) >= 2 * page
        data[page:2 * page] = b"\xff" * page     # the second page: a table's root
        path.write_bytes(data)

    changed = package.with_name("damaged.zip")
    repack(package, changed, damage)
    found = case_export.verify(changed)
    assert found["intact"] is False
    assert any("control.sqlite" in problem for problem in found["problems"])


def test_the_manifest_describes_what_is_in_the_package_when_a_judgment_lands_meanwhile(case, tmp_path, monkeypatch):
    key = key_of(case)
    approve_roots(case, key)
    mappings(case, key, 1)
    real, late = connect.backup, []

    def backup(conn, dest):
        if not late:   # between the first look at the case and the copy of its databases
            late.append(mappings(case, key, 1, start=10))
        real(conn, dest)

    monkeypatch.setattr(connect, "backup", backup)
    package, manifest = exported(case, tmp_path)
    found = case_export.verify(package)
    assert found["intact"], found["problems"]
    assert manifest["chain_head"]["seq"] == 3 and manifest["chain_head"] == found["chain_head"]


# --- verify-seals -----------------------------------------------------------------------------------

def approved_root(case, key, tmp_path, label, **kw):
    folder = tmp_path / label
    folder.mkdir()
    proposal = decide.root_proposal(str(folder), label, **kw)
    approval = judge(case, key, "evidence_root", label, "authorize", proposal=proposal)
    with closing(connect.open_evidence(case.dir, "engine")) as ev:
        root = roots.register_root(ev, case.dir, folder, label, source_class=proposal["source_class"],
                                   approval_uid=approval.approval_uid)
    return root, approval


def test_seals_are_not_intact_while_a_root_has_no_approval(case):
    key_of(case)
    with reader(case) as ev, viewer_an(case) as an:
        found = digest.verify_seals(ev, an, ring(case))
    assert [u["label"] for u in found["unapproved"]] == ["kape"]   # the fixture's root names no approval
    assert found["intact"] is False


class Bare:
    """A case with no root yet (the fixture's root names an approval nobody signed)."""

    def __init__(self, base):
        self.dir = base / "bare"
        casedir.create(self.dir, "case-0002")


def test_seals_are_intact_when_every_root_and_declaration_is_what_a_person_approved(tmp_path):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    manifest = {"product": "siem 9", "filter_kind": "filtered", "hosts": ["ws01"]}
    root, approval = approved_root(case, key, tmp_path, "siem", query_export=True, manifest=manifest)
    with closing(connect.open_evidence(case.dir, "engine")) as ev:
        coverage.declare(ev, root.root_id, approval_uid=approval.approval_uid, **manifest)
    with reader(case) as ev, viewer_an(case) as an:
        found = digest.verify_seals(ev, an, ring(case))
    assert found["unapproved"] == [] and found["intact"] is True


def test_a_declaration_counts_only_when_it_is_the_one_the_approval_names(tmp_path):
    case = Bare(tmp_path)
    key = key_of(case)
    plain, approval = approved_root(case, key, tmp_path, "plain")
    with closing(connect.open_evidence(case.dir, "engine")) as ev:   # nobody approved a declaration with this root
        coverage.declare(ev, plain.root_id, approval_uid=approval.approval_uid, product="siem", filter_kind="none",
                         hosts=["*"], window_from_us=T0, window_to_us=T0 + 1)
    manifest = {"product": "siem 9", "filter_kind": "filtered", "hosts": ["ws01"]}
    export, signed = approved_root(case, key, tmp_path, "export", query_export=True, manifest=manifest)
    with closing(connect.open_evidence(case.dir, "engine")) as ev:   # the approved one, and one that says more
        coverage.declare(ev, export.root_id, approval_uid=signed.approval_uid, **manifest)
        coverage.declare(ev, export.root_id, approval_uid=signed.approval_uid, product="siem 9", filter_kind="none",
                         hosts=["*"], window_from_us=T0, window_to_us=T0 + 1)
    with reader(case) as ev, viewer_an(case) as an:
        found = digest.verify_seals(ev, an, ring(case))
    assert [(u["kind"], u["label"]) for u in found["unapproved"]] == [("source_manifest", "plain"),
                                                                     ("source_manifest", "export")]
    assert found["intact"] is False


def test_a_root_whose_approval_cannot_be_checked_is_said_apart_from_one_without_approval(tmp_path):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    with viewer_an(case) as an, connect.immediate(an):   # the passphrase was lost: a new key, the old rows stay
        seal.reset_key(an, "another long passphrase", params=FAST)
    with reader(case) as ev, viewer_an(case) as an:
        found = digest.verify_seals(ev, an, seal.keyring(an, "another long passphrase"))
    assert found["unapproved"] == []
    assert [(u["kind"], u["label"]) for u in found["unverifiable"]] == [("evidence_root", "kape2")]
    assert found["intact"] is True   # nothing is shown to be forged; what could not be checked is listed


# --- a revocation -----------------------------------------------------------------------------------

def test_a_revoked_adoption_is_not_replaced_by_an_older_one(case):
    key = key_of(case)
    with viewer_an(case) as an, reader(case) as ev:
        cite = store_query.select_events(ev).rows[0]["cite"]
        pin = board.pin(an, ev, cite, "AI 초안 핀")
    judge(case, key, "pin", pin, "adopt")
    second = judge(case, key, "pin", pin, "adopt")
    judge(case, key, "pin", pin, "revoke", note="잘못 채택", proposal={"revokes": second.approval_uid})
    with viewer_an(case) as an, reader(case) as ev:
        assert an.execute("SELECT adopted_by FROM pins").fetchone()[0] is None
        assert digest.state_of(ev, an, "pin", pin) is None
        assert digest.confirmed(ev, an, "pin", pin) is False
        assert reasoning.human_pins(an) == []
        assert all(point["id"] != cite for point in map_mod.record(ev, an)["points"])


# --- what an approval rests on ----------------------------------------------------------------------

HOUR = 3600 * 1_000_000


def logons(account, start=T0, hours=6, rid=1, **kw):
    return [rec(f"l{rid + i}", at=start + i * HOUR // 2, attrs={"record_id": rid + i},
                columns={"event_code": "4624", "outcome": "success", "target_account": account}, **kw)
            for i in range(hours * 2 + 1)]


def absence(case):
    """A hypothesis whose one expectation is that mallory did not log on, checked: absent."""
    with viewer_an(case) as an, reader(case) as ev:
        hyp = reasoning.open_hypothesis(an, "로그온 없음", "mallory는 로그온하지 않았다")
        exp = reasoning.add_expectation(an, hyp, "mallory의 로그온이 없다", "expect_absent",
                                        template_id="win_logon_success",
                                        params={"host": "ws01", "from_us": T0 + 2 * HOUR, "to_us": T0 + 3 * HOUR,
                                                "account": "mallory"})
        assert expect.check_expected(ev, an, exp).verdict.result == "absent"
    return hyp, exp


def stale(case, kind, uid):
    with viewer_an(case) as an, reader(case) as ev:
        return digest.state_of(ev, an, kind, uid)["stale"]


def test_an_accepted_absence_is_stale_once_its_log_unit_holds_more(tmp_path):
    case = Case(tmp_path)
    try:
        case.stream(logons("alice"))
        key = key_of(case)
        hyp, exp = absence(case)
        judge(case, key, "expectation", exp, "accept")
        judge(case, key, "hypothesis", hyp, "accept")
        assert stale(case, "expectation", exp) is False and stale(case, "hypothesis", hyp) is False
        case.stream(logons("bob", host="ws02"))            # another machine's log: nothing this rests on
        assert stale(case, "expectation", exp) is False and stale(case, "hypothesis", hyp) is False
        case.stream(logons("mallory", start=T0 + 2 * HOUR, hours=1, rid=500))   # more of the log it was judged on
        assert stale(case, "expectation", exp) is True and stale(case, "hypothesis", hyp) is True
    finally:
        case.close()


def test_an_approval_sealed_before_the_judged_units_were_part_of_it_stands_as_it_was(tmp_path):
    case = Case(tmp_path)
    try:
        case.stream(logons("alice"))
        key = key_of(case)
        _hyp, exp = absence(case)
        with viewer_an(case) as an, reader(case) as ev:   # as an earlier version sealed it
            old = digest.digest_input(ev, an, "expectation", exp, "accept", judged_units=False)
            assert "judged" not in old
            with connect.immediate(an):
                seal.sign(an, key, target_kind="expectation", target_id=exp, decision="accept", digest_input=old,
                          policy_hash=b"")
        assert stale(case, "expectation", exp) is False
    finally:
        case.close()


def test_a_sealed_report_is_stale_once_a_judgment_it_rests_on_is(case):
    key = key_of(case)
    with viewer_an(case) as an, reader(case) as ev:
        cite = store_query.select_events(ev).rows[0]["cite"]
        hyp = reasoning.open_hypothesis(an, "로그온", "kim이 로그온했다")
        reasoning.cite(an, ev, "hypothesis", hyp, cite, "supports")
    judge(case, key, "hypothesis", hyp, "accept")
    with viewer_an(case) as an, reader(case) as ev:
        view = decide.report_review(ev, an)["view_digest"]
        decide.seal_report(ev, an, key, view)
        found = digest.verify_seals(ev, an, ring(case))
        assert [r["status"] for r in found["rows"] if r["target_kind"] == "report"] == ["valid"]
    case.stream([rec("2", at=T0 + 1, columns={"event_code": "4634", "outcome": "success", "target_account": "kim"})])
    with viewer_an(case) as an, reader(case) as ev:   # the unit the accepted hypothesis cites holds more now
        assert digest.state_of(ev, an, "hypothesis", hyp)["stale"] is True
        found = digest.verify_seals(ev, an, ring(case))
        assert [r["status"] for r in found["rows"] if r["target_kind"] == "report"] == ["stale"]


# --- what the reviews of this phase found -------------------------------------------------------------

def test_an_accepted_absence_is_stale_once_the_span_or_the_gaps_of_its_log_unit_move(tmp_path):
    """A zone given to the host moves the span and the gaps without adding a stream."""
    case = Case(tmp_path)
    try:
        case.stream(logons("alice"))
        key = key_of(case)
        _hyp, exp = absence(case)
        judge(case, key, "expectation", exp, "accept")
        assert stale(case, "expectation", exp) is False
        with connect.immediate(case.conn):
            case.conn.execute("UPDATE log_units SET last_us = last_us - 1")
        assert stale(case, "expectation", exp) is True
        with connect.immediate(case.conn):
            case.conn.execute("UPDATE log_units SET last_us = last_us + 1")
        assert stale(case, "expectation", exp) is False
        with connect.immediate(case.conn):
            unit = case.conn.execute("SELECT unit_id FROM log_units").fetchone()[0]
            case.conn.execute("INSERT INTO unit_gaps (unit_id, start_us, end_us, kind, detail) VALUES (?, ?, NULL, "
                              "'logging_stopped', '{}')", (unit, T0))
        assert stale(case, "expectation", exp) is True
    finally:
        case.close()


def test_a_note_whose_handling_was_revoked_is_listed_as_not_handled(case):
    import json as json_mod

    from casestrata.core import review_notes
    from casestrata.core.mcp_server import Server

    key = key_of(case)
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "review_note", "arguments": {"kind": "missing_candidate", "body": "빠진 후보"}}})
        uid = json_mod.loads(reply["result"]["content"][0]["text"])["note_uid"]
    target, proposal = review_notes.batch_target([uid])
    judge(case, key, "review_note", target, "apply", proposal=proposal)
    second = judge(case, key, "review_note", target, "dismiss", proposal=proposal)
    judge(case, key, "review_note", target, "revoke", note="다시 본다",
          proposal={**proposal, "revokes": second.approval_uid})
    with viewer_an(case) as an, reader(case) as ev:
        assert digest.state_of(ev, an, "review_note", target) is None
        assert review_notes.listing(an)[0]["handled"] is None      # the apply before it does not come back


def test_a_package_with_a_broken_chain_is_not_said_to_hang_together(case, tmp_path, capsys):
    from casestrata.core import cli

    key = key_of(case)
    approve_roots(case, key)
    mappings(case, key, 3)
    package, _manifest = exported(case, tmp_path)

    def cut(folder):
        with closing(sqlite3.connect(folder / "analysis.sqlite")) as db:
            db.execute("DROP TRIGGER approvals_no_delete")
            db.execute("DELETE FROM approvals WHERE seq = 2")
            db.commit()

    changed = package.with_name("cut.zip")
    repack(package, changed, cut)
    assert cli.main(["verify-export", str(package)]) == 0
    assert "hang together" in capsys.readouterr().err
    assert cli.main(["verify-export", str(changed)]) == 3
    said = capsys.readouterr()
    assert "승인 체인이 끊겼습니다" in said.out and "hang together" not in said.err
