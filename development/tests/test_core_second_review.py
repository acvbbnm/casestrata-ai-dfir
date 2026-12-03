"""Defects an independent review of the hardened tree found (2026-12-01, after the fourth phase): each
is first made to happen here, as the review made it happen, and then closed.

The first is the one that matters most: someone who can write the case's files and does not know the
passphrase could add approvals of their own to the end of the chain, and ``verify-seals`` said the
seals were intact.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import closing

import pytest

from casestrata.core import case_export, connect, decide, digest, seal
from query_case import T0, reader
from test_core_seal_hardening import FAST, PASS, Bare, approved_root, exported, key_of, repack, ring, viewer_an

OTHER = "another long passphrase"


# --- the chain: what cannot be checked, and where it may stand ------------------------------------

def forged_root(case_dir, label: str, key_id: int, *, retired: bool = True, add_key: bool = True) -> str:
    """What someone who can write the files, and does not know the passphrase, can do: put a key of
    their own into ``seal_keys``, an approval "signed" with it at the end of the chain, and an evidence
    root that names that approval. Returns the approval's id."""
    folder = os.path.join(os.path.dirname(os.fspath(case_dir)), label)
    os.makedirs(folder, exist_ok=True)
    uid = f"apr_{hashlib.sha256(label.encode()).hexdigest()[:24]}"
    with closing(sqlite3.connect(os.path.join(case_dir, "analysis.sqlite"))) as db:
        if add_key:
            db.execute("INSERT INTO seal_keys (key_id, kdf, kdf_params, salt, verifier, created_at, retired_at) "
                       "VALUES (?, 'scrypt', '{\"n\": 16384, \"p\": 1, \"r\": 8}', ?, ?, '2026-01-01T00:00:00+00:00', ?)",
                       (key_id, b"\x01" * 16, b"\x02" * 32, "2026-01-02T00:00:00+00:00" if retired else None))
        seq, mac, template = db.execute("SELECT seq, mac, digest_input FROM approvals ORDER BY seq DESC LIMIT 1").fetchone()
        real = next(json.loads(text) for (text,) in db.execute(
            "SELECT digest_input FROM approvals WHERE target_kind = 'evidence_root' ORDER BY seq"))
        body = {**real, "proposal": {"label": label, "path": folder, "source_class": "collection"},
                "target": {**real["target"], "id": label}}
        text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        db.execute("INSERT INTO approvals (seq, approval_uid, key_id, target_kind, target_id, decision, note, digest_version, "
                   "digest_input, sealed_digest, policy_hash, approver, approved_at, prev_mac, mac) VALUES "
                   "(?, ?, ?, 'evidence_root', ?, 'authorize', NULL, 1, ?, ?, ?, 'human', '2026-01-03T00:00:00+00:00', ?, ?)",
                   (seq + 1, uid, key_id, label, text, hashlib.sha256(text.encode()).digest(), b"", bytes(mac), b"\x03" * 32))
        db.commit()
    with closing(sqlite3.connect(os.path.join(case_dir, "evidence.sqlite"))) as db:
        db.execute("INSERT INTO evidence_roots (label, kind, registered_path, approval_uid, registered_at, source_class) "
                   "VALUES (?, 'dir', ?, ?, '2026-01-03T00:00:00Z', 'collection')", (label, folder, uid))
        db.commit()
    return uid


def seals(case, passphrase=PASS):
    with reader(case) as ev, viewer_an(case) as an:
        return digest.verify_seals(ev, an, seal.keyring(an, passphrase))


def status_of(found, uid):
    return next((row["status"], row["reason"]) for row in found["rows"] if row["approval_uid"] == uid)


@pytest.mark.parametrize("key_id, add_key", [(99, True), (99, False), (0, True), (-5, True)])
def test_an_approval_under_a_key_of_the_attackers_own_at_the_end_of_the_chain_is_forged(tmp_path, key_id, add_key):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    assert seals(case)["intact"] is True
    uid = forged_root(case.dir, "planted", key_id, add_key=add_key)
    found = seals(case)
    assert status_of(found, uid) == ("forged", "key_not_covered")
    assert found["intact"] is False
    assert [(u["label"], u["reason"]) for u in found["unapproved"]] == [("planted", "forged")]
    assert found["unverifiable"] == []


def test_a_row_under_a_lost_key_put_after_the_new_keys_rows_is_forged_and_the_old_ones_stay_unverifiable(tmp_path):
    """A passphrase was lost and a new key begun: the rows of the old key cannot be checked, and that is
    said. A row that claims the old key and stands after a row of the new one is not one of them:
    the old key was retired when the new one began, and signed nothing after."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    with viewer_an(case) as an, connect.immediate(an):
        seal.reset_key(an, OTHER, params=FAST)
    with viewer_an(case) as an:
        new = seal.open_key(an, OTHER)
    case_key = new
    approved_root(case, case_key, tmp_path, "later")
    found = seals(case, OTHER)
    assert found["intact"] is True and [u["label"] for u in found["unverifiable"]] == ["kape2"]
    uid = forged_root(case.dir, "planted", 1, add_key=False)       # "signed" with the lost key, at the tail
    found = seals(case, OTHER)
    assert status_of(found, uid) == ("forged", "key_not_covered")
    assert found["intact"] is False
    assert [u["label"] for u in found["unverifiable"]] == ["kape2"]   # what really is of the lost key stays so


def test_a_key_changed_with_its_passphrase_known_keeps_every_row_valid(tmp_path):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    with viewer_an(case) as an, connect.immediate(an):
        new, _ = seal.rekey(an, key, OTHER, params=FAST)
    approved_root(case, new, tmp_path, "later")
    found = seals(case, OTHER)
    assert {row["status"] for row in found["rows"]} == {"valid"} and found["intact"] is True


def test_a_package_with_such_a_row_does_not_verify_with_the_passphrase(tmp_path):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    forged_root(case.dir, "planted", 99)
    package, _ = exported(case, tmp_path)
    found = case_export.verify(package, passphrase=PASS)
    assert found["intact"] is False and found["chain"]["forged"] >= 1


# --- the report: a citation is a citation whatever is written after it ---------------------------

def test_a_key_with_a_korean_particle_after_it_is_a_citation_and_one_that_is_not_there_is_refused(tmp_path):
    """``ev:<key>에서``: the word boundary of the pattern took a Korean letter for part of the key's
    word, the key was not seen, and a key that names no evidence went into the report."""
    from casestrata.core import mcp_server, report
    from casestrata.core.errors import CaseStrataError
    from query_case import Case, rec

    case = Case(tmp_path)
    try:
        case.stream([rec("a", at=T0, host="ws01", columns={"event_code": "4624", "outcome": "success"})])
        gone = "ev:" + "0" * 32
        with reader(case) as ev:
            there = next(iter(__import__("casestrata.core.store.query", fromlist=["scan"]).scan(ev, {}).rows))["cite"]
            for text in (f"{gone}에서 확인했다", f"증거{gone}는 로그온이다", f"[{gone}]", f"{gone}."):
                found = report.check_citations(ev, [{"id": "3_timeline", "body": text}])
                assert report.missing_citations(found) == [gone], text
            assert report.check_citations(ev, [{"id": "3_timeline", "body": f"{there}에서 ws01 로그온을 봤다"}]) == []
            # a longer run of hex digits is another thing, not this key with something after it
            assert report.check_citations(ev, [{"id": "3_timeline", "body": gone + "ab"}]) == []
        server = mcp_server.Server(case.dir)
        try:
            with pytest.raises(CaseStrataError) as caught:
                server._draft_section("3_timeline", f"{gone}에서 확인했다", "kisa", ())
            assert caught.value.code == "E_CITE_NOT_FOUND"
        finally:
            server.close()
    finally:
        case.close()


# --- a gap: the audit policy events in the order of their times ----------------------------------

def test_audit_policy_changes_read_out_of_time_order_do_not_make_a_gap_that_ends_before_it_begins(tmp_path):
    """A log that wrapped, or one recovered, gives its records out of time order. Read in the order
    they came, "taken away at 11" before "given at 9" made a gap from 11 back to 9: no gap at all,
    and "nobody logged on" was said of the hours auditing was off."""
    import test_core_absence_hardening as absence
    from query_case import Case

    HOUR = absence.HOUR
    case = Case(tmp_path)
    try:
        events = absence.logons()                                  # every half hour for six hours, in order
        late = absence.policy_change("p-off", T0 + 2 * HOUR + 60, "%%8448, %%8450")     # success and failure removed
        early = absence.policy_change("p-on", T0 + 60, "%%8449, %%8451")                # added, an hour or so before
        case.stream([*events[:2], late, early, *events[2:]])       # as a wrapped log gives them: the later one first
        gaps = absence.stopped(case)
        assert gaps == [(T0 + 2 * HOUR + 60, None)]                # off from the removal on, and never given back
        assert all(end is None or start <= end for start, end in gaps)
        found = absence.judged(case, account="mallory", from_us=T0 + 3 * HOUR, to_us=T0 + 4 * HOUR)
        assert found.result == "unverifiable" and "log_gap" in absence.codes(found)
    finally:
        case.close()


# --- an approval of a declaration alone -----------------------------------------------------------

def test_a_declaration_a_person_approved_by_itself_counts_and_one_that_says_more_does_not(tmp_path):
    from casestrata.core.ingest import coverage
    from test_core_seal_hardening import judge

    case = Bare(tmp_path)
    key = key_of(case)
    root, _ = approved_root(case, key, tmp_path, "siem", query_export=True)
    manifest = {"product": "siem 9", "filter_kind": "filtered", "hosts": ["ws01"]}
    alone = judge(case, key, "source_manifest", "siem", "authorize", proposal={"label": "siem", "manifest": manifest})
    with closing(connect.open_evidence(case.dir, "engine")) as ev:
        coverage.declare(ev, root.root_id, approval_uid=alone.approval_uid, **manifest)
    found = seals(case)
    assert found["unapproved"] == [] and found["intact"] is True
    with closing(connect.open_evidence(case.dir, "engine")) as ev:      # the same approval, a declaration that says more
        coverage.declare(ev, root.root_id, approval_uid=alone.approval_uid, product="siem 9", filter_kind="none",
                         hosts=["*"], window_from_us=T0, window_to_us=T0 + 1)
    found = seals(case)
    assert [(u["kind"], u["reason"]) for u in found["unapproved"]] == [("source_manifest", "declaration_not_approved")]
    # and a root does not rest on the approval of a declaration
    other, _ = approved_root(case, key, tmp_path, "kape2")
    with closing(sqlite3.connect(os.path.join(case.dir, "evidence.sqlite"))) as db:
        db.execute("UPDATE evidence_roots SET approval_uid = ? WHERE label = 'kape2'", (alone.approval_uid,))
        db.commit()
    assert ("evidence_root", "kape2") in [(u["kind"], u["label"]) for u in seals(case)["unapproved"]]


# --- what a sealed report rests on ----------------------------------------------------------------

def test_a_report_is_not_sealed_on_a_stale_absence_and_a_sealed_one_goes_stale_with_it(tmp_path):
    """An absence a person accepted, and an IOC a person adopted, are judgments a report rests on like
    the points of the map. They were not among those the seal looked at."""
    import test_core_seal_hardening as sealing
    from casestrata.core import report
    from casestrata.core.errors import CaseStrataError
    from query_case import Case

    case = Case(tmp_path)
    try:
        key = key_of(case)
        case.stream(sealing.logons("alice"))
        _hypothesis, expectation_uid = sealing.absence(case)
        sealing.judge(case, key, "expectation", expectation_uid, "accept")
        with viewer_an(case) as an, reader(case) as ev:
            body = report.build(ev, an)
            assert ("expectation", expectation_uid, False) in [(a["kind"], a["id"], a["stale"]) for a in body["approvals"]]
            seen = decide.report_review(ev, an)
            approval, sha = decide.seal_report(ev, an, key, seen["view_digest"])
        assert sealing.stale(case, "report", "kisa") is False
        # more of the log unit the absence was judged on
        case.stream(sealing.logons("mallory", start=T0 + 2 * sealing.HOUR, hours=1, rid=500))
        assert sealing.stale(case, "expectation", expectation_uid) is True
        assert sealing.stale(case, "report", "kisa") is True             # the sealed report rested on it
        with viewer_an(case) as an, reader(case) as ev:
            seen = decide.report_review(ev, an)
            with pytest.raises(CaseStrataError) as caught:
                decide.seal_report(ev, an, key, seen["view_digest"])
        assert caught.value.code == "E_SEAL_STALE"
    finally:
        case.close()


# --- a package: its roots and declarations, not its chain alone -----------------------------------

def test_a_package_whose_root_no_approval_stands_behind_does_not_verify(tmp_path):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    package, manifest = exported(case, tmp_path)
    assert case_export.verify(package)["intact"] is True and case_export.verify(package, passphrase=PASS)["intact"] is True

    def plant(folder):
        with closing(sqlite3.connect(folder / "evidence.sqlite")) as db:
            db.execute("INSERT INTO evidence_roots (label, kind, registered_path, approval_uid, registered_at, source_class) "
                       "VALUES ('planted', 'dir', 'C:\\\\nowhere', 'apr_nobody_signed_this', '2026-01-03T00:00:00Z', 'collection')")
            db.commit()

    changed = package.with_name("planted.zip")
    repack(package, changed, plant)                          # the hashes of the manifest made again
    for options in ({}, {"passphrase": PASS}):
        found = case_export.verify(changed, **options)
        assert found["intact"] is False, options
        assert any("planted" in problem for problem in found["problems"]), found["problems"]
