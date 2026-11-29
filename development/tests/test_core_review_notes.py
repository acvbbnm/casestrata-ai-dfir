"""The AI's cross-review notes and the person's handling of them (Phase E, E8)."""
import json
import sqlite3
from contextlib import closing

import pytest

from casestrata.core import connect, decide, digest, review_notes, seal
from casestrata.core.errors import CaseStrataError
from casestrata.core.mcp_server import Server
from query_case import T0, Case, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec("1", at=T0)])
    yield made
    made.close()


def notes_by_ai(case, n):
    with closing(Server(case.dir)) as server:
        server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        out = []
        for i in range(n):
            reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "review_note", "arguments": {"kind": "missing_candidate", "body": f"빠진 후보 {i}"}}})
            out.append(json.loads(reply["result"]["content"][0]["text"])["note_uid"])
        return out


def handle(case, key, uids, decision):
    target, proposal = review_notes.batch_target(uids)
    with closing(connect.open_analysis(case.dir, "viewer")) as an, reader(case) as ev:
        seen = digest.review(ev, an, "review_note", target, decision, proposal=proposal)["view_digest"]
        return decide.approve(ev, an, key, target_kind="review_note", target_id=target, decision=decision,
                              view_digest=seen, proposal=proposal)


def test_fifty_notes_dismissed_at_once_are_one_signed_row_and_deleting_it_shows(case):
    uids = notes_by_ai(case, 50)
    with closing(connect.open_analysis(case.dir, "viewer")) as an, connect.immediate(an):
        key = seal.create_key(an, PASS, params=FAST)
    handle(case, key, uids[:1], "apply")
    made = handle(case, key, uids, "dismiss")
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        head = seal.head(an)["mac"]   # written down outside the case folder
        found = {n["note_uid"]: n["handled"] for n in review_notes.listing(an)}
        assert an.execute("select count(*) from approvals where target_kind = 'review_note'").fetchone()[0] == 2
    assert all(found[u]["decision"] == "dismiss" and found[u]["batch"] == 50 for u in uids)
    with closing(connect.open_admin(case.dir, "analysis")) as admin:
        admin.execute("PRAGMA foreign_keys=OFF")
        admin.execute("DROP TRIGGER approvals_no_delete")
        admin.execute("DELETE FROM approvals WHERE approval_uid = ?", (made.approval_uid,))
        admin.commit()
    with closing(connect.open_analysis(case.dir, "viewer")) as an, reader(case) as ev:
        assert not digest.verify_seals(ev, an, seal.keyring(an, PASS), expected_head=head)["intact"]


def test_a_note_is_kept_as_written_and_a_bad_one_is_refused(case):
    uid = notes_by_ai(case, 1)[0]
    with closing(connect.open_analysis(case.dir, "mcp")) as an:
        with pytest.raises(sqlite3.DatabaseError):
            an.execute("UPDATE review_notes SET body = 'x' WHERE note_uid = ?", (uid,))
        with pytest.raises(CaseStrataError):
            review_notes.add(an, "praise", "좋다")
        with pytest.raises(CaseStrataError):
            review_notes.add(an, "weak_link", "약하다", cites=["not a cite"])
    with pytest.raises(CaseStrataError):
        review_notes.batch_target([])


def test_handling_a_note_can_be_taken_back_by_naming_the_approval(case):
    uids = notes_by_ai(case, 3)
    with closing(connect.open_analysis(case.dir, "viewer")) as an, connect.immediate(an):
        key = seal.create_key(an, PASS, params=FAST)
    made = handle(case, key, uids, "dismiss")
    with closing(connect.open_analysis(case.dir, "viewer")) as an:
        handled = review_notes.listing(an)[0]["handled"]
    # the screen's revoke button names what the listing gives: the approval and its target
    target, proposal = handled["target_id"], {"revokes": handled["approval_uid"]}
    assert (target, handled["approval_uid"]) == (review_notes.batch_target(uids)[0], made.approval_uid)
    with closing(connect.open_analysis(case.dir, "viewer")) as an, reader(case) as ev:
        seen = digest.review(ev, an, "review_note", target, "revoke", proposal=proposal)["view_digest"]
        decide.approve(ev, an, key, target_kind="review_note", target_id=target, decision="revoke",
                       view_digest=seen, proposal=proposal, note="다시 본다")
        assert all(n["handled"] is None for n in review_notes.listing(an))
