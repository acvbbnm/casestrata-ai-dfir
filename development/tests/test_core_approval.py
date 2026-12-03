"""The approval passphrase, the chain, the digest and the person's judgments (design spec 10.1-10.6)."""
from __future__ import annotations

from contextlib import closing

import pytest

from casestrata.core import board, connect, control, decide, digest, reasoning, seal, unlock
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query
from query_case import T0, Case, reader, rec

FAST = {"n": 2 ** 14, "r": 8, "p": 1}
PASS = "correct horse battery"
OTHER = "another passphrase here"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def viewer(case):
    return closing(connect.open_analysis(case.dir, "viewer"))


def make_key(case, passphrase=PASS):
    with viewer(case) as an, connect.immediate(an):
        return seal.create_key(an, passphrase, params=FAST)


def cites(case):
    with reader(case) as ev:
        return [r["cite"] for r in store_query.select_events(ev).rows]


def judge(case, key, kind, uid, decision, **kw):
    with viewer(case) as an, reader(case) as ev:
        view = digest.review(ev, an, kind, uid, decision, proposal=kw.get("proposal"))["view_digest"]
        return decide.approve(ev, an, key, target_kind=kind, target_id=uid, decision=decision, view_digest=view, **kw)


def verify(case, passphrase=PASS, head=None):
    with viewer(case) as an:
        return seal.verify_chain(an, seal.keyring(an, passphrase), expected_head=head)


def statuses(found):
    return [row.status for row in found["rows"]]


def hypothesis(case, cite=None):
    with viewer(case) as an, reader(case) as ev:
        uid = reasoning.open_hypothesis(an, "침입", "VPN으로 들어왔다")
        if cite:
            reasoning.cite(an, ev, "hypothesis", uid, cite, "supports")
        return uid


# --- passphrase and key ---------------------------------------------------------------------------

def test_a_passphrase_is_at_least_twelve_characters_and_opens_only_its_own_key(case):
    with pytest.raises(CaseStrataError) as short:
        make_key(case, "short pass")
    assert short.value.code == "E_INVALID_PARAMS"
    key = make_key(case)
    with viewer(case) as an:
        assert seal.open_key(an, PASS).secret == key.secret
        with pytest.raises(CaseStrataError) as wrong:
            seal.open_key(an, OTHER)
        assert wrong.value.code == "E_UNLOCK_INVALID"
        row = an.execute("SELECT kdf, salt, verifier, kdf_params FROM seal_keys").fetchone()
    assert row[0] == "scrypt" and PASS.encode() not in bytes(row[1]) + bytes(row[2]) and key.secret not in bytes(row[2])
    with pytest.raises(CaseStrataError):
        make_key(case)   # one key per case; a new passphrase is rekey


def test_a_stored_key_with_weak_parameters_is_not_opened(case):
    make_key(case)
    with closing(connect.open_admin(case.dir, "analysis")) as admin:
        admin.execute("UPDATE seal_keys SET kdf_params = '{\"n\": 16, \"r\": 1, \"p\": 1}'")
    with viewer(case) as an, pytest.raises(CaseStrataError) as weak:
        seal.open_key(an, PASS)
    assert weak.value.code == "E_SEAL_CHAIN"


# --- the chain ------------------------------------------------------------------------------------

def three_approvals(case):
    case.stream([rec("1", at=T0)])
    key = make_key(case)
    uids = [hypothesis(case, cites(case)[0]) for _ in range(3)]
    for uid in uids:
        judge(case, key, "hypothesis", uid, "accept")
    return key, uids


def test_the_chain_verifies_and_its_head_is_the_last_mac(case):
    three_approvals(case)
    found = verify(case)
    assert statuses(found) == ["valid"] * 3
    with viewer(case) as an:
        head = seal.head(an)
        assert head == found["head"] and head["seq"] == 3
        assert an.execute("SELECT count(*) FROM inv_reviews").fetchone()[0] == 3


def test_a_row_put_in_directly_without_the_key_is_forged(case):
    three_approvals(case)
    with viewer(case) as an:
        last = seal.rows(an)[-1]
        an.execute("INSERT INTO approvals (seq, approval_uid, key_id, target_kind, target_id, decision, digest_version, "
                   "digest_input, sealed_digest, policy_hash, approver, approved_at, prev_mac, mac) "
                   "VALUES (4, 'apr_fake', 1, 'hypothesis', 'hyp_x', 'accept', 1, '{}', ?, x'', 'human', 'now', ?, ?)",
                   (bytes(32), last["mac"], bytes(32)))
    assert statuses(verify(case)) == ["valid"] * 3 + ["forged"]


def test_a_row_changed_or_taken_out_of_the_middle_breaks_the_chain(case):
    three_approvals(case)
    with closing(connect.open_admin(case.dir, "analysis")) as admin:
        admin.execute("DROP TRIGGER approvals_no_update")
        admin.execute("UPDATE approvals SET decision = 'reject' WHERE seq = 1")
    assert statuses(verify(case))[0] == "forged"
    with closing(connect.open_admin(case.dir, "analysis")) as admin:
        admin.execute("PRAGMA foreign_keys=OFF")   # the review rows point at it; an attacker cuts that too
        admin.execute("DROP TRIGGER approvals_no_delete")
        admin.execute("DELETE FROM approvals WHERE seq = 2")
    found = verify(case)
    assert found["rows"][1].status == "forged" and found["rows"][1].reason == "seq_gap"


def test_rows_cut_off_the_end_show_against_the_head_written_down_before(case):
    three_approvals(case)
    with viewer(case) as an:
        written_down = seal.head(an)["mac"]
    with closing(connect.open_admin(case.dir, "analysis")) as admin:
        admin.execute("PRAGMA foreign_keys=OFF")
        admin.execute("DROP TRIGGER approvals_no_delete")
        admin.execute("DELETE FROM approvals WHERE seq = 3")
    found = verify(case, head=written_down)
    assert statuses(found) == ["valid", "valid"] and found["expected_head_found"] is False


def test_a_new_passphrase_keeps_every_older_row_verifiable(case):
    key, uids = three_approvals(case)
    with viewer(case) as an, connect.immediate(an):
        new, approval = seal.rekey(an, key, OTHER, params=FAST)
    assert approval.decision == "rekey"
    judge(case, new, "hypothesis", uids[0], "reject", note="다시 보니 아니다")
    assert statuses(verify(case, OTHER)) == ["valid"] * 5
    with pytest.raises(CaseStrataError) as old:
        verify(case, PASS)
    assert old.value.code == "E_UNLOCK_INVALID"


def test_a_lost_passphrase_starts_over_and_older_rows_are_unverifiable(case):
    three_approvals(case)
    with viewer(case) as an, connect.immediate(an):
        new = seal.reset_key(an, OTHER, params=FAST)
    judge(case, new, "hypothesis", hypothesis(case), "needs_more")
    # the old key's three rows, the row with which the new key says where it began, and the judgment
    assert statuses(verify(case, OTHER)) == ["unverifiable_key"] * 3 + ["valid", "valid"]


def test_the_mcp_connection_cannot_write_an_approval(case):
    three_approvals(case)
    with closing(connect.open_analysis(case.dir, "mcp")) as an, pytest.raises(Exception):
        an.execute("INSERT INTO approvals (seq, approval_uid, key_id, target_kind, target_id, decision, digest_version, "
                   "digest_input, sealed_digest, policy_hash, approver, approved_at, prev_mac, mac) "
                   "VALUES (4, 'apr_ai', 1, 'hypothesis', 'h', 'accept', 1, '{}', x'', x'', 'ai', 'now', x'', x'')")


# --- what was seen is what is sealed --------------------------------------------------------------

def test_a_change_between_the_screen_and_the_click_is_409(case):
    case.stream([rec("1", at=T0)])
    key = make_key(case)
    uid = hypothesis(case, cites(case)[0])
    with viewer(case) as an, reader(case) as ev:
        seen = digest.review(ev, an, "hypothesis", uid, "accept")["view_digest"]
        reasoning.update_hypothesis(an, uid, statement="AI가 바꾼 문장")
        with pytest.raises(CaseStrataError) as mismatch:
            decide.approve(ev, an, key, target_kind="hypothesis", target_id=uid, decision="accept", view_digest=seen)
        assert an.execute("SELECT count(*) FROM approvals").fetchone()[0] == 0
    assert mismatch.value.code == "E_DIGEST_MISMATCH" and mismatch.value.http_status == 409
    assert mismatch.value.detail["view_digest"] != seen


def test_stale_follows_the_cited_log_units_and_not_the_rest_of_the_case(case):
    case.stream([rec("1", at=T0)])
    key = make_key(case)
    uid = hypothesis(case, cites(case)[0])
    judge(case, key, "hypothesis", uid, "accept")

    def state():
        with viewer(case) as an, reader(case) as ev:
            return digest.state_of(ev, an, "hypothesis", uid)

    assert state()["stale"] is False
    case.stream([rec("2", at=T0, host="srv09", channel="System")])   # an unrelated log unit
    assert state()["stale"] is False
    case.stream([rec("3", at=T0 + 1)])                               # a new stream in the cited unit
    assert state()["stale"] is True and state()["decision"] == "accept"


def test_a_new_citation_or_a_changed_body_makes_an_approval_stale(case):
    case.stream([rec("1", at=T0), rec("2", at=T0 + 1)])
    key = make_key(case)
    first, second = cites(case)
    uid = hypothesis(case, first)
    judge(case, key, "hypothesis", uid, "accept")
    with viewer(case) as an, reader(case) as ev:
        reasoning.cite(an, ev, "hypothesis", uid, second, "refutes")
        assert digest.state_of(ev, an, "hypothesis", uid)["stale"] is True
        assert digest.confirmed(ev, an, "hypothesis", uid) is False


# --- what a judgment enables ----------------------------------------------------------------------

def test_adoption_sets_the_display_copy_and_a_revocation_clears_it(case):
    case.stream([rec("1", at=T0)])
    key = make_key(case)
    with viewer(case) as an, reader(case) as ev:
        pin = board.pin(an, ev, cites(case)[0], "AI 초안 핀")
    adopted = judge(case, key, "pin", pin, "adopt")
    with viewer(case) as an, reader(case) as ev:
        assert an.execute("SELECT adopted_by FROM pins").fetchone()[0] == "human"
        assert digest.confirmed(ev, an, "pin", pin)
    judge(case, key, "pin", pin, "revoke", note="잘못 채택", proposal={"revokes": adopted.approval_uid})
    with viewer(case) as an, reader(case) as ev:
        assert an.execute("SELECT adopted_by FROM pins").fetchone()[0] is None
        assert digest.state_of(ev, an, "pin", pin) is None


def test_a_revocation_must_name_the_approval_in_force(case):
    case.stream([rec("1", at=T0)])
    key = make_key(case)
    with viewer(case) as an, reader(case) as ev:
        pin = board.pin(an, ev, cites(case)[0], "핀")
    judge(case, key, "pin", pin, "adopt")
    with pytest.raises(CaseStrataError) as wrong:
        judge(case, key, "pin", pin, "revoke", note="x", proposal={"revokes": "apr_other"})
    assert wrong.value.code == "E_INVALID_PARAMS"


def test_a_candidate_marked_unrelated_needs_a_reason_and_is_handled(case):
    case.stream([rec("1", at=T0, rules=("r1",))])
    with closing(connect.open_evidence(case.dir, "engine")) as ev, connect.immediate(ev):
        ev.execute("INSERT INTO candidates (candidate_uid, kind, target, why, score, first_seen_gen, computed_gen) "
                   "VALUES ('cand_1', 'unlinked_detection', ?, '{\"rule\": \"r1\", \"score\": 0.5}', 0.25, 1, 1)",
                   (cites(case)[0],))
    key = make_key(case)
    with pytest.raises(CaseStrataError) as missing:
        judge(case, key, "candidate", "cand_1", "unrelated")
    assert missing.value.code == "E_INVALID_PARAMS"
    judge(case, key, "candidate", "cand_1", "unrelated", note="정상 백업 작업")
    with viewer(case) as an:
        assert reasoning.candidate_handling(an)["cand_1"]["review"]["decision"] == "unrelated"
        approval = reasoning.candidate_handling(an)["cand_1"]["review"]["approval_uid"]
    judge(case, key, "candidate", "cand_1", "revoke", note="다시 볼 것", proposal={"revokes": approval})
    with viewer(case) as an:
        assert "review" not in reasoning.candidate_handling(an).get("cand_1", {})


def test_an_allowlist_entry_exists_only_through_an_approval(case):
    key = make_key(case)
    proposal = {"value": {"process": "backup.exe"}}
    approval = judge(case, key, "allowlist", "process:backup.exe", "accept", proposal=proposal, note="백업")
    with viewer(case) as an:
        assert reasoning.approved_allowlist(an) == ["process:backup.exe"]
    judge(case, key, "allowlist", "process:backup.exe", "revoke", note="취소",
          proposal={**proposal, "revokes": approval.approval_uid})
    with viewer(case) as an:
        assert reasoning.approved_allowlist(an) == []


def test_a_waiting_ai_request_is_let_in_with_a_signed_approval(case):
    key = make_key(case)
    with closing(connect.open_control(case.dir)) as ctl:
        job = control.request(ctl, "ingest", {"root_id": case.root.root_id}, requested_by="ai")
        assert job.state == "awaiting_human"
        with viewer(case) as an, reader(case) as ev:
            proposal = decide.job_proposal(job)
            view = digest.review(ev, an, "ingest_request", job.job_uid, "authorize", proposal=proposal)["view_digest"]
            done = decide.grant_job(ctl, ev, an, key, job.job_uid, "authorize", view)
            assert done.state == "queued" and done.approval_uid.startswith("apr_")
            row = an.execute("SELECT target_kind, decision FROM approvals WHERE approval_uid = ?",
                             (done.approval_uid,)).fetchone()
    assert row == ("ingest_request", "authorize")


# --- the unlock session ---------------------------------------------------------------------------

class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_unlocking_gives_a_token_that_idles_out_after_fifteen_minutes(case):
    clock = Clock()
    gate = unlock.Unlocker(lambda: connect.open_analysis(case.dir, "viewer"), clock=clock, kdf_params=FAST)
    assert gate.status()["has_passphrase"] is False
    token = gate.setup(PASS)["token"]
    assert len(token) == 64 and gate.key(token).key_id == 1
    clock.now += unlock.IDLE_S - 1
    gate.key(token)                      # use resets the idle clock
    clock.now += unlock.IDLE_S + 1
    with pytest.raises(CaseStrataError) as idle:
        gate.key(token)
    assert idle.value.code == "E_UNLOCK_REQUIRED"


def test_five_failures_lock_unlocking_and_the_wait_doubles(case):
    clock = Clock()
    gate = unlock.Unlocker(lambda: connect.open_analysis(case.dir, "viewer"), clock=clock, kdf_params=FAST)
    gate.setup(PASS)
    for _ in range(unlock.FAIL_LIMIT):
        with pytest.raises(CaseStrataError) as bad:
            gate.unlock(OTHER)
        assert bad.value.code == "E_UNLOCK_INVALID"
    with pytest.raises(CaseStrataError) as locked:
        gate.unlock(PASS)
    assert locked.value.code == "E_UNLOCK_LOCKED" and locked.value.detail["retry_after_s"] == 61
    clock.now += 61
    with pytest.raises(CaseStrataError):
        gate.unlock(OTHER)
    with pytest.raises(CaseStrataError) as longer:
        gate.unlock(PASS)
    assert longer.value.detail["retry_after_s"] == 121
    clock.now += 121
    assert gate.unlock(PASS)["token"]


def test_sealing_and_grants_ask_for_the_passphrase_again(case):
    gate = unlock.Unlocker(lambda: connect.open_analysis(case.dir, "viewer"), clock=Clock(), kdf_params=FAST)
    token = gate.setup(PASS)["token"]
    with pytest.raises(CaseStrataError) as again:
        gate.reauth(token, None)
    assert again.value.code == "E_REAUTH_REQUIRED"
    with pytest.raises(CaseStrataError) as wrong:
        gate.reauth(token, OTHER)
    assert wrong.value.code == "E_UNLOCK_INVALID"
    assert gate.reauth(token, PASS).key_id == 1
    with pytest.raises(CaseStrataError) as none:
        gate.reauth("0" * 64, PASS)
    assert none.value.code == "E_UNLOCK_REQUIRED"


def test_an_identity_mapping_counts_only_once_a_person_approved_it(case):
    key = make_key(case)
    target, proposal = decide.mapping_proposal("corp-kim", "kim@corp.example")
    judge(case, key, "reinterpretation", target, "authorize", proposal=proposal, note="같은 사람")
    with viewer(case) as an:
        assert reasoning.approved_mappings(an) == [("corp-kim", "kim@corp.example")]
