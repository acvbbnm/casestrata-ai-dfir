"""The chain, after the review of its first fix (2026-12-01): a row under a key the passphrase does
not open is "could not be checked" only where a reset says so.

The first fix told such a row by where it stood and by the number of its key. Both are read from
``seal_keys``, a table anyone who can write the file can write: the review of the fix moved the real
key to another number, cut the rows of a new key off the end, and overwrote the verifier of a key
that was changed properly, and each time added an approval of its own and an evidence root, and
``verify-seals`` said the seals were intact.

What says so now is a row the passphrase vouches for: when a person starts over after a lost
passphrase (``seal.reset_key``), the new key's first row names the keys it retires, the head of the
chain as it was, and a hash of every row before it. A row under a key that is not opened is
``unverifiable_key`` when such a row stands for it, as it was then; anything else is ``forged``.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import closing

import pytest

from casestrata.core import case_export, connect, seal
from test_core_seal_hardening import FAST, PASS, Bare, approved_root, exported, key_of, mappings, viewer_an
from test_core_second_review import OTHER, forged_root, seals, status_of

THIRD = "a third long passphrase"


def raw(case):
    return closing(sqlite3.connect(os.path.join(case.dir, "analysis.sqlite")))


def statuses(found):
    return [row["status"] for row in found["rows"]]


def reset(case, passphrase=OTHER):
    with viewer_an(case) as an, connect.immediate(an):
        return seal.reset_key(an, passphrase, params=FAST)


def rewritten(db, approval_uid, label, path):
    """An approval turned into the approval of a root, its ``mac`` left as it was: what can be done to
    a row whose key nobody can open."""
    real = next(json.loads(text) for (text,) in db.execute(
        "SELECT digest_input FROM approvals WHERE target_kind = 'evidence_root' ORDER BY seq"))
    body = {**real, "proposal": {"label": label, "path": str(path), "source_class": "collection"},
            "target": {**real["target"], "id": label}}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    db.execute("UPDATE approvals SET target_kind = 'evidence_root', target_id = ?, decision = 'authorize', note = NULL, "
               "digest_input = ?, sealed_digest = ? WHERE approval_uid = ?",
               (label, text, hashlib.sha256(text.encode()).digest(), approval_uid))


def planted_root(case, label, path, approval_uid):
    with closing(sqlite3.connect(os.path.join(case.dir, "evidence.sqlite"))) as db:
        db.execute("INSERT INTO evidence_roots (label, kind, registered_path, approval_uid, registered_at, source_class) "
                   "VALUES (?, 'dir', ?, ?, '2026-01-03T00:00:00Z', 'collection')", (label, str(path), approval_uid))
        db.commit()


# --- the three ways the review found ---------------------------------------------------------------

def test_the_real_key_moved_to_another_number_does_not_make_its_place_a_lost_key(tmp_path):
    """No reset, no change of passphrase: the real key's row is given the number 2, a key of the
    attacker's (marked retired) is put at 1, and a row "under key 1" is added at the end."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    assert seals(case)["intact"] is True
    with raw(case) as db:
        db.execute("UPDATE seal_keys SET key_id = 2 WHERE key_id = 1")
        db.execute("INSERT INTO seal_keys (key_id, kdf, kdf_params, salt, verifier, created_at, retired_at) "
                   "VALUES (1, 'scrypt', '{\"n\": 16384, \"p\": 1, \"r\": 8}', ?, ?, '2026-01-01T00:00:00+00:00', "
                   "'2026-01-02T00:00:00+00:00')", (b"\x01" * 16, b"\x02" * 32))
        db.commit()
    uid = forged_root(case.dir, "planted", 1, add_key=False)
    found = seals(case)                      # the passphrase still opens the key, under its new number
    assert found["intact"] is False
    assert status_of(found, uid) == ("forged", "key_not_covered")
    assert "unverifiable_key" not in statuses(found) and found["unverifiable"] == []
    assert ("planted", "forged") in [(u["label"], u["reason"]) for u in found["unapproved"]]
    package, _ = exported(case, tmp_path)
    assert case_export.verify(package, passphrase=PASS)["intact"] is False


def test_the_rows_of_the_new_key_cut_off_leave_no_reset_to_stand_for_the_old_ones(tmp_path):
    """A case that was started over: the new key's rows, the one that says so among them, are cut off
    the end and a row under the lost key is added."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    reset(case)
    assert statuses(seals(case, OTHER)) == ["unverifiable_key", "valid"]
    with raw(case) as db:
        db.execute("DROP TRIGGER approvals_no_delete")
        db.execute("DELETE FROM approvals WHERE key_id = 2")
        db.commit()
    uid = forged_root(case.dir, "planted", 1, add_key=False)
    found = seals(case, OTHER)
    assert found["intact"] is False
    assert status_of(found, uid) == ("forged", "key_not_covered")
    assert set(statuses(found)) == {"forged"}       # nothing says any more that these could not be checked


def test_a_changed_keys_verifier_overwritten_does_not_make_its_rows_unchecked(tmp_path):
    """A passphrase changed properly: every row verifies. The old key's stored verifier is overwritten,
    so the passphrase no longer reaches it, and a row from before the change is rewritten."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    made = mappings(case, key, 1)
    with viewer_an(case) as an, connect.immediate(an):
        new, _ = seal.rekey(an, key, OTHER, params=FAST)
    approved_root(case, new, tmp_path, "later")
    whole = seals(case, OTHER)
    assert set(statuses(whole)) == {"valid"} and whole["intact"] is True

    (tmp_path / "planted").mkdir()
    victim = made[0].approval_uid
    with raw(case) as db:
        db.execute("UPDATE seal_keys SET verifier = ? WHERE key_id = 1", (b"\x09" * 32,))
        db.execute("DROP TRIGGER approvals_no_update")
        rewritten(db, victim, "planted", tmp_path / "planted")
        db.commit()
    planted_root(case, "planted", tmp_path / "planted", victim)
    found = seals(case, OTHER)
    assert found["intact"] is False
    assert status_of(found, victim) == ("forged", "key_not_covered")
    assert "unverifiable_key" not in statuses(found)
    package, _ = exported(case, tmp_path)
    assert case_export.verify(package, passphrase=OTHER)["intact"] is False


# --- a reset, and what it stands for ----------------------------------------------------------------

def test_a_reset_stands_for_the_rows_before_it_as_they_were(tmp_path):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    made = mappings(case, key, 2)
    new = reset(case)
    approved_root(case, new, tmp_path, "later")
    found = seals(case, OTHER)
    assert statuses(found) == ["unverifiable_key"] * 3 + ["valid", "valid"]
    assert found["intact"] is True                  # could not be checked is not broken, and is said
    assert [u["label"] for u in found["unverifiable"]] == ["kape2"]
    with raw(case) as db:
        marker = json.loads(db.execute("SELECT digest_input FROM approvals WHERE seq = 4").fetchone()[0])
    assert marker["decision"] == "reset" and marker["retired_key_ids"] == [1] and marker["head_before"]["seq"] == 3
    assert len(marker["rows_sha256"]) == 64

    # a row from before the reset, rewritten after it: its key cannot be opened, and it is not as it was
    (tmp_path / "planted").mkdir()
    victim = made[0].approval_uid
    with raw(case) as db:
        db.execute("DROP TRIGGER approvals_no_update")
        rewritten(db, victim, "planted", tmp_path / "planted")
        db.commit()
    planted_root(case, "planted", tmp_path / "planted", victim)
    found = seals(case, OTHER)
    assert found["intact"] is False
    assert status_of(found, victim) == ("forged", "key_not_covered")
    assert statuses(found)[3:] == ["valid", "valid"]            # the new key's rows are what they were


@pytest.mark.parametrize("what", ["note", "approved_at", "mac"])
def test_any_change_to_a_row_before_a_reset_shows(tmp_path, what):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    mappings(case, key, 1)
    reset(case)
    assert seals(case, OTHER)["intact"] is True
    with raw(case) as db:
        db.execute("DROP TRIGGER approvals_no_update")
        value = b"\x07" * 32 if what == "mac" else "2020-01-01T00:00:00+00:00" if what == "approved_at" else "added later"
        db.execute(f"UPDATE approvals SET {what} = ? WHERE seq = 1", (value,))
        db.commit()
    found = seals(case, OTHER)
    assert found["intact"] is False and found["rows"][0]["status"] == "forged"


def test_a_reset_is_still_what_stands_for_the_old_rows_after_the_passphrase_is_changed(tmp_path):
    """Lost, started over, and then changed properly: the row that says so is under the second key,
    which the third passphrase reaches through the change."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    second = reset(case)
    approved_root(case, second, tmp_path, "later")
    with viewer_an(case) as an, connect.immediate(an):
        third, _ = seal.rekey(an, second, THIRD, params=FAST)
    approved_root(case, third, tmp_path, "last")
    found = seals(case, THIRD)
    assert statuses(found) == ["unverifiable_key", "valid", "valid", "valid", "valid"] and found["intact"] is True


def test_a_second_reset_stands_for_the_first_and_what_it_stood_for(tmp_path):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    second = reset(case)
    approved_root(case, second, tmp_path, "later")
    third = reset(case, THIRD)
    approved_root(case, third, tmp_path, "last")
    found = seals(case, THIRD)
    assert statuses(found) == ["unverifiable_key"] * 3 + ["valid", "valid"] and found["intact"] is True
    with raw(case) as db:
        marker = json.loads(db.execute("SELECT digest_input FROM approvals WHERE seq = 4").fetchone()[0])
    assert marker["retired_key_ids"] == [1, 2] and marker["head_before"]["seq"] == 3


def test_a_row_that_only_says_it_is_a_reset_stands_for_nothing(tmp_path):
    """The row must be one the passphrase vouches for: one put in by hand, under a key of its own or
    with a mac that does not hold, is nothing."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    # first the approval "under key 7" and its root, then a row after it that says key 7 was retired and
    # takes the rows before it as they are: everything a reset says, right in every part but its mac
    uid = forged_root(case.dir, "planted", 7, add_key=True)
    with viewer_an(case) as an:
        taken = seal._rows_digest(seal.rows(an))     # no key is needed for this: only the mac of the row is
    with raw(case) as db:
        seq, mac = db.execute("SELECT seq, mac FROM approvals ORDER BY seq DESC LIMIT 1").fetchone()
        body = {"v": 1, "target": {"kind": "seal_key", "id": "1"}, "decision": "reset", "retired_key_ids": [7],
                "head_before": {"seq": seq, "mac": bytes(mac).hex()}, "rows_sha256": taken}
        text = json.dumps(body, sort_keys=True, separators=(",", ":"))
        db.execute("INSERT INTO approvals (seq, approval_uid, key_id, target_kind, target_id, decision, note, digest_version, "
                   "digest_input, sealed_digest, policy_hash, approver, approved_at, prev_mac, mac) VALUES "
                   "(?, 'apr_fake_reset', 1, 'seal_key', '1', 'rekey', NULL, 1, ?, ?, ?, 'human', "
                   "'2026-01-03T00:00:00+00:00', ?, ?)",
                   (seq + 1, text, hashlib.sha256(text.encode()).digest(), b"", bytes(mac), b"\x03" * 32))
        db.commit()
    found = seals(case)
    assert found["intact"] is False
    assert status_of(found, "apr_fake_reset") == ("forged", "mac")
    assert status_of(found, uid) == ("forged", "key_not_covered")
    assert found["unverifiable"] == []


# --- a passphrase that was changed: the old one signs nothing after ---------------------------------
#
# The second look at the fix (2026-12-01) found this one, and it was there before the fix: the keys from
# before a change of passphrase are in the ring so that their rows can be checked, and a row under one
# of them was ``valid`` wherever it stood. Signing refused a retired key (``_still_current``); checking
# did not.

def secret_of(case, key_id, passphrase):
    """The key of ``passphrase`` as anyone who knows it can have it: its salt is in ``seal_keys``."""
    with raw(case) as db:
        salt, params = db.execute("SELECT salt, kdf_params FROM seal_keys WHERE key_id = ?", (key_id,)).fetchone()
    return seal.derive(passphrase, bytes(salt), json.loads(params))


def signed_root(case, secret, key_id, label, base):
    """The approval of a root at the end of the chain, its ``mac`` right under ``secret``, and the root
    that names it: what someone who knows a passphrase can write without the viewer."""
    folder = base / label
    folder.mkdir(exist_ok=True)
    uid = f"apr_{hashlib.sha256(label.encode()).hexdigest()[:24]}"
    with raw(case) as db:
        seq, mac = db.execute("SELECT seq, mac FROM approvals ORDER BY seq DESC LIMIT 1").fetchone()
        text, policy = db.execute("SELECT digest_input, policy_hash FROM approvals WHERE target_kind = 'evidence_root' "
                                  "ORDER BY seq LIMIT 1").fetchone()
        real = json.loads(text)
        body = {**real, "proposal": {"label": label, "path": str(folder), "source_class": "collection"},
                "target": {**real["target"], "id": label}}
        text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        row = {"seq": seq + 1, "approval_uid": uid, "key_id": key_id, "target_kind": "evidence_root", "target_id": label,
               "decision": "authorize", "note": None, "digest_version": 1, "digest_input": text,
               "sealed_digest": hashlib.sha256(text.encode()).digest(), "policy_hash": bytes(policy), "approver": "human",
               "approved_at": "2026-01-03T00:00:00+00:00", "prev_mac": bytes(mac)}
        db.execute(f"INSERT INTO approvals ({', '.join(seal.COLUMNS)}, mac) VALUES ({', '.join('?' * len(seal.COLUMNS))}, ?)",
                   (*(row[k] for k in seal.COLUMNS), seal._mac(secret, row)))
        db.commit()
    planted_root(case, label, folder, uid)
    return uid


@pytest.mark.parametrize("signed_since", [True, False])
def test_the_passphrase_from_before_a_change_signs_nothing_after_it(tmp_path, signed_since):
    """A passphrase is changed because the old one got out. Whoever has the old one derives the retired
    key and signs an approval at the end of the chain: after rows of the new key, or right after the
    change, before the new key signed anything."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    with viewer_an(case) as an, connect.immediate(an):
        new, _ = seal.rekey(an, key, OTHER, params=FAST)
    if signed_since:
        approved_root(case, new, tmp_path, "later")
    whole = seals(case, OTHER)
    assert whole["intact"] is True and set(statuses(whole)) == {"valid"}

    uid = signed_root(case, secret_of(case, 1, PASS), 1, "planted", tmp_path)
    found = seals(case, OTHER)
    assert status_of(found, uid) == ("forged", "key_retired")
    assert found["intact"] is False
    assert ("planted", "forged") in [(u["label"], u["reason"]) for u in found["unapproved"]]
    assert statuses(found)[:-1] == statuses(whole)      # what the old key signed while it was the key is as it was
    package, _ = exported(case, tmp_path)
    assert case_export.verify(package, passphrase=OTHER)["intact"] is False


@pytest.mark.parametrize("old_key, old_passphrase", [(1, PASS), (2, OTHER)], ids=["the first", "the second"])
def test_no_key_from_before_any_change_signs_after_its_own(tmp_path, old_key, old_passphrase):
    """Changed twice: neither of the two passphrases from before signs at the end of the chain."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    with viewer_an(case) as an, connect.immediate(an):
        second, _ = seal.rekey(an, key, OTHER, params=FAST)
    approved_root(case, second, tmp_path, "later")
    with viewer_an(case) as an, connect.immediate(an):
        third, _ = seal.rekey(an, second, THIRD, params=FAST)
    approved_root(case, third, tmp_path, "latest")
    whole = seals(case, THIRD)
    assert whole["intact"] is True and set(statuses(whole)) == {"valid"}

    uid = signed_root(case, secret_of(case, old_key, old_passphrase), old_key, "planted", tmp_path)
    found = seals(case, THIRD)
    assert status_of(found, uid) == ("forged", "key_retired") and found["intact"] is False
    assert statuses(found)[:-1] == statuses(whole)


def test_a_change_written_by_the_old_passphrase_after_the_change_brings_no_key_in(tmp_path):
    """The old key "changes the passphrase" once more, to a key of the attacker's, at the end of the
    chain: that row is the old key's after it gave way, and its new key opens nothing."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    with viewer_an(case) as an, connect.immediate(an):
        new, _ = seal.rekey(an, key, OTHER, params=FAST)
    approved_root(case, new, tmp_path, "later")
    old = secret_of(case, 1, PASS)
    with raw(case) as db:
        seq, mac = db.execute("SELECT seq, mac FROM approvals ORDER BY seq DESC LIMIT 1").fetchone()
        text = json.dumps({"v": 1, "target": {"kind": "seal_key", "id": "9"}, "decision": "rekey", "previous_key_id": 1,
                           "new_key": {"key_id": 9, "verifier": "00" * 32, "kdf_params": FAST, "salt": "00" * 16},
                           "wrapped_previous": "00" * 32}, sort_keys=True, separators=(",", ":"))
        row = {"seq": seq + 1, "approval_uid": "apr_second_change", "key_id": 1, "target_kind": "seal_key", "target_id": "9",
               "decision": "rekey", "note": None, "digest_version": 1, "digest_input": text,
               "sealed_digest": hashlib.sha256(text.encode()).digest(), "policy_hash": b"", "approver": "human",
               "approved_at": "2026-01-03T00:00:00+00:00", "prev_mac": bytes(mac)}
        db.execute(f"INSERT INTO approvals ({', '.join(seal.COLUMNS)}, mac) VALUES ({', '.join('?' * len(seal.COLUMNS))}, ?)",
                   (*(row[k] for k in seal.COLUMNS), seal._mac(old, row)))
        db.commit()
    with viewer_an(case) as an:
        assert sorted(seal.keyring(an, OTHER)) == [1, 2]
    found = seals(case, OTHER)
    assert status_of(found, "apr_second_change") == ("forged", "key_retired") and found["intact"] is False


def test_the_history_before_a_change_rewritten_with_the_old_passphrase_shows_once_the_new_key_has_signed(tmp_path):
    """The other thing the old passphrase can do: put an approval in before the change and sign the
    rows after it again, the change itself among them (the old key signed that one too). The first
    row of the new key holds the ``mac`` of the row before it, and that one cannot be signed again.

    Not closed (design 10.3): until the new key has signed a row, nothing holds the history before
    the change, and this rewriting does not show."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    with viewer_an(case) as an, connect.immediate(an):
        new, _ = seal.rekey(an, key, OTHER, params=FAST)
    approved_root(case, new, tmp_path, "later")
    old = secret_of(case, 1, PASS)
    (tmp_path / "planted").mkdir()
    with raw(case) as db:
        for name in ("approvals_no_update", "approvals_no_delete", "approvals_gapless"):
            db.execute(f"DROP TRIGGER IF EXISTS {name}")
        chain = [dict(zip((*seal.COLUMNS, "mac"), values)) for values in db.execute(
            f"SELECT {', '.join(seal.COLUMNS)}, mac FROM approvals ORDER BY seq")]
        change = next(at for at, row in enumerate(chain) if row["decision"] == "rekey")
        real = json.loads(chain[0]["digest_input"])
        text = json.dumps({**real, "proposal": {"label": "planted", "path": str(tmp_path / "planted"),
                                                "source_class": "collection"},
                           "target": {**real["target"], "id": "planted"}},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        planted = {**chain[0], "approval_uid": "apr_before_the_change", "target_id": "planted", "digest_input": text,
                   "sealed_digest": hashlib.sha256(text.encode()).digest()}
        chain = chain[:change] + [planted] + chain[change:]
        previous = bytes(chain[change - 1]["mac"])
        for at in range(change, len(chain)):
            row = chain[at]
            row["seq"] = at + 1
            if row["key_id"] == 1:              # what the old key signed can be signed again; the new key's rows cannot
                row.update(prev_mac=previous, sealed_digest=bytes(row["sealed_digest"]), policy_hash=bytes(row["policy_hash"]))
                row["mac"] = seal._mac(old, row)
            previous = bytes(row["mac"])
        db.execute("DELETE FROM approvals")
        db.executemany(f"INSERT INTO approvals ({', '.join(seal.COLUMNS)}, mac) VALUES "
                       f"({', '.join('?' * len(seal.COLUMNS))}, ?)",
                       [(*(row[k] for k in seal.COLUMNS), bytes(row["mac"])) for row in chain])
        db.commit()
    planted_root(case, "planted", tmp_path / "planted", "apr_before_the_change")
    found = seals(case, OTHER)
    assert found["intact"] is False
    assert [(row["status"], row["reason"]) for row in found["rows"]][-1] == ("forged", "prev_mac")
    assert status_of(found, "apr_before_the_change")[0] != "forged"     # its own mac is right: the row after shows it


def test_without_a_passphrase_nothing_is_said_of_keys(tmp_path):
    """The structure alone (a package checked without its passphrase): every row is "not checked"."""
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    with viewer_an(case) as an:
        found = seal.verify_chain(an, {})
    assert [check.status for check in found["rows"]] == ["unverifiable_key"]
