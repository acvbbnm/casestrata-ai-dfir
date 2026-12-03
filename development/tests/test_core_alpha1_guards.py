"""The first alpha test with a real case (2026-12-01), two answers that were a fault of the server
(JSON-RPC -32603, a crash at unlock) where the input was what was wrong:

- an MCP client that sends ``"max_bytes": null`` or ``"offset": null`` for "not given" (a schema with
  optional fields is filled that way by more than one client) got a ``TypeError`` out of the
  comparison with the limits
- a ``rekey`` row whose ``previous_key_id`` is no key number at all (negative, or too large for the
  eight bytes it is written in) raised ``OverflowError`` while the key ring was built: a case whose
  analysis database someone had written into could not be unlocked, where the row is just not a
  change of passphrase
"""
from __future__ import annotations

import hashlib
import json
from contextlib import closing

import pytest

from casestrata.core import connect, seal
from casestrata.core.mcp_server import Server
from query_case import SECOND, T0, Case, rec
from test_core_second_review import seals
from test_core_seal_hardening import FAST, PASS, Bare, approved_root, key_of, viewer_an
from test_core_second_review_seal import raw


# --- an argument given as null ---------------------------------------------------------------------

@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    made.stream([rec(str(n), at=T0 + n * SECOND, columns={"event_code": "4624", "target_account": "kim"}) for n in range(5)])
    yield made
    made.close()


@pytest.fixture
def server(case):
    with closing(Server(case.dir)) as made:
        made.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
        yield made


def reply(server, tool, /, **arguments):
    return server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}})


def body(server, tool, /, **arguments):
    answer = reply(server, tool, **arguments)
    assert "error" not in answer, answer                 # no fault of the server
    return json.loads(answer["result"]["content"][0]["text"]), answer["result"]["isError"]


@pytest.mark.parametrize("extra", [{"max_bytes": None}, {"offset": None}, {"max_bytes": None, "offset": None},
                                   {"limit": None, "cursor": None, "filter": None}])
def test_an_argument_given_as_null_is_one_not_given(server, extra):
    plain, _ = body(server, "query_events")
    found, error = body(server, "query_events", **extra)
    assert not error and [row["cite"] for row in found["rows"]] == [row["cite"] for row in plain["rows"]]


def test_null_for_the_size_of_a_raw_record_and_of_a_list(server):
    cite = body(server, "query_events")[0]["rows"][0]["cite"]
    found, error = body(server, "get_raw", cite=cite, max_bytes=None, offset=None, limit=None)
    assert not error and found["text"]
    found, error = body(server, "collection_requests", max_bytes=None, offset=None)
    assert not error and "items" in found


def test_a_needed_argument_given_as_null_is_missing(server):
    found, error = body(server, "get_event", cite=None)
    assert error and found["code"] == "E_INVALID_PARAMS" and found["detail"]["arguments"] == ["cite"]


def test_a_size_that_is_no_size_is_still_refused(server):
    for extra in ({"max_bytes": 10}, {"offset": -1}, {"max_bytes": "many"}):
        found, error = body(server, "query_events", **extra)
        assert error and found["code"] == "E_INVALID_PARAMS", extra


# --- a change of passphrase that names no key --------------------------------------------------------

def planted_change(case, previous, signer=1, new_id=2):
    """A row that says it is a change of passphrase from key ``previous``, as someone with the file writes it."""
    with raw(case) as db:
        seq, mac = db.execute("SELECT seq, mac FROM approvals ORDER BY seq DESC LIMIT 1").fetchone()
        text = json.dumps({"v": 1, "target": {"kind": "seal_key", "id": str(new_id)}, "decision": "rekey",
                           "previous_key_id": previous,
                           "new_key": {"key_id": new_id, "verifier": "00" * 32, "kdf_params": FAST, "salt": "00" * 16},
                           "wrapped_previous": "00" * 32}, sort_keys=True, separators=(",", ":"))
        row = {"seq": seq + 1, "approval_uid": f"apr_planted_{seq}", "key_id": signer, "target_kind": "seal_key",
               "target_id": str(new_id), "decision": "rekey", "note": None, "digest_version": 1, "digest_input": text,
               "sealed_digest": hashlib.sha256(text.encode()).digest(), "policy_hash": b"", "approver": "human",
               "approved_at": "2026-01-03T00:00:00+00:00", "prev_mac": bytes(mac)}
        db.execute(f"INSERT INTO approvals ({', '.join(seal.COLUMNS)}, mac) VALUES ({', '.join('?' * len(seal.COLUMNS))}, ?)",
                   (*(row[k] for k in seal.COLUMNS), b"\x00" * 32))
        db.commit()
    return row["approval_uid"]


@pytest.mark.parametrize("previous, signer", [(-5, -5), (2 ** 70, 2 ** 62), (-1, 1), ("-5", -5), (1.5, 1), (None, 1)])
def test_a_change_from_a_key_that_is_no_key_opens_nothing_and_breaks_nothing(tmp_path, previous, signer):
    case = Bare(tmp_path)
    key = key_of(case)
    approved_root(case, key, tmp_path, "kape2")
    with viewer_an(case) as an, connect.immediate(an):
        seal.rekey(an, key, "another long passphrase", params=FAST)
    planted = planted_change(case, previous, signer)
    with viewer_an(case) as an:
        ring = seal.keyring(an, "another long passphrase")          # it raised OverflowError here
        assert sorted(ring) == [1, 2]
    found = seals(case, "another long passphrase")
    assert found["intact"] is False
    assert next(r["status"] for r in found["rows"] if r["approval_uid"] == planted) == "forged"
