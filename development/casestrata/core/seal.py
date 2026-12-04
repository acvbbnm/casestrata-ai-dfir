"""The approval passphrase, the seal key and the approval chain (design spec 10.1, 10.3).

- The person sets a passphrase of at least 12 characters when the case is made. The seal key is
  scrypt(passphrase, salt, N=2^17, r=8, p=1), 32 bytes. ``seal_keys`` holds the salt, the parameters
  and a verifier (HMAC(key, fixed label)); neither the passphrase nor the key is written anywhere.
- Every human judgment is one row of ``approvals``. ``seq`` runs from 1 without gaps, ``prev_mac`` is
  the ``mac`` of the row before (32 zero bytes for the first), and ``mac`` = HMAC-SHA256(key, the
  canonical JSON of every other column). A row put in without the key, or a row changed or taken out
  in the middle, breaks the chain. Cutting rows off the end is seen only against a chain head written
  down outside the case folder (``head``).
- A new passphrase is a ``rekey`` row signed with the old key. It carries the new key's verifier and
  the old key wrapped with the new one, so the current passphrase alone still verifies every older row.
  A lost passphrase starts a new key with no such row; the rows before it are ``unverifiable_key``.
- "Could not be checked" is said only where a row the passphrase vouches for says so. When a person
  starts over (``reset_key``) the new key's first row names the keys it retires, the head of the chain
  as it was, and a hash of every row before it. A row under a key the passphrase does not open is
  ``unverifiable_key`` when such a row stands for it, unchanged since; any other is ``forged``.
  Which keys there are, their numbers and which are retired is read from ``seal_keys``, and anyone
  who can write the file can write that table: told by a key's number or by where a row stands,
  approvals "signed" with a key of the writer's own passed as "could not be checked".

``sign`` is the one function that writes an approval. Only the viewer's human handlers and the CLI
call it; the MCP server cannot reach it (architecture 2.2, rule 3).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from casestrata.core.errors import CaseStrataError

PASSPHRASE_MIN = 12
PASSPHRASE_MAX = 1024
KDF_PARAMS = {"n": 2 ** 17, "r": 8, "p": 1}
MIN_N = 2 ** 14             # a stored key with weaker parameters is not opened
VERIFIER_LABEL = b"casestrata2 seal-key verifier"
WRAP_LABEL = b"casestrata2 seal-key wrap"
ZERO_MAC = bytes(32)
DIGEST_VERSION = 1
APPROVER = "human"          # single-user (design spec 10; team mode is out of scope)

COLUMNS = ("seq", "approval_uid", "key_id", "target_kind", "target_id", "decision", "note", "digest_version",
           "digest_input", "sealed_digest", "policy_hash", "approver", "approved_at", "prev_mac")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Key:
    """An opened seal key. ``secret`` stays in memory and never goes into a response or a log."""
    key_id: int
    secret: bytes = field(repr=False)


@dataclass(frozen=True)
class Approval:
    seq: int
    approval_uid: str
    target_kind: str
    target_id: str
    decision: str
    sealed_digest: str
    mac: str


@dataclass(frozen=True)
class RowCheck:
    seq: int
    approval_uid: str
    target_kind: str
    target_id: str
    decision: str
    status: str                 # valid, forged, unverifiable_key (stale is added by digest.verify_seals)
    reason: str | None = None


# --- canonical form ------------------------------------------------------------------------------

def _plain(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        raise CaseStrataError("E_INVALID_PARAMS", "정규형은 정수만 받습니다")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    raise CaseStrataError("E_INVALID_PARAMS", "정규형에 이 값을 담을 자리가 없습니다",
                          {"type": type(value).__name__})


def canonical(value: Any) -> bytes:
    """Canonical JSON (10.4): sorted keys, UTF-8, no spaces, integers only, bytes as hex."""
    return json.dumps(_plain(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def digest_of(digest_input: Mapping[str, Any]) -> bytes:
    return hashlib.sha256(canonical(digest_input)).digest()


def _mac(secret: bytes, row: Mapping[str, Any]) -> bytes:
    return hmac.new(secret, canonical({k: row[k] for k in COLUMNS}), hashlib.sha256).digest()


# --- passphrase and key --------------------------------------------------------------------------

def check_passphrase(passphrase: Any) -> str:
    if not isinstance(passphrase, str):
        raise CaseStrataError("E_INVALID_PARAMS", "암호구는 텍스트입니다")
    text = unicodedata.normalize("NFC", passphrase)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:   # a lone surrogate (a pipe in another encoding)
        raise CaseStrataError("E_INVALID_PARAMS", "암호구에 텍스트가 아닌 문자가 있습니다") from exc
    if "\x00" in text or len(text) > PASSPHRASE_MAX:
        raise CaseStrataError("E_INVALID_PARAMS", "암호구에 쓸 수 없는 문자가 있거나 길이가 맞지 않습니다")
    if len(text) < PASSPHRASE_MIN:
        raise CaseStrataError("E_INVALID_PARAMS", f"암호구는 {PASSPHRASE_MIN}자 이상입니다",
                              {"min": PASSPHRASE_MIN})
    return text


def _params(value: Any) -> dict[str, int]:
    try:
        params = json.loads(value) if isinstance(value, str) else dict(value)
        n, r, p = int(params["n"]), int(params["r"]), int(params["p"])
    except (TypeError, ValueError, KeyError) as exc:
        raise CaseStrataError("E_SEAL_CHAIN", "저장된 키 매개변수를 읽을 수 없습니다") from exc
    if n < MIN_N or n & (n - 1) or not 1 <= r <= 32 or not 1 <= p <= 16:
        raise CaseStrataError("E_SEAL_CHAIN", "저장된 키 매개변수가 허용치보다 약합니다",
                              {"n": n, "r": r, "p": p})
    return {"n": n, "r": r, "p": p}


def derive(passphrase: str, salt: bytes, params: Mapping[str, int]) -> bytes:
    p = _params(params)
    return hashlib.scrypt(check_passphrase(passphrase).encode("utf-8"), salt=salt, n=p["n"], r=p["r"], p=p["p"],
                          maxmem=256 * p["n"] * p["r"] + (1 << 20), dklen=32)


def verifier(secret: bytes) -> bytes:
    return hmac.new(secret, VERIFIER_LABEL, hashlib.sha256).digest()


def _insert_key(analysis: sqlite3.Connection, secret_params: tuple[bytes, bytes, dict[str, int]]) -> int:
    salt, secret, params = secret_params
    return analysis.execute("INSERT INTO seal_keys (kdf, kdf_params, salt, verifier, created_at) "
                            "VALUES ('scrypt', ?, ?, ?, ?)",
                            (json.dumps(params, sort_keys=True), salt, verifier(secret), _now())).lastrowid


def _new_secret(passphrase: str, params: Mapping[str, int] | None) -> tuple[bytes, bytes, dict[str, int]]:
    use = _params(params or KDF_PARAMS)
    salt = secrets.token_bytes(16)
    return salt, derive(passphrase, salt, use), use


def has_key(analysis: sqlite3.Connection) -> bool:
    return analysis.execute("SELECT 1 FROM seal_keys WHERE retired_at IS NULL").fetchone() is not None


def create_key(analysis: sqlite3.Connection, passphrase: str, *, params: Mapping[str, int] | None = None) -> Key:
    """The case's first seal key. Call inside ``connect.immediate``. A case that has a key is refused:
    a new passphrase is ``rekey`` and a lost one is ``reset_key``."""
    made = _new_secret(passphrase, params)
    if has_key(analysis):
        raise CaseStrataError("E_INVALID_PARAMS", "이 사건에는 이미 봉인 키가 있습니다")
    return Key(_insert_key(analysis, made), made[1])


def _current(analysis: sqlite3.Connection) -> tuple[int, bytes, str, bytes]:
    row = analysis.execute("SELECT key_id, salt, kdf_params, verifier FROM seal_keys WHERE retired_at IS NULL "
                           "ORDER BY key_id DESC LIMIT 1").fetchone()
    if row is None:
        raise CaseStrataError("E_UNLOCK_REQUIRED", "이 사건에는 아직 승인 암호구가 없습니다")
    return row


def open_key(analysis: sqlite3.Connection, passphrase: str) -> Key:
    """The current key from the passphrase, or E_UNLOCK_INVALID."""
    key_id, salt, params, stored = _current(analysis)
    secret = derive(passphrase, salt, _params(params))
    if not hmac.compare_digest(verifier(secret), stored):
        raise CaseStrataError("E_UNLOCK_INVALID")
    return Key(key_id, secret)


def _still_current(analysis: sqlite3.Connection, key: Key) -> None:
    key_id, _salt, _params_text, stored = _current(analysis)
    if key_id != key.key_id or not hmac.compare_digest(verifier(key.secret), stored):
        raise CaseStrataError("E_UNLOCK_REQUIRED", "봉인 키가 바뀌었습니다. 다시 잠금을 푸세요")


def check_key(analysis: sqlite3.Connection, key: Key) -> None:
    """Raises E_UNLOCK_REQUIRED when ``key`` is no longer the case's current key: what ``sign`` checks first,
    asked before a step that must not run unless the approval would be signed (``decide.holds``)."""
    _still_current(analysis, key)


# --- the chain -----------------------------------------------------------------------------------

def _last(analysis: sqlite3.Connection) -> tuple[int, bytes]:
    row = analysis.execute("SELECT seq, mac FROM approvals ORDER BY seq DESC LIMIT 1").fetchone()
    return (0, ZERO_MAC) if row is None else (row[0], bytes(row[1]))


def _append(analysis: sqlite3.Connection, key: Key, *, target_kind: str, target_id: str, decision: str,
            digest_input: Mapping[str, Any], policy_hash: bytes, note: str | None) -> Approval:
    seq, prev_mac = _last(analysis)
    sealed = digest_of(digest_input)
    row = {"seq": seq + 1, "approval_uid": f"apr_{secrets.token_hex(12)}", "key_id": key.key_id,
           "target_kind": target_kind, "target_id": target_id, "decision": decision, "note": note,
           "digest_version": DIGEST_VERSION, "digest_input": canonical(digest_input).decode("utf-8"),
           "sealed_digest": sealed, "policy_hash": bytes(policy_hash), "approver": APPROVER, "approved_at": _now(),
           "prev_mac": prev_mac}
    mac = _mac(key.secret, row)
    analysis.execute(f"INSERT INTO approvals ({', '.join(COLUMNS)}, mac) VALUES ({', '.join('?' * len(COLUMNS))}, ?)",
                     (*(row[k] for k in COLUMNS), mac))
    return Approval(row["seq"], row["approval_uid"], target_kind, target_id, decision, sealed.hex(), mac.hex())


def sign(analysis: sqlite3.Connection, key: Key, *, target_kind: str, target_id: str, decision: str,
         digest_input: Mapping[str, Any], policy_hash: bytes, note: str | None = None) -> Approval:
    """Append one approval to the chain. Call inside ``connect.immediate`` on the viewer's analysis
    connection, in the same transaction as the digest comparison and whatever the approval enables."""
    _still_current(analysis, key)
    return _append(analysis, key, target_kind=target_kind, target_id=target_id, decision=decision,
                   digest_input=digest_input, policy_hash=policy_hash, note=note)


def head(analysis: sqlite3.Connection) -> dict[str, Any]:
    """The chain head: the last ``seq`` and its ``mac``. Written down outside the case folder, it shows
    rows cut off the end."""
    seq, mac = _last(analysis)
    return {"seq": seq, "mac": mac.hex()}


def _key_number(value: Any) -> int | None:
    """The number of a key as a ``rekey`` row gives it; None when it is none. ``seal_keys`` numbers its keys
    from 1 and the number is written in eight bytes: a row that says anything else (a negative number, one
    too large, a text, a fraction) is no change of passphrase, and is not an error of this program either."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 2 ** 63:
        return None
    return value


def _wrap_stream(new_secret: bytes, old_key_id: int) -> bytes:
    return hmac.new(new_secret, WRAP_LABEL + old_key_id.to_bytes(8, "big"), hashlib.sha256).digest()


def rekey(analysis: sqlite3.Connection, old: Key, new_passphrase: str, *,
          params: Mapping[str, int] | None = None) -> tuple[Key, Approval]:
    """A new passphrase. The ``rekey`` row is signed with the old key and carries the new verifier and
    the old key wrapped with the new one. Call inside ``connect.immediate``."""
    _still_current(analysis, old)
    made = _new_secret(new_passphrase, params)
    new_id = _insert_key(analysis, made)
    wrapped = bytes(a ^ b for a, b in zip(old.secret, _wrap_stream(made[1], old.key_id)))
    body = {"v": DIGEST_VERSION, "target": {"kind": "seal_key", "id": str(new_id)}, "decision": "rekey",
            "new_key": {"key_id": new_id, "verifier": verifier(made[1]), "kdf_params": made[2], "salt": made[0]},
            "previous_key_id": old.key_id, "wrapped_previous": wrapped}
    approval = _append(analysis, old, target_kind="seal_key", target_id=str(new_id), decision="rekey",
                       digest_input=body, policy_hash=b"", note=None)
    analysis.execute("UPDATE seal_keys SET retired_at = ? WHERE key_id = ?", (_now(), old.key_id))
    return Key(new_id, made[1]), approval


def reset_key(analysis: sqlite3.Connection, new_passphrase: str, *, params: Mapping[str, int] | None = None) -> Key:
    """A lost passphrase: retire every key and start a new one. Nothing ties it to the old key, so the
    rows signed before are ``unverifiable_key`` from now on (they are not removed). Call inside
    ``connect.immediate``.

    The new key's first row is what makes them so (``verify_chain``): it names the keys retired, the
    head of the chain as it is now, and a hash of every row there is. What the person who starts over
    cannot check, they take as it stands; from here on a change to any of it shows."""
    made = _new_secret(new_passphrase, params)
    retired = [row[0] for row in analysis.execute("SELECT key_id FROM seal_keys ORDER BY key_id")]
    before = rows(analysis)
    seq, head = _last(analysis)
    analysis.execute("UPDATE seal_keys SET retired_at = ? WHERE retired_at IS NULL", (_now(),))
    key = Key(_insert_key(analysis, made), made[1])
    _append(analysis, key, target_kind="seal_key", target_id=str(key.key_id), decision="rekey",
            digest_input={"v": DIGEST_VERSION, "target": {"kind": "seal_key", "id": str(key.key_id)},
                          "decision": "reset", "retired_key_ids": retired, "head_before": {"seq": seq, "mac": head.hex()},
                          "rows_sha256": _rows_digest(before)},
            policy_hash=b"", note=None)
    return key


def keyring(analysis: sqlite3.Connection, passphrase: str) -> dict[int, bytes]:
    """Every key the passphrase opens: the current one, and the ones before it reached through
    ``rekey`` rows (each checked against its stored verifier)."""
    return keyring_from(analysis, open_key(analysis, passphrase))


def keyring_from(analysis: sqlite3.Connection, current: Key) -> dict[int, bytes]:
    """``keyring`` from a key already opened (the viewer's unlock session)."""
    ring = {current.key_id: current.secret}
    stored = dict(analysis.execute("SELECT key_id, verifier FROM seal_keys").fetchall())
    rows = analysis.execute("SELECT key_id, digest_input FROM approvals WHERE decision = 'rekey' "
                            "ORDER BY seq DESC").fetchall()
    for signer, text in rows:
        try:
            body = json.loads(text)
            new_id = _key_number(body["new_key"]["key_id"])
            old_id = _key_number(body["previous_key_id"])
            wrapped = bytes.fromhex(body["wrapped_previous"])
        except (ValueError, KeyError, TypeError):
            continue
        if new_id is None or old_id is None:
            continue                        # no key has such a number: the row changes no passphrase
        if new_id not in ring or old_id in ring or old_id != signer or len(wrapped) != 32:
            continue
        old_secret = bytes(a ^ b for a, b in zip(wrapped, _wrap_stream(ring[new_id], old_id)))
        if old_id in stored and hmac.compare_digest(verifier(old_secret), bytes(stored[old_id])):
            ring[old_id] = old_secret
    return ring


def rows(analysis: sqlite3.Connection) -> list[dict[str, Any]]:
    cur = analysis.execute(f"SELECT {', '.join(COLUMNS)}, mac FROM approvals ORDER BY seq")
    out = []
    for values in cur.fetchall():
        row = dict(zip((*COLUMNS, "mac"), values))
        for name in ("sealed_digest", "policy_hash", "prev_mac", "mac"):
            row[name] = bytes(row[name])
        out.append(row)
    return out


def _rows_digest(chain: list[dict[str, Any]]) -> str:
    """SHA-256 over rows as they stand, every column and the ``mac``: what a reset takes as it is."""
    digest = hashlib.sha256()
    for row in chain:
        digest.update(canonical({**{k: row[k] for k in COLUMNS}, "mac": row["mac"]}))
    return digest.hexdigest()


def _reset_stands_for(chain: list[dict[str, Any]], ring: Mapping[int, bytes]) -> set[int]:
    """The ``seq`` of the rows a reset stands for: rows under the keys it retired, before it, when the
    reset is a row the ring vouches for (its ``mac`` holds under a key of the ring) and the rows
    before it are, to the last column, what it took them as."""
    covered: set[int] = set()
    for at, row in enumerate(chain):
        secret = ring.get(row["key_id"])
        if secret is None or row["target_kind"] != "seal_key" or row["decision"] != "rekey":
            continue
        try:
            body = json.loads(row["digest_input"])
            if body.get("decision") != "reset":
                continue
            retired = {int(key_id) for key_id in body["retired_key_ids"]}
            seq, mac, taken = int(body["head_before"]["seq"]), str(body["head_before"]["mac"]), str(body["rows_sha256"])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        before = chain[:at]
        if not hmac.compare_digest(_mac(secret, row), row["mac"]) or row["seq"] != seq + 1 or \
                [r["seq"] for r in before] != list(range(1, seq + 1)):
            continue
        if (before[-1]["mac"] if before else ZERO_MAC).hex() != mac or \
                not hmac.compare_digest(_rows_digest(before), taken):
            continue                        # not the rows it took: they are not what could not be checked then
        covered |= {r["seq"] for r in before if r["key_id"] in retired}
    return covered


def _gave_way(chain: list[dict[str, Any]]) -> dict[int, int]:
    """key_id -> the ``seq`` of the row with which that key gave way to a new one: the ``rekey`` row
    the key signed itself, the one ``keyring_from`` reaches it through. It is the last row of the key."""
    out: dict[int, int] = {}
    for row in chain:
        if row["decision"] != "rekey" or row["key_id"] in out:
            continue
        try:
            body = json.loads(row["digest_input"])
            old_id, new_id = _key_number(body["previous_key_id"]), _key_number(body["new_key"]["key_id"])
        except (ValueError, KeyError, TypeError):
            continue
        if old_id is not None and new_id is not None and old_id == row["key_id"]:
            out[old_id] = row["seq"]
    return out


def verify_chain(analysis: sqlite3.Connection, ring: Mapping[int, bytes], *,
                 expected_head: str | None = None) -> dict[str, Any]:
    """Every row's ``mac``, the run of ``seq``, ``prev_mac`` and ``sealed_digest``; and, given the head
    written down earlier, whether it is still in the chain (rows cut off the end).

    A row under a key the ring does not hold is ``unverifiable_key`` only when a reset stands for it
    (``_reset_stands_for``): a row of the ring's own says those keys were retired and those rows were
    there, as they are. Any other is ``forged`` (``key_not_covered``), whatever ``seal_keys`` says of
    its key. With no ring (the structure alone is looked at, no passphrase given) nothing is said of
    keys.

    A key from before a change of passphrase is in the ring so that its rows can be checked, not so
    that it can sign: a row under it after the row with which it gave way is ``forged``
    (``key_retired``), its ``mac`` right or not. Whoever knows an old passphrase has that key."""
    checks: list[RowCheck] = []
    previous = ZERO_MAC
    expected = 1
    macs = set()
    chain = rows(analysis)
    covered = _reset_stands_for(chain, ring) if ring else set()
    gave_way = _gave_way(chain)
    for row in chain:
        reason = None
        if row["seq"] != expected:
            reason = "seq_gap"
        elif row["prev_mac"] != previous:
            reason = "prev_mac"
        elif hashlib.sha256(row["digest_input"].encode("utf-8")).digest() != row["sealed_digest"]:
            reason = "sealed_digest"
        secret = ring.get(row["key_id"])
        if reason is not None:
            status = "forged"
        elif secret is None:
            if not ring or row["seq"] in covered:
                status, reason = "unverifiable_key", "key_not_opened"
            else:
                status, reason = "forged", "key_not_covered"
        elif row["seq"] > gave_way.get(row["key_id"], row["seq"]):
            status, reason = "forged", "key_retired"
        elif hmac.compare_digest(_mac(secret, row), row["mac"]):
            status = "valid"
        else:
            status, reason = "forged", "mac"
        checks.append(RowCheck(row["seq"], row["approval_uid"], row["target_kind"], row["target_id"],
                               row["decision"], status, reason))
        previous, expected = row["mac"], row["seq"] + 1
        macs.add(row["mac"].hex())
    out: dict[str, Any] = {"rows": checks, "head": {"seq": expected - 1, "mac": previous.hex()}}
    if expected_head is not None:
        out["expected_head_found"] = expected_head.lower() in macs or (expected_head.lower() == ZERO_MAC.hex())
    return out
