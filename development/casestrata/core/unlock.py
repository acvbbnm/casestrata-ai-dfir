"""The viewer's unlock session (design spec 10.2).

``POST /api/unlock`` with the passphrase derives the seal key, checks it against the stored verifier
and keeps it in this process's memory. The answer is a random 256-bit token that the page keeps in
its JS memory (no cookie, no localStorage) and sends back as ``X-CS-Unlock``. Fifteen minutes without
use and the key is dropped. Five failures lock unlocking for 60 seconds, and every failure after
that doubles the wait (``E_UNLOCK_LOCKED`` with ``retry_after_s``). Sealing and grants ask for the
passphrase again even with a session open (``reauth``).
"""
from __future__ import annotations

import hmac
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable
from contextlib import closing
from typing import Any

from casestrata.core import seal
from casestrata.core.connect import immediate
from casestrata.core.errors import CaseStrataError

IDLE_S = 15 * 60
FAIL_LIMIT = 5
LOCK_S = 60


class Unlocker:
    """One session at a time: There is one person per case. A new unlock replaces the old token."""

    def __init__(self, open_analysis: Callable[[], sqlite3.Connection], *, clock: Callable[[], float] = time.monotonic,
                 kdf_params: dict[str, int] | None = None):
        self._open = open_analysis
        self._clock = clock
        self._kdf_params = kdf_params
        self._guard = threading.Lock()
        self._token: str | None = None
        self._key: seal.Key | None = None
        self._used = 0.0
        self._failures = 0
        self._locked_until = 0.0

    # --- failures ----------------------------------------------------------------------------

    def _check_lockout(self) -> None:
        wait = self._locked_until - self._clock()
        if wait > 0:
            raise CaseStrataError("E_UNLOCK_LOCKED", detail={"retry_after_s": int(wait) + 1})

    def _failed(self) -> None:
        self._failures += 1
        if self._failures >= FAIL_LIMIT:
            self._locked_until = self._clock() + LOCK_S * 2 ** (self._failures - FAIL_LIMIT)

    def _opened(self, passphrase: Any) -> seal.Key:
        self._check_lockout()
        seal.check_passphrase(passphrase)   # a malformed passphrase is E_INVALID_PARAMS, not a failure
        try:
            with closing(self._open()) as analysis:
                key = seal.open_key(analysis, passphrase)
        except CaseStrataError as exc:
            if exc.code == "E_UNLOCK_INVALID":
                self._failed()
            raise
        self._failures = 0
        return key

    # --- the session -------------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        with self._guard:
            with closing(self._open()) as analysis:
                has_key = seal.has_key(analysis)
            live = self._key is not None and self._clock() - self._used <= IDLE_S
            wait = max(0.0, self._locked_until - self._clock())
            return {"has_passphrase": has_key, "unlocked": live, "idle_s": IDLE_S,
                    "retry_after_s": int(wait) + 1 if wait else 0}

    def _start(self, key: seal.Key) -> dict[str, Any]:
        self._key, self._token, self._used = key, secrets.token_hex(32), self._clock()
        return {"token": self._token, "idle_s": IDLE_S}

    def setup(self, passphrase: Any) -> dict[str, Any]:
        """The first passphrase of a case that has none (the viewer's first screen)."""
        with self._guard:
            seal.check_passphrase(passphrase)
            with closing(self._open()) as analysis, immediate(analysis):
                key = seal.create_key(analysis, passphrase, params=self._kdf_params)
            return self._start(key)

    def unlock(self, passphrase: Any) -> dict[str, Any]:
        with self._guard:
            return self._start(self._opened(passphrase))

    def lock(self) -> None:
        with self._guard:
            self._key = self._token = None

    def key(self, token: Any) -> seal.Key:
        """The key of an open session, or E_UNLOCK_REQUIRED. Using it resets the idle clock."""
        with self._guard:
            if self._key is None or not isinstance(token, str) or self._token is None \
                    or not hmac.compare_digest(token.encode(), self._token.encode()):
                raise CaseStrataError("E_UNLOCK_REQUIRED")
            if self._clock() - self._used > IDLE_S:
                self._key = self._token = None
                raise CaseStrataError("E_UNLOCK_REQUIRED", "오래 쓰지 않아 잠겼습니다")
            self._used = self._clock()
            return self._key

    def reauth(self, token: Any, passphrase: Any) -> seal.Key:
        """Sealing and grants: an open session and the passphrase again (E_REAUTH_REQUIRED without it)."""
        self.key(token)
        if passphrase in (None, ""):
            raise CaseStrataError("E_REAUTH_REQUIRED")
        with self._guard:
            key = self._opened(passphrase)
            self._key, self._used = key, self._clock()
            return key

    def rekey(self, token: Any, passphrase: Any, new_passphrase: Any) -> dict[str, Any]:
        old = self.reauth(token, passphrase)
        with self._guard:
            seal.check_passphrase(new_passphrase)
            with closing(self._open()) as analysis, immediate(analysis):
                key, approval = seal.rekey(analysis, old, new_passphrase, params=self._kdf_params)
            out = self._start(key)
            out["approval_uid"] = approval.approval_uid
            return out
