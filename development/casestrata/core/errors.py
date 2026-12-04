"""Error codes of the core (docs/spec/05_DESIGN_SPEC.md chapter 11).

HTTP, MCP and the CLI report the same code with the same body:
``{"code", "message", "retryable", "detail"}``. This module is the only place
that knows the catalog; the three surfaces only render it.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_INTEGRITY = 3


@dataclass(frozen=True)
class ErrorSpec:
    code: str
    http_status: int | None  # None: the process refuses to start, there is no response to send
    retryable: bool          # may the same request be sent again unchanged
    meaning: str
    exit_code: int = EXIT_ERROR
    detail_keys: tuple[str, ...] = ()  # keys the detail object must carry


def _catalog(*specs: ErrorSpec) -> dict[str, ErrorSpec]:
    return {spec.code: spec for spec in specs}


CATALOG: dict[str, ErrorSpec] = _catalog(
    ErrorSpec("E_INVALID_PARAMS", 400, False, "인자의 형식이나 값이 틀렸습니다", EXIT_USAGE),
    ErrorSpec("E_CURSOR_INVALID", 400, False, "커서가 손상됐거나 다른 조건의 커서입니다"),
    ErrorSpec("E_NOT_FOUND", 404, False, "대상이 없습니다"),
    ErrorSpec("E_UNLOCK_REQUIRED", 401, False, "잠금이 풀려 있지 않습니다"),
    ErrorSpec("E_UNLOCK_INVALID", 401, False, "암호구가 틀렸습니다"),
    ErrorSpec("E_UNLOCK_LOCKED", 429, True, "여러 번 틀려 잠시 잠겼습니다", detail_keys=("retry_after_s",)),
    ErrorSpec("E_REAUTH_REQUIRED", 401, False, "봉인과 허가는 암호구를 다시 넣어야 합니다"),
    ErrorSpec("E_HUMAN_ONLY", 403, False, "사람만 할 수 있는 일을 다른 경로로 요청했습니다"),
    ErrorSpec("E_ORIGIN_REJECTED", 403, False, "Host·Origin 검사에 실패했습니다"),
    # Not retryable as sent: the caller has to reload the view and send the new digest.
    ErrorSpec("E_DIGEST_MISMATCH", 409, False, "화면을 연 뒤 대상이 바뀌었습니다"),
    ErrorSpec("E_SEAL_STALE", 409, False, "근거가 바뀐 판정이 있어 봉인할 수 없습니다"),
    ErrorSpec("E_SEAL_CHAIN", 409, False, "승인 체인이 이어지지 않습니다", EXIT_INTEGRITY),
    ErrorSpec("E_LOCKED_SECTION", 403, False, "잠긴 보고서 절에는 쓸 수 없습니다"),
    ErrorSpec("E_ABSENT_POLICY", 422, False, "부재 판정 조건을 채우지 못했습니다"),
    ErrorSpec("E_CITE_NOT_FOUND", 422, False, "인용한 증거가 없습니다"),
    ErrorSpec("E_ROOT_NOT_REGISTERED", 422, False, "증거 루트가 등록되지 않았습니다"),
    ErrorSpec("E_OUTPUT_UNDER_INPUT", 422, False, "출력 경로가 증거 루트와 겹칩니다"),
    ErrorSpec("E_DB_PATH_UNSAFE", 422, False, "사건 폴더가 동기화 폴더나 네트워크 경로에 있습니다"),
    ErrorSpec("E_CASE_MISMATCH", 409, False, "DB의 사건 ID가 기대한 값과 다릅니다"),
    ErrorSpec("E_SCHEMA_UNSUPPORTED", 409, False, "이전 설계의 DB이거나 이 실행 파일보다 새 스키마입니다"),
    ErrorSpec("E_INGEST_RUNNING", 409, True, "적재 중에는 할 수 없습니다"),
    ErrorSpec("E_BUSY_RETRY", 503, True, "DB 잠금을 기다리다 시간이 다 됐습니다"),
    ErrorSpec("E_STORAGE", 507, True, "사건 폴더에 쓸 수 없습니다(디스크 가득 참 또는 입출력 오류)"),
    ErrorSpec("E_UNSUPPORTED_SQLITE", None, False, "SQLite 버전이나 빌드 옵션이 맞지 않습니다"),
    ErrorSpec("E_IMMUTABLE", 500, False, "바꿀 수 없는 열을 바꾸려 했습니다(코드 결함)"),
    # patch 9-3: a seal that a person's check has not cleared
    ErrorSpec("E_CITATION_MISMATCH", 422, False, "사유 없이 남은 인용 불일치가 있어 봉인할 수 없습니다",
              detail_keys=("mismatches",)),
    ErrorSpec("E_INCOMPLETE_SUBMISSION", 422, False, "제출용 봉인에 필요한 항목이 채워지지 않았습니다",
              detail_keys=("missing",)),
)

# The codes added after the specification was frozen (2026-12-01): the frozen documents count and list the
# others; the patch record (docs/PATCHES.md) names these
ADDED_AFTER_FREEZE = ("E_CITATION_MISMATCH", "E_INCOMPLETE_SUBMISSION")

# What the client has to do before the request can succeed, for codes where a plain retry is not enough.
REFRESH_CODES = frozenset({"E_DIGEST_MISMATCH"})


class CaseStrataError(Exception):
    """One catalog error. ``retryable`` comes from the catalog and cannot be chosen per call."""

    def __init__(self, code: str, message: str | None = None, detail: dict[str, Any] | None = None) -> None:
        spec = CATALOG.get(code)
        if spec is None:
            raise ValueError(f"unknown error code: {code!r}")
        detail = dict(detail or {})
        missing = [key for key in spec.detail_keys if key not in detail]
        if missing:
            raise ValueError(f"{code} needs detail keys: {', '.join(missing)}")
        json.dumps(detail)  # the body goes out as JSON on every surface; fail here, not while responding
        if code in REFRESH_CODES:
            detail.setdefault("refresh", True)
        self.spec = spec
        self.code = code
        self.message = message or spec.meaning
        self.retryable = spec.retryable
        self.detail = detail
        super().__init__(f"{code}: {self.message}")

    def body(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "retryable": self.retryable, "detail": self.detail}

    @property
    def http_status(self) -> int | None:
        return self.spec.http_status

    @property
    def exit_code(self) -> int:
        return self.spec.exit_code

    def to_http(self) -> tuple[int, dict[str, Any]]:
        if self.spec.http_status is None:
            raise RuntimeError(f"{self.code} ends the process at startup and has no HTTP response")
        return self.spec.http_status, self.body()

    def to_mcp(self) -> dict[str, Any]:
        body = self.body()
        return {
            "isError": True,
            "structuredContent": body,
            "content": [{"type": "text", "text": json.dumps(body, ensure_ascii=False)}],
        }

    def to_cli(self) -> tuple[int, str]:
        """Exit code and the single line written to standard error."""
        line = f"{self.code}: {self.message}"
        if self.detail:
            line += " " + json.dumps(self.detail, ensure_ascii=False, sort_keys=True)
        return self.spec.exit_code, line


def from_sqlite(exc: sqlite3.Error) -> CaseStrataError | None:
    """Translate a database error into a catalog error, or None when it is not one of ours.

    Schema triggers raise ``RAISE(ABORT, '<CODE> <reason>')``, so the code is the first word.
    """
    text = str(exc)
    head, _, rest = text.partition(" ")
    primary = (getattr(exc, "sqlite_errorcode", None) or 0) & 0xFF  # drop the extended-code bits
    if head in CATALOG and not CATALOG[head].detail_keys:
        error = CaseStrataError(head, rest or None)
    elif primary in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        error = CaseStrataError("E_BUSY_RETRY")
    else:
        return None
    error.__cause__ = exc
    return error
