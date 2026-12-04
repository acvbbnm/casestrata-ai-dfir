"""Error catalog of the core (docs/spec/05_DESIGN_SPEC.md chapter 11)."""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest

from casestrata.core import errors
from casestrata.core.errors import CATALOG, CaseStrataError

SPEC = Path(__file__).resolve().parents[1] / "docs" / "spec" / "05_DESIGN_SPEC.md"
ROW_RE = re.compile(r"^\| `(E_[A-Z_]+)` \| ([^|]+) \| ([^|]+) \|", re.M)


def spec_rows() -> dict[str, tuple[str, str]]:
    chapter = SPEC.read_text(encoding="utf-8").split("## 11. 에러 코드", 1)[1].split("\n## ", 1)[0]
    return {code: (http.strip(), retry.strip()) for code, http, retry in ROW_RE.findall(chapter)}


def test_catalog_matches_the_spec_table():
    # the spec is frozen with the codes there were then (25); a code added since has its row in the patch record
    rows = spec_rows()
    assert len(rows) == 25
    assert set(rows) == set(CATALOG) - set(errors.ADDED_AFTER_FREEZE)
    patched = {code: (http.strip(), retry.strip()) for code, http, retry in
               ROW_RE.findall((SPEC.parents[1] / "PATCHES.md").read_text(encoding="utf-8"))
               if code in errors.ADDED_AFTER_FREEZE}
    assert set(patched) == set(errors.ADDED_AFTER_FREEZE)
    rows = {**rows, **patched}
    for code, (http, retry) in rows.items():
        spec = CATALOG[code]
        assert (str(spec.http_status) if spec.http_status else "기동 실패") == http, code
        assert spec.retryable is retry.startswith("예"), code


def test_spec_names_the_detail_key_that_the_catalog_requires():
    assert "retry_after_s" in spec_rows()["E_UNLOCK_LOCKED"][1]
    assert CATALOG["E_UNLOCK_LOCKED"].detail_keys == ("retry_after_s",)
    with pytest.raises(ValueError, match="retry_after_s"):
        CaseStrataError("E_UNLOCK_LOCKED")
    assert CaseStrataError("E_UNLOCK_LOCKED", detail={"retry_after_s": 30}).retryable is True


def test_digest_mismatch_tells_the_client_to_refresh_instead_of_retrying():
    assert spec_rows()["E_DIGEST_MISMATCH"][1] == "화면 갱신 후"
    error = CaseStrataError("E_DIGEST_MISMATCH")
    assert error.retryable is False
    assert error.detail == {"refresh": True}


@pytest.mark.parametrize("code", sorted(CATALOG))
def test_three_surfaces_carry_the_same_code_and_body(code):
    detail = {key: 1 for key in CATALOG[code].detail_keys}
    error = CaseStrataError(code, "설명", detail)
    body = error.body()
    assert list(body) == ["code", "message", "retryable", "detail"]
    assert body["code"] == code and body["message"] == "설명"

    mcp = error.to_mcp()
    assert mcp["isError"] is True
    assert mcp["structuredContent"] == body
    assert json.loads(mcp["content"][0]["text"]) == body

    exit_code, line = error.to_cli()
    assert line.startswith(f"{code}: 설명")
    assert exit_code == error.exit_code != errors.EXIT_OK

    if CATALOG[code].http_status is None:
        with pytest.raises(RuntimeError):
            error.to_http()
    else:
        assert error.to_http() == (CATALOG[code].http_status, body)


def test_exit_codes_separate_usage_and_integrity_failures():
    by_exit = {code: spec.exit_code for code, spec in CATALOG.items() if spec.exit_code != errors.EXIT_ERROR}
    assert by_exit == {"E_INVALID_PARAMS": errors.EXIT_USAGE, "E_SEAL_CHAIN": errors.EXIT_INTEGRITY}
    assert (errors.EXIT_OK, errors.EXIT_ERROR, errors.EXIT_USAGE, errors.EXIT_INTEGRITY) == (0, 1, 2, 3)


def test_only_startup_failure_has_no_http_status():
    assert [code for code, spec in CATALOG.items() if spec.http_status is None] == ["E_UNSUPPORTED_SQLITE"]


def test_unknown_code_and_unserialisable_detail_are_programming_errors():
    with pytest.raises(ValueError, match="unknown error code"):
        CaseStrataError("E_MADE_UP")
    with pytest.raises(TypeError):
        CaseStrataError("E_NOT_FOUND", detail={"path": Path(".")})


def test_message_defaults_to_the_catalog_meaning_and_detail_is_copied():
    detail = {"cite": "ev:00"}
    error = CaseStrataError("E_CITE_NOT_FOUND", detail=detail)
    detail["cite"] = "changed"
    assert error.message == CATALOG["E_CITE_NOT_FOUND"].meaning
    assert error.detail == {"cite": "ev:00"}
    assert str(error) == f"E_CITE_NOT_FOUND: {error.message}"


def test_trigger_messages_translate_to_their_code(tmp_path):
    conn = sqlite3.connect(tmp_path / "t.sqlite", isolation_level=None)
    conn.execute("create table t(x)")
    conn.execute("create trigger t_no_update before update on t"
                 " begin select raise(abort, 'E_IMMUTABLE sealed stream'); end")
    conn.execute("insert into t values(1)")
    with pytest.raises(sqlite3.Error) as caught:
        conn.execute("update t set x = 2")
    error = errors.from_sqlite(caught.value)
    assert error.code == "E_IMMUTABLE" and error.message == "sealed stream"
    assert error.__cause__ is caught.value


def test_lock_timeouts_translate_to_busy_retry(tmp_path):
    path = tmp_path / "t.sqlite"
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("create table t(x)")
    holder.execute("begin immediate")
    waiter = sqlite3.connect(path, isolation_level=None, timeout=0)
    with pytest.raises(sqlite3.OperationalError) as caught:
        waiter.execute("begin immediate")
    error = errors.from_sqlite(caught.value)
    assert error.code == "E_BUSY_RETRY" and error.retryable is True


def test_other_database_errors_are_not_translated():
    conn = sqlite3.connect(":memory:")
    with pytest.raises(sqlite3.Error) as caught:
        conn.execute("select * from missing_table")
    assert errors.from_sqlite(caught.value) is None
    # A message that merely starts with a code needing detail cannot be built from text alone.
    assert errors.from_sqlite(sqlite3.IntegrityError("E_UNLOCK_LOCKED too many tries")) is None


def test_every_trigger_message_in_the_schema_starts_with_a_catalog_code():
    from casestrata.core.store import schema

    found = set()
    for name in schema.DATABASES:
        for code in re.findall(r"RAISE\s*\(\s*ABORT\s*,\s*'(\S+)", schema.ddl(name)):
            assert code in CATALOG, f"{name}: {code}"
            found.add(code)
    assert found == {"E_IMMUTABLE", "E_ABSENT_POLICY", "E_SEAL_CHAIN"}
