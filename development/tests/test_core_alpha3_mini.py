"""Alpha Test #3 mini-patch regression tests (Red-First TDD).

1. ``lateral.hybrid_pivot``: a cloud-only case that happens to carry a plain text file
   (e.g. ``SHA256SUMS.txt``) must not burn a 200k-row cloud scan when the non-cloud side holds
   no linkable signals, yet must still find a pivot when a text file carries an AWS credential.
2. ``accessor.archive`` + ``ingest.engine`` + ``coverage`` + ``expect``: 7z/RAR archives with
   valid archive magic are recorded as ``blocked`` (``unsupported_archive``) rather than
   ``unsupported``, so ``completeness`` is ``incomplete`` and ``collection_requests`` emits
   ``locked_archive`` without a duplicate ``incomplete_ingest``.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from casestrata.core import connect, coverage, expect
from casestrata.core.analysis import lateral
from query_case import SECOND, T0, Case, reader, rec
from test_core_engine import ingest as run_ingest_root

KEY = "AKIAIOSFODNN7EXAMPLE"
NAT = "93.184.216.34"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def _trail(n: int, *, at: int, actor: str = "arn:aws:iam::123456789012:user/svc", **more):
    cols = {"event_code": "GetObject", "actor_account": actor, "src_ip": NAT, **more}
    return rec(f"t{n}", host="123456789012", at=at, artifact="cloudtrail", channel="us-east-1", lane="cloud", columns=cols)


def _statements(conn, fn):
    seen: list[str] = []
    conn.set_trace_callback(seen.append)
    try:
        out = fn()
    finally:
        conn.set_trace_callback(None)
    return out, seen


def test_hybrid_pivot_does_not_scan_cloud_when_non_cloud_has_no_linkable_signals(case):
    case.stream([_trail(n, at=T0 + n * SECOND) for n in range(200)], artifact="cloudtrail")
    # e.g. SHA256SUMS.txt sitting beside flaws_cloudtrail_logs.tar
    case.stream(
        [rec("h0", host="", at=None, artifact="text", channel="", lane="other",
             summary="deadbeef  flaws_cloudtrail_logs.tar", columns={})],
        artifact="text",
    )
    with reader(case) as conn:
        found, asked = _statements(conn, lambda: lateral.hybrid_pivot(conn))
    assert found.items == ()
    assert found.scan.complete
    assert found.scan.rows_considered <= 5
    # Must not scan cloudtrail rows when the tiny non-cloud side yielded zero pivot keys
    cloud_scans = [sql for sql in asked if "FROM events" in sql and "cloudtrail" in sql]
    assert not cloud_scans, cloud_scans


def test_hybrid_pivot_still_links_when_text_file_contains_aws_key(case):
    case.stream(
        [_trail(n, at=T0 + n * SECOND, actor="arn:aws:iam::123456789012:user/admin",
                command_line=KEY if n == 5 else None) for n in range(20)],
        artifact="cloudtrail",
    )
    case.stream(
        [rec("k0", host="ws01", at=T0, artifact="text", channel="", lane="other",
             summary=f"export AWS_ACCESS_KEY_ID={KEY}", columns={})],
        artifact="text",
    )
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    assert any(p.bridge == "shared_identity" and p.value == KEY.lower() and p.corroborated_identity for p in found.items)


def test_7z_and_rar_archives_block_completeness_and_request_locked_archive(tmp_path):
    from casestrata.core.store import casedir
    ev_root = tmp_path / "orig"
    ev_root.mkdir()
    for name, data in {
        "SHA256SUMS.txt": b"abc123  dump.7z\n",
        "dump.7z": b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\x00" * 64,
        "extra.rar": b"Rar!\x1a\x07\x01\x00" + b"\x00" * 64,
        "fake.7z": b"\x89PNG\r\n\x1a\n" + b"\x00" * 64,
    }.items():
        (ev_root / name).write_bytes(data)
    cdir = tmp_path / "case"
    casedir.create(cdir)
    run_ingest_root(cdir, ev_root)
    with connect.open_evidence(cdir, "viewer") as ev, connect.open_analysis(cdir, "viewer") as an:
        rows = {
            lineage.rsplit("/", 1)[-1]: (state, reason)
            for lineage, state, reason in ev.execute("SELECT lineage, state, state_reason FROM streams").fetchall()
        }
        assert rows["dump.7z"] == ("blocked", "unsupported_archive")
        assert rows["extra.rar"] == ("blocked", "unsupported_archive")
        assert rows["fake.7z"] == ("unsupported", None)
        cov = coverage.measure(ev)
        assert cov.completeness == "incomplete"
        assert "lost:blocked" in cov.reasons
        reqs = expect.collection_requests(ev, an)
        codes = [r.code for r in reqs.items]
        assert "locked_archive" in codes
        assert "incomplete_ingest" not in codes
        locked_paths = [p for r in reqs.items if r.code == "locked_archive" for p in r.paths]
        assert any("dump.7z" in p for p in locked_paths)
        assert any("extra.rar" in p for p in locked_paths)
