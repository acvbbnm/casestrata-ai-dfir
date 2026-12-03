"""The bench tool runs against the real schema and counts what it says it counts.

Speed is not asserted here (that is what running scripts/bench_core.py on the reference PC is
for). A small N keeps the tool from rotting when the schema or the connection factory changes.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "bench_core.py"
N = 600


@pytest.fixture(scope="module")
def bench():
    spec = importlib.util.spec_from_file_location("bench_core", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["bench_core"] = module
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop("bench_core", None)


@pytest.fixture(scope="module")
def results(bench, tmp_path_factory):
    out = tmp_path_factory.mktemp("bench")
    report = out / "result.json"
    found = bench.main(["--out", str(out), "--n", str(N), "--json", str(report)])
    assert json.loads(report.read_text(encoding="utf-8")) == found
    assert [p.name for p in out.iterdir()] == ["result.json"]  # the case folders are removed afterwards
    return found


def test_every_number_the_spec_table_quotes_is_produced(bench, results):
    produced = set(results["sizes"]) | set(results["ingest"]) | set(results["fs"])
    assert set(bench.REFERENCE) <= produced
    assert set(results["environment"]) == {"python", "sqlite", "os", "machine", "cpu_count"}
    # 0007: ev_type, ev_lane; 0009: ev_artifact_ts, ev_session_ts, ev_untimed
    assert len(results["sizes"]["index_bytes"]) == len(bench.EVENT_INDEXES) == 20
    for mode in ("sizes", "ingest", "fs"):
        assert results[mode]["n"] == N and "case_dir" not in results[mode]


def test_storage_breakdown_adds_up(results):
    sizes = results["sizes"]
    assert sizes["indexes_bytes"] == sum(sizes["index_bytes"].values())
    assert 0 < sizes["raw_bytes"] < sizes["raw_json_bytes"]  # the payloads are compressed
    assert min(sizes["events_bytes"], sizes["fts_bytes"], sizes["file_bytes"]) > 0


def test_queries_agree_with_a_count_over_the_generated_data(bench, results):
    data = bench.build(N, "any-case")  # same seed, so the same records
    visible = [(ts, host, cols) for ts, host, stream, cols in data.events if stream != bench.STREAMS]
    timed = [(ts, host, cols) for ts, host, cols in visible if cols["artifact"] != "syslog"]
    low, middle = data.events[0][0], data.events[N // 2][0]
    queries = results["sizes"]["queries"]
    assert queries["count_time_window"]["result"] == sum(1 for ts, _, _ in timed if low <= ts <= middle)
    assert queries["count_target_account"]["result"] == sum(1 for _, _, c in visible if c["target"] == bench.USERS[5])
    assert queries["count_logon_type"]["result"] == sum(
        1 for _, _, c in visible if c["artifact"] == "security" and c["code"] == "4624" and c["logon_type"] == 10)
    host = data.hosts["ws-003"]
    in_window = sum(1 for ts, h, _ in timed if h == host and low <= ts <= middle)
    assert queries["count_host_time"]["result"] == in_window
    assert queries["first_page_host_time"]["result"] == min(in_window, 200)
    assert queries["full_scan_attr"]["result"] == 0  # the generator only writes Kerberos logons
    syslog = sum(1 for _, _, _, c in data.events if c["artifact"] == "syslog")
    assert 0 < results["sizes"]["phrase_hits"] <= results["sizes"]["phrase_candidates"] <= syslog
    assert results["sizes"]["cleanup_unsealed_events"] == sum(1 for *_, s, _ in data.events if s == bench.STREAMS)


def test_syslog_lines_never_get_a_utc_value(bench):
    data = bench.build(200, "any-case")
    for row in data.event_rows:
        utc, naive, basis, conf, artifact = row[7], row[8], row[12], row[13], row[16]
        assert (utc is None) == (artifact == "syslog") == (conf == "ambiguous")
        assert (naive is None) != (utc is None)
        assert basis == ("unknown" if artifact == "syslog" else "utc_by_format")


def test_generated_ids_are_the_real_deterministic_ids(bench):
    first, second = bench.build(120, "case-a"), bench.build(120, "case-a")
    other = bench.build(120, "case-b")
    assert [row[1] for row in first.event_rows] == [row[1] for row in second.event_rows]
    assert first.streams == second.streams
    assert first.streams[0][1] != other.streams[0][1]  # case_uid is a material of the stream id
    assert len({row[1] for row in first.event_rows}) == 120


def test_too_small_a_run_is_refused(bench, tmp_path):
    with pytest.raises(SystemExit):
        bench.main(["--out", str(tmp_path), "--n", "10"])
