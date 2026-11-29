"""The baseline artifact table and what a case's collection is made into (docs/spec/05_DESIGN_SPEC.md
6.1.2): by host, interpreted or not, what a collection tool usually gathers and is missing, and the
absence checks that must not say "absent" through what was not interpreted."""
import shutil

import pytest
import yaml

from casestrata.core import connect, expect, policy, scope
from casestrata.core.normalize import artifacts
from query_case import SECOND, T0, Case, reader, rec

HOUR = 3600 * SECOND


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


# (that every interpreted entry names a parser that exists is in test_core_evidence_standard.py)


def test_paths_are_matched_without_case_through_archives_and_url_encoding():
    table = artifacts.table()

    def ids(lineage):
        return {e.id for e in table.entries_for(artifacts.path_of(lineage), None)}
    assert {"registry_system", "shimcache", "bam"} <= ids("root:kape/C/Windows/System32/config/SYSTEM")
    assert "registry_ntuser" in ids("root:v/uploads/auto/C%3A/Users/bob/NTUSER.DAT")
    # as the ledger spells it: the lineage escapes the "%" of the upload's name (ids.py)
    from casestrata.core import ids as lineages
    assert "registry_ntuser" in ids(lineages.canonical_lineage("v", "uploads/auto/C%3A/Users/bob/NTUSER.DAT"))
    assert "mft" in ids(lineages.canonical_lineage("v", "uploads/ntfs/%5C%5C.%5CC%3A/%24MFT"))
    assert ids("root:x/c.zip!C/Windows/Prefetch/CMD.EXE-0BD30981.pf") == {"prefetch"}
    assert ids("root:u/uac.tar.gz!uac.tar![root]/var/log/auth.log.1") == {"syslog"}
    assert ids("root:x/notes/what.bin") == set()
    # a format told by content belongs to its entry wherever it is
    assert [e.id for e in table.entries_for("root:x/capture.bin", "pcap")] == ["pcap"]


@pytest.mark.parametrize("change, problem", [
    ({"status": "interpreted", "reader": None}, "reader"),
    ({"status": "unsupported", "reason": "", "reader": None}, "says why"),
    ({"paths": ["*/Upper"]}, "lower-case"),
    ({"os": "plan9"}, "os is one of"),
])
def test_a_table_entry_that_cannot_be_used_is_refused(tmp_path, change, problem):
    body = yaml.safe_load(artifacts.FILE.read_text(encoding="utf-8"))
    first = {k: v for k, v in body["artifacts"][0].items()}
    first.update(change)
    if first.get("reader") is None:
        first.pop("reader", None)
    body["artifacts"][0] = first
    path = tmp_path / "artifacts.yaml"
    path.write_text(yaml.safe_dump(body, allow_unicode=True), encoding="utf-8")
    with pytest.raises(artifacts.TableError, match=problem):
        artifacts.load(path)


def _parsed_by(case, stream_id, parser, version):
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE streams SET parser = ?, parser_version = ? WHERE stream_id = ?",
                          (parser, version, stream_id))


def _id(out):
    return out._stream.stream_id


def test_a_collection_is_shown_by_host_with_what_was_interpreted_and_what_was_not(case):
    hive = case.stream([rec("k1", artifact="registry", channel="system", columns={"event_code": "key"})],
                       artifact="registry", name="C/Windows/System32/config/SYSTEM")
    _parsed_by(case, _id(hive), "registry", "1")
    history = case.stream([rec("h1", host=None, artifact="text", channel="x", columns={})], artifact="text",
                          name="C/Users/bob/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt")
    _parsed_by(case, _id(history), "text", "1")
    case.stream([rec("n1", host=None, artifact="text", channel="x", columns={})], artifact="text",
                name="notes/what.bin")
    case.stream([rec("c1", host=None, artifact="csv", channel="x", columns={})], artifact="csv",
                name="2024-01-01T000000_CopyLog.csv")
    case.stream([rec("r1", host=None, artifact="text", channel="x", columns={})], artifact="text",
                name="C/$Recycle.Bin/S-1-5-21-1/$R1A2B3C.txt")
    with reader(case) as conn:
        found = scope.measure(conn)
    (host,) = found.hosts
    assert host.host == "ws01" and host.host_from_root   # the history file had no host: the root's one
    status = {i.id: i.status for i in host.items}
    assert status["registry_system"] == "interpreted"
    assert status["shimcache"] == status["bam"] == "not_interpreted"      # an older registry parser
    assert status["powershell_history"] == "not_interpreted"              # kept as plain text
    assert status["kape_logs"] == "not_interpreted"                       # read as plain CSV, not by kape_log
    assert status["recycle_bin_data"] == "raw_only"                       # kept as the file it is
    assert found.unclassified == 1 and found.unclassified_samples == ("root:kape/notes/what.bin",)
    (kape,) = found.collectors
    missing = {i.id for i in kape.missing}
    assert kape.collector == "kape" and "prefetch" in missing and "registry_system" not in missing
    _parsed_by(case, _id(hive), "registry", "2")
    with reader(case) as conn:
        assert scope.state(conn, "shimcache", "ws01") == "interpreted"
        assert scope.state(conn, "amcache", "ws01") is None   # nothing of it was collected


def _policy_needing(tmp_path, entry):
    folder = tmp_path / "p"
    shutil.copytree(policy.HERE, folder, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    body = {"schema": 1, "templates": [{
        "id": "t_needs", "title": "t", "source": "doc", "unit": {"artifact": "registry"},
        "predicate": {"event_code": ["bam"]}, "params": {"host": "host", "window": "time_range"},
        "logged_by_default": True, "needs": entry}]}
    (folder / "expectations" / "zz.yaml").write_text(yaml.safe_dump(body), encoding="utf-8")
    return policy.load(folder, origin="custom")


def test_what_was_collected_but_not_interpreted_is_never_absent(case, tmp_path):
    keys = [rec(f"k{i}", artifact="registry", channel="system", at=T0 + i * HOUR, columns={"event_code": "key"})
            for i in range(7)]
    hive = case.stream(keys, artifact="registry", name="C/Windows/System32/config/SYSTEM")
    _parsed_by(case, _id(hive), "registry", "1")
    custom = _policy_needing(tmp_path, "bam")
    params = {"host": "ws01", "from_us": T0 + 2 * HOUR, "to_us": T0 + 3 * HOUR}
    with reader(case) as conn:
        verdict = expect.evaluate(conn, "t_needs", params, custom)
    assert verdict.result == "unverifiable"
    (reason,) = [r for r in verdict.reasons if r["code"] == "not_interpreted"]
    assert reason["cond"] == "c" and reason["entry"] == "bam" and reason["status"] == "not_interpreted"
    _parsed_by(case, _id(hive), "registry", "2")
    with reader(case) as conn:
        verdict = expect.evaluate(conn, "t_needs", params, custom)
    assert "not_interpreted" not in {r["code"] for r in verdict.reasons}


def test_a_template_needing_an_entry_the_table_lacks_is_refused(tmp_path):
    with pytest.raises(policy.PolicyError, match="baseline artifact table"):
        _policy_needing(tmp_path, "no_such_entry")


def test_the_policy_hash_covers_the_artifact_table(tmp_path, monkeypatch):
    before = policy.load().policy_hash
    changed = tmp_path / "artifacts.yaml"
    changed.write_bytes(artifacts.FILE.read_bytes() + b"\n# changed\n")
    monkeypatch.setattr(artifacts, "FILE", changed)
    assert policy.load().policy_hash != before


def test_collection_requests_name_what_a_collection_tool_lacks_and_what_was_not_interpreted(case):
    hive = case.stream([rec("k1", artifact="registry", channel="system", columns={"event_code": "key"})],
                       artifact="registry", name="C/Windows/System32/config/SYSTEM")
    _parsed_by(case, _id(hive), "registry", "1")
    case.stream([rec("c1", host=None, artifact="csv", channel="x", columns={})], artifact="csv",
                name="2024-01-01T000000_CopyLog.csv")
    with reader(case) as conn:
        found = expect.collection_requests(conn)
    lines = {(i.code, i.artifact) for i in found.items}
    assert ("not_collected", "prefetch") in lines and ("not_collected", "registry_system") not in lines
    assert ("not_interpreted", "shimcache") in lines
    line = next(i for i in found.items if (i.code, i.artifact) == ("not_collected", "prefetch"))
    assert line.action == "collect" and line.paths == ("root:kape",) and line.refs == ("kape",)
