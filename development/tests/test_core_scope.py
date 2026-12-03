"""The baseline artifact table and what a case's collection is made into (docs/spec/05_DESIGN_SPEC.md
6.1.2): by host, interpreted or not, what a collection tool usually gathers and is missing, and the
absence checks that must not say "absent" through what was not interpreted."""
import shutil
from contextlib import closing
from pathlib import Path

import pytest
import yaml

from casestrata.core import connect, expect, policy, scope
from casestrata.core.ingest import writer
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
    ({"along": "yes"}, "along is true or false"),
    ({"kinds": ["k"], "along": True}, "no records of its own"),
    ({"status": "unsupported", "reason": "x", "reader": None, "kept": True, "kinds": ["k"]},
     "what an interpreted artifact gives"),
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
    hive = case.stream([rec("k1", artifact="registry", channel="system",
                            columns={"event_code": "key", "event_type": "registry_key_written"}),
                        rec("s1", artifact="registry", channel="system",
                            columns={"event_code": "shimcache", "event_type": "file_listed_in_shimcache"})],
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
        assert scope.state(conn, "bam", "ws01") == "no_records"     # read, and no BAM key in that hive
        assert scope.state(conn, "amcache", "ws01") is None   # nothing of it was collected


def test_interpreted_is_a_typed_record_of_the_entry_not_a_file_that_was_read(case):
    # 6.1.2: what can be cited and adopted as evidence of a kind came of it; being read is not
    pslist = case.stream([rec("p1", artifact="velociraptor", channel="Windows.System.Pslist",
                              columns={"event_code": "process", "event_type": "process_listed"})],
                         artifact="velociraptor", name="results/Windows.System.Pslist.json")
    custom = case.stream([rec("r1", artifact="velociraptor", channel="Custom.Thing", columns={"event_code": "row"})],
                         artifact="velociraptor", name="results/Custom.Thing.json")
    lone = case.stream([rec("r2", host="ws02", artifact="velociraptor", channel="Custom.Other",
                            columns={"event_code": "row"})], artifact="velociraptor", name="results/Custom.Other.json")
    log = case.stream([], artifact="registry", name="C/Windows/System32/config/SYSTEM.LOG1")
    for out, parser in ((pslist, "velociraptor"), (custom, "velociraptor"), (lone, "velociraptor"), (log, "registry")):
        _parsed_by(case, _id(out), parser, "9")
    with reader(case) as conn:
        found = scope.measure(conn)
    items = {(h.host, i.id): i for h in found.hosts for i in h.items}
    results = items[("ws01", "velociraptor_results")]
    assert (results.status, results.streams, results.untyped) == ("interpreted", 2, 1)   # one file is search only
    alone = items[("ws02", "velociraptor_results")]
    assert (alone.status, alone.untyped) == ("untyped", 1)
    assert found.counts["untyped"] == 1
    # a transaction log is read with its hive and gives nothing of its own (two hosts: its host is unknown)
    assert items[("", "registry_logs")].status == "interpreted" and items[("", "registry_logs")].untyped == 0


@pytest.mark.parametrize("bam, code, action", [
    (None, "no_records", "not_by_collection"),      # a SYSTEM hive of Windows 7 has no BAM key
    ({"event_code": "bam"}, "untyped", "tool"),     # the entry's records came, none of them typed
])
def test_a_file_read_without_a_typed_record_of_the_kind_is_no_absence(case, tmp_path, bam, code, action):
    keys = [rec(f"k{i}", artifact="registry", channel="system", at=T0 + i * HOUR,
                columns={"event_code": "key", "event_type": "registry_key_written"}) for i in range(7)]
    if bam:
        keys.append(rec("b1", artifact="registry", channel="system", at=T0, columns=bam))
    hive = case.stream(keys, artifact="registry", name="C/Windows/System32/config/SYSTEM")
    _parsed_by(case, _id(hive), "registry", "2")
    custom = _policy_needing(tmp_path, "bam")
    params = {"host": "ws01", "from_us": T0 + 2 * HOUR, "to_us": T0 + 3 * HOUR}
    with reader(case) as conn:
        verdict = expect.evaluate(conn, "t_needs", params, custom)
        asked = {i.code for i in expect.collection_requests(conn).items}
    assert verdict.result == "unverifiable"
    (reason,) = [r for r in verdict.reasons if r["code"] == code]
    assert reason["cond"] == "c" and reason["entry"] == "bam" and reason["status"] == code
    assert "not_interpreted" not in {r["code"] for r in verdict.reasons}
    assert custom.actions[code].action == action
    # an untyped file asks for a tool; a file with none of the kind in it asks nothing of the collection
    assert (code in asked) == (code == "untyped")


@pytest.mark.parametrize("damaged", ["partial", "failed_copy"])
def test_nothing_of_the_kind_from_a_hive_not_read_through_is_lost_not_no_records(case, tmp_path, damaged):
    # 9.6: no_records is a file read with none of the kind in it. A hive its parser could not read to the
    # end (partial), or a shadow copy of it that failed, may be where the BAM key was
    keys = [rec(f"k{i}", artifact="registry", channel="system", at=T0 + i * HOUR,
                columns={"event_code": "key", "event_type": "registry_key_written"}) for i in range(7)]
    hive = case.stream(keys, artifact="registry", lost=1 if damaged == "partial" else 0,
                       name="C/Windows/System32/config/SYSTEM")
    _parsed_by(case, _id(hive), "registry", "2")
    if damaged == "failed_copy":
        copy = case.open("registry", name="HarddiskVolumeShadowCopy1/Windows/System32/config/SYSTEM")
        writer.abandon(case.conn, copy._stream.stream_id, "failed", "worker_died")
    custom = _policy_needing(tmp_path, "bam")
    params = {"host": "ws01", "from_us": T0 + 2 * HOUR, "to_us": T0 + 3 * HOUR}
    with reader(case) as conn:
        assert scope.state(conn, "bam", "ws01") == "lost"
        verdict = expect.evaluate(conn, "t_needs", params, custom)
    codes = {r["code"] for r in verdict.reasons}
    assert verdict.result == "unverifiable" and "incomplete_ingest" in codes and "no_records" not in codes


def test_a_database_its_parser_could_not_read_is_lost_and_says_so(case):
    # a SRUDB.dat the ese parser could not read (damaged, over its size limit): one lost, nothing out
    case.stream([rec("e1")], artifact="evtx", name="C/Windows/System32/winevt/Logs/Security.evtx")
    srum = case.stream([], artifact="ese", lost=1, name="C/Windows/System32/sru/SRUDB.dat")
    from casestrata.core.parsers.ese_artifacts import EseParser
    _parsed_by(case, _id(srum), "ese", EseParser.version)   # the version the table of artifacts reads as interpreted
    with reader(case) as conn:
        assert scope.state(conn, "srum", "ws01") == "lost"
        verdict = expect.evaluate(conn, "win_srum_network", {"host": "ws01", "from_us": T0, "to_us": T0 + HOUR})
    assert [(r["code"], r.get("why")) for r in verdict.reasons] == [("incomplete_ingest", "lost")]


def test_file_system_rows_are_what_an_mft_and_a_usn_journal_give(tmp_path):
    # $MFT and $J make fs_rows and usn_rows, not events: those are their records (6.1.2)
    from test_core_fs import fed, sample_j, sample_mft
    from casestrata.core.accessor import roots
    from casestrata.core.parsers.mft import MftParser
    from casestrata.core.parsers.usn import UsnParser
    from casestrata.core.store import casedir
    case_dir = tmp_path / "case"
    casedir.create(case_dir, "case-0001")
    (tmp_path / "ev").mkdir()
    with closing(connect.open_evidence(case_dir, "engine")) as conn:
        conn.root = roots.register_root(conn, case_dir, tmp_path / "ev", "kape", source_class="collection",
                                        approval_uid="apr_1")
        fed(conn, sample_mft(), "C/$MFT", MftParser())
        fed(conn, sample_j(), "C/$Extend/$J", UsnParser())
        found = scope.measure(conn)
    assert {(i.id, i.status) for h in found.hosts for i in h.items} == {("mft", "interpreted"),
                                                                        ("usn_journal", "interpreted")}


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
            for i in range(7)] + [rec("b1", artifact="registry", channel="system", at=T0, lane="process",
                                      columns={"event_code": "bam", "event_type": "process_executed"})]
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


# --- the table is looked up by what a match must hold; the patterns still decide ---------------------

COLLECTIONS = Path(__file__).parent / "collections"


def _made_of(pattern, fill):
    """A path a glob matches: ``*`` as ``fill``, ``?`` as a character."""
    return pattern.replace("*", fill).replace("?", "7")


def test_the_entries_of_a_path_are_those_trying_every_pattern_gives():
    table = artifacts.table()
    globs = [p for e in table.entries for p in e.paths] + [m for c in table.collectors for m in c.marks]
    paths = set()
    for tool in ("kape", "uac", "velociraptor", "cylr"):
        for line in (COLLECTIONS / f"{tool}.txt").read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                paths.add(artifacts.path_of(f"root:{tool}/{line.partition(chr(9))[0]}"))
    for glob in globs:
        for fill in ("", "x", "a/b", "root:r/disk.e01/p2/c", "a.b/c.d"):
            made = _made_of(glob, fill)
            # what it matches, what it nearly does, and the same inside a disk image and a ZIP
            paths |= {made, made[:-1], made + "x", made.replace("/", "/x", 1), made.replace(".", "_"),
                      "root:image/disk.e01/p2/" + made, "root:k/c.zip/" + made + "/more"}
    assert len(paths) > 5000
    parsers = sorted({name for e in table.entries for name in e.parsers})
    asked = [(path, None) for path in sorted(paths)] + [(path, parser) for path in sorted(paths)[::97]
                                                       for parser in parsers]
    held = 0
    for path, parser in asked:
        entries, tools = table.held_by(path, parser)
        assert [e.id for e in entries] == [e.id for e in table.entries if e.holds(path, parser)], (path, parser)
        assert [c.id for c in tools] == [c.id for c in table.collectors if c.pattern.fullmatch(path)], path
        assert table.entries_for(path, parser) == entries
        held += len(entries)
    assert held > len(globs)
    for entry in table.entries:   # and each pattern finds its own entry
        for glob in entry.paths:
            assert entry in table.entries_for(_made_of(glob, "x"), None), glob
    assert table.entry("prefetch").id == "prefetch" and table.entry("no_such_entry") is None


@pytest.mark.parametrize("glob, anchor", [
    ("*/windows/prefetch/*.pf", ("name", "prefetch")),       # a folder of its own
    ("*/ntuser.dat", ("name", "ntuser.dat")),
    ("*.evtx", ("ext", ".evtx")),
    ("*_copylog.csv", ("ext", ".csv")),
    ("*.e0?", ("end", (4, ".e0"))),                          # how it ends: a segment of a split image
    ("*.e01/p??", ("end", (8, ".e01/p"))),                   # a partition of an image, not a file inside it
    ("*/ntuser.dat.log*", ("text", "/ntuser.dat.log")),
    ("*zscaler*", ("text", "zscaler")),
    ("*", ("text", "")),                                     # nothing to tell it by: always tried
])
def test_a_pattern_is_found_by_what_every_match_of_it_holds(glob, anchor):
    assert artifacts._anchor(glob) == anchor


def test_a_file_inside_a_disk_image_is_tried_against_no_pattern_it_cannot_match():
    # every file of an image has ".e01/p2/" in its path: told by that text, the two image entries would be
    # tried against hundreds of thousands of files each time the scope is asked for
    finder = artifacts.table()._finder
    assert finder.candidates("root:k/disk.e01/p2/windows/notepad.exe") == ()
    assert finder.candidates("root:k/disk.e01/p2/program files/app/readme.md") == ()
    found = {e.id for e in artifacts.table().entries_for("root:k/disk.e01/p2", None)}
    assert found == {"disk_image_partitions"}


def _asked(conn, run):
    """What ``run`` gave, and how many times the events were asked for it."""
    seen = []
    conn.set_trace_callback(lambda sql: seen.append(sql) if "FROM events WHERE stream_id" in sql else None)
    try:
        return run(), len(seen)
    finally:
        conn.set_trace_callback(None)


def _results_status(conn):
    (host,) = scope.measure(conn).hosts
    return {i.id: i.status for i in host.items}["velociraptor_results"]


def test_what_a_sealed_stream_gave_is_asked_once_and_again_after_a_revision(case):
    # an untyped stream is a pass over all of its rows: asked once a process, not each time the scope is
    custom = case.stream([rec("r1", artifact="velociraptor", channel="Custom.Thing", columns={"event_code": "row"})],
                         artifact="velociraptor", name="results/Custom.Thing.json")
    _parsed_by(case, _id(custom), "velociraptor", "9")
    with reader(case) as conn:
        status, asked = _asked(conn, lambda: _results_status(conn))
        assert status == "untyped" and asked
        assert _asked(conn, lambda: _results_status(conn)) == ("untyped", 0)
    with reader(case) as conn:   # another connection of the process
        assert _asked(conn, lambda: _results_status(conn)) == ("untyped", 0)
        assert _asked(conn, lambda: scope.state(conn, "velociraptor_results", "ws01")) == ("untyped", 0)
    # a renormalization gives the events their types anew, and says so with a revision
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE events SET event_type = 'process_listed' WHERE stream_id = ?", (_id(custom),))
        case.conn.execute("INSERT INTO interp_revisions (kind, scope_json, params_json, norm_hash, started_at, "
                          "finished_at) VALUES ('renormalize', '{}', '{}', zeroblob(32), 'then', 'now')")
    with reader(case) as conn:
        status, asked = _asked(conn, lambda: _results_status(conn))
        assert status == "interpreted" and asked
        assert _asked(conn, lambda: _results_status(conn)) == ("interpreted", 0)


def test_nothing_is_kept_while_a_revision_runs_and_a_stream_read_again_is_asked_again(case):
    custom = case.stream([rec("r1", artifact="velociraptor", channel="Custom.Thing", columns={"event_code": "row"})],
                         artifact="velociraptor", name="results/Custom.Thing.json")
    _parsed_by(case, _id(custom), "velociraptor", "9")
    with reader(case) as conn:
        assert _results_status(conn) == "untyped"
    # read again (its attempts went up): what the reading before gave says nothing of this one
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE events SET event_type = 'process_listed' WHERE stream_id = ?", (_id(custom),))
        case.conn.execute("UPDATE streams SET attempts = attempts + 1 WHERE stream_id = ?", (_id(custom),))
    with reader(case) as conn:
        assert _results_status(conn) == "interpreted"
    # a renormalization under way changes its streams one after another: each answer is asked for
    with connect.immediate(case.conn):
        case.conn.execute("INSERT INTO interp_revisions (kind, scope_json, params_json, norm_hash, started_at) "
                          "VALUES ('renormalize', '{}', '{}', zeroblob(32), 'then')")
    with reader(case) as conn:
        assert _asked(conn, lambda: _results_status(conn))[1] and _asked(conn, lambda: _results_status(conn))[1]
        with connect.immediate(case.conn):
            case.conn.execute("UPDATE events SET event_type = NULL WHERE stream_id = ?", (_id(custom),))
    with reader(case) as conn:
        assert _results_status(conn) == "untyped"
