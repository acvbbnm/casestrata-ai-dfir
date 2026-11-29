"""What the collection tools write about the collection (Phase F13): KAPE's CopyLog, SkipLog and
ConsoleLog, Velociraptor's offline collection records, UAC's uac.log and hash_executables, and the
collection requests made of them (files not collected, changed after collection, left out)."""
import orjson
import pytest

from casestrata.core import connect, expect, normalize
from casestrata.core.parsers import ParseContext, registry
from casestrata.core.parsers import collector_logs as cl
from query_case import Case, reader, rec
from test_core_browsers import parse
from test_core_windows import records

NORM = normalize.default()


def typed(fields):
    got = NORM.apply(fields, "collector_log")
    return got, NORM.evidence_of(got.event_type)


def chosen(data: bytes, lineage: str) -> str | None:
    found = registry.choose(data[:4096], lineage.rsplit("/", 1)[-1], lineage=lineage).parser
    return found.name if found else None


def rows(parser, data, lineage):
    return records(parse(parser, data, lineage))


COPY = ("CopiedTimestamp,SourceFile,DestinationFile,FileSize,SourceFileSha1,DeferredCopy,CreatedOnUtc,ModifiedOnUtc,"
        "LastAccessedOnUtc,CopyDuration\n"
        "2026-11-22 10:10:12.1234567,C:\\Windows\\System32\\config\\SYSTEM,D:\\out\\C\\Windows\\System32\\config\\SYSTEM,"
        "12582912,0A4D55A8D778E5022FAB701977C5D840BBC486D0,True,2022-01-01 00:00:00,2022-10-22 10:11:12,2022-10-22 10:11:12,"
        "00:00:00.1\n").encode()


def test_the_copylog_gives_the_original_path_size_hash_and_times_of_each_file():
    lineage = "root:kape/2026-11-22T101010_CopyLog.csv"
    assert chosen(COPY, lineage) == "kape_log"
    (one,) = rows(cl.KapeLogParser(), COPY, lineage)
    got, kind = typed(one.fields)
    assert (got.event_type, kind, got.columns["file_path"], got.attrs["file_size"], got.attrs["sha1"]) == \
        ("file_collected", "presence", "C:\\Windows\\System32\\config\\SYSTEM", 12582912,
         "0a4d55a8d778e5022fab701977c5d840bbc486d0")
    assert [(t.kind, t.raw) for t in got.times] == [("collected", "2026-11-22 10:10:12.1234567"),
                                                    ("created", "2022-01-01 00:00:00"), ("modified", "2022-10-22 10:11:12"),
                                                    ("accessed", "2022-10-22 10:11:12")]
    assert cl.KapeLogParser().fields_of(one.raw, ParseContext(lineage, lineage.rsplit("/", 1)[-1], {})) is None
    assert cl.kape_lineage(lineage, one.fields["source"]) == "root:kape/c/windows/system32/config/system"


def test_the_skiplog_and_the_console_log():
    skip = (b"SkippedTimestamp,SourceFile,Reason\n2026-11-22 10:10:13,C:\\pagefile.sys,File is locked\n")
    (one,) = rows(cl.KapeLogParser(), skip, "root:kape/2026-11-22T101010_SkipLog.csv")
    got, kind = typed(one.fields)
    assert (got.event_type, kind, got.columns["file_path"], got.attrs["reason"]) == \
        ("file_not_collected", "collection_state", "C:\\pagefile.sys", "File is locked")
    console = b"KAPE version 1.3.0.2, Author: Eric Zimmerman\nCommand line: --tsource C: --tdest D:\\out --target KapeTriage\n"
    version, command = rows(cl.KapeLogParser(), console, "root:kape/2026-11-22T101010_ConsoleLog.txt")
    assert version.fields["tool_version"] == "1.3.0.2"
    got, kind = typed(command.fields)
    assert (got.event_type, kind, got.attrs["message"], got.times[0].kind, got.times[0].raw) == \
        ("collection_recorded", "collection_state", "KapeTriage", "collected", "2026-11-22T10:10:10")


def test_velociraptor_names_the_host_and_says_what_failed():
    client = orjson.dumps({"ClientId": "C.1234", "Hostname": "WS01", "Fqdn": "ws01.corp.example", "OS": "windows",
                           "Release": "Microsoft Windows 10 Pro"})
    assert chosen(client, "root:vr/client_info.json") == "velociraptor_meta"
    (one,) = rows(cl.VelociraptorMetaParser(), client, "root:vr/client_info.json")
    got, kind = typed(one.fields)
    assert (got.event_type, kind, got.host, got.attrs["workstation"], got.attrs["machine_id"]) == \
        ("collector_host", "collection_state", "ws01", "ws01", "c.1234")
    context = orjson.dumps({"session_id": "F.1", "start_time": 1669111810123456, "state": "FINISHED",
                            "artifacts_with_results": ["Windows.KapeFiles.Targets/All File Metadata"],
                            "total_collected_rows": 10, "total_uploaded_files": 3})
    (one,) = rows(cl.VelociraptorMetaParser(), context, "root:vr/collection_context.json")
    got, kind = typed(one.fields)
    assert (got.event_type, got.times[0].raw, got.attrs["message"]) == \
        ("collection_recorded", 1669111810123456, "Windows.KapeFiles.Targets/All File Metadata")
    log = (orjson.dumps({"_ts": 1669111811, "level": "DEFAULT", "message": "Starting collection"}) + b"\n" +
           orjson.dumps({"_ts": 1669111812, "level": "ERROR", "message": "Unable to open C:\\pagefile.sys"}) + b"\n")
    assert chosen(log, "root:vr/log.json") == "velociraptor_meta"
    start, error = rows(cl.VelociraptorMetaParser(), log, "root:vr/log.json")
    got, kind = typed(error.fields)
    assert (got.event_type, kind, got.times[0].raw) == ("collection_error", "collection_state", 1669111812_000000)
    assert typed(start.fields)[0].event_type is None
    upload = orjson.dumps({"Timestamp": 1669111813, "vfs_path": "C:/Windows/System32/config/SYSTEM", "file_size": 12582912})
    (one,) = rows(cl.VelociraptorMetaParser(), upload + b"\n", "root:vr/uploads.json")
    assert typed(one.fields)[0].event_type == "file_collected"
    # a log.json of another tool is not taken for Velociraptor's
    assert chosen(orjson.dumps({"time": "x", "msg": "y"}) + b"\n", "root:other/log.json") != "velociraptor_meta"


UAC = "root:u/uac-web01-linux-20221022101112"


def test_uac_log_and_hash_executables():
    data = (b"2022-10-22 10:11:12 +0900 INFO UAC (Unix-like Artifacts Collector) 2.7.0\n"
            b"2022-10-22 10:11:12 +0900 INFO Hostname: web01\n"
            b"2022-10-22 10:11:12 +0900 INFO Profile: ir_triage\n"
            b"2022-10-22 10:11:30 +0900 ERROR Command exited with status 127: lsof -nPl\n")
    lineage = f"{UAC}/uac.log"
    assert chosen(data, lineage) == "uac_log"
    start, host, profile, error = rows(cl.UacLogParser(), data, lineage)
    got, kind = typed(start.fields)
    assert (got.event_type, got.attrs["tool_version"], got.times[0].raw) == ("collection_recorded", "2.7.0",
                                                                            "2022-10-22T10:11:12+09:00")
    got, kind = typed(host.fields)
    assert (got.event_type, got.host, got.attrs["workstation"]) == ("collector_host", "web01", "web01")
    assert typed(profile.fields)[0].event_type is None
    got, kind = typed(error.fields)
    assert (got.event_type, kind, got.attrs["message"]) == ("collection_error", "collection_state",
                                                            "Command exited with status 127: lsof -nPl")
    hashes = b"d41d8cd98f00b204e9800998ecf8427e  /usr/bin/.x/miner\n"
    lineage = f"{UAC}/hash_executables/hash_executables.md5"
    assert chosen(hashes, lineage) == "hash_list"
    (one,) = rows(cl.HashListParser(), hashes, lineage)
    got, kind = typed(one.fields)
    assert (got.event_type, kind, got.columns["file_path"], got.attrs["md5"], got.host, got.times[0].raw) == \
        ("file_hashed", "presence", "/usr/bin/.x/miner", "d41d8cd98f00b204e9800998ecf8427e", "web01", "2022-10-22T10:11:12")


# --- what is asked for ---------------------------------------------------------------------------------------

@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def _codes(case):
    with reader(case) as conn:
        return {(i.code, i.artifact) for i in expect.collection_requests(conn).items}


def _copied(ref, path, size):
    return rec(ref, artifact="collector_log", channel="kape", lane="file", summary="copied",
               columns={"event_code": "copied", "event_type": "file_collected", "file_path": path}, attrs={"file_size": size})


def test_the_collection_tools_records_make_requests(case):
    case.stream([rec("x", artifact="evtx")])
    # Case writes "stream <n>" into each stream: 8 bytes
    case.stream([rec("s", artifact="registry")], artifact="registry", name="C/Windows/System32/config/SYSTEM")
    case.stream([rec("o", artifact="registry")], artifact="registry", name="C/Windows/System32/config/SOFTWARE")
    log = case.stream([_copied("1", r"C:\Windows\System32\config\SYSTEM", 8),
                       _copied("2", r"C:\Windows\System32\config\SOFTWARE", 999),
                       _copied("3", r"C:\Windows\System32\config\SAM", 65536)],
                      artifact="collector_log", name="2026-11-22T101010_CopyLog.csv")
    skipped = case.stream([rec("k", artifact="collector_log", channel="kape", lane="file", summary="skipped",
                               columns={"event_code": "skipped", "event_type": "file_not_collected",
                                        "file_path": r"C:\pagefile.sys"})],
                          artifact="collector_log", name="2026-11-22T101010_SkipLog.csv")
    with connect.immediate(case.conn):
        case.conn.execute("UPDATE streams SET parser = 'kape_log' WHERE stream_id IN (?, ?)",
                          (log._stream.stream_id, skipped._stream.stream_id))
    with reader(case) as conn:
        found = {(i.code, i.paths[0] if i.paths else None) for i in expect.collection_requests(conn).items
                 if i.artifact == "collector_log"}
    assert found == {("collection_failed", "root:kape/2026-11-22T101010_SkipLog.csv"),
                     ("collected_file_changed", "root:kape/C/Windows/System32/config/SOFTWARE"),
                     ("collected_file_missing", "root:kape/2026-11-22T101010_CopyLog.csv")}
