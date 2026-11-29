"""Storage and speed bench of the core schema (docs/spec/05_DESIGN_SPEC.md 7.5, 17.1).

    .venv\\Scripts\\python.exe scripts/bench_core.py --out <local folder> [--n 200000] [--mode all]

Loads N synthetic events into a real case folder (created by casedir, opened through the
connection factory) and reports what the design numbers in 7.5 were taken from:

    sizes   bytes per table and per index, query timings, cleanup of an unsealed stream
    ingest  insert throughput with all indexes and the full-text index maintained
    fs      fs_rows size, insert throughput and lookups

What this is not: the Phase B gate (17.2: one million events, a real case, p95 over 30 runs).
The data is synthetic and more repetitive than real logs, payloads are zlib (level 6, preset
dictionary) because zstandard is not a dependency yet, timings are warm-cache best of three,
and "per 1M" is a straight multiplication from N.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import zlib
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from casestrata.core import CORE_VERSION, connect, ids  # noqa: E402
from casestrata.core.store import casedir, schema  # noqa: E402

NOW = "2026-11-27T00:00:00Z"
STREAMS = 60
BATCH = 5000
BASE_US = 1_790_000_000_000_000
HOSTS = [f"ws-{i:03d}.corp.example.local" for i in range(40)] + [
    f"srv-{n}.corp.example.local" for n in ("dc01", "dc02", "file01", "web01", "sql01")]
USERS = [f"corp\\user{i:03d}" for i in range(300)] + ["corp\\administrator", "nt authority\\system", "corp\\svc_backup"]
PROCS = ["powershell.exe", "cmd.exe", "svchost.exe", "rundll32.exe", "chrome.exe", "msedge.exe", "wmiprvse.exe",
         "python.exe", "lsass.exe", "services.exe", "conhost.exe", "taskhostw.exe"]
DIRS = ["C:\\Windows\\System32", "C:\\Users\\user\\AppData\\Local\\Temp", "C:\\Program Files\\Vendor\\App",
        "C:\\ProgramData\\Updater", "C:\\Users\\Public"]
CHANNEL = {"sysmon": "Sysmon", "security": "Security", "syslog": "auth"}
EVENT_INDEXES = re.findall(r"^CREATE (?:UNIQUE )?INDEX (ev_\w+) .*?;", schema.ddl("evidence"), flags=re.M)
INSERT_EVENT = "insert into events values(" + ",".join("?" * 41) + ")"
INSERT_RAW = "insert into records_raw values(?,?,?,?)"
INSERT_FTS = "insert into raw_fts(rowid, text) values(?,?)"
VISIBLE = " and {0}stream_id not in (select stream_id from streams where sealed=0)"

# docs/spec/05_DESIGN_SPEC.md 7.5, R2 column, measured at N=200,000 on the reference PC.
REFERENCE = {
    "per_1m_events_gb": 0.41, "per_1m_raw_gb": 0.17, "per_1m_indexes_gb": 0.24, "per_1m_fts_gb": 0.15,
    "per_1m_total_gb": 0.97, "count_target_account_ms": 0.1, "count_logon_type_ms": "13~31",
    "full_scan_attr_ms": "94~272", "first_page_host_time_ms": 0.2, "phrase_verify_rows_per_s": "59,000~190,000",
    "ingest_cache_256mb_per_s": 6037, "ingest_default_cache_per_s": 2475, "cleanup_unsealed_s": 0.9,
    "fs_per_1m_gb": 0.34, "fs_insert_per_s": "9,400~11,800",
}


# --- synthetic data ------------------------------------------------------------------------------

def _guid(rng: random.Random) -> str:
    h = "%032x" % rng.getrandbits(128)
    return f"{{{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}}}"


def synth_event(i: int, rng: random.Random) -> tuple[int, str, dict, dict]:
    """One record: Sysmon 1 (30%), Security 4624/4634/4688/4672 (45%), sshd failure line (25%)."""
    ts = BASE_US + i * 137_000 + rng.randint(0, 99_999)
    host, user, proc, r = rng.choice(HOSTS), rng.choice(USERS), rng.choice(PROCS), rng.random()
    iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts / 1e6)) + ".%06dZ" % (ts % 1_000_000)
    if r < 0.30:
        img = rng.choice(DIRS) + "\\" + proc
        cmd = (f'"{img}" -nop -w hidden -enc {hashlib.sha256(str(i).encode()).hexdigest()[:rng.randint(8, 48)]}'
               f" /c {rng.choice(DIRS)}\\job{rng.randint(1, 5000)}.dat")
        data = {"RuleName": "-", "UtcTime": iso, "ProcessGuid": _guid(rng), "ProcessId": rng.randint(500, 60000),
                "Image": img, "FileVersion": "10.0.26100.1", "Description": "Windows Command Processor",
                "Product": "Microsoft Windows Operating System", "Company": "Microsoft Corporation",
                "OriginalFileName": proc, "CommandLine": cmd, "CurrentDirectory": rng.choice(DIRS) + "\\",
                "User": user, "LogonGuid": _guid(rng), "LogonId": hex(rng.getrandbits(28)),
                "TerminalSessionId": rng.randint(0, 3), "IntegrityLevel": "High",
                "Hashes": "SHA256=" + hashlib.sha256(proc.encode()).hexdigest().upper(),
                "ParentProcessGuid": _guid(rng), "ParentProcessId": rng.randint(500, 60000),
                "ParentImage": rng.choice(DIRS) + "\\" + rng.choice(PROCS),
                "ParentCommandLine": rng.choice(PROCS) + " -k netsvcs -p", "ParentUser": user}
        raw = {"Event": {"System": {
            "Provider": {"Name": "Microsoft-Windows-Sysmon", "Guid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"},
            "EventID": 1, "Version": 5, "Level": 4, "Task": 1, "Opcode": 0, "Keywords": "0x8000000000000000",
            "TimeCreated": {"SystemTime": iso}, "EventRecordID": i,
            "Execution": {"ProcessID": rng.randint(500, 9000), "ThreadID": rng.randint(500, 9000)},
            "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": host,
            "Security": {"UserID": "S-1-5-18"}}, "EventData": data}}
        cols = dict(artifact="sysmon", code="1", lane="process", actor=user, target=None, src=None, proc=proc,
                    pid=data["ProcessId"], path=img, cmd=cmd, session=data["LogonId"],
                    parent=data["ParentImage"].rsplit("\\", 1)[-1], file_hash=data["Hashes"].split("=", 1)[1].lower(),
                    logon_type=None, attrs={"integrity_level": data["IntegrityLevel"],
                                            "parent_command_line": data["ParentCommandLine"],
                                            "original_file_name": data["OriginalFileName"]})
    elif r < 0.75:
        code = rng.choice([4624, 4624, 4634, 4688, 4672])
        ip = f"10.{rng.randint(0, 3)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        data = {"SubjectUserSid": "S-1-5-18", "SubjectUserName": host.split(".")[0].upper() + "$",
                "SubjectDomainName": "CORP", "SubjectLogonId": "0x3e7",
                "TargetUserSid": "S-1-5-21-1004336348-1177238915-682003330-" + str(rng.randint(1000, 9000)),
                "TargetUserName": user.split("\\")[1], "TargetDomainName": "CORP",
                "TargetLogonId": hex(rng.getrandbits(28)), "LogonType": rng.choice([2, 3, 3, 3, 5, 10]),
                "LogonProcessName": "Kerberos", "AuthenticationPackageName": "Kerberos", "WorkstationName": "-",
                "LogonGuid": _guid(rng), "TransmittedServices": "-", "LmPackageName": "-", "KeyLength": 0,
                "ProcessId": "0x0", "ProcessName": "-", "IpAddress": ip, "IpPort": rng.randint(49152, 65535),
                "ImpersonationLevel": "%%1833", "ElevatedToken": "%%1842"}
        raw = {"Event": {"System": {
            "Provider": {"Name": "Microsoft-Windows-Security-Auditing",
                         "Guid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"},
            "EventID": code, "Version": 2, "Level": 0, "Task": 12544, "Opcode": 0, "Keywords": "0x8020000000000000",
            "TimeCreated": {"SystemTime": iso}, "EventRecordID": i, "Correlation": {"ActivityID": _guid(rng)},
            "Execution": {"ProcessID": 780, "ThreadID": rng.randint(500, 9000)}, "Channel": "Security",
            "Computer": host}, "EventData": data}}
        cols = dict(artifact="security", code=str(code), lane="auth", actor="nt authority\\system", target=user,
                    src=ip, proc=None, pid=None, path=None, cmd=None, session=data["TargetLogonId"], parent=None,
                    file_hash=None, logon_type=data["LogonType"],
                    attrs={"auth_package": data["AuthenticationPackageName"],
                           "logon_process": data["LogonProcessName"], "target_sid": data["TargetUserSid"]})
    else:
        ip = f"203.0.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        msg = (f"Failed password for invalid user {rng.choice(['admin', 'root', 'oracle', 'test', 'ubuntu'])}"
               f" from {ip} port {rng.randint(1024, 65535)} ssh2")
        raw = {"line_no": i, "program": "sshd", "host": "web01", "message": msg,
               "raw": f"Nov 27 10:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d} web01"
                      f" sshd[{rng.randint(1000, 30000)}]: {msg}"}
        host = "srv-web01.corp.example.local"
        cols = dict(artifact="syslog", code="sshd_failed_password", lane="auth", actor=None, target=None, src=ip,
                    proc="sshd", pid=None, path=None, cmd=None, session=None, parent=None, file_hash=None,
                    logon_type=None, attrs=None)
    return ts, host, raw, cols


def _flatten(value, out: list[str]) -> None:
    if isinstance(value, dict):
        for item in value.values():
            _flatten(item, out)
    elif isinstance(value, list):
        for item in value:
            _flatten(item, out)
    elif value is not None:
        out.append(str(value))


@dataclass
class Dataset:
    n: int
    case_uid: str
    raw_bytes: int = 0
    events: list = field(default_factory=list)      # (ts, host, cols) for ground truth
    event_rows: list = field(default_factory=list)
    raw_rows: list = field(default_factory=list)
    fts_rows: list = field(default_factory=list)
    hosts: dict = field(default_factory=dict)       # short name -> host_id
    dicts: dict = field(default_factory=dict)       # artifact -> (dict_id, bytes)
    units: dict = field(default_factory=dict)       # (host_id, artifact, channel) -> unit_id
    streams: list = field(default_factory=list)     # (stream_id, stream_uid, lineage, sha256)


def build(n: int, case_uid: str, seed: int = 7) -> Dataset:
    """Generate N records and the rows the engine would write for them."""
    rng = random.Random(seed)
    data = Dataset(n, case_uid)
    generated = [synth_event(i, rng) for i in range(n)]
    plain = [json.dumps(raw, separators=(",", ":"), ensure_ascii=False).encode() for _, _, raw, _ in generated]
    data.raw_bytes = sum(map(len, plain))
    data.hosts = {name.split(".")[0]: i + 1 for i, name in enumerate(sorted(HOSTS))}
    by_artifact: dict[str, list[bytes]] = {}
    for (_, _, _, cols), payload in zip(generated, plain):
        by_artifact.setdefault(cols["artifact"], []).append(payload)
    # Preset dictionary per artifact: the tail of the first 40 records (17.1).
    data.dicts = {a: (k, b"".join(p[:40])[-32768:]) for k, (a, p) in enumerate(sorted(by_artifact.items()), 1)}
    for s in range(1, STREAMS + 1):
        lineage = ids.canonical_lineage("bench", f"logs/part{s:03d}.jsonl")
        sha = hashlib.sha256(b"content of stream %d" % s).digest()
        data.streams.append((s, ids.stream_uid(case_uid, lineage, sha), lineage, sha))
    for i, ((ts, host, raw, cols), payload) in enumerate(zip(generated, plain)):
        row_id, stream_id = i + 1, i * STREAMS // n + 1  # contiguous records per stream
        host_id, artifact = data.hosts[host.split(".")[0]], cols["artifact"]
        unit = data.units.setdefault((host_id, artifact, CHANNEL[artifact]), len(data.units) + 1)
        dict_id, zdict = data.dicts[artifact]
        packer = zlib.compressobj(6, zlib.DEFLATED, 15, zdict=zdict)
        data.raw_rows.append((row_id, 1, dict_id, packer.compress(payload) + packer.flush()))
        if artifact == "syslog":  # a syslog line carries no zone: it never gets a UTC value
            utc, naive, basis, conf = None, ts, "unknown", "ambiguous"
        else:
            utc, naive, basis, conf = ts, None, "utc_by_format", "exact"
        record_ref = f"off:{i * 1024}"
        attrs = json.dumps(cols["attrs"], separators=(",", ":")) if cols["attrs"] else None
        data.event_rows.append((
            row_id, ids.event_uid(data.streams[stream_id - 1][1], record_ref, "TimeCreated"), stream_id, unit, row_id,
            record_ref, "TimeCreated", utc, naive, 0, None, "event", basis, conf, 0, host_id, artifact, cols["lane"],
            None, cols["code"], None, cols["actor"], cols["target"], cols["logon_type"], cols["session"],
            cols["src"], None, None, None, None, cols["proc"], cols["path"], cols["cmd"], cols["pid"], None,
            cols["parent"], cols["path"], cols["file_hash"], None,
            f"{artifact} {cols['code']} {cols['actor']} {cols['proc']}", attrs))
        values: list[str] = []
        _flatten(raw, values)
        data.fts_rows.append((row_id, " ".join(values)))
        data.events.append((ts, host_id, stream_id, cols))
    return data


# --- helpers -------------------------------------------------------------------------------------

def seed(conn: sqlite3.Connection, data: Dataset) -> None:
    with connect.immediate(conn):
        conn.execute("insert into evidence_roots(root_id,label,kind,registered_path,approval_uid,registered_at)"
                     " values(1,'bench','dir','(synthetic)','apr_bench',?)", (NOW,))
        conn.execute("insert into imports values(1,1,'job_bench',?,x'00','running',?,null)", (CORE_VERSION, NOW))
        conn.executemany(
            "insert into streams(stream_id,stream_uid,root_id,lineage,sha256,byte_size,state,discovered_at)"
            " values(?,?,1,?,?,1,'running',?)", [(s, uid, lineage, sha, NOW) for s, uid, lineage, sha in data.streams])
        conn.executemany("insert into hosts(host_id,name) values(?,?)", [(i, h) for h, i in data.hosts.items()])
        conn.executemany("insert into codec_dicts values(?,1,?,?,?,?)",
                         [(k, a, hashlib.sha256(d).digest(), d, NOW) for a, (k, d) in data.dicts.items()])
        conn.executemany("insert into log_units(unit_id,host_id,artifact,channel) values(?,?,?,?)",
                         [(u, h, a, c) for (h, a, c), u in data.units.items()])


def file_size(conn: sqlite3.Connection, path: Path) -> int:
    conn.execute("pragma wal_checkpoint(truncate)")
    return path.stat().st_size


def load(conn: sqlite3.Connection, sql: str, rows: list) -> float:
    started = time.perf_counter()
    for start in range(0, len(rows), BATCH):
        with connect.immediate(conn):
            conn.executemany(sql, rows[start:start + BATCH])
    return time.perf_counter() - started


RUNS = 3  # --runs: 3 gives the best of three (warm); 10 or more gives the p95 of all runs, the first one cold


def timed(conn: sqlite3.Connection, sql: str, args: tuple = ()) -> tuple[float, object]:
    """Milliseconds (best of three, or the p95 of ``RUNS`` runs counting the first, cold one) and the
    count: the value of a COUNT query, else the number of rows."""
    took, rows = [], []
    for _ in range(RUNS):
        started = time.perf_counter()
        rows = conn.execute(sql, args).fetchall()
        took.append(time.perf_counter() - started)
    shown = rows[0][0] if sql.lstrip().lower().startswith("select count(") else len(rows)
    if RUNS < 10:
        return round(min(took) * 1000, 2), shown
    took.sort()
    return round(took[min(len(took) - 1, int(round(0.95 * len(took))) - 1)] * 1000, 2), shown


def new_case(out: Path, label: str) -> tuple[Path, str]:
    folder = Path(tempfile.mkdtemp(prefix=f"bench_{label}_", dir=out)) / "case"
    return folder, casedir.create(folder)


def gb(size: float, scale: float) -> float:
    return round(size * scale / 1e9, 3)


# --- modes ---------------------------------------------------------------------------------------

def run_sizes(out: Path, n: int) -> dict:
    case, case_uid = new_case(out, "sizes")
    data = build(n, case_uid)
    path, scale, result = case / "evidence.sqlite", 1e6 / n, {"n": n, "raw_json_bytes": data.raw_bytes}
    with closing(connect.open_admin(case, "evidence")) as conn:  # drops and rebuilds indexes: schema work
        conn.execute("pragma cache_size=-262144")
        for name in EVENT_INDEXES:
            conn.execute(f"drop index {name}")
        seed(conn, data)
        size0 = file_size(conn, path)
        load(conn, INSERT_RAW, data.raw_rows)
        size1 = file_size(conn, path)
        seconds = load(conn, INSERT_EVENT, data.event_rows)
        size2 = file_size(conn, path)
        result["bulk_insert_events_per_s"] = round(n / seconds)
        definitions = dict(re.findall(r"^(CREATE (?:UNIQUE )?INDEX (ev_\w+) .*?;)", schema.ddl("evidence"), flags=re.M))
        previous, per_index, started = size2, {}, time.perf_counter()
        for sql, name in definitions.items():
            conn.execute(sql)
            current = file_size(conn, path)
            per_index[name], previous = current - previous, current
        result["index_build_s"] = round(time.perf_counter() - started, 2)
        result["index_bytes"] = per_index
        size_indexes = previous - size2
        seconds = load(conn, INSERT_FTS, data.fts_rows)
        result["fts_insert_per_s"] = round(n / seconds)
        conn.execute("insert into raw_fts(raw_fts) values('optimize')")
        conn.execute("vacuum")
        size3 = file_size(conn, path)
        with connect.immediate(conn):  # the last stream stays unsealed, like an ingest in progress
            conn.execute("update streams set state='completed', sealed=1 where stream_id < ?", (STREAMS,))
        conn.execute("analyze")
    size_fts = size3 - size2 - size_indexes
    result.update(
        raw_bytes=size1 - size0, events_bytes=size2 - size1, indexes_bytes=size_indexes, fts_bytes=size_fts,
        file_bytes=size3, raw_ratio=round((size1 - size0) / data.raw_bytes, 3),
        file_ratio=round(size3 / data.raw_bytes, 3), events_bytes_per_row=round((size2 - size1) / n),
        per_1m_raw_gb=gb(size1 - size0, scale), per_1m_events_gb=gb(size2 - size1, scale),
        per_1m_indexes_gb=gb(size_indexes, scale), per_1m_fts_gb=gb(size_fts, scale),
        per_1m_total_gb=gb(size3, scale))

    low, middle = data.events[0][0], data.events[n // 2][0]
    host = data.hosts["ws-003"]
    vis, vis_e = VISIBLE.format(""), VISIBLE.format("e.")
    queries = {
        "first_page_host_time": ("select event_id, ts_us, event_code, summary from events where host_id=? and ts_us"
                                 " between ? and ?" + vis + " order by ts_us, event_id limit 200", (host, low, middle)),
        "count_host_time": ("select count(*) from events where host_id=? and ts_us between ? and ?" + vis,
                            (host, low, middle)),
        "count_time_window": ("select count(*) from events where ts_us between ? and ?" + vis, (low, middle)),
        "count_target_account": ("select count(*) from events where target_account=?" + vis, (USERS[5],)),
        "count_session": ("select count(*) from events where session_id=?" + vis, ("0x1",)),
        "count_file_hash": ("select count(*) from events where file_hash=?" + vis,
                            (hashlib.sha256(b"cmd.exe").hexdigest(),)),
        "count_logon_type": ("select count(*) from events where artifact='security' and event_code='4624'"
                             " and logon_type=10" + vis, ()),
        "count_naive_window": ("select count(*) from events where ts_us is null and ts_naive_us between ? and ?" + vis,
                               (low - 50_400_000_000, middle + 43_200_000_000)),
        "full_scan_attr": ("select count(*) from events where json_extract(attrs,'$.auth_package')='NTLM'" + vis, ()),
        "full_scan_substring": ("select count(*) from events where command_line like '%job4242%'" + vis, ()),
        "fts_common_term": ("select count(*) from raw_fts where raw_fts match 'kerberos'", ()),
        "fts_rare_term": ("select count(*) from raw_fts where raw_fts match 'job4242'", ()),
        "fts_and_join_page": ("select e.event_id from raw_fts f join events e on e.raw_id=f.rowid where raw_fts match"
                              " 'powershell AND job4242'" + vis_e + " order by e.ts_us, e.event_id limit 200", ()),
        "fts_term_host_page": ("select e.event_id from events e where e.host_id=? and e.raw_id in (select rowid from"
                               " raw_fts where raw_fts match 'kerberos')" + vis_e
                               + " order by e.ts_us, e.event_id limit 200", (host,)),
    }
    result["queries"] = {}
    with closing(connect.open_evidence(case, "viewer", expect_case_uid=case_uid)) as reader:
        for name, (sql, args) in queries.items():
            ms, shown = timed(reader, sql, args)
            result["queries"][name] = {"ms": ms, "result": shown}
        # Phrase search: full-text AND gives candidates, the raw payload decides.
        dictionaries = dict(reader.execute("select dict_id, dict from codec_dicts"))
        started = time.perf_counter()
        candidates = reader.execute("select r.dict_id, r.payload from raw_fts f join records_raw r on r.raw_id=f.rowid"
                                    " where raw_fts match 'failed AND password AND oracle'").fetchall()
        hits = sum(1 for dict_id, payload in candidates
                   if b"invalid user oracle" in zlib.decompressobj(15, zdict=dictionaries[dict_id]).decompress(payload))
        seconds = max(time.perf_counter() - started, 1e-9)
    result["phrase_candidates"], result["phrase_hits"] = len(candidates), hits
    result["phrase_verify_rows_per_s"] = round(len(candidates) / seconds)
    scan_ms = result["queries"]["full_scan_attr"]["ms"]
    result["scan_rows_per_s"] = round(n / max(scan_ms, 0.001) * 1000)
    for key in ("count_target_account", "count_logon_type", "full_scan_attr", "first_page_host_time"):
        result[f"{key}_ms"] = result["queries"][key]["ms"]

    # What the engine does after a crash: remove everything of the stream that was never sealed.
    with closing(connect.open_evidence(case, "engine", expect_case_uid=case_uid)) as engine:
        started = time.perf_counter()
        with connect.immediate(engine):
            raw_ids = [(row[0],) for row in engine.execute("select raw_id from events where stream_id=?", (STREAMS,))]
            engine.execute("delete from events where stream_id=?", (STREAMS,))
            engine.executemany("delete from raw_fts where rowid=?", raw_ids)
            engine.executemany("delete from records_raw where raw_id=?", raw_ids)
        result["cleanup_unsealed_s"] = round(time.perf_counter() - started, 3)
        result["cleanup_unsealed_events"] = len(raw_ids)
    result["case_dir"] = str(case)
    return result


def run_ingest(out: Path, n: int) -> dict:
    """Events per second with raw + events (+ full text) written per 5000-row transaction."""
    variants = [
        # key, extra pragmas on top of the factory's engine settings, default cache instead, full text, indexes
        ("ingest_default_cache_per_s", [], True, True, True),
        ("ingest_cache_256mb_per_s", [], False, True, True),
        ("ingest_cache_256mb_autocheckpoint_per_s", ["pragma wal_autocheckpoint=20000"], False, True, True),
        ("ingest_no_fts_per_s", ["pragma wal_autocheckpoint=20000"], False, False, True),
        ("ingest_no_fts_no_indexes_per_s", ["pragma wal_autocheckpoint=20000"], False, False, False),
    ]
    result: dict = {"n": n}
    data = None
    for key, pragmas, default_cache, with_fts, with_indexes in variants:
        case, case_uid = new_case(out, "ingest")
        if data is None:
            data = build(n, case_uid)
        if not with_indexes:
            with closing(connect.open_admin(case, "evidence")) as admin:
                for name in EVENT_INDEXES:
                    admin.execute(f"drop index {name}")
        with closing(connect.open_evidence(case, "engine")) as engine:
            if default_cache:
                engine.execute("pragma cache_size=-2000")
            for pragma in pragmas:
                engine.execute(pragma)
            seed(engine, data)
            started = time.perf_counter()
            for start in range(0, n, BATCH):
                with connect.immediate(engine):
                    engine.executemany(INSERT_RAW, data.raw_rows[start:start + BATCH])
                    engine.executemany(INSERT_EVENT, data.event_rows[start:start + BATCH])
                    if with_fts:
                        engine.executemany(INSERT_FTS, data.fts_rows[start:start + BATCH])
            result[key] = round(n / (time.perf_counter() - started))
        shutil.rmtree(case.parent, ignore_errors=True)
    return result


def run_fs(out: Path, n: int) -> dict:
    case, case_uid = new_case(out, "fs")
    rng, path, scale = random.Random(11), case / "evidence.sqlite", 1e6 / n
    lineage = ids.canonical_lineage("bench", "C/$MFT")
    sha = hashlib.sha256(b"mft").digest()
    stream_uid = ids.stream_uid(case_uid, lineage, sha)
    extensions = ["dll", "exe", "log", "tmp", "dat", "json", "png", "txt", "sys", "mui"]
    folders = ["\\Windows\\System32",
               "\\Windows\\WinSxS\\amd64_microsoft-windows-shell32_31bf3856ad364e35_10.0.26100.1_none_a1b2c3d4",
               "\\Users\\user\\AppData\\Local\\Temp", "\\Program Files\\Vendor\\App\\resources",
               "\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History", "\\Users\\user\\Documents\\project"]
    rows, base = [], 1_780_000_000_000_000
    for i in range(n):
        name = (f"file{rng.randint(0, 80_000):05d}_{rng.choice(['setup', 'update', 'cache', 'report', 'svc'])}"
                f".{rng.choice(extensions)}")
        created = base + rng.randint(0, 10**13)
        stomped = 1 if rng.random() < 0.002 else 0
        sequence = rng.randint(1, 9)
        rows.append((i + 1, ids.fs_uid(stream_uid, i, sequence, 0), 1, i, sequence, 0, rng.randint(5, max(n, 6)), 1,
                     name, rng.choice(folders) + "\\" + name, 1, 0, rng.randint(0, 10**7),
                     created - (10**12 if stomped else 0), created + 5, created + 9, created + 11,
                     created, created, created, created, stomped, 0, None))
    result: dict = {"n": n}
    with closing(connect.open_evidence(case, "engine")) as engine:
        with connect.immediate(engine):
            engine.execute("insert into evidence_roots(root_id,label,kind,registered_path,approval_uid,registered_at)"
                           " values(1,'bench','dir','(synthetic)','apr_bench',?)", (NOW,))
            engine.execute("insert into streams(stream_id,stream_uid,root_id,lineage,sha256,byte_size,state,"
                           "discovered_at) values(1,?,1,?,?,1,'running',?)", (stream_uid, lineage, sha, NOW))
            engine.execute("insert into fs_sources values(1,1,'mft',0,'C:','live','utc_by_format')")
        size0 = file_size(engine, path)
        seconds = load(engine, "insert into fs_rows values(" + ",".join("?" * 24) + ")", rows)
        size1 = file_size(engine, path)
        engine.execute("analyze")
        result.update(fs_bytes=size1 - size0, fs_bytes_per_row=round((size1 - size0) / n),
                      fs_per_1m_gb=gb(size1 - size0, scale), fs_insert_per_s=round(n / seconds))
        queries = {
            "name_equals_nocase": ("select count(*) from fs_rows where name = ? collate nocase",
                                   (rows[min(777, n - 1)][8].upper(),)),
            "name_prefix": ("select count(*) from fs_rows where name like 'file00042%'", ()),
            "path_substring_scan": ("select count(*) from fs_rows where path like '%\\Temp\\%cache.exe'", ()),
            "si_before_fn": ("select count(*) from fs_rows where fs_source_id=1 and si_lt_fn=1", ()),
            "created_range_page": ("select fs_id, name from fs_rows where si_created_us between ? and ?"
                                   " order by si_created_us limit 200", (base, base + 10**12)),
            "children_of_directory": ("select count(*) from fs_rows where fs_source_id=1 and parent_entry=?", (4242,)),
        }
        result["queries"] = {}
        for name, (sql, args) in queries.items():
            ms, shown = timed(engine, sql, args)
            result["queries"][name] = {"ms": ms, "result": shown}
    result["case_dir"] = str(case)
    return result


# --- report --------------------------------------------------------------------------------------

def environment() -> dict:
    return {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version, "os": platform.platform(),
            "machine": platform.machine(), "cpu_count": os.cpu_count()}


def report(results: dict) -> str:
    lines = [f"env: {json.dumps(results['environment'], ensure_ascii=False)}"]
    for mode in ("sizes", "ingest", "fs"):
        part = results.get(mode)
        if not part:
            continue
        lines.append(f"[{mode}] N={part['n']:,}")
        for key, value in part.items():
            if key in ("n", "queries", "index_bytes", "case_dir"):
                continue
            reference = f"   (spec 7.5: {REFERENCE[key]})" if key in REFERENCE else ""
            lines.append(f"  {key:<42}{value!s:>16}{reference}")
        for name, size in part.get("index_bytes", {}).items():
            lines.append(f"    index {name:<34}{size / 1e6:>14.1f} MB")
        for name, row in part.get("queries", {}).items():
            lines.append(f"    query {name:<34}{row['ms']:>11.2f} ms -> {row['result']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> dict:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--out", required=True, type=Path, help="local folder for the bench case folders")
    parser.add_argument("--n", type=int, default=200_000, help="number of synthetic events (default 200000)")
    parser.add_argument("--mode", choices=("all", "sizes", "ingest", "fs"), default="all")
    parser.add_argument("--json", type=Path, help="also write the results to this file")
    parser.add_argument("--keep", action="store_true", help="keep the case folders instead of removing them")
    parser.add_argument("--runs", type=int, default=3, help="runs per query: 3 = best of three; 10+ = p95, first cold")
    args = parser.parse_args(argv)
    global RUNS
    RUNS = max(1, args.runs)
    if args.n < 100:
        parser.error("--n must be at least 100")
    args.out.mkdir(parents=True, exist_ok=True)
    results: dict = {"environment": environment()}
    for mode, run in (("sizes", run_sizes), ("ingest", run_ingest), ("fs", run_fs)):
        if args.mode in ("all", mode):
            results[mode] = run(args.out, args.n)
            folder = results[mode].get("case_dir")
            if folder and not args.keep:
                shutil.rmtree(Path(folder).parent, ignore_errors=True)
                del results[mode]["case_dir"]
    if args.json:
        args.json.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(report(results))
    return results


if __name__ == "__main__":
    main()
