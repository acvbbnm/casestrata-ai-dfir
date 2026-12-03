"""What the two reviews of hardening Phase 2 found (2026-12-01), each as it was reproduced: movement that
was not movement, a pivot that said there was no cloud, the same file read twice, a companion that went
missing without a word, a line that was not read and a login said to be absent from its log.
"""
from __future__ import annotations

import calendar
import hashlib
import io
import tarfile
from contextlib import closing

import pytest

from casestrata.core import connect, expect, normalize
from casestrata.core.accessor import archive
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.accessor.spool import Spool
from casestrata.core.analysis import crossref, lateral
from casestrata.core.parsers import ParseContext, RawRecord, registry
from casestrata.core.store import query as q
from query_case import SECOND, T0, Case, reader, rec
from test_core_crossref_lateral_hardening import SID, audit_login, logon_4624, process_4688, real
from test_core_engine import case as engine_case  # noqa: F401  (a fixture)
from test_core_engine import ingest, query

MINUTE = 60 * SECOND
NL = bytes([10])


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def hops(case):
    with reader(case) as conn:
        found = lateral.lateral_movement(conn)
    return found, {(h.method, h.src, h.dst, h.account, h.count) for h in found.items}


def logon(ref, at, *, outcome="success", artifact="evtx", code="4624", host="srv01", src_ip="203.0.113.9",
          logon_type=3, account="corp\\alice", attrs=None, **more):
    columns = {"event_code": code, "event_type": "logon", "outcome": outcome, "target_account": account, **more}
    if src_ip:
        columns["src_ip"] = src_ip
    if logon_type is not None:
        columns["logon_type"] = logon_type
    return rec(ref, at=at, host=host, artifact=artifact, lane="auth", columns=columns, attrs=attrs or {})


# --- movement between machines --------------------------------------------------------------------

def test_the_logons_that_failed_do_not_use_up_what_the_scan_may_read(case):
    """A brute force is hundreds of thousands of failed logons before the one that got in. They are
    left out by the query: read and thrown away, they used up the rows the scan may read."""
    case.stream([logon(f"f{i}", T0 + i * SECOND, outcome="failure", code="4625") for i in range(40)]
                + [logon("ok", T0 + 100 * SECOND)])
    found, got = hops(case)
    assert got == {("network_logon", "203.0.113.9", "srv01", "corp\\alice", 1)}
    assert found.scan.rows_considered == 1 and found.scan.complete


def test_a_products_own_sign_in_is_not_movement_to_a_machine(case):
    """A firewall administrator's login, a database login, an EDR's logon that does not say its type
    and what UAC's ``last`` printed of wtmp (the same logins again) are logons, and none is a hop."""
    case.stream([logon("fw", T0, artifact="fortigate", code="login", host="fgt60f", logon_type=None)], artifact="fortigate")
    case.stream([logon("db", T0, artifact="mssql_errorlog", code="login", host="db01", logon_type=None)],
                artifact="mssql_errorlog")
    case.stream([logon("edr", T0, artifact="mde", code="LogonSuccess", host="ws01", logon_type=None)], artifact="mde")
    case.stream([logon("last", T0, artifact="uac_live", code="login", host="web01", logon_type=None,
                       attrs={"workstation": "jump01"})], artifact="uac_live")
    assert hops(case)[1] == set()


def test_a_session_of_the_machine_itself_in_wtmp_is_not_a_login_from_another(case):
    rows = [logon(f"w{i}", T0 + i, artifact="utmp", code="login", host="web01", logon_type=None, src_ip=None,
                  account="bob", attrs={"workstation": where})
            for i, where in enumerate(("tmux(3012).%0", ":pts/0:S.0", ":0", "login screen"))]
    rows.append(logon("w9", T0 + 9, artifact="utmp", code="login", host="web01", logon_type=None, src_ip=None,
                      account="bob", attrs={"workstation": "jump01.corp.local"}))
    case.stream(rows, artifact="utmp")
    assert {(m, s, d) for m, s, d, _, _ in hops(case)[1]} == {("remote_login", "jump01", "web01")}


def test_an_authentication_counts_only_where_no_login_says_the_same(case):
    """auditd writes USER_AUTH and then USER_LOGIN of one SSH session: one login. A session without a
    terminal may leave the authentication alone: still a login from that address."""
    case.stream([real("a1", audit_login("USER_AUTH"), "auditd"),
                 real("a2", audit_login("USER_LOGIN"), "auditd", at=T0 + SECOND),
                 real("b1", audit_login("USER_AUTH", addr="10.0.0.12", account="deploy"), "auditd", at=T0 + 2 * SECOND),
                 real("b2", audit_login("USER_AUTH", addr="10.0.0.12", account="deploy"), "auditd", at=T0 + 3 * SECOND)],
                artifact="auditd")
    assert hops(case)[1] == {("remote_login", "10.0.0.11", "web01", "root", 1),
                             ("remote_login", "10.0.0.12", "web01", "deploy", 2)}


# --- the premises and the cloud -------------------------------------------------------------------

def test_a_filter_that_names_only_a_premises_log_still_finds_the_cloud_side(case):
    ip = "93.184.216.34"
    case.stream([rec("v", host="vpn01", at=T0, artifact="csv", channel="vpn.csv", lane="auth",
                     columns={"event_code": "login", "target_account": "alex", "src_ip": ip})], artifact="csv")
    case.stream([rec("t", host="123456789012", at=T0 + 100 * SECOND, artifact="cloudtrail", channel="us-east-1",
                     lane="cloud", columns={"event_code": "ConsoleLogin", "target_account": "alex", "src_ip": ip})],
                artifact="cloudtrail")
    with reader(case) as conn:
        narrowed = lateral.hybrid_pivot(conn, {"artifacts": ["csv"]})
        whole = lateral.hybrid_pivot(conn)
    assert not any(n["code"] == "no_cloud_audit" for n in narrowed.notes)
    assert narrowed.items and len(narrowed.items) == len(whole.items)


# --- cross reference ------------------------------------------------------------------------------

def test_a_sid_that_joins_records_of_two_machines_is_said(case):
    """Machines cloned from one image have the same machine SID, and so have their local accounts:
    what a SID joins across machines may be two accounts. The join is kept and the doubt is said."""
    case.stream([real("l1", logon_4624(), "evtx"),
                 real("p1", process_4688("backup_svc", SID), "evtx", at=T0 + MINUTE, host="ws02")])
    with reader(case) as conn:
        found = crossref.cross_reference(conn, "account", "CORP\\alice")
    assert any(h.strength == "mapped" for h in found.items)
    note = next(n for n in found.notes if n["code"] == "sid_joins_across_hosts")
    assert note["records"] == 1 and sorted(note["hosts"]) == ["ws01", "ws02"]


# --- the same file in two places ------------------------------------------------------------------

AUTH = (b"Nov 21 09:00:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n"
        b"Nov 21 09:01:00 web01 sshd[12]: Failed password for root from 203.0.113.8 port 22 ssh2\n")


def test_a_log_read_by_its_name_alone_is_read_once_wherever_its_copies_are(engine_case, tmp_path):
    """A collection beside a copy of itself (the archive and the folder it was unpacked to): the syslog
    parser reads the name of its file and nothing else of the path, so the copy is a duplicate. Under
    another name the same bytes are another log."""
    evidence = tmp_path / "evidence"
    for folder, name in (("web01/var/log", "auth.log"), ("web01 - copy/var/log", "auth.log"), ("web01/var/log", "secure")):
        (evidence / folder).mkdir(parents=True, exist_ok=True)
        (evidence / folder / name).write_bytes(AUTH)
    ingest(engine_case, evidence)
    rows = query(engine_case, "select lineage, duplicate_of is not null, events_emitted from streams "
                              "where parser = 'syslog' order by stream_id")
    by_name = {lineage: (dup, events) for lineage, dup, events in rows}
    assert sorted(dup for dup, _ in by_name.values()) == [0, 0, 1]
    assert by_name["root:kape/web01/var/log/secure"][0] == 0            # another name: read for itself
    assert query(engine_case, "select count(*) from events where event_code = 'ssh_accepted'") == [(2,)]
    names = {p.name: p.path_bound for p in registry.PARSERS if getattr(p, "path_bound", False)}
    assert names["syslog"] == "name" and names["shell_history"] is True


# --- a tar: what was not read ahead is said -------------------------------------------------------

def tar_of(members, mode="w") -> bytes:
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode=mode) as bundle:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            bundle.addfile(info, io.BytesIO(data))
    return packed.getvalue()


def source_of(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def wanted(lineage: str) -> bool:
    return lineage.rsplit("/", 1)[-1] in ("hostname", "big-wal")


def test_reading_ahead_names_what_it_passed_over_and_says_whether_it_saw_the_end(case, monkeypatch):
    data = tar_of([("etc/big-wal", b"x" * 64), ("etc/timezone", b"Asia/Seoul\n"), ("etc/hostname", b"web-01\n")])
    monkeypatch.setattr(archive, "ALONG_BYTES", 16)
    along = archive.tar_along(source_of(data), "root:x/uac.tar", wanted, Spool(case.dir))
    assert set(along.found) == {"root:x/uac.tar!etc/hostname"}
    assert along.missed == {"root:x/uac.tar!etc/big-wal"} and along.whole
    cut = archive.tar_along(source_of(data[:1100]), "root:x/uac.tar", wanted, Spool(case.dir))
    assert not cut.whole                                               # damaged: what is further on is not known


def test_a_stop_asked_for_while_reading_ahead_goes_up_to_the_engine(case):
    class Stop(Exception):
        pass

    def tick():
        raise Stop

    data = tar_of([(f"d/f{i}", b"x") for i in range(600)])
    with pytest.raises(Stop):
        archive.tar_along(source_of(data), "root:x/a.tar", wanted, Spool(case.dir), tick)


def test_a_companion_past_the_limit_is_said_on_the_stream_that_wanted_it(engine_case, tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "ALONG_BYTES", 3)
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "uac.tar").write_bytes(tar_of([("[root]/etc/timezone", b"Asia/Seoul\n"), ("[root]/etc/hostname", b"web-01\n")]))
    assert ingest(engine_case, folder).state == "finished"
    assert query(engine_case, "select severity, reason from ingest_warnings where reason like 'companion%'") == [
        ("degraded", "companion_unreadable:hostname")]


def test_a_gzip_of_one_file_still_says_that_nothing_was_looked_for_beside_it(engine_case, tmp_path):
    import gzip

    folder = tmp_path / "evidence" / "etc"
    folder.mkdir(parents=True)
    (folder / "timezone.gz").write_bytes(gzip.compress(b"Asia/Seoul\n"))
    (folder / "hostname").write_bytes(b"web-01\n")
    assert ingest(engine_case, tmp_path / "evidence").state == "finished"
    assert query(engine_case, "select count(*) from ingest_warnings where reason = 'companions_not_looked_up'") == [(1,)]


# --- a line that was not read ---------------------------------------------------------------------

def us(hour, minute=0):
    return calendar.timegm((2026, 11, 21, hour, minute, 0)) * 1_000_000


def test_a_login_in_a_line_that_was_not_read_is_not_said_to_be_absent(engine_case, tmp_path):
    """NUL bytes in front of a line, as a log has after an unclean shutdown: the syslog parser keeps the
    line as text. The login is in the file, and the check must not say there was none."""
    def line(hour, minute, rest):
        return f"2026-11-21T{hour:02d}:{minute:02d}:00.000000+00:00 web01 {rest}".encode() + NL

    # sixty lines first: with the NUL bytes among the first 4KiB the file is taken for no text at all
    lines = [line(7, i, f"CRON[{i}]: (root) CMD (run-parts /etc/cron.hourly)") for i in range(60)]
    lines += [line(8, 0, "sshd[100]: Accepted password for alice from 10.0.0.5 port 50000 ssh2"),
              bytes(64) + line(9, 30, "sshd[200]: Accepted password for root from 203.0.113.9 port 4444 ssh2"),
              line(10, 0, "sshd[300]: Accepted password for alice from 10.0.0.5 port 50001 ssh2"),
              line(12, 0, "CRON[12]: (root) CMD (run-parts /etc/cron.hourly)")]
    log = tmp_path / "evidence" / "var" / "log"
    log.mkdir(parents=True)
    (log / "auth.log").write_bytes(b"".join(lines))
    assert ingest(engine_case, tmp_path / "evidence").state == "finished"
    assert query(engine_case, "select severity, reason, count from ingest_warnings where reason = 'unparsed_line'") == [
        ("degraded", "unparsed_line", 1)]
    with closing(connect.open_evidence(engine_case, "viewer")) as conn:
        verdict = expect.evaluate(conn, "linux_ssh_login", {"host": "web01", "from_us": us(9), "to_us": us(10),
                                                            "ip": "203.0.113.9"})
    assert verdict.result != "absent"
    assert verdict.result == "unverifiable" and "incomplete_ingest" in [r["code"] for r in verdict.reasons]


# --- a firewall's failed login --------------------------------------------------------------------

def test_a_fortigate_login_that_failed_is_not_read_as_one_that_succeeded():
    line = ('date=2026-11-21 time=09:00:00 devname="FGT60F" devid="FGT60FTK20000000" tz="+0000" logid="0100032002" '
            'type="event" subtype="system" level="alert" vd="root" logdesc="Admin login failed" sn="0" user="admin" '
            'ui="https(10.0.0.11)" method="https" srcip=10.0.0.11 dstip=10.0.0.1 action="login" status="failed" '
            'reason="passwd_invalid" msg="Administrator admin login failed from https(10.0.0.11)"').encode() + NL
    parser = registry.get("fortigate")
    fields = [f.fields for f in parser.parse(source_of(line), ParseContext("root:x/fortigate.log", "fortigate.log"))
              if isinstance(f, RawRecord)]
    assert fields[0]["cs_outcome"] == "failure"
    assert normalize.default().apply(fields[0], "fortigate").columns["outcome"] == "failure"
    ok = line.replace(b'status="failed"', b'status="success"')
    fields = [f.fields for f in parser.parse(source_of(ok), ParseContext("root:x/fortigate.log", "fortigate.log"))
              if isinstance(f, RawRecord)]
    assert fields[0]["cs_outcome"] == "success"


# --- the query layer: what the plan tests left open -----------------------------------------------

def test_a_condition_that_does_not_lead_still_disregards_case(case):
    """An account or a program written loose (so that no index is picked for it) is compared as
    before, without regard to case."""
    case.rules(("r1", "t", "high"))
    case.stream([rec("a", at=T0, columns={"event_code": "1", "actor_account": "corp\\alice", "process_name": "cmd.exe"},
                     rules=("r1",)),
                 rec("b", at=T0 + SECOND, columns={"event_code": "1", "actor_account": "CORP\\Alice",
                                                    "process_name": "CMD.EXE"})])
    with reader(case) as conn:
        both = q.select_events(conn, {"actors": ["CORP\\ALICE"], "processes": ["Cmd.exe"]})
        fired = q.select_events(conn, {"processes": ["CMD.EXE"], "detected": True})
        many = q.select_events(conn, {"actors": [f"nobody{i}" for i in range(q.BRANCHES)] + ["CORP\\ALICE"]})
    assert [r["summary"] for r in both.rows] == ["logon", "logon"] and both.total == 2
    assert fired.total == 1                                              # led by the rule: the program is loose
    assert many.total == 2                                               # more values than a page reads one by one


def test_chains_that_were_cut_are_said_in_what_the_viewer_and_mcp_answer(tmp_path, monkeypatch):
    """Twenty-five machines reached from one: twenty chains are kept, and both answers say so."""
    from casestrata.core import mcp_server, viewer
    from test_core_viewer import request

    made = Case(tmp_path)
    made.stream([logon(f"l{i}", T0 + i * SECOND, host=f"srv{i:02d}", src_ip=None, attrs={"workstation": "WS00"})
                 for i in range(25)])
    server = mcp_server.Server(made.dir)
    try:
        answer = server._lateral()
    finally:
        server.close()
    assert len(answer["chains"]) == 20 and answer["chains_truncated"] is True
    http = viewer.serve(made.dir)
    try:
        status, body = request(http.server_address[1], "GET", "/api/lateral")
    finally:
        http.shutdown()
        http.server_close()
        made.close()
    assert status == 200 and len(body["chains"]) == 20 and body["chains_truncated"] is True
