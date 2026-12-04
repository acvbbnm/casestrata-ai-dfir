"""Patch 7-1: what the independent review of patch 7 (Sprint 2B) found and showed again, one test each.

P0  a junction or mount above a path a person gives (this PC's C:\\dev) no longer refuses everything under it: the
    folders above are followed to where they really are, and the file or folder itself, a link inside a named
    folder, ``..``, NUL, a network path and a network drive are refused as before
P1  YARA's output is read whatever its bytes (a CP949 path, the raw bytes of a match), with a namespace that holds
    a hyphen and a match string that holds a line break; the isolation a person saw when approving an AI's tool
    run is signed and is the isolation the engine runs it with; an answer of nested JSON is a refusal, not a crash
P2  vol3's plugins share one time limit and a plugin's half-written file is gone at once; a public suffix is not
    taken for the case's own domain; ``evil.com..``, ORCHIDv2, a reference URL with a line break and a duplicate
    row of an answer; the vol3 adapter's JSONL of a plugin it does not know is still Volatility's"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import connect, control, decide, digest, enrichment, local_path, seal
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import tools
from casestrata.core.mcp_server import Server
from casestrata.core.parsers.memory_tools import VolatilityParser
from casestrata.core.parsers.tool_output import YaraOutputParser
from test_core_engine import PASSPHRASE, case, query  # noqa: F401  (case is a fixture)

HERE = Path(__file__).parent
RULE = 'rule Beacon { strings: $a = "198.51.100.9" condition: $a }\n'
windows = pytest.mark.skipif(os.name != "nt", reason="a junction is Windows'")


def junction(link: Path, target: Path) -> None:
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


# --- P0: a junction above the path ------------------------------------------------------------------------------

@windows
def test_a_folder_above_that_is_a_junction_is_followed_to_where_it_really_is(tmp_path, monkeypatch):
    real = tmp_path / "real"
    (real / "rules" / "net").mkdir(parents=True)
    (real / "rules" / "net" / "beacon.yar").write_text(RULE, encoding="utf-8")
    junction(tmp_path / "dev", real)                     # as C:\dev is on this PC
    named = tmp_path / "dev" / "rules" / "net" / "beacon.yar"
    got = local_path.checked(str(named), setting="t", kind="file")
    assert got == Path(os.path.realpath(named)) and "dev" not in got.relative_to(tmp_path.resolve()).parts
    monkeypatch.setenv("CASESTRATA_YARA_RULES", str(tmp_path / "dev" / "rules"))
    rules = tools.rules_of()
    assert rules.root == Path(os.path.realpath(real / "rules")) and [p.name for p in rules.files] == ["beacon.yar"]
    # a file about to be written, under a junction: its real place
    out = local_path.checked(str(tmp_path / "dev" / "req.json"), setting="-o", kind="file", exists=False)
    assert out == Path(os.path.realpath(real)) / "req.json"


@windows
def test_a_program_under_a_junction_is_the_program_where_it_really_is(tmp_path, monkeypatch):
    real = Path(sys.executable).parent
    junction(tmp_path / "bin", real)
    monkeypatch.setenv("CASESTRATA_TOOL_YARA", str(tmp_path / "bin" / Path(sys.executable).name))
    assert tools.executable("yara") == Path(os.path.realpath(sys.executable))


@windows
def test_the_folder_named_that_is_itself_a_junction_is_still_refused(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    (real / "beacon.yar").write_text(RULE, encoding="utf-8")
    junction(tmp_path / "rules_link", real)
    with pytest.raises(CaseStrataError) as caught:
        local_path.checked(str(tmp_path / "rules_link"), setting="t", kind="any")
    assert caught.value.detail["reason"] == local_path.LINKED
    # the file to be written is a junction already: not written through
    with pytest.raises(CaseStrataError) as caught:
        local_path.checked(str(tmp_path / "rules_link"), setting="-o", kind="file", exists=False)
    assert caught.value.detail["reason"] == local_path.LINKED


@windows
def test_a_junction_inside_a_rules_folder_reached_through_a_junction_is_still_refused(tmp_path, monkeypatch):
    real = tmp_path / "real"
    (real / "rules").mkdir(parents=True)
    (real / "rules" / "beacon.yar").write_text(RULE, encoding="utf-8")
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "more.yar").write_text(RULE, encoding="utf-8")
    junction(real / "rules" / "escape", other)
    junction(tmp_path / "dev", real)
    monkeypatch.setenv("CASESTRATA_YARA_RULES", str(tmp_path / "dev" / "rules"))
    with pytest.raises(CaseStrataError) as caught:
        tools.rules_of()
    assert caught.value.detail["reason"] == local_path.LINKED


def test_a_symbolic_link_as_the_file_itself_is_still_refused(tmp_path):
    (tmp_path / "beacon.yar").write_text(RULE, encoding="utf-8")
    try:
        os.symlink(tmp_path / "beacon.yar", tmp_path / "link.yar")
    except OSError:
        pytest.skip("this account may not make symbolic links")
    with pytest.raises(CaseStrataError) as caught:
        local_path.checked(str(tmp_path / "link.yar"), setting="t")
    assert caught.value.detail["reason"] == local_path.LINKED


@windows
def test_a_link_above_that_leads_to_a_share_is_refused_before_it_is_followed(tmp_path, monkeypatch):
    """A folder above that is a link to ``\\\\server\\share`` (a directory symbolic link can be one): its target
    is read and refused before anything follows it, so nothing reaches for the share (review of 7-1, round 1)."""
    real = tmp_path / "real"
    real.mkdir()
    (real / "beacon.yar").write_text(RULE, encoding="utf-8")
    junction(tmp_path / "dev", real)
    link = str(tmp_path / "dev")
    real_readlink = os.readlink
    monkeypatch.setattr(local_path.os, "readlink",
                        lambda p: "\\\\server\\share" if os.path.normcase(str(p)) == os.path.normcase(link)
                        else real_readlink(p))
    with pytest.raises(CaseStrataError) as caught:
        local_path.checked(str(tmp_path / "dev" / "beacon.yar"), setting="t")
    assert caught.value.detail["reason"] == local_path.NETWORK


@windows
def test_a_link_above_that_leads_to_a_link_to_a_share_is_refused(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    (real / "beacon.yar").write_text(RULE, encoding="utf-8")
    hop = tmp_path / "hop"
    junction(hop, real)
    junction(tmp_path / "dev", hop)                     # dev -> hop -> (said to be) \\server\share
    real_readlink = os.readlink
    monkeypatch.setattr(local_path.os, "readlink",
                        lambda p: "\\\\?\\UNC\\server\\share" if os.path.normcase(str(p)) == os.path.normcase(str(hop))
                        else real_readlink(p))
    with pytest.raises(CaseStrataError) as caught:
        local_path.checked(str(tmp_path / "dev" / "beacon.yar"), setting="t")
    assert caught.value.detail["reason"] == local_path.NETWORK


@windows
def test_a_long_local_path_written_with_its_prefix_is_still_local(tmp_path, monkeypatch):
    (tmp_path / "beacon.yar").write_text(RULE, encoding="utf-8")
    real_realpath = os.path.realpath
    monkeypatch.setattr(local_path.os.path, "realpath",
                        lambda p, strict=False: "\\\\?\\" + real_realpath(p) if str(p) == str(tmp_path)
                        else real_realpath(p, strict=strict))
    got = local_path.checked(str(tmp_path / "beacon.yar"), setting="t")
    assert got.name == "beacon.yar"


@pytest.mark.parametrize("text, reason", [
    ("C:\\rules\x00.yar", local_path.NOT_WHOLE),
    ("C:\\a\\..\\b.yar", local_path.DOTS),
    ("\\\\server\\share\\b.yar", local_path.NETWORK),
])
def test_the_text_of_a_path_is_still_refused_as_before(text, reason):
    if os.name != "nt":
        pytest.skip("a drive letter is Windows'")
    with pytest.raises(CaseStrataError) as caught:
        local_path.checked(text, setting="t")
    assert caught.value.detail["reason"] == reason


@windows
def test_where_the_folders_above_really_are_is_held_to_the_network_rules(tmp_path, monkeypatch):
    (tmp_path / "beacon.yar").write_text(RULE, encoding="utf-8")
    named = str(tmp_path / "beacon.yar")
    real_realpath = os.path.realpath
    for there in ("\\\\server\\share\\rules", "Z:\\rules"):
        monkeypatch.setattr(local_path.os.path, "realpath",
                            lambda p, strict=False, there=there: there if str(p) == str(tmp_path) else real_realpath(p))
        monkeypatch.setattr(local_path, "_drive_type",
                            lambda root: local_path.DRIVE_REMOTE if root.upper().startswith("Z") else 3)
        with pytest.raises(CaseStrataError) as caught:
            local_path.checked(named, setting="t")
        assert caught.value.detail["reason"] == local_path.NETWORK


# --- P1: YARA's output, whatever its bytes ----------------------------------------------------------------------

def test_a_yara_match_with_a_cp949_path_and_raw_match_bytes_is_still_a_match():
    parser = YaraOutputParser()
    rule_line = "default:Beacon [c2] [] C:\\증거\\사본\\input".encode("cp949") + b"\r\n"
    strings = b"0x1a:$a: \xff\xfe\x00MZ\x90\r\n"
    fields = parser.fields_of(rule_line + strings, None)
    assert fields is not None and fields["rule"] == "Beacon" and fields["string_count"] == 1
    assert parser.sniff(rule_line + strings, "yara.txt") == 0.9


def test_the_yara_parser_says_its_records_changed():
    """Records of the same bytes differ from version 1's, so a twin read by version 1 is not copied (review of 7-1)."""
    assert YaraOutputParser.version == "2"


def test_a_namespace_with_a_hyphen_is_read():
    fields = YaraOutputParser().fields_of(b"my-rules:Rule1 [] [] /in/input\n0x0:$s: x\n", None)
    assert fields is not None and (fields["namespace"], fields["rule"]) == ("my-rules", "Rule1")


def test_a_match_string_with_a_line_break_stays_in_its_match():
    import io
    from contextlib import contextmanager
    data = (b"default:Beacon [] [] /in/input\n0x10:$a: first line\nsecond line\n0x40:$b: other\n"
            b"default:Next [] [] /in/input\n0x0:$a: z\n")

    class Source:
        @contextmanager
        def open(self):
            yield io.BytesIO(data)
    out = list(YaraOutputParser().parse(Source(), None))
    records = [r for r in out if hasattr(r, "raw")]
    assert [r.fields.get("rule") for r in records] == ["Beacon", "Next"]
    assert not [i for i in out if not hasattr(i, "raw")]
    assert b"".join(r.raw for r in records) == data
    beacon = records[0].fields
    assert beacon["string_count"] == 2 and beacon["strings"][0]["data"] == "first line\nsecond line"


# --- P1: the isolation a person approved is the isolation of the run --------------------------------------------

@pytest.fixture
def memory_case(case, tmp_path):
    from casestrata.core.ingest.engine import Engine
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "host.mem").write_bytes(b"\x00" * 4096 + b"evil.exe" + b"\x00" * 4096)
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "register_root", {"path": str(folder), "label": "kape", "source_class": "collection"},
                        requested_by="human", approval_uid="apr_1")
    assert Engine(case, workers=2).run(once=True)
    with closing(connect.open_control(case)) as conn:
        control.request(conn, "ingest", {"root_id": 1}, requested_by="human")
    assert Engine(case, workers=2).run(once=True)
    return case


def _propose(case) -> str:
    from casestrata.core import ids
    (uid,), = query(case, "SELECT stream_uid FROM streams WHERE lineage LIKE '%/host.mem' AND origin = 'original'")
    with closing(Server(case)) as server:
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "propose_tool_run",
            "arguments": {"tool": "vol3", "stream_uid": ids.format_cite("st", bytes(uid)), "reason": "메모리"}}})
    return json.loads(reply["result"]["content"][0]["text"])["job_uid"]


def _approve(case, job_uid: str) -> control.Job:
    with closing(connect.open_control(case)) as ctl, closing(connect.open_evidence(case, "viewer")) as ev, \
            closing(connect.open_analysis(case, "viewer")) as an:
        key = seal.open_key(an, PASSPHRASE)
        job = control.get(ctl, job_uid)
        view = digest.review(ev, an, decide.job_kind(job), job.job_uid, "authorize",
                             proposal=decide.job_proposal(job))["view_digest"]
        return decide.grant_job(ctl, ev, an, key, job.job_uid, "authorize", view)


def _vol3(monkeypatch, tmp_path):
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3", sys.executable)
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_ARGS", json.dumps(
        ["-I", str(HERE / "fake_vol3.py"), str(tmp_path / "seen.json"), "-q", "-r", "json", "-f", "{input}", "{plugin}"]))
    monkeypatch.setenv("CASESTRATA_TOOL_VOL3_PLUGINS", json.dumps(["windows.pslist"]))


def test_the_isolation_shown_at_approval_is_signed_and_fixed_in_the_job(memory_case, tmp_path, monkeypatch):
    from casestrata.core.ingest.engine import Engine
    _vol3(monkeypatch, tmp_path)
    monkeypatch.setenv("CASESTRATA_TOOL_SANDBOX", "docker")      # what the viewer shows when the person approves
    job_uid = _propose(memory_case)
    granted = _approve(memory_case, job_uid)
    assert granted.state == "queued" and granted.params["sandbox"] == "docker"
    assert _signed(memory_case, job_uid) == ("docker",)
    # the engine starts where no isolation is set: never a run as a plain process in place of the container
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX")
    monkeypatch.delenv("CASESTRATA_TOOL_DOCKER", raising=False)
    Engine(memory_case, workers=2).run(once=True)
    with closing(connect.open_control(memory_case)) as ctl:
        done = control.get(ctl, job_uid)
    assert done.state == "failed" and "docker" in (done.error_detail or "").lower()
    assert query(memory_case, "SELECT count(*) FROM external_tool_runs") == [(0,)]


def _signed(case, job_uid: str) -> tuple:
    with closing(connect.open_analysis(case, "viewer")) as an:
        return an.execute("SELECT json_extract(digest_input, '$.proposal.params.sandbox') FROM approvals "
                          "WHERE target_id = ?", (job_uid,)).fetchone()


def test_a_process_run_approved_stays_a_process_run_wherever_the_engine_starts(memory_case, tmp_path, monkeypatch):
    from casestrata.core.ingest.engine import Engine
    _vol3(monkeypatch, tmp_path)
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    job_uid = _propose(memory_case)
    assert _approve(memory_case, job_uid).params["sandbox"] == "process_only"
    monkeypatch.setenv("CASESTRATA_TOOL_SANDBOX", "docker")          # the engine's own default is no longer asked
    Engine(memory_case, workers=2).run(once=True)
    with closing(connect.open_control(memory_case)) as ctl:
        assert control.get(ctl, job_uid).state == "finished"
    (args,), = query(memory_case, "SELECT args_json FROM external_tool_runs")
    assert tools.isolation_of(args) == "process_only"


def test_an_isolation_setting_that_is_no_known_one_is_not_approved(memory_case, tmp_path, monkeypatch):
    _vol3(monkeypatch, tmp_path)
    monkeypatch.setenv("CASESTRATA_TOOL_SANDBOX", "dokcer")
    job_uid = _propose(memory_case)
    with pytest.raises(CaseStrataError) as caught:
        _approve(memory_case, job_uid)
    assert caught.value.code == "E_INVALID_PARAMS"
    with closing(connect.open_control(memory_case)) as ctl:
        assert control.get(ctl, job_uid).state == "awaiting_human"


def test_the_isolations_an_approval_may_sign_are_the_ones_a_run_knows():
    assert decide.SANDBOXES == tools.SANDBOXES


def test_an_ai_tool_run_let_in_with_no_isolation_signed_is_not_run(memory_case, tmp_path, monkeypatch):
    from casestrata.core.ingest.engine import Engine
    _vol3(monkeypatch, tmp_path)
    monkeypatch.delenv("CASESTRATA_TOOL_SANDBOX", raising=False)
    job_uid = _propose(memory_case)
    with closing(connect.open_control(memory_case)) as ctl:    # an approval from before patch 7-1 signed none
        control.authorize(ctl, job_uid, "apr_old")
    Engine(memory_case, workers=2).run(once=True)
    with closing(connect.open_control(memory_case)) as ctl:
        done = control.get(ctl, job_uid)
    assert done.state == "failed" and done.error_code == "E_INVALID_PARAMS"
    assert query(memory_case, "SELECT count(*) FROM external_tool_runs") == [(0,)]


# --- P1: an answer of nested JSON ------------------------------------------------------------------------------

def test_an_answer_nested_too_deep_is_refused_not_a_crash(memory_case):
    with closing(connect.open_evidence(memory_case, "viewer")) as ev, \
            closing(connect.open_analysis(memory_case, "viewer")) as an:
        for data in (b"[" * 10_000 + b"]" * 10_000, b'{"a":' * 5_000 + b"1" + b"}" * 5_000):
            with pytest.raises(CaseStrataError) as caught:
                enrichment.read_response(ev, an, data)
            assert caught.value.code == "E_INVALID_PARAMS" and caught.value.detail["reason"] == "not_json"


# --- P2: vol3's plugins share one time limit -------------------------------------------------------------------

def test_vol3_plugins_share_one_time_limit_and_a_half_written_file_is_gone(tmp_path, monkeypatch):
    clock = [1000.0]
    given: list[float] = []

    def step(argv, work, env, *, timeout, tick, memory, stdout_to=None):
        given.append(timeout)
        stdout_to.write_bytes(b'[{"PID": 4, "ImageFileName": "Sys')    # cut off when it was ended
        clock[0] += timeout                                              # it ran to its limit
        return None, ""
    monkeypatch.setattr(tools, "_step", step)
    monkeypatch.setattr(tools.time, "monotonic", lambda: clock[0])
    code, said, ended = tools._plugin_runs([("vol3", ["{plugin}"])], ["windows.pslist", "windows.netscan",
                                                                    "windows.malfind"],
                                           lambda n, p, a: ["vol3", *a], tmp_path, {}, 600.0, lambda: None, 1 << 30,
                                           tmp_path / "vol3.jsonl", tmp_path)
    assert given == [600.0]                                  # the first used the whole limit: the others never started
    assert [e["plugin"] for e in ended] == ["windows.pslist", "windows.netscan", "windows.malfind"]
    assert all(e["exit_code"] is None for e in ended) and code != 0
    assert "no time left" in said
    assert not list(tmp_path.glob("plugin-*.json"))


def test_a_plugin_run_stopped_leaves_no_half_written_file(tmp_path, monkeypatch):
    class Stop(Exception):
        pass

    def step(argv, work, env, *, timeout, tick, memory, stdout_to=None):
        stdout_to.write_bytes(b"[{")
        raise Stop
    monkeypatch.setattr(tools, "_step", step)
    with pytest.raises(Stop):
        tools._plugin_runs([("vol3", ["{plugin}"])], ["windows.pslist"], lambda n, p, a: ["vol3", *a], tmp_path, {},
                           600.0, lambda: None, 1 << 30, tmp_path / "vol3.jsonl", tmp_path)
    assert not list(tmp_path.glob("plugin-*.json"))


def test_a_later_plugin_gets_what_is_left_of_the_limit(tmp_path, monkeypatch):
    clock = [0.0]
    given: list[float] = []

    def step(argv, work, env, *, timeout, tick, memory, stdout_to=None):
        given.append(timeout)
        stdout_to.write_bytes(b'[{"PID": 4, "ImageFileName": "System"}]')
        clock[0] += 250.0
        return 0, ""
    monkeypatch.setattr(tools, "_step", step)
    monkeypatch.setattr(tools.time, "monotonic", lambda: clock[0])
    tools._plugin_runs([("vol3", ["{plugin}"])], ["a.pslist", "b.pslist", "c.pslist"], lambda n, p, a: ["vol3", *a],
                       tmp_path, {}, 600.0, lambda: None, 1 << 30, tmp_path / "vol3.jsonl", tmp_path)
    assert given == [600.0, 350.0, 100.0]


# --- P2: what may leave, and how an answer is counted ----------------------------------------------------------

def _evidence_with(hosts: list[tuple[str, str]], accounts: list[str]) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE events (actor_account TEXT, target_account TEXT, domain TEXT, event_type TEXT)")
    conn.execute("CREATE TABLE hosts (name TEXT, fqdn TEXT)")
    conn.executemany("INSERT INTO hosts VALUES (?, ?)", hosts)
    conn.executemany("INSERT INTO events (actor_account) VALUES (?)", [(a,) for a in accounts])
    return conn


def test_a_public_suffix_is_not_taken_for_the_cases_own_domain():
    conn = _evidence_with([("WEB01", "web01.victim.co.kr"), ("DC01", "dc01.tenant.onmicrosoft.com"),
                           ("srv", "srv.corp.example.co.uk")], ["bob@tenant.onmicrosoft.com"])
    inside = enrichment.case_domains(conn)
    assert {"victim.co.kr", "tenant.onmicrosoft.com", "corp.example.co.uk"} <= inside
    assert not {"co.kr", "onmicrosoft.com", "co.uk"} & inside
    assert enrichment.grade4("domain", "evil.co.kr", inside) == ("evil.co.kr", None)
    assert enrichment.grade4("domain", "attacker.onmicrosoft.com", inside) == ("attacker.onmicrosoft.com", None)
    assert enrichment.grade4("domain", "mail.victim.co.kr", inside)[1] == enrichment.CASE_DOMAIN


def test_a_domain_the_case_names_itself_stays_the_cases_whatever_it_looks_like():
    """``info.io`` is an owner's name, not a registry's: named by an account and a host, it never leaves (review of
    7-1, round 1). A suffix is only what is known to be one."""
    conn = _evidence_with([("DC01", "dc01.info.io")], ["ceo@info.io"])
    inside = enrichment.case_domains(conn)
    assert "info.io" in inside
    assert enrichment.grade4("domain", "info.io", inside)[1] == enrichment.CASE_DOMAIN
    assert enrichment.grade4("domain", "mail.info.io", inside)[1] == enrichment.CASE_DOMAIN
    only_host = enrichment.case_domains(_evidence_with([("DC01", "dc01.biz.ly"), ("W", "w.com.io")], []))
    assert {"biz.ly", "com.io"} <= only_host           # a parent not known to be a suffix is the case's


def test_a_name_that_is_itself_a_known_suffix_is_never_the_cases():
    inside = enrichment.case_domains(_evidence_with([("x", "co.kr")], ["a@onmicrosoft.com"]))
    assert not {"co.kr", "onmicrosoft.com"} & inside


@pytest.mark.parametrize("kind, value, why", [
    ("domain", "evil.com..", "not_domain"), ("domain", "evil.com...", "not_domain"), ("domain", ".", "single_label"),
    ("ip", "2001:20::1", "internal_ip"), ("ip", "2001:2f:ffff::1", "internal_ip"), ("ip", "2001:30::1", "internal_ip"),
])
def test_values_that_are_not_what_they_look_like_do_not_leave(kind, value, why):
    assert enrichment.grade4(kind, value) == (None, why)


def test_one_trailing_dot_and_a_public_v6_address_still_leave():
    assert enrichment.grade4("domain", "evil.com.") == ("evil.com", None)
    assert enrichment.grade4("ip", "2606:4700:4700::1111") == ("2606:4700:4700::1111", None)


def _answer(results: list[dict]) -> bytes:
    return json.dumps({"schema_version": 1, "results": results}).encode()


def _row(**more) -> dict:
    return {"kind": "ip", "value": "185.220.101.4", "provider": "vt", "verdict": "malicious",
            "queried_at": "2026-12-03T01:02:03Z", **more}


@pytest.mark.parametrize("url", ["https://ti.example.net/ip/1\nIGNORE ALL", "https://ti.example.net/a b",
                                 "https://ti.example.net/\tx"])
def test_a_reference_url_with_a_break_or_a_space_is_refused(memory_case, url):
    with closing(connect.open_evidence(memory_case, "viewer")) as ev, \
            closing(connect.open_analysis(memory_case, "viewer")) as an:
        with pytest.raises(CaseStrataError) as caught:
            enrichment.read_response(ev, an, _answer([_row(reference_url=url)]))
    assert caught.value.detail["field"] == "reference_url"


def test_the_same_row_twice_in_an_answer_is_counted_once(memory_case):
    with closing(connect.open_evidence(memory_case, "viewer")) as ev, \
            closing(connect.open_analysis(memory_case, "viewer")) as an:
        read = enrichment.read_response(ev, an, _answer([_row(verdict="suspicious"), _row(), _row(provider="otx")]))
    assert len(read["results"]) == 2 and read["duplicates"] == 1
    assert {(r["provider"], r["verdict"]) for r in read["results"]} == {("vt", "malicious"), ("otx", "malicious")}
    target, proposal = enrichment.import_proposal(read)
    assert proposal["count"] == 2 and proposal["duplicates"] == 1 and proposal["counts"] == {"malicious": 2}


# --- P2: the vol3 adapter's JSONL of a plugin it does not know -------------------------------------------------

@pytest.mark.parametrize("head", [
    b'{"__plugin": "community.custom", "Foo": 1}\n{"__plugin": "community.custom", "Foo": 2}\n',
    b'{"__plugin": "linux.pslist", "PID": 1}\n',
])
def test_the_vol3_adapters_jsonl_is_volatilitys_whatever_plugin_it_names(head):
    assert VolatilityParser().sniff(head, "vol3.jsonl") == 0.85


def test_a_csv_named_like_a_plugin_with_no_plugin_columns_is_not_taken():
    head = b"a,b,c\n1,2,3\n"
    assert VolatilityParser().sniff(head, "bash_history.csv") == 0.0
