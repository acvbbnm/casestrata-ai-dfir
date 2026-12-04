"""Patch 8-1: what the independent review of patch 8 (Sprint 3) reproduced, each held by a test written before it was
mended.

    P1  static_triage hashed a file of any size to its end before looking at its first 64 MiB: an MCP call on a
        disk or memory image held the server for minutes
    P1  the description of a sample let out was written into the file at its name, so a second name (a hard link)
        put there beforehand wrote over the file it names
    P1  tshark_objects ran its protocols one after the other until one failed: a failed SMB step left IMF unrun and
        the HTTP objects already cut out unwritten
    P2  the PowerShell -EncodedCommand and FromBase64String runs of one layer were all decoded, not the first
        ``CANDIDATES``; what pefile raised past its constructor escaped ``pe_triage``
    P2  the bridge read a request file and a base URL map whole before it looked at their size, and kept an API key
        with the line break of the environment
    P2  the IDA address the command line takes was not held to a port of 1..65535, and ``..`` passed as a segment
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from contextlib import closing
from pathlib import Path

import pytest

import net_build as nb
from casestrata import ti_bridge
from casestrata.core import agent_runner, cli, connect, sample, static_triage
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import tools
from test_core_engine import case  # noqa: F401  (a fixture)
from test_core_sprint3_static import ENCODED, cite_of, evidence, mcp, passphrase  # noqa: F401  (evidence is a fixture)
from test_core_sprint3_tools import mode, objects, windows  # noqa: F401  (objects is a fixture)
from test_ti_bridge import KEYS, PUBLIC, Mock, request_file  # noqa: F401


# --- P1: static_triage stops at its limit -------------------------------------------------------------------------

def test_static_triage_refuses_an_original_past_its_limit_before_reading_it(case, evidence, monkeypatch):
    size = (evidence / "agent.exe").stat().st_size
    monkeypatch.setattr(static_triage, "MAX_BYTES", size - 1)
    opened: list[str] = []
    real = sample.opened

    def counted(*args, **kwargs):
        opened.append("opened")
        return real(*args, **kwargs)
    monkeypatch.setattr(sample, "opened", counted)
    said, error = mcp(case, "static_triage", stream_uid=cite_of(case, "agent.exe"))
    assert error and said["code"] == "E_INVALID_PARAMS" and said["detail"]["reason"] == "too_large"
    assert opened == []                                # the ledger's size said it: the file was never opened
    # a file within the limit is still looked at
    monkeypatch.setattr(static_triage, "MAX_BYTES", size)
    found, error = mcp(case, "static_triage", stream_uid=cite_of(case, "agent.exe"))
    assert not error and found["kind"] == "pe" and found["cut"] is False


def test_a_file_grown_past_the_limit_since_it_was_read_is_not_read_to_its_end(case, evidence, monkeypatch):
    named = cite_of(case, "agent.exe")
    small = (evidence / "agent.exe").stat().st_size
    (evidence / "agent.exe").write_bytes(b"\x00" * (8 * sample.CHUNK))     # the ledger still says the small size
    read: list[int] = []
    real = sample.opened

    class Counting:
        def __init__(self, handle):
            self.handle = handle

        def read(self, n):
            chunk = self.handle.read(n)
            read.append(len(chunk))
            return chunk

    from contextlib import contextmanager

    @contextmanager
    def counted(*args, **kwargs):
        with real(*args, **kwargs) as handle:
            yield Counting(handle)
    monkeypatch.setattr(sample, "opened", counted)
    with closing(connect.open_evidence(case, "viewer")) as ev:
        with pytest.raises(CaseStrataError) as caught:
            sample.read(case, ev, named, limit=1024, max_file_bytes=small + 10)
    assert caught.value.detail["reason"] == "too_large"
    assert sum(read) <= small + 10 + sample.CHUNK          # stopped once past the limit, not at the end


# --- P1: the description of a sample replaces its name, never writes into what is there --------------------------

@pytest.mark.skipif(not hasattr(os, "link"), reason="no hard links here")
def test_a_second_name_at_the_place_of_the_description_is_replaced_and_its_file_left_alone(
        case, evidence, tmp_path, monkeypatch, capsys):
    out = tmp_path / "samples"
    out.mkdir()
    sha = hashlib.sha256((evidence / "agent.exe").read_bytes()).hexdigest()
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"a file of the PC that is not the sample\n")
    os.link(victim, out / f"{sha[:16]}.meta.json")
    os.link(victim, out / f"{sha[:16]}.bin")
    passphrase(monkeypatch)
    assert cli.main(["extract-sample", str(case), cite_of(case, "agent.exe"), "-o", str(out)]) == 0, \
        capsys.readouterr().err
    assert victim.read_bytes() == b"a file of the PC that is not the sample\n"
    assert json.loads((out / f"{sha[:16]}.meta.json").read_text(encoding="utf-8"))["sha256"] == sha
    assert os.stat(out / f"{sha[:16]}.meta.json").st_nlink == 1
    assert not [p.name for p in out.iterdir() if p.name.startswith(".casestrata-")]


# --- P1: one protocol of tshark_objects failing leaves the others ------------------------------------------------

def _objects_run(tmp_path: Path) -> tools.Ran:
    work = tmp_path / "work"
    work.mkdir()
    (work / "input.pcap").write_bytes(nb.pcap(nb.session()))
    return tools.run(tools.adapter("tshark_objects"), work / "input.pcap", work)


@windows
def test_a_failed_protocol_of_tshark_objects_leaves_the_others_run_and_their_files_written(tmp_path, objects):
    mode(objects, "tshark_objects_mode.txt", "smb_fail")
    ran = _objects_run(tmp_path)
    assert ran.exit_code == 0 and ran.output is not None
    lines = [json.loads(line) for line in ran.output.read_bytes().splitlines()]
    kept = {(line["protocol"], line["name"]) for line in lines if line["kind"] == "object"}
    assert kept == {("http", "a.ps1"), ("http", "payload.exe"), ("imf", "mail.eml")}
    failed, = [line for line in lines if line["kind"] == "run_error"]
    assert (failed["protocol"], failed["exit_code"], failed["reason"]) == ("smb", 2, "step_failed")
    assert "smb" in failed["said"]
    calls = json.loads(objects.read_text(encoding="utf-8"))
    assert [c["argv"][c["argv"].index("--export-objects") + 1].split(",")[0] for c in calls] == ["http", "smb", "imf"]
    more = dict(ran.more)
    assert more["failed_steps"] == [{"step": "smb", "exit_code": 2}]
    assert more["objects"]["kept"] == 3


@windows
def test_the_files_a_failed_protocol_left_are_never_taken_as_what_the_capture_carried(tmp_path, objects):
    # review of 8-1: a step that ran too long (or failed) may leave a file cut halfway; it is said, never hashed
    mode(objects, "tshark_objects_mode.txt", "big")              # http writes its files, then sleeps past the limit
    work = tmp_path / "work"
    work.mkdir()
    (work / "input.pcap").write_bytes(nb.pcap(nb.session()))
    ran = tools.run(tools.adapter("tshark_objects"), work / "input.pcap", work, timeout=2)
    assert ran.exit_code == 0 and ran.output is not None
    lines = [json.loads(line) for line in ran.output.read_bytes().splitlines()]
    assert {line["protocol"] for line in lines if line["kind"] == "object"} == {"smb", "imf"}
    left = sorted(line["name"] for line in lines if line["kind"] == "refused")
    assert left == ["a.ps1", "big.bin", "payload.exe"]
    assert {line["reason"] for line in lines if line["kind"] == "refused"} == {"time_limit"}
    assert not any("sha256" in line for line in lines if line["kind"] == "refused")
    assert dict(ran.more)["objects"]["kept"] == 2


@windows
def test_tshark_objects_where_every_protocol_fails_reads_nothing(tmp_path, objects):
    mode(objects, "tshark_objects_mode.txt", "all_fail")
    ran = _objects_run(tmp_path)
    assert ran.exit_code == 2 and ran.output is None
    assert [s["step"] for s in dict(ran.more)["failed_steps"]] == ["http", "smb", "imf"]


# --- P2: static_triage's limits hold for every kind of run, and pefile never escapes -------------------------------

def test_the_encoded_runs_of_one_layer_are_cut_to_the_candidates(monkeypatch):
    calls: list[str] = []
    real = static_triage._b64

    def counted(text):
        calls.append(text)
        return real(text)
    monkeypatch.setattr(static_triage, "_b64", counted)
    text = " ".join(f"powershell -enc {ENCODED} [Convert]::FromBase64String('{ENCODED}')" for _ in range(200))
    static_triage._layers(text)
    assert len(calls) <= 3 * static_triage.CANDIDATES


def test_what_pefile_raises_while_its_facts_are_read_is_said_not_raised(monkeypatch):
    from test_core_sprint3_static import pe

    def broken(pe_, pefile):
        raise struct_error("unpack requires a buffer of 4 bytes")
    struct_error = __import__("struct").error
    monkeypatch.setattr(static_triage, "_pe_facts", broken)
    found = static_triage.pe_triage(pe())
    assert found is not None and found["error"].startswith("error: unpack requires")
    whole = static_triage.triage(pe(), "a.exe")
    assert whole["kind"] == "pe" and "error" in whole["pe"]


# --- P2: the bridge looks at a file's size before reading it, and a key's line break is no part of it ---------------

def _no_whole_read(monkeypatch):
    def refused(self, *args, **kwargs):
        raise AssertionError(f"{self} was read whole")
    monkeypatch.setattr(Path, "read_bytes", refused)
    monkeypatch.setattr(Path, "read_text", refused)


def test_a_request_file_past_its_size_is_refused_by_its_size(tmp_path, capsys, monkeypatch):
    request = tmp_path / "req.json"
    request.write_bytes(b" " * (ti_bridge.REQUEST_MAX + 1))
    _no_whole_read(monkeypatch)
    assert ti_bridge.main([str(request), "--dry-run"], environ={}) == 2
    assert "too_large" in capsys.readouterr().err


def test_a_base_url_map_past_its_size_is_refused_by_its_size(tmp_path, capsys, monkeypatch):
    request = request_file(tmp_path, PUBLIC)
    bases = tmp_path / "bases.json"
    bases.write_bytes(b" " * (ti_bridge.BASE_MAP_MAX + 1))
    real = Path.read_bytes
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: (_ for _ in ()).throw(AssertionError("read whole")))
    monkeypatch.setattr(Path, "read_bytes", lambda self: real(self) if self == request else
                        (_ for _ in ()).throw(AssertionError("read whole")))
    assert ti_bridge.main([str(request), "--dry-run", "--base-url-map", str(bases)], environ={}) == 2
    err = capsys.readouterr().err
    assert "base_url_map" in err and "too_large" in err


def test_a_key_with_the_line_break_of_its_file_is_sent_without_it(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(ti_bridge, "_sleep", lambda seconds: None)
    served = Mock()
    try:
        request = request_file(tmp_path, PUBLIC)
        out = tmp_path / "res.json"
        code = ti_bridge.main([str(request), "-o", str(out), "--base-url-map", str(served.map_file(tmp_path)),
                               "--provider", "virustotal", "--min-interval", "0"],
                              environ={"VT_API_KEY": "  " + KEYS["VT_API_KEY"] + "\r\n"})
        assert code == 0, capsys.readouterr().err
        assert {headers["x-apikey"] for _, headers in served.asked} == {KEYS["VT_API_KEY"]}
    finally:
        served.close()


# --- P2: the IDA address on the command line ------------------------------------------------------------------------

@pytest.mark.parametrize("url", ["http://127.0.0.1:0/mcp", "http://127.0.0.1:70000/mcp", "http://127.0.0.1:99999",
                                 "http://127.0.0.1:13337/../mcp", "http://127.0.0.1:13337/a/../../x",
                                 "http://localhost:13337/./mcp"])
def test_an_ida_address_out_of_range_or_with_dot_segments_is_refused_everywhere(tmp_path, url):
    with pytest.raises(CaseStrataError) as caught:
        agent_runner.ida_url({agent_runner.IDA_ENV: url})
    assert caught.value.detail["reason"] == "not_loopback"
    with pytest.raises(CaseStrataError) as caught:
        agent_runner._checked(Path(sys.executable), "http://127.0.0.1:8000/mcp", tmp_path, None, ida=url)
    assert caught.value.detail == {"argument": "ida", "reason": "not_loopback"}


def test_an_ida_address_with_a_port_and_plain_segments_still_passes(tmp_path):
    for url in ("http://127.0.0.1:1/mcp", "http://localhost:65535/a.b/c_d", "http://127.0.0.1:13337/..x/mcp"):
        assert agent_runner.ida_url({agent_runner.IDA_ENV: url}) == url
        agent_runner._checked(Path(sys.executable), "http://127.0.0.1:8000/mcp", tmp_path, None, ida=url)
