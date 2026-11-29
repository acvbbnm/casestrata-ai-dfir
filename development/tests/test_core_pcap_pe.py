"""Packet captures as flows and PE files looked at statically (design spec 6.1, Phase B bundle B8)."""
import hashlib
import io
from pathlib import Path

import dpkt
import pytest

from casestrata.core import frames, normalize, worker
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.frames import Request
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, registry
from casestrata.core.parsers import pcap as pcap_module
from casestrata.core.parsers.pcap import PcapParser, _sni
from casestrata.core.parsers.pe import PeParser
from casestrata.core.store import casedir
import net_build as nb


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def parsed(parser, data: bytes, name: str) -> list:
    return list(parser.parse(src(data), ParseContext(f"root:x/{name}", name)))


def records(found: list) -> list[RawRecord]:
    return [f for f in found if isinstance(f, RawRecord)]


def issues(found: list) -> list[tuple]:
    return [(i.reason, i.severity, i.lost) for i in found if isinstance(i, ParseIssue)]


# --- PCAP -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("ng", [False, True])
def test_a_capture_becomes_flows_oriented_by_their_first_packet(ng):
    found = parsed(PcapParser(), nb.pcap(nb.session(), ng=ng), "c.pcap")
    http, dns, tls = records(found)
    assert http.record_ref == "flow:1" and dns.record_ref == "flow:5" and tls.record_ref == "flow:7"
    f = http.fields
    assert (f["src"], f["sport"], f["dst"], f["dport"], f["proto"]) == (nb.A, 49152, nb.B, 80, "tcp")
    assert (f["packets_out"], f["packets_in"], f["tcp_flags"], f["first_ts"], f["last_ts"], f["duration_ms"]) == (
        3, 2, "SAFP", "1795251601.250000", "1795251603.750000", 2500)
    assert (f["http_method"], f["http_host"], f["http_uri"], f["http_user_agent"]) == (
        "GET", "evil.example", "/a.ps1", "curl/8.0")
    assert dns.fields["dns_query"] == "c2.example" and dns.fields["packets_in"] == 1
    assert tls.fields["tls_sni"] == "c2.example"
    assert issues(found) == [("first_segment_only", "info", 0)]
    assert frames.encode(http)


def test_a_flow_quiet_for_longer_than_idle_ends_and_the_next_packet_starts_another():
    t = nb.T0
    packets = [(t, nb.tcp(nb.A, 1, nb.B, 2)), (t + pcap_module.IDLE + 1, nb.tcp(nb.B, 2, nb.A, 1)),
               (t + pcap_module.IDLE + 2, nb.tcp(nb.A, 1, nb.B, 2))]
    flows = records(parsed(PcapParser(), nb.pcap(packets), "c.pcap"))
    assert [(r.record_ref, r.fields["src"], r.fields["packets_out"], r.fields["packets_in"]) for r in flows] == [
        ("flow:1", nb.A, 1, 0), ("flow:2", nb.B, 1, 1)]


def test_too_many_open_flows_end_the_oldest(monkeypatch):
    monkeypatch.setattr(pcap_module, "FLOWS_MAX", 2)
    packets = [(nb.T0 + i, nb.udp(nb.A, 1000 + i, nb.B, 9)) for i in range(3)]
    found = parsed(PcapParser(), nb.pcap(packets), "c.pcap")
    assert [r.fields["sport"] for r in records(found)] == [1000, 1001, 1002]
    assert issues(found) == [("too_many_flows", "degraded", 0)]


def test_a_capture_cut_inside_a_packet_keeps_the_flows_before_and_is_partial():
    data = nb.pcap(nb.session())
    found = parsed(PcapParser(), data[:-10], "c.pcap")
    assert ("truncated_capture", "degraded", 1) in issues(found)
    assert len(records(found)) == 3


def test_frames_of_a_link_not_read_here_are_counted():
    data = nb.pcap([(nb.T0, b"\x00" * 40)], linktype=147)
    found = parsed(PcapParser(), data, "c.pcap")
    assert records(found) == [] and issues(found) == [("undecoded_packets", "info", 0)]


def test_a_raw_ip_capture_is_read():
    frame = nb.tcp(nb.A, 1, nb.B, 2)[14:]  # without the Ethernet header
    (flow,) = records(parsed(PcapParser(), nb.pcap([(nb.T0, frame)], linktype=101), "c.pcap"))
    assert flow.fields["src"] == nb.A


def test_what_is_not_a_capture_is_one_lost_and_the_sni_reader_does_not_fall_over():
    assert issues(parsed(PcapParser(), b"\xd4\xc3\xb2\xa1" + b"\x00" * 4, "c.pcap")) == [("not_a_capture", "degraded", 1)]
    hello = nb.client_hello("c2.example")
    assert _sni(hello) == "c2.example"
    assert all(_sni(hello[:n]) in (None, "c2.example") for n in range(len(hello)))
    assert _sni(b"\x17\x03\x03\x00\x05hello") is None


def served(data: bytes, name: str) -> list[RawRecord]:
    parser = registry.choose(data[:4096], name).parser
    out = io.BytesIO()
    worker.serve(Request(parser.name, f"root:x/{name}", hashlib.sha256(data).digest(), len(data), None,
                         artifact=parser.artifacts[0], norm_hash=normalize.default().norm_hash.hex()), src(data), out)
    return [f for f in frames.read(io.BytesIO(out.getvalue())) if isinstance(f, RawRecord)]


def test_a_flow_is_one_event_at_its_first_packet():
    http = served(nb.pcap(nb.session()), "c.pcapng")[0]
    (t,) = http.norm.times
    assert (t.ts_field, t.time_kind, t.ts_us, t.tz_basis) == ("first_ts", "first_seen", 1_795_251_601_250_000,
                                                              "utc_by_format")
    assert http.norm.columns["domain"] == "evil.example"


# --- PE -------------------------------------------------------------------------------------------

def test_a_pe_file_gives_its_headers_hashes_and_sections():
    data = nb.pe()
    parser = PeParser()
    assert parser.sniff(data[:4096], "x.bin") == 0.9
    assert parser.sniff(b"MZ" + b"\x00" * 62, "x.exe") == 0.0  # e_lfanew 0 points at MZ, not PE
    found = parsed(parser, data, "x.exe")
    assert issues(found) == []
    f = records(found)[0].fields
    assert (f["machine"], f["is_dll"], f["timestamp"], f["subsystem"], f["signed"], f["imports"]) == (
        "IMAGE_FILE_MACHINE_I386", False, 1_700_000_000, "IMAGE_SUBSYSTEM_WINDOWS_CUI", False, [])
    assert f["sha256"] == hashlib.sha256(data).hexdigest() and f["sections"][0]["name"] == ".text"
    assert records(parsed(parser, nb.pe(0, dll=True), "y.dll"))[0].fields["timestamp"] is None


def test_a_header_too_far_to_see_is_trusted_by_its_name_only():
    head = b"MZ" + b"\x00" * 58 + (8000).to_bytes(4, "little") + b"\x00" * 100
    assert PeParser().sniff(head, "x.dll") == 0.6 and PeParser().sniff(head, "x.dat") == 0.0


def test_what_pefile_cannot_read_is_one_lost():
    data = bytearray(nb.pe())
    data[64:68] = b"PX\x00\x00"
    assert issues(parsed(PeParser(), bytes(data), "x.exe")) == [("not_pe", "degraded", 1)]


NOTEPAD = Path("C:/Windows/System32/notepad.exe")


@pytest.mark.skipif(not NOTEPAD.is_file(), reason="a Windows system file to read")
def test_a_real_program_gives_its_imports_and_version_strings():
    f = records(parsed(PeParser(), NOTEPAD.read_bytes(), "notepad.exe"))[0].fields
    assert f["imports"] and f["import_count"] > 0 and len(f["imphash"]) == 32
    assert f["original_file_name"].lower() == "notepad.exe" and f["version"]["CompanyName"]


def test_the_engine_reads_a_capture_and_a_program(tmp_path):
    from test_core_engine import ingest, query
    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "c.pcap").write_bytes(nb.pcap(nb.session()))
    (tmp_path / "ev" / "x.exe").write_bytes(nb.pe())
    assert ingest(case, tmp_path / "ev").state == "finished"
    assert dict(query(case, "SELECT lineage, parser || ':' || state || ':' || records_ok FROM streams")) == {
        "root:kape/c.pcap": "pcap:completed:3", "root:kape/x.exe": "pe:completed:1"}
    assert query(case, "SELECT count(*) FROM events WHERE artifact = 'pcap' AND event_type = 'network_flow'") == [(3,)]
    assert query(case, "SELECT file_hash FROM events WHERE artifact = 'pe'") == [
        (hashlib.sha256(nb.pe()).hexdigest(),)]
    assert dpkt  # the wheel the parser uses
