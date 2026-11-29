"""Packet captures (pcap, pcapng), read with ``dpkt`` (docs/spec/05_DESIGN_SPEC.md 6.1).

A record is a flow, not a packet: the packets of one (protocol, address, port, address, port), in
either direction, the side that sent the first packet being the source. A flow ends when the
capture ends or when it has been quiet for ``IDLE`` seconds of capture time; a packet after that
starts a new flow. ``record_ref`` is ``flow:<n>``, n being the number of its first packet (from 1).

    first_ts, last_ts    capture times of its first and last packet (epoch seconds as text, 6 decimals)
    proto, src, sport, dst, dport
    packets_out, bytes_out, packets_in, bytes_in    (bytes of IP payload, as captured)
    tcp_flags            the TCP flags seen, as letters (S, A, F, R, P, U)
    http_method, http_host, http_uri, http_user_agent    from the first segment the source sent
    tls_sni              from a TLS ClientHello in the first segment the source sent
    dns_query            the first question of the first DNS packet
    ssh_client, ssh_server  the identification strings of an SSH connection (RFC 4253 4.2), each side's first
                         segment
    rdp_cookie           the user name an RDP client sends in its X.224 Connection Request
                         (``Cookie: mstshash=<name>``, [MS-RDPBCGR] 2.2.1.1)
    ntlm_user, ntlm_domain, ntlm_workstation  from an NTLM AUTHENTICATE message ([MS-NLMP] 2.2.1.3) in
                         the first LOOK_MAX segments the source sent
    smb_tree             the share of the first SMB2 TREE_CONNECT request ([MS-SMB2] 2.2.9) in those segments

There is no TCP reassembly: what HTTP and TLS say is read from the first segment only, and a request
or ClientHello split over segments is not seen (``first_segment_only``, info, once). The raw record is
the JSON of the flow; the packets stay in the capture.

    undecoded_packets    info: packets of a link or network layer not read here (counted, not flows)
    truncated_capture    degraded, lost 1: the capture ends inside a packet or block
    not_a_capture        degraded, lost 1: the header is not one dpkt reads
    too_many_flows       degraded: more than FLOWS_MAX flows open at once; the oldest are ended early
"""
from __future__ import annotations

import ipaddress
import struct
from collections import OrderedDict
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
IDLE = 600.0             # seconds of capture time
FLOWS_MAX = 500_000      # open at once
SWEEP_EVERY = 10_000     # packets
METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
FLAGS = ((0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U"))
TEXT_MAX = 2048
LOOK_MAX = 16            # source segments read for NTLM and SMB2 (they come after the first)
NTLM = b"NTLMSSP\x00"


def _ntlm(payload: bytes) -> dict[str, Any]:
    """User, domain and workstation of an NTLM AUTHENTICATE message (type 3) in ``payload``."""
    at = payload.find(NTLM)
    if at < 0 or len(payload) < at + 64 or struct.unpack_from("<I", payload, at + 8)[0] != 3:
        return {}
    flags = struct.unpack_from("<I", payload, at + 60)[0] if len(payload) >= at + 64 else 0
    out = {}
    for name, place in (("ntlm_domain", 28), ("ntlm_user", 36), ("ntlm_workstation", 44)):
        size, _, offset = struct.unpack_from("<HHI", payload, at + place)
        raw = payload[at + offset:at + offset + size]
        if size and len(raw) == size:
            text = raw.decode("utf-16-le" if flags & 1 else "latin-1", "replace")
            if text:
                out[name] = text[:TEXT_MAX]
    return out


def _smb_tree(payload: bytes) -> str | None:
    """The share path of an SMB2 TREE_CONNECT request: the SMB2 header (64 bytes, command 3) after the
    NetBIOS session header, then StructureSize 9, PathOffset and PathLength from the header's start."""
    at = payload.find(b"\xfeSMB")
    if at < 0 or len(payload) < at + 72:
        return None
    command, flags = struct.unpack_from("<H", payload, at + 12)[0], struct.unpack_from("<I", payload, at + 16)[0]
    if command != 3 or flags & 1:                 # 1: SMB2_FLAGS_SERVER_TO_REDIR, a response
        return None
    size, _, offset, length = struct.unpack_from("<HHHH", payload, at + 64)
    if size != 9:
        return None
    raw = payload[at + offset:at + offset + length]
    return raw.decode("utf-16-le", "replace")[:TEXT_MAX] if len(raw) == length and length else None


def _first(payload: bytes) -> dict[str, Any]:
    """What a source's first segment says beyond HTTP and TLS: an SSH identification, an RDP cookie."""
    if payload.startswith(b"SSH-"):
        return {"ssh_client": payload.split(b"\r\n", 1)[0].split(b"\n", 1)[0][:255].decode("latin-1")}
    if payload[:2] == b"\x03\x00" and len(payload) > 11 and payload[5] == 0xE0:      # TPKT, X.224 CR
        hit = payload.find(b"Cookie: mstshash=")
        if hit >= 0:
            end = payload.find(b"\r\n", hit)
            return {"rdp_cookie": payload[hit + 17:end if end > 0 else hit + 17 + 64].decode("latin-1", "replace")}
    return {}


def _ip_text(raw: bytes) -> str:
    return str(ipaddress.ip_address(bytes(raw)))


def _http(payload: bytes) -> dict[str, Any]:
    if not payload.startswith(METHODS):
        return {}
    head = payload.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
    parts = head[0].split(b" ")
    out = {"http_method": parts[0].decode("ascii", "replace"),
           "http_uri": parts[1].decode("utf-8", "replace")[:TEXT_MAX] if len(parts) > 1 else None}
    for line in head[1:]:
        name, _, value = line.partition(b":")
        key = name.strip().lower()
        if key == b"host":
            out["http_host"] = value.strip().decode("utf-8", "replace")[:TEXT_MAX]
        elif key == b"user-agent":
            out["http_user_agent"] = value.strip().decode("utf-8", "replace")[:TEXT_MAX]
    return out


def _sni(payload: bytes) -> str | None:
    """The server name of a TLS ClientHello that starts ``payload`` (RFC 8446 4.1.2, RFC 6066 3)."""
    try:
        if len(payload) < 6 or payload[0] != 22 or payload[5] != 1:
            return None
        at = 5 + 4 + 2 + 32              # record header, handshake header, version, random
        at += 1 + payload[at]            # session id
        (n,) = struct.unpack_from(">H", payload, at)
        at += 2 + n                      # cipher suites
        at += 1 + payload[at]            # compression methods
        (total,) = struct.unpack_from(">H", payload, at)
        at += 2
        end = min(at + total, len(payload))
        while at + 4 <= end:
            kind, size = struct.unpack_from(">HH", payload, at)
            at += 4
            if kind == 0:  # server_name: list length, then (type, length, name)
                if size >= 5 and payload[at + 2] == 0:
                    (length,) = struct.unpack_from(">H", payload, at + 3)
                    if at + 5 + length > len(payload):  # cut in the middle of the name: not seen
                        return None
                    return payload[at + 5:at + 5 + length].decode("ascii", "replace")[:TEXT_MAX] or None
                return None
            at += size
    except (IndexError, struct.error):
        return None
    return None


class _Flow:
    __slots__ = ("number", "key", "first", "last", "packets", "bytes", "flags", "meta", "looked", "segments", "heard")

    def __init__(self, number: int, key: tuple, ts: float) -> None:
        self.number, self.key, self.first, self.last = number, key, ts, ts
        self.packets = [0, 0]
        self.bytes = [0, 0]
        self.flags = 0
        self.meta: dict[str, Any] = {}
        self.looked = False   # the source's first segment with a payload was read
        self.segments = 0     # source segments read for NTLM and SMB2
        self.heard = False    # the destination's first segment with a payload was read

    def fields(self) -> dict[str, Any]:
        proto, src, sport, dst, dport = self.key
        out: dict[str, Any] = {
            "first_ts": f"{self.first:.6f}", "last_ts": f"{self.last:.6f}", "proto": proto, "src": src, "sport": sport,
            "dst": dst, "dport": dport, "packets_out": self.packets[0], "bytes_out": self.bytes[0],
            "packets_in": self.packets[1], "bytes_in": self.bytes[1],
            "duration_ms": int(round((self.last - self.first) * 1000))}
        if proto == "tcp":
            out["tcp_flags"] = "".join(letter for bit, letter in FLAGS if self.flags & bit)
        out.update(self.meta)
        return out


class PcapParser:
    name = "pcap"
    version = "2"   # 2: SSH identification strings, RDP cookie, NTLM user, SMB2 share (F14)
    artifacts = ("pcap",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        return 0.95 if head[:4] in PCAP_MAGICS or head[:4] == PCAPNG_MAGIC else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """The fields of a record again: its raw record is their JSON (renormalize)."""
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        import dpkt  # the wheel is imported where it is used

        flows: OrderedDict[tuple, _Flow] = OrderedDict()  # the least recently seen first
        undecoded = 0
        segment_only = False
        with src.open() as handle:
            try:
                reader = dpkt.pcapng.Reader(handle) if src.head(4) == PCAPNG_MAGIC else dpkt.pcap.Reader(handle)
            except (ValueError, dpkt.dpkt.Error, struct.error) as exc:
                yield ParseIssue("not_a_capture", "flow:0", lost=1, sample=str(exc)[:200])
                return
            link = reader.datalink()
            classic = src.head(4) in PCAP_MAGICS
            order = "<" if src.head(4) in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            at = 24  # where the next record header of a classic pcap starts
            number = 0
            packets = iter(reader)
            while True:
                try:
                    ts, frame = next(packets)
                except StopIteration:
                    break
                except (ValueError, dpkt.dpkt.Error, struct.error) as exc:
                    yield ParseIssue("truncated_capture", f"flow:{number + 1}", lost=1, sample=str(exc)[:200])
                    break
                number += 1
                if classic:
                    # dpkt hands out a record cut by the end of the file as if it were whole
                    header = src_bytes(handle, at, 16)
                    caplen = struct.unpack(order + "I", header[8:12])[0] if len(header) == 16 else len(frame)
                    at += 16 + len(frame)
                    if caplen != len(frame):
                        yield ParseIssue("truncated_capture", f"flow:{number}", lost=1,
                                         sample=f"packet {number}: {len(frame)} of {caplen} bytes")
                        break
                found = _decode(dpkt, link, frame)
                if found is None:
                    undecoded += 1
                    continue
                key, reverse, size, flags, payload, dns_name = found
                ts = float(ts)
                flow = flows.get(reverse)
                direction = 1
                if flow is None or ts - flow.last > IDLE:
                    if flow is not None:
                        yield _record(flows.pop(reverse))
                    flow = flows.get(key)
                    direction = 0
                    if flow is not None and ts - flow.last > IDLE:
                        yield _record(flows.pop(key))
                        flow = None
                    if flow is None:
                        if len(flows) >= FLOWS_MAX:
                            _, oldest = flows.popitem(last=False)
                            yield ParseIssue("too_many_flows", f"flow:{oldest.number}")
                            yield _record(oldest)
                        flow = flows[key] = _Flow(number, key, ts)
                flows.move_to_end(flow.key)
                flow.last = max(flow.last, ts)
                flow.packets[direction] += 1
                flow.bytes[direction] += size
                flow.flags |= flags
                if dns_name is not None and "dns_query" not in flow.meta:
                    flow.meta["dns_query"] = dns_name
                if direction == 0 and payload and not flow.looked:
                    flow.looked = True
                    meta = _http(payload)
                    sni = _sni(payload) if not meta else None
                    if sni:
                        meta["tls_sni"] = sni
                    if meta:
                        flow.meta.update(meta)
                        segment_only = True
                    else:
                        flow.meta.update(_first(payload))
                if direction == 1 and payload and not flow.heard:
                    flow.heard = True
                    if payload.startswith(b"SSH-"):
                        flow.meta["ssh_server"] = payload.split(b"\r\n", 1)[0].split(b"\n", 1)[0][:255].decode("latin-1")
                if direction == 0 and payload and flow.segments < LOOK_MAX and key[0] == "tcp" and \
                        (key[4] in (445, 139) or key[2] in (445, 139) or NTLM in payload):
                    flow.segments += 1
                    if "ntlm_user" not in flow.meta:
                        flow.meta.update(_ntlm(payload))
                    if "smb_tree" not in flow.meta:
                        tree = _smb_tree(payload)
                        if tree:
                            flow.meta["smb_tree"] = tree
                if number % SWEEP_EVERY == 0:
                    while flows:  # the least recently seen are first: stop at the first that is not idle
                        oldest = next(iter(flows.values()))
                        if ts - oldest.last <= IDLE:
                            break
                        yield _record(flows.pop(oldest.key))
        for flow in sorted(flows.values(), key=lambda f: f.number):
            yield _record(flow)
        if undecoded:
            yield ParseIssue("undecoded_packets", severity="info", sample=f"{undecoded} packets")
        if segment_only:
            yield ParseIssue("first_segment_only", severity="info")


def src_bytes(handle: Any, at: int, size: int) -> bytes:
    """``size`` bytes at ``at``, the reader's place in the file left as it was."""
    here = handle.tell()
    handle.seek(at)
    data = handle.read(size)
    handle.seek(here)
    return data


def _record(flow: _Flow) -> RawRecord:
    fields = flow.fields()
    return RawRecord(f"flow:{flow.number}", fields, orjson.dumps(fields))


def _decode(dpkt: Any, link: int, frame: bytes) -> tuple | None:
    """(key, reverse key, size, TCP flags, payload, DNS question) of one frame, or None."""
    try:
        if link == 1:
            ip = dpkt.ethernet.Ethernet(frame).data
        elif link == 113:
            ip = dpkt.sll.SLL(frame).data
        elif link == 0:
            ip = dpkt.loopback.Loopback(frame).data
        elif link in (101, 228, 229, 12, 14):
            ip = dpkt.ip.IP(frame) if frame[:1] and frame[0] >> 4 == 4 else dpkt.ip6.IP6(frame)
        else:
            return None
    except (dpkt.dpkt.Error, struct.error, ValueError, IndexError):
        return None
    if isinstance(ip, dpkt.ip.IP):
        proto_number, size = ip.p, max(len(ip) - ip.hl * 4, 0)
    elif isinstance(ip, dpkt.ip6.IP6):
        proto_number, size = ip.nxt, ip.plen
    else:
        return None
    src, dst = _ip_text(ip.src), _ip_text(ip.dst)
    segment = ip.data
    flags, payload, dns_name = 0, b"", None
    if isinstance(segment, dpkt.tcp.TCP):
        proto, sport, dport, flags, payload = "tcp", segment.sport, segment.dport, segment.flags, bytes(segment.data)
    elif isinstance(segment, dpkt.udp.UDP):
        proto, sport, dport, payload = "udp", segment.sport, segment.dport, bytes(segment.data)
        if 53 in (sport, dport) and payload:
            try:
                question = dpkt.dns.DNS(payload).qd
                dns_name = question[0].name[:TEXT_MAX] if question else None
            except (dpkt.dpkt.Error, struct.error, ValueError, IndexError, UnicodeError):
                dns_name = None
            payload = b""
    elif proto_number in (1, 58):
        proto, sport, dport = "icmp" if proto_number == 1 else "icmp6", 0, 0
    else:
        proto, sport, dport = str(proto_number), 0, 0
    return (proto, src, sport, dst, dport), (proto, dst, dport, src, sport), size, flags, payload, dns_name
