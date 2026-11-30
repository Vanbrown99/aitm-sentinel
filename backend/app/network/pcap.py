"""Offline (and in-memory) packet analysis -> network EVENTS made of metadata only.

Pipeline
  packets -> DNS records + TCP flows -> reassemble the first bytes of each direction -> parse the TLS handshake
  -> one event per TLS flow (+ one per DNS answer that no TLS flow used).

Privacy by construction
- Only the first MAX_STREAM_BYTES of each direction are ever held in memory, and only to parse the handshake.
- Application-data bytes are never inspected, stored or returned. Events contain handshake metadata,
  DNS names/answers, and timings.
- Nothing is decrypted.

Timing (stated honestly)
- tcp_rtt_ms: SYN -> SYN/ACK. This is the distance between the CLIENT and whoever answers it. A reverse proxy
  answering the victim directly will NOT show extra delay here.
- response_delay_ms: first client application-data record -> first server application-data record (timing
  only; the bytes are not read). A relay that must fetch the page from the real site first tends to add delay
  here, but so do slow servers, VPNs and congestion. Only measured for TLS <= 1.2.
"""
from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.network import tls

logger = logging.getLogger(__name__)

MAX_STREAM_BYTES = 64 * 1024
MAX_PACKETS = 200_000
MAX_FLOWS = 20_000

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class PcapError(Exception):
    pass


@dataclass
class _Segment:
    time: float
    seq: int
    data: bytes


@dataclass
class _Flow:
    first_time: float
    client: tuple[str, int] | None = None
    syn_time: float | None = None
    synack_time: float | None = None
    sides: dict = field(default_factory=dict)  # (ip, port) -> list[_Segment]
    kept: dict = field(default_factory=dict)   # (ip, port) -> bytes kept so far


@dataclass
class DnsRecord:
    time: float
    client: str
    resolver: str
    query: str
    query_type: str
    answers: list[str]
    ttl: int | None
    response_code: str


@dataclass
class PcapEvent:
    """`event` fits app.schemas.events.NetworkEventIn (minus is_simulated). `timing` is informational."""
    event: dict
    timing: dict
    latency_source: str | None


@dataclass
class PcapAnalysis:
    events: list[PcapEvent]
    stats: dict
    warnings: list[str]


def _reassemble(segments: list[_Segment]) -> bytes:
    """Contiguous bytes from the first segment, tolerating reordering, duplicates and overlaps. Stops at a gap."""
    if not segments:
        return b""
    ordered = sorted(segments, key=lambda s: s.seq)
    expected, out = ordered[0].seq, bytearray()
    for seg in ordered:
        if seg.seq > expected:
            break
        data = seg.data[expected - seg.seq:]
        out += data
        expected += len(data)
    return bytes(out)


def _to_text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("ascii", "ignore").rstrip(".").lower()
    return str(value).rstrip(".").lower()


def _first(value):
    """Scapy returns a single layer or a list depending on the version/field."""
    return value[0] if isinstance(value, list) else value


def _dns_records(pkt, time: float, out: list[DnsRecord], src: str, dst: str) -> None:
    from scapy.layers.dns import DNS

    dns = pkt[DNS]
    if dns.qr != 1 or not dns.qdcount:
        return
    question = _first(dns.qd)
    query = _to_text(question.qname)
    answers, ttls = [], []
    records = dns.an if dns.ancount else []
    for i in range(dns.ancount or 0):
        rr = records[i]
        if rr.type in (1, 28, 5):
            answers.append(_to_text(rr.rdata))
            ttls.append(int(rr.ttl))
    out.append(DnsRecord(
        time=time, client=dst, resolver=src, query=query,
        query_type=QTYPES.get(int(question.qtype), f"TYPE{int(question.qtype)}"),
        answers=answers[:50], ttl=min(ttls) if ttls else None,
        response_code=RCODES.get(int(dns.rcode), f"RCODE{int(dns.rcode)}"),
    ))


def _utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _app_data_delay(flow: _Flow, client: tuple, server: tuple) -> float | None:
    def first_app_data(side):
        times = [s.time for s in sorted(flow.sides.get(side, []), key=lambda s: s.time) if s.data[:1] == b"\x17"]
        return times[0] if times else None

    client_time = first_app_data(client)
    if client_time is None:
        return None
    later = [s.time for s in flow.sides.get(server, []) if s.data[:1] == b"\x17" and s.time >= client_time]
    return round((min(later) - client_time) * 1000, 2) if later else None


def _tls_event(flow: _Flow, dns_by_name: dict, dns_by_ip: dict, latency_source: str) -> PcapEvent | None:
    sides = list(flow.sides)
    if len(sides) < 1:
        return None
    streams = {side: _reassemble(flow.sides[side]) for side in sides}
    hello = server_hello = None
    client = server = None
    cert_der: list[bytes] = []
    for side, stream in streams.items():
        try:
            messages = tls.handshake_messages(tls.parse_records(stream))
        except tls.TlsParseError:
            continue
        for msg_type, body in messages:
            try:
                if msg_type == tls.HS_CLIENT_HELLO and hello is None:
                    hello, client = tls.parse_client_hello(body), side
                elif msg_type == tls.HS_SERVER_HELLO and server_hello is None:
                    server_hello, server = tls.parse_server_hello(body), side
                elif msg_type == tls.HS_CERTIFICATE and not cert_der:
                    cert_der = tls.parse_certificates(body)
            except tls.TlsParseError:
                continue
    if hello is None and server_hello is None:
        return None

    client = client or flow.client or next((s for s in sides if s != server), sides[0])
    server = server or next((s for s in streams if s != client), None)
    server_ip = (server or ("", 0))[0]

    sni = hello.sni if hello else None
    record = dns_by_name.get(sni) if sni else None
    record = record or dns_by_ip.get(server_ip)
    destination = sni or (record.query if record else None) or server_ip
    if not destination:
        return None

    meta: dict = {}
    negotiated = None
    if server_hello:
        negotiated = server_hello.negotiated_version
        meta["version"] = tls.version_name(negotiated) or f"0x{negotiated:04X}"
        meta["cipher_suite"] = tls.cipher_name(server_hello.cipher)
        meta["ja3s"] = tls.ja3s(server_hello)
    if hello:
        meta["ja3"] = tls.ja3(hello)
        if sni:
            meta["sni"] = sni
        if not server_hello:
            meta["version"] = tls.version_name(max(hello.supported_versions or [hello.version], default=hello.version))
    if cert_der:
        meta.update(tls.certificate_metadata(cert_der[0]))

    rtt = None
    if flow.syn_time is not None and flow.synack_time is not None and flow.synack_time >= flow.syn_time:
        rtt = round((flow.synack_time - flow.syn_time) * 1000, 2)
    delay = _app_data_delay(flow, client, server) if server and negotiated is not None and negotiated <= 0x0303 else None
    chosen, source = None, None
    if latency_source in ("auto", "response_delay") and delay is not None:
        chosen, source = delay, "response_delay"
    elif latency_source in ("auto", "tcp_rtt") and rtt is not None:
        chosen, source = rtt, "tcp_rtt"

    event = {
        "source": client[0], "destination": destination, "protocol": "TLS", "timestamp": _utc(flow.first_time),
        "tls_metadata": {k: v for k, v in meta.items() if v not in (None, "", [])} or None,
        "dns_metadata": None if record is None else {
            "query": record.query, "query_type": record.query_type, "answers": record.answers,
            "ttl": record.ttl, "response_code": record.response_code,
        },
        "latency": chosen,
    }
    return PcapEvent(event, {"tcp_rtt_ms": rtt, "response_delay_ms": delay}, source)


def _load_scapy_layers() -> None:
    """Scapy registers link-layer and protocol dissectors when these modules are imported. They must be imported
    BEFORE a capture is opened, otherwise packets are returned as raw bytes. Done lazily to keep app start-up fast."""
    import scapy.layers.dns  # noqa: F401
    import scapy.layers.inet  # noqa: F401
    import scapy.layers.inet6  # noqa: F401
    import scapy.layers.l2  # noqa: F401


def analyze_packets(packets: Iterable, latency_source: str = "auto", max_packets: int = MAX_PACKETS) -> PcapAnalysis:
    _load_scapy_layers()
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    flows: dict[tuple, _Flow] = {}
    dns_records: list[DnsRecord] = []
    stats = {"packets": 0, "tcp_packets": 0, "dns_responses": 0, "tcp_flows": 0, "tls_flows": 0,
             "dns_only_events": 0, "truncated": False, "flows_dropped": 0}
    warnings: list[str] = []

    for pkt in packets:
        if stats["packets"] >= max_packets:
            stats["truncated"] = True
            warnings.append(f"Stopped after {max_packets} packets (safety limit).")
            break
        stats["packets"] += 1
        ip = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6] if pkt.haslayer(IPv6) else None
        if ip is None:
            continue
        time = float(pkt.time)
        try:
            if pkt.haslayer(UDP) and (pkt[UDP].sport == 53 or pkt[UDP].dport == 53) and pkt.haslayer("DNS"):
                before = len(dns_records)
                _dns_records(pkt, time, dns_records, str(ip.src), str(ip.dst))
                stats["dns_responses"] += len(dns_records) - before
            elif pkt.haslayer(TCP):
                stats["tcp_packets"] += 1
                tcp = pkt[TCP]
                a, b = (str(ip.src), int(tcp.sport)), (str(ip.dst), int(tcp.dport))
                key = tuple(sorted([a, b]))
                flow = flows.get(key)
                if flow is None:
                    if len(flows) >= MAX_FLOWS:
                        stats["flows_dropped"] += 1
                        continue
                    flow = flows[key] = _Flow(first_time=time)
                flags = int(tcp.flags)
                if flags & 0x02 and not flags & 0x10 and flow.syn_time is None:
                    flow.client, flow.syn_time = a, time
                elif flags & 0x12 == 0x12 and flow.synack_time is None and flow.client == b:
                    flow.synack_time = time
                payload = bytes(tcp.payload) if len(tcp.payload) else b""
                if payload and flow.kept.get(a, 0) < MAX_STREAM_BYTES:
                    room = MAX_STREAM_BYTES - flow.kept.get(a, 0)
                    flow.sides.setdefault(a, []).append(_Segment(time, int(tcp.seq), payload[:room]))
                    flow.kept[a] = flow.kept.get(a, 0) + len(payload[:room])
        except Exception:  # a malformed packet must never abort the whole analysis
            logger.debug("Skipped an unparsable packet", exc_info=True)
            continue

    stats["tcp_flows"] = len(flows)
    dns_by_name = {r.query: r for r in dns_records if r.answers}
    dns_by_ip = {a: r for r in dns_records for a in r.answers}

    events: list[PcapEvent] = []
    used_queries: set[str] = set()
    for flow in flows.values():
        event = _tls_event(flow, dns_by_name, dns_by_ip, latency_source)
        if event is None:
            continue
        stats["tls_flows"] += 1
        events.append(event)
        record = event.event["dns_metadata"]
        if record:
            used_queries.add(record["query"])

    seen: set[tuple] = set()
    for r in dns_records:
        key = (r.client, r.query, r.query_type)
        if r.query in used_queries or key in seen:
            continue
        seen.add(key)
        stats["dns_only_events"] += 1
        events.append(PcapEvent({
            "source": r.client, "destination": r.resolver, "protocol": "DNS", "timestamp": _utc(r.time),
            "tls_metadata": None, "latency": None,
            "dns_metadata": {"query": r.query, "query_type": r.query_type, "answers": r.answers,
                             "ttl": r.ttl, "response_code": r.response_code},
        }, {}, None))

    events.sort(key=lambda e: e.event["timestamp"])
    return PcapAnalysis(events, stats, warnings)


def analyze_pcap(path: str, latency_source: str = "auto", max_packets: int = MAX_PACKETS) -> PcapAnalysis:
    """Analyse a .pcap / .pcapng file (streamed; the file is never loaded whole)."""
    from scapy.utils import PcapReader

    _load_scapy_layers()
    try:
        reader = PcapReader(path)
    except Exception as exc:
        raise PcapError("Not a readable capture file") from exc
    try:
        return analyze_packets(reader, latency_source, max_packets)
    except PcapError:
        raise
    except Exception as exc:
        raise PcapError("The capture file is corrupt or truncated") from exc
    finally:
        reader.close()
