"""Builds SYNTHETIC lab PCAP files for the controlled test environment.

Everything is artificial: fictional hosts (*.example), private/documentation IP addresses, synthetic certificates
signed by a throw-away "Synthetic Lab CA", and placeholder application data. No real service is contacted, no real
traffic is recorded, no credentials or tokens exist anywhere in these files.

    python scripts/make_lab_pcaps.py        # (re)writes lab/pcaps/*.pcap and lab/pcaps/MANIFEST.json
"""
from __future__ import annotations

import json
import random
import struct
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

START = datetime(2025, 6, 1, 12, 0, tzinfo=timezone.utc)
APPDATA_MARKER = b"SYNTHETIC-APPDATA-PLACEHOLDER-NOT-REAL-CONTENT"
MSS = 1400


@dataclass
class Scenario:
    name: str
    description: str
    label: str  # "benign" or "attack-like" (the scenario's design intent, not a detection result)
    sni: str
    tls: str = "1.2"               # "1.0", "1.2" or "1.3"
    cipher: int = 0xC02F
    cert_age_hours: float = 24 * 90
    cert_valid_days: int = 365
    self_signed: bool = False
    san: list[str] | None = None   # None -> [sni]
    rtt_ms: float = 30.0
    response_delay_ms: float = 80.0
    dns_ttl: int = 300
    client_ip: str = "10.0.0.5"
    server_ip: str = "203.0.113.10"
    start_offset_s: float = 0.0
    old_client: bool = False


SCENARIOS = [
    Scenario("legitimate_auth_tls12", "Ordinary TLS 1.2 sign-in host: valid long-lived certificate, normal timing.",
             "benign", "sso.idp.example", server_ip="203.0.113.10"),
    Scenario("legitimate_tls13", "Ordinary TLS 1.3 connection. The certificate is encrypted, so none is visible.",
             "benign", "www.shop.example", tls="1.3", cipher=0x1301, server_ip="203.0.113.11"),
    Scenario("impersonation_fresh_cert", "Look-alike brand domain with a certificate issued a few hours earlier.",
             "attack-like", "login.rnicrosoft-secure.example", cert_age_hours=4, dns_ttl=60, server_ip="198.51.100.20"),
    Scenario("reverse_proxy_delay", "Look-alike domain whose server answers only after a long delay (relay-like), fresh certificate, short DNS TTL.",
             "attack-like", "login.rnicrosoft-secure.example", cert_age_hours=6, dns_ttl=30, response_delay_ms=650,
             rtt_ms=45, server_ip="198.51.100.21"),
    Scenario("unusual_tls_metadata", "Legacy TLS 1.0, weak RC4 cipher, self-signed certificate that does not cover the requested name.",
             "attack-like", "portal.docs-share.example", tls="1.0", cipher=0x0005, self_signed=True,
             san=["unrelated.example"], cert_age_hours=48, old_client=True, server_ip="198.51.100.22"),
    Scenario("combined_indicators", "Look-alike domain + TLS 1.0 + self-signed fresh certificate + short TTL + slow relay-like response.",
             "attack-like", "login.rnicrosoft-secure.example", tls="1.0", cipher=0x000A, self_signed=True,
             cert_age_hours=2, dns_ttl=20, response_delay_ms=800, rtt_ms=60, old_client=True, server_ip="198.51.100.23"),
    Scenario("benign_vpn_slow_link", "BENIGN anomaly: a normal site reached over a slow VPN (high round-trip time and response delay).",
             "benign", "www.news.example", rtt_ms=380, response_delay_ms=700, server_ip="203.0.113.12"),
    Scenario("benign_cdn_short_ttl", "BENIGN anomaly: CDN-hosted site with a very short DNS TTL and a certificate renewed two days ago.",
             "benign", "static.cdn-site.example", cert_age_hours=48, dns_ttl=30, server_ip="203.0.113.13"),
]


# ---------------------------------------------------------------- certificates
def _make_cert(subject_cn: str, sans: list[str], not_before: datetime, not_after: datetime, *, self_signed: bool, ca):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer, signer = (subject, key) if self_signed else (ca[1], ca[0])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(not_before).not_valid_after(not_after)
               .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False))
    return builder.sign(signer, hashes.SHA256()).public_bytes(Encoding.DER)


def _lab_ca():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from cryptography import x509

    return ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Lab CA")])


# ---------------------------------------------------------------- TLS byte builders
def _u16(n: int) -> bytes:
    return struct.pack(">H", n)


def _u24(n: int) -> bytes:
    return n.to_bytes(3, "big")


def _ext(ext_type: int, data: bytes) -> bytes:
    return _u16(ext_type) + _u16(len(data)) + data


def _record(content_type: int, version: int, body: bytes) -> bytes:
    return bytes([content_type]) + _u16(version) + _u16(len(body)) + body


def _handshake(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + _u24(len(body)) + body


def client_hello(sni: str, scenario: Scenario, rng: random.Random) -> bytes:
    legacy = scenario.tls == "1.0" or scenario.old_client
    version = 0x0301 if legacy else 0x0303
    ciphers = [0x0005, 0x000A, 0x002F] if legacy else [0x0A0A, 0x1301, 0x1302, 0xC02F, 0xC030, 0xCCA8, 0x009C]
    name = sni.encode()
    sni_ext = _ext(0, _u16(len(name) + 3) + b"\x00" + _u16(len(name)) + name)
    groups = [0x0A0A, 0x001D, 0x0017, 0x0018] if not legacy else [0x0017, 0x0018]
    exts = sni_ext + _ext(10, _u16(len(groups) * 2) + b"".join(_u16(g) for g in groups)) + _ext(11, b"\x01\x00")
    if scenario.tls == "1.3":
        exts += _ext(43, b"\x06" + _u16(0x0A0A) + _u16(0x0304) + _u16(0x0303))
    body = (_u16(version) + rng.randbytes(32) + b"\x00" + _u16(len(ciphers) * 2) + b"".join(_u16(c) for c in ciphers)
            + b"\x01\x00" + _u16(len(exts)) + exts)
    return _record(22, version, _handshake(1, body))


def server_hello_flight(scenario: Scenario, cert_der: bytes | None, rng: random.Random) -> bytes:
    legacy_version = {"1.0": 0x0301, "1.2": 0x0303, "1.3": 0x0303}[scenario.tls]
    exts = _ext(43, _u16(0x0304)) if scenario.tls == "1.3" else b""
    hello = _handshake(2, _u16(legacy_version) + rng.randbytes(32) + b"\x00" + _u16(scenario.cipher) + b"\x00"
                       + _u16(len(exts)) + exts)
    if scenario.tls == "1.3":  # everything after ServerHello is encrypted
        return (_record(22, 0x0303, hello) + _record(20, 0x0303, b"\x01")
                + _record(23, 0x0303, rng.randbytes(1200)) + _record(23, 0x0303, rng.randbytes(600)))
    cert_body = _u24(len(cert_der) + 3) + _u24(len(cert_der)) + cert_der
    return (_record(22, legacy_version, hello) + _record(22, legacy_version, _handshake(11, cert_body))
            + _record(22, legacy_version, _handshake(14, b"")))


# ---------------------------------------------------------------- packets
def build_packets(scenario: Scenario, ca, seed: int = 1):
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw

    rng = random.Random(f"{seed}:{scenario.name}")
    t0 = START.timestamp() + scenario.start_offset_s
    rtt, delay = scenario.rtt_ms / 1000, scenario.response_delay_ms / 1000
    c, s, resolver = scenario.client_ip, scenario.server_ip, "10.0.0.53"
    cport, sport = 40000 + rng.randrange(2000), 443
    packets = []

    def add(pkt, t):
        pkt.time = t
        packets.append(pkt)

    eth = lambda: Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")  # noqa: E731

    # DNS lookup (query, then answer)
    qname = scenario.sni + "."
    add(eth() / IP(src=c, dst=resolver) / UDP(sport=53000, dport=53) / DNS(id=0x1234, rd=1, qd=DNSQR(qname=qname)), t0 - 0.2)
    add(eth() / IP(src=resolver, dst=c) / UDP(sport=53, dport=53000) / DNS(
        id=0x1234, qr=1, rd=1, ra=1, qd=DNSQR(qname=qname),
        an=DNSRR(rrname=qname, type="A", ttl=scenario.dns_ttl, rdata=s)), t0 - 0.19)

    cseq, sseq = 1000, 5000
    add(eth() / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="S", seq=cseq), t0)
    add(eth() / IP(src=s, dst=c) / TCP(sport=sport, dport=cport, flags="SA", seq=sseq, ack=cseq + 1), t0 + rtt)
    cseq, sseq = cseq + 1, sseq + 1
    add(eth() / IP(src=c, dst=s) / TCP(sport=cport, dport=sport, flags="A", seq=cseq, ack=sseq), t0 + rtt + 0.0005)

    state = {"cseq": cseq, "sseq": sseq}

    def send(from_client: bool, data: bytes, t: float):
        src, dst, sp, dp = (c, s, cport, sport) if from_client else (s, c, sport, cport)
        key, other = ("cseq", "sseq") if from_client else ("sseq", "cseq")
        for i in range(0, len(data), MSS):
            chunk = data[i:i + MSS]
            add(eth() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags="PA", seq=state[key], ack=state[other])
                / Raw(load=chunk), t + i / MSS * 0.0002)
            state[key] += len(chunk)

    cert_der = None
    if scenario.tls != "1.3":
        not_before = START - timedelta(hours=scenario.cert_age_hours)
        cert_der = _make_cert(scenario.sni, scenario.san if scenario.san is not None else [scenario.sni],
                              not_before, not_before + timedelta(days=scenario.cert_valid_days),
                              self_signed=scenario.self_signed, ca=ca)

    t = t0 + rtt + 0.001
    hello = client_hello(scenario.sni, scenario, rng)
    send(True, hello, t)
    send(False, server_hello_flight(scenario, cert_der, rng), t + 0.004)
    t += 0.01
    version = {"1.0": 0x0301, "1.2": 0x0303, "1.3": 0x0303}[scenario.tls]
    if scenario.tls == "1.3":
        send(True, _record(20, version, b"\x01") + _record(23, version, rng.randbytes(80)), t)
    else:
        key_exchange = _record(22, version, _handshake(16, rng.randbytes(66)))
        send(True, key_exchange + _record(20, version, b"\x01") + _record(22, version, rng.randbytes(40)), t)
        send(False, _record(20, version, b"\x01") + _record(22, version, rng.randbytes(40)), t + 0.004)
    t += 0.02
    placeholder = (APPDATA_MARKER * 4)[:180]
    send(True, _record(23, version, placeholder), t)             # "request" (placeholder bytes)
    send(False, _record(23, version, (APPDATA_MARKER * 40)[:1800]), t + delay)  # "response"
    packets.sort(key=lambda p: p.time)
    # Round-trip through bytes so in-memory packets look exactly like packets read from a file or the wire
    # (scapy leaves length/count fields unset until serialisation).
    rebuilt = []
    for p in packets:
        q = Ether(bytes(p))
        q.time = p.time
        rebuilt.append(q)
    return rebuilt


def write_all(out_dir: Path, seed: int = 1) -> list[dict]:
    from scapy.utils import wrpcap

    out_dir.mkdir(parents=True, exist_ok=True)
    ca = _lab_ca()
    manifest = []
    for scenario in SCENARIOS:
        wrpcap(str(out_dir / f"{scenario.name}.pcap"), build_packets(scenario, ca, seed))
        manifest.append({"file": f"{scenario.name}.pcap", **asdict(scenario)})
    (out_dir / "MANIFEST.json").write_text(json.dumps({
        "synthetic": True,
        "note": "All captures are artificial. Hosts are fictional (*.example), addresses are private or documentation "
                "ranges, certificates come from a throw-away synthetic CA, application data is placeholder text. "
                "'label' is the scenario's design intent, not a detection result.",
        "scenarios": manifest}, indent=2), encoding="utf-8")
    return manifest
