"""Passive TLS handshake METADATA parser.

Concepts
- A TLS connection starts with a plaintext handshake: the client says which versions, cipher suites and
  extensions it supports (ClientHello, including the server name it wants: SNI); the server answers with its
  choice (ServerHello) and, in TLS 1.2 and older, sends its certificate in the clear.
- TLS 1.3 encrypts the certificate. A passive observer therefore sees NO certificate for TLS 1.3 flows.
  That is a real limitation, not a bug.
- JA3 / JA3S are MD5 fingerprints of the client's / server's hello parameters. Two programs that negotiate
  differently get different fingerprints, which can reveal a relay (reverse proxy) with a different TLS stack.

What this module never does: decrypt anything, read application data, or keep payload bytes.
Every parser is bounds-checked and raises TlsParseError on malformed input (captures are untrusted).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import timezone

VERSION_NAMES = {0x0300: "SSL3.0", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}

# IANA names for common suites. Unknown suites are reported as hex so nothing is silently dropped.
CIPHER_NAMES = {
    0x0001: "TLS_RSA_WITH_NULL_MD5", 0x0002: "TLS_RSA_WITH_NULL_SHA", 0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA", 0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", 0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

EXT_SNI, EXT_GROUPS, EXT_POINT_FORMATS, EXT_SUPPORTED_VERSIONS = 0, 10, 11, 43
RECORD_HANDSHAKE = 22
HS_CLIENT_HELLO, HS_SERVER_HELLO, HS_CERTIFICATE = 1, 2, 11
MAX_CERTS_PARSED = 1  # only the leaf (server) certificate is described


class TlsParseError(ValueError):
    pass


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise TlsParseError("truncated")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def rest(self) -> bytes:
        return self.take(len(self.data) - self.pos)

    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos


def is_grease(value: int) -> bool:
    """GREASE values are random placeholders clients add on purpose; JA3 ignores them."""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


@dataclass
class ClientHello:
    version: int = 0
    ciphers: list[int] = field(default_factory=list)
    extensions: list[int] = field(default_factory=list)
    groups: list[int] = field(default_factory=list)
    point_formats: list[int] = field(default_factory=list)
    supported_versions: list[int] = field(default_factory=list)
    sni: str | None = None


@dataclass
class ServerHello:
    version: int = 0
    cipher: int = 0
    extensions: list[int] = field(default_factory=list)
    selected_version: int | None = None

    @property
    def negotiated_version(self) -> int:
        return self.selected_version or self.version


def parse_records(stream: bytes) -> list[tuple[int, bytes]]:
    """Split a reassembled TCP byte stream into TLS records. An incomplete final record is ignored."""
    records, pos = [], 0
    while pos + 5 <= len(stream):
        content_type = stream[pos]
        version = int.from_bytes(stream[pos + 1:pos + 3], "big")
        length = int.from_bytes(stream[pos + 3:pos + 5], "big")
        if not 0x0300 <= version <= 0x0304 or length > 16384 + 2048:
            raise TlsParseError("not a TLS record")
        if pos + 5 + length > len(stream):
            break
        records.append((content_type, stream[pos + 5:pos + 5 + length]))
        pos += 5 + length
    return records


def handshake_messages(records: list[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    """Handshake messages that are still in the clear. Reading stops at the first non-handshake record
    (ChangeCipherSpec or encrypted data), because everything after it is encrypted."""
    joined = bytearray()
    for content_type, body in records:
        if content_type != RECORD_HANDSHAKE:
            break
        joined += body
    messages, pos = [], 0
    while pos + 4 <= len(joined):
        length = int.from_bytes(joined[pos + 1:pos + 4], "big")
        if pos + 4 + length > len(joined):
            break
        messages.append((joined[pos], bytes(joined[pos + 4:pos + 4 + length])))
        pos += 4 + length
    return messages


def parse_client_hello(body: bytes) -> ClientHello:
    r = _Reader(body)
    hello = ClientHello(version=r.u16())
    r.take(32)
    r.take(r.u8())  # session id
    cipher_bytes = _Reader(r.take(r.u16()))
    while cipher_bytes.remaining >= 2:
        hello.ciphers.append(cipher_bytes.u16())
    r.take(r.u8())  # compression methods
    if r.remaining == 0:
        return hello
    extensions = _Reader(r.take(r.u16()))
    while extensions.remaining >= 4:
        ext_type, ext_data = extensions.u16(), _Reader(extensions.take(extensions.u16()))
        hello.extensions.append(ext_type)
        if ext_type == EXT_SNI and ext_data.remaining >= 5:
            names = _Reader(ext_data.take(ext_data.u16()))
            while names.remaining >= 3:
                name_type, name = names.u8(), names.take(names.u16())
                if name_type == 0:
                    hello.sni = name.decode("ascii", "ignore").lower().rstrip(".") or None
                    break
        elif ext_type == EXT_GROUPS and ext_data.remaining >= 2:
            groups = _Reader(ext_data.take(ext_data.u16()))
            while groups.remaining >= 2:
                hello.groups.append(groups.u16())
        elif ext_type == EXT_POINT_FORMATS and ext_data.remaining >= 1:
            hello.point_formats = list(ext_data.take(ext_data.u8()))
        elif ext_type == EXT_SUPPORTED_VERSIONS and ext_data.remaining >= 1:
            versions = _Reader(ext_data.take(ext_data.u8()))
            while versions.remaining >= 2:
                hello.supported_versions.append(versions.u16())
    return hello


def parse_server_hello(body: bytes) -> ServerHello:
    r = _Reader(body)
    hello = ServerHello(version=r.u16())
    r.take(32)
    r.take(r.u8())
    hello.cipher = r.u16()
    r.u8()  # compression method
    if r.remaining < 2:
        return hello
    extensions = _Reader(r.take(r.u16()))
    while extensions.remaining >= 4:
        ext_type, ext_data = extensions.u16(), _Reader(extensions.take(extensions.u16()))
        hello.extensions.append(ext_type)
        if ext_type == EXT_SUPPORTED_VERSIONS and ext_data.remaining >= 2:
            hello.selected_version = ext_data.u16()
    return hello


def parse_certificates(body: bytes) -> list[bytes]:
    """DER certificates from a TLS 1.2 (or older) Certificate message."""
    r = _Reader(body)
    chain = _Reader(r.take(r.u24()))
    certs = []
    while chain.remaining >= 3 and len(certs) < MAX_CERTS_PARSED:
        certs.append(chain.take(chain.u24()))
    return certs


def _join(values) -> str:
    return "-".join(str(v) for v in values)


def ja3(hello: ClientHello) -> str:
    text = ",".join([
        str(hello.version),
        _join(c for c in hello.ciphers if not is_grease(c)),
        _join(e for e in hello.extensions if not is_grease(e)),
        _join(g for g in hello.groups if not is_grease(g)),
        _join(hello.point_formats),
    ])
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()  # JA3 is defined as MD5; not used for security


def ja3s(hello: ServerHello) -> str:
    text = ",".join([str(hello.version), str(hello.cipher), _join(e for e in hello.extensions if not is_grease(e))])
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


def version_name(code: int | None) -> str | None:
    return VERSION_NAMES.get(code) if code is not None else None


def cipher_name(code: int) -> str:
    return CIPHER_NAMES.get(code, f"0x{code:04X}")


def certificate_metadata(der: bytes) -> dict:
    """Describe a certificate. Returns {} if it cannot be parsed. 'Self-signed' here means issuer == subject
    (the signature is not verified, and nothing is validated against trust stores)."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        cert = x509.load_der_x509_certificate(der)
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            san = []
        return {
            "cert_subject": cert.subject.rfc4514_string()[:256],
            "cert_issuer": cert.issuer.rfc4514_string()[:256],
            "cert_not_before": cert.not_valid_before_utc.astimezone(timezone.utc).isoformat(),
            "cert_not_after": cert.not_valid_after_utc.astimezone(timezone.utc).isoformat(),
            "cert_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "cert_san": [s[:253] for s in san[:50]],
            "cert_self_signed": cert.issuer == cert.subject,
        }
    except Exception:  # untrusted input: any parser failure just means "no certificate metadata"
        return {}
