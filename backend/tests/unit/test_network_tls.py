import hashlib
import random

import pytest

from app.lab.pcap_factory import SCENARIOS, _lab_ca, client_hello, server_hello_flight
from app.network import tls


def _scenario(name):
    return next(s for s in SCENARIOS if s.name == name)


class TestHelpers:
    def test_grease_detection(self):
        assert tls.is_grease(0x0A0A) and tls.is_grease(0xFAFA) and tls.is_grease(0x5A5A)
        assert not tls.is_grease(0x1301) and not tls.is_grease(0x0A1A) and not tls.is_grease(0xC02F)

    def test_names_and_unknown_values_are_reported_not_dropped(self):
        assert tls.version_name(0x0303) == "TLS1.2" and tls.version_name(0x0300) == "SSL3.0" and tls.version_name(None) is None
        assert tls.cipher_name(0x1301) == "TLS_AES_128_GCM_SHA256"
        assert tls.cipher_name(0xBEEF) == "0xBEEF"


class TestClientHello:
    def parsed(self, name="legitimate_auth_tls12"):
        record = client_hello("Login.Example.org", _scenario(name), random.Random(1))
        (_, body), = tls.parse_records(record)
        (msg_type, hello_body), = tls.handshake_messages([(22, body)])
        assert msg_type == tls.HS_CLIENT_HELLO
        return tls.parse_client_hello(hello_body)

    def test_fields(self):
        hello = self.parsed()
        assert hello.sni == "login.example.org"  # lower-cased
        assert hello.version == 0x0303 and 0x0A0A in hello.ciphers and 0xC02F in hello.ciphers
        assert hello.groups[:2] == [0x0A0A, 0x001D] and hello.point_formats == [0]

    def test_ja3_ignores_grease_and_matches_the_definition(self):
        hello = self.parsed()
        expected = ",".join(["771", "-".join(str(c) for c in hello.ciphers if c != 0x0A0A),
                             "-".join(str(e) for e in hello.extensions), "-".join(str(g) for g in hello.groups if g != 0x0A0A), "0"])
        assert tls.ja3(hello) == hashlib.md5(expected.encode()).hexdigest()
        assert "2570" not in expected  # 0x0A0A

    def test_tls13_client_advertises_supported_versions(self):
        assert 0x0304 in self.parsed("legitimate_tls13").supported_versions

    def test_different_clients_have_different_fingerprints(self):
        assert tls.ja3(self.parsed("legitimate_auth_tls12")) != tls.ja3(self.parsed("unusual_tls_metadata"))


class TestServerSide:
    def flight(self, name, cert=None):
        records = tls.parse_records(server_hello_flight(_scenario(name), cert, random.Random(2)))
        return records, tls.handshake_messages(records)

    def test_tls12_flight_exposes_certificate_message_in_the_clear(self):
        from app.lab.pcap_factory import START, _make_cert
        from datetime import timedelta

        cert = _make_cert("a.example", ["a.example"], START - timedelta(days=1), START + timedelta(days=30), self_signed=False, ca=_lab_ca())
        _, messages = self.flight("legitimate_auth_tls12", cert)
        assert [m for m, _ in messages] == [tls.HS_SERVER_HELLO, tls.HS_CERTIFICATE, 14]
        hello = tls.parse_server_hello(messages[0][1])
        assert hello.cipher == 0xC02F and hello.negotiated_version == 0x0303
        assert tls.parse_certificates(messages[1][1]) == [cert]

    def test_tls13_server_flight_stops_at_encrypted_records(self):
        records, messages = self.flight("legitimate_tls13")
        assert [t for t, _ in records][:2] == [22, 20]
        assert [m for m, _ in messages] == [tls.HS_SERVER_HELLO]  # no certificate is visible
        assert tls.parse_server_hello(messages[0][1]).negotiated_version == 0x0304

    def test_ja3s(self):
        _, messages = self.flight("legitimate_tls13")
        hello = tls.parse_server_hello(messages[0][1])
        assert tls.ja3s(hello) == hashlib.md5(f"771,{0x1301},43".encode()).hexdigest()


class TestCertificateMetadata:
    def test_leaf_fields(self):
        from datetime import timedelta

        from app.lab.pcap_factory import START, _make_cert

        der = _make_cert("login.a.example", ["login.a.example", "www.a.example"], START - timedelta(hours=5),
                         START + timedelta(days=10), self_signed=False, ca=_lab_ca())
        meta = tls.certificate_metadata(der)
        assert meta["cert_subject"] == "CN=login.a.example" and meta["cert_issuer"] == "CN=Synthetic Lab CA"
        assert meta["cert_self_signed"] is False and meta["cert_san"] == ["login.a.example", "www.a.example"]
        assert meta["cert_not_before"].startswith("2025-06-01T07:00") and len(meta["cert_sha256"]) == 64
        assert tls.certificate_metadata(_make_cert("x.example", ["x.example"], START, START + timedelta(days=1),
                                                  self_signed=True, ca=None))["cert_self_signed"] is True

    def test_garbage_yields_empty_metadata(self):
        assert tls.certificate_metadata(b"not a certificate") == {}
        assert tls.certificate_metadata(b"") == {}


class TestUntrustedInput:
    def test_every_truncation_of_a_valid_hello_is_handled(self):
        record = client_hello("a.example", _scenario("legitimate_auth_tls12"), random.Random(3))
        body = record[9:]  # skip record header (5) + handshake header (4)
        for cut in range(len(body)):
            try:
                tls.parse_client_hello(body[:cut])
            except tls.TlsParseError:
                pass  # the ONLY acceptable failure

    def test_random_bytes_never_cause_unexpected_exceptions(self):
        rng = random.Random(4)
        for _ in range(500):
            blob = rng.randbytes(rng.randrange(0, 200))
            for parser in (tls.parse_client_hello, tls.parse_server_hello, tls.parse_certificates):
                try:
                    parser(blob)
                except tls.TlsParseError:
                    pass
            try:
                tls.parse_records(blob)
            except tls.TlsParseError:
                pass

    def test_non_tls_stream_is_rejected(self):
        with pytest.raises(tls.TlsParseError):
            tls.parse_records(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")

    def test_oversized_record_length_is_rejected(self):
        with pytest.raises(tls.TlsParseError):
            tls.parse_records(b"\x16\x03\x03\xff\xff" + b"x" * 10)
