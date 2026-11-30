import pytest

from app.core.config import get_settings
from app.lab.pcap_factory import SCENARIOS, _lab_ca, build_packets
from app.network import capture
from app.network.zeek import ZeekError, analyze_zeek, read_log

SSL_TSV = (
    "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tssl\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tserver_name\testablished\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tstring\tbool\n"
    "1748779200.000000\tC1\t10.0.0.5\t40000\t198.51.100.20\t443\tTLSv12\tTLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\tLogin.Fake-Brand.example\tT\n"
    "1748779260.000000\tC2\t10.0.0.5\t40001\t203.0.113.7\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\t-\tT\n"
    "garbage-ts\tC3\t10.0.0.5\t40002\t203.0.113.8\t443\tTLSv12\tX\tbad.example\tT\n"
    "#close\t2025-06-01-12-05-00\n"
)
DNS_TSV = (
    "#separator \\x09\n#empty_field\t(empty)\n#unset_field\t-\n"
    "#fields\tts\tuid\tid.orig_h\tid.resp_h\tquery\tqtype_name\trcode_name\tanswers\tTTLs\n"
    "1748779199.000000\tD1\t10.0.0.5\t10.0.0.53\tlogin.fake-brand.example\tA\tNOERROR\t198.51.100.20\t30.0\n"
    "1748779100.000000\tD2\t10.0.0.5\t10.0.0.53\tunrelated.example\tA\tNXDOMAIN\t-\t-\n"
)


class TestZeek:
    def test_tsv_and_join_by_server_name(self, tmp_path):
        (tmp_path / "ssl.log").write_text(SSL_TSV)
        (tmp_path / "dns.log").write_text(DNS_TSV)
        analysis = analyze_zeek(tmp_path / "ssl.log", tmp_path / "dns.log")
        by_proto = {}
        for item in analysis.events:
            by_proto.setdefault(item.event["protocol"], []).append(item.event)
        tls_events = by_proto["TLS"]
        assert len(tls_events) == 2 and analysis.stats["skipped_rows"] == 1
        first = tls_events[0]
        assert first["destination"] == "login.fake-brand.example" and first["tls_metadata"] == {
            "version": "TLS1.2", "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "sni": "login.fake-brand.example"}
        assert first["dns_metadata"]["ttl"] == 30 and first["dns_metadata"]["answers"] == ["198.51.100.20"]
        assert tls_events[1]["destination"] == "203.0.113.7"  # no server_name -> falls back to the IP
        assert [e["dns_metadata"]["query"] for e in by_proto["DNS"]] == ["unrelated.example"]  # unused query only
        assert by_proto["DNS"][0]["dns_metadata"]["response_code"] == "NXDOMAIN"
        assert any("x509" in w for w in analysis.warnings)

    def test_json_lines(self, tmp_path):
        (tmp_path / "ssl.log").write_text(
            '{"ts":1748779200.0,"id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.9","version":"TLSv13","cipher":"TLS_AES_256_GCM_SHA384","server_name":"a.example"}\nnot json\n')
        events = analyze_zeek(tmp_path / "ssl.log").events
        assert len(events) == 1 and events[0].event["tls_metadata"]["version"] == "TLS1.3"

    def test_events_fit_ingestion_schema(self, tmp_path):
        from app.schemas.events import NetworkEventIn

        (tmp_path / "ssl.log").write_text(SSL_TSV)
        (tmp_path / "dns.log").write_text(DNS_TSV)
        for item in analyze_zeek(tmp_path / "ssl.log", tmp_path / "dns.log").events:
            NetworkEventIn(**item.event, is_simulated=True)

    def test_missing_file(self, tmp_path):
        with pytest.raises(ZeekError):
            read_log(tmp_path / "nope.log")


class TestLiveCaptureSafeguards:
    @pytest.fixture()
    def fake_sniff(self):
        calls = []

        def sniff(**kwargs):
            calls.append(kwargs)
            return build_packets(SCENARIOS[0], _lab_ca())

        sniff.calls = calls
        return sniff

    def allow(self, monkeypatch, value="Ethernet"):
        monkeypatch.setattr(get_settings(), "network_capture_interfaces", value)

    def test_disabled_by_default(self, fake_sniff):
        with pytest.raises(capture.CaptureNotAuthorizedError):
            capture.capture_and_analyze("Ethernet", authorized=True, sniff_fn=fake_sniff)
        assert fake_sniff.calls == []

    def test_requires_explicit_authorisation(self, monkeypatch, fake_sniff):
        self.allow(monkeypatch)
        with pytest.raises(capture.CaptureNotAuthorizedError):
            capture.capture_and_analyze("Ethernet", authorized=False, sniff_fn=fake_sniff)
        assert fake_sniff.calls == []

    def test_interface_must_be_on_the_allow_list(self, monkeypatch, fake_sniff):
        self.allow(monkeypatch, "Ethernet, Wi-Fi")
        for name in ("Loopback", "ethernet", "Ethernet; calc", ""):
            with pytest.raises(capture.CaptureNotAuthorizedError):
                capture.capture_and_analyze(name, authorized=True, sniff_fn=fake_sniff)
        assert fake_sniff.calls == []

    @pytest.mark.parametrize("seconds,packets", [(0, 100), (301, 100), (10, 0), (10, 20_001)])
    def test_hard_limits(self, monkeypatch, fake_sniff, seconds, packets):
        self.allow(monkeypatch)
        with pytest.raises(ValueError):
            capture.capture_and_analyze("Ethernet", authorized=True, seconds=seconds, max_packets=packets, sniff_fn=fake_sniff)

    def test_authorised_capture_uses_the_fixed_filter_and_analyses_in_memory(self, monkeypatch, fake_sniff, tmp_path, monkeypatch_cwd=None):
        self.allow(monkeypatch, "Ethernet, Wi-Fi")
        monkeypatch.chdir(tmp_path)
        analysis = capture.capture_and_analyze("Wi-Fi", authorized=True, seconds=30, max_packets=500, sniff_fn=fake_sniff)
        assert fake_sniff.calls == [{"iface": "Wi-Fi", "filter": "tcp port 443 or udp port 53", "timeout": 30, "count": 500, "store": True}]
        assert analysis.stats["tls_flows"] == 1
        assert list(tmp_path.iterdir()) == []  # no capture file is written
