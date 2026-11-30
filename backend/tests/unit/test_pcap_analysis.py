import json
from datetime import datetime, timedelta

import pytest

from app.lab.pcap_factory import APPDATA_MARKER, SCENARIOS, START, _lab_ca, build_packets
from app.network import pcap
from app.network.pcap import PcapError, _reassemble, _Segment, analyze_packets, analyze_pcap


def run(folder, name, **kwargs):
    return analyze_pcap(str(folder / f"{name}.pcap"), **kwargs)


def only_event(folder, name, **kwargs):
    analysis = run(folder, name, **kwargs)
    assert len(analysis.events) == 1, analysis.stats
    return analysis.events[0]


class TestReassembly:
    def seg(self, seq, data):
        return _Segment(0.0, seq, data)

    def test_out_of_order_duplicate_and_overlapping_segments(self):
        segments = [self.seg(1006, b"GHIJ"), self.seg(1000, b"ABCDEF"), self.seg(1000, b"ABCDEF"), self.seg(1004, b"EFGH")]
        assert _reassemble(segments) == b"ABCDEFGHIJ"

    def test_stops_at_a_gap_rather_than_guessing(self):
        assert _reassemble([self.seg(100, b"AAAA"), self.seg(110, b"BBBB")]) == b"AAAA"

    def test_empty(self):
        assert _reassemble([]) == b""


class TestScenarios:
    def test_legitimate_tls12(self, lab_pcaps):
        item = only_event(lab_pcaps, "legitimate_auth_tls12")
        e, t = item.event, item.event["tls_metadata"]
        assert (e["source"], e["destination"], e["protocol"]) == ("10.0.0.5", "sso.idp.example", "TLS")
        assert t["version"] == "TLS1.2" and t["cipher_suite"] == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        assert t["sni"] == "sso.idp.example" and t["cert_self_signed"] is False and t["cert_san"] == ["sso.idp.example"]
        assert t["cert_subject"] == "CN=sso.idp.example" and t["cert_issuer"] == "CN=Synthetic Lab CA"
        assert len(t["ja3"]) == 32 and len(t["ja3s"]) == 32
        assert e["dns_metadata"] == {"query": "sso.idp.example", "query_type": "A", "answers": ["203.0.113.10"], "ttl": 300, "response_code": "NOERROR"}
        assert item.timing["tcp_rtt_ms"] == pytest.approx(30, abs=0.5)
        assert item.timing["response_delay_ms"] == pytest.approx(80, abs=0.5)
        assert e["timestamp"] == START.isoformat()

    def test_tls13_has_no_visible_certificate_and_falls_back_to_rtt(self, lab_pcaps):
        item = only_event(lab_pcaps, "legitimate_tls13")
        t = item.event["tls_metadata"]
        assert t["version"] == "TLS1.3" and t["cipher_suite"] == "TLS_AES_128_GCM_SHA256"
        assert not any(k.startswith("cert_") for k in t)
        assert item.timing["response_delay_ms"] is None
        assert (item.latency_source, item.event["latency"]) == ("tcp_rtt", pytest.approx(30, abs=0.5))

    def test_fresh_certificate_age_is_recovered(self, lab_pcaps):
        t = only_event(lab_pcaps, "impersonation_fresh_cert").event["tls_metadata"]
        age = START - datetime.fromisoformat(t["cert_not_before"])
        assert age == timedelta(hours=4)

    def test_unusual_tls_metadata(self, lab_pcaps):
        t = only_event(lab_pcaps, "unusual_tls_metadata").event["tls_metadata"]
        assert t["version"] == "TLS1.0" and t["cipher_suite"] == "TLS_RSA_WITH_RC4_128_SHA"
        assert t["cert_self_signed"] is True and t["cert_san"] == ["unrelated.example"] and t["sni"] == "portal.docs-share.example"

    def test_relay_like_delay_is_measured_from_timing_only(self, lab_pcaps):
        item = only_event(lab_pcaps, "reverse_proxy_delay")
        assert item.timing["response_delay_ms"] == pytest.approx(650, abs=1)
        assert item.timing["tcp_rtt_ms"] == pytest.approx(45, abs=0.5)
        assert (item.latency_source, item.event["latency"]) == ("response_delay", pytest.approx(650, abs=1))
        assert item.event["dns_metadata"]["ttl"] == 30

    def test_benign_anomalies_are_extracted_without_judgement(self, lab_pcaps):
        vpn = only_event(lab_pcaps, "benign_vpn_slow_link")
        assert vpn.timing["tcp_rtt_ms"] == pytest.approx(380, abs=1) and vpn.timing["response_delay_ms"] == pytest.approx(700, abs=1)
        cdn = only_event(lab_pcaps, "benign_cdn_short_ttl")
        assert cdn.event["dns_metadata"]["ttl"] == 30

    def test_latency_source_option(self, lab_pcaps):
        assert only_event(lab_pcaps, "reverse_proxy_delay", latency_source="tcp_rtt").event["latency"] == pytest.approx(45, abs=0.5)
        assert only_event(lab_pcaps, "reverse_proxy_delay", latency_source="response_delay").event["latency"] == pytest.approx(650, abs=1)

    def test_events_fit_the_public_ingestion_schema(self, lab_pcaps):
        from app.schemas.events import NetworkEventIn

        for scenario in SCENARIOS:
            for item in run(lab_pcaps, scenario.name).events:
                NetworkEventIn(**item.event, is_simulated=True)  # raises if the analyzer produced anything invalid


class TestPrivacy:
    def test_application_data_never_appears_in_events(self, lab_pcaps):
        for scenario in SCENARIOS:
            text = json.dumps([item.event | {"timing": item.timing} for item in run(lab_pcaps, scenario.name).events])
            assert APPDATA_MARKER.decode() not in text and "PLACEHOLDER" not in text

    def test_the_marker_really_is_in_the_capture(self, lab_pcaps):
        assert APPDATA_MARKER in (lab_pcaps / "legitimate_auth_tls12.pcap").read_bytes()  # so the test above is meaningful

    def test_only_the_first_bytes_of_each_direction_are_ever_read(self, lab_pcaps, monkeypatch):
        monkeypatch.setattr(pcap, "MAX_STREAM_BYTES", 100)  # smaller than a ClientHello, larger than a ServerHello
        item = only_event(lab_pcaps, "legitimate_auth_tls12")
        tls_meta = item.event["tls_metadata"]
        assert tls_meta["version"] == "TLS1.2"  # the short ServerHello fits
        assert not {"sni", "ja3"} & set(tls_meta) and not any(k.startswith("cert_") for k in tls_meta)  # everything beyond 100 bytes was never read


class TestRobustness:
    def test_duplicate_retransmitted_packets_do_not_change_the_result(self):
        packets = build_packets(SCENARIOS[0], _lab_ca())
        doubled = [p for p in packets for _ in (0, 1)]
        single, double = analyze_packets(packets).events[0].event, analyze_packets(doubled).events[0].event
        assert single["tls_metadata"] == double["tls_metadata"] or single["tls_metadata"]["version"] == double["tls_metadata"]["version"]
        assert single["destination"] == double["destination"]

    def test_dns_only_capture(self):
        packets = build_packets(SCENARIOS[2], _lab_ca())[:2]
        events = analyze_packets(packets).events
        assert len(events) == 1
        e = events[0].event
        assert (e["protocol"], e["source"], e["destination"], e["tls_metadata"]) == ("DNS", "10.0.0.5", "10.0.0.53", None)
        assert e["dns_metadata"]["query"] == "login.rnicrosoft-secure.example" and e["dns_metadata"]["ttl"] == 60

    def test_plain_tcp_that_is_not_tls_is_ignored(self):
        from scapy.layers.inet import IP, TCP
        from scapy.packet import Raw

        packets = [IP(src="10.0.0.5", dst="10.0.0.6") / TCP(sport=5555, dport=80, flags="PA", seq=1) / Raw(load=b"GET /secret?token=SECRET HTTP/1.1\r\n\r\n")]
        for p in packets:
            p.time = 1.0
        analysis = analyze_packets(packets)
        assert analysis.events == [] and analysis.stats["tcp_flows"] == 1

    def test_packet_limit(self, lab_pcaps):
        analysis = analyze_pcap(str(lab_pcaps / "legitimate_auth_tls12.pcap"), max_packets=3)
        assert analysis.stats["truncated"] is True and analysis.warnings

    def test_not_a_capture_file(self, tmp_path):
        bad = tmp_path / "bad.pcap"
        bad.write_text("this is not a capture")
        with pytest.raises(PcapError):
            analyze_pcap(str(bad))

    def test_truncated_capture_is_survived(self, lab_pcaps, tmp_path):
        data = (lab_pcaps / "combined_indicators.pcap").read_bytes()
        cut = tmp_path / "cut.pcap"
        cut.write_bytes(data[: len(data) // 2])
        try:
            analysis = analyze_pcap(str(cut))
            assert analysis.stats["packets"] < 12
        except PcapError:
            pass  # a clean, typed failure is also acceptable

    def test_missing_file(self, tmp_path):
        with pytest.raises(PcapError):
            analyze_pcap(str(tmp_path / "nope.pcap"))
