from datetime import datetime, timedelta, timezone

import pytest

from app.detection.config import DetectionConfig
from app.detection.engine import analyze, extract_features
from app.detection.types import BrowserObservation, NetworkObservation, RedirectHop

NOW = datetime(2025, 6, 1, 12, 0, tzinfo=timezone.utc)
CONFIG = DetectionConfig()


def browser(page, hops=(), reported=False):
    return BrowserObservation(
        id=1, page_origin=page, hops=tuple(RedirectHop(o, s, k) for o, s, k in hops), timestamp=NOW, user_reported=reported
    )


def network(destination="login.example.com", protocol="TLS", tls=None, dns=None, latency=None):
    return NetworkObservation(id=1, source="10.0.0.5", destination=destination, protocol=protocol,
                              timestamp=NOW, tls=tls, dns=dns, latency=latency)


def evidence(report, name):
    return next(e for e in report.evidence if e.indicator == name)


class TestLegitimateTraffic:
    def test_official_single_page_is_low(self):
        report = analyze([browser("https://login.microsoftonline.com")], [], CONFIG)
        assert report.risk_score == 0 and report.risk_level == "low"
        assert "None of the" in report.summary

    def test_oauth_sso_chain_between_official_domains_is_low(self):
        chain = [("https://accounts.google.com", 302, "http"), ("https://www.youtube.com", 302, "http"),
                 ("https://accounts.google.com", 302, "http")]
        report = analyze([browser("https://www.youtube.com", chain)], [], CONFIG)
        assert report.risk_level == "low"

    def test_same_site_redirects_stay_low(self):
        hops = [(f"https://s{i}.example.org", 302, "http") for i in range(6)]
        report = analyze([browser("https://www.example.org", hops)], [], CONFIG)
        assert evidence(report, "redirect_chain").strength <= 0.2
        assert report.risk_level == "low"

    def test_healthy_tls_connection_is_low(self):
        tls = {"version": "TLS1.3", "sni": "login.example.com", "cert_san": ["*.example.com"],
               "cert_not_before": (NOW - timedelta(days=200)).isoformat(),
               "cert_not_after": (NOW + timedelta(days=100)).isoformat(), "cert_self_signed": False}
        report = analyze([], [network(tls=tls, latency=40, dns={"query": "login.example.com", "ttl": 300})], CONFIG)
        assert report.risk_score == 0 and report.risk_level == "low"


class TestSuspiciousBrowserBehaviour:
    def test_homoglyph_domain_alone_hits_floor_not_critical(self):
        report = analyze([browser("https://rnicrosoft-login.example")], [], CONFIG)
        assert evidence(report, "domain_similarity").strength >= 0.9
        assert report.risk_score >= CONFIG.strong_indicator_floor
        assert report.risk_level in ("moderate", "high")
        assert report.confidence < 0.6  # only browser evidence available

    def test_combined_browser_indicators_raise_risk(self):
        hops = [("https://track.shortlink.example", 302, "http"), ("http://login.microsoftonline.com.evil-proxy.example", 302, "javascript"),
                ("https://gate.other.example", 302, "http"), ("https://m1crosoft-secure.example", 200, "meta")]
        report = analyze([browser("http://m1crosoft-secure.example", hops)], [], CONFIG)
        assert report.risk_level in ("high", "critical")
        fired = {e.indicator for e in report.evidence if e.points > 0}
        assert {"domain_similarity", "redirect_chain", "origin_inconsistency"} <= fired

    def test_bare_ip_login_origin_flagged(self):
        report = analyze([browser("http://203.0.113.9:8443")], [], CONFIG)
        assert evidence(report, "origin_inconsistency").points > 0

    def test_expected_auth_hosts_flags_unexpected_login_page(self):
        config = DetectionConfig(expected_auth_hosts=["login.contoso.example"])
        suspicious = analyze([browser("https://signin-portal.other.example")], [], config)
        expected = analyze([browser("https://login.contoso.example")], [], config)
        assert evidence(suspicious, "origin_inconsistency").points > 0
        assert evidence(expected, "origin_inconsistency").points == 0

    def test_user_report_noted_but_not_scored(self):
        report = analyze([browser("https://www.example.org", reported=True)], [], CONFIG)
        assert report.risk_score == 0
        assert any("reported" in n for n in report.notes)


class TestSuspiciousNetworkBehaviour:
    def bad_tls(self):
        return {
            "version": "TLS1.0", "cipher_suite": "TLS_RSA_WITH_RC4_128_MD5", "sni": "other-name.example",
            "cert_self_signed": True, "cert_san": ["unrelated.example"],
            "cert_not_before": (NOW - timedelta(days=1)).isoformat(),
            "cert_not_after": (NOW + timedelta(days=60)).isoformat(),
        }

    def test_tls_and_certificate_problems_detected(self):
        report = analyze([], [network(tls=self.bad_tls(), dns={"query": "login.example.com", "ttl": 20}, latency=900)], CONFIG)
        for name in ("tls_anomaly", "certificate", "connection_behavior"):
            assert evidence(report, name).points > 0, name
        assert evidence(report, "tls_anomaly").points == 15 or evidence(report, "tls_anomaly").points >= 10
        assert report.confidence <= report.coverage

    def test_expired_certificate(self):
        tls = {"version": "TLS1.2", "sni": "login.example.com", "cert_not_before": (NOW - timedelta(days=400)).isoformat(),
               "cert_not_after": (NOW - timedelta(days=5)).isoformat()}
        report = analyze([], [network(tls=tls)], CONFIG)
        assert any("expired" in r for r in evidence(report, "certificate").reasons)

    def test_wildcard_san_matches_single_label_only(self):
        ok = {"sni": "a.example.com", "cert_san": ["*.example.com"]}
        bad = {"sni": "a.b.example.com", "cert_san": ["*.example.com"]}
        assert evidence(analyze([], [network("a.example.com", tls=ok)], CONFIG), "certificate").strength == 0
        assert evidence(analyze([], [network("a.b.example.com", tls=bad)], CONFIG), "certificate").strength > 0

    def test_known_bad_fingerprint_from_configured_list(self):
        fp = "a" * 32
        config = DetectionConfig(suspicious_tls_fingerprints=[fp])
        flagged = analyze([], [network(tls={"version": "TLS1.3", "sni": "login.example.com", "ja3": fp})], config)
        unflagged = analyze([], [network(tls={"version": "TLS1.3", "sni": "login.example.com", "ja3": fp})], CONFIG)
        assert evidence(flagged, "tls_anomaly").strength == 1.0
        assert evidence(unflagged, "tls_anomaly").strength == 0

    def test_latency_baseline_ratio(self):
        slow = analyze([], [network(latency=300)], CONFIG, baseline_latency_ms=60)
        normal = analyze([], [network(latency=70)], CONFIG, baseline_latency_ms=60)
        assert evidence(slow, "connection_behavior").points > evidence(normal, "connection_behavior").points == 0

    def test_allowlist_reduces_connection_evidence_for_benign_gateways(self):
        config = DetectionConfig(allowlisted_domains=["gateway.corp.example"])
        plain = analyze([], [network("gateway.corp.example", latency=900)], CONFIG)
        allowed = analyze([], [network("gateway.corp.example", latency=900)], config)
        assert evidence(allowed, "connection_behavior").points < evidence(plain, "connection_behavior").points
        assert any("allowlist" in n for n in allowed.notes)

    def test_vpn_like_latency_alone_is_not_critical(self):
        report = analyze([], [network(latency=800)], CONFIG)
        assert report.risk_level == "low"
        assert any("VPN" in n for n in report.notes)


class TestCorrelationAndExplanation:
    def attack(self):
        b = browser("https://login.rnicrosoft-secure.example",
                    [("https://redir.example.net", 302, "http"), ("https://stage.third.example", 302, "http"),
                     ("https://login.rnicrosoft-secure.example", 200, "http")])
        tls = {"version": "TLS1.0", "sni": "login.rnicrosoft-secure.example", "cert_self_signed": True,
               "cert_not_before": (NOW - timedelta(hours=10)).isoformat(),
               "cert_not_after": (NOW + timedelta(days=80)).isoformat()}
        n = network("login.rnicrosoft-secure.example", tls=tls, dns={"query": "login.rnicrosoft-secure.example", "ttl": 30}, latency=700)
        return b, n

    def test_correlated_evidence_scores_higher_than_either_alone(self):
        b, n = self.attack()
        both = analyze([b], [n], CONFIG)
        assert both.risk_score > analyze([b], [], CONFIG).risk_score
        assert both.risk_score > analyze([], [n], CONFIG).risk_score
        assert both.risk_level in ("high", "critical")
        assert both.coverage == 1.0

    def test_explanation_structure_and_points_add_up(self):
        b, n = self.attack()
        report = analyze([b], [n], CONFIG)
        explanation = report.to_explanation()
        assert explanation["score_type"] == "rule_based_suspicion_score"
        assert [i["indicator"] for i in explanation["indicators"]] == list(CONFIG.weights)
        assert all(0 <= i["points"] <= i["max_points"] for i in explanation["indicators"])
        assert report.risk_score == min(100, explanation["raw_points"])
        assert sum(i["max_points"] for i in explanation["indicators"]) == 100
        assert report.recommended_actions and any("not proof" in n for n in report.notes)

    def test_weights_are_configurable(self):
        b, n = self.attack()
        default = analyze([b], [n], CONFIG)
        shifted = DetectionConfig(weights={"domain_similarity": 50, "redirect_chain": 10, "tls_anomaly": 10,
                                           "certificate": 10, "connection_behavior": 10, "origin_inconsistency": 10})
        assert evidence(analyze([b], [n], shifted), "domain_similarity").max_points == 50
        assert evidence(analyze([b], [n], shifted), "domain_similarity").points > evidence(default, "domain_similarity").points

    def test_confidence_lower_when_evidence_is_missing(self):
        b, n = self.attack()
        assert analyze([b], [n], CONFIG).confidence > analyze([b], [], CONFIG).confidence

    def test_feature_vector_is_flat_numeric(self):
        b, n = self.attack()
        features = extract_features([b], [n], None, CONFIG)
        assert features and all(isinstance(v, (int, float)) for v in features.values())
        assert "redirect_hops" in features and "tls_legacy_version" in features

    @pytest.mark.parametrize("level", ["low", "moderate", "high", "critical"])
    def test_every_level_has_recommended_actions(self, level):
        from app.detection.engine import LEVEL_ACTIONS
        assert LEVEL_ACTIONS[level]
