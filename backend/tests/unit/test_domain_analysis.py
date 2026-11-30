from datetime import datetime, timedelta, timezone

import pytest

from app.detection.config import DetectionConfig
from app.detection.domain_analysis import analyze_host, levenshtein, registrable_domain, skeleton

CONFIG = DetectionConfig()


class TestHelpers:
    @pytest.mark.parametrize("host,expected", [
        ("login.evil.example.com", "example.com"),
        ("example.com", "example.com"),
        ("a.b.example.co.uk", "example.co.uk"),
        ("192.168.0.1", "192.168.0.1"),
        ("localhost", "localhost"),
    ])
    def test_registrable_domain(self, host, expected):
        assert registrable_domain(host) == expected

    def test_levenshtein(self):
        assert levenshtein("paypal", "paypal") == 0
        assert levenshtein("paypal", "paypall") == 1
        assert levenshtein("kitten", "sitting") == 3

    def test_skeleton_collapses_lookalikes(self):
        assert skeleton("rnicrosoft") == skeleton("microsoft")
        assert skeleton("paypa1") == skeleton("paypal")
        assert skeleton("g00gle") == skeleton("google")
        assert skeleton("micrоsoft") == skeleton("microsoft")  # Cyrillic о


class TestBrandLookalikes:
    @pytest.mark.parametrize("host,kind", [
        ("rnicrosoft.com", "homoglyph"),
        ("paypa1.com", "homoglyph"),
        ("login.g00gle.com", "homoglyph"),
        ("paypall.com", "typosquat"),
        ("githhub.com", "typosquat"),
        ("login.microsoftonline.com.evil-host.example", "brand_in_subdomain"),
        ("microsoft.login.evil-host.example", "brand_in_subdomain"),
        ("microsoft-secure-login.example", "brand_keyword"),
        ("okta-login.example", "brand_keyword"),
        ("microsoft.net", "brand_other_tld"),
    ])
    def test_detected(self, host, kind):
        result = analyze_host(host, CONFIG)
        assert result.kind == kind, result
        assert result.strength > 0 and result.reason

    @pytest.mark.parametrize("host", [
        "login.microsoftonline.com", "accounts.google.com", "www.paypal.com", "github.com", "outlook.office.com",
        "example.com", "pineapple.com", "applebees.com", "amazonia.example", "mygoogleplan-unrelated.example",
        "wikipedia.org", "stackoverflow.com",
    ])
    def test_not_flagged_as_brand_lookalike(self, host):
        result = analyze_host(host, CONFIG)
        assert result.strength == 0 or result.kind == "suspicious_structure", result

    def test_official_domains_are_trusted_with_zero_strength(self):
        result = analyze_host("login.microsoftonline.com", CONFIG)
        assert result.trusted and result.strength == 0

    def test_auth_word_increases_brand_keyword_strength(self):
        plain = analyze_host("microsoft-support.example", CONFIG).strength
        with_auth = analyze_host("microsoft-login.example", CONFIG).strength
        assert with_auth > plain

    def test_idn_homoglyph_with_cyrillic_letter(self):
        result = analyze_host("microsоft.com".encode("idna").decode(), CONFIG)  # Cyrillic 'о'
        assert result.host.startswith("xn--") and result.is_idn and result.mixed_script
        assert result.kind == "homoglyph" and result.strength == 1.0

    def test_ip_literal(self):
        assert analyze_host("203.0.113.9", CONFIG).kind == "ip_literal"

    def test_allowlist_overrides_lookalike(self):
        config = DetectionConfig(allowlisted_domains=["paypay.example"])
        assert analyze_host("paypay.example", config).strength == 0
        assert analyze_host("paypay.example", config).allowlisted

    def test_features_are_numeric(self):
        features = analyze_host("login-secure-paypa1.com", CONFIG).features
        assert all(isinstance(v, float) for v in features.values())
        assert features["domain_has_auth_word"] == 1.0


class TestConfigValidation:
    def test_weights_must_sum_to_100(self):
        with pytest.raises(ValueError):
            DetectionConfig(weights={**CONFIG.weights, "certificate": 50})

    def test_thresholds_must_be_ordered(self):
        with pytest.raises(ValueError):
            DetectionConfig(level_thresholds={"moderate": 60, "high": 50, "critical": 75})

    def test_unknown_keys_rejected(self):
        with pytest.raises(ValueError):
            DetectionConfig.from_dict({"wieghts": {}})

    @pytest.mark.parametrize("score,level", [(0, "low"), (24, "low"), (25, "moderate"), (49, "moderate"),
                                              (50, "high"), (74, "high"), (75, "critical"), (100, "critical")])
    def test_level_boundaries_match_specification(self, score, level):
        assert CONFIG.level_for(score) == level
