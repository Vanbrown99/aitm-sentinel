"""The fixed numeric feature vector used by the machine-learning models.

Design choices (to be explained in the report):
- The features come from the SAME extraction code as the rule engine, so the ML models are not an
  independent view of the world. Their added value is learning weights and interactions from data.
- The rule engine's own `*_strength` outputs are deliberately EXCLUDED, so the models cannot simply
  copy the hand-written scoring rules.
- Missing evidence (e.g. no network data) is encoded as -1, plus two flags saying which sources exist.
"""
from __future__ import annotations

MISSING = -1.0

FEATURE_NAMES: tuple[str, ...] = (
    # domain
    "domain_length", "domain_label_count", "domain_hyphens", "domain_digits", "domain_entropy",
    "domain_is_idn", "domain_mixed_script", "domain_has_auth_word", "domain_min_brand_distance",
    # redirect chain
    "redirect_hops", "redirect_distinct_domains", "redirect_downgrades", "redirect_scripted_hops",
    "redirect_lookalike_hops",
    # browser origin
    "origin_is_ip", "origin_is_http", "origin_nonstandard_port", "origin_auth_like", "origin_domain_switches",
    # TLS
    "tls_legacy_version", "tls_weak_cipher", "tls_missing_sni", "tls_sni_destination_mismatch",
    "tls_sni_dns_mismatch",
    # certificate
    "cert_self_signed", "cert_expired", "cert_not_yet_valid", "cert_san_mismatch", "cert_age_days",
    # connection behaviour
    "conn_latency_ms", "conn_latency_ratio", "conn_dns_ttl", "conn_direct_ip",
    # which evidence sources exist
    "has_browser", "has_network",
)


def to_vector(features: dict[str, float], has_browser: bool, has_network: bool) -> list[float]:
    merged = {**features, "has_browser": float(has_browser), "has_network": float(has_network)}
    return [float(merged.get(name, MISSING)) for name in FEATURE_NAMES]
