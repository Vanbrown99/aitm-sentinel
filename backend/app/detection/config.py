"""Detection thresholds, weights and brand knowledge.

EVERY number here is an illustrative starting value, NOT a scientifically validated one.
They are meant to be calibrated on a validation dataset in Phase 9 and can be overridden
with a JSON file (see DETECTION_CONFIG_PATH in .env.example).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from functools import cached_property
from typing import Any

INDICATORS = (
    "domain_similarity",
    "redirect_chain",
    "tls_anomaly",
    "certificate",
    "connection_behavior",
    "origin_inconsistency",
)

DEFAULT_WEIGHTS = {
    "domain_similarity": 20,
    "redirect_chain": 20,
    "tls_anomaly": 15,
    "certificate": 15,
    "connection_behavior": 15,
    "origin_inconsistency": 15,
}

# Brand -> official registrable domains (never flagged as lookalikes) and keywords (what imitators put in names).
DEFAULT_BRANDS: dict[str, dict[str, list[str]]] = {
    "microsoft": {
        "domains": ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com",
                    "microsoft365.com", "outlook.com", "sharepoint.com", "msauth.net", "msftauth.net"],
        "keywords": ["microsoft", "microsoftonline", "office365", "outlook", "onedrive", "sharepoint"],
    },
    "google": {
        "domains": ["google.com", "gmail.com", "youtube.com", "gstatic.com", "googleusercontent.com"],
        "keywords": ["google", "gmail"],
    },
    "okta": {"domains": ["okta.com", "oktapreview.com"], "keywords": ["okta"]},
    "github": {"domains": ["github.com", "githubusercontent.com"], "keywords": ["github"]},
    "paypal": {"domains": ["paypal.com"], "keywords": ["paypal"]},
    "apple": {"domains": ["apple.com", "icloud.com"], "keywords": ["apple", "icloud"]},
    "amazon": {"domains": ["amazon.com", "amazonaws.com"], "keywords": ["amazon"]},
    "dropbox": {"domains": ["dropbox.com"], "keywords": ["dropbox"]},
    "linkedin": {"domains": ["linkedin.com"], "keywords": ["linkedin"]},
    "docusign": {"domains": ["docusign.com", "docusign.net"], "keywords": ["docusign"]},
}

DEFAULT_DOMAIN_STRENGTHS = {
    "homoglyph": 1.0,
    "brand_in_subdomain": 0.9,
    "typosquat_1": 0.9,
    "typosquat_2": 0.75,
    "idn_mixed_script": 0.8,
    "brand_keyword": 0.7,
    "auth_word_bonus": 0.1,
    "brand_other_tld": 0.4,
    "idn": 0.2,
    "suspicious_structure": 0.15,
}


@dataclass
class DetectionConfig:
    weights: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    level_thresholds: dict[str, int] = field(default_factory=lambda: {"moderate": 25, "high": 50, "critical": 75})
    alert_min_level: str = "high"
    brands: dict[str, dict[str, list[str]]] = field(default_factory=lambda: {k: dict(v) for k, v in DEFAULT_BRANDS.items()})
    domain_strengths: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_DOMAIN_STRENGTHS))

    # Benign infrastructure the operator vouches for (corporate gateways, VPN endpoints, CDNs, partner proxies).
    allowlisted_domains: list[str] = field(default_factory=list)
    benign_infrastructure_discount: float = 0.5
    # Hostnames of the organisation's real login pages. Empty = this check is off.
    expected_auth_hosts: list[str] = field(default_factory=list)
    # JA3/JA3S hashes from threat intelligence. Empty by default: no fingerprints are invented here.
    suspicious_tls_fingerprints: list[str] = field(default_factory=list)

    redirect_hops_warn: int = 3
    redirect_hops_high: int = 5
    latency_warn_ms: float = 250.0
    latency_high_ms: float = 600.0
    latency_ratio_warn: float = 2.0
    latency_ratio_high: float = 3.0
    latency_min_delta_ms: float = 100.0
    baseline_min_samples: int = 3
    new_cert_days_high: int = 3
    new_cert_days_warn: int = 14
    low_dns_ttl: int = 60

    # A single very strong indicator should not be hidden by the weighted sum alone.
    strong_strength_threshold: float = 0.9
    strong_indicator_floor: int = 25

    correlation_window_minutes: int = 15
    alert_dedupe_minutes: int = 60

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if set(self.weights) != set(INDICATORS):
            raise ValueError(f"weights must define exactly: {', '.join(INDICATORS)}")
        if any(w < 0 for w in self.weights.values()) or sum(self.weights.values()) != 100:
            raise ValueError("weights must be non-negative and sum to 100")
        t = self.level_thresholds
        if set(t) != {"moderate", "high", "critical"} or not 0 < t["moderate"] < t["high"] < t["critical"] <= 100:
            raise ValueError("level_thresholds must satisfy 0 < moderate < high < critical <= 100")
        if self.alert_min_level not in ("low", "moderate", "high", "critical"):
            raise ValueError("alert_min_level is invalid")
        if not 0 <= self.benign_infrastructure_discount <= 1:
            raise ValueError("benign_infrastructure_discount must be between 0 and 1")
        missing = set(DEFAULT_DOMAIN_STRENGTHS) - set(self.domain_strengths)
        if missing:
            raise ValueError(f"domain_strengths is missing: {sorted(missing)}")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DetectionConfig":
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:  # catches typos instead of silently ignoring them
            raise ValueError(f"unknown detection config keys: {sorted(unknown)}")
        return cls(**data)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def level_for(self, score: int) -> str:
        t = self.level_thresholds
        if score >= t["critical"]:
            return "critical"
        if score >= t["high"]:
            return "high"
        if score >= t["moderate"]:
            return "moderate"
        return "low"

    @cached_property
    def trusted_registrables(self) -> frozenset[str]:
        return frozenset(d.lower() for b in self.brands.values() for d in b["domains"])

    @cached_property
    def allowlist(self) -> frozenset[str]:
        return frozenset(d.lower().strip(".") for d in self.allowlisted_domains)

    def is_allowlisted(self, host: str) -> bool:
        """True when the host equals an allowlist entry or is a subdomain of one."""
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.allowlist)

    @cached_property
    def keyword_index(self) -> dict[str, str]:
        return {kw.lower(): brand for brand, b in self.brands.items() for kw in b["keywords"]}
