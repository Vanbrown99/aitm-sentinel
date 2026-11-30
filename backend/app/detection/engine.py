"""Rule engine: evidence from every indicator -> weighted points -> risk score, level, confidence, explanation.

The score is a SUSPICION score from transparent rules. It is not a probability and not proof of an attack.
A separate machine-learning probability (Phase 5) is stored in a different column and never mixed in here.
"""
from __future__ import annotations

from app.detection import browser_rules, network_rules
from app.detection.config import INDICATORS, DetectionConfig
from app.detection.domain_analysis import analyze_host, is_ip
from app.detection.types import (
    BrowserObservation, DetectionReport, Evidence, IndicatorResult, NetworkObservation,
)

LABELS = {
    "domain_similarity": "Domain similarity",
    "redirect_chain": "Redirect chain",
    "tls_anomaly": "TLS metadata",
    "certificate": "Certificate",
    "connection_behavior": "Connection behaviour",
    "origin_inconsistency": "Browser origin",
}

LEVEL_ACTIONS = {
    "low": ["No action needed. Keep normal caution."],
    "moderate": [
        "Check the address bar carefully before entering any credentials.",
        "If unsure, open the service from a saved bookmark instead of this link.",
    ],
    "high": [
        "Do not enter passwords or approve MFA prompts on this page.",
        "Open the real service by typing its address or using a saved bookmark.",
        "Report the page to your security team.",
    ],
    "critical": [
        "Leave the page now and do not enter credentials or approve MFA prompts.",
        "If you already signed in here, change your password and ask your administrator to revoke your active sessions.",
        "Report this incident to your security team and keep the evidence.",
    ],
}

INDICATOR_ACTIONS = {
    "domain_similarity": "Compare the domain with the official one; legitimate sign-in pages never use look-alike names.",
    "certificate": "Do not trust this site's certificate; check who issued it and when.",
    "tls_anomaly": "Ask the network administrator to review the unusual TLS behaviour on this connection.",
}


def _hosts(browsers: list[BrowserObservation], networks: list[NetworkObservation]) -> list[str]:
    hosts: list[str] = []
    for b in browsers:
        origins = [b.page_origin] + [h.origin for h in b.hops]
        hosts.extend(browser_rules._host(o) for o in origins)
    for n in networks:
        hosts.append(n.destination)
        if n.tls and n.tls.get("sni"):
            hosts.append(n.tls["sni"])
        if n.dns and n.dns.get("query"):
            hosts.append(n.dns["query"])
    return list(dict.fromkeys(h for h in hosts if h))


def _evaluate_domain(browsers, networks, config: DetectionConfig) -> IndicatorResult:
    hosts = _hosts(browsers, networks)
    result = IndicatorResult("domain_similarity", applicable=bool(hosts))
    analyses = [analyze_host(h, config) for h in hosts if not is_ip(h)]
    if not analyses:
        return result
    strongest = max(analyses, key=lambda a: a.strength)
    result.strength = strongest.strength
    result.features = dict(strongest.features)
    flagged = sorted((a for a in analyses if a.strength > 0), key=lambda a: -a.strength)[:3]
    result.reasons = [a.reason for a in flagged if a.reason]
    return result


def extract_features(
    browsers: list[BrowserObservation],
    networks: list[NetworkObservation],
    baseline_latency_ms: float | None,
    config: DetectionConfig,
) -> dict[str, float]:
    """Flat numeric feature vector (also the input of the ML models in Phase 5)."""
    results = _all_indicators(browsers, networks, baseline_latency_ms, config)
    features: dict[str, float] = {}
    for r in results.values():
        features.update(r.features)
        features[f"{r.name}_strength"] = round(r.strength, 3)
    return features


def _all_indicators(browsers, networks, baseline_ms, config) -> dict[str, IndicatorResult]:
    return {
        "domain_similarity": _evaluate_domain(browsers, networks, config),
        "redirect_chain": browser_rules.evaluate_redirect(browsers, config),
        "tls_anomaly": network_rules.evaluate_tls(networks, config),
        "certificate": network_rules.evaluate_certificate(networks, config),
        "connection_behavior": network_rules.evaluate_connection(networks, baseline_ms, config),
        "origin_inconsistency": browser_rules.evaluate_origin(browsers, config),
    }


def analyze(
    browsers: list[BrowserObservation],
    networks: list[NetworkObservation],
    config: DetectionConfig,
    baseline_latency_ms: float | None = None,
) -> DetectionReport:
    results = _all_indicators(browsers, networks, baseline_latency_ms, config)

    evidence = []
    for name in INDICATORS:
        r = results[name]
        weight = config.weights[name]
        evidence.append(Evidence(
            indicator=name,
            points=round(weight * r.strength) if r.applicable else 0,
            max_points=weight,
            strength=r.strength if r.applicable else 0.0,
            applicable=r.applicable,
            reasons=r.reasons if r.applicable else ["No data of this kind was available for this event."],
        ))

    score = min(100, sum(e.points for e in evidence))
    floor_applied = False
    strong = [e for e in evidence if e.applicable and e.strength >= config.strong_strength_threshold]
    if strong and score < config.strong_indicator_floor:
        score, floor_applied = config.strong_indicator_floor, True

    applicable = [e for e in evidence if e.applicable]
    fired = [e for e in applicable if e.points > 0]
    coverage = round(sum(e.max_points for e in applicable) / 100, 2)
    corroboration = len(fired) / len(applicable) if applicable else 0.0
    confidence = round(coverage * (0.5 + 0.5 * corroboration), 2) if fired else coverage

    level = config.level_for(score)
    features = extract_features(browsers, networks, baseline_latency_ms, config)
    return DetectionReport(
        risk_score=score,
        risk_level=level,
        confidence=confidence,
        coverage=coverage,
        evidence=evidence,
        summary=_summary(score, level, fired, applicable, floor_applied),
        recommended_actions=_actions(level, fired),
        notes=_notes(browsers, networks, evidence, coverage, floor_applied, config),
        features=features,
        floor_applied=floor_applied,
    )


def _summary(score: int, level: str, fired: list[Evidence], applicable: list[Evidence], floor_applied: bool) -> str:
    head = f"Rule-based suspicion score {score}/100 ({level})."
    if not fired:
        return f"{head} None of the {len(applicable)} evidence categories available showed suspicious behaviour."
    top = ", ".join(f"{LABELS[e.indicator]} +{e.points}" for e in sorted(fired, key=lambda e: -e.points)[:3])
    floor = " A very strong single indicator raised the score to the configured minimum." if floor_applied else ""
    return f"{head} Main evidence: {top}.{floor}"


def _actions(level: str, fired: list[Evidence]) -> list[str]:
    actions = list(LEVEL_ACTIONS[level])
    if level != "low":
        actions += [INDICATOR_ACTIONS[e.indicator] for e in fired if e.indicator in INDICATOR_ACTIONS]
    return actions


def _notes(browsers, networks, evidence, coverage, floor_applied, config) -> list[str]:
    notes = ["This is a rule-based suspicion score. It is not proof that an Adversary-in-the-Middle attack occurred."]
    if coverage < 0.5:
        kind = "browser" if browsers and not networks else "network" if networks and not browsers else "limited"
        notes.append(
            f"Only {int(coverage * 100)}% of the evidence weight was available ({kind} data only); "
            "the score can rise when matching browser and network events are correlated."
        )
    network_fired = [e for e in evidence if e.indicator in ("tls_anomaly", "connection_behavior") and e.points > 0]
    if network_fired:
        notes.append("Legitimate proxies, VPNs, CDNs and corporate security gateways can trigger network indicators.")
    if any(b.user_reported for b in browsers):
        notes.append("A user reported this page as suspicious. The report is recorded but does not change the score.")
    hosts = _hosts(browsers, networks)
    if any(analyze_host(h, config).allowlisted for h in hosts if not is_ip(h)):
        notes.append("Some hosts are on the operator allowlist; their domain, redirect and connection evidence is reduced.")
    return notes
