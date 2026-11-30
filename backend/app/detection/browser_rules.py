"""Browser-level indicators: redirect chain behaviour and origin inconsistency.

The extension only reports ORIGINS (scheme://host[:port]), so every rule here works from origins alone.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from app.detection.config import DetectionConfig
from app.detection.domain_analysis import analyze_host, is_ip, registrable_domain
from app.detection.types import BrowserObservation, IndicatorResult


def _host(origin: str) -> str:
    return urlsplit(origin).hostname or ""


def _scheme(origin: str) -> str:
    return urlsplit(origin).scheme


def chain_origins(observation: BrowserObservation) -> list[str]:
    """Hops followed by the final page, with consecutive duplicates removed."""
    origins: list[str] = []
    for origin in [hop.origin for hop in observation.hops] + [observation.page_origin]:
        if not origins or origins[-1] != origin:
            origins.append(origin)
    return origins


def _is_auth_like(host: str, config: DetectionConfig) -> bool:
    analysis = analyze_host(host, config)
    return analysis.has_auth_word or analysis.strength >= 0.7


def _discount(final_host: str, config: DetectionConfig) -> float:
    return 1 - config.benign_infrastructure_discount if config.is_allowlisted(final_host) else 1.0


def _redirect_for(observation: BrowserObservation, config: DetectionConfig) -> IndicatorResult:
    result = IndicatorResult("redirect_chain", applicable=True)
    origins = chain_origins(observation)
    hosts = [_host(o) for o in origins]
    registrables = [registrable_domain(h) for h in hosts]
    distinct = list(dict.fromkeys(registrables))
    hop_count = len(origins) - 1
    downgrades = sum(1 for a, b in zip(origins, origins[1:]) if _scheme(a) == "https" and _scheme(b) == "http")
    scripted = sum(1 for hop in observation.hops if hop.kind in ("meta", "javascript"))
    lookalike_hops = [h for h in hosts[:-1] if (a := analyze_host(h, config)).strength >= 0.5 and not a.trusted]

    result.features = {
        "redirect_hops": float(hop_count),
        "redirect_distinct_domains": float(len(distinct)),
        "redirect_downgrades": float(downgrades),
        "redirect_scripted_hops": float(scripted),
        "redirect_lookalike_hops": float(len(lookalike_hops)),
    }

    strength = 0.0
    if hop_count >= config.redirect_hops_high:
        strength += 0.5
        result.reasons.append(f"Long redirect chain: {hop_count} hops.")
    elif hop_count >= config.redirect_hops_warn:
        strength += 0.3
        result.reasons.append(f"Redirect chain of {hop_count} hops.")
    if len(distinct) >= 3:
        strength += 0.3
        result.reasons.append(f"Chain crosses {len(distinct)} unrelated domains: {', '.join(distinct)}.")
    elif len(distinct) == 2 and hop_count >= 2:
        strength += 0.15
        result.reasons.append(f"Chain moves between two domains ({distinct[0]} -> {distinct[-1]}).")
    if downgrades:
        strength += 0.3
        result.reasons.append("A redirect moves from HTTPS to unencrypted HTTP.")
    if scripted:
        strength += 0.15
        result.reasons.append(f"{scripted} redirect(s) done by page scripts or meta tags rather than HTTP.")
    if lookalike_hops:
        strength += 0.4
        result.reasons.append(f"Chain passes through look-alike domain(s): {', '.join(sorted(set(lookalike_hops)))}.")

    # Benign patterns: staying on one site, or hopping only between official domains (single sign-on federation).
    if len(distinct) == 1 and strength > 0.2:
        strength = 0.2
        result.reasons.append("Capped: all hops stay on one domain.")
    elif all(r in config.trusted_registrables or config.is_allowlisted(h) for r, h in zip(registrables, hosts)) and strength > 0.2:
        strength = 0.2
        result.reasons.append("Capped: every domain in the chain is official or allowlisted.")

    result.strength = min(strength, 1.0) * _discount(hosts[-1], config)
    return result


def _origin_for(observation: BrowserObservation, config: DetectionConfig) -> IndicatorResult:
    result = IndicatorResult("origin_inconsistency", applicable=True)
    origins = chain_origins(observation)
    final = origins[-1]
    host = _host(final)
    analysis = analyze_host(host, config)
    auth_like = analysis.has_auth_word or analysis.strength >= 0.5
    result.features = {
        "origin_is_ip": float(is_ip(host)),
        "origin_is_http": float(_scheme(final) == "http"),
        "origin_nonstandard_port": float(urlsplit(final).port is not None),
        "origin_auth_like": float(auth_like),
        "origin_domain_switches": 0.0,
    }
    if analysis.trusted or analysis.allowlisted:
        return result

    strength = 0.0
    if is_ip(host):
        strength += 0.6
        result.reasons.append(f"The page is served from a bare IP address ({host}) instead of a domain name.")
    if _scheme(final) == "http" and auth_like:
        strength += 0.5
        result.reasons.append("A login-looking or brand-looking page is served over unencrypted HTTP.")
    if urlsplit(final).port is not None and auth_like:
        strength += 0.3
        result.reasons.append(f"A login-looking page uses a non-standard port ({urlsplit(final).port}).")

    switches = 0
    for a, b in zip(origins, origins[1:]):
        host_a, host_b = _host(a), _host(b)
        if registrable_domain(host_a) != registrable_domain(host_b):
            analysis_a = analyze_host(host_a, config)
            if not (analysis_a.trusted or analysis_a.allowlisted) and _is_auth_like(host_a, config):
                switches += 1
    result.features["origin_domain_switches"] = float(switches)
    if switches:
        strength += 0.3
        result.reasons.append("A login-looking page forwards the user to a different domain.")

    if config.expected_auth_hosts and auth_like:
        expected = {registrable_domain(h.lower()) for h in config.expected_auth_hosts}
        if analysis.registrable not in expected:
            strength += 0.8
            result.reasons.append(
                f"{host} presents itself as a login page but is not one of the organisation's expected login hosts."
            )

    result.strength = min(strength, 1.0)
    return result


def _strongest(results: list[IndicatorResult], name: str) -> IndicatorResult:
    if not results:
        return IndicatorResult(name, applicable=False)
    return max(results, key=lambda r: r.strength)


def evaluate_redirect(observations: list[BrowserObservation], config: DetectionConfig) -> IndicatorResult:
    return _strongest([_redirect_for(o, config) for o in observations], "redirect_chain")


def evaluate_origin(observations: list[BrowserObservation], config: DetectionConfig) -> IndicatorResult:
    return _strongest([_origin_for(o, config) for o in observations], "origin_inconsistency")
