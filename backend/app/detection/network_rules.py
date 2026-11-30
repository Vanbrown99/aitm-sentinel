"""Network-level indicators computed from connection METADATA: TLS handshake, certificate, timing and DNS.

Nothing here decrypts traffic. The inputs are fields a passive observer (or a PCAP) already exposes.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.detection.config import DetectionConfig
from app.detection.domain_analysis import is_ip, registrable_domain
from app.detection.types import IndicatorResult, NetworkObservation

_WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "ANON")


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _is_legacy_tls(version: str) -> bool:
    v = version.lower()
    if "ssl" in v:
        return True
    match = re.search(r"(\d)\.(\d)", v)
    return bool(match) and (int(match.group(1)), int(match.group(2))) in ((1, 0), (1, 1))


def _name_matches(pattern: str, host: str) -> bool:
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host.count(".") == pattern.count(".")
    return pattern == host


def _hostname(value: str | None) -> str | None:
    return value if value and not is_ip(value) else None


def _tls_for(obs: NetworkObservation, config: DetectionConfig) -> IndicatorResult:
    result = IndicatorResult("tls_anomaly", applicable=obs.tls is not None)
    if obs.tls is None:
        return result
    tls = obs.tls
    sni = tls.get("sni")
    destination = _hostname(obs.destination)
    dns_query = (obs.dns or {}).get("query")
    version = tls.get("version") or ""
    cipher = (tls.get("cipher_suite") or "").upper()
    fingerprints = {f.lower() for f in config.suspicious_tls_fingerprints}
    matched_fp = [fp for fp in (tls.get("ja3"), tls.get("ja3s")) if fp and fp.lower() in fingerprints]

    result.features = {
        "tls_legacy_version": float(bool(version) and _is_legacy_tls(version)),
        "tls_weak_cipher": float(any(m in cipher for m in _WEAK_CIPHER_MARKERS)),
        "tls_missing_sni": float(not sni),
        "tls_sni_destination_mismatch": 0.0,
        "tls_sni_dns_mismatch": 0.0,
        "tls_known_bad_fingerprint": float(bool(matched_fp)),
    }

    strength = 0.0
    if matched_fp:
        strength += 1.0
        result.reasons.append("TLS fingerprint matches an entry in the configured threat-intelligence list.")
    if version and _is_legacy_tls(version):
        strength += 0.6
        result.reasons.append(f"Legacy TLS/SSL version negotiated ({version}).")
    if result.features["tls_weak_cipher"]:
        strength += 0.5
        result.reasons.append(f"Weak cipher suite negotiated ({tls.get('cipher_suite')}).")
    if not sni and destination:
        strength += 0.2
        result.features["tls_missing_sni"] = 1.0
        result.reasons.append("No Server Name Indication (SNI) was sent to a named destination.")
    if sni and destination and registrable_domain(sni) != registrable_domain(destination):
        strength += 0.5
        result.features["tls_sni_destination_mismatch"] = 1.0
        result.reasons.append(f"SNI ({sni}) does not match the destination ({destination}).")
    if sni and dns_query and registrable_domain(sni) != registrable_domain(dns_query):
        strength += 0.4
        result.features["tls_sni_dns_mismatch"] = 1.0
        result.reasons.append(f"SNI ({sni}) differs from the DNS name that was resolved ({dns_query}).")

    result.strength = min(strength, 1.0)
    return result


def _certificate_for(obs: NetworkObservation, config: DetectionConfig) -> IndicatorResult:
    tls = obs.tls or {}
    has_cert = any(tls.get(k) for k in ("cert_issuer", "cert_subject", "cert_san", "cert_not_before", "cert_not_after")) or (
        tls.get("cert_self_signed") is not None
    )
    result = IndicatorResult("certificate", applicable=has_cert)
    if not has_cert:
        return result

    not_before, not_after = _parse_time(tls.get("cert_not_before")), _parse_time(tls.get("cert_not_after"))
    san = tls.get("cert_san") or []
    targets = [h for h in (tls.get("sni"), _hostname(obs.destination)) if h]
    age_days = (obs.timestamp - not_before).total_seconds() / 86400 if not_before else None

    expired = bool(not_after and obs.timestamp > not_after)
    not_yet_valid = bool(not_before and obs.timestamp < not_before)
    san_mismatch = bool(san and targets and not any(_name_matches(p, t) for p in san for t in targets))
    self_signed = bool(tls.get("cert_self_signed"))

    result.features = {
        "cert_self_signed": float(self_signed),
        "cert_expired": float(expired),
        "cert_not_yet_valid": float(not_yet_valid),
        "cert_san_mismatch": float(san_mismatch),
        "cert_age_days": float(round(age_days, 2)) if age_days is not None and age_days >= 0 else -1.0,
    }

    strength = 0.0
    if self_signed:
        strength += 0.7
        result.reasons.append("The certificate is self-signed.")
    if expired:
        strength += 0.8
        result.reasons.append("The certificate had already expired at the time of the connection.")
    if not_yet_valid:
        strength += 0.6
        result.reasons.append("The certificate was not yet valid at the time of the connection.")
    if san_mismatch:
        strength += 0.7
        result.reasons.append(f"The certificate does not cover the requested name ({', '.join(targets)}).")
    if age_days is not None and 0 <= age_days < config.new_cert_days_high:
        strength += 0.5
        result.reasons.append(f"The certificate was issued only {age_days:.1f} day(s) before the connection.")
    elif age_days is not None and 0 <= age_days < config.new_cert_days_warn:
        strength += 0.25
        result.reasons.append(f"The certificate is recent ({age_days:.0f} days old).")

    result.strength = min(strength, 1.0)
    return result


def _connection_for(obs: NetworkObservation, baseline_ms: float | None, config: DetectionConfig) -> IndicatorResult:
    result = IndicatorResult("connection_behavior", applicable=True)
    ttl = (obs.dns or {}).get("ttl")
    direct_ip = is_ip(obs.destination) and obs.protocol in ("TLS", "HTTPS", "QUIC")
    ratio = (obs.latency / baseline_ms) if obs.latency is not None and baseline_ms else None
    result.features = {
        "conn_latency_ms": float(obs.latency) if obs.latency is not None else -1.0,
        "conn_latency_ratio": round(ratio, 2) if ratio is not None else -1.0,
        "conn_dns_ttl": float(ttl) if ttl is not None else -1.0,
        "conn_direct_ip": float(direct_ip),
    }

    strength = 0.0
    if obs.latency is not None:
        by_ratio = 0.0
        if ratio is not None and obs.latency - baseline_ms >= config.latency_min_delta_ms:
            if ratio >= config.latency_ratio_high:
                by_ratio = 0.8
            elif ratio >= config.latency_ratio_warn:
                by_ratio = 0.5
            if by_ratio:
                result.reasons.append(
                    f"Latency {obs.latency:.0f} ms is {ratio:.1f}x this destination's usual {baseline_ms:.0f} ms "
                    "(an extra relay hop adds delay, but so do VPNs and congestion)."
                )
        by_absolute = 0.0
        if obs.latency >= config.latency_high_ms:
            by_absolute = 0.5
        elif obs.latency >= config.latency_warn_ms:
            by_absolute = 0.25
        if by_absolute and not by_ratio:
            result.reasons.append(f"High absolute latency ({obs.latency:.0f} ms) and no baseline to compare against.")
        strength += max(by_ratio, by_absolute)
    if ttl is not None and ttl <= config.low_dns_ttl:
        strength += 0.2
        result.reasons.append(f"Very short DNS TTL ({ttl}s), also used by CDNs and by rapidly changing infrastructure.")
    if direct_ip:
        strength += 0.3
        result.reasons.append("Encrypted connection made directly to an IP address without a hostname.")

    if config.is_allowlisted(obs.destination):
        strength *= 1 - config.benign_infrastructure_discount
    result.strength = min(strength, 1.0)
    return result


def _strongest(results: list[IndicatorResult], name: str) -> IndicatorResult:
    applicable = [r for r in results if r.applicable]
    if not applicable:
        return IndicatorResult(name, applicable=False)
    return max(applicable, key=lambda r: r.strength)


def evaluate_tls(observations: list[NetworkObservation], config: DetectionConfig) -> IndicatorResult:
    return _strongest([_tls_for(o, config) for o in observations], "tls_anomaly")


def evaluate_certificate(observations: list[NetworkObservation], config: DetectionConfig) -> IndicatorResult:
    return _strongest([_certificate_for(o, config) for o in observations], "certificate")


def evaluate_connection(
    observations: list[NetworkObservation], baseline_ms: float | None, config: DetectionConfig
) -> IndicatorResult:
    return _strongest([_connection_for(o, baseline_ms, config) for o in observations], "connection_behavior")
