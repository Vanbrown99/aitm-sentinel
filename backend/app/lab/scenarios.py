"""Controlled attack-simulation scenarios: SYNTHETIC telemetry only.

Nothing here contacts a real service, captures real traffic, or contains credentials or tokens. Every event is
flagged is_simulated=True so it is labelled as such everywhere. Hosts are fictional (*.example).
"""
from __future__ import annotations

import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

ATTACK_HOST = "login.rnicrosoft-secure.example"


@dataclass(frozen=True)
class LabEvent:
    kind: str  # "browser" or "network"
    payload: dict
    analyze: bool = True  # False for baseline history that only prepares context


@dataclass(frozen=True)
class LabScenario:
    id: str
    title: str
    description: str
    category: str  # "benign" or "attack-like": the scenario's design intent, not a detection result
    build: Callable[[datetime], list[LabEvent]]


def _tls(now: datetime, host: str, *, version="TLS1.3", cert_age_h=24 * 90, self_signed=False, san=None, cipher=None) -> dict:
    nb = now - timedelta(hours=cert_age_h)
    return {"version": version, "sni": host, "cipher_suite": cipher or "TLS_AES_128_GCM_SHA256",
            "cert_not_before": nb.isoformat(), "cert_not_after": (nb + timedelta(days=365)).isoformat(),
            "cert_san": san if san is not None else [host], "cert_self_signed": self_signed}


def _ip_for(host: str) -> str:
    """Stable, distinct documentation-range address per host. Only the attack host reuses one (it is the same
    infrastructure across scenarios), so the graph never shows shared infrastructure the scenarios did not intend."""
    if host == ATTACK_HOST:
        return "198.51.100.20"
    return f"203.0.113.{10 + zlib.crc32(host.encode()) % 200}"


def _net(now: datetime, host: str, *, latency=40.0, ttl=300, dest_tls=None, offset_min=0.0) -> LabEvent:
    return LabEvent("network", {
        "source": "10.0.0.5", "destination": host, "protocol": "TLS", "latency": latency, "is_simulated": True,
        "timestamp": (now - timedelta(minutes=offset_min)).isoformat(),
        "tls_metadata": dest_tls or _tls(now, host),
        "dns_metadata": {"query": host, "answers": [_ip_for(host)], "ttl": ttl},
    })


def _browser(now: datetime, host: str, hops=(), user_reported=False) -> LabEvent:
    return LabEvent("browser", {
        "page_origin": f"https://{host}", "is_simulated": True, "user_reported": user_reported,
        "redirect_chain": [{"origin": h, "status_code": 302, "kind": k} for h, k in hops],
        "timestamp": now.isoformat(),
    })


def _legitimate(now):
    return [_net(now, "sso.idp.example"), _browser(now, "sso.idp.example")]


def _impersonation(now):
    return [_net(now, ATTACK_HOST, dest_tls=_tls(now, ATTACK_HOST, version="TLS1.2", cert_age_h=5), ttl=60),
            _browser(now, ATTACK_HOST)]


def _redirects(now):
    hops = [("https://track.one.example", "http"), ("https://stage.two.example", "javascript"),
            ("http://gate.three.example", "http"), ("https://hop.four.example", "javascript"), ("https://hop.five.example", "http")]
    return [_browser(now, "secure-login-portal.example", hops)]


def _reverse_proxy(now):
    baseline = [LabEvent(b.kind, b.payload, analyze=False) for b in
                (_net(now, ATTACK_HOST, latency=48.0 + i, offset_min=40 - 10 * i) for i in range(3))]
    relay = _net(now, ATTACK_HOST, latency=420.0, ttl=30,
                 dest_tls=_tls(now, ATTACK_HOST, version="TLS1.2", cert_age_h=3))
    return [*baseline, relay, _browser(now, ATTACK_HOST, [("https://redir.example.net", "http")])]


def _unusual_tls(now):
    tls = _tls(now, "portal.docs-share.example", version="TLS1.0", self_signed=True, san=["unrelated.example"],
               cipher="TLS_RSA_WITH_RC4_128_SHA", cert_age_h=36)
    return [_net(now, "portal.docs-share.example", dest_tls=tls, latency=60.0)]


def _latency(now):
    host = "files.partner.example"
    baseline = [LabEvent(b.kind, b.payload, analyze=False) for b in
                (_net(now, host, latency=45.0 + i, offset_min=50 - 10 * i) for i in range(4))]
    return [*baseline, _net(now, host, latency=520.0)]


def _combined(now):
    tls = _tls(now, ATTACK_HOST, version="TLS1.0", self_signed=True, cert_age_h=2, cipher="TLS_RSA_WITH_3DES_EDE_CBC_SHA")
    hops = [("https://redir.example.net", "http"), ("https://stage.third.example", "javascript"), ("https://track.other.example", "http")]
    return [_net(now, ATTACK_HOST, dest_tls=tls, latency=800.0, ttl=20), _browser(now, ATTACK_HOST, hops)]


def _benign_vpn(now):
    return [_net(now, "www.news.example", latency=700.0), _browser(now, "www.news.example")]


def _benign_cdn(now):
    return [_net(now, "static.cdn-site.example", ttl=30, dest_tls=_tls(now, "static.cdn-site.example", cert_age_h=48)),
            _browser(now, "static.cdn-site.example", [("https://cdn1.cdn-site.example", "http")])]


SCENARIOS: list[LabScenario] = [
    LabScenario("legitimate_authentication", "Legitimate authentication", "Normal sign-in host with a long-lived certificate and ordinary timing.", "benign", _legitimate),
    LabScenario("domain_impersonation", "Suspicious domain impersonation", "A look-alike of a well-known brand with a certificate issued hours ago.", "attack-like", _impersonation),
    LabScenario("abnormal_redirects", "Abnormal redirect behaviour", "A five-hop chain across unrelated domains, with a downgrade to HTTP and script-driven hops.", "attack-like", _redirects),
    LabScenario("reverse_proxy_indicators", "Simulated reverse-proxy indicators", "Look-alike domain whose latency jumps well above its own baseline, with a fresh certificate and short DNS TTL.", "attack-like", _reverse_proxy),
    LabScenario("unusual_tls_metadata", "Unusual TLS metadata", "Legacy TLS 1.0, a weak cipher, and a self-signed certificate that does not cover the requested name.", "attack-like", _unusual_tls),
    LabScenario("abnormal_latency", "Abnormal connection latency", "A normal-looking host whose latency suddenly rises more than tenfold over its own baseline.", "attack-like", _latency),
    LabScenario("combined_indicators", "Combined suspicious indicators", "Look-alike domain, redirect chain, legacy TLS, self-signed fresh certificate and slow relay-like response together.", "attack-like", _combined),
    LabScenario("benign_vpn_latency", "Benign anomaly: slow VPN", "A normal site over a slow VPN link. Tests that high latency alone does not raise a serious alert.", "benign", _benign_vpn),
    LabScenario("benign_cdn_short_ttl", "Benign anomaly: CDN", "CDN-hosted site with a short DNS TTL, a recently renewed certificate and a same-site asset redirect.", "benign", _benign_cdn),
]
BY_ID = {s.id: s for s in SCENARIOS}


def build_events(scenario_id: str, now: datetime | None = None) -> list[LabEvent]:
    return BY_ID[scenario_id].build(now or datetime.now(timezone.utc))
