"""SYNTHETIC scenario generator. Every sample produced here is artificial.

IMPORTANT - what this data can and cannot show
- Labels come from the SCENARIO FAMILY that generated the sample (attack-like vs benign), NOT from the
  rule engine, so the rule engine can be evaluated against them without circularity.
- The families encode MY ASSUMPTIONS about how AiTM infrastructure and benign anomalies look. No real attack
  traffic was used. A model that scores well here has learned these assumptions; that is NOT evidence of
  real-world effectiveness.
- Benign families deliberately include things that look suspicious (VPN latency, corporate TLS-inspection
  gateways, CDNs with short TTLs and fresh certificates, legacy internal servers) so that false positives
  are measured rather than hidden.
- Some families are HELD OUT of training and used only for testing, to measure generalisation to scenario
  types the models never saw.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.detection.config import DEFAULT_BRANDS
from app.detection.types import BrowserObservation, NetworkObservation, RedirectHop

REFERENCE_TIME = datetime(2025, 6, 1, 12, 0, tzinfo=timezone.utc)

WORDS = ("alpha", "river", "stone", "maple", "cloud", "north", "bright", "cedar", "delta", "forge", "garden",
         "harbor", "island", "jungle", "kernel", "lunar", "meadow", "nectar", "orbit", "pixel", "quartz",
         "raven", "solar", "tundra", "vector", "willow", "yonder", "zephyr")
TLDS = ("com", "net", "org", "io", "co")
AUTH = ("login", "signin", "secure", "verify", "account", "portal", "sso")
BRANDS = ("microsoft", "google", "paypal", "github", "okta", "dropbox", "linkedin", "docusign")


@dataclass
class SyntheticSample:
    family: str
    label: int  # 1 = attack-like scenario, 0 = benign scenario
    browsers: list[BrowserObservation]
    networks: list[NetworkObservation]
    baseline_ms: float | None


# ---------------------------------------------------------------- building blocks
def _word(r: random.Random) -> str:
    return r.choice(WORDS)


def _site(r: random.Random) -> str:
    return f"{_word(r)}{_word(r)}.{r.choice(TLDS)}"


def _registrable(host: str) -> str:
    return ".".join(host.split(".")[-2:])


def _official_host(r: random.Random) -> str:
    brand = r.choice(list(DEFAULT_BRANDS))
    domain = r.choice(DEFAULT_BRANDS[brand]["domains"])
    return f"{r.choice(('login', 'accounts', 'www', 'auth', 'mail'))}.{domain}"


def _lookalike(r: random.Random) -> str:
    brand = r.choice(BRANDS)
    tld = r.choice(TLDS)
    technique = r.choice(("homoglyph", "typo", "subdomain", "keyword", "keyword"))
    if technique == "homoglyph":
        positions = [i for i, c in enumerate(brand) if c in "oilm"]
        i = r.choice(positions)
        name = brand[:i] + {"o": "0", "i": "1", "l": "1", "m": "rn"}[brand[i]] + brand[i + 1:]
        return f"{name}{r.choice(('', '-login', '-secure'))}.{tld}"
    if technique == "typo":
        i = r.randrange(1, len(brand) - 1)
        op = r.choice(("drop", "dup", "swap"))
        if op == "drop":
            name = brand[:i] + brand[i + 1:]
        elif op == "dup":
            name = brand[:i] + brand[i] + brand[i:]
        else:
            name = brand[:i] + brand[i + 1] + brand[i] + brand[i + 2:]
        return f"{name}.{tld}"
    if technique == "subdomain":
        official = r.choice(DEFAULT_BRANDS[brand]["domains"])
        return f"{r.choice(('login', 'sso', 'accounts'))}.{official}.{_word(r)}-{r.choice(AUTH)}.{tld}"
    host = f"{brand}-{r.choice(AUTH)}.{tld}" if r.random() < 0.5 else f"{r.choice(AUTH)}-{brand}.{tld}"
    return f"login.{host}" if r.random() < 0.3 else host


def _tls(r: random.Random, host: str, age_days: float, *, legacy=False, weak=False, self_signed=False,
         sni: str | None = None, san: list[str] | None = None, expired=False) -> dict:
    not_before = REFERENCE_TIME - timedelta(days=age_days)
    not_after = not_before + timedelta(days=r.randint(60, 395))
    if not_after <= REFERENCE_TIME:
        not_after = REFERENCE_TIME + timedelta(days=r.randint(5, 60))
    if expired:
        not_after = REFERENCE_TIME - timedelta(days=r.randint(1, 200))
    return {
        "version": r.choice(("TLS1.0", "TLS1.1")) if legacy else r.choice(("TLS1.3", "TLS1.3", "TLS1.2")),
        "cipher_suite": r.choice(("TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA")) if weak
        else r.choice(("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES128-GCM-SHA256")),
        "sni": sni or host,
        "cert_san": san if san is not None else [host, _registrable(host)],
        "cert_not_before": not_before.isoformat(),
        "cert_not_after": not_after.isoformat(),
        "cert_self_signed": self_signed,
    }


def _sample(family: str, label: int, host: str, hops: list[str], tls: dict, ttl: int, latency: float,
            baseline: float | None, *, scheme="https", scripted=0.0, downgrade=False,
            r: random.Random) -> SyntheticSample:
    hop_objs = [
        RedirectHop(f"https://{h}", 302, "javascript" if r.random() < scripted else "http") for h in hops
    ]
    if downgrade and hop_objs:
        hop_objs[r.randrange(len(hop_objs))] = RedirectHop(f"http://{hops[0]}", 302, "http")
        hop_objs.append(RedirectHop(f"http://{host}", 302, "http"))
    browser = BrowserObservation(1, f"{scheme}://{host}", tuple(hop_objs), REFERENCE_TIME)
    network = NetworkObservation(
        1, "10.0.0.5", host, "TLS", REFERENCE_TIME, tls,
        {"query": host, "answers": ["203.0.113.10"], "ttl": ttl}, latency,
    )
    return SyntheticSample(family, label, [browser], [network], baseline)


def _near(r: random.Random, latency: float, p: float = 0.5, spread: float = 0.12) -> float | None:
    return latency * r.uniform(1 - spread, 1 + spread) if r.random() < p else None


# ---------------------------------------------------------------- benign families
def benign_official(r):
    host = _official_host(r)
    hops = [] if r.random() < 0.6 else [_official_host(r) for _ in range(r.randint(1, 2))]
    lat = r.uniform(15, 140)
    return _sample("benign_official", 0, host, hops, _tls(r, host, r.uniform(10, 300)),
                   r.choice((120, 300, 600, 3600)), lat, _near(r, lat), r=r)


def benign_generic(r):
    host = r.choice((_site(r), f"www.{_site(r)}", f"{r.choice(AUTH)}.{_site(r)}"))
    hops = [f"s{i}.{_registrable(host)}" for i in range(r.randint(0, 5))]
    lat = r.uniform(15, 200)
    return _sample("benign_generic", 0, host, hops, _tls(r, host, r.uniform(1, 400)),
                   r.choice((60, 120, 300, 600, 3600)), lat, _near(r, lat), r=r)


def benign_sso(r):
    app = f"www.{_site(r)}"
    hops = [app, _official_host(r)] + ([_official_host(r)] if r.random() < 0.4 else [])
    lat = r.uniform(20, 160)
    return _sample("benign_sso", 0, app, hops, _tls(r, app, r.uniform(5, 300)),
                   r.choice((120, 300, 600)), lat, _near(r, lat), r=r)


def benign_corporate_gateway(r):
    host = r.choice((_official_host(r), f"www.{_site(r)}"))
    lat = r.uniform(120, 380)
    return _sample("benign_corporate_gateway", 0, host, [], _tls(r, host, r.uniform(0, 20)),
                   r.choice((120, 300, 600)), lat, _near(r, lat, p=0.5, spread=0.1), r=r)


def benign_vpn_latency(r):
    host = r.choice((_official_host(r), f"www.{_site(r)}"))
    lat = r.uniform(250, 900)
    return _sample("benign_vpn_latency", 0, host, [], _tls(r, host, r.uniform(5, 300)),
                   r.choice((120, 300, 600, 3600)), lat, _near(r, lat, p=0.4, spread=0.2), r=r)


def benign_cdn_short_ttl(r):  # held out
    host = f"www.{_site(r)}"
    hops = [f"cdn{i}.{_registrable(host)}" for i in range(r.randint(0, 3))]
    if r.random() < 0.4:
        hops.append(_site(r))
    return _sample("benign_cdn_short_ttl", 0, host, hops, _tls(r, host, r.uniform(0, 10)),
                   r.randint(20, 60), r.uniform(15, 150), None, r=r)


def benign_legacy_internal(r):  # held out
    host = f"{_word(r)}.corp.example"
    tls = _tls(r, host, r.uniform(500, 3000), legacy=True, weak=r.random() < 0.35,
               self_signed=r.random() < 0.7, expired=r.random() < 0.2)
    return _sample("benign_legacy_internal", 0, host, [f"{_word(r)}.corp.example"] if r.random() < 0.3 else [], tls,
                   r.choice((300, 600, 3600)), r.uniform(3, 40), None,
                   scheme="http" if r.random() < 0.3 else "https", r=r)


# ---------------------------------------------------------------- attack-like families
def attack_lookalike_domain(r):
    host = _lookalike(r)
    hops = [_site(r) for _ in range(r.randint(0, 2))]
    tls = _tls(r, host, r.uniform(0, 20), legacy=r.random() < 0.05, self_signed=r.random() < 0.05)
    lat = r.uniform(30, 220)
    return _sample("attack_lookalike_domain", 1, host, hops, tls, r.choice((30, 60, 120, 300, 600)), lat,
                   lat / r.uniform(1.0, 1.6) if r.random() < 0.3 else None,
                   scheme="http" if r.random() < 0.07 else "https", r=r)


def attack_redirect_abuse(r):
    hops = [_site(r) for _ in range(r.randint(3, 7))]
    host = _lookalike(r) if r.random() < 0.5 else f"{r.choice(AUTH)}-{_word(r)}-{r.choice(AUTH)}.{r.choice(TLDS)}"
    lat = r.uniform(30, 250)
    return _sample("attack_redirect_abuse", 1, host, hops, _tls(r, host, r.uniform(0, 30)),
                   r.choice((30, 60, 120, 300)), lat, None, scripted=0.4, downgrade=r.random() < 0.25, r=r)


def attack_reverse_proxy(r):
    host = _lookalike(r)
    base = r.uniform(40, 120)
    lat = base + r.uniform(60, 300)
    return _sample("attack_reverse_proxy", 1, host, [_site(r) for _ in range(r.randint(1, 3))],
                   _tls(r, host, r.uniform(0, 10)), r.choice((30, 60, 120, 300)), lat,
                   base if r.random() < 0.6 else None, r=r)


def attack_combined(r):
    host = _lookalike(r)
    tls = _tls(r, host, r.uniform(0, 3), legacy=r.random() < 0.4, weak=r.random() < 0.2,
               self_signed=r.random() < 0.3, sni=_site(r) if r.random() < 0.3 else None,
               san=[_site(r)] if r.random() < 0.3 else None)
    lat = r.uniform(200, 800)
    return _sample("attack_combined", 1, host, [_site(r) for _ in range(r.randint(3, 5))], tls,
                   r.randint(20, 120), lat, lat / r.uniform(2, 4) if r.random() < 0.5 else None,
                   scripted=0.5, r=r)


def attack_unusual_tls(r):  # held out
    host = _lookalike(r) if r.random() < 0.5 else _site(r)
    flags = {"legacy": False, "weak": False, "sni": False, "self_signed": False, "san": False}
    while not any(flags.values()):
        flags = {k: r.random() < 0.5 for k in flags}
    tls = _tls(r, host, r.uniform(0, 30), legacy=flags["legacy"], weak=flags["weak"],
               self_signed=flags["self_signed"], sni=_site(r) if flags["sni"] else None,
               san=[_site(r)] if flags["san"] else None)
    return _sample("attack_unusual_tls", 1, host, [_site(r) for _ in range(r.randint(0, 2))], tls,
                   r.choice((60, 120, 300)), r.uniform(20, 250), None, r=r)


def attack_latency_anomaly(r):  # held out
    host = f"{r.choice(AUTH)}-{_word(r)}.{r.choice(TLDS)}"
    base = r.uniform(40, 120)
    known = r.random() < 0.7
    lat = base * r.uniform(2, 5) if known else r.uniform(250, 700)
    return _sample("attack_latency_anomaly", 1, host, [_site(r) for _ in range(r.randint(1, 3))],
                   _tls(r, host, r.uniform(0, 10)), r.randint(30, 120), lat, base if known else None, r=r)


TRAIN_FAMILIES = {
    "benign_official": benign_official, "benign_generic": benign_generic, "benign_sso": benign_sso,
    "benign_corporate_gateway": benign_corporate_gateway, "benign_vpn_latency": benign_vpn_latency,
    "attack_lookalike_domain": attack_lookalike_domain, "attack_redirect_abuse": attack_redirect_abuse,
    "attack_reverse_proxy": attack_reverse_proxy, "attack_combined": attack_combined,
}
HELD_OUT_FAMILIES = {
    "benign_cdn_short_ttl": benign_cdn_short_ttl, "benign_legacy_internal": benign_legacy_internal,
    "attack_unusual_tls": attack_unusual_tls, "attack_latency_anomaly": attack_latency_anomaly,
}


def generate(seed: int, per_family: int, families: dict) -> list[SyntheticSample]:
    """Deterministic for a given (seed, per_family, families)."""
    samples: list[SyntheticSample] = []
    for name, factory in families.items():
        rng = random.Random(f"{seed}:{name}")
        samples.extend(factory(rng) for _ in range(per_family))
    return samples


def apply_modality_dropout(samples: list[SyntheticSample], seed: int) -> None:
    """Remove network (30%) or browser (15%) evidence at random, identically for both classes, so that
    'which evidence exists' carries no label information."""
    rng = random.Random(f"{seed}:dropout")
    for s in samples:
        u = rng.random()
        if u < 0.30:
            s.networks = []
        elif u < 0.45:
            s.browsers = []
