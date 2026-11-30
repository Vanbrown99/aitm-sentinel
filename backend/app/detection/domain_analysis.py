"""Domain-name analysis: is this hostname imitating a well-known brand?

Concepts
- Registrable domain: the part a person actually buys, e.g. `login.evil.example.com` -> `example.com`.
  Only the registrable domain tells you WHO controls a site; subdomains are free for the owner to create.
- Typosquatting: a name one or two keystrokes away from a brand (`paypall`).
- Homoglyph: characters that look alike (`rn` vs `m`, `0` vs `o`, Cyrillic `а` vs Latin `a`).
- Brand-in-subdomain: `microsoftonline.com.evil.example` - the brand is only a label of someone else's domain.

Limitations (documented honestly): registrable-domain detection uses a small built-in list of two-part
suffixes instead of the full Public Suffix List; brand knowledge is a short configurable list.
"""
from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

from app.detection.config import DetectionConfig

AUTH_WORDS = frozenset({
    "login", "signin", "logon", "secure", "verify", "verification", "account", "auth", "oauth",
    "sso", "password", "portal", "webmail",
})

_TWO_PART_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.in", "co.nz",
    "co.za", "com.br", "com.cn", "com.mx", "com.tr", "com.sg", "com.hk",
})

_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s",
    "ԁ": "d", "ӏ": "l", "ɡ": "g", "ο": "o", "ı": "i", "ɑ": "a",
})
# Characters that look alike are collapsed into one class so both sides compare equal.
_LOOKALIKE_CLASSES = str.maketrans({"1": "l", "i": "l", "|": "l", "!": "l", "0": "o", "5": "s", "$": "s", "3": "e", "@": "a"})


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registrable_domain(host: str) -> str:
    host = host.lower().rstrip(".")
    if is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def levenshtein(a: str, b: str) -> int:
    """Minimum number of single-character edits (insert, delete, replace) turning a into b."""
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def decode_label(label: str) -> str:
    try:
        return label.encode("ascii").decode("idna")
    except UnicodeError:
        return label


def skeleton(token: str) -> str:
    text = unicodedata.normalize("NFKC", token).lower().translate(_CONFUSABLES)
    return text.replace("rn", "m").replace("vv", "w").translate(_LOOKALIKE_CLASSES)


def tokens(text: str) -> list[str]:
    decoded = ".".join(decode_label(label) for label in text.lower().split("."))
    return [t for t in re.split(r"[-_.]+", decoded) if t]


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _scripts(text: str) -> set[str]:
    scripts = set()
    for ch in text:
        if ch.isalpha():
            scripts.add(unicodedata.name(ch, "UNKNOWN").split()[0])
    return scripts


@dataclass
class DomainAnalysis:
    host: str
    registrable: str
    kind: str = "none"
    strength: float = 0.0
    brand: str | None = None
    keyword: str | None = None
    distance: int | None = None
    has_auth_word: bool = False
    is_idn: bool = False
    mixed_script: bool = False
    trusted: bool = False
    allowlisted: bool = False
    reason: str = ""
    features: dict[str, float] = field(default_factory=dict)


# rank decides which of several brand matches for one token wins
_RANK = {"homoglyph": 4, "typosquat": 3, "exact": 2, "contains": 1}


def _match_token(token: str, config: DetectionConfig) -> tuple[tuple[str, str, str, int] | None, int]:
    """Return ((raw_kind, brand, keyword, distance) or None, smallest distance seen to any brand keyword)."""
    token_skeleton = skeleton(token)
    best: tuple[str, str, str, int] | None = None
    smallest = 99
    for keyword, brand in config.keyword_index.items():
        distance = levenshtein(token, keyword) if abs(len(token) - len(keyword)) <= 3 else 99
        smallest = min(smallest, distance)
        keyword_skeleton = skeleton(keyword)
        kind = None
        if token == keyword:
            kind = "exact"
        elif token_skeleton == keyword_skeleton:
            kind = "homoglyph"
        elif len(keyword) >= 6 and (distance == 1 or (distance == 2 and len(keyword) >= 8)):
            kind = "typosquat"
        elif len(keyword) >= 7 and keyword_skeleton in token_skeleton:
            kind = "contains"
        if kind and (best is None or _RANK[kind] > _RANK[best[0]]):
            best = (kind, brand, keyword, distance)
    return best, smallest


def analyze_host(host: str, config: DetectionConfig) -> DomainAnalysis:
    host = host.lower().rstrip(".")
    if is_ip(host):
        return DomainAnalysis(host=host, registrable=host, kind="ip_literal",
                              features={"domain_is_ip": 1.0})

    registrable = registrable_domain(host)
    labels = host.split(".")
    registrable_labels = registrable.split(".")
    subdomain_labels = labels[: len(labels) - len(registrable_labels)]
    sub_tokens = tokens(".".join(subdomain_labels))
    reg_tokens = tokens(registrable_labels[0])
    decoded_host = ".".join(decode_label(label) for label in labels)
    scripts = _scripts(decoded_host)

    result = DomainAnalysis(
        host=host,
        registrable=registrable,
        has_auth_word=any(t in AUTH_WORDS for t in sub_tokens + reg_tokens),
        is_idn=any(label.startswith("xn--") for label in labels),
        mixed_script=len(scripts) > 1,
        trusted=registrable in config.trusted_registrables,
        allowlisted=config.is_allowlisted(host),
    )

    candidates = [("registrable", t) for t in reg_tokens] + [("subdomain", t) for t in sub_tokens]
    smallest_distance = 99
    strength_table = config.domain_strengths
    best_strength, best_kind, best_match = 0.0, "none", None
    for where, token in candidates:
        match, smallest = _match_token(token, config)
        smallest_distance = min(smallest_distance, smallest)
        if match is None:
            continue
        raw, brand, keyword, distance = match
        if raw == "homoglyph":
            kind, strength = "homoglyph", strength_table["homoglyph"]
        elif raw == "typosquat":
            kind = "typosquat"
            strength = strength_table["typosquat_1" if distance == 1 else "typosquat_2"]
        elif where == "subdomain":
            kind, strength = "brand_in_subdomain", strength_table["brand_in_subdomain"]
        elif raw == "exact" and len(reg_tokens) == 1:
            kind, strength = "brand_other_tld", strength_table["brand_other_tld"]
        else:
            kind = "brand_keyword"
            strength = strength_table["brand_keyword"] + (strength_table["auth_word_bonus"] if result.has_auth_word else 0)
        if strength > best_strength:
            best_strength, best_kind, best_match = min(strength, 1.0), kind, match

    if result.mixed_script and strength_table["idn_mixed_script"] > best_strength:
        best_strength, best_kind = strength_table["idn_mixed_script"], "idn_mixed_script"
    elif result.is_idn and best_strength == 0:
        best_strength, best_kind = strength_table["idn"], "idn"
    if best_strength == 0 and result.has_auth_word and registrable_labels[0].count("-") >= 2:
        best_strength, best_kind = strength_table["suspicious_structure"], "suspicious_structure"

    result.features = {
        "domain_length": float(len(host)),
        "domain_label_count": float(len(labels)),
        "domain_hyphens": float(host.count("-")),
        "domain_digits": float(sum(c.isdigit() for c in host)),
        "domain_entropy": round(_entropy(registrable_labels[0]), 3),
        "domain_is_idn": float(result.is_idn),
        "domain_mixed_script": float(result.mixed_script),
        "domain_has_auth_word": float(result.has_auth_word),
        "domain_min_brand_distance": float(min(smallest_distance, 10)),
        "domain_brand_strength": 0.0,
    }

    if result.trusted or result.allowlisted:
        result.kind = "trusted" if result.trusted else "allowlisted"
        result.reason = f"{registrable} is a {'known official' if result.trusted else 'operator-allowlisted'} domain."
        return result

    result.kind, result.strength = best_kind, best_strength
    result.features["domain_brand_strength"] = best_strength
    if best_match:
        _, result.brand, result.keyword, result.distance = best_match
    result.reason = _describe(result)
    return result


def _describe(r: DomainAnalysis) -> str:
    brand = f"'{r.brand}'" if r.brand else "a known brand"
    texts = {
        "homoglyph": f"{r.host} uses look-alike characters to imitate the brand name '{r.keyword}'.",
        "typosquat": f"{r.host} is {r.distance} edit(s) away from the brand name '{r.keyword}' (possible typosquatting).",
        "brand_in_subdomain": f"{r.host} places the brand name '{r.keyword}' in a subdomain of an unrelated domain ({r.registrable}).",
        "brand_keyword": f"{r.host} contains the brand name '{r.keyword}' but {r.registrable} is not an official {r.brand} domain.",
        "brand_other_tld": f"{r.registrable} reuses the brand name '{r.keyword}' under a domain that is not an official {r.brand} domain.",
        "idn_mixed_script": f"{r.host} mixes alphabets (e.g. Latin and Cyrillic), a common spoofing technique.",
        "idn": f"{r.host} is an internationalised domain name (punycode).",
        "suspicious_structure": f"{r.host} combines login-related words with many hyphens.",
    }
    return texts.get(r.kind, "")
