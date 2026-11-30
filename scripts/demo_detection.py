"""Print the rule engine's real output for a few scenarios (Phase 4 demonstration).

All inputs are SYNTHETIC and hand-written here. Run from the project root:
    python scripts/demo_detection.py      (inside the virtual environment)
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.detection.config import DetectionConfig  # noqa: E402
from app.detection.engine import analyze  # noqa: E402
from app.detection.types import BrowserObservation, NetworkObservation, RedirectHop  # noqa: E402

NOW = datetime.now(timezone.utc)
CONFIG = DetectionConfig()


def browser(page, hops=()):
    return BrowserObservation(1, page, tuple(RedirectHop(o, s, k) for o, s, k in hops), NOW)


def show(title, browsers, networks, baseline=None):
    report = analyze(browsers, networks, CONFIG, baseline)
    print(f"\n=== {title} (SYNTHETIC INPUT) ===")
    print(f"score={report.risk_score} level={report.risk_level} confidence={report.confidence} coverage={report.coverage}")
    print(report.summary)
    for e in report.evidence:
        if e.points:
            print(f"  +{e.points:>2}/{e.max_points} {e.indicator}: {e.reasons[0]}")


show("Legitimate Microsoft sign-in", [browser("https://login.microsoftonline.com")], [])
show("Lookalike domain only", [browser("https://rnicrosoft-login.example")], [])
attack_host = "login.rnicrosoft-secure.example"
tls = {"version": "TLS1.0", "sni": attack_host, "cert_self_signed": True,
       "cert_not_before": (NOW - timedelta(hours=8)).isoformat(), "cert_not_after": (NOW + timedelta(days=80)).isoformat()}
show(
    "Combined suspicious indicators",
    [browser(f"https://{attack_host}", [("https://redir.example.net", 302, "http"), ("https://stage.third.example", 302, "http"),
                                         (f"https://{attack_host}", 200, "meta")])],
    [NetworkObservation(1, "10.0.0.5", attack_host, "TLS", NOW, tls, {"query": attack_host, "ttl": 30}, 700)],
)
show("Benign anomaly: slow VPN link to a normal site",
     [browser("https://www.example.org")],
     [NetworkObservation(1, "10.0.0.5", "www.example.org", "TLS", NOW,
                         {"version": "TLS1.3", "sni": "www.example.org"}, {"query": "www.example.org", "ttl": 300}, 800)])
