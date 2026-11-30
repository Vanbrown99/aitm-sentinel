"""Analyse a capture file and print the metadata events it contains (no database needed).

    python scripts/analyze_pcap.py lab/pcaps/combined_indicators.pcap
    python scripts/analyze_pcap.py lab/pcaps/combined_indicators.pcap --score    # also run the rule engine
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.network.pcap import PcapError, analyze_pcap  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    parser.add_argument("--latency-source", choices=["auto", "tcp_rtt", "response_delay"], default="auto")
    parser.add_argument("--score", action="store_true", help="run the rule-based detection engine on each event")
    args = parser.parse_args()
    try:
        analysis = analyze_pcap(args.pcap, args.latency_source)
    except PcapError as exc:
        print(f"Error: {exc}")
        return 1

    print(json.dumps(analysis.stats))
    for warning in analysis.warnings:
        print("WARNING:", warning)
    for item in analysis.events:
        e = item.event
        tls = e["tls_metadata"] or {}
        print(f"\n{e['timestamp']}  {e['protocol']:3} {e['source']} -> {e['destination']}")
        print(f"  tls: {tls.get('version')} {tls.get('cipher_suite')} ja3={tls.get('ja3')} ja3s={tls.get('ja3s')}")
        if "cert_subject" in tls:
            print(f"  cert: {tls['cert_subject']} issuer={tls['cert_issuer']} self_signed={tls['cert_self_signed']} san={tls['cert_san']}")
            print(f"        valid {tls['cert_not_before']} .. {tls['cert_not_after']}")
        print(f"  dns: {e['dns_metadata']}")
        print(f"  timing: {item.timing}  latency used: {e['latency']} ms ({item.latency_source})")
        if args.score:
            from datetime import datetime

            from app.detection.config import DetectionConfig
            from app.detection.engine import analyze
            from app.detection.types import NetworkObservation

            obs = NetworkObservation(1, e["source"], e["destination"], e["protocol"], datetime.fromisoformat(e["timestamp"]),
                                     e["tls_metadata"], e["dns_metadata"], e["latency"])
            report = analyze([], [obs], DetectionConfig())
            print(f"  RULE SCORE {report.risk_score}/100 ({report.risk_level}), confidence {report.confidence}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
