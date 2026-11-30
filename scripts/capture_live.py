"""LIVE capture on an interface you are AUTHORISED to monitor (see app/network/capture.py for all safeguards).

    python scripts/capture_live.py --interface "Ethernet" --seconds 60 --i-am-authorized
Needs: Npcap, an administrator PowerShell, and the interface listed in NETWORK_CAPTURE_INTERFACES in .env.
Prefer offline analysis (scripts/analyze_pcap.py). Events are printed only; add --ingest to store them as REAL (non-simulated) events.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.network.capture import CaptureNotAuthorizedError, capture_and_analyze  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", required=True)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--max-packets", type=int, default=5000)
    parser.add_argument("--i-am-authorized", action="store_true", help="confirm you may monitor this network")
    parser.add_argument("--ingest", action="store_true")
    args = parser.parse_args()
    try:
        analysis = capture_and_analyze(args.interface, authorized=args.i_am_authorized, seconds=args.seconds, max_packets=args.max_packets)
    except (CaptureNotAuthorizedError, ValueError) as exc:
        print(f"Refused: {exc}")
        return 2
    print(analysis.stats)
    for item in analysis.events:
        e = item.event
        print(f"{e['timestamp']} {e['protocol']} {e['source']} -> {e['destination']} latency={e['latency']}")
    if args.ingest:
        from app.db.session import SessionLocal
        from app.services.network_service import ingest_analysis

        with SessionLocal() as db:
            summary = ingest_analysis(db, analysis, simulated=False)
        print(f"Ingested {summary['ingested']} events ({summary['skipped']} skipped).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
