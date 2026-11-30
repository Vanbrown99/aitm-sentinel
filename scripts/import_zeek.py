"""Import Zeek ssl.log / dns.log (optional advanced sensor).

    python scripts/import_zeek.py --ssl path\\to\\ssl.log --dns path\\to\\dns.log [--real]
Events are stored as SIMULATED unless --real is given.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.db.session import SessionLocal  # noqa: E402
from app.network.zeek import ZeekError, analyze_zeek  # noqa: E402
from app.services.network_service import ingest_analysis  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ssl")
    parser.add_argument("--dns")
    parser.add_argument("--real", action="store_true", help="mark events as real (non-simulated) telemetry")
    args = parser.parse_args()
    if not (args.ssl or args.dns):
        parser.error("give --ssl and/or --dns")
    try:
        analysis = analyze_zeek(args.ssl, args.dns)
    except ZeekError as exc:
        print(f"Error: {exc}")
        return 1
    with SessionLocal() as db:
        summary = ingest_analysis(db, analysis, simulated=not args.real)
    print(f"Ingested {summary['ingested']} events, skipped {summary['skipped']}. {summary['warnings']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
