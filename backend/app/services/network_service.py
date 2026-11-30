import logging
import statistics
from collections import Counter

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import NetworkEvent
from app.network.pcap import PcapAnalysis
from app.schemas.events import NetworkEventIn
from app.services import detection_service, event_service

logger = logging.getLogger(__name__)
MAX_EVENTS_PER_ANALYSIS = 500


def ingest_analysis(db: Session, analysis: PcapAnalysis, simulated: bool, analyze: bool = True,
                    max_events: int = MAX_EVENTS_PER_ANALYSIS) -> dict:
    """Validate every extracted event with the same schema as the public API, store it, and optionally score it."""
    results, skipped, reasons = [], 0, []
    warnings = list(analysis.warnings)
    items = analysis.events
    if len(items) > max_events:
        warnings.append(f"Only the first {max_events} of {len(items)} events were ingested (safety limit).")
        items = items[:max_events]

    for item in items:
        try:
            payload = NetworkEventIn(**item.event, is_simulated=simulated)
        except ValidationError as exc:
            skipped += 1
            if len(reasons) < 5:  # field names only: never echo captured values into logs or responses
                reasons.append("invalid " + ", ".join(sorted({".".join(str(p) for p in e["loc"]) for e in exc.errors()})))
            continue
        event = event_service.ingest_network_event(db, payload)
        row = {"event_id": event.id, "protocol": event.protocol, "source": event.source, "destination": event.destination,
               "latency_ms": event.latency, "latency_source": item.latency_source, "risk_score": None,
               "risk_level": None, "alert_id": None, "model_prediction": None}
        if analyze:
            try:
                result = detection_service.analyze_event(db, "network", event.id)
                row.update(risk_score=result.detection.risk_score, risk_level=result.detection.risk_level,
                           alert_id=result.alert.id if result.alert else None,
                           model_prediction=result.detection.model_prediction)
            except Exception:
                db.rollback()
                logger.exception("Detection failed for imported network event %s", event.id)
        results.append(row)

    return {"ingested": len(results), "skipped": skipped, "skip_reasons": reasons, "simulated": simulated,
            "stats": analysis.stats, "warnings": warnings, "results": results}


def get_overview(db: Session, limit: int = 5000) -> dict:
    events = db.scalars(select(NetworkEvent).order_by(NetworkEvent.timestamp.desc(), NetworkEvent.id.desc()).limit(limit)).all()
    versions = Counter((e.tls_metadata or {}).get("version") or "unknown" for e in events if e.protocol == "TLS")
    latencies = sorted(e.latency for e in events if e.latency is not None)
    p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))] if latencies else None
    return {
        "events_considered": len(events),
        "by_protocol": dict(Counter(e.protocol for e in events)),
        "tls_versions": dict(versions),
        "self_signed_certificates": sum(1 for e in events if (e.tls_metadata or {}).get("cert_self_signed")),
        "top_destinations": [{"destination": d, "events": n} for d, n in Counter(e.destination for e in events).most_common(10)],
        "latency": {"samples": len(latencies), "mean_ms": round(statistics.fmean(latencies), 2) if latencies else None, "p95_ms": p95},
        "simulated_events": sum(1 for e in events if e.is_simulated),
    }
