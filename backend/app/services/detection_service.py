"""Glue between the database and the pure detection engine.

Responsibilities: build observations from stored events, correlate matching browser and network events,
run the engine, persist the Detection, and create (or reuse) an Alert.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.detection import engine
from app.detection.config import DetectionConfig
from app.detection.domain_analysis import is_ip
from app.detection.types import (
    LEVEL_ORDER, BrowserObservation, DetectionReport, NetworkObservation, RedirectHop,
)
from app.ml.predictor import get_predictor
from app.services.realtime import hub
from app.models import Alert, BrowserEvent, Detection, Domain, NetworkEvent

logger = logging.getLogger(__name__)


class EventNotFoundError(Exception):
    pass


@lru_cache
def get_detection_config() -> DetectionConfig:
    path = get_settings().detection_config_path
    if not path:
        return DetectionConfig()
    return DetectionConfig.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


@dataclass
class AnalysisResult:
    detection: Detection
    alert: Alert | None
    alert_deduplicated: bool
    report: DetectionReport


def _browser_obs(event: BrowserEvent) -> BrowserObservation:
    hops = (event.redirect_metadata or {}).get("hops", [])
    return BrowserObservation(
        id=event.id,
        page_origin=event.page_origin,
        hops=tuple(RedirectHop(h["origin"], h.get("status_code"), h.get("kind", "unknown")) for h in hops),
        timestamp=event.timestamp,
        user_reported=event.user_reported,
    )


def _network_obs(event: NetworkEvent) -> NetworkObservation:
    return NetworkObservation(
        id=event.id, source=event.source, destination=event.destination, protocol=event.protocol,
        timestamp=event.timestamp, tls=event.tls_metadata, dns=event.dns_metadata, latency=event.latency,
    )


def _network_hosts(event: NetworkEvent) -> set[str]:
    hosts = {event.destination}
    hosts.add((event.tls_metadata or {}).get("sni") or "")
    hosts.add((event.dns_metadata or {}).get("query") or "")
    return {h for h in hosts if h and not is_ip(h)}


def _baseline_latency(db: Session, destination: str, simulated: bool, exclude_id: int | None,
                      before: datetime, config: DetectionConfig) -> float | None:
    """Mean latency of EARLIER events to the same destination, or None if there are too few samples."""
    query = (
        select(NetworkEvent.latency)
        .where(NetworkEvent.destination == destination, NetworkEvent.is_simulated.is_(simulated),
               NetworkEvent.latency.is_not(None), NetworkEvent.timestamp < before)
        .order_by(NetworkEvent.timestamp.desc())
        .limit(50)
    )
    if exclude_id is not None:
        query = query.where(NetworkEvent.id != exclude_id)
    samples = list(db.scalars(query))
    return sum(samples) / len(samples) if len(samples) >= config.baseline_min_samples else None


def _correlated_networks(db: Session, hostname: str, simulated: bool, around: datetime,
                         config: DetectionConfig) -> list[NetworkEvent]:
    window = timedelta(minutes=config.correlation_window_minutes)
    candidates = db.scalars(
        select(NetworkEvent)
        .where(NetworkEvent.is_simulated.is_(simulated), NetworkEvent.timestamp.between(around - window, around + window))
        .order_by(NetworkEvent.timestamp.desc())
        .limit(300)
    )
    return [e for e in candidates if hostname in _network_hosts(e)][:5]


def _correlated_browsers(db: Session, hostnames: set[str], simulated: bool, around: datetime,
                         config: DetectionConfig) -> list[BrowserEvent]:
    if not hostnames:
        return []
    window = timedelta(minutes=config.correlation_window_minutes)
    return list(db.scalars(
        select(BrowserEvent)
        .join(Domain, BrowserEvent.domain_id == Domain.id)
        .where(Domain.domain_name.in_(hostnames), BrowserEvent.is_simulated.is_(simulated),
               BrowserEvent.timestamp.between(around - window, around + window))
        .order_by(BrowserEvent.timestamp.desc())
        .limit(5)
    ))


def _primary_host(browsers: list[BrowserEvent], networks: list[NetworkEvent], primary_is_browser: bool) -> str:
    if primary_is_browser:
        return urlsplit(browsers[0].page_origin).hostname or browsers[0].page_origin
    return networks[0].destination


def _upsert_alert(db: Session, detection: Detection, report: DetectionReport, host: str,
                  simulated: bool, config: DetectionConfig) -> tuple[Alert | None, bool]:
    if LEVEL_ORDER[report.risk_level] < LEVEL_ORDER[config.alert_min_level]:
        return None, False

    prefix = "[SIMULATED] " if simulated else ""
    title = f"{prefix}{report.risk_level.capitalize()} AiTM suspicion on {host}"
    since = utcnow() - timedelta(minutes=config.alert_dedupe_minutes)
    existing = db.scalar(
        select(Alert).where(Alert.title == title, Alert.status == "open", Alert.created_at >= since)
        .order_by(Alert.id.desc())
    )
    if existing is not None:
        return existing, True

    description = report.summary + " " + " ".join(r for e in report.evidence if e.points for r in e.reasons[:1])
    alert = Alert(detection_id=detection.id, title=title, description=description.strip(), severity=report.risk_level)
    db.add(alert)
    return alert, False


@dataclass
class Evidence:
    event: BrowserEvent | NetworkEvent
    event_type: str
    browser_events: list[BrowserEvent]
    network_events: list[NetworkEvent]
    simulated: bool
    baseline: float | None
    report: DetectionReport


def gather_evidence(db: Session, event_type: str, event_id: int, config: DetectionConfig) -> Evidence:
    """Load the event, correlate matching events, and run the rule engine."""
    if event_type == "browser":
        event = db.get(BrowserEvent, event_id)
        if event is None:
            raise EventNotFoundError
        host = urlsplit(event.page_origin).hostname or ""
        network_events = _correlated_networks(db, host, event.is_simulated, event.timestamp, config)
        browser_events = [event]
        baseline_target = network_events[0] if network_events else None
    elif event_type == "network":
        event = db.get(NetworkEvent, event_id)
        if event is None:
            raise EventNotFoundError
        network_events = [event]
        browser_events = _correlated_browsers(db, _network_hosts(event), event.is_simulated, event.timestamp, config)
        baseline_target = event
    else:
        raise ValueError("event_type must be 'browser' or 'network'")

    baseline = None
    if baseline_target is not None:
        baseline = _baseline_latency(db, baseline_target.destination, event.is_simulated, baseline_target.id,
                                     event.timestamp, config)
    report = engine.analyze(
        [_browser_obs(e) for e in browser_events], [_network_obs(e) for e in network_events], config, baseline
    )
    return Evidence(event, event_type, browser_events, network_events, event.is_simulated, baseline, report)


def ml_scores(evidence: Evidence) -> dict | None:
    """ML view of the same evidence, or None when no model is active. Never raises: ML is advisory."""
    try:
        predictor = get_predictor()
        if predictor is None:
            return None
        return predictor.predict(evidence.report.features, bool(evidence.browser_events),
                                 bool(evidence.network_events), evidence.report.risk_score)
    except Exception:
        logger.exception("ML prediction failed; continuing with rule-based result only")
        return None


def analyze_event(db: Session, event_type: str, event_id: int, config: DetectionConfig | None = None) -> AnalysisResult:
    config = config or get_detection_config()
    evidence = gather_evidence(db, event_type, event_id, config)
    event, report, simulated = evidence.event, evidence.report, evidence.simulated
    browser_events, network_events = evidence.browser_events, evidence.network_events

    explanation = report.to_explanation()
    explanation["correlated_events"] = {
        "browser": [e.id for e in browser_events], "network": [e.id for e in network_events],
    }
    explanation["baseline_latency_ms"] = evidence.baseline
    explanation["is_simulated"] = simulated
    ml = ml_scores(evidence)
    explanation["ml"] = ml if ml else {"status": "no_active_model"}

    detection = Detection(
        browser_event_id=event.id if event_type == "browser" else None,
        network_event_id=event.id if event_type == "network" else None,
        risk_score=report.risk_score,
        risk_level=report.risk_level,
        model_prediction=ml["rf_probability"] if ml else None,  # separate from risk_score on purpose
        confidence=report.confidence,
        explanation=explanation,
    )
    db.add(detection)
    db.flush()
    if event_type == "network":
        event.event_status = "analyzed"

    alert, deduplicated = _upsert_alert(
        db, detection, report, _primary_host(browser_events, network_events, event_type == "browser"), simulated, config
    )
    db.commit()
    db.refresh(detection)
    if alert is not None:
        db.refresh(alert)
    logger.info("Detection %s created: level=%s score=%s", detection.id, report.risk_level, report.risk_score)
    hub.publish("detection", {
        "id": detection.id, "event_type": event_type, "event_id": event.id, "subject": detection.subject,
        "is_simulated": simulated, "risk_score": detection.risk_score, "risk_level": detection.risk_level,
        "model_prediction": detection.model_prediction, "alert_id": alert.id if alert else None,
        "alert_new": bool(alert) and not deduplicated,
    })
    return AnalysisResult(detection, alert, deduplicated, report)
