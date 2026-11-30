import logging
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import analyst_or_admin, any_user
from app.db.session import get_db
from app.models import BrowserEvent, NetworkEvent, User
from app.schemas.common import Page
from app.schemas.detection import BrowserIngestResponse, DetectionOut, NetworkIngestResponse
from app.schemas.events import (
    BrowserEventIn, BrowserEventOut, EventSummary, NetworkEventIn, NetworkEventOut,
)
from app.services import detection_service, event_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/events", tags=["Monitoring"])


def _run_detection(db: Session, event_type: str, event_id: int) -> dict:
    """Detection must never cost us the event: on failure the event stays stored and the failure is reported."""
    try:
        result = detection_service.analyze_event(db, event_type, event_id)
    except Exception:
        db.rollback()
        logger.exception("Detection failed for %s event %s", event_type, event_id)
        return {"detection_status": "failed"}
    return {
        "detection_status": "completed",
        "detection": DetectionOut.model_validate(result.detection),
        "alert_id": result.alert.id if result.alert else None,
    }


@router.post("/browser", response_model=BrowserIngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_browser(
    payload: BrowserEventIn,
    analyze: bool = Query(default=True, description="Run the detection engine immediately"),
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    """Receive safe browser telemetry (origins and redirect hops only) and return the verdict."""
    event = event_service.ingest_browser_event(db, payload, reporter_id=user.id)
    base = BrowserEventOut.model_validate(event).model_dump()
    return BrowserIngestResponse(**base, **(_run_detection(db, "browser", event.id) if analyze else {}))


@router.post("/network", response_model=NetworkIngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_network(
    payload: NetworkEventIn,
    analyze: bool = Query(default=True, description="Run the detection engine immediately"),
    db: Session = Depends(get_db),
    _: User = Depends(analyst_or_admin),
):
    """Receive network connection metadata (from PCAP analysis, an authorised sensor or the lab) and return the verdict."""
    event = event_service.ingest_network_event(db, payload)
    base = NetworkEventOut.model_validate(event).model_dump()
    return NetworkIngestResponse(**base, **(_run_detection(db, "network", event.id) if analyze else {}))


@router.get("", response_model=Page[EventSummary])
def list_events(
    event_type: Literal["all", "browser", "network"] = "all",
    simulated: bool | None = Query(default=None, description="Filter by simulated (true) or real (false) data"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(any_user),
):
    summaries: list[EventSummary] = []
    total = 0
    window = limit + offset  # each table is read up to this depth, then merged by time

    if event_type in ("all", "browser"):
        query = select(BrowserEvent)
        if simulated is not None:
            query = query.where(BrowserEvent.is_simulated.is_(simulated))
        total += db.scalar(select(func.count()).select_from(query.subquery())) or 0
        for e in db.scalars(query.order_by(BrowserEvent.timestamp.desc(), BrowserEvent.id.desc()).limit(window)):
            summaries.append(EventSummary(id=e.id, event_type="browser", timestamp=e.timestamp,
                                          summary=e.page_origin, is_simulated=e.is_simulated,
                                          user_reported=e.user_reported))
    if event_type in ("all", "network"):
        query = select(NetworkEvent)
        if simulated is not None:
            query = query.where(NetworkEvent.is_simulated.is_(simulated))
        total += db.scalar(select(func.count()).select_from(query.subquery())) or 0
        for e in db.scalars(query.order_by(NetworkEvent.timestamp.desc(), NetworkEvent.id.desc()).limit(window)):
            summaries.append(EventSummary(id=e.id, event_type="network", timestamp=e.timestamp,
                                          summary=f"{e.protocol} {e.source} -> {e.destination}",
                                          is_simulated=e.is_simulated))

    summaries.sort(key=lambda s: s.timestamp, reverse=True)
    return Page(items=summaries[offset:offset + limit], total=total, limit=limit, offset=offset)


@router.get("/browser/{event_id}", response_model=BrowserEventOut)
def get_browser_event(event_id: int, db: Session = Depends(get_db), _: User = Depends(any_user)):
    event = db.get(BrowserEvent, event_id)
    if event is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Event not found")
    return event


@router.get("/network/{event_id}", response_model=NetworkEventOut)
def get_network_event(event_id: int, db: Session = Depends(get_db), _: User = Depends(any_user)):
    event = db.get(NetworkEvent, event_id)
    if event is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Event not found")
    return event
