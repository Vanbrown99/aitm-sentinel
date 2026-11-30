from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import analyst_or_admin, any_user
from app.db.session import get_db
from app.models import Alert, Detection, Investigation, User
from app.schemas.common import AlertStatus, Page, RiskLevel
from app.schemas.detection import (
    AlertOut, AlertUpdate, AnalyzeRequest, AnalyzeResponse, DetectionOut, InvestigationCreate,
    InvestigationOut, InvestigationUpdate, Overview, Statistics,
)
from app.services import dashboard_service, detection_service
from app.services.realtime import hub

dashboard_router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])
detection_router = APIRouter(prefix="/api/detection", tags=["Detection"])
alerts_router = APIRouter(prefix="/api/alerts", tags=["Alerts"])
investigations_router = APIRouter(prefix="/api/investigations", tags=["Investigations"])


@dashboard_router.get("/overview", response_model=Overview)
def overview(db: Session = Depends(get_db), _: User = Depends(any_user)):
    """Counts computed from the database. Nothing here is hard-coded."""
    return dashboard_service.get_overview(db)


@dashboard_router.get("/statistics", response_model=Statistics)
def statistics(days: int = Query(default=7, ge=1, le=90), db: Session = Depends(get_db), _: User = Depends(any_user)):
    return dashboard_service.get_statistics(db, days)


@detection_router.get("/results", response_model=Page[DetectionOut])
def list_detections(
    risk_level: RiskLevel | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(any_user),
):
    query = select(Detection)
    if risk_level:
        query = query.where(Detection.risk_level == risk_level)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(query.order_by(Detection.created_at.desc(), Detection.id.desc()).limit(limit).offset(offset)).all()
    return Page(items=items, total=total, limit=limit, offset=offset)


@detection_router.get("/config")
def detection_config(_: User = Depends(any_user)):
    """The active weights, thresholds and brand lists. Shown for transparency; they are NOT validated constants."""
    return detection_service.get_detection_config().to_dict()


@detection_router.post("/analyze", response_model=AnalyzeResponse)
def analyze(payload: AnalyzeRequest, db: Session = Depends(get_db), _: User = Depends(analyst_or_admin)):
    """(Re-)analyse a stored event, correlating matching browser and network events from the same time window."""
    try:
        result = detection_service.analyze_event(db, payload.event_type, payload.event_id)
    except detection_service.EventNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Event not found") from None
    return AnalyzeResponse(
        detection=DetectionOut.model_validate(result.detection),
        alert_id=result.alert.id if result.alert else None,
        alert_deduplicated=result.alert_deduplicated,
    )


@detection_router.get("/{detection_id}", response_model=DetectionOut)
def get_detection(detection_id: int, db: Session = Depends(get_db), _: User = Depends(any_user)):
    detection = db.get(Detection, detection_id)
    if detection is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Detection not found")
    return detection


@alerts_router.get("", response_model=Page[AlertOut])
def list_alerts(
    status_filter: AlertStatus | None = Query(default=None, alias="status"),
    severity: RiskLevel | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(any_user),
):
    query = select(Alert)
    if status_filter:
        query = query.where(Alert.status == status_filter)
    if severity:
        query = query.where(Alert.severity == severity)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(query.order_by(Alert.created_at.desc(), Alert.id.desc()).limit(limit).offset(offset)).all()
    return Page(items=items, total=total, limit=limit, offset=offset)


@alerts_router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: int, db: Session = Depends(get_db), _: User = Depends(any_user)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    return alert


@alerts_router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(alert_id: int, payload: AlertUpdate, db: Session = Depends(get_db), _: User = Depends(analyst_or_admin)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    alert.status = payload.status
    db.commit()
    db.refresh(alert)
    hub.publish("alert_updated", {"id": alert.id, "status": alert.status, "severity": alert.severity})
    return alert


@investigations_router.post("", response_model=InvestigationOut, status_code=status.HTTP_201_CREATED)
def create_investigation(
    payload: InvestigationCreate, db: Session = Depends(get_db), user: User = Depends(analyst_or_admin)
):
    if db.get(Alert, payload.alert_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    investigation = Investigation(alert_id=payload.alert_id, analyst_notes=payload.analyst_notes, created_by=user.id)
    db.add(investigation)
    db.commit()
    db.refresh(investigation)
    return investigation


@investigations_router.get("", response_model=Page[InvestigationOut])
def list_investigations(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(any_user),
):
    total = db.scalar(select(func.count()).select_from(Investigation)) or 0
    items = db.scalars(select(Investigation).order_by(Investigation.id.desc()).limit(limit).offset(offset)).all()
    return Page(items=items, total=total, limit=limit, offset=offset)


@investigations_router.patch("/{investigation_id}", response_model=InvestigationOut)
def update_investigation(
    investigation_id: int,
    payload: InvestigationUpdate,
    db: Session = Depends(get_db),
    _: User = Depends(analyst_or_admin),
):
    investigation = db.get(Investigation, investigation_id)
    if investigation is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Investigation not found")
    if payload.analyst_notes is not None:
        investigation.analyst_notes = payload.analyst_notes
    if payload.investigation_status is not None:
        investigation.investigation_status = payload.investigation_status
    db.commit()
    db.refresh(investigation)
    return investigation
