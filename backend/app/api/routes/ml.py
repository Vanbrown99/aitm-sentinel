from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import admin_only, analyst_or_admin, any_user
from app.core.limiter import limiter
from app.db.session import get_db
from app.ml import registry
from app.models import User
from app.schemas.ml import (
    ActivateRequest, MlStatus, PredictRequest, PredictResponse, TrainRequest, TrainResponse,
)
from app.services import detection_service, ml_service

router = APIRouter(prefix="/api/ml", tags=["Machine learning"])


@router.get("/status", response_model=MlStatus)
def ml_status(_: User = Depends(any_user)):
    """Active model version and all stored versions."""
    return ml_service.status()


@router.post("/train", response_model=TrainResponse)
@limiter.limit("5/hour")
def train(request: Request, payload: TrainRequest, db: Session = Depends(get_db), _: User = Depends(admin_only)):
    """Generate the synthetic dataset, train Random Forest and Isolation Forest, evaluate, store and activate.

    Takes tens of seconds. Only one training run can be active at a time.
    """
    try:
        report = ml_service.train(db, payload.seed, payload.samples_per_family)
    except ml_service.TrainingBusyError:
        raise HTTPException(status.HTTP_409_CONFLICT, "A training run is already in progress") from None
    return TrainResponse(
        version=report["version"], activated=True, disclaimer=report["disclaimer"],
        metrics_test_seen=report["metrics"]["test_seen"], metrics_test_unseen=report["metrics"]["test_unseen"],
    )


@router.post("/activate", response_model=MlStatus)
def activate(payload: ActivateRequest, _: User = Depends(admin_only)):
    """Switch the active model version (roll back to an earlier one)."""
    try:
        ml_service.activate(payload.version)
    except registry.ModelError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Model version not found") from None
    return ml_service.status()


@router.post("/predict", response_model=PredictResponse)
def predict(payload: PredictRequest, db: Session = Depends(get_db), _: User = Depends(analyst_or_admin)):
    """ML view of a stored event (with correlated evidence). Does not create detections or alerts."""
    try:
        evidence = detection_service.gather_evidence(
            db, payload.event_type, payload.event_id, detection_service.get_detection_config()
        )
    except detection_service.EventNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Event not found") from None
    return PredictResponse(
        event_type=payload.event_type, event_id=payload.event_id,
        rule_score=evidence.report.risk_score, rule_level=evidence.report.risk_level,
        ml=detection_service.ml_scores(evidence),
        correlated_events={"browser": [e.id for e in evidence.browser_events],
                           "network": [e.id for e in evidence.network_events]},
    )


@router.get("/evaluation")
def evaluation(
    version: str | None = Query(default=None, pattern=r"^v\d{8}T\d{6}Z-s\d{1,10}$"),
    _: User = Depends(any_user),
):
    """Stored evaluation report (metrics per split and per scenario family, timings). Synthetic data only."""
    try:
        return ml_service.evaluation(version)
    except registry.ModelError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
