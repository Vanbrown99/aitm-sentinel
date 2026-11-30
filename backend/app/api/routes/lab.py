from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.deps import analyst_or_admin, any_user
from app.core.config import get_settings
from app.core.limiter import limiter
from app.db.session import get_db
from app.lab import scenarios
from app.models import User
from app.schemas.platform import LabRunRequest, LabRunResponse, LabScenarioOut
from app.services import lab_service

router = APIRouter(prefix="/api/lab", tags=["Simulation laboratory"])


def _require_lab() -> None:
    if not get_settings().lab_enabled:
        raise HTTPException(403, "The simulation laboratory is disabled on this server")


@router.get("/scenarios", response_model=list[LabScenarioOut])
def list_scenarios(_: User = Depends(any_user)):
    """Available controlled scenarios (synthetic telemetry; no real service is ever contacted)."""
    _require_lab()
    return lab_service.list_scenarios()


@router.post("/run", response_model=LabRunResponse)
@limiter.limit("30/hour")
def run(request: Request, payload: LabRunRequest, db: Session = Depends(get_db), user: User = Depends(analyst_or_admin)):
    """Feed a scenario's SIMULATED events through the normal detection pipeline. Everything it creates is flagged simulated."""
    _require_lab()
    if payload.scenario_id not in scenarios.BY_ID:
        raise HTTPException(404, "Unknown scenario")
    return lab_service.run_scenario(db, payload.scenario_id, user.id)
