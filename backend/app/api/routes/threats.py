from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import analyst_or_admin, any_user
from app.db.session import get_db
from app.models import Domain, User
from app.schemas.common import Page
from app.schemas.platform import DomainOut, Relationships, Reputation, ReputationUpdate
from app.services import threat_service

router = APIRouter(prefix="/api/threats", tags=["Threat intelligence"])


@router.get("", response_model=Page[DomainOut])
def list_threats(
    reputation: Reputation | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(any_user),
):
    """Domains seen in browser telemetry, with event counts and the worst rule-based risk recorded for each."""
    items, total = threat_service.list_domains(db, reputation, limit, offset)
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.get("/relationships", response_model=Relationships)
def relationships(
    simulated: bool | None = Query(default=None, description="true = lab data only, false = real data only"),
    event_limit: int = Query(default=1000, ge=10, le=5000),
    db: Session = Depends(get_db),
    _: User = Depends(any_user),
):
    """Graph of domains, IPs, certificates and redirects built only from stored evidence."""
    return threat_service.build_relationships(db, simulated, event_limit)


@router.patch("/{domain_id}", response_model=DomainOut)
def set_reputation(domain_id: int, payload: ReputationUpdate, db: Session = Depends(get_db), _: User = Depends(analyst_or_admin)):
    """Analyst triage label. It does not change detection scoring."""
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise HTTPException(404, "Domain not found")
    domain.reputation_status = payload.reputation_status
    db.commit()
    return threat_service.domain_row(db, domain)
