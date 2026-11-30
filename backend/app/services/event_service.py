from datetime import datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.validators import hostname_from_origin
from app.db.base import utcnow
from app.models import BrowserEvent, Domain, NetworkEvent
from app.schemas.events import BrowserEventIn, NetworkEventIn


def get_or_create_domain(db: Session, hostname: str, seen_at: datetime) -> Domain:
    domain = db.scalar(select(Domain).where(Domain.domain_name == hostname))
    if domain is None:
        try:
            with db.begin_nested():  # savepoint: a concurrent insert must not abort the whole request
                domain = Domain(domain_name=hostname, first_seen=seen_at, last_seen=seen_at)
                db.add(domain)
        except IntegrityError:
            domain = db.scalar(select(Domain).where(Domain.domain_name == hostname))
    if seen_at > domain.last_seen:
        domain.last_seen = seen_at
    return domain


def ingest_browser_event(db: Session, payload: BrowserEventIn, reporter_id: int | None) -> BrowserEvent:
    seen_at = payload.timestamp or utcnow()
    domain = get_or_create_domain(db, hostname_from_origin(payload.page_origin), seen_at)
    for hop in payload.redirect_chain:  # hop domains are recorded for later infrastructure correlation
        get_or_create_domain(db, hostname_from_origin(hop.origin), seen_at)

    event = BrowserEvent(
        domain_id=domain.id,
        page_origin=payload.page_origin,
        redirect_count=len(payload.redirect_chain),
        redirect_metadata={"hops": [hop.model_dump(mode="json") for hop in payload.redirect_chain]},
        timestamp=seen_at,
        user_reported=payload.user_reported,
        is_simulated=payload.is_simulated,
        reporter_id=reporter_id,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def ingest_network_event(db: Session, payload: NetworkEventIn) -> NetworkEvent:
    event = NetworkEvent(
        source=payload.source,
        destination=payload.destination,
        protocol=payload.protocol,
        timestamp=payload.timestamp or utcnow(),
        tls_metadata=payload.tls_metadata.model_dump(mode="json") if payload.tls_metadata else None,
        dns_metadata=payload.dns_metadata.model_dump(mode="json") if payload.dns_metadata else None,
        latency=payload.latency,
        is_simulated=payload.is_simulated,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event
