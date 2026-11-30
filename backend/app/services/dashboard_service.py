from datetime import date, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import Alert, BrowserEvent, Detection, Domain, NetworkEvent
from app.models.constants import RISK_LEVELS
from app.schemas.detection import DailyCount, Overview, Statistics, TopDomain


def get_overview(db: Session) -> Overview:
    browser = db.scalar(select(func.count()).select_from(BrowserEvent)) or 0
    network = db.scalar(select(func.count()).select_from(NetworkEvent)) or 0
    simulated = (
        db.scalar(select(func.count()).select_from(BrowserEvent).where(BrowserEvent.is_simulated.is_(True))) or 0
    ) + (db.scalar(select(func.count()).select_from(NetworkEvent).where(NetworkEvent.is_simulated.is_(True))) or 0)

    by_severity = dict.fromkeys(RISK_LEVELS, 0)
    for severity, count in db.execute(
        select(Alert.severity, func.count()).where(Alert.status == "open").group_by(Alert.severity)
    ):
        by_severity[severity] = count

    by_level = dict.fromkeys(RISK_LEVELS, 0)
    for level, count in db.execute(select(Detection.risk_level, func.count()).group_by(Detection.risk_level)):
        by_level[level] = count

    last_times = [
        t for t in (db.scalar(select(func.max(BrowserEvent.timestamp))), db.scalar(select(func.max(NetworkEvent.timestamp)))) if t
    ]
    return Overview(
        browser_events=browser,
        network_events=network,
        simulated_events=simulated,
        detections=db.scalar(select(func.count()).select_from(Detection)) or 0,
        open_alerts=sum(by_severity.values()),
        alerts_by_severity=by_severity,
        detections_by_risk_level=by_level,
        last_event_at=max(last_times) if last_times else None,
    )


def get_statistics(db: Session, days: int) -> Statistics:
    today = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=days - 1)
    counts = {(start + timedelta(days=i)).date(): [0, 0] for i in range(days)}

    for index, model in enumerate((BrowserEvent, NetworkEvent)):
        day = func.date(model.timestamp)
        for value, count in db.execute(select(day, func.count()).where(model.timestamp >= start).group_by(day)):
            key = value if isinstance(value, date) else date.fromisoformat(str(value))
            if key in counts:
                counts[key][index] = count

    top = db.execute(
        select(Domain.domain_name, func.count(BrowserEvent.id).label("n"))
        .join(BrowserEvent, BrowserEvent.domain_id == Domain.id)
        .group_by(Domain.domain_name)
        .order_by(func.count(BrowserEvent.id).desc(), Domain.domain_name)
        .limit(5)
    )
    return Statistics(
        events_per_day=[DailyCount(day=d, browser_events=c[0], network_events=c[1]) for d, c in counts.items()],
        top_domains=[TopDomain(domain_name=name, events=n) for name, n in top],
    )
