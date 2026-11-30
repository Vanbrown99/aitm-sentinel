from datetime import datetime

from sqlalchemy import JSON, Boolean, CheckConstraint, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UTCDateTime, utcnow
from app.models.constants import NETWORK_EVENT_STATUSES, PROTOCOLS, REPUTATION_STATUSES, in_list


class Domain(Base):
    __tablename__ = "domains"
    __table_args__ = (CheckConstraint(in_list("reputation_status", REPUTATION_STATUSES), name="reputation_valid"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_name: Mapped[str] = mapped_column(String(253), unique=True, index=True)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    reputation_status: Mapped[str] = mapped_column(String(16), default="unknown")

    browser_events: Mapped[list["BrowserEvent"]] = relationship(back_populates="domain")


class BrowserEvent(Base):
    __tablename__ = "browser_events"
    __table_args__ = (CheckConstraint("redirect_count >= 0", name="redirects_non_negative"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="RESTRICT"), index=True)
    page_origin: Mapped[str] = mapped_column(String(300))  # scheme://host[:port] only
    redirect_count: Mapped[int] = mapped_column(Integer, default=0)
    redirect_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    user_reported: Mapped[bool] = mapped_column(Boolean, default=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    reporter_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    domain: Mapped[Domain] = relationship(back_populates="browser_events")


class NetworkEvent(Base):
    __tablename__ = "network_events"
    __table_args__ = (
        CheckConstraint(in_list("protocol", PROTOCOLS), name="protocol_valid"),
        CheckConstraint(in_list("event_status", NETWORK_EVENT_STATUSES), name="status_valid"),
        CheckConstraint("latency IS NULL OR latency >= 0", name="latency_non_negative"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(255))
    destination: Mapped[str] = mapped_column(String(255), index=True)
    protocol: Mapped[str] = mapped_column(String(8))
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    tls_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    dns_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    latency: Mapped[float | None] = mapped_column(Float, nullable=True)  # milliseconds
    event_status: Mapped[str] = mapped_column(String(16), default="observed")
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
