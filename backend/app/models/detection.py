from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UTCDateTime, utcnow
from app.models.constants import ALERT_STATUSES, INVESTIGATION_STATUSES, RISK_LEVELS, in_list
from app.models.events import BrowserEvent, NetworkEvent


class Detection(Base):
    """Result of analysing ONE event. Exactly one of browser_event_id / network_event_id is set.

    risk_score is the rule-based score (0-100). model_prediction is a separate
    ML probability (0-1) and is never mixed into risk_score.
    """

    __tablename__ = "detections"
    __table_args__ = (
        CheckConstraint(
            "(browser_event_id IS NOT NULL AND network_event_id IS NULL) OR "
            "(browser_event_id IS NULL AND network_event_id IS NOT NULL)",
            name="exactly_one_event",
        ),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_score_range"),
        CheckConstraint(in_list("risk_level", RISK_LEVELS), name="risk_level_valid"),
        CheckConstraint("model_prediction IS NULL OR model_prediction BETWEEN 0 AND 1", name="prediction_range"),
        CheckConstraint("confidence IS NULL OR confidence BETWEEN 0 AND 1", name="confidence_range"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    browser_event_id: Mapped[int | None] = mapped_column(
        ForeignKey("browser_events.id", ondelete="CASCADE"), nullable=True, index=True
    )
    network_event_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_events.id", ondelete="CASCADE"), nullable=True, index=True
    )
    risk_score: Mapped[int] = mapped_column(Integer)
    risk_level: Mapped[str] = mapped_column(String(16), index=True)
    model_prediction: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    explanation: Mapped[dict | list | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)

    browser_event: Mapped[BrowserEvent | None] = relationship()
    network_event: Mapped[NetworkEvent | None] = relationship()
    alerts: Mapped[list["Alert"]] = relationship(back_populates="detection", cascade="all, delete-orphan")

    @property
    def event_type(self) -> str:
        return "browser" if self.browser_event_id is not None else "network"

    @property
    def event_id(self) -> int:
        return self.browser_event_id if self.browser_event_id is not None else self.network_event_id

    @property
    def subject(self) -> str:
        """Origin (browser events) or destination (network events) this detection is about."""
        if self.browser_event is not None:
            return self.browser_event.page_origin
        return self.network_event.destination if self.network_event is not None else ""

    @property
    def is_simulated(self) -> bool:
        event = self.browser_event if self.browser_event is not None else self.network_event
        return bool(event.is_simulated) if event is not None else False


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(in_list("severity", RISK_LEVELS), name="severity_valid"),
        CheckConstraint(in_list("status", ALERT_STATUSES), name="status_valid"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    detection_id: Mapped[int] = mapped_column(ForeignKey("detections.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    detection: Mapped[Detection] = relationship(back_populates="alerts")
    investigations: Mapped[list["Investigation"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )

    @property
    def subject(self) -> str:
        return self.detection.subject

    @property
    def is_simulated(self) -> bool:
        return self.detection.is_simulated


class Investigation(Base):
    __tablename__ = "investigations"
    __table_args__ = (CheckConstraint(in_list("investigation_status", INVESTIGATION_STATUSES), name="status_valid"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    analyst_notes: Mapped[str] = mapped_column(Text, default="")
    investigation_status: Mapped[str] = mapped_column(String(16), default="open")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    alert: Mapped[Alert] = relationship(back_populates="investigations")
