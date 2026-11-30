from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import AlertStatus, InvestigationStatus, RiskLevel, StrictModel
from app.schemas.events import BrowserEventOut, NetworkEventOut


class DetectionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    event_id: int
    subject: str
    is_simulated: bool
    risk_score: int
    risk_level: RiskLevel
    model_prediction: float | None
    confidence: float | None
    explanation: Any
    created_at: datetime


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    detection_id: int
    subject: str
    is_simulated: bool
    title: str
    description: str
    severity: RiskLevel
    status: AlertStatus
    created_at: datetime
    updated_at: datetime


class AlertUpdate(StrictModel):
    status: AlertStatus


class AnalyzeRequest(StrictModel):
    event_type: Literal["browser", "network"]
    event_id: int = Field(ge=1)


class AnalyzeResponse(BaseModel):
    detection: DetectionOut
    alert_id: int | None = None
    alert_deduplicated: bool = False


DetectionStatus = Literal["completed", "failed", "skipped"]


class BrowserIngestResponse(BrowserEventOut):
    detection_status: DetectionStatus = "skipped"
    detection: DetectionOut | None = None
    alert_id: int | None = None


class NetworkIngestResponse(NetworkEventOut):
    detection_status: DetectionStatus = "skipped"
    detection: DetectionOut | None = None
    alert_id: int | None = None


class InvestigationCreate(StrictModel):
    alert_id: int
    analyst_notes: str = Field(default="", max_length=5000)


class InvestigationUpdate(StrictModel):
    analyst_notes: str | None = Field(default=None, max_length=5000)
    investigation_status: InvestigationStatus | None = None


class InvestigationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    analyst_notes: str
    investigation_status: InvestigationStatus
    created_at: datetime


class Overview(BaseModel):
    browser_events: int
    network_events: int
    simulated_events: int
    detections: int
    open_alerts: int
    alerts_by_severity: dict[str, int]
    detections_by_risk_level: dict[str, int]
    last_event_at: datetime | None


class DailyCount(BaseModel):
    day: date
    browser_events: int
    network_events: int


class TopDomain(BaseModel):
    domain_name: str
    events: int


class Statistics(BaseModel):
    events_per_day: list[DailyCount]
    top_domains: list[TopDomain]
