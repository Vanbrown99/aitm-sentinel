from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.common import RiskLevel, StrictModel


class TrainRequest(StrictModel):
    seed: int = Field(default=42, ge=0, le=2**31 - 1)
    samples_per_family: int = Field(default=300, ge=50, le=1000, description="Synthetic samples generated per scenario family")


class ActivateRequest(StrictModel):
    version: str = Field(pattern=r"^v\d{8}T\d{6}Z-s\d{1,10}$")


class PredictRequest(StrictModel):
    event_type: Literal["browser", "network"]
    event_id: int = Field(ge=1)


class ModelVersion(BaseModel):
    version: str
    created_at: str | None
    seed: int | None
    samples_per_family: int | None
    active: bool
    is_synthetic: bool


class MlStatus(BaseModel):
    active_version: str | None
    versions: list[ModelVersion]
    feature_count: int
    training_data: str = "synthetic"
    warning: str


class TrainResponse(BaseModel):
    version: str
    activated: bool
    disclaimer: str
    metrics_test_unseen: dict
    metrics_test_seen: dict


class PredictResponse(BaseModel):
    event_type: str
    event_id: int
    rule_score: int
    rule_level: RiskLevel
    ml: dict | None
    correlated_events: dict
