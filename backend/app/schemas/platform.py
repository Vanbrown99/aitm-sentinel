from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import RiskLevel, StrictModel

Reputation = Literal["unknown", "trusted", "suspicious", "malicious"]


class DomainOut(BaseModel):
    id: int
    domain_name: str
    first_seen: datetime
    last_seen: datetime
    reputation_status: Reputation
    browser_events: int
    max_risk_score: int | None
    max_risk_level: RiskLevel | None


class ReputationUpdate(StrictModel):
    reputation_status: Reputation


class GraphNode(BaseModel):
    id: str
    type: Literal["domain", "ip", "certificate"]
    label: str
    simulated: bool
    events: int
    risk_level: RiskLevel | None
    risk_score: int | None


class GraphEdge(BaseModel):
    source: str
    target: str
    kind: Literal["redirects_to", "resolves_to", "cname", "presents_cert", "cert_covers"]
    weight: int
    simulated: bool


class SharedInfrastructure(BaseModel):
    node: str
    type: str
    label: str
    domains: list[str]


class Relationships(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    shared_infrastructure: list[SharedInfrastructure]
    truncated: bool
    evidence: dict[str, int]
    note: str


class LabScenarioOut(BaseModel):
    id: str
    title: str
    description: str
    category: Literal["benign", "attack-like"]
    events: int


class LabRunRequest(StrictModel):
    scenario_id: str = Field(max_length=64)


class LabRunResponse(BaseModel):
    scenario_id: str
    title: str
    category: str
    simulated: bool
    final: dict | None
    results: list[dict]
    note: str


class ReportRequest(StrictModel):
    report_type: Literal["summary_pdf", "detections_csv", "evidence_json"]
    days: int = Field(default=7, ge=1, le=90)
    include_simulated: bool = True


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    report_type: str
    generated_at: datetime
    generated_by: int | None
