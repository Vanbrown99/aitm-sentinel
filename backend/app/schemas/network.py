from pydantic import BaseModel


class PcapEventResult(BaseModel):
    event_id: int
    protocol: str
    source: str
    destination: str
    latency_ms: float | None
    latency_source: str | None
    risk_score: int | None
    risk_level: str | None
    alert_id: int | None
    model_prediction: float | None


class PcapIngestResponse(BaseModel):
    ingested: int
    skipped: int
    skip_reasons: list[str]
    simulated: bool
    stats: dict
    warnings: list[str]
    results: list[PcapEventResult]


class LatencySummary(BaseModel):
    samples: int
    mean_ms: float | None
    p95_ms: float | None


class NetworkOverview(BaseModel):
    events_considered: int
    by_protocol: dict[str, int]
    tls_versions: dict[str, int]
    self_signed_certificates: int
    top_destinations: list[dict]
    latency: LatencySummary
    simulated_events: int
