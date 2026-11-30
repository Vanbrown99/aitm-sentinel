"""Plain data containers used by the detection engine. No web or database code lives in this package."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

LEVEL_ORDER = {"low": 0, "moderate": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class RedirectHop:
    origin: str
    status_code: int | None = None
    kind: str = "unknown"


@dataclass(frozen=True)
class BrowserObservation:
    id: int
    page_origin: str
    hops: tuple[RedirectHop, ...]
    timestamp: datetime
    user_reported: bool = False


@dataclass(frozen=True)
class NetworkObservation:
    id: int
    source: str
    destination: str
    protocol: str
    timestamp: datetime
    tls: dict[str, Any] | None = None
    dns: dict[str, Any] | None = None
    latency: float | None = None


@dataclass
class IndicatorResult:
    name: str
    applicable: bool
    strength: float = 0.0  # 0.0 (nothing suspicious) .. 1.0 (strongest possible evidence)
    reasons: list[str] = field(default_factory=list)
    features: dict[str, float] = field(default_factory=dict)


@dataclass
class Evidence:
    indicator: str
    points: int
    max_points: int
    strength: float
    applicable: bool
    reasons: list[str]


@dataclass
class DetectionReport:
    risk_score: int
    risk_level: str
    confidence: float
    coverage: float
    evidence: list[Evidence]
    summary: str
    recommended_actions: list[str]
    notes: list[str]
    features: dict[str, float]
    floor_applied: bool = False

    def to_explanation(self) -> dict[str, Any]:
        return {
            "engine": "rules-1.0",
            "score_type": "rule_based_suspicion_score",
            "summary": self.summary,
            "raw_points": sum(e.points for e in self.evidence),
            "floor_applied": self.floor_applied,
            "coverage": self.coverage,
            "indicators": [
                {
                    "indicator": e.indicator,
                    "points": e.points,
                    "max_points": e.max_points,
                    "strength": round(e.strength, 2),
                    "applicable": e.applicable,
                    "reasons": e.reasons,
                }
                for e in self.evidence
            ],
            "recommended_actions": self.recommended_actions,
            "notes": self.notes,
            "features": self.features,
        }
