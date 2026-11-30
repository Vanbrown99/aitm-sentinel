from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.validators import normalize_host, normalize_origin, validate_timestamp
from app.schemas.common import StrictModel

Protocol = Literal["TCP", "UDP", "TLS", "DNS", "HTTP", "HTTPS", "QUIC", "ICMP"]
EventStatus = Literal["observed", "analyzed", "ignored"]
_HEX32 = r"^[0-9a-fA-F]{32}$"
_HEX64 = r"^[0-9a-fA-F]{64}$"


class RedirectHop(StrictModel):
    origin: str = Field(max_length=2048)
    status_code: int | None = Field(default=None, ge=100, le=599)
    kind: Literal["http", "meta", "javascript", "unknown"] = "unknown"

    @field_validator("origin")
    @classmethod
    def _origin(cls, v: str) -> str:
        return normalize_origin(v)


class BrowserEventIn(StrictModel):
    """Telemetry sent by the browser extension. Only origins are accepted - never paths, cookies, tokens or form data."""

    page_origin: str = Field(max_length=2048)
    redirect_chain: list[RedirectHop] = Field(default_factory=list, max_length=20)
    user_reported: bool = False
    is_simulated: bool = False
    timestamp: datetime | None = None

    @field_validator("page_origin")
    @classmethod
    def _origin(cls, v: str) -> str:
        return normalize_origin(v)

    @field_validator("timestamp")
    @classmethod
    def _timestamp(cls, v):
        return validate_timestamp(v)


class TlsMetadata(StrictModel):
    version: str | None = Field(default=None, max_length=16)
    cipher_suite: str | None = Field(default=None, max_length=128)
    sni: str | None = Field(default=None, max_length=253)
    ja3: str | None = Field(default=None, pattern=_HEX32)
    ja3s: str | None = Field(default=None, pattern=_HEX32)
    cert_issuer: str | None = Field(default=None, max_length=256)
    cert_subject: str | None = Field(default=None, max_length=256)
    cert_not_before: datetime | None = None
    cert_not_after: datetime | None = None
    cert_sha256: str | None = Field(default=None, pattern=_HEX64)
    cert_san: list[str] = Field(default_factory=list, max_length=50)
    cert_self_signed: bool | None = None

    @field_validator("sni")
    @classmethod
    def _sni(cls, v):
        return normalize_host(v) if v else v

    @field_validator("cert_san")
    @classmethod
    def _san(cls, v: list[str]) -> list[str]:
        if any(len(item) > 253 for item in v):
            raise ValueError("SAN entry too long")
        return v


class DnsMetadata(StrictModel):
    query: str = Field(max_length=253)
    query_type: str = Field(default="A", pattern=r"^[A-Z0-9]{1,10}$")
    answers: list[str] = Field(default_factory=list, max_length=50)
    ttl: int | None = Field(default=None, ge=0, le=2**31 - 1)
    response_code: str | None = Field(default=None, max_length=16)

    @field_validator("query")
    @classmethod
    def _query(cls, v: str) -> str:
        return normalize_host(v)

    @field_validator("answers")
    @classmethod
    def _answers(cls, v: list[str]) -> list[str]:
        if any(len(item) > 255 for item in v):
            raise ValueError("answer too long")
        return v


class NetworkEventIn(StrictModel):
    """Connection METADATA only (no payloads). Comes from offline PCAP analysis, authorised sensors or the lab."""

    source: str = Field(max_length=255)
    destination: str = Field(max_length=255)
    protocol: Protocol
    timestamp: datetime | None = None
    tls_metadata: TlsMetadata | None = None
    dns_metadata: DnsMetadata | None = None
    latency: float | None = Field(default=None, ge=0, le=600_000, description="milliseconds")
    is_simulated: bool = False

    @field_validator("source", "destination")
    @classmethod
    def _host(cls, v: str) -> str:
        return normalize_host(v)

    @field_validator("timestamp")
    @classmethod
    def _timestamp(cls, v):
        return validate_timestamp(v)


class BrowserEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    domain_id: int
    page_origin: str
    redirect_count: int
    redirect_metadata: dict | None
    timestamp: datetime
    user_reported: bool
    is_simulated: bool


class NetworkEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source: str
    destination: str
    protocol: str
    timestamp: datetime
    tls_metadata: dict | None
    dns_metadata: dict | None
    latency: float | None
    event_status: EventStatus
    is_simulated: bool


class EventSummary(BaseModel):
    id: int
    event_type: Literal["browser", "network"]
    timestamp: datetime
    summary: str
    is_simulated: bool
    user_reported: bool = False
