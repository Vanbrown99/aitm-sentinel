from datetime import datetime
from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

T = TypeVar("T")

Role = Literal["viewer", "analyst", "admin"]
RiskLevel = Literal["low", "moderate", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "resolved", "false_positive"]
InvestigationStatus = Literal["open", "in_progress", "closed"]


class StrictModel(BaseModel):
    """Rejects unknown fields, so a client cannot smuggle extra data (e.g. cookies) into the system."""

    model_config = ConfigDict(extra="forbid")


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class RegisterRequest(StrictModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    email: EmailStr
    # Length matters more than composition rules (NIST SP 800-63B).
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()

    @model_validator(mode="after")
    def _password_not_username(self):
        if self.password.lower() == self.username.lower():
            raise ValueError("password must not equal the username")
        return self


class LoginRequest(StrictModel):
    username: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    role: Role
    is_active: bool
    created_at: datetime


class UserUpdate(StrictModel):
    role: Role | None = None
    is_active: bool | None = None
