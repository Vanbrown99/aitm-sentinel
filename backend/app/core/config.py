from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    """Application configuration, read from environment variables or the project .env file."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env", env_file_encoding="utf-8", extra="ignore"
    )

    app_env: str = "development"
    database_url: str = "sqlite:///./aitm_sentinel.db"
    secret_key: str
    access_token_expire_minutes: int = 60
    cors_origins: str = "http://127.0.0.1:8000,http://localhost:8000"
    rate_limit_enabled: bool = True
    detection_config_path: str = ""
    ml_models_dir: str = ""
    max_pcap_mb: int = 20
    lab_enabled: bool = True
    reports_dir: str = ""
    network_capture_interfaces: str = ""

    @field_validator("secret_key")
    @classmethod
    def _secret_must_be_strong(cls, value: str) -> str:
        if value == "CHANGE_ME" or len(value) < 32:
            raise ValueError(
                "SECRET_KEY must be at least 32 characters and not the placeholder. "
                "Run scripts/init_env.py to generate one."
            )
        return value

    @field_validator("database_url")
    @classmethod
    def _anchor_relative_sqlite_path(cls, value: str) -> str:
        # A relative SQLite path would otherwise depend on the directory the command is run from.
        prefix = "sqlite:///"
        if value.startswith(prefix):
            path = value[len(prefix):]
            if path and path != ":memory:" and not Path(path).is_absolute():
                return prefix + (BACKEND_DIR / path).as_posix()
        return value

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def ml_models_path(self) -> Path:
        return Path(self.ml_models_dir) if self.ml_models_dir else PROJECT_ROOT / "ml" / "models"

    @property
    def reports_path(self) -> Path:
        return Path(self.reports_dir) if self.reports_dir else PROJECT_ROOT / "reports_output"

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
