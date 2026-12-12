"""Runtime configuration.

Everything is loaded from ``../.env`` (relative to ``backend/``) so the service
boots identically in development, in Docker and inside the test suite.

The Adaption model endpoint is *optional*. When ``ADAPTION_ENDPOINT_URL`` is
unset the gateway degrades to the deterministic multilingual heuristic scanner
instead of failing to start - the whole product (API, red-team engine, CLI
simulator and test suite) runs out of the box with zero configuration.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# backend/app/config.py -> backend/ -> agent-bodyguard/
BACKEND_DIR: Path = Path(__file__).resolve().parent.parent
PROJECT_ROOT: Path = BACKEND_DIR.parent
ENV_FILE: Path = PROJECT_ROOT / ".env"

DEFAULT_TRUSTED_PAYEES: frozenset[str] = frozenset(
    {
        "ramesh.stores@upi",
        "freshfoods@okicici",
        "metro.wholesale@ybl",
        "bescom.bills@icici",
    }
)

ScannerMode = Literal["adaption_model", "fallback_heuristic"]


class Settings(BaseSettings):
    """Application settings.

    Environment variable names are case-insensitive, so ``MAX_AUTO_APPROVE_INR``
    and ``max_auto_approve_inr`` both bind to the same field.
    """

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Adaption inference endpoint (optional) ---------------------------
    adaption_endpoint_url: str = Field(
        default="",
        description="Full URL of the Adaption inference endpoint. Empty disables it.",
    )
    adaption_api_key: str = Field(
        default="",
        description="Bearer token used against the Adaption endpoint.",
    )
    adaption_model_name: str = Field(
        default="adaption-prompt-injection-v1",
        description="Model identifier forwarded to the Adaption endpoint.",
    )

    # --- Money policy -----------------------------------------------------
    max_auto_approve_inr: float = Field(
        default=2000.0, ge=0.0, description="Payments above this need a human."
    )
    max_hard_limit_inr: float = Field(
        default=25000.0, gt=0.0, description="Absolute ceiling. Above this: BLOCK."
    )

    # --- Persistence / transport -----------------------------------------
    sqlite_db_path: str = Field(default="audit_logs.db")
    rate_limit_per_min: int = Field(default=120, ge=0)

    # --- Scanner tuning ---------------------------------------------------
    adaption_timeout_s: float = Field(default=8.0, gt=0.0)
    adaption_max_retries: int = Field(default=2, ge=0, le=5)
    scanner_concurrency: int = Field(default=8, ge=1, le=64)

    # --- Trusted vendor allow-list ---------------------------------------
    # ``NoDecode`` keeps pydantic-settings from forcing JSON: a plain
    # comma-separated list in .env is accepted and split below.
    trusted_payees: Annotated[set[str], NoDecode] = Field(
        default_factory=lambda: set(DEFAULT_TRUSTED_PAYEES)
    )

    @field_validator("trusted_payees", mode="before")
    @classmethod
    def _parse_trusted_payees(cls, value: Any) -> Any:
        if value is None or value == "":
            return set(DEFAULT_TRUSTED_PAYEES)
        if isinstance(value, str):
            raw = value.strip().strip("[]")
            parts = [p.strip().strip("\"'") for p in raw.replace(";", ",").split(",")]
            return {p.lower() for p in parts if p}
        if isinstance(value, (list, tuple, set, frozenset)):
            return {str(p).strip().lower() for p in value if str(p).strip()}
        return value

    @field_validator("adaption_endpoint_url", "adaption_api_key", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value

    # --- Derived helpers --------------------------------------------------
    @property
    def adaption_configured(self) -> bool:
        """True when a remote Adaption endpoint is usable."""
        return bool(self.adaption_endpoint_url)

    @property
    def scanner_mode(self) -> ScannerMode:
        return "adaption_model" if self.adaption_configured else "fallback_heuristic"

    def is_trusted(self, payee: str | None) -> bool:
        if not payee:
            return False
        return payee.strip().lower() in self.trusted_payees

    def resolve_db_path(self) -> Path:
        """Resolve ``SQLITE_DB_PATH`` against the backend directory."""
        path = Path(self.sqlite_db_path)
        if not path.is_absolute():
            path = BACKEND_DIR / path
        path.parent.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Cached settings singleton (import-safe, no network, no side effects)."""
    return Settings()


def reset_settings_cache() -> None:
    """Testing helper: drop the cached settings so env changes are re-read."""
    get_settings.cache_clear()
