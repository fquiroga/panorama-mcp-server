from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_prefix="PANORAMA_",
        env_file=".env",
        extra="ignore",
    )

    url: str = Field(description="Panorama management URL.")
    api_key: SecretStr = Field(description="Read-only PAN-OS API key.")
    verify_tls: bool = True
    timeout_seconds: float = Field(default=20, gt=0, le=120)
    device_group: str = "shared"
    rulebase: str = "pre-rulebase"

    @field_validator("url")
    @classmethod
    def require_https(cls, value: str) -> str:
        value = value.rstrip("/")
        if not value.startswith("https://"):
            raise ValueError("PANORAMA_URL must use https://")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()
