from functools import lru_cache

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://vpn:vpn@postgres:5432/vpn"

    admin_username: str
    admin_password: SecretStr
    secret_key: SecretStr = Field(min_length=32)
    session_ttl_hours: int = Field(default=24 * 7, ge=1)

    # Mihomo runtime
    mihomo_run_dir: str = "/run/mihomo"
    mihomo_host: str = "mihomo"  # how the API reaches listeners for probes
    proxy_host: str = "mihomo-proxy"  # how other containers reach the proxies
    port_range_start: int = Field(default=20000, ge=1024, le=65535)
    port_range_end: int = Field(default=20999, ge=1024, le=65535)

    probe_url: str = "https://api.ipify.org"
    check_interval_seconds: int = Field(default=300, ge=30)
    reconcile_interval_seconds: int = Field(default=10, ge=2)

    @model_validator(mode="after")
    def _check_range(self) -> "Settings":
        if self.port_range_end < self.port_range_start:
            raise ValueError("PORT_RANGE_END must be >= PORT_RANGE_START")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
