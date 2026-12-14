from functools import lru_cache

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Hard cap on proxies: one port each, and every port is published on the host.
MAX_PROXIES = 50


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
    port_range_end: int = Field(default=20049, ge=1024, le=65535)

    # A proxy counts as dead only if neither URL answers through it.
    probe_url: str = "https://api.ipify.org"
    probe_fallback_url: str = "https://icanhazip.com"
    check_interval_seconds: int = Field(default=60, ge=15)
    # A failed proxy is re-checked this soon; after `failures_before_move` failures in a row a
    # proxy that worked before moves to another server, at most `max_moves` times in a row.
    recheck_after_seconds: int = Field(default=20, ge=5)
    failures_before_move: int = Field(default=2, ge=1)
    max_moves: int = Field(default=2, ge=0)
    # New proxies go live one by one, a random number of seconds apart, so the provider does
    # not see a burst of new sessions from one key.
    create_delay_min_seconds: int = Field(default=5, ge=0)
    create_delay_max_seconds: int = Field(default=30, ge=0)
    reconcile_interval_seconds: int = Field(default=10, ge=2)
    # After Mihomo (re)starts empty, existing proxies come back one by one, a random number
    # of seconds apart, instead of every tunnel reconnecting at once.
    restore_delay_min_seconds: int = Field(default=3, ge=0)
    restore_delay_max_seconds: int = Field(default=15, ge=0)

    @model_validator(mode="after")
    def _check_range(self) -> "Settings":
        if self.port_range_end < self.port_range_start:
            raise ValueError("PORT_RANGE_END must be >= PORT_RANGE_START")
        if self.port_range_end - self.port_range_start + 1 > MAX_PROXIES:
            raise ValueError(
                f"PORT_RANGE_START..PORT_RANGE_END allows at most {MAX_PROXIES} ports "
                f"(e.g. 20000..{20000 + MAX_PROXIES - 1})"
            )
        if self.create_delay_max_seconds < self.create_delay_min_seconds:
            raise ValueError("CREATE_DELAY_MAX_SECONDS must be >= CREATE_DELAY_MIN_SECONDS")
        if self.restore_delay_max_seconds < self.restore_delay_min_seconds:
            raise ValueError("RESTORE_DELAY_MAX_SECONDS must be >= RESTORE_DELAY_MIN_SECONDS")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
