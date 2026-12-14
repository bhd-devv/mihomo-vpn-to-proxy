import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Provider = Literal["surfshark", "nordvpn", "nordvpn_wg"]


class LoginIn(BaseModel):
    username: str
    password: str


class LoginOut(BaseModel):
    token: str
    expires_in: int


class SourceIn(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)

    provider: Provider
    name: Annotated[str, Field(max_length=120)] = ""
    # Surfshark, NordVPN WireGuard
    private_key: Annotated[str, Field(max_length=100)] | None = None
    profile: Annotated[str, Field(max_length=8192)] | None = None
    # NordVPN
    username: Annotated[str, Field(max_length=255)] | None = None
    password: Annotated[str, Field(max_length=255)] | None = None
    # NordVPN WireGuard: access token, exchanged once for the NordLynx private key
    token: Annotated[str, Field(max_length=256)] | None = None


class SourceOut(BaseModel):
    id: uuid.UUID
    provider: Provider
    name: str
    fingerprint: str
    created_at: datetime
    proxies: int


class CountryOut(BaseModel):
    name: str
    servers: int
    available: int
    virtual: bool = False


class CountriesOut(BaseModel):
    provider: Provider
    catalog_date: str | None
    catalog_source: Literal["surfshark", "gluetun", "nordvpn", "builtin"] | None = None
    countries: list[CountryOut]


class CreateProxiesIn(BaseModel):
    source_id: uuid.UUID
    country: Annotated[str, Field(min_length=1, max_length=100)]
    count: Annotated[int, Field(ge=1, le=50)] = 1


class CreateProxiesOut(BaseModel):
    created: list[uuid.UUID]
    failed: list[str]


class ProxyOut(BaseModel):
    id: uuid.UUID
    source_id: uuid.UUID
    source_name: str
    provider: Provider
    name: str
    server: str
    endpoint: str
    country: str
    city: str
    host: str
    port: int
    username: str
    password: str
    status: Literal["queued", "pending", "ready", "failed"]
    activate_at: datetime | None
    exit_ip: str | None
    latency_ms: int | None
    error: str | None
    checked_at: datetime | None
    created_at: datetime


class ProxyRename(BaseModel):
    name: Annotated[str, Field(min_length=1, max_length=120)]


class IdsIn(BaseModel):
    ids: Annotated[list[uuid.UUID], Field(min_length=1, max_length=1000)]


class StatusOut(BaseModel):
    mihomo_ready: bool
    mihomo_error: str | None
    proxy_host: str
    port_range: tuple[int, int]
    surfshark_catalog: bool


class EventOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    kind: Literal["moved", "down", "recovered", "ip_changed", "outage", "outage_over"]
    proxy_id: uuid.UUID | None
    proxy_name: str
    data: dict[str, Any]
    read: bool


class EventsOut(BaseModel):
    events: list[EventOut]
    unread: int
