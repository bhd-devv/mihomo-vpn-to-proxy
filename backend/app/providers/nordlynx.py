"""NordVPN over WireGuard (NordLynx).

Nord does not show the NordLynx private key anywhere in its dashboard. A source is either an
access token (Nord Account → NordVPN → Manual setup → Generate new token), which is exchanged
once for the key via the credentials API and then discarded, or the private key itself.
Every NordLynx client uses the same tunnel address and DNS; servers, their IPs and public
keys come from the live NordVPN API. There is no fallback list: without the API there are no
server keys, so creating proxies waits until the catalog loads.
"""

import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Interface

import httpx

from ..mihomo.config import valid_wireguard_key
from .surfshark import client_public_key

log = logging.getLogger(__name__)

# Only the fields we use: the full answer for ~7000 servers is ~26 MB, this one ~7 MB.
API_URL = (
    "https://api.nordvpn.com/v1/servers?filters[servers_technologies][identifier]=wireguard_udp"
    "&limit=16384&fields[servers.hostname]&fields[servers.station]&fields[servers.load]"
    "&fields[servers.status]&fields[servers.locations.country.name]"
    "&fields[servers.locations.country.city.name]&fields[servers.technologies.identifier]"
    "&fields[servers.technologies.metadata]&fields[servers.technologies.pivot.status]"
)
CREDENTIALS_URL = "https://api.nordvpn.com/v1/users/services/credentials"
_API_TIMEOUT = 30.0
_MAX_API_BYTES = 48 * 1024 * 1024
_HOSTNAME = re.compile(r"[a-z]{2}(?:-[a-z]{2})?[0-9]{1,5}\.nordvpn\.com")
_TOKEN = re.compile(r"[A-Za-z0-9_\-]{20,256}")

PORT = 51820
ADDRESS = IPv4Interface("10.5.0.2/32")
DNS = (IPv4Address("103.86.96.100"), IPv4Address("103.86.99.100"))
MTU = 1420
KEEPALIVE = 25


class NordLynxError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class NordLynxServer:
    hostname: str
    ip: IPv4Address
    public_key: str
    country: str
    city: str
    load: int | None = None


@dataclass(frozen=True, slots=True)
class NordLynxSnapshot:
    updated_at: datetime
    servers: tuple[NordLynxServer, ...]
    source: str = "nordvpn"


def _public_key(technologies: object) -> str | None:
    if not isinstance(technologies, list):
        return None
    for tech in technologies:
        if not isinstance(tech, dict) or tech.get("identifier") != "wireguard_udp":
            continue
        if (tech.get("pivot") or {}).get("status", "online") != "online":
            return None
        for item in tech.get("metadata") or ():
            if isinstance(item, dict) and item.get("name") == "public_key":
                value = item.get("value")
                if isinstance(value, str) and valid_wireguard_key(value.strip()):
                    return value.strip()
    return None


def parse_api(raw: bytes, now: datetime) -> NordLynxSnapshot:
    rows = json.loads(raw)
    if not isinstance(rows, list):
        raise ValueError("Invalid NordVPN API response")
    servers: dict[str, NordLynxServer] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("status") != "online":
            continue
        key = _public_key(row.get("technologies"))
        host = row.get("hostname")
        if key is None or not isinstance(host, str):
            continue
        host = host.strip().lower()
        if not _HOSTNAME.fullmatch(host) or host in servers:
            continue
        try:
            ip = IPv4Address(str(row.get("station", "")).strip())
        except ValueError:
            continue
        if not ip.is_global:
            continue
        locations = row.get("locations")
        location = locations[0] if isinstance(locations, list) and locations else {}
        country = (location.get("country") or {}) if isinstance(location, dict) else {}
        name = country.get("name") if isinstance(country, dict) else None
        city = (country.get("city") or {}).get("name", "") if isinstance(country, dict) else ""
        if not isinstance(name, str) or not name.strip():
            continue
        load = row.get("load")
        servers[host] = NordLynxServer(
            host,
            ip,
            key,
            name.strip(),
            str(city or "").strip(),
            load=load if isinstance(load, int) and 0 <= load <= 100 else None,
        )
    if not servers:
        raise ValueError("NordVPN API returned no WireGuard servers")
    return NordLynxSnapshot(now, tuple(servers[h] for h in sorted(servers)))


class NordLynxCatalog:
    def __init__(self) -> None:
        self._snapshot: NordLynxSnapshot | None = None

    @property
    def snapshot(self) -> NordLynxSnapshot | None:
        return self._snapshot

    def require(self) -> NordLynxSnapshot:
        if self._snapshot is None:
            raise NordLynxError("NordVPN server list is not loaded yet, try again in a minute")
        return self._snapshot

    async def load(self) -> None:
        try:
            async with httpx.AsyncClient(
                timeout=_API_TIMEOUT, follow_redirects=False, trust_env=False
            ) as client:
                response = await client.get(API_URL)
            if response.status_code != 200 or len(response.content) > _MAX_API_BYTES:
                raise ValueError(f"Unexpected NordVPN API response {response.status_code}")
            self._snapshot = parse_api(response.content, datetime.now(UTC))
            log.info("NordVPN WireGuard servers loaded: %d", len(self._snapshot.servers))
        except (httpx.HTTPError, ValueError) as error:  # ValueError includes JSONDecodeError
            log.warning(
                "NordVPN API unavailable for WireGuard servers (%s)%s",
                error,
                ", keeping the previous list" if self._snapshot else "",
            )


async def fetch_private_key(token: str) -> str:
    """Exchange a Nord access token for the account's NordLynx private key."""
    try:
        async with httpx.AsyncClient(
            timeout=_API_TIMEOUT, follow_redirects=False, trust_env=False
        ) as client:
            response = await client.get(CREDENTIALS_URL, auth=("token", token))
    except httpx.HTTPError as error:
        raise NordLynxError(f"NordVPN API unavailable: {error}") from None
    if response.status_code in (401, 403):
        raise NordLynxError("NordVPN rejected the access token")
    if response.status_code != 200:
        raise NordLynxError(f"Unexpected NordVPN API response {response.status_code}")
    try:
        key = response.json().get("nordlynx_private_key")
    except (ValueError, AttributeError):
        key = None
    if not isinstance(key, str) or not valid_wireguard_key(key.strip()):
        raise NordLynxError("NordVPN did not return a NordLynx private key")
    return key.strip()


def parse_key(private_key: str | None) -> str:
    key = (private_key or "").strip()
    if not valid_wireguard_key(key):
        raise NordLynxError("Invalid WireGuard private key")
    return key


async def parse_source(token: str | None, private_key: str | None) -> dict[str, object]:
    token = (token or "").strip()
    if private_key and private_key.strip():
        key = parse_key(private_key)
    elif token:
        if not _TOKEN.fullmatch(token):
            raise NordLynxError("Invalid NordVPN access token")
        key = await fetch_private_key(token)
    else:
        raise NordLynxError("Provide a NordVPN access token or a NordLynx private key")
    return {"private_key": key}


def public_key(private_key: str) -> str:
    return client_public_key(private_key)
