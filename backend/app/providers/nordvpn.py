"""NordVPN SOCKS5 servers.

SOCKS5 works only with *service credentials* (Nord Account → NordVPN → Manual setup), not the
account e-mail/password. Servers come from the live NordVPN API: every online server with the
SOCKS5 technology (`socks-us75.nordvpn.com` …), each with its own exit IP and load. If the API
is unavailable, the shared `*.socks.nordhold.net` hosts (ported from jrd-tg-farm TF-21) are used.
"""

import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx

from ..mihomo.config import valid_credential

log = logging.getLogger(__name__)

API_URL = (
    "https://api.nordvpn.com/v1/servers?filters[servers_technologies][identifier]=socks&limit=1000"
)
_API_TIMEOUT = 15.0
_MAX_API_BYTES = 8 * 1024 * 1024
_HOSTNAME = re.compile(r"socks-[a-z]{2}[0-9]{1,5}\.nordvpn\.com")


@dataclass(frozen=True, slots=True)
class NordServer:
    hostname: str
    country: str
    city: str
    port: int = 1080
    load: int | None = None  # percent, from the NordVPN API


SERVERS: tuple[NordServer, ...] = (
    NordServer("nl.socks.nordhold.net", "Netherlands", ""),
    NordServer("amsterdam.nl.socks.nordhold.net", "Netherlands", "Amsterdam"),
    NordServer("se.socks.nordhold.net", "Sweden", ""),
    NordServer("stockholm.se.socks.nordhold.net", "Sweden", "Stockholm"),
    NordServer("us.socks.nordhold.net", "United States", ""),
    NordServer("atlanta.us.socks.nordhold.net", "United States", "Atlanta"),
    NordServer("chicago.us.socks.nordhold.net", "United States", "Chicago"),
    NordServer("dallas.us.socks.nordhold.net", "United States", "Dallas"),
    NordServer("los-angeles.us.socks.nordhold.net", "United States", "Los Angeles"),
    NordServer("new-york.us.socks.nordhold.net", "United States", "New York"),
    NordServer("phoenix.us.socks.nordhold.net", "United States", "Phoenix"),
    NordServer("san-francisco.us.socks.nordhold.net", "United States", "San Francisco"),
)


@dataclass(frozen=True, slots=True)
class NordSnapshot:
    updated_at: datetime
    servers: tuple[NordServer, ...]
    source: str  # "nordvpn" (live API) or "builtin" (shared nordhold hosts)


BUILTIN = NordSnapshot(datetime(2026, 11, 30, tzinfo=UTC), SERVERS, "builtin")


def parse_api(raw: bytes, now: datetime) -> NordSnapshot:
    rows = json.loads(raw)
    if not isinstance(rows, list):
        raise ValueError("Invalid NordVPN API response")
    servers: dict[str, NordServer] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("status") != "online":
            continue
        technologies = row.get("technologies")
        if not isinstance(technologies, list) or not any(
            isinstance(t, dict)
            and t.get("identifier") == "socks"
            and (t.get("pivot") or {}).get("status", "online") == "online"
            for t in technologies
        ):
            continue
        host = row.get("hostname")
        if not isinstance(host, str) or not _HOSTNAME.fullmatch(host := host.strip().lower()):
            continue
        locations = row.get("locations")
        location = locations[0] if isinstance(locations, list) and locations else {}
        country = (location.get("country") or {}) if isinstance(location, dict) else {}
        name = country.get("name") if isinstance(country, dict) else None
        city = (country.get("city") or {}).get("name", "") if isinstance(country, dict) else ""
        if not isinstance(name, str) or not name.strip() or host in servers:
            continue
        load = row.get("load")
        servers[host] = NordServer(
            host,
            name.strip(),
            str(city or "").strip(),
            load=load if isinstance(load, int) and 0 <= load <= 100 else None,
        )
    if not servers:
        raise ValueError("NordVPN API returned no SOCKS5 servers")
    return NordSnapshot(now, tuple(servers[h] for h in sorted(servers)), "nordvpn")


class NordCatalog:
    def __init__(self) -> None:
        self._snapshot: NordSnapshot | None = None

    @property
    def snapshot(self) -> NordSnapshot:
        return self._snapshot or BUILTIN

    @property
    def loaded(self) -> bool:
        return self._snapshot is not None

    async def load(self) -> None:
        try:
            async with httpx.AsyncClient(
                timeout=_API_TIMEOUT, follow_redirects=False, trust_env=False
            ) as client:
                response = await client.get(API_URL)
            if response.status_code != 200 or len(response.content) > _MAX_API_BYTES:
                raise ValueError(f"Unexpected NordVPN API response {response.status_code}")
            self._snapshot = parse_api(response.content, datetime.now(UTC))
            log.info("NordVPN SOCKS5 servers loaded: %d", len(self._snapshot.servers))
        except (httpx.HTTPError, ValueError) as error:  # ValueError includes JSONDecodeError
            log.warning(
                "NordVPN API unavailable (%s), using %s list",
                error,
                "the previous" if self._snapshot else "the built-in",
            )


class NordError(ValueError):
    pass


def parse_source(username: str | None, password: str | None) -> dict[str, object]:
    username = (username or "").strip()
    password = (password or "").strip()
    if not (valid_credential(username) and valid_credential(password)):
        raise NordError("Provide NordVPN service username and password")
    return {"username": username, "password": password}
