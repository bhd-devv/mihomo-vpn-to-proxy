"""Surfshark WireGuard: source parsing, server catalog and peer resolution.

Ported from jrd-tg-farm (TF-17). A source is either a client private key registered in the
Surfshark dashboard, or a full WireGuard `.conf` downloaded from it. Locations and server keys
come from the live Surfshark API; the IPs behind each location come from the public gluetun
catalog plus live DNS. If the Surfshark API is down, the gluetun catalog is used as a whole.
"""

import asyncio
import base64
import json
import logging
import re
import socket
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import (
    IPv4Address,
    IPv4Interface,
    IPv4Network,
    IPv6Address,
    IPv6Interface,
    IPv6Network,
    ip_address,
    ip_interface,
    ip_network,
)

import httpx
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ..mihomo.config import valid_wireguard_key

log = logging.getLogger(__name__)

# Live server list Surfshark's own apps use: locations, server public keys, load, tags.
API_URLS = (
    "https://api.surfshark.com/v4/server/clusters/generic",
    "https://api.surfshark.com/v4/server/clusters/static",
)
# Community catalog (updated every few months): the only source of the server IPs behind
# each location, and the fallback when the Surfshark API is unavailable.
CATALOG_URL = (
    "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/surfshark.json"
)
_CATALOG_TIMEOUT = 15.0
_MAX_CATALOG_BYTES = 4 * 1024 * 1024
_RESOLVE_TIMEOUT = 3.0
_MAX_PROFILE_BYTES = 8192
_HOSTNAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.prod\.surfshark\.com")
_INTERFACE_FIELDS = frozenset({"address", "dns", "mtu", "privatekey"})
_PEER_FIELDS = frozenset(
    {"allowedips", "endpoint", "persistentkeepalive", "presharedkey", "publickey"}
)
_FULL_IPV4 = IPv4Network("0.0.0.0/0")
_FULL_IPV6 = IPv6Network("::/0")
_PLACEHOLDER_KEYS = {"YOUR_PRIVATE_KEY", "<insert_your_private_key_here>", "<your_private_key>"}

# Defaults Surfshark uses for keys registered via the dashboard (manual WireGuard setup).
DEFAULT_PORT = 51820
DEFAULT_ADDRESS = IPv4Interface("10.14.0.2/16")
DEFAULT_DNS = (IPv4Address("162.252.172.57"), IPv4Address("149.154.159.92"))


class SurfsharkError(ValueError):
    pass


# --------------------------------------------------------------------------- source


@dataclass(frozen=True, slots=True)
class SurfsharkSource:
    """Everything needed to build tunnels, minus the server peer."""

    private_key: str
    port: int
    address: IPv4Interface
    dns: tuple[IPv4Address, ...]
    mtu: int
    keepalive: int

    def to_dict(self) -> dict[str, object]:
        return {
            "private_key": self.private_key,
            "port": self.port,
            "address": str(self.address),
            "dns": [str(ip) for ip in self.dns],
            "mtu": self.mtu,
            "keepalive": self.keepalive,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "SurfsharkSource":
        return cls(
            private_key=str(data["private_key"]),
            port=int(data["port"]),  # type: ignore[arg-type]
            address=IPv4Interface(str(data["address"])),
            dns=tuple(IPv4Address(str(ip)) for ip in data["dns"]),  # type: ignore[union-attr]
            mtu=int(data["mtu"]),  # type: ignore[arg-type]
            keepalive=int(data["keepalive"]),  # type: ignore[arg-type]
        )

    @property
    def public_key(self) -> str:
        return client_public_key(self.private_key)


def client_public_key(private_key: str) -> str:
    if not valid_wireguard_key(private_key):
        raise SurfsharkError("Invalid WireGuard private key")
    key = X25519PrivateKey.from_private_bytes(base64.b64decode(private_key))
    return base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")


def _clamp(private_key: str) -> str:
    raw = bytearray(base64.b64decode(private_key))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    return base64.b64encode(raw).decode("ascii")


def normalize_hostname(value: str) -> str | None:
    if not value.isascii():
        return None
    normalized = value.removesuffix(".").lower()
    return normalized if _HOSTNAME.fullmatch(normalized) else None


def _sections(profile: str) -> tuple[dict[str, str], dict[str, str]]:
    sections: dict[str, dict[str, str]] = {}
    supported = {"[interface]": _INTERFACE_FIELDS, "[peer]": _PEER_FIELDS}
    current: str | None = None
    for raw_line in profile.split("\n"):
        line = raw_line.removesuffix("\r").partition("#")[0].strip(" \t")
        if not line:
            continue
        if not line.isascii() or not line.replace("\t", " ").isprintable():
            raise ValueError
        if line.startswith("["):
            current = line.lower()
            if current not in supported or current in sections:
                raise ValueError
            sections[current] = {}
            continue
        name, separator, value = line.partition("=")
        key = name.strip(" \t").lower()
        value = value.strip(" \t")
        if (
            current is None
            or not separator
            or not value
            or key not in supported[current]
            or key in sections[current]
        ):
            raise ValueError
        sections[current][key] = value
    return sections["[interface]"], sections["[peer]"]


def _number(value: str, minimum: int, maximum: int) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", value):
        raise ValueError
    parsed = int(value)
    if not minimum <= parsed <= maximum:
        raise ValueError
    return parsed


def _values(value: str) -> tuple[str, ...]:
    return tuple(part.strip(" \t") for part in value.split(","))


def _cidr(value: str) -> str:
    _, separator, prefix = value.partition("/")
    if not separator or not re.fullmatch(r"[0-9]{1,3}", prefix) or "%" in value:
        raise ValueError
    return value


def _is_client_unicast(ip: IPv4Address | IPv6Address) -> bool:
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        return False
    if isinstance(ip, IPv4Address):
        return not (ip.is_link_local or ip.is_reserved or ip.packed[0] == 0)
    return ip.ipv4_mapped is None


def _client_address(value: str) -> IPv4Interface:
    ipv4: IPv4Interface | None = None
    ipv6: IPv6Interface | None = None
    for part in _values(value):
        address = ip_interface(_cidr(part))
        if not _is_client_unicast(address.ip):
            raise ValueError
        if isinstance(address, IPv4Interface) and ipv4 is None:
            ipv4 = address
        elif isinstance(address, IPv6Interface) and ipv6 is None:
            ipv6 = address
        else:
            raise ValueError
    if ipv4 is None:
        raise ValueError
    return ipv4


def _dns_addresses(value: str) -> tuple[IPv4Address, ...]:
    ips = tuple(ip_address(part) for part in _values(value))
    if len(set(ips)) != len(ips) or any(not _is_client_unicast(ip) for ip in ips):
        raise ValueError
    ipv4 = tuple(ip for ip in ips if isinstance(ip, IPv4Address))
    if not 1 <= len(ipv4) <= 3:
        raise ValueError
    return ipv4


def _parse_profile(raw: str, private_key: str | None) -> SurfsharkSource:
    if len(raw.encode("utf-8")) > _MAX_PROFILE_BYTES:
        raise ValueError
    interface, peer = _sections(raw)
    if private_key is not None:
        if interface.get("privatekey") in _PLACEHOLDER_KEYS or "privatekey" not in interface:
            interface["privatekey"] = private_key
        elif interface["privatekey"] != private_key:
            raise SurfsharkError("Profile private key does not match the provided key")
    routes = tuple(ip_network(_cidr(part)) for part in _values(peer["allowedips"]))
    if not (
        routes == (_FULL_IPV4,) or (len(routes) == 2 and set(routes) == {_FULL_IPV4, _FULL_IPV6})
    ):
        raise ValueError
    if "presharedkey" in peer:
        raise SurfsharkError("Profiles with a preshared key are not supported")
    host, _, port = peer["endpoint"].partition(":")
    if normalize_hostname(host) is None:
        raise ValueError
    key = interface["privatekey"]
    if not valid_wireguard_key(key):
        raise ValueError
    keepalive = peer.get("persistentkeepalive", "25")
    return SurfsharkSource(
        private_key=key,
        port=_number(port, 1, 65535),
        address=_client_address(interface["address"]),
        dns=_dns_addresses(interface["dns"]),
        mtu=_number(interface.get("mtu", "1280"), 1280, 65535),
        keepalive=0 if keepalive.lower() == "off" else _number(keepalive, 0, 65535),
    )


def parse_source(private_key: str | None, profile: str | None) -> SurfsharkSource:
    """Build a source from a dashboard-registered key and/or a downloaded `.conf`."""
    private_key = private_key.strip() if private_key else None
    profile = profile.strip() if profile else None
    if profile:
        try:
            source = _parse_profile(profile, private_key)
        except SurfsharkError:
            raise
        except (ValueError, KeyError):
            raise SurfsharkError("Invalid Surfshark WireGuard profile") from None
    elif private_key:
        if not valid_wireguard_key(private_key):
            raise SurfsharkError("Invalid WireGuard private key")
        source = SurfsharkSource(private_key, DEFAULT_PORT, DEFAULT_ADDRESS, DEFAULT_DNS, 1280, 25)
    else:
        raise SurfsharkError("Provide a WireGuard private key or a .conf profile")
    return SurfsharkSource(
        _clamp(source.private_key),
        source.port,
        source.address,
        source.dns,
        source.mtu,
        source.keepalive,
    )


# --------------------------------------------------------------------------- catalog


@dataclass(frozen=True, slots=True)
class SurfsharkPeer:
    hostname: str
    country: str
    city: str
    public_key: str
    # Servers behind the location hostname. One WireGuard key may hold one session per
    # server IP, so each IP can carry its own proxy.
    ips: tuple[IPv4Address, ...] = ()
    virtual: bool = False  # server is elsewhere; the IP is registered in `country`
    load: int | None = None  # percent, from the Surfshark API


def _public_ipv4s(values: object) -> tuple[IPv4Address, ...]:
    if not isinstance(values, list):
        return ()
    found: set[IPv4Address] = set()
    for value in values:
        try:
            ip = ip_address(value) if isinstance(value, str) else None
        except ValueError:
            continue
        if isinstance(ip, IPv4Address) and ip.is_global and not ip.is_multicast:
            found.add(ip)
    return tuple(sorted(found))


@dataclass(frozen=True, slots=True)
class SurfsharkSnapshot:
    updated_at: datetime
    peers: tuple[SurfsharkPeer, ...]
    source: str = "gluetun"  # "surfshark" (live API) or "gluetun" (fallback catalog)


def parse_catalog(raw: bytes) -> SurfsharkSnapshot:
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not isinstance(rows := payload.get("servers"), list):
        raise ValueError("Invalid Surfshark catalog")
    timestamp = payload.get("timestamp")
    peers: dict[str, SurfsharkPeer] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("vpn") != "wireguard":
            continue
        host, country, city, key = (
            row.get("hostname"),
            row.get("country"),
            row.get("city", ""),
            row.get("wgpubkey"),
        )
        if not (isinstance(host, str) and isinstance(country, str) and isinstance(key, str)):
            continue
        normalized = normalize_hostname(host)
        if (
            normalized is None
            or normalized in peers
            or not country.strip()
            or not valid_wireguard_key(key)
        ):
            continue
        peers[normalized] = SurfsharkPeer(
            normalized,
            country.strip(),
            str(city or "").strip(),
            key,
            _public_ipv4s(row.get("ips")),
        )
    if not peers:
        raise ValueError("Surfshark catalog has no WireGuard servers")
    updated_at = (
        datetime.fromtimestamp(timestamp, UTC)
        if isinstance(timestamp, int) and timestamp > 0
        else datetime.now(UTC)
    )
    return SurfsharkSnapshot(updated_at, tuple(peers[h] for h in sorted(peers)))


def parse_api(
    clusters: Sequence[object], fallback: SurfsharkSnapshot | None, now: datetime
) -> SurfsharkSnapshot:
    """Build the catalog from Surfshark API cluster lists, taking server IPs from `fallback`."""
    known_ips = {p.hostname: p.ips for p in fallback.peers} if fallback else {}
    peers: dict[str, SurfsharkPeer] = {}
    for rows in clusters:
        if not isinstance(rows, list):
            raise ValueError("Invalid Surfshark API response")
        for row in rows:
            if not isinstance(row, dict):
                continue
            host, country, city, key = (
                row.get("connectionName"),
                row.get("country"),
                row.get("location", ""),
                row.get("pubKey"),
            )
            if not (isinstance(host, str) and isinstance(country, str) and isinstance(key, str)):
                continue
            normalized = normalize_hostname(host)
            if (
                normalized is None
                or normalized in peers
                or not country.strip()
                or not valid_wireguard_key(key)
            ):
                continue
            tags = row.get("tags")
            load = row.get("load")
            peers[normalized] = SurfsharkPeer(
                normalized,
                country.strip(),
                str(city or "").strip(),
                key,
                known_ips.get(normalized, ()),
                virtual=isinstance(tags, list) and "virtual" in tags,
                load=load if isinstance(load, int) and 0 <= load <= 100 else None,
            )
    if not peers:
        raise ValueError("Surfshark API returned no WireGuard servers")
    return SurfsharkSnapshot(now, tuple(peers[h] for h in sorted(peers)), "surfshark")


class SurfsharkCatalog:
    def __init__(self) -> None:
        self._snapshot: SurfsharkSnapshot | None = None

    @property
    def snapshot(self) -> SurfsharkSnapshot | None:
        return self._snapshot

    def require(self) -> SurfsharkSnapshot:
        if self._snapshot is None:
            raise SurfsharkError("Surfshark server catalog is unavailable, try again later")
        return self._snapshot

    async def load(self) -> None:
        async with httpx.AsyncClient(
            timeout=_CATALOG_TIMEOUT, follow_redirects=False, trust_env=False
        ) as client:
            fallback, *clusters = await asyncio.gather(
                _fetch(client, CATALOG_URL), *(_fetch(client, url) for url in API_URLS)
            )
        community: SurfsharkSnapshot | None = None
        if fallback is not None:
            try:
                community = parse_catalog(fallback)
            except ValueError as error:
                log.warning("gluetun Surfshark catalog unusable: %s", error)
        snapshot: SurfsharkSnapshot | None = None
        if all(raw is not None for raw in clusters):
            try:
                snapshot = parse_api(
                    [json.loads(raw) for raw in clusters if raw is not None],
                    community,
                    datetime.now(UTC),
                )
            except ValueError as error:  # includes JSONDecodeError
                log.warning("Surfshark API response unusable: %s", error)
        snapshot = snapshot or community
        if snapshot is None:
            log.warning("Surfshark catalog unavailable, keeping the previous one")
            return
        self._snapshot = snapshot
        with_ips = sum(1 for p in snapshot.peers if p.ips)
        log.info(
            "Surfshark catalog loaded from %s: %d servers (%d with known IPs)",
            snapshot.source,
            len(snapshot.peers),
            with_ips,
        )


async def _fetch(client: httpx.AsyncClient, url: str) -> bytes | None:
    try:
        response = await client.get(url)
    except httpx.HTTPError as error:
        log.warning("Fetching %s failed: %s", url, error)
        return None
    if response.status_code != 200 or len(response.content) > _MAX_CATALOG_BYTES:
        log.warning("Fetching %s failed: HTTP %d", url, response.status_code)
        return None
    return response.content


async def resolve_peer(hostname: str) -> tuple[IPv4Address, ...]:
    """Current public IPv4s of a location hostname (Mihomo WireGuard needs a literal IP).

    Surfshark DNS rotates through the location's servers, so this returns the ones it
    hands out right now; they are the most likely to be live.
    """
    normalized = normalize_hostname(hostname)
    if normalized is None:
        return ()
    try:
        async with asyncio.timeout(_RESOLVE_TIMEOUT):
            answers = await asyncio.get_running_loop().getaddrinfo(
                normalized + ".", None, family=socket.AF_INET, type=socket.SOCK_DGRAM
            )
    except (OSError, TimeoutError):
        return ()
    return _public_ipv4s(
        [sockaddr[0] for family, _, _, _, sockaddr in answers if family == socket.AF_INET]
    )


def peer_endpoints(peer: SurfsharkPeer, live: Sequence[IPv4Address]) -> list[IPv4Address]:
    """All server IPs of a location: live DNS answers first, then the rest of the catalog."""
    return list(dict.fromkeys([*live, *peer.ips]))
