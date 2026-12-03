"""Mihomo controller client over a Unix socket (ported from jrd-tg-farm)."""

import asyncio
import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from uuid import UUID

import httpx

from .config import (
    BOOT_PREFIX,
    LISTENER_PREFIX,
    OPERATION_PREFIX,
    SOCKS5_OUTBOUND_PREFIX,
    WG_OUTBOUND_PREFIX,
    MihomoConfig,
    unix_socket_path,
)

_UUID_HEX = re.compile(r"[0-9a-f]{32}")
_UUID_CANONICAL = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_MAX_BYTES = 4 * 1024 * 1024


class MihomoClientError(RuntimeError):
    pass


class MihomoConfigRejected(MihomoClientError):
    pass


class MihomoApplyUnknown(MihomoClientError):
    pass


class MihomoApplyNotSent(MihomoClientError):
    pass


class MihomoObservationError(MihomoClientError):
    pass


@dataclass(frozen=True, slots=True)
class MihomoObservation:
    boot_id: UUID
    operation_id: UUID | None
    outbound_names: frozenset[str]


class MihomoClient:
    def __init__(self, socket_path: str | PurePosixPath, timeout: float = 5.0) -> None:
        self._client = httpx.AsyncClient(
            base_url="http://mihomo",
            transport=httpx.AsyncHTTPTransport(uds=unix_socket_path(socket_path)),
            trust_env=False,
        )
        self._timeout = timeout

    async def __aenter__(self) -> "MihomoClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()

    async def apply(self, config: MihomoConfig) -> None:
        result = await self._exchange(
            "PUT",
            "/configs",
            payload={"payload": config.yaml.get_secret_value()},
            params={"force": "true"},
        )
        if result is not None:
            status, body = result
            if status == 204:
                return
            if status == 400:
                raise MihomoConfigRejected(f"Mihomo rejected the configuration: {body!r}")
        raise MihomoApplyUnknown("Mihomo configuration outcome is unknown")

    async def version(self) -> dict[str, object]:
        body = await self._get("/version")
        if not isinstance(body, dict):
            raise MihomoObservationError("Mihomo version could not be read")
        return body

    async def has_socks5_policy(self) -> bool:
        body = await self.version()
        policy = body.get("farm_socks5_policy")
        return type(policy) is int and policy == 2

    async def observe(self) -> MihomoObservation:
        observation = _get_observation(await self._get("/proxies"))
        if observation is None:
            raise MihomoObservationError("Mihomo runtime state could not be verified")
        return observation

    async def close_retired(self, active_outbounds: frozenset[str]) -> None:
        body = await self._get("/connections")
        retired = _get_retired_connections(body, active_outbounds)
        if retired is None:
            raise MihomoObservationError("Mihomo connection snapshot could not be verified")
        for connection_id in retired:
            await self._exchange("DELETE", f"/connections/{connection_id}")

    async def _get(self, path: str) -> object:
        result = await self._exchange("GET", path, read=True)
        if result is not None:
            status, body = result
            if status == 200 and body is not None:
                try:
                    return json.loads(body)
                except (ValueError, RecursionError):
                    pass
        return None

    async def _exchange(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        read: bool = False,
    ) -> tuple[int, bytes | None] | None:
        try:
            async with asyncio.timeout(self._timeout):
                response = await self._client.request(
                    method,
                    path,
                    params=params,
                    json=payload,
                    timeout=self._timeout,
                    headers={"Accept-Encoding": "identity"},
                )
                body = response.content if (read or response.status_code == 400) else None
                if body is not None and len(body) > _MAX_BYTES:
                    body = None
                return response.status_code, body
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, FileNotFoundError):
            if method == "PUT":
                raise MihomoApplyNotSent("Mihomo socket is not reachable") from None
        except (TimeoutError, httpx.HTTPError, OSError):
            pass
        return None


def _managed(name: str, prefix: str) -> bool:
    return name.startswith(prefix) and _UUID_HEX.fullmatch(name[len(prefix) :]) is not None


def _outbound_id(name: str) -> str | None:
    for prefix in (WG_OUTBOUND_PREFIX, SOCKS5_OUTBOUND_PREFIX):
        if _managed(name, prefix):
            return name[len(prefix) :]
    return None


def _get_retired_connections(
    body: object, active_outbounds: frozenset[str]
) -> tuple[UUID, ...] | None:
    if not isinstance(body, dict) or "connections" not in body:
        return None
    connections = body["connections"]
    if connections is None:
        return ()
    if not isinstance(connections, list):
        return None
    active_ids = {_outbound_id(name) for name in active_outbounds}
    retired: list[UUID] = []
    for row in connections:
        if not isinstance(row, dict):
            return None
        raw_id, chains, metadata = row.get("id"), row.get("chains"), row.get("metadata")
        if (
            not isinstance(raw_id, str)
            or not _UUID_CANONICAL.fullmatch(raw_id)
            or not isinstance(chains, list)
            or not isinstance(metadata, dict)
        ):
            return None
        owners = {oid for name in chains if isinstance(name, str) and (oid := _outbound_id(name))}
        listener = metadata.get("inboundName")
        if isinstance(listener, str) and _managed(listener, LISTENER_PREFIX):
            owners.add(listener[len(LISTENER_PREFIX) :])
        if owners and owners.isdisjoint(active_ids):
            retired.append(UUID(raw_id))
    return tuple(sorted(retired))


def _get_observation(body: object) -> MihomoObservation | None:
    if not isinstance(body, dict) or not isinstance(proxies := body.get("proxies"), dict):
        return None
    boot: UUID | None = None
    operation: UUID | None = None
    outbounds: set[str] = set()
    for name, proxy in proxies.items():
        if not isinstance(name, str) or not isinstance(proxy, dict):
            return None
        kind = proxy.get("type")
        if name.startswith(BOOT_PREFIX):
            suffix = name[len(BOOT_PREFIX) :]
            if boot is not None or kind != "Reject" or not _UUID_HEX.fullmatch(suffix):
                return None
            boot = UUID(hex=suffix)
        elif name.startswith(OPERATION_PREFIX):
            suffix = name[len(OPERATION_PREFIX) :]
            if operation is not None or kind != "Reject" or not _UUID_HEX.fullmatch(suffix):
                return None
            operation = UUID(hex=suffix)
        elif name.startswith(WG_OUTBOUND_PREFIX):
            if kind != "WireGuard" or not _managed(name, WG_OUTBOUND_PREFIX):
                return None
            outbounds.add(name)
        elif name.startswith(SOCKS5_OUTBOUND_PREFIX):
            if kind != "Socks5" or not _managed(name, SOCKS5_OUTBOUND_PREFIX):
                return None
            outbounds.add(name)
    if boot is None or (operation is None and outbounds):
        return None
    return MihomoObservation(boot, operation, frozenset(outbounds))
