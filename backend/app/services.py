"""Proxy lifecycle: sources, creation, Mihomo reconciliation and health checks."""

import asyncio
import hashlib
import logging
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from ipaddress import IPv4Address

from pydantic import SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import Settings
from .crypto import Cipher, random_token
from .db import Proxy, SessionLocal, Source, utcnow
from .mihomo.config import (
    Binding,
    MihomoConfigError,
    Socks5Binding,
    WireguardBinding,
    binding_from_dict,
    binding_to_dict,
)
from .mihomo.probe import probe
from .mihomo.runtime import AppliedState, MihomoRuntime, MihomoUnavailable
from .providers import nordvpn, surfshark

log = logging.getLogger(__name__)

PROVIDERS = ("surfshark", "nordvpn")
MAX_BATCH = 50
_PROBE_CONCURRENCY = 8
_FAILURE_HINT = {
    "nordvpn": "Check the NordVPN service credentials (not the account e-mail/password).",
    "surfshark": "Check that the WireGuard key is registered in the Surfshark dashboard.",
}


class ServiceError(ValueError):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


@dataclass(slots=True)
class CreateResult:
    created: list[uuid.UUID] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)


def allocate_ports(used: Iterable[int], start: int, end: int, count: int) -> list[int]:
    taken = set(used)
    free: list[int] = []
    for port in range(start, end + 1):
        if port not in taken:
            free.append(port)
            if len(free) == count:
                break
    return free


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


@dataclass(frozen=True, slots=True)
class Country:
    name: str
    servers: int
    available: int


class ProxyManager:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.cipher = Cipher(settings.secret_key.get_secret_value())
        self.runtime = MihomoRuntime(settings.mihomo_run_dir)
        self.catalog = surfshark.SurfsharkCatalog()
        self._apply_lock = asyncio.Lock()
        self._wake = asyncio.Event()
        self._applied: AppliedState | None = None
        self._applied_fingerprint: str | None = None
        self.mihomo_error: str | None = None
        self._probe_semaphore = asyncio.Semaphore(_PROBE_CONCURRENCY)

    # ------------------------------------------------------------------ sources

    async def create_source(
        self,
        session: AsyncSession,
        provider: str,
        name: str,
        *,
        private_key: str | None = None,
        profile: str | None = None,
        username: str | None = None,
        password: str | None = None,
    ) -> Source:
        try:
            if provider == "surfshark":
                parsed = surfshark.parse_source(private_key, profile)
                secret = parsed.to_dict()
                fingerprint = parsed.public_key[:12]
            elif provider == "nordvpn":
                secret = nordvpn.parse_source(username, password)
                fingerprint = _fingerprint(str(secret["username"]))
            else:
                raise ServiceError("Unknown provider")
        except (surfshark.SurfsharkError, nordvpn.NordError) as error:
            raise ServiceError(str(error)) from None
        source = Source(
            provider=provider,
            name=name.strip() or provider,
            secret=self.cipher.encrypt_json(secret),
            fingerprint=fingerprint,
        )
        session.add(source)
        await session.commit()
        return source

    async def delete_source(self, session: AsyncSession, source_id: uuid.UUID) -> None:
        source = await session.get(Source, source_id)
        if source is None:
            raise ServiceError("Source not found", 404)
        await session.delete(source)
        await session.commit()
        self.wake()

    # ------------------------------------------------------------------ catalog

    async def countries(
        self, session: AsyncSession, provider: str, source_id: uuid.UUID | None
    ) -> list[Country]:
        # Units a source can hold one proxy on: Surfshark server IPs, Nord SOCKS5 hosts.
        units: list[tuple[str, str]]
        if provider == "surfshark":
            units = [
                (str(ip), peer.country)
                for peer in self.catalog.require().peers
                for ip in peer.ips or (peer.hostname,)
            ]
        elif provider == "nordvpn":
            units = [(s.hostname, s.country) for s in nordvpn.SERVERS]
        else:
            raise ServiceError("Unknown provider")
        used: set[str] = set()
        if source_id is not None:
            source = await session.get(Source, source_id)
            if source is not None and source.provider == "surfshark":
                # Sources sharing one WireGuard key share its server IPs.
                rows = await session.execute(
                    select(Proxy.endpoint, Proxy.server)
                    .join(Source)
                    .where(Source.provider == "surfshark", Source.fingerprint == source.fingerprint)
                )
                for endpoint, server in rows.tuples():
                    used.update((endpoint, server))
            elif source is not None:
                used = set(
                    await session.scalars(select(Proxy.server).where(Proxy.source_id == source_id))
                )
        totals: dict[str, list[int]] = {}
        for unit, country in units:
            entry = totals.setdefault(country, [0, 0])
            entry[0] += 1
            if unit not in used:
                entry[1] += 1
        return [Country(name, t[0], t[1]) for name, t in sorted(totals.items())]

    # ------------------------------------------------------------------ proxies

    async def create_proxies(
        self, session: AsyncSession, source_id: uuid.UUID, country: str, count: int
    ) -> CreateResult:
        if not 1 <= count <= MAX_BATCH:
            raise ServiceError(f"Count must be between 1 and {MAX_BATCH}")
        async with self._apply_lock:
            source = await session.get(Source, source_id)
            if source is None:
                raise ServiceError("Source not found", 404)
            existing = list(await session.scalars(select(Proxy)))
            used_servers = {p.server for p in existing if p.source_id == source_id}
            ports = allocate_ports(
                (p.port for p in existing),
                self.settings.port_range_start,
                self.settings.port_range_end,
                count,
            )
            secret = self.cipher.decrypt_json(source.secret)
            if source.provider == "surfshark":
                result = await self._create_surfshark(
                    session, source, secret, existing, country, count, ports
                )
            else:
                result = self._create_nord(
                    session, source, secret, used_servers, country, count, ports
                )
            await session.commit()
        self.wake()
        return result

    def _new_proxy(
        self,
        source: Source,
        *,
        server: str,
        country: str,
        city: str,
        port: int,
        endpoint: str = "",
        make_binding,  # noqa: ANN001 - callable(proxy_id, port, user, password) -> Binding
    ) -> Proxy:
        proxy_id = uuid.uuid4()
        username = "u" + random_token(11)
        password = random_token(24)
        try:
            binding: Binding = make_binding(proxy_id, port, username, password)
        except (ValidationError, MihomoConfigError) as error:
            raise ServiceError(f"Invalid tunnel parameters for {server}: {error}") from None
        short = server.split(".")[0]
        if endpoint:
            short = f"{short} {endpoint}"
        return Proxy(
            id=proxy_id,
            source_id=source.id,
            provider=source.provider,
            name=f"{source.name} · {short}",
            server=server,
            endpoint=endpoint,
            country=country,
            city=city,
            port=port,
            username=username,
            password=self.cipher.encrypt(password),
            binding=self.cipher.encrypt_json(binding_to_dict(binding)),
            status="pending",
        )

    async def _create_surfshark(
        self,
        session: AsyncSession,
        source: Source,
        secret: dict[str, object],
        existing: Sequence[Proxy],
        country: str,
        count: int,
        ports: list[int],
    ) -> CreateResult:
        try:
            params = surfshark.SurfsharkSource.from_dict(secret)
            snapshot = self.catalog.require()
        except surfshark.SurfsharkError as error:
            raise ServiceError(str(error), 503) from None
        # A WireGuard key may hold one session per server IP: skip IPs this key already uses
        # (also across sources that share the same key).
        used_endpoints: set[str] = set()
        for proxy in existing:
            if proxy.provider != "surfshark":
                continue
            data = self.cipher.decrypt_json(proxy.binding)
            if data.get("private_key") == params.private_key:
                used_endpoints.add(str(data.get("endpoint")))
        peers = [p for p in snapshot.peers if p.country.casefold() == country.casefold()]
        live = await asyncio.gather(*(surfshark.resolve_peer(p.hostname) for p in peers))
        queues = [
            [ip for ip in surfshark.peer_endpoints(peer, ips) if str(ip) not in used_endpoints]
            for peer, ips in zip(peers, live, strict=True)
        ]
        # Spread the batch over the country's locations (cities, static servers) first.
        picks: list[tuple[surfshark.SurfsharkPeer, IPv4Address]] = []
        while len(picks) < min(count, len(ports)) and any(queues):
            for peer, queue in zip(peers, queues, strict=True):
                while queue and str(queue[0]) in used_endpoints:
                    queue.pop(0)
                if queue and len(picks) < count:
                    endpoint = queue.pop(0)
                    used_endpoints.add(str(endpoint))
                    picks.append((peer, endpoint))

        result = CreateResult()
        for (peer, endpoint), port in zip(picks, ports, strict=False):

            def make(pid, lport, user, pwd, peer=peer, endpoint=endpoint):  # noqa: ANN001
                return WireguardBinding(
                    proxy_id=pid,
                    listen_port=lport,
                    username=SecretStr(user),
                    password=SecretStr(pwd),
                    endpoint=endpoint,
                    endpoint_port=params.port,
                    address=params.address,
                    dns=params.dns,
                    private_key=SecretStr(params.private_key),
                    public_key=SecretStr(peer.public_key),
                    mtu=params.mtu,
                    keepalive=params.keepalive,
                )

            proxy = self._new_proxy(
                source,
                server=peer.hostname,
                country=peer.country,
                city=peer.city,
                port=port,
                endpoint=str(endpoint),
                make_binding=make,
            )
            session.add(proxy)
            result.created.append(proxy.id)
        missing = count - len(result.created)
        if missing:
            reason = (
                "no free ports left in the pool"
                if len(ports) < count
                else "not enough unused server IPs in this country"
            )
            result.failed.extend([reason] * missing)
        return result

    def _create_nord(
        self,
        session: AsyncSession,
        source: Source,
        secret: dict[str, object],
        used_servers: set[str],
        country: str,
        count: int,
        ports: list[int],
    ) -> CreateResult:
        candidates = [
            s
            for s in nordvpn.SERVERS
            if s.country.casefold() == country.casefold() and s.hostname not in used_servers
        ]
        result = CreateResult()
        for server, port in zip(candidates[:count], ports, strict=False):

            def make(pid, lport, user, pwd, server=server):  # noqa: ANN001
                return Socks5Binding(
                    proxy_id=pid,
                    listen_port=lport,
                    username=SecretStr(user),
                    password=SecretStr(pwd),
                    server=server.hostname,
                    server_port=server.port,
                    upstream_username=SecretStr(str(secret["username"])),
                    upstream_password=SecretStr(str(secret["password"])),
                )

            proxy = self._new_proxy(
                source,
                server=server.hostname,
                country=server.country,
                city=server.city,
                port=port,
                make_binding=make,
            )
            session.add(proxy)
            result.created.append(proxy.id)
        missing = count - len(result.created)
        if missing:
            reason = (
                "no free ports left in the pool"
                if len(ports) < min(count, len(candidates))
                else "not enough unused NordVPN servers in this country"
            )
            result.failed.extend([reason] * missing)
        return result

    async def rename_proxy(self, session: AsyncSession, proxy_id: uuid.UUID, name: str) -> Proxy:
        proxy = await session.get(Proxy, proxy_id)
        if proxy is None:
            raise ServiceError("Proxy not found", 404)
        proxy.name = name.strip()[:120] or proxy.name
        await session.commit()
        return proxy

    async def delete_proxies(self, session: AsyncSession, ids: Sequence[uuid.UUID]) -> int:
        rows = list(await session.scalars(select(Proxy).where(Proxy.id.in_(ids))))
        for row in rows:
            await session.delete(row)
        await session.commit()
        self.wake()
        return len(rows)

    def password(self, proxy: Proxy) -> str:
        return self.cipher.decrypt(proxy.password)

    # ------------------------------------------------------------------ runtime

    def wake(self) -> None:
        self._wake.set()

    async def reconcile(self) -> bool:
        """Make Mihomo match the database. Returns True if a new config was applied."""
        async with self._apply_lock:
            async with SessionLocal() as session:
                rows = list(await session.scalars(select(Proxy).order_by(Proxy.id)))
            bindings: list[Binding] = []
            for row in rows:
                try:
                    bindings.append(binding_from_dict(self.cipher.decrypt_json(row.binding)))
                except (ValueError, MihomoConfigError) as error:
                    log.error("Skipping proxy %s with unreadable binding: %s", row.id, error)
            fingerprint = hashlib.sha256(
                ",".join(f"{b.proxy_id}:{b.listen_port}" for b in bindings).encode()
            ).hexdigest()
            if fingerprint == self._applied_fingerprint and await self.runtime.is_current(
                self._applied
            ):
                return False
            try:
                self._applied = await self.runtime.apply(bindings)
            except (MihomoUnavailable, MihomoConfigError) as error:
                self._applied = None
                self._applied_fingerprint = None
                self.mihomo_error = str(error)
                log.warning("Mihomo apply failed: %s", error)
                return False
            self._applied_fingerprint = fingerprint
            self.mihomo_error = None
            log.info("Mihomo applied %d proxies", len(bindings))
            return True

    async def check(
        self, ids: Sequence[uuid.UUID] | None = None, only_pending: bool = False
    ) -> None:
        async with SessionLocal() as session:
            query = select(Proxy)
            if ids is not None:
                query = query.where(Proxy.id.in_(ids))
            if only_pending:
                query = query.where(Proxy.status == "pending")
            rows = list(await session.scalars(query))
            await asyncio.gather(*(self._check_one(row) for row in rows))
            await session.commit()

    async def _check_one(self, row: Proxy) -> None:
        async with self._probe_semaphore:
            if self._applied is None:
                row.status = "pending" if row.status == "pending" else "failed"
                row.error = f"Mihomo is not ready: {self.mihomo_error or 'starting'}"
                row.checked_at = utcnow()
                return
            result = await probe(
                self.settings.mihomo_host,
                row.port,
                row.username,
                self.password(row),
                self.settings.probe_url,
            )
        row.checked_at = utcnow()
        row.latency_ms = result.latency_ms
        if result.exit_ip is not None:
            row.status = "ready"
            row.exit_ip = result.exit_ip
            row.error = None
        else:
            row.status = "failed"
            row.error = result.error
            if result.exit_ip is None and result.latency_ms is None:
                row.error = f"{result.error}. {_FAILURE_HINT.get(row.provider, '')}".strip()

    async def backfill_endpoints(self) -> None:
        """Fill `endpoint` for Surfshark proxies created before it was stored."""
        async with SessionLocal() as session:
            rows = await session.scalars(
                select(Proxy).where(Proxy.provider == "surfshark", Proxy.endpoint == "")
            )
            changed = 0
            for proxy in rows:
                endpoint = self.cipher.decrypt_json(proxy.binding).get("endpoint")
                if endpoint:
                    proxy.endpoint = str(endpoint)
                    changed += 1
            if changed:
                await session.commit()
                log.info("Stored server IP for %d existing proxies", changed)

    async def run_forever(self) -> None:
        interval = self.settings.reconcile_interval_seconds
        check_every = timedelta(seconds=self.settings.check_interval_seconds)
        last_full_check = utcnow() - check_every
        while True:
            try:
                applied = await self.reconcile()
                if self._applied is not None:
                    if applied or utcnow() - last_full_check >= check_every:
                        await self.check()
                        last_full_check = utcnow()
                    else:
                        await self.check(only_pending=True)
            except asyncio.CancelledError:
                raise
            except Exception:  # keep the loop alive whatever happens
                log.exception("Reconcile loop iteration failed")
            self._wake.clear()
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=interval)
            except TimeoutError:
                pass
