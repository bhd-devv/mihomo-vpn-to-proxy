"""Proxy lifecycle: sources, creation, Mihomo reconciliation and health checks."""

import asyncio
import hashlib
import json
import logging
import random
import uuid
from collections.abc import Iterable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address

from pydantic import SecretStr, ValidationError
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import Settings
from .crypto import Cipher, random_token
from .db import Event, Proxy, SessionLocal, Source, utcnow
from .mihomo.config import (
    Binding,
    MihomoConfigError,
    Socks5Binding,
    WireguardBinding,
    binding_from_dict,
    binding_to_dict,
)
from .mihomo.probe import ProbeResult, internet_available, probe
from .mihomo.runtime import AppliedState, MihomoRuntime, MihomoUnavailable
from .providers import nordlynx, nordvpn, surfshark

log = logging.getLogger(__name__)

PROVIDERS = ("surfshark", "nordvpn", "nordvpn_wg")
MAX_BATCH = 50
_PROBE_CONCURRENCY = 8
_CHECK_TICK_SECONDS = 5  # how often the check loop looks for due re-checks
_EVENT_RETENTION = timedelta(days=30)
_FAILURE_HINT = {
    "nordvpn": "Check the NordVPN service credentials (not the account e-mail/password).",
    "surfshark": "Check that the WireGuard key is registered in the Surfshark dashboard.",
    "nordvpn_wg": "Check that the NordVPN subscription is active and the NordLynx key is current.",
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


def _auto_name(source_name: str, server: str, endpoint: str) -> str:
    short = server.split(".")[0]
    return f"{source_name} · {short} {endpoint}" if endpoint else f"{source_name} · {short}"


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


@dataclass(frozen=True, slots=True)
class Country:
    name: str
    servers: int
    available: int
    virtual: bool = False  # every location in the country is virtual


def _activation(row: Proxy) -> datetime:
    return row.activate_at or row.created_at or utcnow()


def _due(row: Proxy, recheck_before: datetime) -> bool:
    """New proxies, and failed ones whose last check is older than the re-check delay."""
    if row.status == "pending":
        return True
    return (
        row.status == "failed"
        and row.failures >= 1
        and (row.checked_at is None or row.checked_at <= recheck_before)
    )


def _event(kind: str, row: Proxy | None, **data: object) -> Event:
    return Event(
        id=uuid.uuid4(),
        kind=kind,
        proxy_id=row.id if row else None,
        proxy_name=row.name if row else "",
        data=json.dumps(data, default=str),
        created_at=utcnow(),
        read=False,
    )


def _port(proxy: Proxy) -> int:
    return proxy.port


class ProxyManager:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.cipher = Cipher(settings.secret_key.get_secret_value())
        self.runtime = MihomoRuntime(settings.mihomo_run_dir)
        self.catalog = surfshark.SurfsharkCatalog()
        self.nord_catalog = nordvpn.NordCatalog()
        self.nordlynx_catalog = nordlynx.NordLynxCatalog()
        self._apply_lock = asyncio.Lock()
        self._wake = asyncio.Event()
        self._applied: AppliedState | None = None
        self._applied_fingerprint: str | None = None
        self.mihomo_error: str | None = None
        self._probe_semaphore = asyncio.Semaphore(_PROBE_CONCURRENCY)
        self._next_activation: datetime | None = None
        self._check_now = asyncio.Event()
        self._full_check_due = False
        self._outage = False  # reported once when it starts and once when it ends
        # Proxies the current Mihomo boot may run. After Mihomo starts empty the rest are
        # added one by one (`_restore_at` is when the next one goes in).
        self._live: set[uuid.UUID] = set()
        self._live_boot: uuid.UUID | None = None
        self._restore_at: datetime | None = None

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
        token: str | None = None,
    ) -> Source:
        try:
            if provider == "surfshark":
                parsed = surfshark.parse_source(private_key, profile)
                secret = parsed.to_dict()
                fingerprint = parsed.public_key[:12]
            elif provider == "nordvpn":
                secret = nordvpn.parse_source(username, password)
                fingerprint = _fingerprint(str(secret["username"]))
            elif provider == "nordvpn_wg":
                secret = await nordlynx.parse_source(token, private_key)
                fingerprint = nordlynx.public_key(str(secret["private_key"]))[:12]
            else:
                raise ServiceError("Unknown provider")
        except (surfshark.SurfsharkError, nordvpn.NordError, nordlynx.NordLynxError) as error:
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
        # Units a source can hold one proxy on: Surfshark server IPs, Nord SOCKS5 hosts,
        # NordLynx server IPs.
        units: list[tuple[str, str]]
        physical: set[str] = set()
        if provider == "surfshark":
            peers = self.catalog.require().peers
            physical = {p.country for p in peers if not p.virtual}
            units = [(str(ip), p.country) for p in peers for ip in p.ips or (p.hostname,)]
        elif provider == "nordvpn":
            units = [(s.hostname, s.country) for s in self.nord_catalog.snapshot.servers]
        elif provider == "nordvpn_wg":
            try:
                servers = self.nordlynx_catalog.require().servers
            except nordlynx.NordLynxError as error:
                raise ServiceError(str(error), 503) from None
            units = [(str(s.ip), s.country) for s in servers]
        else:
            raise ServiceError("Unknown provider")
        used: set[str] = set()
        if source_id is not None:
            source = await session.get(Source, source_id)
            if source is not None:
                # Sources with the same key / credentials share its servers.
                rows = await session.execute(
                    select(Proxy.endpoint, Proxy.server)
                    .join(Source)
                    .where(
                        Source.provider == source.provider,
                        Source.fingerprint == source.fingerprint,
                    )
                )
                for endpoint, server in rows.tuples():
                    used.update((endpoint, server))
        totals: dict[str, list[int]] = {}
        for unit, country in units:
            entry = totals.setdefault(country, [0, 0])
            entry[0] += 1
            if unit not in used:
                entry[1] += 1
        return [
            Country(name, t[0], t[1], provider == "surfshark" and name not in physical)
            for name, t in sorted(totals.items())
        ]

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
            same_credentials = set(
                await session.scalars(
                    select(Source.id).where(
                        Source.provider == source.provider,
                        Source.fingerprint == source.fingerprint,
                    )
                )
            )
            used_servers = {p.server for p in existing if p.source_id in same_credentials}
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
            elif source.provider == "nordvpn_wg":
                used_endpoints = {
                    p.endpoint or p.server for p in existing if p.source_id in same_credentials
                }
                result = self._create_nordlynx(
                    session, source, secret, used_endpoints, country, count, ports
                )
            else:
                result = self._create_nord(
                    session, source, secret, used_servers, country, count, ports
                )
            self._schedule(
                existing, sorted((o for o in session.new if isinstance(o, Proxy)), key=_port)
            )
            await session.commit()
        self.wake()
        return result

    def _schedule(self, existing: Sequence[Proxy], new: Sequence[Proxy]) -> None:
        """Give new proxies staggered activation times after the latest scheduled one."""
        low = self.settings.create_delay_min_seconds
        high = self.settings.create_delay_max_seconds
        now = utcnow()
        last = max((p.activate_at for p in existing if p.activate_at), default=None)
        for proxy in new:
            at = (
                now
                if last is None
                else max(now, last + timedelta(seconds=random.uniform(low, high)))
            )
            proxy.status = "queued"
            proxy.activate_at = at
            last = at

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
        return Proxy(
            id=proxy_id,
            source_id=source.id,
            provider=source.provider,
            name=_auto_name(source.name, server, endpoint),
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
        # Least loaded locations first (load is known when the catalog came from the API).
        peers = sorted(
            (p for p in snapshot.peers if p.country.casefold() == country.casefold()),
            key=lambda p: (p.load is None, p.load or 0, p.hostname),
        )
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
        # One proxy per SOCKS5 server per set of credentials, least loaded servers first.
        candidates = sorted(
            (
                s
                for s in self.nord_catalog.snapshot.servers
                if s.country.casefold() == country.casefold() and s.hostname not in used_servers
            ),
            key=lambda s: (s.load is None, s.load or 0, s.hostname),
        )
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

    def _create_nordlynx(
        self,
        session: AsyncSession,
        source: Source,
        secret: dict[str, object],
        used_endpoints: set[str],
        country: str,
        count: int,
        ports: list[int],
    ) -> CreateResult:
        try:
            snapshot = self.nordlynx_catalog.require()
        except nordlynx.NordLynxError as error:
            raise ServiceError(str(error), 503) from None
        # One tunnel per server per key, least loaded servers first, spread over cities.
        candidates = sorted(
            (
                s
                for s in snapshot.servers
                if s.country.casefold() == country.casefold() and str(s.ip) not in used_endpoints
            ),
            key=lambda s: (s.load is None, s.load or 0, s.hostname),
        )
        by_city: dict[str, list[nordlynx.NordLynxServer]] = {}
        for server in candidates:
            by_city.setdefault(server.city, []).append(server)
        picks: list[nordlynx.NordLynxServer] = []
        queues = list(by_city.values())
        while len(picks) < min(count, len(ports)) and any(queues):
            for queue in queues:
                if queue and len(picks) < min(count, len(ports)):
                    picks.append(queue.pop(0))
        private_key = str(secret["private_key"])
        result = CreateResult()
        for server, port in zip(picks, ports, strict=False):

            def make(pid, lport, user, pwd, server=server):  # noqa: ANN001
                return WireguardBinding(
                    proxy_id=pid,
                    listen_port=lport,
                    username=SecretStr(user),
                    password=SecretStr(pwd),
                    endpoint=server.ip,
                    endpoint_port=nordlynx.PORT,
                    address=nordlynx.ADDRESS,
                    dns=nordlynx.DNS,
                    private_key=SecretStr(private_key),
                    public_key=SecretStr(server.public_key),
                    mtu=nordlynx.MTU,
                    keepalive=nordlynx.KEEPALIVE,
                )

            proxy = self._new_proxy(
                source,
                server=server.hostname,
                country=server.country,
                city=server.city,
                port=port,
                endpoint=str(server.ip),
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
                now = utcnow()
                due = [r for r in rows if r.status == "queued" and _activation(r) <= now]
                for row in due:
                    row.status = "pending"
                if due:
                    await session.commit()
                    log.info("Activating %d queued proxies", len(due))
            waiting = [_activation(r) for r in rows if r.status == "queued"]
            rows = [r for r in rows if r.status != "queued"]
            decoded: dict[uuid.UUID, Binding] = {}
            for row in sorted(rows, key=_port):
                try:
                    decoded[row.id] = binding_from_dict(self.cipher.decrypt_json(row.binding))
                except (ValueError, MihomoConfigError) as error:
                    log.error("Skipping proxy %s with unreadable binding: %s", row.id, error)
            try:
                live = await self._live_set(decoded, {r.id for r in due}, now)
            except MihomoUnavailable as error:
                self._applied = None
                self._applied_fingerprint = None
                self.mihomo_error = str(error)
                log.warning("Mihomo is not available: %s", error)
                return False
            if self._restore_at is not None:
                waiting.append(self._restore_at)
            self._next_activation = min(waiting, default=None)
            bindings = [b for pid, b in decoded.items() if pid in live]
            # Covers the tunnel parameters too, so a proxy moved to another server re-applies.
            fingerprint = hashlib.sha256(
                json.dumps(
                    [binding_to_dict(b) for b in bindings], sort_keys=True, default=str
                ).encode()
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

    async def _live_set(
        self, decoded: dict[uuid.UUID, Binding], activated: set[uuid.UUID], now: datetime
    ) -> set[uuid.UUID]:
        """Which proxies go into Mihomo now; after a Mihomo start, existing ones come back
        one by one with a random pause, like new proxies are activated."""
        boot = self.runtime.boot_id()
        if boot != self._live_boot:
            # A new Mihomo (or a fresh API): keep whatever it already runs, restore the rest.
            running = await self.runtime.running_outbounds(boot)
            self._live = {pid for pid, b in decoded.items() if b.outbound_name in running}
            self._live_boot = boot
            self._restore_at = now
            missing = len(decoded) - len(self._live)
            if missing:
                log.info("Mihomo started: restoring %d proxies one by one", missing)
        # Just activated (new, already staggered) proxies go in at once.
        self._live = {pid for pid in self._live | activated if pid in decoded}
        restoring = [pid for pid in decoded if pid not in self._live]
        if restoring and self._restore_at is not None and now >= self._restore_at:
            self._live.add(restoring.pop(0))
            log.info("Restored a proxy, %d left", len(restoring))
            self._restore_at = now + timedelta(
                seconds=random.uniform(
                    self.settings.restore_delay_min_seconds,
                    self.settings.restore_delay_max_seconds,
                )
            )
        if not restoring:
            self._restore_at = None
        return self._live

    async def check(self, ids: Sequence[uuid.UUID] | None = None, only_due: bool = False) -> None:
        """Probe proxies; move ones that stopped working to another server.

        `only_due` limits the run to new proxies and failed ones waiting for a quick re-check.
        """
        settings = self.settings
        async with SessionLocal() as session:
            query = select(Proxy)
            if ids is not None:
                query = query.where(Proxy.id.in_(ids))
            # Proxies still waiting to be restored into Mihomo are not checked yet.
            rows = [
                r
                for r in await session.scalars(query)
                if r.status != "queued" and (self._live_boot is None or r.id in self._live)
            ]
            if only_due:
                recheck_before = utcnow() - timedelta(seconds=settings.recheck_after_seconds)
                rows = [r for r in rows if _due(r, recheck_before)]
            if not rows:
                return
            results = await asyncio.gather(*(self._probe_row(row) for row in rows))
            failed = [r for r, res in zip(rows, results, strict=True) if res and not res.exit_ip]
            # Nothing works at all: the problem is on our side, not at the VPN servers.
            outage = bool(failed) and (
                (len(rows) >= 3 and len(failed) == len(rows))
                or not await internet_available(self._probe_urls())
            )
            events: list[Event] = []
            for row, result in zip(rows, results, strict=True):
                if result is not None:
                    events += self._record(row, result, outage)
            events += self._outage_events(results, outage, len(rows))
            # A proxy is reported down once, when its failures reach the move threshold.
            down = [r for r in failed if not outage and r.failures == settings.failures_before_move]
            movable = [r for r in down if r.last_ok_at is not None and r.moves < settings.max_moves]
            moved = await self._move_all(session, movable) if movable else {}
            events += [self._down_event(row, moved.get(row.id)) for row in down]
            session.add_all(events)
            cutoff = utcnow() - _EVENT_RETENTION
            await session.execute(delete(Event).where(Event.created_at < cutoff))
            await session.commit()
        if moved:
            self.wake()

    def _down_event(self, row: Proxy, moved_from: tuple[str, str, str] | None) -> Event:
        """The event for a proxy that just stopped passing traffic: moved, or why not."""
        if moved_from is not None:
            server, endpoint, error = moved_from
            return _event(
                "moved",
                row,
                from_server=server,
                from_endpoint=endpoint,
                to_server=row.server,
                to_endpoint=row.endpoint,
                error=error,
            )
        if row.last_ok_at is None:
            reason = "never_worked"
        elif self.settings.max_moves == 0:
            reason = "moves_disabled"
        elif "No other free server" in (row.error or ""):
            reason = "no_free_server"
        else:
            reason = "moves_exhausted"
        return _event("down", row, reason=reason, error=row.error or "")

    def _outage_events(
        self, results: Sequence[ProbeResult | None], outage: bool, checked: int
    ) -> list[Event]:
        if outage and not self._outage:
            self._outage = True
            return [_event("outage", None, proxies=checked)]
        if self._outage and not outage and any(r and r.exit_ip for r in results):
            self._outage = False
            return [_event("outage_over", None)]
        return []

    def _probe_urls(self) -> list[str]:
        urls = [self.settings.probe_url, self.settings.probe_fallback_url]
        return [u for u in dict.fromkeys(urls) if u]

    async def _probe_row(self, row: Proxy) -> ProbeResult | None:
        async with self._probe_semaphore:
            if self._applied is None:
                row.status = "pending" if row.status == "pending" else "failed"
                row.error = f"Mihomo is not ready: {self.mihomo_error or 'starting'}"
                row.checked_at = utcnow()
                return None
            return await probe(
                self.settings.mihomo_host,
                row.port,
                row.username,
                self.password(row),
                self._probe_urls(),
            )

    def _record(self, row: Proxy, result: ProbeResult, outage: bool) -> list[Event]:
        """Store a probe result; return the events it causes (recovery, new exit IP)."""
        row.checked_at = utcnow()
        row.latency_ms = result.latency_ms
        events: list[Event] = []
        if result.exit_ip is not None:
            if row.status == "failed" and row.failures >= self.settings.failures_before_move:
                events.append(
                    _event("recovered", row, exit_ip=result.exit_ip, since=row.last_ok_at)
                )
            if row.last_exit_ip and row.last_exit_ip != result.exit_ip:
                events.append(_event("ip_changed", row, old=row.last_exit_ip, new=result.exit_ip))
            row.last_exit_ip = result.exit_ip
            row.status = "ready"
            row.exit_ip = result.exit_ip
            row.error = None
            row.failures = 0
            row.moves = 0
            row.last_ok_at = row.checked_at
            return events
        row.status = "failed"
        if outage:
            row.error = (
                f"{result.error}. The server itself has no internet access or Mihomo is down; "
                "not moving proxies."
            )
            return events
        row.failures += 1
        row.error = result.error
        if result.latency_ms is None:
            hint = _FAILURE_HINT.get(row.provider, "")
            if row.moves:
                hint = f"Moving to another server did not help. {hint}"
            row.error = f"{result.error}. {hint}".strip()
        return events

    async def _move_all(
        self, session: AsyncSession, rows: Sequence[Proxy]
    ) -> dict[uuid.UUID, tuple[str, str, str]]:
        """Move each row to a free server; return the moved ones' old server, IP and error."""
        async with self._apply_lock:
            sources = {s.id: s for s in await session.scalars(select(Source))}
            everything = list(await session.scalars(select(Proxy)))
            moved: dict[uuid.UUID, tuple[str, str, str]] = {}
            for row in rows:
                source = sources.get(row.source_id)
                if source is None:
                    continue
                same = {
                    s.id
                    for s in sources.values()
                    if s.provider == source.provider and s.fingerprint == source.fingerprint
                }
                taken = {p.endpoint or p.server for p in everything if p.source_id in same}
                old = f"{row.server} {row.endpoint}".strip()
                before = (row.server, row.endpoint, row.error or "")
                if await self._move(row, source, taken):
                    moved[row.id] = before
                    log.info(
                        "Proxy %s moved from %s to %s %s", row.id, old, row.server, row.endpoint
                    )
                else:
                    row.moves = self.settings.max_moves  # nowhere to go: stop trying
                    row.error = f"{row.error} No other free server in {row.country}."
            return moved

    async def _move(self, row: Proxy, source: Source, taken: set[str]) -> bool:
        """Point the proxy at another server of the same country; port and login stay."""
        binding = binding_from_dict(self.cipher.decrypt_json(row.binding))
        old_name = _auto_name(source.name, row.server, row.endpoint)
        if row.provider == "nordvpn_wg" and isinstance(binding, WireguardBinding):
            lynx = self._next_nordlynx(row, taken)
            if lynx is None:
                return False
            update = {"endpoint": lynx.ip, "public_key": SecretStr(lynx.public_key)}
            server, endpoint, city = lynx.hostname, str(lynx.ip), lynx.city
        elif isinstance(binding, WireguardBinding):
            target = await self._next_surfshark(row, taken)
            if target is None:
                return False
            peer, ip = target
            update = {"endpoint": ip, "public_key": SecretStr(peer.public_key)}
            server, endpoint, city = peer.hostname, str(ip), peer.city
        else:
            nord = self._next_nord(row, taken)
            if nord is None:
                return False
            update = {"server": nord.hostname, "server_port": nord.port}
            server, endpoint, city = nord.hostname, "", nord.city
        try:
            moved = binding_from_dict(binding_to_dict(binding.model_copy(update=update)))
        except (ValidationError, MihomoConfigError, ValueError) as error:
            log.warning("Cannot move proxy %s to %s: %s", row.id, server, error)
            return False
        if row.name == old_name:
            row.name = _auto_name(source.name, server, endpoint)
        row.binding = self.cipher.encrypt_json(binding_to_dict(moved))
        row.server, row.endpoint, row.city = server, endpoint, city
        row.status = "pending"
        row.failures = 0
        row.moves += 1
        row.exit_ip = None
        row.error = None
        return True

    async def _next_surfshark(
        self, row: Proxy, taken: set[str]
    ) -> tuple[surfshark.SurfsharkPeer, IPv4Address] | None:
        snapshot = self.catalog.snapshot
        if snapshot is None:
            return None
        # Same location first (another server behind it), then the least loaded others.
        peers = sorted(
            (p for p in snapshot.peers if p.country.casefold() == row.country.casefold()),
            key=lambda p: (p.hostname != row.server, p.load is None, p.load or 0, p.hostname),
        )
        for peer in peers:
            live = await surfshark.resolve_peer(peer.hostname)
            for ip in surfshark.peer_endpoints(peer, live):
                if str(ip) not in taken:
                    return peer, ip
        return None

    def _next_nord(self, row: Proxy, taken: set[str]) -> nordvpn.NordServer | None:
        candidates = [
            s
            for s in self.nord_catalog.snapshot.servers
            if s.country.casefold() == row.country.casefold() and s.hostname not in taken
        ]
        candidates.sort(key=lambda s: (s.city != row.city, s.load is None, s.load or 0, s.hostname))
        return candidates[0] if candidates else None

    def _next_nordlynx(self, row: Proxy, taken: set[str]) -> nordlynx.NordLynxServer | None:
        snapshot = self.nordlynx_catalog.snapshot
        if snapshot is None:
            return None
        candidates = [
            s
            for s in snapshot.servers
            if s.country.casefold() == row.country.casefold() and str(s.ip) not in taken
        ]
        candidates.sort(key=lambda s: (s.city != row.city, s.load is None, s.load or 0, s.hostname))
        return candidates[0] if candidates else None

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
        """Keep Mihomo in sync (and go-live queued proxies on time) and check proxies.

        Two loops, so slow probes of dead tunnels never delay applying or activating proxies.
        """
        checks = asyncio.create_task(self._check_loop())
        try:
            await self._reconcile_loop()
        finally:
            checks.cancel()
            with suppress(asyncio.CancelledError):
                await checks

    async def _reconcile_loop(self) -> None:
        interval = self.settings.reconcile_interval_seconds
        while True:
            self._wake.clear()  # before the work, so a wake() during it is not lost
            try:
                if await self.reconcile():
                    self._full_check_due = True
                    self._check_now.set()
            except asyncio.CancelledError:
                raise
            except Exception:  # keep the loop alive whatever happens
                log.exception("Reconcile loop iteration failed")
            timeout = float(interval)
            if self._next_activation is not None:
                until = (self._next_activation - utcnow()).total_seconds()
                timeout = min(timeout, max(0.2, until))
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=timeout)
            except TimeoutError:
                pass

    async def _check_loop(self) -> None:
        check_every = timedelta(seconds=self.settings.check_interval_seconds)
        last_full_check = utcnow() - check_every
        while True:
            self._check_now.clear()
            try:
                if self._applied is not None:
                    if self._full_check_due or utcnow() - last_full_check >= check_every:
                        self._full_check_due = False
                        last_full_check = utcnow()
                        await self.check()
                    else:
                        await self.check(only_due=True)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Check loop iteration failed")
            try:
                await asyncio.wait_for(self._check_now.wait(), timeout=_CHECK_TICK_SECONDS)
            except TimeoutError:
                pass
