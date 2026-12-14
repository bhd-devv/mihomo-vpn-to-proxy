import asyncio
import json
import logging
import uuid
from contextlib import asynccontextmanager, suppress
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .auth import check_credentials, issue_token, require_user
from .config import Settings, get_settings
from .db import Event, Proxy, Source, get_session
from .schemas import (
    CountriesOut,
    CountryOut,
    CreateProxiesIn,
    CreateProxiesOut,
    EventOut,
    EventsOut,
    IdsIn,
    LoginIn,
    LoginOut,
    Provider,
    ProxyOut,
    ProxyRename,
    SourceIn,
    SourceOut,
    StatusOut,
)
from .services import ProxyManager, ServiceError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)


@asynccontextmanager
async def lifespan(app: FastAPI):
    manager = ProxyManager(get_settings())
    app.state.manager = manager
    await _load_catalogs(manager)
    await manager.backfill_endpoints()
    loop = asyncio.create_task(manager.run_forever())
    catalog_retry = asyncio.create_task(_retry_catalog(manager))
    try:
        yield
    finally:
        for task in (loop, catalog_retry):
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task


async def _load_catalogs(manager: ProxyManager) -> None:
    await asyncio.gather(
        manager.catalog.load(), manager.nord_catalog.load(), manager.nordlynx_catalog.load()
    )


async def _retry_catalog(manager: ProxyManager) -> None:
    while True:
        loaded = (
            manager.catalog.snapshot is not None
            and manager.nord_catalog.loaded
            and manager.nordlynx_catalog.snapshot is not None
        )
        await asyncio.sleep(3600 if loaded else 60)
        await _load_catalogs(manager)


app = FastAPI(title="VPN Proxy Manager", lifespan=lifespan, docs_url=None, redoc_url=None)


@app.exception_handler(ServiceError)
async def _service_error(_: Request, exc: ServiceError) -> JSONResponse:
    return JSONResponse({"detail": str(exc)}, status_code=exc.status)


def manager_dep(request: Request) -> ProxyManager:
    return request.app.state.manager


Session = Annotated[AsyncSession, Depends(get_session)]
Manager = Annotated[ProxyManager, Depends(manager_dep)]


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/auth/login", response_model=LoginOut)
async def login(data: LoginIn, settings: Annotated[Settings, Depends(get_settings)]) -> LoginOut:
    if not check_credentials(settings, data.username, data.password):
        await asyncio.sleep(1)  # slow down brute force
        raise HTTPException(401, "Invalid username or password")
    token, ttl = issue_token(settings)
    return LoginOut(token=token, expires_in=ttl)


api = APIRouter(dependencies=[Depends(require_user)])


@api.get("/status", response_model=StatusOut)
async def get_status(manager: Manager) -> StatusOut:
    s = manager.settings
    return StatusOut(
        mihomo_ready=manager._applied is not None,
        mihomo_error=manager.mihomo_error,
        proxy_host=s.proxy_host,
        port_range=(s.port_range_start, s.port_range_end),
        surfshark_catalog=manager.catalog.snapshot is not None,
    )


# ------------------------------------------------------------------ sources


@api.get("/sources", response_model=list[SourceOut])
async def list_sources(session: Session) -> list[SourceOut]:
    counts = dict(
        (await session.execute(select(Proxy.source_id, func.count()).group_by(Proxy.source_id)))
        .tuples()
        .all()
    )
    sources = await session.scalars(select(Source).order_by(Source.created_at))
    return [
        SourceOut(
            id=s.id,
            provider=s.provider,  # type: ignore[arg-type]
            name=s.name,
            fingerprint=s.fingerprint,
            created_at=s.created_at,
            proxies=counts.get(s.id, 0),
        )
        for s in sources
    ]


@api.post("/sources", response_model=SourceOut, status_code=201)
async def create_source(data: SourceIn, session: Session, manager: Manager) -> SourceOut:
    source = await manager.create_source(
        session,
        data.provider,
        data.name,
        private_key=data.private_key,
        profile=data.profile,
        username=data.username,
        password=data.password,
        token=data.token,
    )
    return SourceOut(
        id=source.id,
        provider=data.provider,
        name=source.name,
        fingerprint=source.fingerprint,
        created_at=source.created_at,
        proxies=0,
    )


@api.delete("/sources/{source_id}", status_code=204)
async def delete_source(source_id: uuid.UUID, session: Session, manager: Manager) -> Response:
    await manager.delete_source(session, source_id)
    return Response(status_code=204)


@api.get("/countries", response_model=CountriesOut)
async def countries(
    session: Session,
    manager: Manager,
    provider: Provider,
    source_id: uuid.UUID | None = None,
) -> CountriesOut:
    rows = await manager.countries(session, provider, source_id)
    snapshot = {
        "surfshark": manager.catalog.snapshot,
        "nordvpn": manager.nord_catalog.snapshot,
        "nordvpn_wg": manager.nordlynx_catalog.snapshot,
    }[provider]
    return CountriesOut(
        provider=provider,
        catalog_date=snapshot.updated_at.isoformat() if snapshot else None,
        catalog_source=snapshot.source if snapshot else None,
        countries=[
            CountryOut(name=c.name, servers=c.servers, available=c.available, virtual=c.virtual)
            for c in rows
        ],
    )


# ------------------------------------------------------------------ proxies


def _proxy_out(proxy: Proxy, source_name: str, manager: ProxyManager) -> ProxyOut:
    return ProxyOut(
        id=proxy.id,
        source_id=proxy.source_id,
        source_name=source_name,
        provider=proxy.provider,  # type: ignore[arg-type]
        name=proxy.name,
        server=proxy.server,
        endpoint=proxy.endpoint,
        country=proxy.country,
        city=proxy.city,
        host=manager.settings.proxy_host,
        port=proxy.port,
        username=proxy.username,
        password=manager.password(proxy),
        status=proxy.status,  # type: ignore[arg-type]
        activate_at=proxy.activate_at,
        exit_ip=proxy.exit_ip,
        latency_ms=proxy.latency_ms,
        error=proxy.error,
        checked_at=proxy.checked_at,
        created_at=proxy.created_at,
    )


async def _all_proxies(session: AsyncSession, manager: ProxyManager) -> list[ProxyOut]:
    rows = await session.execute(
        select(Proxy, Source.name).join(Source).order_by(Proxy.created_at, Proxy.port)
    )
    return [_proxy_out(p, name, manager) for p, name in rows.tuples()]


@api.get("/proxies", response_model=list[ProxyOut])
async def list_proxies(session: Session, manager: Manager) -> list[ProxyOut]:
    return await _all_proxies(session, manager)


@api.post("/proxies", response_model=CreateProxiesOut, status_code=201)
async def create_proxies(data: CreateProxiesIn, session: Session, manager: Manager):
    result = await manager.create_proxies(session, data.source_id, data.country, data.count)
    return CreateProxiesOut(created=result.created, failed=result.failed)


@api.patch("/proxies/{proxy_id}", response_model=ProxyOut)
async def rename_proxy(
    proxy_id: uuid.UUID, data: ProxyRename, session: Session, manager: Manager
) -> ProxyOut:
    proxy = await manager.rename_proxy(session, proxy_id, data.name)
    source = await session.get(Source, proxy.source_id)
    return _proxy_out(proxy, source.name if source else "", manager)


@api.post("/proxies/delete")
async def delete_proxies(data: IdsIn, session: Session, manager: Manager) -> dict[str, int]:
    return {"deleted": await manager.delete_proxies(session, data.ids)}


@api.post("/proxies/check")
async def check_proxies(data: IdsIn, manager: Manager) -> dict[str, bool]:
    await manager.reconcile()
    await manager.check(data.ids)
    return {"ok": True}


@api.get("/proxies/export", response_class=PlainTextResponse)
async def export_proxies(
    session: Session,
    manager: Manager,
    fmt: Annotated[str, Query(alias="format", pattern="^(socks5|http|plain)$")] = "socks5",
    status: Annotated[str | None, Query(pattern="^(queued|pending|ready|failed)$")] = None,
) -> str:
    lines = []
    for p in await _all_proxies(session, manager):
        if status and p.status != status:
            continue
        if fmt == "plain":
            lines.append(f"{p.host}:{p.port}:{p.username}:{p.password}")
        else:
            lines.append(f"{fmt}://{p.username}:{p.password}@{p.host}:{p.port}")
    return "\n".join(lines) + ("\n" if lines else "")


# ------------------------------------------------------------------ events


@api.get("/events", response_model=EventsOut)
async def list_events(
    session: Session, limit: Annotated[int, Query(ge=1, le=500)] = 100
) -> EventsOut:
    rows = await session.scalars(select(Event).order_by(Event.created_at.desc()).limit(limit))
    unread = await session.scalar(select(func.count()).select_from(Event).where(~Event.read))
    return EventsOut(
        events=[
            EventOut(
                id=e.id,
                created_at=e.created_at,
                kind=e.kind,
                proxy_id=e.proxy_id,
                proxy_name=e.proxy_name,
                data=json.loads(e.data or "{}"),
                read=e.read,
            )
            for e in rows
        ],
        unread=unread or 0,
    )


@api.post("/events/read")
async def read_events(session: Session) -> dict[str, int]:
    result = await session.execute(update(Event).where(~Event.read).values(read=True))
    await session.commit()
    return {"read": result.rowcount or 0}


@api.delete("/events/{event_id}")
async def delete_event(event_id: uuid.UUID, session: Session) -> dict[str, int]:
    result = await session.execute(delete(Event).where(Event.id == event_id))
    await session.commit()
    return {"deleted": result.rowcount or 0}


@api.delete("/events")
async def clear_events(session: Session) -> dict[str, int]:
    result = await session.execute(delete(Event))
    await session.commit()
    return {"deleted": result.rowcount or 0}


app.include_router(api, prefix="/api")
