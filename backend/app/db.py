import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from .config import get_settings


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class Source(Base):
    __tablename__ = "sources"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    provider: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(120))
    secret: Mapped[str] = mapped_column(Text)  # encrypted JSON
    fingerprint: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    proxies: Mapped[list["Proxy"]] = relationship(
        back_populates="source", cascade="all, delete-orphan", passive_deletes=True
    )


class Proxy(Base):
    __tablename__ = "proxies"
    # One proxy per server IP (Surfshark) or SOCKS5 host (Nord, endpoint "") per source.
    __table_args__ = (
        UniqueConstraint("source_id", "server", "endpoint", name="uq_proxy_source_endpoint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sources.id", ondelete="CASCADE"), index=True
    )
    provider: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(120))
    server: Mapped[str] = mapped_column(String(253))
    endpoint: Mapped[str] = mapped_column(String(45), default="", server_default="")
    country: Mapped[str] = mapped_column(String(100))
    city: Mapped[str] = mapped_column(String(120), default="")
    port: Mapped[int] = mapped_column(Integer, unique=True)
    username: Mapped[str] = mapped_column(String(64))
    password: Mapped[str] = mapped_column(Text)  # encrypted
    binding: Mapped[str] = mapped_column(Text)  # encrypted JSON (Mihomo binding)

    # queued (waiting for activate_at, not in Mihomo yet) → pending → ready / failed
    status: Mapped[str] = mapped_column(String(16), default="pending")
    activate_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    exit_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    # Last exit IP ever seen; unlike exit_ip it survives moves, to report IP changes.
    last_exit_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Self-healing: failed checks in a row, moves to another server since it last worked.
    failures: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    moves: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    source: Mapped[Source] = relationship(back_populates="proxies")


class Event(Base):
    """A notification for the dashboard: a proxy moved, changed IP, went down or came back."""

    __tablename__ = "events"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    # moved | down | recovered | ip_changed | outage | outage_over
    kind: Mapped[str] = mapped_column(String(24))
    # No foreign key: the history stays after the proxy is deleted.
    proxy_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    proxy_name: Mapped[str] = mapped_column(String(120), default="")
    data: Mapped[str] = mapped_column(Text, default="{}")  # JSON details for the message
    read: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")


engine = create_async_engine(get_settings().database_url, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session
