"""Async SQLAlchemy engine & session lifecycle (strict ORM, no raw string SQL)."""
from __future__ import annotations

import ssl as std_ssl
from collections.abc import AsyncIterator

# pyrefly: ignore[missing-import]
from sqlalchemy import text

# pyrefly: ignore[missing-import]
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import get_settings
from app.db.models import Base

_engine: AsyncEngine | None = None
_factory: async_sessionmaker[AsyncSession] | None = None


def _build_postgres_connect_args(settings) -> dict:
    connect_args: dict = {"command_timeout": settings.postgres_command_timeout_seconds}
    mode = settings.postgres_ssl_mode
    if mode == "require":
        ctx = std_ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = std_ssl.CERT_NONE
        connect_args["ssl"] = ctx
    elif mode in {"verify-ca", "verify-full"}:
        ctx = std_ssl.create_default_context()
        ctx.check_hostname = mode == "verify-full"
        ctx.verify_mode = std_ssl.CERT_REQUIRED
        connect_args["ssl"] = ctx
    return connect_args


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        settings = get_settings()
        is_sqlite = settings.database_url.startswith("sqlite")
        kwargs: dict = {"echo": False, "future": True}
        if not is_sqlite:
            kwargs["pool_size"] = settings.postgres_pool_size
            kwargs["max_overflow"] = settings.postgres_max_overflow
            kwargs["pool_recycle"] = settings.postgres_pool_recycle_seconds
            kwargs["pool_pre_ping"] = True
            if "asyncpg" in settings.database_url:
                kwargs["connect_args"] = _build_postgres_connect_args(settings)
        _engine = create_async_engine(settings.database_url, **kwargs)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _factory
    if _factory is None:
        _factory = async_sessionmaker(bind=get_engine(), class_=AsyncSession, expire_on_commit=False)
    return _factory


def reset_engine() -> None:
    global _engine, _factory
    _engine = None
    _factory = None


async def close_db() -> None:
    global _engine, _factory
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _factory = None


async def init_db() -> None:
    engine = get_engine()
    async with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            # Prevent multi-worker DDL race condition on cold startup
            await conn.execute(text("SELECT pg_advisory_xact_lock(789456123)"))
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncIterator[AsyncSession]:
    async with get_session_factory()() as session:
        yield session


async def db_healthy() -> bool:
    try:
        async with get_engine().connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:  # noqa: BLE001
        return False
