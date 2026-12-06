"""Shared async Redis client factory with TLS/SSL and production fail-closed support (SR-18)."""
from __future__ import annotations

import logging

import redis.asyncio as aioredis

from app.core.config import get_settings

logger = logging.getLogger(__name__)


def build_redis_client() -> aioredis.Redis:
    """Create a configured async Redis client supporting redis:// and rediss://."""
    settings = get_settings()
    kwargs: dict = {
        "encoding": "utf-8",
        "decode_responses": True,
        "socket_connect_timeout": settings.redis_socket_timeout_seconds,
        "socket_timeout": settings.redis_socket_timeout_seconds,
        "health_check_interval": settings.redis_health_check_interval,
        "retry_on_timeout": True,
    }
    if settings.redis_url.strip().lower().startswith("rediss://"):
        kwargs["ssl_cert_reqs"] = settings.redis_ssl_cert_reqs
    return aioredis.from_url(settings.redis_url, **kwargs)


class ManagedRedisConnector:
    """Reusable Redis connection helper honoring REDIS_ALLOW_MEMORY_FALLBACK."""

    def __init__(self, component_name: str) -> None:
        self._component_name = component_name
        self._redis: aioredis.Redis | None = None
        self._use_memory = False

    async def get_client(self) -> aioredis.Redis | None:
        settings = get_settings()
        if self._use_memory:
            return None
        try:
            if self._redis is None:
                self._redis = build_redis_client()
            await self._redis.ping()
            return self._redis
        except Exception as exc:  # noqa: BLE001
            if not settings.redis_allow_memory_fallback:
                raise
            logger.warning(
                "Redis unavailable for %s (%s); using dev memory fallback",
                self._component_name,
                type(exc).__name__,
            )
            self._use_memory = True
            return None

    async def health_status(self) -> str:
        settings = get_settings()
        try:
            client = await self.get_client()
            if client is not None:
                return "ok"
            return "memory" if settings.redis_allow_memory_fallback else "down"
        except Exception:  # noqa: BLE001
            return "down"

    async def aclose(self) -> None:
        if self._redis is not None:
            await self._redis.aclose()
            self._redis = None
        self._use_memory = False

    def reset_for_tests(self) -> None:
        self._use_memory = False
