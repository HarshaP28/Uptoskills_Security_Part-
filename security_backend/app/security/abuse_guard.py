"""
Redis-backed Abuse Quarantine & JWT JTI Revocation Store (SR-18, SR-09, SR-12).
In production (REDIS_ALLOW_MEMORY_FALLBACK=false), all revocation & quarantine state
persists in Redis across workers and restarts.
"""
from __future__ import annotations

import logging
import time
from collections import defaultdict

import redis.asyncio as aioredis
from fastapi import HTTPException, status

from app.core.config import get_settings
from app.core.metrics import SECURITY_BLOCKS_TOTAL

logger = logging.getLogger(__name__)

_STRIKE_WINDOW_SECONDS = 300
_QUARANTINE_SECONDS = 900
_MAX_STRIKES = 5


class AbuseAndRevocationStore:
    def __init__(self) -> None:
        self._redis: aioredis.Redis | None = None
        self._use_memory = False
        self._strikes: dict[str, list[float]] = defaultdict(list)
        self._quarantined_until: dict[str, float] = {}
        self._revoked_jtis: dict[str, float] = {}

    async def _get_redis(self) -> aioredis.Redis | None:
        settings = get_settings()
        if self._use_memory:
            return None
        try:
            if self._redis is None:
                self._redis = aioredis.from_url(
                    settings.redis_url,
                    encoding="utf-8",
                    decode_responses=True,
                    socket_connect_timeout=0.6,
                    socket_timeout=0.6,
                )
            await self._redis.ping()
            return self._redis
        except Exception as exc:  # noqa: BLE001
            if not settings.redis_allow_memory_fallback:
                raise
            logger.warning("Redis unavailable (%s); using dev memory fallback for abuse store", exc)
            self._use_memory = True
            return None

    async def record_strike(self, actor_key: str) -> bool:
        r = await self._get_redis()
        if r is not None:
            s_key = f"sec:strike:{actor_key}"
            cnt = await r.incr(s_key)
            if cnt == 1:
                await r.expire(s_key, _STRIKE_WINDOW_SECONDS)
            if int(cnt) >= _MAX_STRIKES:
                await r.set(f"sec:quarantine:{actor_key}", "1", ex=_QUARANTINE_SECONDS)
                return True
            return False

        now = time.monotonic()
        recent = [t for t in self._strikes[actor_key] if (now - t) < _STRIKE_WINDOW_SECONDS]
        recent.append(now)
        self._strikes[actor_key] = recent
        if len(recent) >= _MAX_STRIKES:
            self._quarantined_until[actor_key] = now + _QUARANTINE_SECONDS
            return True
        return False

    async def assert_not_quarantined(self, actor_key: str) -> None:
        r = await self._get_redis()
        if r is not None:
            if await r.get(f"sec:quarantine:{actor_key}"):
                SECURITY_BLOCKS_TOTAL.labels(layer="abuse_guard", reason="quarantined").inc()
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Temporarily blocked due to repeated security policy violations.",
                    headers={"Retry-After": str(_QUARANTINE_SECONDS)},
                )
            return

        until = self._quarantined_until.get(actor_key)
        if until is None:
            return
        if time.monotonic() < until:
            SECURITY_BLOCKS_TOTAL.labels(layer="abuse_guard", reason="quarantined").inc()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Temporarily blocked due to repeated security policy violations.",
                headers={"Retry-After": str(_QUARANTINE_SECONDS)},
            )
        self._quarantined_until.pop(actor_key, None)

    async def revoke_jti(self, jti: str, ttl_seconds: int = 86400) -> None:
        if not jti:
            return
        r = await self._get_redis()
        if r is not None:
            await r.set(f"sec:revoked_jti:{jti}", "1", ex=ttl_seconds)
            return
        self._revoked_jtis[jti] = time.monotonic() + ttl_seconds

    async def is_jti_revoked(self, jti: str | None) -> bool:
        if not jti:
            return False
        r = await self._get_redis()
        if r is not None:
            return bool(await r.get(f"sec:revoked_jti:{jti}"))
        exp = self._revoked_jtis.get(jti)
        if exp is None:
            return False
        if time.monotonic() > exp:
            self._revoked_jtis.pop(jti, None)
            return False
        return True

    def reset_for_tests(self) -> None:
        self._strikes.clear()
        self._quarantined_until.clear()
        self._revoked_jtis.clear()


abuse_store = AbuseAndRevocationStore()
