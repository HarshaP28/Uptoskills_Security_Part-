"""Distributed Redis sliding-window rate limiter + daily token budget enforcement."""
from __future__ import annotations

import logging
import time
from collections import defaultdict
from datetime import datetime, timezone

# pyrefly: ignore[missing-import]
import redis.asyncio as aioredis

# pyrefly: ignore[missing-import]
from fastapi import HTTPException, Request, status

# pyrefly: ignore[missing-import]
from sqlalchemy import func, select

# pyrefly: ignore[missing-import]
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.metrics import RATE_LIMIT_HITS_TOTAL
from app.db.models import UsageLedger
from app.security.auth import hash_value

logger = logging.getLogger(__name__)


class RateLimiterStore:
    def __init__(self) -> None:
        self._redis: aioredis.Redis | None = None
        self._use_memory = False
        self._mem_buckets: dict[str, list[float]] = defaultdict(list)

    async def check_limit(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        settings = get_settings()
        if not self._use_memory:
            try:
                if self._redis is None:
                    self._redis = aioredis.from_url(
                        settings.redis_url,
                        encoding="utf-8",
                        decode_responses=True,
                        socket_connect_timeout=0.8,
                        socket_timeout=0.8,
                    )
                pipe = self._redis.pipeline()
                pipe.incr(key)
                pipe.ttl(key)
                count, ttl = await pipe.execute()
                if ttl == -1:
                    await self._redis.expire(key, window_seconds)
                return int(count) <= limit, max(0, limit - int(count))
            except Exception as exc:  # noqa: BLE001
                if not settings.redis_allow_memory_fallback:
                    raise
                logger.warning("Redis rate limiter unavailable (%s); using bounded memory store", exc)
                self._use_memory = True

        now = time.monotonic()
        cutoff = now - window_seconds
        ts_list = [t for t in self._mem_buckets[key] if t > cutoff]
        if len(ts_list) >= limit:
            self._mem_buckets[key] = ts_list
            return False, 0
        ts_list.append(now)
        self._mem_buckets[key] = ts_list
        return True, max(0, limit - len(ts_list))


rate_limiter = RateLimiterStore()


def enforce_rate_limit(scope: str, limit_override: int | None = None):
    async def _dep(request: Request) -> None:
        settings = get_settings()
        limit = limit_override or (
            settings.rate_limit_voice_per_minute
            if scope == "voice"
            else (settings.rate_limit_upload_per_minute if scope == "upload" else settings.rate_limit_chat_per_minute)
        )
        ip = request.client.host if request.client else "unknown"
        ident = hash_value(ip)[:24]
        allowed, remaining = await rate_limiter.check_limit(f"rl:{scope}:{ident}", limit=limit, window_seconds=60)
        if not allowed:
            RATE_LIMIT_HITS_TOTAL.labels(scope=scope).inc()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait before sending more requests.",
                headers={"Retry-After": "60", "X-RateLimit-Remaining": str(remaining)},
            )

    return _dep


async def check_daily_token_budget(db: AsyncSession) -> tuple[bool, int]:
    settings = get_settings()
    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    used = int(
        (
            await db.execute(
                select(func.coalesce(func.sum(UsageLedger.total_tokens), 0)).where(
                    UsageLedger.created_at >= today_start
                )
            )
        ).scalar()
        or 0
    )
    return used < settings.daily_token_budget, used
