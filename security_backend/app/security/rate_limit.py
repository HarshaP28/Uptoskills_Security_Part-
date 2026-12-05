"""
AI Resource Protection (SR-12, SR-18):
- Distributed Redis sliding-window rate limiting
- Duplicate repeated-prompt spam throttling
- Per-actor active concurrency cap
- Global AND per-user daily token budget enforcement
"""
from __future__ import annotations

import hashlib
import logging
import time
from collections import defaultdict
from datetime import datetime, timezone

import redis.asyncio as aioredis
from fastapi import HTTPException, Request, status
from sqlalchemy import func, select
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
        self._mem_duplicates: dict[str, float] = {}
        self._mem_inflight: dict[str, int] = defaultdict(int)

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
            logger.warning("Redis rate limiter unavailable (%s); using dev memory store", exc)
            self._use_memory = True
            return None

    async def check_limit(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        r = await self._get_redis()
        if r is not None:
            pipe = r.pipeline()
            pipe.incr(key)
            pipe.ttl(key)
            count, ttl = await pipe.execute()
            if ttl == -1:
                await r.expire(key, window_seconds)
            return int(count) <= limit, max(0, limit - int(count))

        now = time.monotonic()
        cutoff = now - window_seconds
        ts_list = [t for t in self._mem_buckets[key] if t > cutoff]
        if len(ts_list) >= limit:
            self._mem_buckets[key] = ts_list
            return False, 0
        ts_list.append(now)
        self._mem_buckets[key] = ts_list
        return True, max(0, limit - len(ts_list))

    async def check_duplicate_prompt(self, actor_key: str, prompt_text: str) -> None:
        settings = get_settings()
        window = settings.duplicate_prompt_window_seconds
        p_hash = hashlib.sha256(prompt_text.strip().lower().encode("utf-8")).hexdigest()[:24]
        d_key = f"dup:{actor_key}:{p_hash}"

        r = await self._get_redis()
        if r is not None:
            created = await r.set(d_key, "1", ex=window, nx=True)
            if not created:
                RATE_LIMIT_HITS_TOTAL.labels(scope="duplicate_prompt").inc()
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Duplicate prompt sent too rapidly. Please wait a few seconds.",
                    headers={"Retry-After": str(window)},
                )
            return

        now = time.monotonic()
        exp = self._mem_duplicates.get(d_key)
        if exp and now < exp:
            RATE_LIMIT_HITS_TOTAL.labels(scope="duplicate_prompt").inc()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Duplicate prompt sent too rapidly. Please wait a few seconds.",
                headers={"Retry-After": str(window)},
            )
        self._mem_duplicates[d_key] = now + window

    async def acquire_concurrency_slot(self, actor_key: str) -> None:
        settings = get_settings()
        limit = settings.max_concurrent_ai_requests_per_actor
        c_key = f"conc:{actor_key}"
        r = await self._get_redis()
        if r is not None:
            val = await r.incr(c_key)
            await r.expire(c_key, 60)
            if int(val) > limit:
                await r.decr(c_key)
                RATE_LIMIT_HITS_TOTAL.labels(scope="concurrency").inc()
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many concurrent AI requests in progress.",
                    headers={"Retry-After": "5"},
                )
            return

        if self._mem_inflight[actor_key] >= limit:
            RATE_LIMIT_HITS_TOTAL.labels(scope="concurrency").inc()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many concurrent AI requests in progress.",
                headers={"Retry-After": "5"},
            )
        self._mem_inflight[actor_key] += 1

    async def release_concurrency_slot(self, actor_key: str) -> None:
        c_key = f"conc:{actor_key}"
        r = await self._get_redis()
        if r is not None:
            val = await r.decr(c_key)
            if int(val) < 0:
                await r.set(c_key, "0", ex=60)
            return
        if self._mem_inflight[actor_key] > 0:
            self._mem_inflight[actor_key] -= 1

    def reset_for_tests(self) -> None:
        self._mem_buckets.clear()
        self._mem_duplicates.clear()
        self._mem_inflight.clear()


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


async def check_daily_token_budget(db: AsyncSession, actor_user_id: str | None = None) -> tuple[bool, int]:
    settings = get_settings()
    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    global_used = int(
        (
            await db.execute(
                select(func.coalesce(func.sum(UsageLedger.total_tokens), 0)).where(
                    UsageLedger.created_at >= today_start
                )
            )
        ).scalar()
        or 0
    )
    if global_used >= settings.daily_token_budget:
        return False, global_used

    if actor_user_id:
        user_used = int(
            (
                await db.execute(
                    select(func.coalesce(func.sum(UsageLedger.total_tokens), 0)).where(
                        UsageLedger.created_at >= today_start,
                        UsageLedger.actor_user_id == actor_user_id,
                    )
                )
            ).scalar()
            or 0
        )
        if user_used >= settings.per_user_daily_token_quota:
            return False, user_used

    return True, global_used
