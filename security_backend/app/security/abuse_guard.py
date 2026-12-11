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

from app.core.metrics import SECURITY_BLOCKS_TOTAL
from app.core.redis_client import ManagedRedisConnector

logger = logging.getLogger(__name__)

_STRIKE_WINDOW_SECONDS = 300
_QUARANTINE_SECONDS = 900
_MAX_STRIKES = 5


class AbuseAndRevocationStore:
    def __init__(self) -> None:
        self._connector = ManagedRedisConnector("abuse_guard")
        self._strikes: dict[str, list[float]] = defaultdict(list)
        self._quarantined_until: dict[str, float] = {}
        self._revoked_jtis: dict[str, float] = {}
        self._account_cutoffs: dict[str, int] = {}

    async def _get_redis(self) -> aioredis.Redis | None:
        return await self._connector.get_client()

    async def aclose(self) -> None:
        await self._connector.aclose()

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

    async def revoke_account_before(self, account_hash: str, cutoff_ts: int, ttl_seconds: int = 86400 * 30) -> None:
        if not account_hash:
            return
        r = await self._get_redis()
        if r is not None:
            await r.set(f"sec:acct_cutoff:{account_hash}", str(cutoff_ts), ex=ttl_seconds)
            return
        self._account_cutoffs[account_hash] = cutoff_ts

    async def is_account_revoked_before(self, account_hash: str, iat_ts: int | None) -> bool:
        if not account_hash or iat_ts is None:
            return False
        r = await self._get_redis()
        cutoff: int | None = None
        if r is not None:
            raw = await r.get(f"sec:acct_cutoff:{account_hash}")
            if raw is not None:
                cutoff = int(raw)
        else:
            cutoff = self._account_cutoffs.get(account_hash)
        return cutoff is not None and int(iat_ts) < cutoff

    def reset_for_tests(self) -> None:
        self._connector.reset_for_tests()
        self._strikes.clear()
        self._quarantined_until.clear()
        self._revoked_jtis.clear()
        self._account_cutoffs.clear()


abuse_store = AbuseAndRevocationStore()
