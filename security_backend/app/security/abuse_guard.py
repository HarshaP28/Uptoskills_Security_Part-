"""Abuse strike quarantine & JWT JTI revocation denylist."""
from __future__ import annotations

import time
from collections import defaultdict

from fastapi import HTTPException, status

from app.core.metrics import SECURITY_BLOCKS_TOTAL

_STRIKE_WINDOW_SECONDS = 300.0
_QUARANTINE_SECONDS = 900.0
_MAX_STRIKES = 5


class AbuseAndRevocationStore:
    def __init__(self) -> None:
        self._strikes: dict[str, list[float]] = defaultdict(list)
        self._quarantined_until: dict[str, float] = {}
        self._revoked_jtis: dict[str, float] = {}

    def record_strike(self, actor_key: str) -> bool:
        now = time.monotonic()
        recent = [t for t in self._strikes[actor_key] if (now - t) < _STRIKE_WINDOW_SECONDS]
        recent.append(now)
        self._strikes[actor_key] = recent
        if len(recent) >= _MAX_STRIKES:
            self._quarantined_until[actor_key] = now + _QUARANTINE_SECONDS
            return True
        return False

    def assert_not_quarantined(self, actor_key: str) -> None:
        until = self._quarantined_until.get(actor_key)
        if until is None:
            return
        if time.monotonic() < until:
            SECURITY_BLOCKS_TOTAL.labels(layer="abuse_guard", reason="quarantined").inc()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Temporarily blocked due to repeated security policy violations.",
                headers={"Retry-After": str(int(_QUARANTINE_SECONDS))},
            )
        self._quarantined_until.pop(actor_key, None)

    def revoke_jti(self, jti: str, ttl_seconds: float = 86400.0) -> None:
        if jti:
            self._revoked_jtis[jti] = time.monotonic() + ttl_seconds

    def is_jti_revoked(self, jti: str | None) -> bool:
        if not jti:
            return False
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
