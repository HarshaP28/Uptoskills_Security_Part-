from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.logging import redact_sensitive_text
from app.security.rate_limit import rate_limiter


def test_privacy_log_redaction():
    sample = "User alice@example.com phone +91-9876543210 sent Bearer eyJhbGciOi.eyJzdWIi.sig123 key ghp_12345678901234567890"
    masked = redact_sensitive_text(sample)
    assert "alice@example.com" not in masked
    assert "9876543210" not in masked
    assert "eyJhbGciOi" not in masked
    assert "ghp_12345678901234567890" not in masked


@pytest.mark.asyncio
async def test_rate_limiting_and_security_headers(fastapi_app):
    # Test security headers on /api/ai/health
    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        h = await client.get("/api/ai/health")
        assert h.status_code == 200
        assert h.headers.get("X-Content-Type-Options") == "nosniff"
        assert h.headers.get("X-Frame-Options") == "DENY"
        assert "default-src 'none'" in h.headers.get("Content-Security-Policy", "")

    # Verify sliding-window rate limiter enforces 429 threshold cleanly
    key = "rl:test_bucket:123"
    for _ in range(3):
        allowed, _ = await rate_limiter.check_limit(key, limit=3, window_seconds=60)
        assert allowed
    allowed_4th, remaining = await rate_limiter.check_limit(key, limit=3, window_seconds=60)
    assert not allowed_4th and remaining == 0
