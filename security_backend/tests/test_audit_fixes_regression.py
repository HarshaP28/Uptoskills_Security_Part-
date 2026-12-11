from __future__ import annotations

import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings, get_settings
from app.core.logging import configure_logging, log_security_audit_event
from app.security.abuse_guard import abuse_store
from app.security.input_guard import detect_sqli_or_xss
from app.security.password_policy import validate_password_policy


@pytest.mark.parametrize(
    "payload",
    [
        "' OR 'a'='a",
        "\" OR \"1\"=\"1",
        "admin' --",
        "1 UNION/**/SELECT password FROM users",
        "%27%20OR%201%3D1--",
        "WAITFOR DELAY '0:0:5'",
        "SELECT * FROM pg_sleep(5)",
    ],
)
def test_advanced_sqli_evasion_vectors_blocked(payload: str):
    flagged, reason = detect_sqli_or_xss(payload)
    assert flagged is True
    assert reason == "sql_injection_payload_detected"


def test_benign_sql_question_allowed():
    flagged, _ = detect_sqli_or_xss("Can you show a beginner SQL SELECT example for students?")
    assert flagged is False


@pytest.mark.asyncio
async def test_query_param_sqli_kb_sqli_and_auth_email_sqli_blocked(fastapi_app):
    abuse_store.reset_for_tests()
    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Query param SQLi rejected globally with security headers attached
        r_q = await client.get("/api/ai/status?filter=%27%20OR%201%3D1--")
        assert r_q.status_code == 400
        assert r_q.headers.get("x-content-type-options") == "nosniff"
        assert r_q.headers.get("x-frame-options") == "DENY"
        assert "no-store" in r_q.headers.get("cache-control", "")

        # SQLi in password reset email field rejected
        r_email = await client.post(
            "/api/ai/auth/password-reset/request",
            json={"email": "admin' OR 1=1--@uptoskills.com"},
        )
        assert r_email.status_code == 400
    abuse_store.reset_for_tests()


def test_persistent_disk_logging_redacts_secrets_and_persists(tmp_path: Path):
    log_path = tmp_path / "persistent_audit.jsonl"
    configured = configure_logging(str(log_path))
    assert configured == log_path

    log_security_audit_event(
        layer="input_guard",
        event_type="sql_injection_payload_detected",
        status_code=400,
        actor_id="learner@private.com",
        ip_hash="abc123",
        path="/api/ai/chat",
        method="POST",
    )

    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) >= 1
    parsed = json.loads(lines[-1])
    assert parsed["meta"]["layer"] == "input_guard"
    assert parsed["meta"]["status_code"] == 400
    assert "learner@private.com" not in json.dumps(parsed)
    configure_logging("none")


@pytest.mark.asyncio
async def test_all_security_headers_and_https_production_enforcement(fastapi_app, monkeypatch):
    monkeypatch.setenv("REQUIRE_HTTPS", "true")
    get_settings.cache_clear()
    try:
        transport = ASGITransport(app=fastapi_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. External plain HTTP rejected 403 WITH full security headers
            r_http = await client.get("/api/ai/status")
            assert r_http.status_code == 403
            assert r_http.headers.get("x-content-type-options") == "nosniff"
            assert r_http.headers.get("x-frame-options") == "DENY"
            assert "default-src 'none'" in r_http.headers.get("content-security-policy", "")
            assert "max-age=63072000" in r_http.headers.get("strict-transport-security", "")
            assert "no-store" in r_http.headers.get("cache-control", "")
            assert r_http.headers.get("cross-origin-opener-policy") == "same-origin"

            # 2. Multi-hop X-Forwarded-Proto & uppercase HTTPS accepted
            r_https = await client.get("/api/ai/status", headers={"X-Forwarded-Proto": "HTTPS, http"})
            assert r_https.status_code == 200
            assert "max-age=63072000" in r_https.headers.get("strict-transport-security", "")

            # 3. Internal Docker loopback /api/ai/health works cleanly even when REQUIRE_HTTPS=true
            r_health = await client.get("/api/ai/health")
            assert r_health.status_code == 200
    finally:
        monkeypatch.setenv("REQUIRE_HTTPS", "false")
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_password_policy_l33t_whitespace_diversity_and_reuse_prevented(fastapi_app):
    for weak in ["Password@123", "P@ssw0rd!234", "Admin@123456", "Aa1!        ", "Aa1!Aa1!Aa1!"]:
        assert validate_password_policy(weak).valid is False, f"Weak password unexpectedly accepted: {weak}"

    with pytest.raises(ValueError, match="placeholder"):
        Settings(
            app_env="production",
            require_https=True,
            gateway_signing_secret="replace-with-cryptographically-random-32-plus-char-secret",
            auth_allow_local_dev_jwt=False,
            redis_allow_memory_fallback=False,
            database_url="postgresql+asyncpg://u:p@db:5432/app",
            redis_url="rediss://redis:6379/0",
            allowed_origins="https://uptoskill-ai-chatbot.vercel.app",
        )

    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        req1 = await client.post("/api/ai/auth/password-reset/request", json={"email": "reuse@uptoskills.com"})
        tok1 = req1.json()["test_reset_token"]
        assert (
            await client.post(
                "/api/ai/auth/password-reset/confirm",
                json={"reset_token": tok1, "new_password": "Cobalt#Matrix94!", "email": "reuse@uptoskills.com"},
            )
        ).status_code == 200

        req2 = await client.post("/api/ai/auth/password-reset/request", json={"email": "reuse@uptoskills.com"})
        tok2 = req2.json()["test_reset_token"]
        reuse_resp = await client.post(
            "/api/ai/auth/password-reset/confirm",
            json={"reset_token": tok2, "new_password": "Cobalt#Matrix94!", "email": "reuse@uptoskills.com"},
        )
        assert reuse_resp.status_code == 400
        assert "differ" in str(reuse_resp.json()).lower()
