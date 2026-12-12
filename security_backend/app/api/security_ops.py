"""Security monitoring, health, and Prometheus metrics endpoints."""
from __future__ import annotations

import time

# pyrefly: ignore[missing-import]
from fastapi import APIRouter, Depends, Header, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

# pyrefly: ignore[missing-import]
from sqlalchemy import select

# pyrefly: ignore[missing-import]
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models import SecurityEvent
from app.db.session import db_healthy, get_db, get_engine
from app.security.abuse_guard import abuse_store
from app.security.auth import CallerIdentity, verify_scoped_token
from app.security.rate_limit import rate_limiter
from app.security.rbac import require_permission
from app.services.ai_gateway import get_provider_status_payload

router = APIRouter(prefix="/api/ai", tags=["security-ops"])


@router.get("/health")
async def health_check(response: Response) -> dict[str, str]:
    db_ok = await db_healthy()
    redis_state = await rate_limiter.health_status()
    overall_ok = db_ok and redis_state in {"ok", "memory"}
    if not overall_ok:
        response.status_code = 503
    return {
        "status": "ok" if overall_ok else "degraded",
        "database": "ok" if db_ok else "down",
        "redis": redis_state,
    }


@router.get("/health/deep", dependencies=[Depends(require_permission("security:read"))])
async def deep_infra_verification(response: Response) -> dict:
    """Admin-only deep verification of managed PostgreSQL, Redis persistence, and prod security flags."""
    settings = get_settings()
    t_db = time.perf_counter()
    db_ok = await db_healthy()
    db_latency_ms = round((time.perf_counter() - t_db) * 1000, 2)
    db_dialect = get_engine().dialect.name

    t_red = time.perf_counter()
    redis_state = await rate_limiter.health_status()
    redis_roundtrip_ok = False
    r_client = await rate_limiter._get_redis()  # noqa: SLF001
    if r_client is not None:
        probe_key = "sec:health:probe"
        await r_client.set(probe_key, "1", ex=15)
        redis_roundtrip_ok = (await r_client.get(probe_key)) == "1"
        await r_client.delete(probe_key)
    redis_latency_ms = round((time.perf_counter() - t_red) * 1000, 2)

    prod_ready = (
        db_ok
        and db_dialect == "postgresql"
        and redis_state == "ok"
        and redis_roundtrip_ok
        and settings.require_https
        and not settings.auth_allow_local_dev_jwt
        and not settings.redis_allow_memory_fallback
    )
    if not db_ok:
        response.status_code = 503

    return {
        "status": "ok" if db_ok else "degraded",
        "app_env": settings.app_env,
        "production_ready": prod_ready,
        "database": {
            "healthy": db_ok,
            "dialect": db_dialect,
            "ssl_mode": settings.postgres_ssl_mode,
            "latency_ms": db_latency_ms,
        },
        "redis": {
            "state": redis_state,
            "write_roundtrip_ok": redis_roundtrip_ok,
            "memory_fallback_allowed": settings.redis_allow_memory_fallback,
            "latency_ms": redis_latency_ms,
        },
        "security_posture": {
            "require_https": settings.require_https,
            "auth_allow_local_dev_jwt": settings.auth_allow_local_dev_jwt,
            "cors_origins_count": len(settings.cors_origins_list),
            "raw_audio_retained": settings.retain_raw_audio,
        },
        "llm_gateway": get_provider_status_payload(),
    }


@router.get("/metrics", dependencies=[Depends(require_permission("security:read"))])
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@router.post("/tokens/revoke")
async def revoke_current_token(
    request: Request,
    authorization: str | None = Header(default=None),
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
) -> dict[str, str]:
    raw = ""
    expected_types = ("public_session",)
    if authorization and authorization.lower().startswith("bearer "):
        raw = authorization.split(" ", 1)[1].strip()
        expected_types = ("website_user", "intern_gateway_user")
    elif x_session_token:
        raw = x_session_token
        expected_types = ("public_session",)
    elif request.cookies.get("uts_auth"):
        raw = str(request.cookies.get("uts_auth"))
        expected_types = ("intern_gateway_user",)
    elif request.cookies.get("uts_session"):
        raw = str(request.cookies.get("uts_session"))
        expected_types = ("public_session",)

    if raw:
        for exp_type in expected_types:
            try:
                payload = await verify_scoped_token(raw, expected_type=exp_type)
                await abuse_store.revoke_jti(str(payload.get("jti", "")))
                break
            except Exception:  # noqa: BLE001
                continue
    return {"status": "revoked"}


@router.get("/security/events")
async def list_security_events(
    _admin: CallerIdentity = Depends(require_permission("security:read")),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    rows = (
        await db.execute(select(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(100))
    ).scalars().all()
    return [
        {
            "id": str(r.id),
            "actor_user_id": r.actor_user_id,
            "layer": r.layer,
            "event_type": r.event_type,
            "severity": r.severity,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]
