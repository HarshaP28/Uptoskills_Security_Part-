"""Security monitoring, health, and Prometheus metrics endpoints."""
from __future__ import annotations

# pyrefly: ignore[missing-import]
from fastapi import APIRouter, Depends, Header, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

# pyrefly: ignore[missing-import]
from sqlalchemy import select

# pyrefly: ignore[missing-import]
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SecurityEvent
from app.db.session import db_healthy, get_db
from app.security.abuse_guard import abuse_store
from app.security.auth import CallerIdentity, verify_scoped_token
from app.security.rate_limit import rate_limiter
from app.security.rbac import require_permission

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


@router.get("/metrics", dependencies=[Depends(require_permission("security:read"))])
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@router.post("/tokens/revoke")
async def revoke_current_token(
    authorization: str | None = Header(default=None),
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
) -> dict[str, str]:
    raw = ""
    expected_type = "public_session"
    if authorization and authorization.lower().startswith("bearer "):
        raw = authorization.split(" ", 1)[1].strip()
        expected_type = "website_user"
    elif x_session_token:
        raw = x_session_token
    if raw:
        try:
            payload = await verify_scoped_token(raw, expected_type=expected_type)
            await abuse_store.revoke_jti(str(payload.get("jti", "")))
        except Exception:  # noqa: BLE001
            pass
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
