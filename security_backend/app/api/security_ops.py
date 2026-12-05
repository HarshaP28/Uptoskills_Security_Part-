"""Security monitoring, health, and Prometheus metrics endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SecurityEvent
from app.db.session import db_healthy, get_db
from app.security.auth import CallerIdentity, require_admin_role

router = APIRouter(prefix="/api/ai", tags=["security-ops"])


@router.get("/health")
async def health_check() -> dict[str, str]:
    ok = await db_healthy()
    return {"status": "ok" if ok else "degraded", "database": "ok" if ok else "down"}


@router.get("/metrics", dependencies=[Depends(require_admin_role)])
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@router.get("/security/events")
async def list_security_events(
    _admin: CallerIdentity = Depends(require_admin_role),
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
