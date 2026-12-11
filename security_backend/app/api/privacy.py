"""Privacy manifest, DSAR subject access/erasure, and admin retention enforcement endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.security.auth import CallerIdentity, hash_value, require_authenticated_user
from app.security.csrf_guard import enforce_csrf_for_cookie_auth
from app.security.rbac import require_permission
from app.security.retention import (
    enforce_retention_policy,
    erase_user_privacy_data,
    export_user_privacy_data,
    get_privacy_policy_manifest,
)

router = APIRouter(prefix="/api/ai/privacy", tags=["privacy-retention"])


class RetentionRunIn(BaseModel):
    dry_run: bool = False


@router.get("/policy")
async def privacy_policy() -> dict:
    return get_privacy_policy_manifest()


@router.get("/my-data")
async def export_my_data(
    caller: CallerIdentity = Depends(require_authenticated_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    return await export_user_privacy_data(db, user_id=caller.user_id)


@router.delete("/my-data")
async def erase_my_data(
    request: Request,
    caller: CallerIdentity = Depends(require_authenticated_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    ip_h = hash_value(request.client.host if request.client else "unknown")[:24]
    return await erase_user_privacy_data(db, user_id=caller.user_id, ip_hash=ip_h)


@router.post("/retention/enforce")
async def run_retention_cleanup(
    body: RetentionRunIn,
    request: Request,
    _admin: CallerIdentity = Depends(require_permission("security:read")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    return await enforce_retention_policy(db, dry_run=body.dry_run)
