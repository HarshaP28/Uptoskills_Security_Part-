"""Password policy & anti-enumeration password reset API endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.session import get_db
from app.security.auth import hash_value
from app.security.csrf_guard import enforce_csrf_for_cookie_auth
from app.security.input_guard import detect_sqli_or_xss
from app.security.password_policy import (
    confirm_password_reset,
    initiate_password_reset,
    validate_password_policy,
)
from app.security.rate_limit import enforce_rate_limit

router = APIRouter(prefix="/api/ai/auth", tags=["auth-security"])


class PasswordValidateIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    email: str | None = Field(default=None, max_length=254)


class PasswordResetRequestIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class PasswordResetConfirmIn(BaseModel):
    reset_token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)
    email: str | None = Field(default=None, max_length=254)


@router.post("/password/validate", dependencies=[Depends(enforce_rate_limit("password_check", limit_override=30))])
async def check_password_strength(body: PasswordValidateIn) -> dict:
    res = validate_password_policy(body.password, email_or_username=body.email)
    return {
        "valid": res.valid,
        "score": res.score,
        "violations": res.violations,
        "min_length": get_settings().password_min_length,
        "max_length": get_settings().password_max_length,
    }


@router.post("/password-reset/request", dependencies=[Depends(enforce_rate_limit("password_reset", limit_override=5))])
async def request_password_reset(
    body: PasswordResetRequestIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    bad, _ = detect_sqli_or_xss(body.email)
    if bad:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid email input")
    settings = get_settings()
    ip_h = hash_value(request.client.host if request.client else "unknown")[:24]
    raw_token = await initiate_password_reset(db, email=body.email, request_ip_hash=ip_h)
    payload: dict = {
        "status": "accepted",
        "message": "If an eligible account exists, password reset instructions have been initiated.",
        "expires_in_minutes": settings.password_reset_ttl_minutes,
    }
    if settings.app_env == "test" and raw_token:
        payload["test_reset_token"] = raw_token
    return payload


@router.post("/password-reset/confirm", dependencies=[Depends(enforce_rate_limit("password_reset", limit_override=10))])
async def complete_password_reset(
    body: PasswordResetConfirmIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    ip_h = hash_value(request.client.host if request.client else "unknown")[:24]
    ok, message, violations = await confirm_password_reset(
        db,
        reset_token=body.reset_token,
        new_password=body.new_password,
        request_ip_hash=ip_h,
        email_hint=body.email,
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"message": message, "violations": violations},
        )
    return {"status": "password_updated", "message": message}
