"""Authentication, Intern Code Login, Password Policy & Reset API Endpoints."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models import InternAccount, SecurityEvent
from app.db.session import get_db
from app.security.abuse_guard import abuse_store
from app.security.auth import CallerIdentity, hash_value, issue_scoped_token, require_admin_role
from app.security.csrf_guard import enforce_csrf_for_cookie_auth, mint_csrf_token
from app.security.input_guard import detect_sqli_or_xss
from app.security.intern_auth import (
    authenticate_email_and_intern_code,
    register_intern_account,
    validate_email_username,
    validate_intern_code_format,
    verify_real_email_domain,
)
from app.security.password_policy import (
    confirm_password_reset,
    initiate_password_reset,
    validate_password_policy,
)
from app.security.rate_limit import enforce_rate_limit

router = APIRouter(prefix="/api/ai/auth", tags=["auth-security"])


class InternLoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=5, max_length=64)


class InternRegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=254)
    intern_code: str = Field(min_length=5, max_length=64)
    role: Literal["intern", "student", "user", "admin", "security_auditor"] = "intern"


class PasswordValidateIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    email: str | None = Field(default=None, max_length=254)


class PasswordResetRequestIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class PasswordResetConfirmIn(BaseModel):
    reset_token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)
    email: str | None = Field(default=None, max_length=254)


@router.post("/login", dependencies=[Depends(enforce_rate_limit("login", limit_override=15))])
async def login_with_email_and_intern_code(
    body: InternLoginIn,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Strict login accepting ONLY:
    - username: existing valid email address
    - password: matching existing Intern Code (e.g. USINT2026150933842)
    """
    ip_h = hash_value(request.client.host if request.client else "unknown")[:24]
    await abuse_store.assert_not_quarantined(ip_h)

    ok_em, _, err_em = await verify_real_email_domain(body.username)
    if not ok_em:
        await abuse_store.record_strike(ip_h)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err_em)

    ok_ic, _, err_ic = validate_intern_code_format(body.password)
    if not ok_ic:
        await abuse_store.record_strike(ip_h)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err_ic)

    verified, reason = await authenticate_email_and_intern_code(
        db,
        username=body.username,
        password=body.password,
        ip_hash=ip_h,
    )
    if verified is None:
        await abuse_store.record_strike(ip_h)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=reason)

    settings = get_settings()
    token = issue_scoped_token(
        subject=verified.account_id,
        token_type="intern_gateway_user",
        claims={"role": verified.role, "email": verified.email},
        expires_minutes=120,
    )
    csrf_tok = mint_csrf_token(verified.account_id)

    response.set_cookie(
        key="uts_auth",
        value=token,
        httponly=True,
        secure=settings.require_https,
        samesite="lax",
        max_age=7200,
    )
    response.set_cookie(
        key="uts_csrf",
        value=csrf_tok,
        httponly=False,
        secure=settings.require_https,
        samesite="lax",
        max_age=7200,
    )
    return {
        "authenticated": True,
        "user_id": verified.account_id,
        "email": verified.email,
        "role": verified.role,
        "access_token": token,
        "csrf_token": csrf_tok,
    }


@router.post("/interns", status_code=status.HTTP_201_CREATED)
async def upsert_intern_account(
    body: InternRegisterIn,
    request: Request,
    admin: CallerIdentity = Depends(require_admin_role),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Admin-only endpoint to register existing verified intern emails and USINT intern codes."""
    enforce_csrf_for_cookie_auth(request)
    ok, msg, acct = await register_intern_account(
        db,
        email=body.email,
        intern_code=body.intern_code,
        role=body.role,
    )
    if not ok or acct is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)

    db.add(
        SecurityEvent(
            actor_user_id=admin.user_id,
            layer="intern_registry",
            event_type="intern_account_registered",
            severity="info",
            ip_hash=hash_value(request.client.host if request.client else "unknown")[:24],
            details={"target_id": str(acct.id), "role": acct.role},
        )
    )
    await db.commit()
    return {
        "id": str(acct.id),
        "email": acct.email,
        "role": acct.role,
        "is_active": acct.is_active,
        "message": msg,
    }


@router.get("/interns")
async def list_registered_interns(
    _admin: CallerIdentity = Depends(require_admin_role),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    rows = (
        await db.execute(
            select(InternAccount)
            .where(InternAccount.is_active.is_(True))
            .order_by(InternAccount.created_at.desc())
            .limit(200)
        )
    ).scalars().all()
    return [
        {"id": str(r.id), "email": r.email, "role": r.role, "is_active": r.is_active}
        for r in rows
    ]


@router.delete("/interns/{email}")
async def deactivate_intern_account(
    email: str,
    request: Request,
    admin: CallerIdentity = Depends(require_admin_role),
    db: AsyncSession = Depends(get_db),
) -> dict:
    enforce_csrf_for_cookie_auth(request)
    ok_em, clean_email, err_em = validate_email_username(email)
    if not ok_em:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err_em)

    acct = (await db.execute(select(InternAccount).where(InternAccount.email == clean_email))).scalar_one_or_none()
    if acct is None or not acct.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active intern account not found")

    acct.is_active = False
    db.add(
        SecurityEvent(
            actor_user_id=admin.user_id,
            layer="intern_registry",
            event_type="intern_account_deactivated",
            severity="medium",
            ip_hash=hash_value(request.client.host if request.client else "unknown")[:24],
            details={"target_id": str(acct.id)},
        )
    )
    await db.commit()
    return {"status": "deactivated", "email": clean_email}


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
