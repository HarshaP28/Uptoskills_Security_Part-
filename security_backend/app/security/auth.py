"""
Authentication & Authorization Reuse Module.
- Reuses the existing UptoSkills website authentication (/api/auth/me with Bearer JWT or cookie)
- Never introduces an unnecessary separate login UI
- Enforces strict cross-user conversation ownership & field-level encryption for PII
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

import httpx

# pyrefly: ignore[missing-import]
import jwt
from cryptography.fernet import Fernet, InvalidToken

# pyrefly: ignore[missing-import]
from fastapi import Depends, Header, HTTPException, Request, status

from app.core.config import get_settings
from app.core.metrics import AUTH_FAILURES_TOTAL
from app.security.abuse_guard import abuse_store


@dataclass
class CallerIdentity:
    user_id: str
    auth_mode: str  # website_bearer|website_cookie|local_dev_jwt|anonymous_session
    role: str       # student|intern|admin|hr|faculty|public
    is_authenticated: bool
    session_hash: str


def hash_value(raw: str) -> str:
    secret = get_settings().gateway_signing_secret.encode("utf-8")
    return hmac.new(secret, raw.encode("utf-8"), hashlib.sha256).hexdigest()


def _get_fernet() -> Fernet:
    settings = get_settings()
    if settings.field_encryption_key:
        return Fernet(settings.field_encryption_key.encode("utf-8"))
    digest = hashlib.sha256(settings.gateway_signing_secret.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_pii(plaintext: str) -> str:
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_pii(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return ""


def issue_scoped_token(
    subject: str,
    token_type: str,
    claims: dict[str, Any] | None = None,
    expires_minutes: int = 30,
) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
        "jti": secrets.token_hex(12),
    }
    if claims:
        payload.update(claims)
    return jwt.encode(payload, settings.gateway_signing_secret, algorithm="HS256")


async def verify_scoped_token(token: str, expected_type: str) -> dict[str, Any]:
    settings = get_settings()
    payload = jwt.decode(token, settings.gateway_signing_secret, algorithms=["HS256"])
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError("Unexpected token type")
    if await abuse_store.is_jti_revoked(payload.get("jti")):
        raise jwt.InvalidTokenError("Token has been revoked")
    return payload


async def _verify_with_existing_website_auth(
    authorization: str | None,
    cookie_header: str | None,
) -> CallerIdentity | None:
    """
    Validates caller credentials against the existing website `/api/auth/me` endpoint
    (used by https://uptoskill-ai-chatbot.vercel.app/) without duplicating login flows.
    """
    settings = get_settings()
    if not authorization and not cookie_header:
        return None

    headers: dict[str, str] = {"Accept": "application/json"}
    if authorization:
        headers["Authorization"] = authorization
    if cookie_header:
        headers["Cookie"] = cookie_header

    try:
        async with httpx.AsyncClient(timeout=settings.auth_verify_timeout_seconds) as client:
            resp = await client.get(settings.uptoskills_auth_me_url, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                user_obj = data.get("user") if isinstance(data.get("user"), dict) else data
                uid = str(user_obj.get("id") or user_obj.get("userId") or user_obj.get("_id") or "")
                if uid:
                    role = str(user_obj.get("role") or "student").lower()
                    raw_cred = authorization or cookie_header or uid
                    return CallerIdentity(
                        user_id=uid,
                        auth_mode="website_bearer" if authorization else "website_cookie",
                        role=role,
                        is_authenticated=True,
                        session_hash=hash_value(raw_cred),
                    )
    except Exception:  # noqa: BLE001
        pass

    # Optional local/test verification for signed gateway JWTs in dev/test
    if settings.auth_allow_local_dev_jwt and authorization and authorization.lower().startswith("bearer "):
        raw_tok = authorization.split(" ", 1)[1].strip()
        try:
            payload = await verify_scoped_token(raw_tok, expected_type="website_user")
            uid = str(payload["sub"])
            return CallerIdentity(
                user_id=uid,
                auth_mode="local_dev_jwt",
                role=str(payload.get("role", "student")).lower(),
                is_authenticated=True,
                session_hash=hash_value(raw_tok),
            )
        except jwt.PyJWTError:
            return None

    return None


async def resolve_caller_identity(
    request: Request,
    authorization: str | None = Header(default=None),
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
) -> CallerIdentity:
    cookie_header = request.headers.get("cookie")
    authed = await _verify_with_existing_website_auth(authorization, cookie_header)
    if authed:
        return authed

    session_tok = x_session_token or request.cookies.get("uts_session")
    if session_tok:
        try:
            payload = await verify_scoped_token(session_tok, expected_type="public_session")
            sid = str(payload["sub"])
            return CallerIdentity(
                user_id=f"anon:{sid}",
                auth_mode="http_only_cookie" if (not x_sess_present(x_session_token) and request.cookies.get("uts_session")) else "anonymous_session",
                role="public",
                is_authenticated=False,
                session_hash=hash_value(session_tok),
            )
        except jwt.PyJWTError as exc:
            AUTH_FAILURES_TOTAL.labels(reason="invalid_session_token").inc()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session token",
            ) from exc

    AUTH_FAILURES_TOTAL.labels(reason="missing_credentials").inc()
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication or valid session required",
    )


def x_sess_present(val: str | None) -> bool:
    return bool(val and val.strip())


async def require_authenticated_user(
    caller: CallerIdentity = Depends(resolve_caller_identity),
) -> CallerIdentity:
    if not caller.is_authenticated:
        AUTH_FAILURES_TOTAL.labels(reason="unauthenticated_private_access").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated UptoSkills account required for this operation",
        )
    return caller


async def require_admin_role(
    caller: CallerIdentity = Depends(require_authenticated_user),
) -> CallerIdentity:
    if caller.role not in {"admin", "security_auditor"}:
        AUTH_FAILURES_TOTAL.labels(reason="admin_role_required").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin or security_auditor role required",
        )
    return caller


def verify_owner(resource_owner_id: str, caller: CallerIdentity) -> None:
    if resource_owner_id != caller.user_id:
        AUTH_FAILURES_TOTAL.labels(reason="cross_user_access_denied").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: resource belongs to another user",
        )


def parse_uuid(value: str) -> UUID:
    try:
        return UUID(value)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid UUID") from exc
