"""
Authentication & Authorization Reuse Module.
- Reuses the existing UptoSkills website authentication (/api/auth/me with Bearer JWT or cookie)
- Caches verified /api/auth/me identities briefly in Redis while honoring immediate JTI revocation
- Never introduces an unnecessary separate login UI
- Enforces strict cross-user conversation ownership & field-level encryption for PII
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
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
from app.core.redis_client import ManagedRedisConnector
from app.db.models import InternAccount
from app.db.session import get_session_factory
from app.security.abuse_guard import abuse_store


@dataclass
class CallerIdentity:
    user_id: str
    auth_mode: str  # website_bearer|website_cookie|website_shared_jwt|local_dev_jwt|anonymous_session
    role: str       # public|user|student|intern|security_auditor|admin
    is_authenticated: bool
    session_hash: str


class AuthCacheStore:
    """Short-TTL Redis/memory cache for upstream /api/auth/me identity lookups."""

    def __init__(self) -> None:
        self._connector = ManagedRedisConnector("auth_cache")
        self._mem_cache: dict[str, tuple[float, dict[str, str]]] = {}

    async def get(self, cred_hash: str) -> dict[str, str] | None:
        r = await self._connector.get_client()
        if r is not None:
            raw = await r.get(f"sec:authme:{cred_hash}")
            if raw:
                try:
                    data = json.loads(raw)
                    if isinstance(data, dict) and data.get("user_id") and data.get("role"):
                        return {
                            "user_id": str(data["user_id"]),
                            "role": str(data["role"]),
                            "auth_mode": str(data.get("auth_mode", "website_bearer")),
                        }
                except ValueError:
                    return None
            return None

        entry = self._mem_cache.get(cred_hash)
        if not entry:
            return None
        exp, payload = entry
        if time.monotonic() >= exp:
            self._mem_cache.pop(cred_hash, None)
            return None
        return payload

    async def set(self, cred_hash: str, payload: dict[str, str], ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        r = await self._connector.get_client()
        if r is not None:
            await r.set(f"sec:authme:{cred_hash}", json.dumps(payload), ex=ttl_seconds)
            return
        self._mem_cache[cred_hash] = (time.monotonic() + ttl_seconds, payload)

    async def aclose(self) -> None:
        await self._connector.aclose()

    def reset_for_tests(self) -> None:
        self._connector.reset_for_tests()
        self._mem_cache.clear()


auth_cache = AuthCacheStore()

_ROLE_MAP: dict[str, str] = {
    "admin": "admin",
    "administrator": "admin",
    "superadmin": "admin",
    "super_admin": "admin",
    "security_auditor": "security_auditor",
    "auditor": "security_auditor",
    "secops": "security_auditor",
    "intern": "intern",
    "trainee": "intern",
    "student": "student",
    "user": "user",
    "learner": "user",
    "member": "user",
}


def normalize_role(raw_role: Any) -> str:
    if isinstance(raw_role, list) and raw_role:
        raw_role = raw_role[0]
    key = str(raw_role or "").strip().lower()
    return _ROLE_MAP.get(key, "user")


def extract_user_payload(data: Any) -> tuple[str, str] | None:
    """Extract (user_id, normalized_role) from common UptoSkills /api/auth/me JSON formats."""
    if not isinstance(data, dict):
        return None
    candidates: list[dict] = []
    if isinstance(data.get("data"), dict):
        inner = data["data"]
        if isinstance(inner.get("user"), dict):
            candidates.append(inner["user"])
        candidates.append(inner)
    if isinstance(data.get("user"), dict):
        candidates.append(data["user"])
    candidates.append(data)

    for obj in candidates:
        uid = str(obj.get("id") or obj.get("userId") or obj.get("user_id") or obj.get("_id") or obj.get("sub") or "").strip()
        if uid:
            raw_role = obj.get("role") or obj.get("userRole") or obj.get("roles") or "student"
            return uid, normalize_role(raw_role)
    return None


def _read_unverified_jwt_meta(authorization: str | None) -> tuple[str | None, str | None, int | None]:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None, None, None
    raw_tok = authorization.split(" ", 1)[1].strip()
    if raw_tok.count(".") != 2:
        return None, None, None
    try:
        unverified = jwt.decode(raw_tok, options={"verify_signature": False, "verify_exp": False})
        jti = unverified.get("jti")
        email = unverified.get("email") or unverified.get("sub")
        iat = unverified.get("iat")
        return (str(jti) if jti else None, str(email).strip().lower() if email else None, int(iat) if iat is not None else None)
    except Exception:  # noqa: BLE001
        return None, None, None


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
    (used by https://uptoskill-ai-chatbot.vercel.app/) or optional shared HS256 JWT secret
    without duplicating login flows.
    """
    settings = get_settings()
    if not authorization and not cookie_header:
        return None

    # Honor JTI revocation & post-password-reset session epoch cutoffs immediately
    bearer_jti, bearer_acct, bearer_iat = _read_unverified_jwt_meta(authorization)
    if bearer_jti and await abuse_store.is_jti_revoked(bearer_jti):
        return None
    if bearer_acct and bearer_iat is not None:
        acct_h = hash_value(f"acct:{bearer_acct}")
        if await abuse_store.is_account_revoked_before(acct_h, bearer_iat):
            return None

    # First check first-party verified Intern Code gateway session (Bearer or HttpOnly uts_auth cookie)
    gw_token = None
    if authorization and authorization.lower().startswith("bearer "):
        gw_token = authorization.split(" ", 1)[1].strip()
    elif cookie_header:
        for chunk in cookie_header.split(";"):
            k, _, v = chunk.strip().partition("=")
            if k == "uts_auth" and v:
                gw_token = v.strip()
                break

    if gw_token:
        try:
            payload = await verify_scoped_token(gw_token, expected_type="intern_gateway_user")
            acct_id = str(payload["sub"])
            async with get_session_factory()() as db:
                acct = await db.get(InternAccount, UUID(acct_id))
            if acct is not None and acct.is_active:
                return CallerIdentity(
                    user_id=acct_id,
                    auth_mode="intern_gateway_cookie" if not authorization else "intern_gateway_bearer",
                    role=normalize_role(acct.role),
                    is_authenticated=True,
                    session_hash=hash_value(gw_token),
                )
            return None
        except (jwt.PyJWTError, ValueError):
            pass

    # Optional fast-path: shared JWT secret issued directly by UptoSkills backend
    if settings.uptoskills_shared_jwt_secret and authorization and authorization.lower().startswith("bearer "):
        raw_tok = authorization.split(" ", 1)[1].strip()
        try:
            payload = jwt.decode(raw_tok, settings.uptoskills_shared_jwt_secret, algorithms=["HS256"])
            if await abuse_store.is_jti_revoked(payload.get("jti")):
                return None
            extracted = extract_user_payload(payload)
            if extracted:
                uid, role = extracted
                return CallerIdentity(
                    user_id=uid,
                    auth_mode="website_shared_jwt",
                    role=role,
                    is_authenticated=True,
                    session_hash=hash_value(raw_tok),
                )
        except jwt.PyJWTError:
            pass

    raw_cred = authorization or cookie_header or ""
    cred_hash = hash_value(raw_cred)
    if settings.auth_cache_ttl_seconds > 0 and raw_cred:
        cached = await auth_cache.get(cred_hash)
        if cached:
            return CallerIdentity(
                user_id=cached["user_id"],
                auth_mode=cached["auth_mode"],
                role=cached["role"],
                is_authenticated=True,
                session_hash=cred_hash,
            )

    headers: dict[str, str] = {"Accept": "application/json"}
    if authorization:
        headers["Authorization"] = authorization
    if cookie_header:
        headers["Cookie"] = cookie_header

    try:
        async with httpx.AsyncClient(timeout=settings.auth_verify_timeout_seconds) as client:
            resp = await client.get(settings.uptoskills_auth_me_url, headers=headers)
            if resp.status_code == 200:
                extracted = extract_user_payload(resp.json())
                if extracted:
                    uid, role = extracted
                    mode = "website_bearer" if authorization else "website_cookie"
                    if settings.auth_cache_ttl_seconds > 0 and raw_cred:
                        await auth_cache.set(
                            cred_hash,
                            {"user_id": uid, "role": role, "auth_mode": mode},
                            ttl_seconds=settings.auth_cache_ttl_seconds,
                        )
                    return CallerIdentity(
                        user_id=uid,
                        auth_mode=mode,
                        role=role,
                        is_authenticated=True,
                        session_hash=cred_hash,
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
                role=normalize_role(payload.get("role", "student")),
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
