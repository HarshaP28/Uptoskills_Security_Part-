"""CSRF protection (SR-10): Origin/Referer validation + signed X-CSRF-Token check for cookie auth."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from urllib.parse import urlparse

from fastapi import HTTPException, Request, status

from app.core.config import get_settings
from app.core.metrics import SECURITY_BLOCKS_TOTAL

_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def mint_csrf_token(session_id: str) -> str:
    secret = get_settings().gateway_signing_secret.encode("utf-8")
    nonce = secrets.token_hex(8)
    sig = hmac.new(secret, f"{session_id}:{nonce}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return f"{nonce}.{sig}"


def verify_csrf_token(token: str, session_id: str) -> bool:
    if not token or "." not in token:
        return False
    nonce, sig = token.split(".", 1)
    secret = get_settings().gateway_signing_secret.encode("utf-8")
    expected = hmac.new(secret, f"{session_id}:{nonce}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return hmac.compare_digest(sig, expected)


def enforce_csrf_for_cookie_auth(request: Request) -> None:
    """
    For state-changing requests authenticated via Cookie (without Authorization Bearer or
    explicit X-Session-Token header), require:
    1) Trusted Origin/Referer matching ALLOWED_ORIGINS
    2) Matching double-submit X-CSRF-Token header when `uts_csrf` cookie is present
    """
    if request.method.upper() not in _UNSAFE_METHODS:
        return
    auth_header = request.headers.get("authorization", "")
    x_sess = request.headers.get("x-session-token", "")
    cookie_header = request.headers.get("cookie", "")
    if auth_header.lower().startswith("bearer ") or x_sess or not cookie_header:
        return

    settings = get_settings()
    allowed_origins = {o.rstrip("/").lower() for o in settings.cors_origins_list}

    origin = (request.headers.get("origin") or "").rstrip("/").lower()
    referer = request.headers.get("referer") or ""
    ref_origin = ""
    if referer:
        p = urlparse(referer)
        if p.scheme and p.netloc:
            ref_origin = f"{p.scheme}://{p.netloc}".lower()

    candidate = origin or ref_origin
    if not candidate or candidate not in allowed_origins:
        SECURITY_BLOCKS_TOTAL.labels(layer="csrf_guard", reason="untrusted_origin").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed: untrusted or missing Origin/Referer for cookie session.",
        )

    csrf_cookie = request.cookies.get("uts_csrf")
    csrf_header = request.headers.get("x-csrf-token", "")
    if csrf_cookie and (not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header)):
        SECURITY_BLOCKS_TOTAL.labels(layer="csrf_guard", reason="csrf_token_mismatch").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed: X-CSRF-Token mismatch.",
        )
