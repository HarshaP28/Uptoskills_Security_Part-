"""CSRF protection for cookie-authenticated state-changing requests."""
from __future__ import annotations

from urllib.parse import urlparse

from fastapi import HTTPException, Request, status

from app.core.config import get_settings
from app.core.metrics import SECURITY_BLOCKS_TOTAL

_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def enforce_csrf_for_cookie_auth(request: Request) -> None:
    """
    When a request uses HTTP-only cookies (without Authorization Bearer header) on a
    state-changing method, require Origin or Referer to match ALLOWED_ORIGINS.
    """
    if request.method.upper() not in _UNSAFE_METHODS:
        return
    auth_header = request.headers.get("authorization", "")
    cookie_header = request.headers.get("cookie", "")
    if auth_header.lower().startswith("bearer ") or not cookie_header:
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
