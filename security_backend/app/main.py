"""UptoSkills AI Security Gateway — FastAPI Application Entrypoint."""
from __future__ import annotations

import json
import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import (
    ai_gateway,
    auth_security,
    conversations,
    documents,
    knowledge_base,
    privacy,
    security_ops,
    voice,
)
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging, correlation_id_ctx, log_security_audit_event
from app.db.session import close_db, init_db
from app.security.abuse_guard import abuse_store
from app.security.auth import auth_cache, hash_value
from app.security.input_guard import detect_sqli_or_xss
from app.security.rate_limit import rate_limiter

logger = logging.getLogger(__name__)
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_file_path)
    await init_db()
    logger.info("UptoSkills AI Security Gateway started (env=%s)", settings.app_env)
    yield
    await auth_cache.aclose()
    await rate_limiter.aclose()
    await abuse_store.aclose()
    await close_db()
    logger.info("UptoSkills AI Security Gateway stopped")


def _extract_effective_scheme(request: Request) -> str:
    fwd_proto = request.headers.get("x-forwarded-proto", "")
    if fwd_proto:
        return fwd_proto.split(",")[0].strip().lower()
    cf_visitor = request.headers.get("cf-visitor", "")
    if cf_visitor:
        try:
            scheme = str(json.loads(cf_visitor).get("scheme", "")).lower()
            if scheme:
                return scheme
        except ValueError:
            pass
    return request.url.scheme.lower()


def _is_internal_health_or_metrics_probe(request: Request) -> bool:
    client_host = (request.client.host if request.client else "").lower()
    return client_host in _LOOPBACK_HOSTS and request.url.path in {"/api/ai/health", "/api/ai/metrics"}


def apply_security_headers(response: Response, settings: Settings, req_id: str) -> Response:
    """Attach full OWASP HTTP security & anti-cache headers to every response."""
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "microphone=(self), geolocation=(), camera=()"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none';"
    )
    if settings.require_https:
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    return response


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        docs_url="/api/ai/docs" if settings.app_env != "production" else None,
        redoc_url=None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Session-Token", "X-CSRF-Token", "X-Request-ID"],
    )

    @app.middleware("http")
    async def security_headers_and_https_middleware(request: Request, call_next) -> Response:
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        tok = correlation_id_ctx.set(req_id)
        t0 = time.perf_counter()
        active_settings = get_settings()
        ip_h = hash_value(request.client.host if request.client else "unknown")[:24]

        try:
            # Scan URL query parameters globally against SQLi / XSS
            raw_query = request.url.query
            if raw_query:
                bad_q, q_reason = detect_sqli_or_xss(raw_query)
                if bad_q:
                    log_security_audit_event(
                        layer="input_guard",
                        event_type=q_reason or "query_sqli_xss",
                        status_code=400,
                        actor_id="anonymous",
                        ip_hash=ip_h,
                        path=request.url.path,
                        method=request.method,
                    )
                    resp = JSONResponse(
                        status_code=400,
                        content={"error": "unsafe_query_parameter", "request_id": req_id},
                    )
                    return apply_security_headers(resp, active_settings, req_id)

            if active_settings.require_https:
                proto = _extract_effective_scheme(request)
                if proto != "https" and not _is_internal_health_or_metrics_probe(request):
                    log_security_audit_event(
                        layer="https_enforcer",
                        event_type="insecure_http_rejected",
                        status_code=403,
                        actor_id="anonymous",
                        ip_hash=ip_h,
                        path=request.url.path,
                        method=request.method,
                    )
                    resp = JSONResponse(
                        status_code=403,
                        content={"error": "HTTPS is required", "request_id": req_id},
                    )
                    return apply_security_headers(resp, active_settings, req_id)

            response: Response = await call_next(request)
            latency_ms = int((time.perf_counter() - t0) * 1000)
            if response.status_code >= 400:
                log_security_audit_event(
                    layer="http_gateway",
                    event_type=f"http_{response.status_code}",
                    status_code=response.status_code,
                    actor_id="caller",
                    ip_hash=ip_h,
                    path=request.url.path,
                    method=request.method,
                )
            else:
                logger.info(
                    "request_completed method=%s path=%s status=%d latency_ms=%d",
                    request.method,
                    request.url.path,
                    response.status_code,
                    latency_ms,
                )
            return apply_security_headers(response, active_settings, req_id)
        finally:
            correlation_id_ctx.reset(tok)

    @app.exception_handler(HTTPException)
    async def safe_http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        req_id = correlation_id_ctx.get()
        resp = JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "request_id": req_id},
            headers=exc.headers,
        )
        return apply_security_headers(resp, get_settings(), req_id)  # type: ignore[return-value]

    @app.exception_handler(Exception)
    async def safe_global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = correlation_id_ctx.get()
        logger.error("Unhandled gateway exception (%s): %s", req_id, type(exc).__name__)
        resp = JSONResponse(
            status_code=500,
            content={
                "error": "internal_server_error",
                "message": "An unexpected error occurred. Please try again later.",
                "request_id": req_id,
            },
        )
        return apply_security_headers(resp, get_settings(), req_id)  # type: ignore[return-value]

    app.include_router(ai_gateway.router)
    app.include_router(auth_security.router)
    app.include_router(conversations.router)
    app.include_router(documents.router)
    app.include_router(knowledge_base.router)
    app.include_router(privacy.router)
    app.include_router(voice.router)
    app.include_router(security_ops.router)
    return app


app = create_app()
