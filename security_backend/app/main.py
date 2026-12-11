"""UptoSkills AI Security Gateway — FastAPI Application Entrypoint."""
from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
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
from app.core.config import get_settings
from app.core.logging import configure_logging, correlation_id_ctx
from app.db.session import close_db, init_db
from app.security.abuse_guard import abuse_store
from app.security.auth import auth_cache
from app.security.rate_limit import rate_limiter

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging()
    await init_db()
    logger.info("UptoSkills AI Security Gateway started (env=%s)", get_settings().app_env)
    yield
    await auth_cache.aclose()
    await rate_limiter.aclose()
    await abuse_store.aclose()
    await close_db()
    logger.info("UptoSkills AI Security Gateway stopped")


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
        try:
            if settings.require_https:
                proto = request.headers.get("x-forwarded-proto", request.url.scheme)
                if proto != "https":
                    return JSONResponse(
                        status_code=403,
                        content={"error": "HTTPS is required", "request_id": req_id},
                    )

            response: Response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            response.headers["Permissions-Policy"] = "microphone=(self)"
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none';"
            )
            if settings.require_https:
                response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
            return response
        finally:
            correlation_id_ctx.reset(tok)

    @app.exception_handler(Exception)
    async def safe_global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        # Never expose internal stack traces, paths, or secrets in API error responses
        req_id = correlation_id_ctx.get()
        logger.error("Unhandled gateway exception (%s): %s", req_id, type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "error": "internal_server_error",
                "message": "An unexpected error occurred. Please try again later.",
                "request_id": req_id,
            },
        )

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
