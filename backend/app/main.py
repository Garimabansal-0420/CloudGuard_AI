"""FastAPI application factory with middleware, error envelopes, and lifespan wiring."""

from __future__ import annotations

import logging
import secrets
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .api.v1 import alerts, auth, health, ingest, metrics
from .core.config import Settings, get_settings
from .core.errors import AppError
from .core.logging import configure_logging, request_id_ctx
from .core.rate_limit import SlidingWindowRateLimiter
from .db.alert_repo import AlertRepository, AuditLogRepository, IncidentRepository
from .db.database import DatabaseManager
from .db.telemetry_repo import EventRepository
from .db.user_repo import RefreshTokenRepository, UserRepository
from .services.alert_service import AlertService
from .services.chat_service import ChatService
from .services.event_bus import AlertEventBus
from .services.playbook_service import PlaybookService
from .services.scorer import ThreatScorer, build_scorer

logger = logging.getLogger("cloudguard.api")


@dataclass
class AppContainer:
    settings: Settings
    db: DatabaseManager
    users_repo: UserRepository
    refresh_repo: RefreshTokenRepository
    events_repo: EventRepository
    incidents_repo: IncidentRepository
    alerts_repo: AlertRepository
    audit_repo: AuditLogRepository
    playbooks: PlaybookService
    scorer: ThreatScorer
    event_bus: AlertEventBus
    alert_service: AlertService
    chat_service: ChatService
    rate_limiter: SlidingWindowRateLimiter


def build_container(settings: Settings) -> AppContainer:
    db = DatabaseManager(settings.database_path)
    users_repo = UserRepository(db)
    refresh_repo = RefreshTokenRepository(db)
    events_repo = EventRepository(db)
    incidents_repo = IncidentRepository(db)
    alerts_repo = AlertRepository(db)
    audit_repo = AuditLogRepository(db)
    playbooks = PlaybookService(settings.playbooks_path)
    scorer = build_scorer(
        model_path=settings.model_path,
        blend_weight=settings.model_blend_weight,
        threshold_medium=settings.risk_threshold_medium,
        threshold_high=settings.risk_threshold_high,
    )
    event_bus = AlertEventBus()
    alert_service = AlertService(
        events_repo=events_repo,
        incidents_repo=incidents_repo,
        alerts_repo=alerts_repo,
        audit_repo=audit_repo,
        scorer=scorer,
        playbooks=playbooks,
        bus=event_bus,
    )
    chat_service = ChatService(
        alerts_repo=alerts_repo,
        incidents_repo=incidents_repo,
        events_repo=events_repo,
        playbooks=playbooks,
    )
    return AppContainer(
        settings=settings,
        db=db,
        users_repo=users_repo,
        refresh_repo=refresh_repo,
        events_repo=events_repo,
        incidents_repo=incidents_repo,
        alerts_repo=alerts_repo,
        audit_repo=audit_repo,
        playbooks=playbooks,
        scorer=scorer,
        event_bus=event_bus,
        alert_service=alert_service,
        chat_service=chat_service,
        rate_limiter=SlidingWindowRateLimiter(window_seconds=60.0),
    )


def _error_response(
    status_code: int,
    code: str,
    message: str,
    details: Any | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "error": {
            "code": code,
            "message": message,
            "request_id": request_id_ctx.get(),
        }
    }
    if details is not None:
        body["error"]["details"] = details
    return JSONResponse(status_code=status_code, content=body)


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or get_settings()
    configure_logging()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        container = build_container(settings)
        app_instance.state.container = container
        logger.info(
            "service_started",
            extra={"env": settings.app_env, "scorer_mode": container.scorer.mode},
        )
        try:
            yield
        finally:
            container.db.close()
            logger.info("service_stopped")

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="Real-time cloud threat ingestion, scoring, correlation, and triage API.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
    )

    @app.middleware("http")
    async def security_and_request_middleware(request: Request, call_next: Any) -> Any:
        req_id = request.headers.get("X-Request-ID") or f"req-{secrets.token_hex(8)}"
        token = request_id_ctx.set(req_id)
        started = time.perf_counter()
        try:
            path = request.url.path
            if path not in {"/healthz", "/readyz"} and hasattr(request.app.state, "container"):
                client_ip = request.client.host if request.client else "unknown"
                if "/auth/" in path:
                    group, limit = "auth", settings.rate_limit_auth_per_minute
                elif path.endswith("/ingest"):
                    group, limit = "ingest", settings.rate_limit_ingest_per_minute
                else:
                    group, limit = "default", settings.rate_limit_default_per_minute
                allowed, retry_after = request.app.state.container.rate_limiter.allow(
                    f"{group}:{client_ip}", limit
                )
                if not allowed:
                    resp = _error_response(
                        429,
                        "rate_limited",
                        "Too many requests. Please slow down.",
                    )
                    resp.headers["Retry-After"] = str(retry_after)
                    resp.headers["X-Request-ID"] = req_id
                    return resp

            response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.info(
                "http_request",
                extra={
                    "method": request.method,
                    "path": path,
                    "status": response.status_code,
                    "elapsed_ms": elapsed_ms,
                },
            )
            return response
        finally:
            request_id_ctx.reset(token)

    @app.exception_handler(AppError)
    async def app_error_handler(_request: Request, exc: AppError) -> JSONResponse:
        return _error_response(exc.status_code, exc.code, exc.message, exc.details)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return _error_response(422, "validation_error", "Request validation failed", exc.errors())

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return _error_response(exc.status_code, "http_error", str(exc.detail))

    @app.exception_handler(Exception)
    async def unhandled_error_handler(_request: Request, _exc: Exception) -> JSONResponse:
        logger.exception("unhandled_exception")
        return _error_response(500, "internal_error", "An unexpected internal error occurred")

    # Root probes and /ingest alias for direct compatibility with simulator replay.py
    app.include_router(health.router)
    app.include_router(ingest.router)

    prefix = settings.api_prefix
    app.include_router(auth.router, prefix=prefix)
    app.include_router(ingest.router, prefix=prefix)
    app.include_router(alerts.router, prefix=prefix)
    app.include_router(metrics.router, prefix=prefix)
    return app


app = create_app()
