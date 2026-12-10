from __future__ import annotations

import asyncio
import contextlib
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from oracle_mcp.application.connection_sync import ConnectionSynchronizer
from oracle_mcp.application.maintenance import cleanup_expired
from oracle_mcp.config import Settings, get_settings
from oracle_mcp.container import Container, build_container
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.infrastructure.auth import LocalTokenVerifier, build_auth_provider
from oracle_mcp.infrastructure.oauth_provider import PostgresOAuthProvider
from oracle_mcp.infrastructure.observability import METRICS, configure_logging
from oracle_mcp.presentation.mcp_server import build_mcp
from oracle_mcp.presentation.middleware import (
    CorrelationIdMiddleware,
    LocalRateLimitMiddleware,
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
    add_no_store,
)
from oracle_mcp.presentation.web.auth import build_auth_router
from oracle_mcp.presentation.web.context import WEB_ROOT, LoginRequired, WebContext
from oracle_mcp.presentation.web.portal import build_portal_router

logger = structlog.get_logger(__name__)
_MAINTENANCE_SECONDS = 300


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    container = build_container(settings)
    auth = build_auth_provider(settings, container.registry, container.sessions)
    oauth = auth if isinstance(auth, PostgresOAuthProvider) else None
    if oauth is not None:
        oauth.on_session_revoked(container.accounts.revoke_session)
    mcp = build_mcp(container, auth)
    mcp_app = mcp.http_app(
        path="/mcp",
        transport="streamable-http",
        stateless_http=False,
        allowed_hosts=settings.allowed_hosts,
        allowed_origins=settings.allowed_origins,
    )
    local_auth = (
        auth if isinstance(auth, LocalTokenVerifier) and settings.local_portal_enabled else None
    )
    web = WebContext(container, local_auth=local_auth)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        maintenance: asyncio.Task[None] | None = None
        app.state.synchronized = settings.environment == "test"
        if settings.environment != "test":
            app.state.synchronized = await _synchronize(container)
            maintenance = asyncio.create_task(_maintain(app, container))
        async with mcp_app.lifespan(app):
            try:
                yield
            finally:
                if maintenance is not None:
                    maintenance.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await maintenance
                await container.close()

    app = FastAPI(
        title="Oracle MCP",
        version="0.2.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.registry = container.registry
    app.state.container = container
    app.state.web = web
    app.state.database_engine = container.engine
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        # MCP clients authenticate with bearer tokens; cookies never cross origins.
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "MCP-Protocol-Version", "Mcp-Session-Id"],
        expose_headers=["Mcp-Session-Id", "WWW-Authenticate"],
    )
    app.middleware("http")(add_no_store)
    app.add_middleware(LocalRateLimitMiddleware, requests_per_minute=settings.rate_limit)
    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=settings.max_request_bytes)
    app.add_middleware(SecurityHeadersMiddleware, production=settings.environment == "production")
    app.add_middleware(CorrelationIdMiddleware)

    @app.exception_handler(LoginRequired)
    async def handle_login(request: Request, exc: Exception) -> Response:
        return web.login_redirect(request)

    @app.exception_handler(OracleMCPError)
    async def handle_domain_error(request: Request, exc: OracleMCPError) -> Response:
        if request.url.path.startswith(("/portal", "/auth")):
            return web.error(request, exc, getattr(request.state, "portal_user", None))
        return JSONResponse(
            {
                "status": "error",
                "code": exc.code,
                "message": exc.message,
                "retryable": exc.retryable,
                "correlation_id": getattr(request.state, "correlation_id", None),
            },
            status_code=exc.status_code,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation(request: Request, exc: RequestValidationError) -> Response:
        # The default handler echoes submitted values, which may include passwords.
        failure = OracleMCPError("SQL_VALIDATION_FAILED", "Some submitted fields are invalid.", 422)
        return await handle_domain_error(request, failure)

    @app.exception_handler(OSError)
    @app.exception_handler(SQLAlchemyError)
    async def handle_database(request: Request, exc: Exception) -> Response:
        logger.error("postgres_failure", error=type(exc).__name__)
        failure = OracleMCPError(
            "SERVICE_UNAVAILABLE", "The service is temporarily unavailable.", 503, True
        )
        return await handle_domain_error(request, failure)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", response_model=None)
    async def readyz(request: Request) -> Response:
        if settings.environment != "test":
            try:
                async with container.engine.connect() as connection:
                    await connection.execute(text("SELECT 1"))
            except (SQLAlchemyError, OSError):
                return JSONResponse(
                    {"status": "not_ready", "dependency": "postgresql"}, status_code=503
                )
            if not request.app.state.synchronized:
                return JSONResponse(
                    {"status": "not_ready", "dependency": "registry"}, status_code=503
                )
        return JSONResponse(
            {
                "status": "ready",
                "registered_connections": len(container.registry.list_available()),
            }
        )

    @app.get("/metrics")
    async def metrics(request: Request) -> Response:
        expected = settings.resolve_secret("metrics_token")
        presented = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not expected or not secrets.compare_digest(presented, expected):
            return JSONResponse({"status": "error", "code": "NOT_FOUND"}, status_code=404)
        utilization = container.pools.utilization
        return PlainTextResponse(
            METRICS.render(
                {
                    "oracle_pools": utilization["pools"],
                    "oracle_pool_busy_connections": utilization["busy"],
                }
            )
        )

    app.include_router(build_auth_router(web, oauth))
    app.include_router(build_portal_router(web, oauth))
    app.mount("/static", StaticFiles(directory=WEB_ROOT / "static"), name="static")
    # Mount the complete MCP resource app at root so RFC 9728 metadata remains at
    # /.well-known/oauth-protected-resource/mcp instead of being double-prefixed.
    app.mount("/", mcp_app)
    return app


async def _synchronize(container: Container) -> bool:
    """Project the registry into PostgreSQL. Readiness stays false until it succeeds."""
    try:
        report = await ConnectionSynchronizer(
            container.sessions, container.credentials.cipher()
        ).synchronize(container.registry)
    except (SQLAlchemyError, OracleMCPError, OSError) as exc:
        logger.error("registry_sync_failed", error=type(exc).__name__)
        return False
    logger.info(
        "registry_synchronized",
        created=list(report.created),
        updated=list(report.updated),
        quarantined=list(report.quarantined),
    )
    return True


async def _maintain(app: FastAPI, container: Container) -> None:
    while True:
        await asyncio.sleep(15 if not app.state.synchronized else _MAINTENANCE_SECONDS)
        try:
            if not app.state.synchronized:
                app.state.synchronized = await _synchronize(container)
                continue
            await container.changes.expire_stale()
            await cleanup_expired(container.settings, container.sessions)
            await container.pools.evict_idle()
        except Exception as exc:
            logger.error("maintenance_failed", error=type(exc).__name__)


def __getattr__(name: str) -> FastAPI:
    """Build the ASGI application on first access so imports have no side effects."""
    if name == "app":
        application = create_app()
        globals()["app"] = application
        return application
    raise AttributeError(name)
