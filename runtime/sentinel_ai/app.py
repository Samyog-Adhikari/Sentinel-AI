"""FastAPI application factory for Sentinel AI.

Creates the app with comprehensive security middleware:
- Loopback host validation (anti DNS rebinding)
- Rate limiting protection
- Request payload size limiting
- CORS restricted to Next.js origin
- Per-launch Bearer token authentication
- Per-session X-CSRF-Token anti-forgery validation on state-changing requests
- Session storage lifecycle (temporary folder cleanup on shutdown)
"""

from __future__ import annotations

import secrets
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any, ClassVar, cast

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from sentinel_ai.errors import (
    SentinelAPIError,
    format_error_response,
    http_exception_handler,
    sentinel_api_error_handler,
    validation_exception_handler,
)
from sentinel_ai.events import ProjectEventBus
from sentinel_ai.orchestrator import MockModelAdapter, OrchestratorEngine
from sentinel_ai.security import (
    CSRFMiddleware,
    RateLimitMiddleware,
    RequestSizeLimitMiddleware,
)
from sentinel_ai.session import SessionStore
from sentinel_ai.storage import SessionStorage

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

# ---------------------------------------------------------------------------
# Security middleware
# ---------------------------------------------------------------------------

class TokenAuthMiddleware(BaseHTTPMiddleware):
    """Validate the per-launch session token on every request."""

    def __init__(self, app: Any, token: str) -> None:
        super().__init__(app)
        self.token = token

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        # Allow health check without auth
        if request.url.path in ("/health", "/docs", "/openapi.json"):
            return cast("Response", await call_next(request))

        auth_header = request.headers.get("authorization", "")
        if not auth_header.startswith("Bearer "):
            return format_error_response(
                status_code=401,
                code="missing_token",
                message="Authorization header required",
            )

        provided_token = auth_header.removeprefix("Bearer ")
        if not secrets.compare_digest(provided_token, self.token):
            return format_error_response(
                status_code=401,
                code="invalid_token",
                message="Invalid session token",
            )

        return cast("Response", await call_next(request))


class HostValidationMiddleware(BaseHTTPMiddleware):
    """Reject requests with unexpected Host headers to prevent DNS rebinding."""

    ALLOWED_HOSTS: ClassVar[set[str]] = {"127.0.0.1", "localhost"}

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        host = request.headers.get("host", "")
        # Strip port number for comparison
        hostname = host.split(":")[0] if ":" in host else host

        if hostname not in self.ALLOWED_HOSTS:
            return format_error_response(
                status_code=403,
                code="invalid_host",
                message="Request rejected: invalid Host header",
            )

        return cast("Response", await call_next(request))


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------

def create_app(
    session_token: str,
    csrf_token: str | None = None,
    storage: SessionStorage | None = None,
    rate_limit_requests: int = 120,
) -> FastAPI:
    """Create and configure the Sentinel AI FastAPI application.

    Args:
        session_token: Per-launch session token for Bearer authentication.
        csrf_token: Per-session anti-forgery token for state-changing operations.
        storage: Optional pre-configured session storage instance.
        rate_limit_requests: Max requests allowed per second on loopback.
    """
    effective_csrf_token = csrf_token or secrets.token_urlsafe(32)
    session_storage = storage or SessionStorage()
    event_bus = ProjectEventBus()
    session_store = SessionStore()
    orchestrator = OrchestratorEngine(
        session_store=session_store,
        model_adapter=MockModelAdapter(),
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        # Startup: initialize temporary session directory
        session_storage.initialize()
        app.state.storage = session_storage
        app.state.event_bus = event_bus
        app.state.session_store = session_store
        app.state.orchestrator = orchestrator
        try:
            yield
        finally:
            # Shutdown: clean up temporary storage
            session_storage.cleanup()

    app = FastAPI(
        title="Sentinel AI Runtime",
        version="0.1.0",
        description="Local runtime for AI-orchestrated bug bounty research",
        docs_url="/docs",
        redoc_url=None,
        lifespan=lifespan,
    )

    # State
    app.state.session_token = session_token
    app.state.csrf_token = effective_csrf_token
    app.state.storage = session_storage
    app.state.event_bus = event_bus
    app.state.session_store = session_store
    app.state.orchestrator = orchestrator

    # Register structured error handlers
    app.add_exception_handler(SentinelAPIError, sentinel_api_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(HTTPException, http_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, validation_exception_handler)  # type: ignore[arg-type]

    # Security middleware (order matters: in Starlette, last added runs first)
    # 1. State-changing CSRF validation
    app.add_middleware(CSRFMiddleware, csrf_token=effective_csrf_token)
    # 2. Token authentication
    app.add_middleware(TokenAuthMiddleware, token=session_token)
    # 3. CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
        allow_credentials=False,
    )
    # 4. Request size limiting
    app.add_middleware(RequestSizeLimitMiddleware)
    # 5. Loopback rate limiting
    app.add_middleware(RateLimitMiddleware, max_requests=rate_limit_requests, window_seconds=1.0)
    # 6. Host validation (outermost: executed first)
    app.add_middleware(HostValidationMiddleware)

    # Mount API router
    from sentinel_ai.api import router as api_router

    app.include_router(api_router, prefix="/v1")

    # Health check (unauthenticated)
    @app.get("/health")
    async def health_check() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "0.1.0",
            "loopback_only": True,
            "session_active": True,
        }

    return app
