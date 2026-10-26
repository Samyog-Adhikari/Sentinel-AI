"""Security middleware implementations for Sentinel AI runtime.

Enforces:
- Anti-forgery CSRF validation on state-changing requests.
- Rate limiting to protect against runaway client loops.
- Request payload size limits.
"""

from __future__ import annotations

import secrets
import time
from typing import TYPE_CHECKING, Any, ClassVar, cast

from starlette.middleware.base import BaseHTTPMiddleware

from sentinel_ai.errors import format_error_response

if TYPE_CHECKING:
    from fastapi import Request, Response


class CSRFMiddleware(BaseHTTPMiddleware):
    """Enforce per-session anti-forgery tokens on all state-changing HTTP methods."""

    SAFE_METHODS: ClassVar[set[str]] = {"GET", "HEAD", "OPTIONS"}
    PUBLIC_PATHS: ClassVar[set[str]] = {"/health", "/docs", "/openapi.json"}

    def __init__(self, app: Any, csrf_token: str) -> None:
        super().__init__(app)
        self.csrf_token = csrf_token

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        if request.url.path in self.PUBLIC_PATHS or request.method in self.SAFE_METHODS:
            return cast("Response", await call_next(request))

        provided_csrf = request.headers.get("x-csrf-token", "")
        if not provided_csrf or not secrets.compare_digest(provided_csrf, self.csrf_token):
            return format_error_response(
                status_code=403,
                code="invalid_csrf_token",
                message="State-changing requests require a valid X-CSRF-Token header",
            )

        return cast("Response", await call_next(request))


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window rate limiter for the loopback interface."""

    def __init__(self, app: Any, max_requests: int = 120, window_seconds: float = 1.0) -> None:
        super().__init__(app)
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._request_timestamps: list[float] = []

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        if request.url.path in ("/health", "/docs", "/openapi.json"):
            return cast("Response", await call_next(request))

        now = time.monotonic()
        cutoff = now - self.window_seconds

        # Clean old timestamps
        self._request_timestamps = [t for t in self._request_timestamps if t > cutoff]

        if len(self._request_timestamps) >= self.max_requests:
            return format_error_response(
                status_code=429,
                code="rate_limit_exceeded",
                message="Too many requests; rate limit threshold exceeded",
                details={"retry_after_seconds": round(self.window_seconds, 2)},
            )

        self._request_timestamps.append(now)
        return cast("Response", await call_next(request))


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Enforces request body size limits to prevent memory exhaustion."""

    def __init__(
        self,
        app: Any,
        default_max_bytes: int = 10 * 1024 * 1024,  # 10 MB
        evidence_max_bytes: int = 50 * 1024 * 1024,  # 50 MB
    ) -> None:
        super().__init__(app)
        self.default_max_bytes = default_max_bytes
        self.evidence_max_bytes = evidence_max_bytes

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        content_length_header = request.headers.get("content-length")
        if content_length_header:
            try:
                content_length = int(content_length_header)
                limit = (
                    self.evidence_max_bytes
                    if "/evidence" in request.url.path
                    else self.default_max_bytes
                )
                if content_length > limit:
                    return format_error_response(
                        status_code=413,
                        code="payload_too_large",
                        message=f"Request entity exceeds size limit of {limit} bytes",
                        details={"content_length": content_length, "limit_bytes": limit},
                    )
            except ValueError:
                return format_error_response(
                    status_code=400,
                    code="invalid_content_length",
                    message="Content-Length header must be a valid integer",
                )

        return cast("Response", await call_next(request))
