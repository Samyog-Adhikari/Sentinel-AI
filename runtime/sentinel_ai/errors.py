"""Standard structured error handling for Sentinel AI runtime."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse

if TYPE_CHECKING:
    from fastapi.exceptions import RequestValidationError


class SentinelAPIError(Exception):
    """Base application exception with structured error envelope."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}


def format_error_response(
    status_code: int,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    """Format standard JSON response envelope for errors."""
    return JSONResponse(
        status_code=status_code,
        content={
            "error": code,
            "message": message,
            "details": details or {},
        },
    )


async def sentinel_api_error_handler(
    _request: Request,
    exc: SentinelAPIError,
) -> JSONResponse:
    """Handle custom SentinelAPIError."""
    return format_error_response(
        status_code=exc.status_code,
        code=exc.code,
        message=exc.message,
        details=exc.details,
    )


async def http_exception_handler(
    _request: Request,
    exc: HTTPException,
) -> JSONResponse:
    """Handle standard FastAPI/Starlette HTTPException with standard envelope."""
    code = "not_implemented" if exc.status_code == status.HTTP_501_NOT_IMPLEMENTED else "http_error"
    if exc.status_code == status.HTTP_404_NOT_FOUND:
        code = "not_found"
    elif exc.status_code == status.HTTP_401_UNAUTHORIZED:
        code = "unauthorized"
    elif exc.status_code == status.HTTP_403_FORBIDDEN:
        code = "forbidden"
    elif exc.status_code == status.HTTP_400_BAD_REQUEST:
        code = "bad_request"

    detail_str = str(exc.detail) if exc.detail else "An HTTP error occurred"
    return format_error_response(
        status_code=exc.status_code,
        code=code,
        message=detail_str,
    )


async def validation_exception_handler(
    _request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Handle Pydantic request validation errors."""
    errors = exc.errors()
    return format_error_response(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        code="validation_failed",
        message="Request validation failed",
        details={"validation_errors": errors},
    )
