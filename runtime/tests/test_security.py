"""Unit and integration tests for FastAPI security middleware."""

from __future__ import annotations

import httpx
import pytest

from sentinel_ai.app import create_app


@pytest.mark.asyncio
async def test_health_check_public() -> None:
    token = "secret-token-12345678901234567890"
    app = create_app(session_token=token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        res = await client.get("/health")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ok"


@pytest.mark.asyncio
async def test_auth_middleware_rejects_missing_token() -> None:
    token = "secret-token-12345678901234567890"
    app = create_app(session_token=token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        res = await client.get("/v1/projects")
        assert res.status_code == 401
        assert res.json()["error"] == "missing_token"


@pytest.mark.asyncio
async def test_auth_middleware_rejects_invalid_token() -> None:
    token = "secret-token-12345678901234567890"
    app = create_app(session_token=token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        res = await client.get(
            "/v1/projects",
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert res.status_code == 401
        assert res.json()["error"] == "invalid_token"


@pytest.mark.asyncio
async def test_auth_middleware_accepts_valid_token_and_hits_stub() -> None:
    token = "secret-token-12345678901234567890"
    app = create_app(session_token=token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        res = await client.get(
            "/v1/projects",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert res.status_code == 501


@pytest.mark.asyncio
async def test_host_header_middleware_rejects_external_hosts() -> None:
    token = "secret-token-12345678901234567890"
    app = create_app(session_token=token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        res = await client.get(
            "/health",
            headers={"Host": "attacker.com"},
        )
        assert res.status_code == 403
        assert res.json()["error"] == "invalid_host"
