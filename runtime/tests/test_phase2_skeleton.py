"""Comprehensive test suite for Phase 2: Runtime Skeleton and API surface."""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx
import pytest

from sentinel_ai.__main__ import assert_loopback_binding
from sentinel_ai.app import create_app
from sentinel_ai.storage import SessionStorage

if TYPE_CHECKING:
    from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Loopback binding verification
# ---------------------------------------------------------------------------

def test_refuses_non_loopback_binding() -> None:
    # Allowed
    assert_loopback_binding("127.0.0.1")
    assert_loopback_binding("localhost")
    assert_loopback_binding("::1")

    # Forbidden: public, 0.0.0.0, or external
    for forbidden in ["0.0.0.0", "192.168.1.10", "10.0.0.1", "researcher-pc.local"]:
        with pytest.raises(ValueError, match="refuses non-loopback"):
            assert_loopback_binding(forbidden)


# ---------------------------------------------------------------------------
# 2. Authentication & CSRF
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_auth_and_csrf_validation() -> None:
    session_token = "valid-session-token-12345"
    csrf_token = "valid-csrf-token-abcde"
    app = create_app(session_token=session_token, csrf_token=csrf_token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        # A) Missing session token on GET
        res = await client.get("/v1/programs")
        assert res.status_code == 401
        assert res.json()["error"] == "missing_token"

        # B) Invalid session token on GET
        res = await client.get(
            "/v1/programs",
            headers={"Authorization": "Bearer bad-token"},
        )
        assert res.status_code == 401
        assert res.json()["error"] == "invalid_token"

        # C) Valid session token on GET -> GET does NOT require CSRF
        res = await client.get(
            "/v1/session",
            headers={"Authorization": f"Bearer {session_token}"},
        )
        assert res.status_code == 501
        assert res.json()["error"] == "not_implemented"

        # D) POST without CSRF token -> Rejected 403
        res = await client.post(
            "/v1/projects",
            headers={"Authorization": f"Bearer {session_token}"},
            json={"name": "Test Project"},
        )
        assert res.status_code == 403
        assert res.json()["error"] == "invalid_csrf_token"

        # E) POST with invalid CSRF token -> Rejected 403
        res = await client.post(
            "/v1/projects",
            headers={
                "Authorization": f"Bearer {session_token}",
                "X-CSRF-Token": "wrong-csrf",
            },
            json={"name": "Test Project"},
        )
        assert res.status_code == 403
        assert res.json()["error"] == "invalid_csrf_token"

        # F) POST with valid session token and valid CSRF -> Accepted to 501 stub
        res = await client.post(
            "/v1/projects",
            headers={
                "Authorization": f"Bearer {session_token}",
                "X-CSRF-Token": csrf_token,
            },
            json={"name": "Test Project"},
        )
        assert res.status_code == 501
        assert res.json()["error"] == "not_implemented"


# ---------------------------------------------------------------------------
# 3. Host validation & DNS rebinding protection
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_host_header_anti_rebinding() -> None:
    session_token = "token-123"
    app = create_app(session_token=session_token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        # attacker host
        res = await client.get("/health", headers={"Host": "attacker.site:8000"})
        assert res.status_code == 403
        assert res.json()["error"] == "invalid_host"

        # legitimate host
        res = await client.get("/health", headers={"Host": "127.0.0.1:8000"})
        assert res.status_code == 200


# ---------------------------------------------------------------------------
# 4. Request size limiting
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_request_size_limits() -> None:
    session_token = "token-123"
    csrf_token = "csrf-123"
    app = create_app(session_token=session_token, csrf_token=csrf_token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        # Standard endpoint limit is 10MB -> 15MB content-length should be rejected
        res = await client.post(
            "/v1/projects",
            headers={
                "Authorization": f"Bearer {session_token}",
                "X-CSRF-Token": csrf_token,
                "Content-Length": str(15 * 1024 * 1024),
            },
        )
        assert res.status_code == 413
        assert res.json()["error"] == "payload_too_large"


# ---------------------------------------------------------------------------
# 5. Rate limiting
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_rate_limiting() -> None:
    session_token = "token-123"
    # Pass rate_limit_requests=5 to trigger rate limit threshold in test
    app = create_app(session_token=session_token, rate_limit_requests=5)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        responses = []
        for _ in range(10):
            res = await client.get(
                "/v1/programs",
                headers={"Authorization": f"Bearer {session_token}"},
            )
            responses.append(res.status_code)

        # At least one request was rate limited
        assert 429 in responses


# ---------------------------------------------------------------------------
# 6. Temporary session folder lifecycle
# ---------------------------------------------------------------------------

def test_session_storage_lifecycle(tmp_path: Path) -> None:
    storage = SessionStorage(base_dir=tmp_path)
    root = storage.initialize()
    assert root.exists()
    assert (root / "evidence").is_dir()
    assert (root / "tools").is_dir()
    assert (root / "reports").is_dir()
    assert (root / "exports").is_dir()

    # Prevent path traversal
    safe_path = storage.resolve_safe_path("evidence/sample.txt")
    assert safe_path.is_relative_to(root)

    with pytest.raises(ValueError, match="Path traversal"):
        storage.resolve_safe_path("../../../etc/passwd")

    # Cleanup removes the directory completely
    storage.cleanup()
    assert not root.exists()


# ---------------------------------------------------------------------------
# 7. Server-Sent Events (SSE) Stream & Event Bus
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_event_bus_pub_sub() -> None:
    """Verify event bus pub/sub channels, handshakes, and event delivery."""
    from sentinel_ai.events import ProjectEventBus

    bus = ProjectEventBus()
    subscriber = bus.subscribe("proj-test-sse")

    # 1. Handshake event
    first_event = await subscriber.__anext__()
    assert first_event.event == "connected"
    assert "proj-test-sse" in (first_event.data or "")

    # 2. Publish domain event
    delivered_count = await bus.publish(
        project_id="proj-test-sse",
        event_type="finding_discovered",
        data={"finding_id": "fnd-99", "severity": "high"},
    )
    assert delivered_count == 1

    # 3. Receive published event
    second_event = await subscriber.__anext__()
    assert second_event.event == "finding_discovered"
    assert "fnd-99" in (second_event.data or "")


@pytest.mark.asyncio
async def test_sse_endpoint_security() -> None:
    """Verify SSE endpoint requires valid authentication."""
    session_token = "token-123"
    app = create_app(session_token=session_token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        # Missing auth header -> 401
        res = await client.get("/v1/projects/proj-test-sse/events")
        assert res.status_code == 401
        assert res.json()["error"] == "missing_token"


# ---------------------------------------------------------------------------
# 8. All API Stub Groups return 501 with standard error envelope
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_stub_endpoints_standard_envelope() -> None:
    session_token = "token-123"
    csrf_token = "csrf-123"
    app = create_app(session_token=session_token, csrf_token=csrf_token)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
    ) as client:
        headers = {
            "Authorization": f"Bearer {session_token}",
            "X-CSRF-Token": csrf_token,
        }

        stub_checks = [
            ("GET", "/v1/session", None),
            ("POST", "/v1/session/export", {}),
            ("GET", "/v1/tasks/task-1", None),
            ("POST", "/v1/projects/p1/chat", {"message": "hello"}),
            ("GET", "/v1/evidence/ev-1", None),
            ("GET", "/v1/findings", None),
            ("PATCH", "/v1/findings/f-1", {"title": "Updated"}),
            ("GET", "/v1/approvals", None),
            ("GET", "/v1/integrations", None),
            ("GET", "/v1/usage", None),
        ]

        for method, path, payload in stub_checks:
            if method == "GET":
                res = await client.get(path, headers=headers)
            elif method == "POST":
                res = await client.post(path, headers=headers, json=payload)
            elif method == "PATCH":
                res = await client.patch(path, headers=headers, json=payload)

            assert res.status_code == 501, f"{method} {path} returned {res.status_code}"
            data = res.json()
            assert data["error"] == "not_implemented"
            assert "details" in data
            assert "message" in data
