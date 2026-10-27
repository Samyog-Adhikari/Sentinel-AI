"""Sentinel AI runtime entry point.

Starts the FastAPI server on a random loopback port with a per-launch session token.
"""

import secrets
import socket


def find_free_port() -> int:
    """Find a free port on the loopback interface."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def assert_loopback_binding(host: str) -> None:
    """Refuse to start if bound to any address other than loopback."""
    if host not in LOOPBACK_HOSTS:
        msg = f"Security violation: Sentinel AI refuses non-loopback binding '{host}'"
        raise ValueError(msg)


def get_server_port() -> int:
    """Get configured port or fallback to free port."""
    import os

    env_port = os.getenv("SENTINEL_PORT", "8765")
    try:
        p = int(env_port)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", p))
            return p
    except OSError:
        return find_free_port()


def main(host: str = "127.0.0.1") -> None:
    """Start the Sentinel AI runtime."""
    assert_loopback_binding(host)
    import uvicorn

    from sentinel_ai.app import create_app

    port = get_server_port()
    token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)

    app = create_app(session_token=token, csrf_token=csrf_token)

    print(f"Sentinel AI Runtime starting on http://{host}:{port}")
    print(f"Session token: {token}")
    print(f"CSRF token: {csrf_token}")

    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
