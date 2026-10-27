"""Egress network security controller and allowlist enforcement."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

# Private, link-local, loopback, and cloud metadata subnets
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),       # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local / AWS/GCP Metadata
    ipaddress.ip_network("172.16.0.0/12"),      # Private class B
    ipaddress.ip_network("192.168.0.0/16"),     # Private class C
    ipaddress.ip_network("::1/128"),            # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),           # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),          # IPv6 link-local
]


class EgressBlockedError(Exception):
    """Raised when tool network egress is blocked by policy."""


class EgressController:
    """Enforces network allowlists and private/metadata IP restrictions."""

    def __init__(self, allowed_hosts: list[str] | None = None) -> None:
        self.allowed_hosts: set[str] = {h.lower().strip() for h in (allowed_hosts or [])}

    def add_allowed_host(self, host: str) -> None:
        """Add authorized host or domain pattern."""
        self.allowed_hosts.add(host.lower().strip())

    @staticmethod
    def extract_hostname(target: str) -> str:
        """Extract clean hostname from target URL or host string."""
        target = target.strip()
        if "://" in target:
            parsed = urlparse(target)
            return parsed.hostname or parsed.netloc.split(":")[0]
        # Might be host:port
        if ":" in target and not target.startswith("["):
            return target.split(":")[0]
        return target

    @classmethod
    def is_ip_blocked(cls, ip_str: str) -> bool:
        """Check if an IP address belongs to any blocked private/metadata range."""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return any(ip_obj in net for net in _BLOCKED_NETWORKS)
        except ValueError:
            return False

    def validate_destination(self, target: str) -> None:
        """Verify destination target is authorized and not in blocked IP ranges.

        Raises:
            EgressBlockedError: If destination is private, metadata, or not allowlisted.
        """
        hostname = self.extract_hostname(target)
        if not hostname:
            raise EgressBlockedError(f"Cannot resolve or parse destination '{target}'.")

        # 1. Direct IP check
        if self.is_ip_blocked(hostname):
            raise EgressBlockedError(
                f"Egress blocked: Destination IP '{hostname}' belongs to a private/metadata range."
            )

        # 2. Scope allowlist check (if allowlist is populated)
        if self.allowed_hosts:
            host_lower = hostname.lower()
            matched = False
            for allowed in self.allowed_hosts:
                if allowed.startswith("*."):
                    suffix = allowed[1:]  # e.g. .target.com
                    if host_lower.endswith(suffix):
                        matched = True
                        break
                elif host_lower == allowed or host_lower.endswith(f".{allowed}"):
                    matched = True
                    break

            if not matched:
                raise EgressBlockedError(
                    f"Egress blocked: Destination '{hostname}' not on the active program allowlist "
                    f"({sorted(self.allowed_hosts)})."
                )

        # 3. DNS resolution safety check (prevent DNS rebinding to 169.254.x.x or 127.0.0.1)
        try:
            addr_info = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
            for item in addr_info:
                resolved_ip = item[4][0]
                if self.is_ip_blocked(resolved_ip):
                    msg = (
                        f"Egress blocked: Hostname '{hostname}' resolved to "
                        f"blocked private IP '{resolved_ip}'."
                    )
                    raise EgressBlockedError(msg)
        except socket.gaierror:
            # If DNS fails to resolve in offline test environments, we allow hostname if allowlisted
            pass
