"""IP address security validation and DNS resolution guard.

Rejects:
- RFC 1918 Private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
- Loopback addresses (127.0.0.0/8, ::1)
- Link-local and cloud metadata endpoints (169.254.0.0/16, 169.254.169.254, fe80::/10)
- Carrier-Grade NAT (100.64.0.0/10)
- Multicast, broadcast, documentation, and reserved ranges
"""

from __future__ import annotations

import ipaddress
import socket
from typing import NamedTuple


class IPCheckResult(NamedTuple):
    is_safe: bool
    reason: str


# Specific high-risk metadata networks
CLOUD_METADATA_IP = ipaddress.ip_address("169.254.169.254")
LINK_LOCAL_NET_V4 = ipaddress.ip_network("169.254.0.0/16")
LINK_LOCAL_NET_V6 = ipaddress.ip_network("fe80::/10")
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def check_ip_address(ip_str: str) -> IPCheckResult:
    """Check if an IP address is safe for external research traffic.

    Returns IPCheckResult(is_safe, reason).
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return IPCheckResult(False, f"Invalid IP address format: '{ip_str}'")

    # Cloud metadata endpoint
    if ip == CLOUD_METADATA_IP:
        return IPCheckResult(False, "Prohibited cloud metadata endpoint (169.254.169.254)")

    # Loopback
    if ip.is_loopback:
        return IPCheckResult(False, f"Prohibited loopback address ({ip})")

    # Link-local / metadata ranges
    is_link_local = (
        ip.is_link_local
        or (ip.version == 4 and ip in LINK_LOCAL_NET_V4)
        or (ip.version == 6 and ip in LINK_LOCAL_NET_V6)
    )
    if is_link_local:
        return IPCheckResult(False, f"Prohibited link-local address ({ip})")

    # Private (RFC 1918)
    if ip.is_private:
        return IPCheckResult(False, f"Prohibited private network address ({ip})")

    # Carrier-grade NAT
    if ip.version == 4 and ip in CGNAT_NET:
        return IPCheckResult(False, f"Prohibited carrier-grade NAT address ({ip})")

    # Multicast / Reserved / Unspecified
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return IPCheckResult(False, f"Prohibited non-routable address ({ip})")

    return IPCheckResult(True, "Public routable address")


def resolve_and_verify_host(
    hostname: str,
    resolver: socket.socket | None = None,
) -> tuple[bool, str, list[str]]:
    """Resolve a hostname and verify that all target IPs are safe and public.

    Returns:
        tuple of (is_safe, reason, resolved_ips).
    """
    # If the hostname is already an IP literal
    try:
        ipaddress.ip_address(hostname)
        check = check_ip_address(hostname)
        return check.is_safe, check.reason, [hostname]
    except ValueError:
        pass

    # Resolve hostname via standard getaddrinfo
    try:
        addr_info = socket.getaddrinfo(
            hostname,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as e:
        return False, f"DNS resolution failed for '{hostname}': {e}", []

    resolved_ips: list[str] = []
    for item in addr_info:
        sockaddr = item[4]
        ip_addr = str(sockaddr[0])
        if ip_addr not in resolved_ips:
            resolved_ips.append(ip_addr)

    if not resolved_ips:
        return False, f"DNS returned no addresses for host '{hostname}'", []

    # Verify every resolved address
    for ip in resolved_ips:
        check = check_ip_address(ip)
        if not check.is_safe:
            return (
                False,
                f"Host '{hostname}' resolved to prohibited address: {check.reason}",
                resolved_ips,
            )

    return True, "All resolved addresses are public", resolved_ips
