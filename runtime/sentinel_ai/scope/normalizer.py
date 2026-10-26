"""Target and URL normalization for the deterministic scope engine.

Enforces:
- Canonical host form (lowercase, IDNA/punycode).
- Stripping default ports (80 for http, 443 for https).
- Rejection of userinfo (e.g. http://attacker:pass@target.com).
- Rejection of unusual schemes (only http, https allowed).
- Rejection of obfuscated IP representations (octal, hex, dword, IPv4-mapped IPv6).
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


class NormalizationError(ValueError):
    """Raised when a target cannot be normalized or uses prohibited obfuscation."""


# Matches obfuscated IP patterns:
# - Decimal integer / DWORD: e.g. 2130706433
# - Hexadecimal: e.g. 0x7f000001, 0x7f.0.0.1
# - Octal: e.g. 0177.0000.0000.0001
HEX_PATTERN = re.compile(r"0x[0-9a-fA-F]+", re.IGNORECASE)
OCTAL_PATTERN = re.compile(r"\b0[0-7]+\b")
DWORD_PATTERN = re.compile(r"^\d{7,10}$")


def detect_ip_obfuscation(raw_host: str) -> None:
    """Detect and reject obfuscated IP address representations."""
    # Check for hex components
    if HEX_PATTERN.search(raw_host):
        msg = f"Obfuscated hexadecimal IP representation detected: '{raw_host}'"
        raise NormalizationError(msg)

    # Check for octal components (e.g. 0177.0.0.1)
    # Be careful not to trigger on valid single '0'
    parts = raw_host.split(".")
    if len(parts) == 4:
        for part in parts:
            if len(part) > 1 and part.startswith("0") and OCTAL_PATTERN.match(part):
                msg = f"Obfuscated octal IP representation detected: '{raw_host}'"
                raise NormalizationError(msg)

    # Check for pure integer DWORD IP
    if DWORD_PATTERN.match(raw_host):
        msg = f"Obfuscated integer/DWORD IP representation detected: '{raw_host}'"
        raise NormalizationError(msg)


def normalize_target(target: str) -> tuple[str, str, int | None, str]:
    """Normalize a target into (scheme, hostname, port, path).

    Args:
        target: Raw URL or hostname (e.g. 'https://API.Example.com:443/v1/user').

    Returns:
        tuple of (scheme, hostname, port, path).
        - scheme: 'http' or 'https' (or empty if hostname-only)
        - hostname: lowercased, punycoded ascii host
        - port: normalized integer port (None if default 80/443)
        - path: normalized path string (default '/')

    Raises:
        NormalizationError: if format is invalid, uses prohibited schemes,
        userinfo, or obfuscated IPs.
    """
    cleaned = target.strip()
    if not cleaned:
        msg = "Target cannot be empty"
        raise NormalizationError(msg)

    # If no scheme is provided, determine if it looks like a URL or host
    has_scheme = "://" in cleaned
    parse_target = cleaned if has_scheme else f"https://{cleaned}"

    try:
        parsed = urlparse(parse_target)
    except Exception as e:
        msg = f"Malformed URL target '{target}': {e}"
        raise NormalizationError(msg) from e

    # 1. Scheme check: only http or https allowed
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        msg = f"Prohibited URL scheme '{parsed.scheme}'. Only http and https are allowed."
        raise NormalizationError(msg)

    # 2. Rejection of userinfo
    if parsed.username or parsed.password:
        msg = f"Userinfo (credentials) in target URL is prohibited: '{target}'"
        raise NormalizationError(msg)

    # 3. Hostname normalization
    raw_host = parsed.hostname
    if not raw_host:
        msg = f"Target does not contain a valid hostname: '{target}'"
        raise NormalizationError(msg)

    # Detect obfuscation before any further processing
    detect_ip_obfuscation(raw_host)

    # Handle IPv6 and IPv4-mapped IPv6 representations
    ip_clean = raw_host[1:-1] if raw_host.startswith("[") and raw_host.endswith("]") else raw_host
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(ip_clean)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if ip_obj.version == 6 and ip_obj.ipv4_mapped is not None:
            msg = f"IPv4-mapped IPv6 address is prohibited: '{raw_host}'"
            raise NormalizationError(msg)
        hostname = str(ip_obj)
    else:
        # IDNA / punycode encode for non-ASCII domain names
        try:
            hostname = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError as e:
            msg = f"Failed to encode hostname to punycode IDNA: '{raw_host}'"
            raise NormalizationError(msg) from e

    # 4. Port normalization (strip 80 for http, 443 for https)
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None

    # 5. Path normalization
    path = parsed.path or "/"
    # Clean multiple consecutive slashes
    path = re.sub(r"/{2,}", "/", path)

    final_scheme = scheme if has_scheme else ""
    return final_scheme, hostname, port, path
