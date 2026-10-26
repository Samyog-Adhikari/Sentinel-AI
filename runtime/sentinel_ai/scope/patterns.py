"""Pattern matching logic for bug bounty program scope definitions.

Supports:
- Wildcard domains (*.example.com matching subdomains and root)
- Exact domain matches (api.example.com)
- Path prefix matches (https://example.com/api/v2/*)
- CIDR IP ranges (198.51.100.0/24)
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re


def match_domain_pattern(pattern: str, hostname: str) -> bool:
    """Match a domain against a pattern like '*.example.com' or 'example.com'."""
    clean_pattern = pattern.strip().lower()
    clean_host = hostname.strip().lower()

    if clean_pattern == clean_host:
        return True

    # Handle *.domain.tld
    if clean_pattern.startswith("*."):
        suffix = clean_pattern[2:]
        # Matches exact root domain (e.g. example.com)
        if clean_host == suffix:
            return True
        # Matches any subdomain (e.g. sub.example.com, a.b.example.com)
        if clean_host.endswith(f".{suffix}"):
            return True

    # Handle wildcards using fnmatch
    if "*" in clean_pattern:
        return fnmatch.fnmatch(clean_host, clean_pattern)

    return False


def match_scope_pattern(pattern: str, target: str, hostname: str) -> bool:
    """Match a single in-scope or out-of-scope rule pattern against a target.

    Args:
        pattern: Rule string (e.g. '*.acme.corp', 'https://api.acme.corp/v1/*', '198.51.100.0/24').
        target: Full normalized target URL or host string.
        hostname: Extracted normalized hostname.

    Returns:
        True if the pattern matches the target.
    """
    clean_pattern = pattern.strip()
    if not clean_pattern:
        return False

    # 1. CIDR subnet check
    if "/" in clean_pattern and not clean_pattern.startswith("http"):
        try:
            net = ipaddress.ip_network(clean_pattern, strict=False)
            target_ip = ipaddress.ip_address(hostname)
            return target_ip in net
        except ValueError:
            pass

    # 2. URL prefix check (if pattern specifies a scheme or path)
    if clean_pattern.startswith(("http://", "https://")):
        pattern_lower = clean_pattern.lower()
        target_lower = target.lower()

        # Handle wildcard in URL
        if "*" in pattern_lower:
            regex_str = "^" + re.escape(pattern_lower).replace(r"\*", ".*") + "$"
            return bool(re.match(regex_str, target_lower))

        # Direct prefix match
        return target_lower.startswith(pattern_lower)

    # 3. Domain pattern check
    return match_domain_pattern(clean_pattern, hostname)
