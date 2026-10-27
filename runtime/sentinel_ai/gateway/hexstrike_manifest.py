"""Restricted HexStrike AI tool manifests and security policy.

Implements Phase 9 of the Sentinel AI specification:
- Curated whitelist of safe passive reconnaissance and verification tools.
- Strict rejection of prohibited offensive, brute-force, and lateral movement tools.
- Granular parameter schemas with regex validation and execution guards.
"""

from __future__ import annotations

from typing import Final

from sentinel_ai.gateway.manifest import ToolManifest, ToolParameter

# Tools explicitly prohibited by Sentinel AI Bug Bounty policy
PROHIBITED_HEXSTRIKE_TOOLS: Final[set[str]] = {
    "hydra",
    "medusa",
    "patator",
    "crackmapexec",
    "netexec",
    "responder",
    "evil-winrm",
    "sqlmap",
    "sqlmap_invasive",
    "metasploit",
    "msfconsole",
    "masscan",
    "arpscan",
    "arp-scan",
    "ettercap",
    "bettercap",
}


def is_hexstrike_tool_allowed(tool_name: str) -> bool:
    """Check if a given HexStrike tool name is permitted under the safe bug bounty manifest."""
    clean_name = tool_name.lower().replace("hexstrike_", "").strip()
    if clean_name in PROHIBITED_HEXSTRIKE_TOOLS:
        return False
    return (
        tool_name in HEXSTRIKE_PERMITTED_MAP
        or f"hexstrike_{clean_name}" in HEXSTRIKE_PERMITTED_MAP
        or clean_name in HEXSTRIKE_PERMITTED_MAP
    )


# ---------------------------------------------------------------------------
# Permitted HexStrike Tool Manifests (Aligned with ToolManifest Schema)
# ---------------------------------------------------------------------------

HEXSTRIKE_SUBFINDER: Final[ToolManifest] = ToolManifest(
    tool_id="hexstrike_subfinder",
    name="HexStrike Subfinder Passive OSINT",
    description="HexStrike passive subdomain discovery utilizing public OSINT sources.",
    executable="subfinder",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target domain to enumerate subdomains for (in active scope)",
            required=True,
            regex_pattern=r"^[a-zA-Z0-9.-]+$",
        ),
        "silent": ToolParameter(
            name="silent",
            param_type="boolean",
            description="Show only subdomains in output",
            required=False,
            default=True,
        ),
    },
    requires_approval=False,
    timeout_seconds=45.0,
    max_output_bytes=5 * 1024 * 1024,
)

HEXSTRIKE_HTTPX: Final[ToolManifest] = ToolManifest(
    tool_id="hexstrike_httpx",
    name="HexStrike HTTPX Probe",
    description="HexStrike fast multi-purpose HTTP probe toolkit for technology and title probing.",
    executable="httpx",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target URL or domain in active scope",
            required=True,
            regex_pattern=r"^[a-zA-Z0-9.:/-]+$",
        ),
        "title": ToolParameter(
            name="title",
            param_type="boolean",
            description="Extract web page title",
            required=False,
            default=True,
        ),
        "tech_detect": ToolParameter(
            name="tech_detect",
            param_type="boolean",
            description="Extract technology stack signatures",
            required=False,
            default=False,
        ),
    },
    requires_approval=False,
    timeout_seconds=45.0,
    max_output_bytes=5 * 1024 * 1024,
)

HEXSTRIKE_DNSX: Final[ToolManifest] = ToolManifest(
    tool_id="hexstrike_dnsx",
    name="HexStrike DNSX Resolver",
    description="HexStrike multi-purpose DNS toolkit allowing safe resolution and CNAME queries.",
    executable="dnsx",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target hostname to resolve",
            required=True,
            regex_pattern=r"^[a-zA-Z0-9.-]+$",
        ),
        "cname": ToolParameter(
            name="cname",
            param_type="boolean",
            description="Query CNAME records for subdomain takeover analysis",
            required=False,
            default=False,
        ),
    },
    requires_approval=False,
    timeout_seconds=30.0,
    max_output_bytes=2 * 1024 * 1024,
)

HEXSTRIKE_GAU: Final[ToolManifest] = ToolManifest(
    tool_id="hexstrike_gau",
    name="HexStrike GetAllURLs Historical Fetcher",
    description="HexStrike GetAllURLs fetcher pulling passive historical endpoints from Wayback.",
    executable="gau",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target domain",
            required=True,
            regex_pattern=r"^[a-zA-Z0-9.-]+$",
        ),
    },
    requires_approval=False,
    timeout_seconds=60.0,
    max_output_bytes=10 * 1024 * 1024,
)

HEXSTRIKE_KATANA: Final[ToolManifest] = ToolManifest(
    tool_id="hexstrike_katana",
    name="HexStrike Katana Passive Crawler",
    description="HexStrike crawler and spider for web application surface mapping.",
    executable="katana",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target root URL to crawl",
            required=True,
            regex_pattern=r"^https?://[a-zA-Z0-9.:/-]+$",
        ),
        "depth": ToolParameter(
            name="depth",
            param_type="int",
            description="Maximum crawl recursion depth (max 3)",
            required=False,
            default=2,
        ),
    },
    requires_approval=False,
    timeout_seconds=90.0,
    max_output_bytes=10 * 1024 * 1024,
)

HEXSTRIKE_WAFW00F: Final[ToolManifest] = ToolManifest(
    tool_id="hexstrike_wafw00f",
    name="HexStrike WAFW00F Firewall Detector",
    description="HexStrike passive Web Application Firewall (WAF) detector.",
    executable="wafw00f",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target domain or URL",
            required=True,
            regex_pattern=r"^https?://[a-zA-Z0-9.:/-]+$",
        ),
    },
    requires_approval=False,
    timeout_seconds=30.0,
    max_output_bytes=1024 * 1024,
)

HEXSTRIKE_NMAP_RECON: Final[ToolManifest] = ToolManifest(
    tool_id="hexstrike_nmap_recon",
    name="HexStrike Nmap Top-Port Recon",
    description="HexStrike targeted port recon (consequential: requires human approval).",
    executable="nmap",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target hostname in active scope",
            required=True,
            regex_pattern=r"^[a-zA-Z0-9.-]+$",
        ),
        "top_ports": ToolParameter(
            name="top_ports",
            param_type="int",
            description="Number of top ports to probe (max 100)",
            required=False,
            default=20,
        ),
    },
    requires_approval=True,  # Consequential: active port probing
    timeout_seconds=60.0,
    max_output_bytes=2 * 1024 * 1024,
)

HEXSTRIKE_NUCLEI_CVE: Final[ToolManifest] = ToolManifest(
    tool_id="hexstrike_nuclei_cve",
    name="HexStrike Nuclei CVE Checker",
    description="HexStrike targeted CVE template scanner (consequential: requires human approval).",
    executable="nuclei",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target URL or host",
            required=True,
            regex_pattern=r"^[a-zA-Z0-9.:/-]+$",
        ),
        "tags": ToolParameter(
            name="tags",
            param_type="string",
            description="Nuclei template tags filter (e.g. cve,exposure)",
            required=False,
            default="cve",
            regex_pattern=r"^[a-zA-Z0-9,-]+$",
        ),
    },
    requires_approval=True,  # Consequential: active vulnerability probe
    timeout_seconds=120.0,
    max_output_bytes=10 * 1024 * 1024,
)

RESTRICTED_HEXSTRIKE_MANIFESTS: Final[list[ToolManifest]] = [
    HEXSTRIKE_SUBFINDER,
    HEXSTRIKE_HTTPX,
    HEXSTRIKE_DNSX,
    HEXSTRIKE_GAU,
    HEXSTRIKE_KATANA,
    HEXSTRIKE_WAFW00F,
    HEXSTRIKE_NMAP_RECON,
    HEXSTRIKE_NUCLEI_CVE,
]

HEXSTRIKE_PERMITTED_MAP: Final[dict[str, ToolManifest]] = {
    m.tool_id: m for m in RESTRICTED_HEXSTRIKE_MANIFESTS
}
# Also allow un-prefixed lookup
for _m in RESTRICTED_HEXSTRIKE_MANIFESTS:
    HEXSTRIKE_PERMITTED_MAP[_m.tool_id.replace("hexstrike_", "")] = _m


def register_all_hexstrike_tools() -> None:
    """Register all restricted HexStrike tool manifests into the central gateway registry."""
    from sentinel_ai.gateway.manifest import register_tool_manifest

    for manifest in RESTRICTED_HEXSTRIKE_MANIFESTS:
        register_tool_manifest(manifest)


# Auto-register upon import
register_all_hexstrike_tools()
