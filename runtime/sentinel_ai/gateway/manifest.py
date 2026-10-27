"""Tool manifest definitions, schemas, and argument validation."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field


class ToolValidationError(Exception):
    """Raised when tool arguments fail schema validation."""


class ToolParameter(BaseModel):
    """Schema definition for a single tool argument."""

    name: str
    param_type: str = "string"  # string, int, boolean, list
    description: str = ""
    required: bool = False
    default: Any = None
    allowed_values: list[Any] | None = None
    regex_pattern: str | None = None


class ToolManifest(BaseModel):
    """Metadata, capabilities, and execution limits for an authorized tool."""

    tool_id: str
    name: str
    description: str = ""
    executable: str
    parameters: dict[str, ToolParameter] = Field(default_factory=dict)
    requires_approval: bool = False
    timeout_seconds: float = 60.0
    max_output_bytes: int = 1_000_000  # 1 MB
    env_allowlist: list[str] = Field(
        default_factory=lambda: ["PATH", "SYSTEMROOT", "TEMP", "TMP"]
    )


def validate_arguments(manifest: ToolManifest, args: dict[str, Any]) -> list[str]:
    """Validate *args* against *manifest.parameters* and construct argv list.

    Returns:
        Structured list of command arguments (argv).

    Raises:
        ToolValidationError: If validation fails or unexpected arguments are passed.
    """
    errors: list[str] = []

    # Check for unauthorized parameters
    for key in args:
        if key not in manifest.parameters:
            errors.append(f"Unknown parameter '{key}' for tool '{manifest.tool_id}'.")

    # Check required parameters and validate types
    for name, param in manifest.parameters.items():
        val = args.get(name, param.default)
        if param.required and val is None:
            errors.append(f"Missing required parameter '{name}'.")
            continue

        if val is None:
            continue

        # Type checks
        if param.param_type == "string" and not isinstance(val, str):
            errors.append(f"Parameter '{name}' must be a string, got {type(val).__name__}.")
        elif param.param_type == "int" and not isinstance(val, int):
            errors.append(f"Parameter '{name}' must be an int, got {type(val).__name__}.")
        elif param.param_type == "boolean" and not isinstance(val, bool):
            errors.append(f"Parameter '{name}' must be a bool, got {type(val).__name__}.")

        # Allowed values
        if param.allowed_values and val not in param.allowed_values:
            errors.append(
                f"Parameter '{name}' value '{val}' not in allowed set {param.allowed_values}."
            )

        # Regex pattern check (disallow shell meta-characters)
        if (
            param.regex_pattern
            and isinstance(val, str)
            and not re.match(param.regex_pattern, val)
        ):
            errors.append(
                f"Parameter '{name}' value does not match required pattern."
            )

        # Safety check: disallow command injection characters
        if isinstance(val, str) and any(c in val for c in [";", "&", "|", "`", "$", "\n", "\r"]):
            errors.append(
                f"Parameter '{name}' contains dangerous shell control characters."
            )

    if errors:
        msg = f"Validation failed for tool '{manifest.tool_id}': " + "; ".join(errors)
        raise ToolValidationError(msg)

    # Build safe argv list
    argv: list[str] = [manifest.executable]
    for name in sorted(args.keys()):
        val = args[name]
        param = manifest.parameters[name]
        if param.param_type == "boolean":
            if val:
                argv.append(f"--{name}")
        else:
            argv.extend([f"--{name}", str(val)])

    return argv


# ── Built-in Standard Tool Manifests ──────────────────────────────────

MOCK_SCANNER_MANIFEST = ToolManifest(
    tool_id="mock_scanner",
    name="Mock Target Scanner",
    description="Simulated network reconnaissance scanner for integration testing.",
    executable="python",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target hostname or URL to scan",
            required=True,
            regex_pattern=r"^[a-zA-Z0-9\.\-_:/]+$",
        ),
        "port": ToolParameter(
            name="port",
            param_type="int",
            description="Port number to inspect",
            required=False,
            default=443,
        ),
        "verbose": ToolParameter(
            name="verbose",
            param_type="boolean",
            description="Verbose debug output",
            required=False,
            default=False,
        ),
    },
    requires_approval=False,
    timeout_seconds=10.0,
    max_output_bytes=500_000,
)

HTTPX_MANIFEST = ToolManifest(
    tool_id="httpx",
    name="HTTPX Web Prober",
    description="Fast and multi-purpose HTTP toolkit for active asset probing.",
    executable="httpx",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target domain or URL",
            required=True,
            regex_pattern=r"^[a-zA-Z0-9\.\-_:/]+$",
        ),
        "status_code": ToolParameter(
            name="status_code",
            param_type="boolean",
            description="Display status code",
            required=False,
            default=True,
        ),
        "title": ToolParameter(
            name="title",
            param_type="boolean",
            description="Display page title",
            required=False,
            default=True,
        ),
    },
    requires_approval=False,
    timeout_seconds=30.0,
    max_output_bytes=1_000_000,
)

NUCLEI_MANIFEST = ToolManifest(
    tool_id="nuclei",
    name="Nuclei Vulnerability Scanner",
    description="Fast template-based vulnerability assessment engine.",
    executable="nuclei",
    parameters={
        "target": ToolParameter(
            name="target",
            param_type="string",
            description="Target URL to assess",
            required=True,
            regex_pattern=r"^https?://[a-zA-Z0-9\.\-_:/]+$",
        ),
        "tags": ToolParameter(
            name="tags",
            param_type="string",
            description="Template tags (e.g. cve,misconfig)",
            required=False,
            default="exposure",
        ),
    },
    requires_approval=True,  # Consequential active scanning requires explicit human approval
    timeout_seconds=120.0,
    max_output_bytes=2_000_000,
)

_REGISTRY: dict[str, ToolManifest] = {
    "mock_scanner": MOCK_SCANNER_MANIFEST,
    "httpx": HTTPX_MANIFEST,
    "nuclei": NUCLEI_MANIFEST,
}


def get_tool_manifest(tool_id: str) -> ToolManifest:
    """Retrieve manifest by tool ID."""
    if tool_id not in _REGISTRY:
        raise KeyError(f"Tool '{tool_id}' is not registered in the gateway manifest.")
    return _REGISTRY[tool_id]


def register_tool_manifest(manifest: ToolManifest) -> None:
    """Register a new authorized tool manifest."""
    _REGISTRY[manifest.tool_id] = manifest


def list_tool_manifests() -> list[ToolManifest]:
    """List all registered tool manifests."""
    return list(_REGISTRY.values())
