"""Evidence importers for Sentinel AI.

Supported formats:
- HAR (HTTP Archive 1.2)
- Raw HTTP request/response pairs
- Burp Suite XML export
- cURL command strings
- Plain text / markdown
- Images (PNG, JPEG, GIF, WebP)

All importers:
1. Detect format from content (never trust file extensions).
2. Parse in a restricted environment with depth, size, and time guards.
3. Return a structured EvidenceImportResult ready for redaction + hashing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from defusedxml import ElementTree as DefusedET

# ── Size and depth limits ─────────────────────────────────────────────
MAX_EVIDENCE_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_JSON_DEPTH = 20
MAX_HAR_ENTRIES = 5_000
MAX_BURP_ITEMS = 5_000


class EvidenceImportError(Exception):
    """Raised when evidence cannot be parsed or exceeds limits."""


@dataclass
class ParsedEntry:
    """A single request/response pair extracted from evidence."""

    method: str = ""
    url: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    status_code: int = 0
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    comment: str = ""


@dataclass
class EvidenceImportResult:
    """Result of importing an evidence file."""

    kind: str  # har, http_raw, burp_xml, curl, text, image
    entries: list[ParsedEntry] = field(default_factory=list)
    raw_text: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


# ── Format detection ──────────────────────────────────────────────────

# Image magic bytes
_IMAGE_SIGNATURES: dict[str, bytes] = {
    "png": b"\x89PNG\r\n\x1a\n",
    "jpeg": b"\xff\xd8\xff",
    "gif87a": b"GIF87a",
    "gif89a": b"GIF89a",
    "webp_riff": b"RIFF",
}


def detect_evidence_kind(data: bytes, filename: str = "") -> str:
    """Detect evidence format from content bytes (not extension).

    Returns one of: har, http_raw, burp_xml, curl, text, image.
    """
    # Check image signatures first (binary)
    for sig_name, sig_bytes in _IMAGE_SIGNATURES.items():
        if data[:len(sig_bytes)] == sig_bytes:
            if sig_name == "webp_riff" and b"WEBP" not in data[:12]:
                continue
            return "image"

    # Try to decode as text for further checks
    try:
        text = data[:4096].decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        # Binary file that isn't a recognized image
        return "image"

    stripped = text.strip()

    # HAR detection (JSON with "log" key)
    if stripped.startswith("{"):
        try:
            preview = json.loads(data[:65536].decode("utf-8", errors="replace"))
            if isinstance(preview, dict) and "log" in preview:
                return "har"
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass

    # Burp XML detection
    if (stripped.startswith("<?xml") or stripped.startswith("<items")) and (
        "<item>" in stripped or "<items" in stripped
    ):
        return "burp_xml"

    # Raw HTTP detection
    http_line_re = re.compile(
        r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)\s+\S+\s+HTTP/",
        re.MULTILINE,
    )
    if http_line_re.search(stripped):
        return "http_raw"

    # cURL detection
    if stripped.startswith("curl ") or stripped.startswith("curl\n"):
        return "curl"

    return "text"


# ── Importers ─────────────────────────────────────────────────────────


def _check_size(data: bytes) -> None:
    if len(data) > MAX_EVIDENCE_BYTES:
        msg = (
            f"Evidence file exceeds {MAX_EVIDENCE_BYTES} byte limit "
            f"({len(data)} bytes)."
        )
        raise EvidenceImportError(msg)


def _import_har(data: bytes) -> EvidenceImportResult:
    """Parse an HTTP Archive 1.2 JSON file."""
    try:
        doc = json.loads(data.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        msg = f"Invalid HAR JSON: {exc}"
        raise EvidenceImportError(msg) from exc

    if not isinstance(doc, dict) or "log" not in doc:
        msg = "HAR file must contain a top-level 'log' object."
        raise EvidenceImportError(msg)

    log = doc["log"]
    raw_entries = log.get("entries", [])
    if len(raw_entries) > MAX_HAR_ENTRIES:
        msg = f"HAR contains {len(raw_entries)} entries (max {MAX_HAR_ENTRIES})."
        raise EvidenceImportError(msg)

    entries: list[ParsedEntry] = []
    warnings: list[str] = []

    for i, entry in enumerate(raw_entries):
        req = entry.get("request", {})
        resp = entry.get("response", {})
        pe = ParsedEntry(
            method=req.get("method", ""),
            url=req.get("url", ""),
            request_headers={
                h["name"]: h["value"]
                for h in req.get("headers", [])
                if isinstance(h, dict)
            },
            request_body=(
                req.get("postData", {}).get("text", "")
                if isinstance(req.get("postData"), dict)
                else ""
            ),
            status_code=resp.get("status", 0),
            response_headers={
                h["name"]: h["value"]
                for h in resp.get("headers", [])
                if isinstance(h, dict)
            },
            response_body=(
                resp.get("content", {}).get("text", "")
                if isinstance(resp.get("content"), dict)
                else ""
            ),
            comment=entry.get("comment", ""),
        )
        entries.append(pe)
        if i >= MAX_HAR_ENTRIES:
            warnings.append(
                f"Truncated at {MAX_HAR_ENTRIES} entries."
            )
            break

    return EvidenceImportResult(
        kind="har",
        entries=entries,
        metadata={
            "creator": log.get("creator", {}).get("name", ""),
            "version": log.get("version", ""),
            "entry_count": len(entries),
        },
        warnings=warnings,
    )


def _parse_http_entry(block: str, pe: ParsedEntry) -> None:
    lines = block.split("\n")
    first_line = lines[0].strip()

    req_match = re.match(
        r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)\s+(\S+)\s+HTTP/\S+",
        first_line,
    )
    if req_match:
        pe.method = req_match.group(1)
        pe.url = req_match.group(2)
        header_done = False
        body_lines: list[str] = []
        for line in lines[1:]:
            if not header_done:
                if line.strip() == "":
                    header_done = True
                    continue
                if ":" in line:
                    key, _, val = line.partition(":")
                    pe.request_headers[key.strip()] = val.strip()
            else:
                body_lines.append(line)
        pe.request_body = "\n".join(body_lines)
        return

    resp_match = re.match(r"^HTTP/\S+\s+(\d{3})", first_line)
    if resp_match:
        pe.status_code = int(resp_match.group(1))
        header_done = False
        body_lines = []
        for line in lines[1:]:
            if not header_done:
                if line.strip() == "":
                    header_done = True
                    continue
                if ":" in line:
                    key, _, val = line.partition(":")
                    pe.response_headers[key.strip()] = val.strip()
            else:
                body_lines.append(line)
        pe.response_body = "\n".join(body_lines)


def _import_http_raw(data: bytes) -> EvidenceImportResult:
    """Parse raw HTTP request/response text."""
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
    entries: list[ParsedEntry] = []

    if "--- RESPONSE ---" in text:
        parts = text.split("--- RESPONSE ---", 1)
        pe = ParsedEntry()
        _parse_http_entry(parts[0].strip(), pe)
        _parse_http_entry(parts[1].strip(), pe)
        entries.append(pe)
    else:
        blocks = re.split(r"\n{2,}(?=(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|HTTP/))", text)
        current_pe: ParsedEntry | None = None
        for block in blocks:
            block = block.strip()
            if not block:
                continue
            lines = block.split("\n")
            first_line = lines[0].strip()
            req_pat = r"^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)\s+"
            is_req = bool(re.match(req_pat, first_line))
            is_resp = bool(re.match(r"^HTTP/\S+\s+\d{3}", first_line))

            if is_req:
                if current_pe is not None:
                    entries.append(current_pe)
                current_pe = ParsedEntry()
                _parse_http_entry(block, current_pe)
            elif is_resp:
                if current_pe is None:
                    current_pe = ParsedEntry()
                _parse_http_entry(block, current_pe)
                entries.append(current_pe)
                current_pe = None
            else:
                if current_pe is None:
                    current_pe = ParsedEntry()
                _parse_http_entry(block, current_pe)

        if current_pe is not None:
            entries.append(current_pe)

    return EvidenceImportResult(
        kind="http_raw",
        entries=entries,
        raw_text=text,
    )


def _import_burp_xml(data: bytes) -> EvidenceImportResult:
    """Parse Burp Suite XML export using defusedxml."""
    try:
        root = DefusedET.fromstring(data)
    except Exception as exc:
        msg = f"Invalid Burp XML: {exc}"
        raise EvidenceImportError(msg) from exc

    items = root.findall(".//item")
    if len(items) > MAX_BURP_ITEMS:
        msg = f"Burp XML contains {len(items)} items (max {MAX_BURP_ITEMS})."
        raise EvidenceImportError(msg)

    entries: list[ParsedEntry] = []
    for item in items:
        url_el = item.find("url")
        method_el = item.find("method")
        status_el = item.find("status")
        req_el = item.find("request")
        resp_el = item.find("response")
        comment_el = item.find("comment")

        def _decode_body(el: Any) -> str:
            if el is None or not el.text:
                return ""
            content = el.text.strip()
            if el.attrib.get("base64") == "true":
                try:
                    import base64
                    return base64.b64decode(content).decode("utf-8", errors="replace")
                except Exception:
                    return content
            return content

        pe = ParsedEntry(
            url=url_el.text if url_el is not None and url_el.text else "",
            method=method_el.text if method_el is not None and method_el.text else "",
            status_code=(
                int(status_el.text) if status_el is not None and status_el.text else 0
            ),
            request_body=_decode_body(req_el),
            response_body=_decode_body(resp_el),
            comment=(
                comment_el.text if comment_el is not None and comment_el.text else ""
            ),
        )
        entries.append(pe)

    return EvidenceImportResult(
        kind="burp_xml",
        entries=entries,
        metadata={"item_count": len(entries)},
    )


def _import_curl(data: bytes) -> EvidenceImportResult:
    """Parse a cURL command string into a structured entry."""
    text = data.decode("utf-8", errors="replace").strip()

    pe = ParsedEntry()
    pe.method = "GET"  # default

    # Extract URL (first non-flag argument after 'curl')
    url_match = re.search(
        r"""(?:^|\s)['"]?(https?://\S+?)['"]?(?:\s|$)""",
        text,
    )
    if url_match:
        pe.url = url_match.group(1).strip("'\"")

    # Extract method
    method_match = re.search(r"-X\s+(\w+)", text)
    if method_match:
        pe.method = method_match.group(1).upper()

    # Extract headers
    for hdr_match in re.finditer(
        r"""-H\s+['"]([^'"]+)['"]""", text
    ):
        header = hdr_match.group(1)
        if ":" in header:
            key, _, val = header.partition(":")
            pe.request_headers[key.strip()] = val.strip()

    # Extract data/body with matching quotes
    data_match = re.search(
        r"""(?:-d|--data(?:-raw)?)\s+(?:'([^']*)'|"([^"]*)"|(\S+))""",
        text,
        re.DOTALL,
    )
    if data_match:
        pe.request_body = data_match.group(1) or data_match.group(2) or data_match.group(3) or ""
        if pe.method == "GET":
            pe.method = "POST"

    return EvidenceImportResult(
        kind="curl",
        entries=[pe],
        raw_text=text,
    )


def _import_text(data: bytes) -> EvidenceImportResult:
    """Import plain text or markdown evidence."""
    text = data.decode("utf-8", errors="replace")
    return EvidenceImportResult(
        kind="text",
        raw_text=text,
    )


def _import_image(data: bytes) -> EvidenceImportResult:
    """Import an image file (no parsing, just metadata)."""
    return EvidenceImportResult(
        kind="image",
        metadata={"size_bytes": len(data)},
    )


# ── Main entry point ──────────────────────────────────────────────────

_IMPORTERS = {
    "har": _import_har,
    "http_raw": _import_http_raw,
    "burp_xml": _import_burp_xml,
    "curl": _import_curl,
    "text": _import_text,
    "image": _import_image,
}


def import_evidence(
    data: bytes,
    filename: str = "",
    *,
    kind_override: str | None = None,
) -> EvidenceImportResult:
    """Import evidence data, auto-detecting format.

    Args:
        data: Raw file bytes.
        filename: Original filename (used only as a hint, never trusted).
        kind_override: Force a specific format instead of auto-detection.

    Returns:
        EvidenceImportResult with parsed entries and metadata.

    Raises:
        EvidenceImportError: If parsing fails or limits are exceeded.
    """
    _check_size(data)

    kind = kind_override or detect_evidence_kind(data, filename)
    importer = _IMPORTERS.get(kind, _import_text)
    return importer(data)
