"""Bounded issuer display labels, independent of provider DN formatting."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import cast

from recon_tool.json_limits import is_json_object, is_object_list
from recon_tool.models import CertSummary
from recon_tool.validator import is_safe_dns_name, strip_control_chars

# Exact display aliases, not certificate or organization authentication.
# Grounded in public CA CPS and Chrome Root Store issuer O= spellings.
_ALIASES = {
    "ssl corporation": "SSL.com",
    "ssl.com": "SSL.com",
    "sectigo limited": "Sectigo",
    "sectigo": "Sectigo",
    "comodo ca limited": "Sectigo",
    "google trust services llc": "Google Trust Services",
    "google trust services": "Google Trust Services",
    "digicert inc": "DigiCert",
    "digicert, inc.": "DigiCert",
    "digicert": "DigiCert",
    "globalsign nv-sa": "GlobalSign",
    "globalsign": "GlobalSign",
    "hellenic academic and research institutions cert. authority": "HARICA",
    "hellenic academic and research institutions ca": "HARICA",
    "harica": "HARICA",
    "godaddy.com, inc.": "GoDaddy",
    "godaddy.com": "GoDaddy",
    "godaddy": "GoDaddy",
    "the go daddy group, inc.": "GoDaddy",
    "entrust, inc.": "Entrust",
    "entrust.net": "Entrust",
    "entrust": "Entrust",
}
_HEX = frozenset("0123456789abcdefABCDEF")


def _attribute_value(value: str) -> str | None:
    value = value.strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    if value.startswith("#"):
        return None
    decoded = bytearray()
    index = 0
    while index < len(value):
        if value[index] == "\\":
            if index + 1 == len(value):
                return None
            if index + 2 < len(value) and set(value[index + 1 : index + 3]) <= _HEX:
                decoded.append(int(value[index + 1 : index + 3], 16))
                index += 3
                continue
            index += 1
        decoded.extend(value[index].encode("utf-8", errors="replace"))
        index += 1
    return strip_control_chars(decoded.decode("utf-8", errors="replace")).strip() or None


def issuer_display_name(name: str) -> str:
    """Prefer a DN organization label; retain a provider's short friendly name.

    Parse comma/plus-separated attributes with escapes and quoted values. This
    is a display projection, not full DN validation, issuer identity, or trust.
    Unknown organizations retain their spelling; no generic suffix stripping.
    """
    cleaned = strip_control_chars(name, max_len=2048).strip()
    if "=" not in cleaned:
        return _ALIASES.get(cleaned.casefold(), strip_control_chars(cleaned)) or "Unknown issuer"
    parts: list[str] = []
    start = 0
    escaped = quoted = False
    for index, char in enumerate(cleaned):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char in ",+" and not quoted:
            parts.append(cleaned[start:index])
            start = index + 1
    if escaped or quoted:
        return "Unknown issuer"
    parts.append(cleaned[start:])
    organizations: set[str] = set()
    common_names: set[str] = set()
    for part in parts:
        key, separator, raw_value = part.partition("=")
        if not separator or key.strip().upper() not in {"O", "2.5.4.10", "CN", "2.5.4.3"}:
            continue
        value = _attribute_value(raw_value)
        if value is not None:
            bucket = organizations if key.strip().upper() in {"O", "2.5.4.10"} else common_names
            bucket.add(_ALIASES.get(value.casefold(), value))
    labels = organizations or common_names
    return strip_control_chars(" / ".join(sorted(labels))) if labels else "Unknown issuer"


def normalize_cert_summary(summary: CertSummary | None) -> CertSummary | None:
    """Normalize retained display labels without rewriting counts or artifacts."""
    if summary is None:
        return None
    labels = tuple(dict.fromkeys(issuer_display_name(name) for name in summary.top_issuers))
    return replace(summary, top_issuers=labels)


def _crtsh_entry_sans_count(entry: Mapping[str, object], max_sans_per_cert: int) -> tuple[int, bool]:
    name_value = entry.get("name_value")
    if not isinstance(name_value, str):
        return 0, False
    if len(name_value) > max_sans_per_cert * 256:
        return max_sans_per_cert, True
    parts = name_value.split("\n", max_sans_per_cert)
    truncated = len(parts) > max_sans_per_cert
    count = sum(1 for raw in parts[:max_sans_per_cert] if (stripped := raw.strip()) and is_safe_dns_name(stripped))
    return count, truncated


def crtsh_payload_truncated(
    payload: object,
    *,
    limits: tuple[int, int, int, int, int],
) -> bool:
    """Return whether a crt.sh JSON payload exceeded upstream or local caps."""
    server_row_limit, max_entries, max_raw_names, max_cert_entries, max_sans_per_cert = limits
    if not is_object_list(payload):
        return True
    if len(payload) >= server_row_limit or len(payload) > max_entries:
        return True
    cert_count = 0
    raw_count = 0
    for entry in payload:
        if not is_json_object(entry):
            continue
        cert_count += 1
        if cert_count > max_cert_entries:
            return True
        san_count, entry_truncated = _crtsh_entry_sans_count(entry, max_sans_per_cert)
        raw_count += san_count
        if entry_truncated or raw_count > max_raw_names:
            return True
    return False


_MAX_LINK_HEADER_LEN = 8192
_MAX_ERROR_CODE_LEN = 64


def certspotter_link_has_no_more_results(link_header: object) -> bool:
    """Return whether a CertSpotter Link header marks rel=next with results=false."""
    if not isinstance(link_header, str) or len(link_header) > _MAX_LINK_HEADER_LEN:
        return False
    pos = 0
    length = len(link_header)
    while pos < length:
        open_idx = link_header.find("<", pos)
        if open_idx == -1:
            break
        close_idx = link_header.find(">", open_idx + 1)
        if close_idx == -1:
            break
        next_open = link_header.find("<", close_idx + 1)
        segment_end = next_open if next_open != -1 else length
        params_raw = link_header[close_idx + 1 : segment_end]
        comma_idx = params_raw.find(",")
        if comma_idx != -1:
            params_raw = params_raw[:comma_idx]
        params: dict[str, str] = {}
        for part in params_raw.split(";"):
            key, sep, raw_val = part.partition("=")
            if not sep:
                continue
            cleaned_val = raw_val.strip()
            if len(cleaned_val) >= 2 and cleaned_val[0] == '"' and cleaned_val[-1] == '"':
                cleaned_val = cleaned_val[1:-1]
            params[key.strip().lower()] = cleaned_val.strip().lower()
        if params.get("rel") == "next" and params.get("results") == "false":
            return True
        pos = close_idx + 1
    return False


def certspotter_response_has_no_more_results(response: object) -> bool:
    """Return whether an HTTP response carries a terminal CertSpotter Link header."""
    headers = getattr(response, "headers", None)
    if not isinstance(headers, Mapping):
        return False
    typed_headers = cast("Mapping[object, object]", headers)
    return certspotter_link_has_no_more_results(typed_headers.get("link"))


def certspotter_error_code(response: object) -> str | None:
    """Extract a bounded ASCII error code from a CertSpotter JSON error body."""
    json_fn = getattr(response, "json", None)
    if not callable(json_fn):
        return None
    try:
        payload: object = json_fn()
    except (ValueError, TypeError, RecursionError):
        return None
    raw_code = payload.get("code") if is_json_object(payload) else None
    code = raw_code.strip() if isinstance(raw_code, str) else ""
    if 0 < len(code) <= _MAX_ERROR_CODE_LEN and all(c.isascii() and (c.isalnum() or c in "_-") for c in code):
        return code
    return None
