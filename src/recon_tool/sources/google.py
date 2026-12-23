# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportUnknownArgumentType=none, reportUnknownMemberType=none, reportUnknownVariableType=none
"""Google Workspace opt-in direct discovery source.

Queries public, unauthenticated endpoints to detect Google Workspace
configuration and security posture:

1. Client-Side Encryption (CSE) discovery — checks for
   https://cse.{domain}/.well-known/cse-configuration which reveals
   that the org uses Google Workspace CSE with an external key manager.
   This is a high-security signal (data sovereignty, compliance).

The CSE request is a target-visible, unauthenticated HTTPS GET gated behind
``--direct-probes``. It uses no credentials, login attempt, or API key.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

import httpx

from recon_tool.http import http_client
from recon_tool.models import EvidenceRecord, SourceResult
from recon_tool.validator import host_has_suffix, is_url_safe_domain_input, strip_control_chars

logger = logging.getLogger("recon")

CSE_URL_TEMPLATE = "https://cse.{domain}/.well-known/cse-configuration"

# Short timeout — CSE endpoints either respond fast or don't exist.
CSE_TIMEOUT = 5.0
_MAX_CSE_URL_LEN = 512
_MAX_CSE_KEY_SERVICES = 64


def _clean_cse_value(value: object, *, max_len: int | None = None) -> str | None:
    """Scrub control and bidi bytes from an untrusted CSE JSON field."""
    if not isinstance(value, str):
        return None
    cleaned = (
        strip_control_chars(value, max_len=max_len).strip()
        if max_len is not None
        else strip_control_chars(value).strip()
    )
    return cleaned or None


def parse_cse_config(data: dict[str, Any], domain: str) -> dict[str, Any]:
    """Extract intelligence from a CSE configuration response.

    Returns a dict with:
        - cse_enabled: True
        - cse_idp: the external IdP discovery URI (if present)
        - cse_client_id: the OAuth client ID (if present)
        - cse_kacls: the KACLS (Key Access Control List Service) URL (if present)
        - cse_key_providers: sorted list of distinct key service provider names (if present)
    """
    result: dict[str, Any] = {"cse_enabled": True}

    # The CSE config typically contains discovery_uri pointing to the
    # external IdP that controls encryption keys.
    discovery_uri = _clean_cse_value(
        data.get("discovery_uri") or data.get("discoveryUri"),
        max_len=_MAX_CSE_URL_LEN,
    )
    if discovery_uri is not None:
        result["cse_idp"] = discovery_uri

    client_id = _clean_cse_value(data.get("client_id") or data.get("clientId"))
    if client_id is not None:
        result["cse_client_id"] = client_id

    # KACLS URL extraction
    kacls_url = _clean_cse_value(
        data.get("kacls_url") or data.get("kaclsUrl"),
        max_len=_MAX_CSE_URL_LEN,
    )
    if kacls_url is not None:
        result["cse_kacls"] = kacls_url

    # Multiple key service entries
    key_services = data.get("key_services") or data.get("keyServices") or []
    if isinstance(key_services, list):
        providers: set[str] = set()
        remaining = _MAX_CSE_KEY_SERVICES
        for ks in key_services:
            if remaining <= 0:
                break
            remaining -= 1
            if isinstance(ks, dict):
                provider = ks.get("provider") or ks.get("name")
                if provider and isinstance(provider, str):
                    cleaned_provider = strip_control_chars(provider).strip()
                    if cleaned_provider:
                        providers.add(cleaned_provider)
        if providers:
            result["cse_key_providers"] = sorted(providers)

    return result


class GoogleSource:
    """Lookup source for opt-in Google Workspace CSE discovery."""

    @property
    def name(self) -> str:
        return "google_workspace"

    async def lookup(self, domain: str, **kwargs: Any) -> SourceResult:
        """Probe Google Workspace-specific public endpoints.

        Currently checks:
        - CSE configuration endpoint (high-security signal)

        The CSE check is a direct HTTPS GET to ``cse.<domain>``, a host the
        looked-up party controls, so it is gated behind the opt-in
        ``active_probes`` kwarg. Without it (the default) this source makes no
        network call and returns an empty result, keeping collection passive.

        Returns SourceResult with detected services and slugs.
        Never raises — always returns a SourceResult.
        """
        if not is_url_safe_domain_input(domain):
            return SourceResult(
                source_name="google_workspace",
                error=f"Invalid domain format: {domain!r}",
            )

        # Passive by default: the CSE discovery probe is a direct request to a
        # target-controlled subdomain, so skip it unless the operator opted in
        # via --direct-probes (active_probes). No error, just no contribution.
        if not bool(kwargs.get("active_probes", False)):
            return SourceResult(source_name="google_workspace", not_attempted=True)

        services: list[str] = []
        slugs: list[str] = []
        evidence: list[EvidenceRecord] = []

        # Probe CSE configuration
        cse_result, cse_unavailable = await self._probe_cse(domain, kwargs.get("client"))
        if cse_result:
            services.append("Google Workspace CSE")
            slugs.append("google-cse")
            evidence.append(
                EvidenceRecord(
                    source_type="HTTP",
                    raw_value="CSE configuration found",
                    rule_name="Google Workspace CSE",
                    slug="google-cse",
                )
            )
            idp = cse_result.get("cse_idp")
            if idp:
                idp_name = _extract_idp_name(idp)
                if idp_name:
                    services.append(f"CSE Key Manager: {idp_name}")

        if services:
            return SourceResult(
                source_name="google_workspace",
                detected_services=tuple(sorted(services)),
                detected_slugs=tuple(sorted(slugs)),
                evidence=tuple(evidence),
            )

        if cse_unavailable:
            return SourceResult(
                source_name="google_workspace",
                error="Google Workspace CSE observation was unavailable",
                source_unavailable=True,
            )

        return SourceResult(
            source_name="google_workspace",
            error="No Google Workspace-specific configuration found",
        )

    @staticmethod
    async def _probe_cse(
        domain: str,
        provided_client: httpx.AsyncClient | None = None,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Check for CSE configuration at cse.{domain}."""
        url = CSE_URL_TEMPLATE.format(domain=domain)
        async with http_client(provided_client, timeout=CSE_TIMEOUT, retry_transient=False) as client:
            try:
                resp = await client.get(url, follow_redirects=False)
                if resp.status_code != 200:
                    return None, resp.status_code == 429 or resp.status_code >= 500
                data = resp.json()
                if isinstance(data, dict):
                    return parse_cse_config(data, domain), False
                return None, True
            except (
                httpx.TimeoutException,
                httpx.ConnectError,
                httpx.ConnectTimeout,
                httpx.HTTPError,
                RecursionError,
                ValueError,
            ):
                return None, True
            except Exception as exc:
                logger.debug("CSE probe failed for %s: %s", domain, exc)
                return None, True
        return None, False


def _extract_idp_name(discovery_uri: str) -> str:
    """Extract a human-readable IdP name from a discovery URI.

    Examples:
        https://login.okta.com/... → Okta
        https://sso.pingidentity.com/... → Ping Identity
        https://accounts.google.com/... → Google
        https://login.microsoftonline.com/... → Microsoft Entra
    """
    cleaned_uri = strip_control_chars(discovery_uri, max_len=_MAX_CSE_URL_LEN).strip()
    try:
        host = (urlparse(cleaned_uri).hostname or "").lower()
    except ValueError:
        host = ""

    if host_has_suffix(host, "okta.com"):
        return "Okta"
    if host_has_suffix(host, "pingidentity.com") or host_has_suffix(host, "pingone.com"):
        return "Ping Identity"
    if host_has_suffix(host, "microsoftonline.com") or host_has_suffix(host, "microsoft.com"):
        return "Microsoft Entra"
    if host_has_suffix(host, "accounts.google.com"):
        return "Google"
    if host_has_suffix(host, "auth0.com"):
        return "Auth0"
    return strip_control_chars(host or cleaned_uri).strip()
