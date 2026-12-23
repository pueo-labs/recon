# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportUnknownMemberType=none, reportUnknownVariableType=none
"""User Realm discovery source for tenant display name, auth type, and domains.

Queries two public Microsoft endpoints (no auth required):
1. GetUserRealm - returns FederationBrandName + NameSpaceType (Federated/Managed)
2. Autodiscover GetFederationInformation - returns federated tenant domains (the list may be incomplete)
"""

from __future__ import annotations

import logging
from typing import Any
from xml.sax.saxutils import escape as xml_escape

import defusedxml.ElementTree as DefusedET
import httpx
from defusedxml.common import DefusedXmlException

from recon_tool.http import http_client
from recon_tool.models import EvidenceRecord, SourceResult
from recon_tool.validator import is_url_safe_domain_input, strip_control_chars

# Bound the federated-domain list parsed from an Autodiscover response. Real
# tenants have at most a few hundred federated domains; the cap stops a large
# (Microsoft-returned, but body-capped) response from inflating the list.
_MAX_AUTODISCOVER_DOMAINS = 1000

# A successful GetUserRealm response can report "Unknown" for a domain without
# an observed tenant. Only these two NameSpaceType values support a detection.
_TENANT_NAMESPACE_TYPES = frozenset({"Federated", "Managed"})

logger = logging.getLogger("recon")

USERREALM_URL = "https://login.microsoftonline.com/GetUserRealm.srf"

AUTODISCOVER_URL = "https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc"


def user_realm_params(domain: str) -> dict[str, str]:
    """Build the synthetic login used by lookup and connectivity diagnostics."""
    return {"login": f"user@{domain}", "json": "1"}


# Template uses {domain} placeholder — callers MUST xml-escape the value.
AUTODISCOVER_BODY = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:exm="http://schemas.microsoft.com/exchange/services/2006/messages"
  xmlns:ext="http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetFederationInformation"
  xmlns:a="http://www.w3.org/2005/08/addressing"
  xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <soap:Header>
    <a:Action soap:mustUnderstand="1">http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetFederationInformation</a:Action>
    <a:To soap:mustUnderstand="1">https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc</a:To>
    <a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo>
  </soap:Header>
  <soap:Body>
    <GetFederationInformationRequestMessage xmlns="http://schemas.microsoft.com/exchange/2010/Autodiscover">
      <Request><Domain>{domain}</Domain></Request>
    </GetFederationInformationRequestMessage>
  </soap:Body>
</soap:Envelope>"""


def _parse_autodiscover_domains(xml_text: str) -> tuple[list[str], str | None]:
    """Parse domain list and default domain from Autodiscover SOAP XML.

    Uses ElementTree for proper XML parsing instead of regex. Handles
    namespaced elements, CDATA, and encoded entities correctly.

    Returns:
        Tuple of (all_domains sorted lowercase, default_onmicrosoft_domain or None).
    """
    all_domains: list[str] = []
    default_domain: str | None = None

    try:
        root = DefusedET.fromstring(xml_text)
    except (DefusedET.ParseError, DefusedXmlException) as exc:
        # ParseError is malformed XML; DefusedXmlException is defusedxml
        # blocking an entity-expansion (billion-laughs) or external-entity
        # (XXE) payload. Signal parse failure so the caller can mark the
        # channel degraded instead of treating it as "no domains."
        logger.debug("Failed to parse Autodiscover XML: %s", exc)
        raise

    # Find all <Domain> elements regardless of namespace.
    # The Autodiscover response uses multiple namespaces, so we search
    # with a wildcard namespace prefix to catch them all.
    for elem in root.iter():
        # Match any element whose local name is "Domain"
        tag = elem.tag
        # Strip namespace: "{http://...}Domain" -> "Domain"
        local_name = tag.split("}")[-1] if "}" in tag else tag
        if local_name == "Domain" and elem.text:
            # Strip control bytes (defense in depth: these reach output) and
            # cap the count. We do not charset-restrict to DNS-only here, to
            # preserve legitimate entity-decoded values; the body cap and this
            # count cap bound the list.
            domain_val = strip_control_chars(elem.text.strip().lower())
            if domain_val:
                all_domains.append(domain_val)
                if domain_val.endswith(".onmicrosoft.com") and default_domain is None:
                    default_domain = domain_val
            if len(all_domains) >= _MAX_AUTODISCOVER_DOMAINS:
                break

    return sorted(set(all_domains)), default_domain


def _autodiscover_domains_or_degrade(
    xml_text: str,
    domain: str,
    degraded_sources: set[str],
) -> tuple[list[str], str | None]:
    """Parse Autodiscover XML; mark the channel degraded on parse failure."""
    try:
        return _parse_autodiscover_domains(xml_text)
    except (DefusedET.ParseError, DefusedXmlException) as exc:
        degraded_sources.add("identity:autodiscover")
        logger.debug("Autodiscover XML parse failed for %s: %s", domain, exc)
        return [], None


class UserRealmSource:
    """Lookup source: GetUserRealm + Autodiscover for display name, auth type, and domains."""

    @property
    def name(self) -> str:
        return "user_realm"

    async def lookup(self, domain: str, **kwargs: Any) -> SourceResult:
        """Query GetUserRealm and Autodiscover."""
        # Guard: reject domains that would produce malformed URLs/XML.
        if not is_url_safe_domain_input(domain):
            return SourceResult(
                source_name="user_realm",
                error=f"Invalid domain format: {domain!r}",
            )

        display_name: str | None = None
        default_domain: str | None = None
        auth_type: str | None = None
        tenant_domains: list[str] = []
        degraded_sources: set[str] = set()
        failure: str | None = None

        def record_failure(channel: str, reason: str) -> None:
            nonlocal failure
            degraded_sources.add(channel)
            failure = failure or reason
            logger.debug("%s for %s", reason, domain)

        async with http_client(kwargs.get("client")) as client:
            # 1. GetUserRealm
            try:
                resp = await client.get(USERREALM_URL, params=user_realm_params(domain))
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict):
                        brand = data.get("FederationBrandName")
                        if isinstance(brand, str):
                            display_name = strip_control_chars(brand).strip() or None
                        ns_type = data.get("NameSpaceType")
                        if isinstance(ns_type, str) and ns_type in _TENANT_NAMESPACE_TYPES:
                            auth_type = ns_type
                    else:
                        record_failure("identity:user_realm", "GetUserRealm returned invalid JSON shape")
                else:
                    record_failure("identity:user_realm", f"GetUserRealm returned HTTP {resp.status_code}")
            except (httpx.HTTPError, ValueError, RecursionError) as exc:
                record_failure("identity:user_realm", f"GetUserRealm failed: {exc}")

            # 2. Autodiscover for domains — proper XML parsing via ElementTree
            try:
                body = AUTODISCOVER_BODY.format(domain=xml_escape(domain))
                resp = await client.post(
                    AUTODISCOVER_URL,
                    content=body,
                    headers={
                        "Content-Type": "text/xml; charset=utf-8",
                        "SOAPAction": "http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetFederationInformation",
                        "User-Agent": "AutodiscoverClient",
                    },
                )
                if resp.status_code == 200:
                    tenant_domains, default_domain = _autodiscover_domains_or_degrade(
                        resp.text, domain, degraded_sources
                    )
                elif resp.status_code == 429 or resp.status_code >= 500:
                    record_failure("identity:autodiscover", f"Autodiscover returned HTTP {resp.status_code}")
            except httpx.HTTPError as exc:
                record_failure("identity:autodiscover", f"Autodiscover failed: {exc}")

            has_data = display_name or default_domain or auth_type or tenant_domains
            if has_data:
                evidence: list[EvidenceRecord] = []
                if display_name:
                    evidence.append(
                        EvidenceRecord(
                            source_type="HTTP",
                            raw_value=f"FederationBrandName={display_name}",
                            rule_name="GetUserRealm",
                            slug="microsoft365",
                        )
                    )
                if auth_type:
                    evidence.append(
                        EvidenceRecord(
                            source_type="HTTP",
                            raw_value=f"NameSpaceType={auth_type}",
                            rule_name="GetUserRealm",
                            slug="microsoft365",
                        )
                    )
                if tenant_domains:
                    evidence.append(
                        EvidenceRecord(
                            source_type="HTTP",
                            raw_value=f"tenant_domain_count={len(tenant_domains)}",
                            rule_name="Autodiscover",
                            slug="microsoft365",
                        )
                    )
                return SourceResult(
                    source_name="user_realm",
                    display_name=display_name,
                    default_domain=default_domain,
                    m365_detected=True,
                    auth_type=auth_type,
                    tenant_domains=tuple(tenant_domains),
                    degraded_sources=tuple(sorted(degraded_sources)),
                    evidence=tuple(evidence),
                    partial_failure=failure or ("Autodiscover returned unusable data" if degraded_sources else None),
                )

            return SourceResult(
                source_name="user_realm",
                error=failure
                or (
                    "Autodiscover returned unusable data"
                    if degraded_sources
                    else "Could not resolve display name or default domain"
                ),
                degraded_sources=tuple(sorted(degraded_sources)),
                source_unavailable=bool(degraded_sources),
            )
