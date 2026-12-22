"""Regression tests for Exchange Online DKIM CNAME target formats."""

from __future__ import annotations

import pytest

from recon_tool.sources import dns_base
from recon_tool.sources.dns import DNSSource


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cname",
    [
        "selector1-alpha-invalid._domainkey.alpha.o-v1.dkim.mail.microsoft",
        "Selector2-Alpha-Invalid._domainkey.alpha.n-v1.dkim.mail.microsoft.",
        "selector1._domainkey.alpha.onmicrosoft.com",
    ],
)
async def test_exchange_dkim_formats_attribute_m365(
    monkeypatch: pytest.MonkeyPatch,
    cname: str,
) -> None:
    async def fake_resolve(domain: str, rdtype: str, **_kwargs: object) -> list[str]:
        if domain == "selector1._domainkey.alpha.invalid" and rdtype == "CNAME":
            return [cname]
        return []

    monkeypatch.setattr(dns_base, "safe_resolve", fake_resolve)
    result = await DNSSource().lookup("alpha.invalid", skip_ct=True)
    assert result.m365_detected is True
    assert "DKIM (Exchange Online)" in result.detected_services
    assert "microsoft365" in result.detected_slugs


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cname",
    [
        "dkim.mail.microsoft",
        "selector1._domainkey.dkim.mail.microsoft",
        "selector1-alpha._domainkey.alpha.o-v1.dkim.mail.microsoft.evil.test",
        "selector1-alpha._domainkey.alpha.notapartition.dkim.mail.microsoft",
        "evil.host._domainkey.alpha.o-v1.dkim.mail.microsoft",
    ],
)
async def test_exchange_dkim_lookalikes_do_not_attribute_m365(
    monkeypatch: pytest.MonkeyPatch,
    cname: str,
) -> None:
    async def fake_resolve(domain: str, rdtype: str, **_kwargs: object) -> list[str]:
        if domain == "selector1._domainkey.alpha.invalid" and rdtype == "CNAME":
            return [cname]
        return []

    monkeypatch.setattr(dns_base, "safe_resolve", fake_resolve)
    result = await DNSSource().lookup("alpha.invalid", skip_ct=True)
    assert result.m365_detected is False
    assert "DKIM (Exchange Online)" not in result.detected_services
    assert "microsoft365" not in result.detected_slugs


@pytest.mark.asyncio
async def test_exchange_dkim_unavailable_selector_stays_unattributed(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fail_dkim(
        domain: str,
        rdtype: str,
        *,
        degraded_sources: set[str] | None = None,
        degraded_name: str | None = None,
        **_kwargs: object,
    ) -> list[str]:
        if domain.startswith("selector") and degraded_sources is not None and degraded_name is not None:
            degraded_sources.add(degraded_name)
        return []

    monkeypatch.setattr(dns_base, "safe_resolve", fail_dkim)
    result = await DNSSource().lookup("alpha.invalid", skip_ct=True)
    assert result.m365_detected is False
    assert "dns:dkim" in result.degraded_sources
