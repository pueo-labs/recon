"""Provenance, lookalike-rejection, case-folding, and degraded-source tests for Wave 8 catalog updates."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from recon_tool.fingerprints import (
    DetectionRule,
    get_cname_target_rules,
    get_txt_patterns,
    load_fingerprints,
    match_txt,
)
from recon_tool.sources import dns_base, dns_email, dns_infra
from recon_tool.sources.dns_tables import classify_chain


def _resolver(
    records: dict[tuple[str, str], list[str]],
    *,
    fail_for: set[tuple[str, str]] | None = None,
) -> Callable[..., Awaitable[list[str]]]:
    failed = fail_for or set()

    async def resolve(
        name: str,
        record_type: str,
        degraded_sources: set[str] | None = None,
        degraded_name: str | None = None,
        **_kwargs: object,
    ) -> list[str]:
        key = (name.lower().rstrip("."), record_type)
        if key in failed:
            if degraded_sources is not None and degraded_name:
                degraded_sources.add(degraded_name)
            return []
        return records.get(key, [])

    return resolve


def _find_rule(slug: str, rule_type: str, pattern: str) -> DetectionRule:
    matches = [
        rule
        for fingerprint in load_fingerprints()
        if fingerprint.slug == slug
        for rule in fingerprint.detections
        if rule.type == rule_type and rule.pattern == pattern
    ]
    assert len(matches) == 1
    return matches[0]


_WAVE8_REFRESHED_PROVENANCE = (
    (
        "recruitee",
        "cname_target",
        "recruitee.com",
        "https://docs.recruitee.com/en/articles/1868276-custom-careers-site-domain",
    ),
    (
        "infoblox",
        "txt",
        "^infoblox-domain-mastery=",
        "https://docs.infoblox.com/",
    ),
    (
        "quovadis",
        "txt",
        "^QuoVadis=",
        "https://www.digicert.com/",
    ),
    (
        "gitbook",
        "cname_target",
        "gitbook.io",
        "https://docs.gitbook.com/publishing/custom-domain",
    ),
    (
        "ibm-cloud",
        "txt",
        "^ibmid=",
        "https://cloud.ibm.com/docs",
    ),
    (
        "meta",
        "txt",
        "^facebook-domain-verification=",
        "https://developers.facebook.com/docs/sharing/domain-verification",
    ),
    (
        "docusign",
        "txt",
        "^docusign=",
        "https://support.docusign.com/",
    ),
    (
        "bigcommerce",
        "cname_target",
        "mybigcommerce.com",
        "https://support.bigcommerce.com/s/article/Changing-Domains",
    ),
)

_WAVE8_RETAINED_DATES = (
    ("clerk", "cname_target", "worker.clerkprod-cloudflare.net", "2026-07-16"),
    ("elevenlabs", "txt", "^elevenlabs=", "2026-07-25"),
    ("trendmicro", "txt", "^tmes=", "2026-07-25"),
    ("cisco-intersight", "txt", "^intersight=", "2026-07-25"),
    ("bigcommerce", "cname_target", "bigcommerce.net", "2026-07-25"),
    ("openai", "txt", "^openai-domain-verification=", ""),
    ("stripe", "txt", "^stripe-verification=", ""),
)


def _assert_hedged_description(description: str) -> None:
    lower = description.lower()
    assert "does not establish" in lower or "corroborate with mx evidence" in lower
    assert "indicates the domain" not in lower
    assert "indicates the org" not in lower
    assert "indicates the subdomain" not in lower
    assert "it indicates" not in lower


@pytest.mark.parametrize(("slug", "rule_type", "pattern", "reference"), _WAVE8_REFRESHED_PROVENANCE)
def test_wave8_verified_rules_carry_fresh_dates_references_and_hedged_wording(
    slug: str,
    rule_type: str,
    pattern: str,
    reference: str,
) -> None:
    rule = _find_rule(slug, rule_type, pattern)
    assert rule.verified == "2026-12-22"
    assert rule.reference == reference
    _assert_hedged_description(rule.description)


@pytest.mark.parametrize(("slug", "rule_type", "pattern", "expected_verified"), _WAVE8_RETAINED_DATES)
def test_wave8_unprinted_vendor_literals_retain_prior_dates_and_hedged_wording(
    slug: str,
    rule_type: str,
    pattern: str,
    expected_verified: str,
) -> None:
    rule = _find_rule(slug, rule_type, pattern)
    assert rule.verified == expected_verified
    _assert_hedged_description(rule.description)


_WAVE8_TXT_CASES = (
    (
        "infoblox",
        "infoblox-domain-mastery=synthetic-token-123",
        "note=infoblox-domain-mastery=synthetic-token-123",
    ),
    (
        "quovadis",
        "QuoVadis=00000000-0000-0000-0000-000000000000",
        "note QuoVadis=00000000-0000-0000-0000-000000000000",
    ),
    (
        "ibm-cloud",
        "ibmid=synthetic-token-456",
        "note=ibmid=synthetic-token-456",
    ),
    (
        "meta",
        "facebook-domain-verification=synthetictoken789",
        "note=facebook-domain-verification=synthetictoken789",
    ),
    (
        "docusign",
        "docusign=00000000-0000-0000-0000-000000000001",
        "note=docusign=00000000-0000-0000-0000-000000000001",
    ),
    (
        "elevenlabs",
        "elevenlabs=synthetic-token-001",
        "note=elevenlabs=synthetic-token-001",
    ),
    (
        "trendmicro",
        "tmes=synthetic-token-002",
        "note=tmes=synthetic-token-002",
    ),
    (
        "cisco-intersight",
        "intersight=0123456789abcdef",
        "note=intersight=0123456789abcdef",
    ),
    (
        "openai",
        "openai-domain-verification=dv-synthetic003",
        "note=openai-domain-verification=dv-synthetic003",
    ),
    (
        "stripe",
        "stripe-verification=0123456789abcdef",
        "note=stripe-verification=0123456789abcdef",
    ),
)


@pytest.mark.parametrize(("slug", "positive", "lookalike"), _WAVE8_TXT_CASES)
def test_wave8_txt_rules_case_fold_and_reject_embedded_lookalikes(
    slug: str,
    positive: str,
    lookalike: str,
) -> None:
    patterns = get_txt_patterns()
    for candidate in (positive, positive.upper()):
        matched = match_txt(candidate, patterns)
        assert matched is not None
        assert matched.slug == slug

    assert match_txt(lookalike, patterns) is None


_WAVE8_CNAME_CASES = (
    (
        "recruitee",
        "recruitee.com",
        ("secure.recruitee.com.", "SECURE.RECRUITEE.COM."),
        ("notrecruitee.com.", "secure.recruitee.com.evil.invalid."),
    ),
    (
        "gitbook",
        "gitbook.io",
        ("synthetic-hosting.gitbook.io.", "SYNTHETIC-HOSTING.GITBOOK.IO."),
        ("notgitbook.io.", "synthetic-hosting.gitbook.io.evil.invalid."),
    ),
    (
        "bigcommerce",
        "mybigcommerce.com",
        ("shops.mybigcommerce.com.", "STORE-SYNTH.MYBIGCOMMERCE.COM."),
        ("notmybigcommerce.com.", "shops.mybigcommerce.com.evil.invalid."),
    ),
    (
        "bigcommerce",
        "bigcommerce.net",
        ("storefront.bigcommerce.net.", "STOREFRONT.BIGCOMMERCE.NET."),
        ("notbigcommerce.net.", "storefront.bigcommerce.net.evil.invalid."),
    ),
    (
        "clerk",
        "worker.clerkprod-cloudflare.net",
        ("clerk.worker.clerkprod-cloudflare.net.", "CLERK.WORKER.CLERKPROD-CLOUDFLARE.NET."),
        ("notworker.clerkprod-cloudflare.net.", "worker.clerkprod-cloudflare.net.evil.invalid."),
    ),
)


@pytest.mark.parametrize(("slug", "pattern", "valid_cnames", "lookalike_cnames"), _WAVE8_CNAME_CASES)
def test_wave8_cname_target_classification_case_folds_and_rejects_lookalikes(
    slug: str,
    pattern: str,
    valid_cnames: tuple[str, ...],
    lookalike_cnames: tuple[str, ...],
) -> None:
    rules = get_cname_target_rules()
    for candidate in valid_cnames:
        app, _infra = classify_chain([candidate], rules)
        assert app is not None
        assert app.slug == slug
        assert app.pattern == pattern

    for bad in lookalike_cnames:
        app, infra = classify_chain([bad], rules)
        assert app is None or app.slug != slug
        assert infra is None or infra.slug != slug


@pytest.mark.asyncio
@pytest.mark.parametrize(("slug", "positive", "lookalike"), _WAVE8_TXT_CASES)
async def test_wave8_detect_txt_positive_lookalike_and_degraded(
    monkeypatch: pytest.MonkeyPatch,
    slug: str,
    positive: str,
    lookalike: str,
) -> None:
    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "TXT"): [positive]}))
    ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(ctx, "alpha.invalid")
    assert slug in ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "TXT"): [lookalike]}))
    bad_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(bad_ctx, "alpha.invalid")
    assert slug not in bad_ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("alpha.invalid", "TXT")}))
    degraded_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(degraded_ctx, "alpha.invalid")
    assert slug not in degraded_ctx.slugs
    assert "dns:apex_txt" in degraded_ctx.degraded_sources


@pytest.mark.asyncio
async def test_wave8_degraded_cname_does_not_fabricate_attributions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("www.alpha.invalid", "CNAME")}))
    degraded_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(degraded_ctx, "alpha.invalid")
    for slug in ("recruitee", "gitbook", "bigcommerce", "clerk"):
        assert slug not in degraded_ctx.slugs
    assert "dns:cname" in degraded_ctx.degraded_sources
