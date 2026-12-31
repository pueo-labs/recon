"""Provenance, lookalike-rejection, case-folding, and degraded-source tests for Wave 9 catalog updates."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from recon_tool.fingerprints import (
    DetectionRule,
    get_cname_target_rules,
    get_spf_patterns,
    get_txt_patterns,
    load_fingerprints,
    match_txt,
)
from recon_tool.sources import dns_base, dns_email, dns_infra
from recon_tool.sources.dns_tables import classify_chain, match_spf_targets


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


def _assert_hedged_description(description: str) -> None:
    lower = description.lower()
    assert "does not establish" in lower
    assert "indicates " not in lower
    assert "authorizes " not in lower


_WAVE9_DATED_RULES = (
    (
        "squarespace",
        "cname_target",
        "ext-cust.squarespace.com",
        "https://support.squarespace.com/hc/en-us/articles/205812378-Connect-a-third-party-domain-to-your-Squarespace-site",
        "2026-12-22",
    ),
    (
        "wix",
        "cname_target",
        "wixdns.net",
        "https://support.wix.com/en/article/connecting-a-domain-to-wix-using-the-pointing-method",
        "2026-12-22",
    ),
    (
        "oracle-email-delivery",
        "spf",
        "oracleemaildelivery.com",
        "https://docs.oracle.com/en-us/iaas/Content/Email/Tasks/configurespf.htm",
        "2026-12-22",
    ),
    (
        "cisa-dmarc",
        "dmarc_rua",
        "dmarc.cyber.dhs.gov",
        "https://www.cisa.gov/news-events/directives/bod-18-01-enhance-email-and-web-security",
        "2026-12-31",
    ),
    (
        "ping-identity",
        "txt",
        "^pingoneemail=",
        "https://docs.pingidentity.com/pingone/settings/p1_set_up_trusted_email_domain.html",
        "2026-12-31",
    ),
)

_WAVE9_EDITORIAL_RULES = (
    ("docker", "txt", "^docker-verification="),
    ("dropbox", "txt", "^dropbox-domain-verification="),
    ("wiz", "txt", "^wiz-domain-verification="),
    ("github", "txt", "^github-site-verification="),
    ("github", "txt", "^_github-pages-challenge"),
    ("vercel", "txt", "^vercel-domain-verification="),
    ("render", "txt", "^render-domain-verification="),
)


@pytest.mark.parametrize(("slug", "rule_type", "pattern", "reference", "verified"), _WAVE9_DATED_RULES)
def test_wave9_dated_rule_provenance_and_hedging(
    slug: str,
    rule_type: str,
    pattern: str,
    reference: str,
    verified: str,
) -> None:
    rule = _find_rule(slug, rule_type, pattern)
    assert rule.verified == verified
    assert rule.reference == reference
    _assert_hedged_description(rule.description)


@pytest.mark.parametrize(("slug", "rule_type", "pattern"), _WAVE9_EDITORIAL_RULES)
def test_wave9_editorial_rules_remain_undated_and_hedged(
    slug: str,
    rule_type: str,
    pattern: str,
) -> None:
    rule = _find_rule(slug, rule_type, pattern)
    assert not rule.verified
    _assert_hedged_description(rule.description)


_WAVE9_CNAME_CASES = (
    (
        "squarespace",
        "ext-cust.squarespace.com",
        ("ext-cust.squarespace.com.", "EXT-CUST.SQUARESPACE.COM."),
        ("not-ext-cust.squarespace.com.evil.invalid.", "ext-cust.squarespace.com.evil.invalid."),
    ),
    (
        "wix",
        "wixdns.net",
        ("pointing.wixdns.net.", "POINTING.WIXDNS.NET."),
        ("not-wixdns.net.", "pointing.wixdns.net.evil.invalid."),
    ),
)


@pytest.mark.parametrize(("slug", "pattern", "valid_cnames", "lookalike_cnames"), _WAVE9_CNAME_CASES)
def test_wave9_cname_target_positive_lookalike_and_case_folding(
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
async def test_wave9_spf_and_dmarc_positive_lookalike_and_degraded_sources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spf_patterns = get_spf_patterns()
    positive_spf = match_spf_targets(("rp.oracleemaildelivery.com",), spf_patterns)
    assert any(det.slug == "oracle-email-delivery" for det in positive_spf)
    assert not any(
        det.slug == "oracle-email-delivery"
        for det in match_spf_targets(("evil-oracleemaildelivery.com",), spf_patterns)
    )

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver(
            {
                ("alpha.invalid", "TXT"): ["v=spf1 include:RP.ORACLEEMAILDELIVERY.COM ~all"],
                ("_dmarc.alpha.invalid", "TXT"): ["v=DMARC1; p=reject; rua=mailto:REPORTS@DMARC.CYBER.DHS.GOV"],
            }
        ),
    )
    ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(ctx, "alpha.invalid")
    await dns_email.detect_email_security(ctx, "alpha.invalid")
    assert "oracle-email-delivery" in ctx.slugs
    assert "cisa-dmarc" in ctx.slugs

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver(
            {
                ("alpha.invalid", "TXT"): ["v=spf1 include:evil-oracleemaildelivery.com ~all"],
                ("_dmarc.alpha.invalid", "TXT"): ["v=DMARC1; p=reject; rua=mailto:reports@evil-dhs.gov"],
            }
        ),
    )
    bad_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(bad_ctx, "alpha.invalid")
    await dns_email.detect_email_security(bad_ctx, "alpha.invalid")
    assert "oracle-email-delivery" not in bad_ctx.slugs
    assert "cisa-dmarc" not in bad_ctx.slugs

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({}, fail_for={("alpha.invalid", "TXT"), ("_dmarc.alpha.invalid", "TXT")}),
    )
    degraded_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(degraded_ctx, "alpha.invalid")
    await dns_email.detect_email_security(degraded_ctx, "alpha.invalid")
    assert "oracle-email-delivery" not in degraded_ctx.slugs
    assert "cisa-dmarc" not in degraded_ctx.slugs
    assert "dns:apex_txt" in degraded_ctx.degraded_sources
    assert "dns:dmarc" in degraded_ctx.degraded_sources


@pytest.mark.asyncio
async def test_wave9_degraded_cname_does_not_fabricate_attributions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("www.alpha.invalid", "CNAME")}))
    degraded_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(degraded_ctx, "alpha.invalid")
    for slug in ("squarespace", "wix"):
        assert slug not in degraded_ctx.slugs
    assert "dns:cname" in degraded_ctx.degraded_sources


_WAVE9_ANCHORED_TXT_CASES = (
    (
        "docker",
        "docker-verification=00000000-0000-0000-0000-000000000001",
        "unrelated-docker-verification=00000000-0000-0000-0000-000000000001",
    ),
    (
        "dropbox",
        "dropbox-domain-verification=synthetictoken001",
        "unrelated-dropbox-domain-verification=synthetictoken001",
    ),
    (
        "wiz",
        "wiz-domain-verification=synthetictoken002",
        "unrelated-wiz-domain-verification=synthetictoken002",
    ),
    (
        "github",
        "github-site-verification=synthetictoken003",
        "unrelated-github-site-verification=synthetictoken003",
    ),
    (
        "github",
        "_github-pages-challenge-example=synthetictoken004",
        "unrelated-_github-pages-challenge-example=synthetictoken004",
    ),
    (
        "vercel",
        "vercel-domain-verification=synthetictoken005",
        "unrelated-vercel-domain-verification=synthetictoken005",
    ),
    (
        "render",
        "render-domain-verification=synthetictoken006",
        "unrelated-render-domain-verification=synthetictoken006",
    ),
)


@pytest.mark.parametrize(("slug", "positive", "lookalike"), _WAVE9_ANCHORED_TXT_CASES)
def test_wave9_txt_editorial_rules_positive_and_lookalike(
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


def test_wave9_ping_identity_txt_positive_and_case_folding() -> None:
    patterns = get_txt_patterns()
    for candidate in ("pingoneemail=synthetictoken007", "PINGONEEMAIL=SYNTHETICTOKEN007"):
        matched = match_txt(candidate, patterns)
        assert matched is not None
        assert matched.slug == "ping-identity"
    assert match_txt("note=pingoneemail=synthetictoken007", patterns) is None
