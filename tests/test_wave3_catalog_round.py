"""Provenance, boundary, lookalike, and sparse-source tests for Wave 3 catalog updates."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from recon_tool.fingerprints import DetectionRule, get_cname_target_rules, load_fingerprints
from recon_tool.merger import merge_results
from recon_tool.models import SourceResult
from recon_tool.sources import dns_base, dns_infra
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


_WAVE3_PROVENANCE = (
    (
        "azure-appservice",
        "cname",
        "azurewebsites.net",
        "https://learn.microsoft.com/en-us/azure/app-service/configure-ssl-bindings",
    ),
    (
        "heroku",
        "cname",
        "herokuapp.com",
        "https://devcenter.heroku.com/articles/custom-domains",
    ),
    (
        "descope",
        "cname_target",
        "cname.descope.com",
        "https://docs.descope.com/how-to-deploy-to-production/custom-domain",
    ),
    (
        "descope",
        "cname_target",
        "cname.euc1.descope.com",
        "https://docs.descope.com/how-to-deploy-to-production/custom-domain",
    ),
    (
        "sendgrid",
        "cname_target",
        "sendgrid.net",
        "https://www.twilio.com/docs/sendgrid/ui/account-and-settings/how-to-set-up-domain-authentication",
    ),
    (
        "aws-s3",
        "cname_target",
        "s3-website",
        "https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteEndpoints.html",
    ),
    (
        "stripe",
        "cname_target",
        "stripecdn.com",
        "https://docs.stripe.com/payments/checkout/custom-domains",
    ),
    (
        "heroku",
        "cname_target",
        "herokudns.com",
        "https://devcenter.heroku.com/articles/custom-domains",
    ),
    (
        "heroku",
        "cname_target",
        "herokuapp.com",
        "https://devcenter.heroku.com/articles/custom-domains",
    ),
    (
        "vercel",
        "cname_target",
        "vercel.app",
        "https://vercel.com/docs/domains/working-with-domains/add-a-domain",
    ),
    (
        "aws-cloudfront",
        "cname_target",
        "cloudfront.net",
        "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html",
    ),
    (
        "aws-elb",
        "cname_target",
        "elb.amazonaws.com",
        "https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/using-domain-names-with-elb.html",
    ),
    (
        "aws-app-runner",
        "cname_target",
        "awsapprunner.com",
        "https://docs.aws.amazon.com/apprunner/latest/dg/manage-custom-domains.html",
    ),
    (
        "aws-eb",
        "cname_target",
        "elasticbeanstalk.com",
        "https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/customdomains.html",
    ),
    (
        "azure-cdn",
        "cname_target",
        "azureedge.net",
        "https://learn.microsoft.com/en-us/azure/cdn/cdn-map-content-to-custom-domain",
    ),
    (
        "azure-tm",
        "cname_target",
        "trafficmanager.net",
        "https://learn.microsoft.com/en-us/azure/traffic-manager/traffic-manager-point-internet-domain",
    ),
    (
        "gcp-storage",
        "cname_target",
        "c.storage.googleapis.com",
        "https://docs.cloud.google.com/storage/docs/request-endpoints",
    ),
    (
        "azure-blob",
        "cname_target",
        "blob.core.windows.net",
        "https://learn.microsoft.com/en-us/azure/storage/blobs/storage-custom-domain-name",
    ),
    (
        "azure-blob",
        "cname_target",
        "web.core.windows.net",
        "https://learn.microsoft.com/en-us/azure/storage/blobs/storage-custom-domain-name",
    ),
    (
        "azure-appservice",
        "cname_target",
        "azurewebsites.net",
        "https://learn.microsoft.com/en-us/azure/app-service/configure-ssl-bindings",
    ),
    (
        "supabase",
        "cname_target",
        "supabase.co",
        "https://supabase.com/docs/guides/platform/custom-domains",
    ),
)


@pytest.mark.parametrize(("slug", "rule_type", "pattern", "reference"), _WAVE3_PROVENANCE)
def test_wave3_rules_carry_verified_dates_canonical_references_and_hedged_wording(
    slug: str,
    rule_type: str,
    pattern: str,
    reference: str,
) -> None:
    rule = _find_rule(slug, rule_type, pattern)
    assert rule.verified == "2026-12-14"
    assert rule.reference == reference
    assert "does not establish" in rule.description.lower()
    assert "indicates the domain" not in rule.description.lower()
    assert "indicates the org" not in rule.description.lower()
    assert "indicates a branded" not in rule.description.lower()


_WAVE3_CNAME_TARGETS = (
    ("descope", "application", "cname.descope.com", "cname.descope.com", "cname.descope.com.lookalike.invalid"),
    (
        "descope",
        "application",
        "cname.euc1.descope.com",
        "cname.euc1.descope.com",
        "notcname.euc1.descope.com",
    ),
    ("sendgrid", "application", "sendgrid.net", "u12345.wl001.sendgrid.net", "notsendgrid.net"),
    (
        "aws-s3",
        "infrastructure",
        "s3-website",
        "site.s3-website-us-east-1.amazonaws.com",
        "site.fakes3-website-us-east-1.amazonaws.com",
    ),
    ("stripe", "application", "stripecdn.com", "hosted-checkout.stripecdn.com", "notstripecdn.com"),
    ("heroku", "application", "herokudns.com", "synthetic-target.herokudns.com", "notherokudns.com"),
    ("heroku", "application", "herokuapp.com", "synthetic-app.herokuapp.com", "notherokuapp.com"),
    ("vercel", "application", "vercel.app", "synthetic-site.vercel.app", "notvercel.app"),
    (
        "aws-cloudfront",
        "infrastructure",
        "cloudfront.net",
        "d111111abcdef8.cloudfront.net",
        "notcloudfront.net",
    ),
    (
        "aws-elb",
        "infrastructure",
        "elb.amazonaws.com",
        "synthetic-lb-12345.us-west-2.elb.amazonaws.com",
        "synthetic.notelb.amazonaws.com",
    ),
    (
        "aws-app-runner",
        "infrastructure",
        "awsapprunner.com",
        "synthetic.us-east-1.awsapprunner.com",
        "notawsapprunner.com",
    ),
    (
        "aws-eb",
        "infrastructure",
        "elasticbeanstalk.com",
        "synthetic-env.us-west-2.elasticbeanstalk.com",
        "notelasticbeanstalk.com",
    ),
    ("azure-cdn", "infrastructure", "azureedge.net", "synthetic-edge.azureedge.net", "notazureedge.net"),
    (
        "azure-tm",
        "infrastructure",
        "trafficmanager.net",
        "synthetic-profile.trafficmanager.net",
        "nottrafficmanager.net",
    ),
    (
        "gcp-storage",
        "infrastructure",
        "c.storage.googleapis.com",
        "c.storage.googleapis.com",
        "notc.storage.googleapis.com",
    ),
    (
        "azure-blob",
        "infrastructure",
        "blob.core.windows.net",
        "synthetic.blob.core.windows.net",
        "synthetic.notblob.core.windows.net",
    ),
    (
        "azure-blob",
        "infrastructure",
        "web.core.windows.net",
        "synthetic.z5.web.core.windows.net",
        "synthetic.notweb.core.windows.net",
    ),
    (
        "azure-appservice",
        "infrastructure",
        "azurewebsites.net",
        "synthetic-app.azurewebsites.net",
        "notazurewebsites.net",
    ),
    ("supabase", "application", "supabase.co", "syntheticref.supabase.co", "notsupabase.co"),
)


@pytest.mark.parametrize(
    ("slug", "expected_tier", "pattern", "valid_target", "lookalike"),
    _WAVE3_CNAME_TARGETS,
)
def test_wave3_cname_target_positive_case_folding_and_lookalike_rejection(
    slug: str,
    expected_tier: str,
    pattern: str,
    valid_target: str,
    lookalike: str,
) -> None:
    rules = get_cname_target_rules()
    for candidate in (valid_target, valid_target.upper() + "."):
        application, infrastructure = classify_chain([candidate], rules)
        matched = application if expected_tier == "application" else infrastructure
        assert matched is not None
        assert matched.slug == slug
        assert matched.pattern == pattern

    bad_app, bad_infra = classify_chain([lookalike], rules)
    assert bad_app is None or bad_app.slug != slug
    assert bad_infra is None or bad_infra.slug != slug


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("slug", "target", "lookalike"),
    [
        ("azure-appservice", "synthetic-app.azurewebsites.net.", "synthetic-app.notazurewebsites.net."),
        ("heroku", "synthetic-app.herokuapp.com.", "synthetic-app.notherokuapp.com."),
    ],
)
async def test_wave3_apex_cname_rules_match_deduplicate_and_reject_lookalikes(
    monkeypatch: pytest.MonkeyPatch,
    slug: str,
    target: str,
    lookalike: str,
) -> None:
    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("www.example.com", "CNAME"): [target, target]}),
    )
    ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(ctx, "example.com")
    assert ctx.slugs == {slug}
    assert len(ctx.services) == 1
    merged = merge_results(
        [
            SourceResult(
                source_name="dns",
                detected_services=tuple(sorted(ctx.services)),
                detected_slugs=tuple(sorted(ctx.slugs)),
                evidence=tuple(ctx.evidence),
            )
        ],
        "example.com",
    )
    assert merged.slugs == (slug,)
    assert len(merged.services) == 1
    assert all(ev.slug == slug and ev.source_type == "CNAME" for ev in merged.evidence)

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("www.example.com", "CNAME"): [target.upper()]}),
    )
    upper_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(upper_ctx, "example.com")
    assert upper_ctx.slugs == {slug}

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("www.example.com", "CNAME"): [lookalike]}),
    )
    lookalike_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(lookalike_ctx, "example.com")
    assert slug not in lookalike_ctx.slugs


@pytest.mark.asyncio
async def test_wave3_apex_cname_failed_lookup_records_degradation_without_detections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({}, fail_for={("www.example.com", "CNAME")}),
    )
    ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(ctx, "example.com")
    assert not ctx.slugs
    assert not ctx.evidence
    assert "dns:cname" in ctx.degraded_sources


@pytest.mark.parametrize(
    ("chain", "expected_app", "expected_infra"),
    [
        (["HOSTED-CHECKOUT.STRIPECDN.COM.", "d111111abcdef8.cloudfront.net."], "stripe", "aws-cloudfront"),
        (["synthetic-target.herokudns.com.", "synthetic-edge.azureedge.net."], "heroku", "azure-cdn"),
        (["cname.euc1.descope.com", "synthetic-profile.trafficmanager.net"], "descope", "azure-tm"),
        ([], None, None),
    ],
)
def test_wave3_multihop_chain_separates_application_and_infrastructure_tiers(
    chain: list[str],
    expected_app: str | None,
    expected_infra: str | None,
) -> None:
    app, infra = classify_chain(chain, get_cname_target_rules())
    assert (app.slug if app else None) == expected_app
    assert (infra.slug if infra else None) == expected_infra
