"""Provenance, lookalike-hardening, boundary, and degraded-source tests for Wave 6 catalog updates."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from recon_tool.fingerprints import DetectionRule, get_cname_target_rules, load_fingerprints
from recon_tool.formatter.classify_tables import (
    CATEGORY_BY_SLUG,
    CLOUD_SLUG_QUALIFIERS,
    CLOUD_VENDOR_BY_SLUG,
    CLOUD_VENDOR_ROLLUP_EXCLUSIONS,
    SLUG_DISPLAY_OVERRIDES,
)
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


_WAVE6_PROVENANCE = (
    (
        "fastly",
        "cname",
        r"(?:^|\.)(?:fastly|fastlylb)\.net\.?$",
        "https://www.fastly.com/documentation/guides/getting-started/domains/working-with-domains/working-with-cname-records-and-your-dns-provider/",
    ),
    (
        "aws-elb",
        "cname",
        r"\.elb\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?\.?$",
        "https://docs.aws.amazon.com/elasticloadbalancing/latest/network/network-load-balancers.html",
    ),
    (
        "aws-s3",
        "cname",
        r"\.s3-website-[a-z0-9-]+\.amazonaws\.com(?:\.cn)?\.?$",
        "https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteEndpoints.html",
    ),
    (
        "aws-s3",
        "cname",
        r"\.s3-website\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?\.?$",
        "https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteEndpoints.html",
    ),
    (
        "gcp-app",
        "cname",
        "appspot.com",
        "https://docs.cloud.google.com/appengine/docs/standard/how-requests-are-routed",
    ),
    (
        "gcp-app",
        "cname",
        "run.app",
        "https://docs.cloud.google.com/run/docs/mapping-custom-domains",
    ),
    (
        "splunk",
        "cname",
        "signalfx.com",
        "https://github.com/signalfx/splunk-otel-collector/blob/main/README.md",
    ),
    (
        "gitlab",
        "cname_target",
        "gitlab.io",
        "https://docs.gitlab.com/user/project/pages/custom_domains_ssl_tls_certification/",
    ),
    (
        "cloudflare-workers",
        "cname_target",
        "workers.dev",
        "https://developers.cloudflare.com/workers/configuration/routing/workers-dev/",
    ),
    (
        "cloudflare-r2",
        "cname_target",
        "r2.dev",
        "https://developers.cloudflare.com/r2/buckets/public-buckets/",
    ),
    (
        "digitalocean-app",
        "cname_target",
        "ondigitalocean.app",
        "https://docs.digitalocean.com/products/app-platform/how-to/manage-domains/",
    ),
    (
        "bitbucket-pages",
        "cname_target",
        "bitbucket.io",
        "https://support.atlassian.com/bitbucket-cloud/docs/publishing-a-website-on-bitbucket-cloud/",
    ),
    (
        "neon",
        "cname_target",
        "aws.neon.tech",
        "https://neon.com/docs/connect/connect-from-any-app",
    ),
)


@pytest.mark.parametrize(("slug", "rule_type", "pattern", "reference"), _WAVE6_PROVENANCE)
def test_wave6_rules_carry_verified_dates_canonical_references_and_hedged_wording(
    slug: str,
    rule_type: str,
    pattern: str,
    reference: str,
) -> None:
    rule = _find_rule(slug, rule_type, pattern)
    assert rule.verified == "2026-12-15"
    assert rule.reference == reference
    lower = rule.description.lower()
    assert "does not establish" in lower
    assert "indicates the org" not in lower
    assert "indicates the domain" not in lower


def test_wave6_new_slugs_registered_in_classify_tables() -> None:
    for slug in ("cloudflare-workers", "cloudflare-r2", "digitalocean-app", "bitbucket-pages", "neon"):
        assert CATEGORY_BY_SLUG[slug] == "Cloud"
    assert CLOUD_VENDOR_BY_SLUG["cloudflare-workers"] == "Cloudflare"
    assert CLOUD_VENDOR_BY_SLUG["cloudflare-r2"] == "Cloudflare"
    assert CLOUD_VENDOR_BY_SLUG["digitalocean-app"] == "DigitalOcean"
    assert CLOUD_SLUG_QUALIFIERS["digitalocean-app"] == "App Platform"
    assert SLUG_DISPLAY_OVERRIDES["digitalocean-app"] == "DigitalOcean"
    assert "bitbucket-pages" in CLOUD_VENDOR_ROLLUP_EXCLUSIONS
    assert "neon" in CLOUD_VENDOR_ROLLUP_EXCLUSIONS


_WAVE6_CNAME_TARGETS = (
    ("gitlab", "gitlab.io", "synthetic-group.gitlab.io", "notgitlab.io"),
    ("cloudflare-workers", "workers.dev", "synthetic-worker.acct.workers.dev", "notworkers.dev"),
    ("cloudflare-r2", "r2.dev", "pub-0123456789abcdef.r2.dev", "notr2.dev"),
    ("digitalocean-app", "ondigitalocean.app", "synthetic-app-12345.ondigitalocean.app", "notondigitalocean.app"),
    ("bitbucket-pages", "bitbucket.io", "synthetic-org.bitbucket.io", "notbitbucket.io"),
    ("neon", "aws.neon.tech", "ep-synthetic-pooler.us-east-2.aws.neon.tech", "notaws.neon.tech"),
)


@pytest.mark.parametrize(("slug", "pattern", "valid_target", "lookalike"), _WAVE6_CNAME_TARGETS)
def test_wave6_cname_targets_case_fold_and_reject_lookalikes(
    slug: str,
    pattern: str,
    valid_target: str,
    lookalike: str,
) -> None:
    rules = get_cname_target_rules()
    for candidate in (valid_target, valid_target.upper() + "."):
        _app, infra = classify_chain([candidate], rules)
        assert infra is not None
        assert infra.slug == slug
        assert infra.pattern == pattern

    bad_app, bad_infra = classify_chain([lookalike], rules)
    assert bad_app is None or bad_app.slug != slug
    assert bad_infra is None or bad_infra.slug != slug


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("slug", "valid_cnames", "lookalike_cnames"),
    [
        (
            "aws-elb",
            (
                "my-nlb-1234567890abcdef.elb.us-east-2.amazonaws.com.",
                "my-nlb-1234567890abcdef.elb.cn-north-1.amazonaws.com.cn.",
                "my-lb-123456.us-west-2.elb.amazonaws.com.",
            ),
            (
                "telba.evil.invalid.",
                "melbourne.example.invalid.",
                "my-elb-host.evil.invalid.",
                "my-nlb.elb.us-east-2.amazonaws.com.evil.invalid.",
            ),
        ),
        (
            "aws-s3",
            (
                "synthetic-bucket.s3-website-us-east-1.amazonaws.com.",
                "synthetic-bucket.s3-website.eu-central-1.amazonaws.com.",
                "synthetic-bucket.s3-website.cn-north-1.amazonaws.com.cn.",
            ),
            (
                "xs3-website-y.evil.invalid.",
                "xs3-website.evil.invalid.",
                "bucket.s3-website-us-east-1.amazonaws.com.evil.invalid.",
            ),
        ),
        (
            "fastly",
            (
                "d.sni.global.fastly.net.",
                "dualstack.k.shared.global.fastlylb.net.",
            ),
            (
                "notfastly.net.",
                "notfastlylb.net.",
                "d.sni.global.fastly.net.evil.invalid.",
            ),
        ),
        (
            "splunk",
            ("ingest.us0.signalfx.com.", "DL.SIGNALFX.COM."),
            ("notsignalfx.com.", "ingest.us0.signalfx.com.evil.invalid."),
        ),
        (
            "gcp-app",
            ("synthetic-proj.uc.r.appspot.com.", "synthetic-svc-abc.a.run.app."),
            ("notappspot.com.", "notrun.app.", "synthetic.run.app.evil.invalid."),
        ),
    ],
)
async def test_wave6_hardened_cname_rules_match_valid_reject_lookalikes_and_handle_degraded(
    monkeypatch: pytest.MonkeyPatch,
    slug: str,
    valid_cnames: tuple[str, ...],
    lookalike_cnames: tuple[str, ...],
) -> None:
    for valid in valid_cnames:
        monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("www.alpha.invalid", "CNAME"): [valid]}))
        ctx = dns_base.DetectionCtx()
        await dns_infra.detect_cname_infra(ctx, "alpha.invalid")
        assert slug in ctx.slugs

    for bad in lookalike_cnames:
        monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("www.alpha.invalid", "CNAME"): [bad]}))
        bad_ctx = dns_base.DetectionCtx()
        await dns_infra.detect_cname_infra(bad_ctx, "alpha.invalid")
        assert slug not in bad_ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("www.alpha.invalid", "CNAME")}))
    degraded_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(degraded_ctx, "alpha.invalid")
    assert slug not in degraded_ctx.slugs
    assert "dns:cname" in degraded_ctx.degraded_sources
