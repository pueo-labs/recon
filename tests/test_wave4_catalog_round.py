"""Provenance, boundary, lookalike, and degraded-source tests for Wave 4 catalog updates."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from recon_tool.fingerprints import (
    DetectionRule,
    get_cname_target_rules,
    get_txt_patterns,
    load_fingerprints,
    match_txt_all,
)
from recon_tool.sources import dns_base, dns_email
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


_WAVE4_PROVENANCE = (
    ("autospf", "spf", "autospf.com", "https://autospf.com/"),
    ("wpengine", "txt", "^wpe-verification=", "https://wpengine.com/support/add-domain-in-user-portal/"),
    (
        "virtru",
        "txt",
        "^virtru-site-verify=",
        "https://support.virtru.com/hc/en-us/articles/360011815534-Prerequisites-to-Virtru-Email-Gateway-Setup",
    ),
    (
        "classy",
        "cname_target",
        "vanity.classy.org",
        "https://prosupport.gofundme.com/hc/en-us/articles/37288768004891-Set-up-domain-masking-and-favicon",
    ),
    (
        "cdn77",
        "cname_target",
        "rsc.cdn77.org",
        "https://client.cdn77.com/support/knowledgebase/introduction-to-cdn/getting-started",
    ),
    (
        "ngrok",
        "cname_target",
        "ngrok-cname.com",
        "https://ngrok.com/docs/gateway/domains/custom-domains",
    ),
    (
        "ngrok",
        "cname_target",
        "ngrok.io",
        "https://ngrok.com/docs/gateway/domains/custom-domains",
    ),
    (
        "transcend",
        "cname_target",
        "transcend-cdn.com",
        "https://docs.transcend.io/docs/consent-management/configuration/custom-domain-alias",
    ),
    (
        "transcend",
        "cname_target",
        "sync-transcend-cdn.com",
        "https://docs.transcend.io/docs/consent-management/configuration/custom-domain-alias",
    ),
    ("wix", "cname_target", "wixsite.com", "https://support.wix.com/en/article/about-domains"),
    (
        "uptimecom",
        "cname_target",
        "cname.uptime.com",
        "https://support.uptime.com/hc/en-us/articles/360016256820-Setup-Instructions-for-your-Uptime-com-Status-Page",
    ),
    (
        "squarespace",
        "cname_target",
        "ext-sq.squarespace.com",
        "https://support.squarespace.com/hc/en-us/articles/205812058-Creating-a-subdomain-for-your-Squarespace-site",
    ),
    (
        "entra-app-proxy",
        "cname_target",
        "msappproxy.net",
        "https://learn.microsoft.com/en-us/entra/identity/app-proxy/how-to-configure-custom-domain",
    ),
    ("workato", "cname_target", "apim.workato.com", "https://docs.workato.com/en/api-mgmt/custom-domain"),
    ("workato", "cname_target", "apim-custom.workato.com", "https://docs.workato.com/en/api-mgmt/custom-domain"),
    (
        "ultradns",
        "cname_target",
        "crs.ultradns.net",
        "https://dns.ultraproducts.support/hc/en-us/articles/4409648155547-Why-do-I-have-records-that-point-to-crs-ultradns-net-204-74-99-100-or-204-74-99-200",
    ),
    ("mintlify", "cname_target", "mintlify.builders", "https://www.mintlify.com/docs/customize/custom-domain"),
    (
        "gcp-cloud-functions",
        "cname_target",
        "cloudfunctions.net",
        "https://docs.cloud.google.com/run/docs/function-triggers",
    ),
    ("firebase-realtime", "cname_target", "firebaseio.com", "https://firebase.google.com/docs/database/web/start"),
    (
        "aws-cognito",
        "cname_target",
        "amazoncognito.com",
        "https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-add-custom-domain.html",
    ),
    (
        "azure-api-management",
        "cname_target",
        "azure-api.net",
        "https://learn.microsoft.com/en-us/azure/api-management/configure-custom-domain",
    ),
    (
        "ibm-cloud",
        "cname_target",
        "appdomain.cloud",
        "https://cloud.ibm.com/docs/codeengine?topic=codeengine-domain-mappings",
    ),
    ("replit", "cname_target", "replit.app", "https://docs.replit.com/features/publishing/custom-domains"),
    (
        "adobe-analytics-legacy",
        "cname_target",
        "2o7.net",
        "https://experienceleague.adobe.com/en/docs/analytics/implementation/vars/config-vars/trackingserversecure",
    ),
    (
        "adobe-experience-cloud",
        "cname_target",
        "adobedc.net",
        "https://experienceleague.adobe.com/en/docs/experience-platform/collection/js/js-overview",
    ),
    (
        "substack",
        "cname_target",
        "substack-custom-domains.com",
        "https://support.substack.com/hc/en-us/articles/360051222571-How-do-I-set-up-my-custom-domain-on-Substack",
    ),
    ("tally", "cname_target", "cname.tally.so", "https://tally.so/help/custom-domains"),
    (
        "infobip",
        "cname_target",
        "email-messaging.com",
        "https://www.infobip.com/docs/email/get-started-with-email/set-up-your-domain",
    ),
)


@pytest.mark.parametrize(("slug", "rule_type", "pattern", "reference"), _WAVE4_PROVENANCE)
def test_wave4_rules_carry_verified_dates_canonical_references_and_hedged_wording(
    slug: str,
    rule_type: str,
    pattern: str,
    reference: str,
) -> None:
    rule = _find_rule(slug, rule_type, pattern)
    assert rule.verified == "2026-12-14"
    assert rule.reference == reference
    lower = rule.description.lower()
    assert "does not establish" in lower
    assert "indicates the org" not in lower
    assert "indicates the domain" not in lower
    assert "suggests the org" not in lower


_WAVE4_CNAME_TARGETS = (
    ("classy", "application", "vanity.classy.org", "vanity.classy.org", "notvanity.classy.org"),
    ("cdn77", "infrastructure", "rsc.cdn77.org", "1234567890.rsc.cdn77.org", "1234567890.notrsc.cdn77.org"),
    ("ngrok", "infrastructure", "ngrok-cname.com", "synthetic.edge.ngrok-cname.com", "notngrok-cname.com"),
    ("ngrok", "infrastructure", "ngrok.io", "5.tcp.ngrok.io", "notngrok.io"),
    ("transcend", "application", "transcend-cdn.com", "synthetic.transcend-cdn.com", "nottranscend-cdn.com"),
    ("transcend", "application", "sync-transcend-cdn.com", "www.sync-transcend-cdn.com", "notsync-transcend-cdn.com"),
    ("wix", "application", "wixsite.com", "synthetic.wixsite.com", "notwixsite.com"),
    ("uptimecom", "application", "cname.uptime.com", "cname.uptime.com", "notcname.uptime.com"),
    ("squarespace", "application", "ext-sq.squarespace.com", "ext-sq.squarespace.com", "notext-sq.squarespace.com"),
    ("entra-app-proxy", "application", "msappproxy.net", "synthetic.msappproxy.net", "notmsappproxy.net"),
    ("workato", "application", "apim.workato.com", "apim.workato.com", "notapim.workato.com"),
    (
        "workato",
        "application",
        "apim-custom.workato.com",
        "synthetic.apim-custom.workato.com",
        "notapim-custom.workato.com",
    ),
    ("ultradns", "infrastructure", "crs.ultradns.net", "crs.ultradns.net", "notcrs.ultradns.net"),
    ("mintlify", "application", "mintlify.builders", "cname.mintlify.builders", "notmintlify.builders"),
    (
        "gcp-cloud-functions",
        "infrastructure",
        "cloudfunctions.net",
        "us-central1-synthetic.cloudfunctions.net",
        "notcloudfunctions.net",
    ),
    ("firebase-realtime", "infrastructure", "firebaseio.com", "synthetic-db.firebaseio.com", "notfirebaseio.com"),
    (
        "aws-cognito",
        "infrastructure",
        "amazoncognito.com",
        "synthetic.auth.us-east-1.amazoncognito.com",
        "notamazoncognito.com",
    ),
    ("azure-api-management", "infrastructure", "azure-api.net", "synthetic-gw.azure-api.net", "notazure-api.net"),
    (
        "ibm-cloud",
        "infrastructure",
        "appdomain.cloud",
        "custom.synthetic.us-south.codeengine.appdomain.cloud",
        "notappdomain.cloud",
    ),
    ("replit", "infrastructure", "replit.app", "synthetic-app.replit.app", "notreplit.app"),
    ("adobe-analytics-legacy", "application", "2o7.net", "synthetic.122.2o7.net", "not2o7.net"),
    ("adobe-experience-cloud", "application", "adobedc.net", "synthetic.adobedc.net", "notadobedc.net"),
    (
        "substack",
        "application",
        "substack-custom-domains.com",
        "target.substack-custom-domains.com",
        "notsubstack-custom-domains.com",
    ),
    ("tally", "application", "cname.tally.so", "cname.tally.so", "notcname.tally.so"),
    ("infobip", "application", "email-messaging.com", "emailtracking.email-messaging.com", "notemail-messaging.com"),
)


@pytest.mark.parametrize(
    ("slug", "expected_tier", "pattern", "valid_target", "lookalike"),
    _WAVE4_CNAME_TARGETS,
)
def test_wave4_cname_target_case_folding_and_lookalike_rejection(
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


@pytest.mark.parametrize(
    ("slug", "valid_txt", "lookalike_txt"),
    [
        ("wpengine", "wpe-verification=syntheticenv01", "prefix-wpe-verification=syntheticenv01"),
        ("virtru", "virtru-site-verify=synthetic-token-123", "notvirtru-site-verify=synthetic-token-123"),
    ],
)
def test_wave4_txt_prefixes_match_and_reject_lookalikes(
    slug: str,
    valid_txt: str,
    lookalike_txt: str,
) -> None:
    patterns = get_txt_patterns()
    matched = [d.slug for d in match_txt_all(valid_txt, patterns)]
    assert slug in matched
    assert slug in [d.slug for d in match_txt_all(valid_txt.upper(), patterns)]
    assert slug not in [d.slug for d in match_txt_all(lookalike_txt, patterns)]


@pytest.mark.asyncio
async def test_wave4_autospf_spf_match_lookalike_and_degraded_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("alpha.invalid", "TXT"): ["v=spf1 include:_spf.autospf.com ~all"]}),
    )
    ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(ctx, "alpha.invalid")
    assert "autospf" in ctx.slugs

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("alpha.invalid", "TXT"): ["v=spf1 include:notautospf.com ~all"]}),
    )
    lookalike_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(lookalike_ctx, "alpha.invalid")
    assert "autospf" not in lookalike_ctx.slugs

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({}, fail_for={("alpha.invalid", "TXT")}),
    )
    failed_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(failed_ctx, "alpha.invalid")
    assert "autospf" not in failed_ctx.slugs
    assert "dns:apex_txt" in failed_ctx.degraded_sources
