"""Provenance, boundary, lookalike, wildcard, and degraded-source tests for Wave 5 catalog updates."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from recon_tool.fingerprints import DetectionRule, get_cname_target_rules, load_fingerprints
from recon_tool.formatter.classify_tables import (
    CATEGORY_BY_SLUG,
    CLOUD_SLUG_QUALIFIERS,
    CLOUD_VENDOR_BY_SLUG,
    SLUG_DISPLAY_OVERRIDES,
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


_WAVE5_PROVENANCE = (
    ("oracle-cloud", "ns", "oraclecloud.net", "https://docs.oracle.com/en/learn/reverse-dns-zones/index.html"),
    ("migadu", "mx", "aspmx1.migadu.com", "https://www.migadu.com/api/"),
    ("migadu", "mx", "aspmx2.migadu.com", "https://www.migadu.com/api/"),
    ("migadu", "spf", "spf.migadu.com", "https://www.migadu.com/api/"),
    (
        "twilio",
        "subdomain_txt",
        "_twilio:^twilio-domain-verification=[0-9a-f]{32}$",
        "https://www.twilio.com/docs/iam/organizations/domains",
    ),
    (
        "ns1",
        "ns",
        "nsone.net",
        "https://www.ibm.com/docs/en/ns1-connect?topic=nameservers-nameserver-assignments",
    ),
    ("vultr-dns", "ns", "ns1.vultr.com", "https://docs.vultr.com/products/network/dns/provisioning"),
    ("vultr-dns", "ns", "ns2.vultr.com", "https://docs.vultr.com/products/network/dns/provisioning"),
    ("bunny-dns", "ns", "kiki.bunny.net", "https://bunny.net/docs/dns/nameservers"),
    ("bunny-dns", "ns", "coco.bunny.net", "https://bunny.net/docs/dns/nameservers"),
    (
        "beyond-identity",
        "cname",
        "authenticator.beyondidentity.com",
        "https://docs.beyondidentity.com/docs/resources/proxy-end-user",
    ),
    (
        "vgs",
        "cname_target",
        "verygoodproxy.com",
        "https://docs.verygoodsecurity.com/vault/http-proxy/inbound-connection/custom-hostnames",
    ),
    (
        "mailgun",
        "cname_target",
        "mailgun.org",
        "https://help.mailgun.com/hc/en-us/articles/360011566033-HTTPS-Tracking-Links",
    ),
    (
        "mailchimp",
        "cname_target",
        "mandrillapp.com",
        "https://mailchimp.com/developer/transactional/docs/authentication-delivery/",
    ),
    (
        "betteruptime",
        "cname_target",
        "statuspage.betteruptime.com",
        "https://betterstack.com/docs/uptime/api/create-a-new-status-page/",
    ),
    ("queue-it", "cname_target", "queue-it.net", "https://queue-it.com/cookie-statement-user/"),
    ("wpengine", "cname_target", "wpenginepowered.com", "https://wpengine.com/support/advanced-network/"),
    ("bunnycdn", "cname_target", "b-cdn.net", "https://bunny.net/docs/cdn/custom-hostname"),
    ("readme", "cname_target", "readmessl.com", "https://docs.readme.com/main/docs/setting-up-custom-domain"),
    (
        "fastly",
        "cname_target",
        "fastly.net",
        "https://www.fastly.com/documentation/guides/getting-started/domains/securing-domains/tls-quick-start/",
    ),
    (
        "aws-global-accelerator",
        "cname_target",
        "awsglobalaccelerator.com",
        "https://docs.aws.amazon.com/global-accelerator/latest/api/API_Accelerator.html",
    ),
    (
        "framer",
        "cname_target",
        "sites.framer.app",
        "https://www.framer.com/help/articles/how-to-connect-a-custom-domain/",
    ),
    ("firebase-hosting", "cname_target", "firebaseapp.com", "https://firebase.google.com/docs/hosting"),
    ("firebase-hosting", "cname_target", "web.app", "https://firebase.google.com/docs/hosting"),
    (
        "aws-amplify",
        "cname_target",
        "amplifyapp.com",
        "https://docs.aws.amazon.com/amplify/hosting/userguide/getting-started-next.html",
    ),
    ("netskope", "cname_target", "goskope.com", "https://docs.netskope.com/en"),
    (
        "adobe-analytics",
        "cname_target",
        "omtrdc.net",
        "https://experienceleague.adobe.com/en/docs/target/using/integrate/a4t/analytics-tracking-server",
    ),
    (
        "helpscout",
        "cname_target",
        "helpscoutdocs.com",
        "https://docs.helpscout.com/article/42-use-your-own-custom-domain-with-docs",
    ),
    (
        "readthedocs",
        "cname_target",
        "readthedocs.io",
        "https://docs.readthedocs.com/platform/stable/guides/custom-domains.html",
    ),
    (
        "readthedocs",
        "cname_target",
        "domains.readthedocs.com",
        "https://docs.readthedocs.com/platform/stable/guides/custom-domains.html",
    ),
)


@pytest.mark.parametrize(("slug", "rule_type", "pattern", "reference"), _WAVE5_PROVENANCE)
def test_wave5_rules_carry_verified_dates_canonical_references_and_hedged_wording(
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
    assert "suggests the org" not in lower


def test_wave5_new_slugs_registered_in_classify_tables() -> None:
    assert CATEGORY_BY_SLUG["migadu"] == "Email"
    assert CATEGORY_BY_SLUG["vultr-dns"] == "Cloud"
    assert CATEGORY_BY_SLUG["bunny-dns"] == "Cloud"
    assert CLOUD_SLUG_QUALIFIERS["vultr-dns"] == "DNS"
    assert CLOUD_SLUG_QUALIFIERS["bunny-dns"] == "DNS"
    assert SLUG_DISPLAY_OVERRIDES["vultr-dns"] == "Vultr"
    assert SLUG_DISPLAY_OVERRIDES["bunny-dns"] == "Bunny"
    assert CLOUD_VENDOR_BY_SLUG["vultr-dns"] == "Vultr"
    assert CLOUD_VENDOR_BY_SLUG["bunny-dns"] == "BunnyCDN"


_WAVE5_CNAME_TARGETS = (
    ("vgs", "application", "verygoodproxy.com", "synthetic.live.verygoodproxy.com", "notverygoodproxy.com"),
    ("mailgun", "application", "mailgun.org", "eu.mailgun.org", "notmailgun.org"),
    ("mailchimp", "application", "mandrillapp.com", "dkim1.mandrillapp.com", "notmandrillapp.com"),
    (
        "betteruptime",
        "application",
        "statuspage.betteruptime.com",
        "statuspage.betteruptime.com",
        "notstatuspage.betteruptime.com",
    ),
    ("queue-it", "application", "queue-it.net", "synthetic.queue-it.net", "notqueue-it.net"),
    ("wpengine", "application", "wpenginepowered.com", "wp.wpenginepowered.com", "notwpenginepowered.com"),
    ("bunnycdn", "infrastructure", "b-cdn.net", "synthetic-zone.b-cdn.net", "notb-cdn.net"),
    ("readme", "application", "readmessl.com", "docs-synthetic.readmessl.com", "notreadmessl.com"),
    ("fastly", "infrastructure", "fastly.net", "dualstack.m.sni.global.fastly.net", "notfastly.net"),
    (
        "aws-global-accelerator",
        "infrastructure",
        "awsglobalaccelerator.com",
        "a1234567890abcdef.awsglobalaccelerator.com",
        "notawsglobalaccelerator.com",
    ),
    ("framer", "application", "sites.framer.app", "sites.framer.app", "notsites.framer.app"),
    ("firebase-hosting", "infrastructure", "firebaseapp.com", "synthetic-proj.firebaseapp.com", "notfirebaseapp.com"),
    ("firebase-hosting", "infrastructure", "web.app", "synthetic-proj.web.app", "notweb.app"),
    ("aws-amplify", "infrastructure", "amplifyapp.com", "main.d123456789.amplifyapp.com", "notamplifyapp.com"),
    ("netskope", "infrastructure", "goskope.com", "ebproxy-synthetic.goskope.com", "notgoskope.com"),
    ("adobe-analytics", "application", "omtrdc.net", "synthetic.sc.omtrdc.net", "notomtrdc.net"),
    ("helpscout", "application", "helpscoutdocs.com", "synthetic-kb.helpscoutdocs.com", "nothelpscoutdocs.com"),
    ("readthedocs", "application", "readthedocs.io", "readthedocs.io", "notreadthedocs.io"),
    (
        "readthedocs",
        "application",
        "domains.readthedocs.com",
        "abc123.domains.readthedocs.com",
        "notdomains.readthedocs.com",
    ),
)


@pytest.mark.parametrize(
    ("slug", "expected_tier", "pattern", "valid_target", "lookalike"),
    _WAVE5_CNAME_TARGETS,
)
def test_wave5_cname_target_case_folding_and_lookalike_rejection(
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


def test_wave5_cname_chain_separates_application_and_infrastructure_tiers() -> None:
    rules = get_cname_target_rules()
    app, infra = classify_chain(
        ["abc123.domains.readthedocs.com", "dualstack.m.sni.global.fastly.net"],
        rules,
    )
    assert app is not None
    assert app.slug == "readthedocs"
    assert infra is not None
    assert infra.slug == "fastly"


@pytest.mark.asyncio
async def test_wave5_migadu_mx_and_spf_matching_lookalike_and_degraded(monkeypatch: pytest.MonkeyPatch) -> None:
    for mx_record in ("10 aspmx1.migadu.com.", "20 ASPMX2.MIGADU.COM."):
        monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "MX"): [mx_record]}))
        ctx = dns_base.DetectionCtx()
        await dns_email.detect_mx(ctx, "alpha.invalid")
        assert "migadu" in ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "MX"): ["10 notaspmx1.migadu.com."]}))
    bad_mx = dns_base.DetectionCtx()
    await dns_email.detect_mx(bad_mx, "alpha.invalid")
    assert "migadu" not in bad_mx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("alpha.invalid", "MX")}))
    degraded_mx = dns_base.DetectionCtx()
    await dns_email.detect_mx(degraded_mx, "alpha.invalid")
    assert "migadu" not in degraded_mx.slugs
    assert "dns:mx" in degraded_mx.degraded_sources

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("alpha.invalid", "TXT"): ["v=spf1 include:spf.migadu.com -all"]}),
    )
    spf_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(spf_ctx, "alpha.invalid")
    assert "migadu" in spf_ctx.slugs

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("alpha.invalid", "TXT"): ["v=spf1 include:notspf.migadu.com -all"]}),
    )
    bad_spf = dns_base.DetectionCtx()
    await dns_email.detect_txt(bad_spf, "alpha.invalid")
    assert "migadu" not in bad_spf.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("alpha.invalid", "TXT")}))
    degraded_spf = dns_base.DetectionCtx()
    await dns_email.detect_txt(degraded_spf, "alpha.invalid")
    assert "migadu" not in degraded_spf.slugs
    assert "dns:apex_txt" in degraded_spf.degraded_sources


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("slug", "valid_ns", "lookalike_ns"),
    [
        ("vultr-dns", "NS1.VULTR.COM.", "ns1.notvultr.com."),
        ("vultr-dns", "ns2.vultr.com.", "ns2.vultr.com.evil.test."),
        ("bunny-dns", "kiki.bunny.net.", "notkiki.bunny.net."),
        ("bunny-dns", "COCO.BUNNY.NET.", "coco.bunny.net.evil.test."),
        ("oracle-cloud", "ns1.p201.dns.oraclecloud.net.", "ns1.notoraclecloud.net."),
        ("ns1", "dns1.p01.nsone.net.", "dns1.notnsone.net."),
    ],
)
async def test_wave5_ns_matching_lookalike_and_degraded(
    monkeypatch: pytest.MonkeyPatch,
    slug: str,
    valid_ns: str,
    lookalike_ns: str,
) -> None:
    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "NS"): [valid_ns]}))
    ctx = dns_base.DetectionCtx()
    await dns_infra.detect_ns(ctx, "alpha.invalid")
    assert slug in ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "NS"): [lookalike_ns]}))
    bad_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_ns(bad_ctx, "alpha.invalid")
    assert slug not in bad_ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("alpha.invalid", "NS")}))
    degraded_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_ns(degraded_ctx, "alpha.invalid")
    assert slug not in degraded_ctx.slugs
    assert "dns:ns" in degraded_ctx.degraded_sources


@pytest.mark.asyncio
async def test_wave5_beyond_identity_cname_match_lookalike_and_degraded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("www.alpha.invalid", "CNAME"): ["tenant.authenticator.beyondidentity.com."]}),
    )
    ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(ctx, "alpha.invalid")
    assert "beyond-identity" in ctx.slugs

    for bad_cname in (
        "authenticator.beyondidentity.com.evil.test.",
        "notauthenticator.beyondidentity.com.",
    ):
        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({("www.alpha.invalid", "CNAME"): [bad_cname]}),
        )
        bad_ctx = dns_base.DetectionCtx()
        await dns_infra.detect_cname_infra(bad_ctx, "alpha.invalid")
        assert "beyond-identity" not in bad_ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("www.alpha.invalid", "CNAME")}))
    degraded_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(degraded_ctx, "alpha.invalid")
    assert "beyond-identity" not in degraded_ctx.slugs
    assert "dns:cname" in degraded_ctx.degraded_sources


@pytest.mark.asyncio
async def test_wave5_twilio_subdomain_txt_hex_bounds_wildcard_and_degraded(monkeypatch: pytest.MonkeyPatch) -> None:
    sample_txt = "twilio-domain-verification=0123456789abcdef0123456789abcdef"
    for value in (sample_txt, sample_txt.upper()):
        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({("_twilio.alpha.invalid", "TXT"): [value]}),
        )
        ctx = dns_base.DetectionCtx()
        await dns_infra.detect_subdomain_txt(ctx, "alpha.invalid")
        assert "twilio" in ctx.slugs

    for bad_value in (
        "twilio-domain-verification=0123456789abcdef0123456789abcde",
        "twilio-domain-verification=0123456789abcdef0123456789abcdef0",
        "twilio-domain-verification=0123456789abcdef0123456789abcdeg",
        "prefix-twilio-domain-verification=0123456789abcdef0123456789abcdef",
    ):
        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({("_twilio.alpha.invalid", "TXT"): [bad_value]}),
        )
        bad_ctx = dns_base.DetectionCtx()
        await dns_infra.detect_subdomain_txt(bad_ctx, "alpha.invalid")
        assert "twilio" not in bad_ctx.slugs

    # Identical TXT echoed across unrelated probe labels is wildcard noise and must be suppressed.
    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver(
            {
                ("_twilio.alpha.invalid", "TXT"): [sample_txt],
                ("_slack-challenge.alpha.invalid", "TXT"): [sample_txt],
            }
        ),
    )
    wildcard_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_subdomain_txt(wildcard_ctx, "alpha.invalid")
    assert "twilio" not in wildcard_ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("_twilio.alpha.invalid", "TXT")}))
    degraded_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_subdomain_txt(degraded_ctx, "alpha.invalid")
    assert "twilio" not in degraded_ctx.slugs
    assert "dns:subdomain_txt" in degraded_ctx.degraded_sources
