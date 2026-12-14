"""Evidence, lookalike, sparse-source, and classifier tests for Wave 2 catalog updates."""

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
from recon_tool.formatter.classify_tables import (
    CATEGORY_BY_SLUG,
    CLOUD_SLUG_QUALIFIERS,
    CLOUD_VENDOR_BY_SLUG,
    SLUG_DISPLAY_OVERRIDES,
)
from recon_tool.sources import dns_base, dns_email, dns_infra
from recon_tool.sources.dns_tables import classify_chain

_TUNNEL_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.cfargotunnel\.com\.?$"
_ATPROTO_PATTERN = r"_atproto:^did=did:[a-z]+:[a-zA-Z0-9._:%-]+$"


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
        if (name, record_type) in failed:
            if degraded_sources is not None and degraded_name:
                degraded_sources.add(degraded_name)
            return []
        return records.get((name, record_type), [])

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


@pytest.mark.parametrize(
    ("slug", "rule_type", "pattern", "reference", "hedged_fragment"),
    [
        (
            "vercel",
            "ns",
            "ns1.vercel-dns.com",
            "https://vercel.com/docs/domains/working-with-domains/add-a-domain",
            "does not establish active deployments",
        ),
        (
            "vercel",
            "ns",
            "ns2.vercel-dns.com",
            "https://vercel.com/docs/domains/working-with-domains/add-a-domain",
            "does not establish active deployments",
        ),
        (
            "cloudflare-tunnel",
            "cname",
            _TUNNEL_PATTERN,
            "https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/dns/",
            "does not establish an active cloudflared connector",
        ),
        (
            "cloudflare-tunnel",
            "cname_target",
            _TUNNEL_PATTERN,
            "https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/dns/",
            "does not establish an active connector",
        ),
        (
            "hetzner-dns",
            "ns",
            "hydrogen.ns.hetzner.com",
            "https://docs.hetzner.com/networking/dns/overview/",
            "does not establish compute hosting",
        ),
        (
            "hetzner-dns",
            "ns",
            "oxygen.ns.hetzner.com",
            "https://docs.hetzner.com/networking/dns/overview/",
            "does not establish compute hosting",
        ),
        (
            "hetzner-dns",
            "ns",
            "helium.ns.hetzner.de",
            "https://docs.hetzner.com/networking/dns/overview/",
            "does not establish compute hosting",
        ),
        (
            "hetzner-dns",
            "ns",
            "ns1.first-ns.de",
            "https://docs.hetzner.com/networking/dns/overview/",
            "does not establish compute hosting",
        ),
        (
            "hetzner-dns",
            "ns",
            "robotns2.second-ns.de",
            "https://docs.hetzner.com/networking/dns/overview/",
            "does not establish compute hosting",
        ),
        (
            "hetzner-dns",
            "ns",
            "robotns3.second-ns.com",
            "https://docs.hetzner.com/networking/dns/overview/",
            "does not establish compute hosting",
        ),
        (
            "digitalocean-dns",
            "ns",
            "ns1.digitalocean.com",
            "https://docs.digitalocean.com/products/networking/dns/getting-started/dns-registrars/",
            "does not establish droplet hosting",
        ),
        (
            "digitalocean-dns",
            "ns",
            "ns2.digitalocean.com",
            "https://docs.digitalocean.com/products/networking/dns/getting-started/dns-registrars/",
            "does not establish droplet hosting",
        ),
        (
            "digitalocean-dns",
            "ns",
            "ns3.digitalocean.com",
            "https://docs.digitalocean.com/products/networking/dns/getting-started/dns-registrars/",
            "does not establish droplet hosting",
        ),
        (
            "atproto",
            "subdomain_txt",
            _ATPROTO_PATTERN,
            "https://atproto.com/specs/handle",
            "confirm bidirectional handle verification",
        ),
        (
            "protonmail",
            "spf",
            "_spf.protonmail.ch",
            "https://proton.me/support/anti-spoofing-custom-domain",
            "does not establish positive authorization",
        ),
        (
            "fastmail",
            "spf",
            "spf.messagingengine.com",
            "https://www.fastmail.help/hc/en-us/articles/360060591153-Manual-DNS-configuration",
            "does not establish positive authorization",
        ),
        (
            "postmark",
            "dmarc_rua",
            "inbound.postmarkapp.com",
            "https://dmarc.postmarkapp.com/",
            "does not establish active report delivery",
        ),
        (
            "github-pages",
            "cname_target",
            "github.io",
            "https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site",
            "does not establish active site serving",
        ),
        (
            "google-site",
            "txt",
            "^google-site-verification=",
            "https://knowledge.workspace.google.com/admin/domains/verify-your-domain-with-a-txt-record",
            "does not establish Google Workspace mail",
        ),
        (
            "linode-dns",
            "ns",
            "ns1.linode.com",
            "https://techdocs.akamai.com/cloud-computing/docs/ns-records",
            "does not establish compute hosting",
        ),
        (
            "linode-dns",
            "ns",
            "ns2.linode.com",
            "https://techdocs.akamai.com/cloud-computing/docs/ns-records",
            "does not establish compute hosting",
        ),
        (
            "linode-dns",
            "ns",
            "ns3.linode.com",
            "https://techdocs.akamai.com/cloud-computing/docs/ns-records",
            "does not establish compute hosting",
        ),
        (
            "linode-dns",
            "ns",
            "ns4.linode.com",
            "https://techdocs.akamai.com/cloud-computing/docs/ns-records",
            "does not establish compute hosting",
        ),
        (
            "linode-dns",
            "ns",
            "ns5.linode.com",
            "https://techdocs.akamai.com/cloud-computing/docs/ns-records",
            "does not establish compute hosting",
        ),
        (
            "icloud-mail",
            "spf",
            "icloud.com",
            "https://support.apple.com/en-us/102374",
            "does not establish positive authorization",
        ),
        (
            "render",
            "cname_target",
            "onrender.com",
            "https://render.com/docs/configure-other-dns",
            "does not establish active deployments",
        ),
        (
            "azure-static-web-apps",
            "cname",
            "azurestaticapps.net",
            "https://learn.microsoft.com/en-us/azure/static-web-apps/custom-domain",
            "does not establish active site serving",
        ),
        (
            "azure-static-web-apps",
            "cname_target",
            "azurestaticapps.net",
            "https://learn.microsoft.com/en-us/azure/static-web-apps/custom-domain",
            "does not establish active site serving",
        ),
        (
            "azure-cdn",
            "cname_target",
            "azurefd.net",
            "https://learn.microsoft.com/en-us/azure/frontdoor/standard-premium/how-to-add-custom-domain",
            "does not establish active traffic proxying",
        ),
        (
            "aaf",
            "cname_target",
            "aaf.edu.au",
            "https://support.aaf.edu.au/support/solutions/articles/19000133800-on-premise-idp-migration-to-rapid-idp",
            "not the namespace owner's complete identity stack",
        ),
        (
            "aws-acm",
            "caa",
            "awstrust.com",
            "https://docs.aws.amazon.com/acm/latest/userguide/setup.html",
            "does not establish that a certificate was issued",
        ),
        (
            "aws-acm",
            "caa",
            "amazonaws.com",
            "https://docs.aws.amazon.com/acm/latest/userguide/setup.html",
            "does not establish that a certificate was issued",
        ),
        (
            "cloudflare",
            "txt",
            "^cloudflare_dashboard_sso=",
            "https://developers.cloudflare.com/fundamentals/manage-members/dashboard-sso/",
            "does not prove the connector remains enabled",
        ),
    ],
)
def test_wave2_rules_carry_verified_first_party_provenance(
    slug: str,
    rule_type: str,
    pattern: str,
    reference: str,
    hedged_fragment: str,
) -> None:
    rule = _find_rule(slug, rule_type, pattern)
    assert rule.reference == reference
    assert rule.verified == "2026-12-14"
    assert hedged_fragment in rule.description


def test_postmark_broad_dmarc_rua_rule_retired() -> None:
    postmark_rua_patterns = [
        rule.pattern
        for fp in load_fingerprints()
        if fp.slug == "postmark"
        for rule in fp.detections
        if rule.type == "dmarc_rua"
    ]
    assert postmark_rua_patterns == ["inbound.postmarkapp.com"]


def test_new_slugs_registered_in_classify_tables() -> None:
    assert CATEGORY_BY_SLUG["cloudflare-tunnel"] == "Cloud"
    assert CATEGORY_BY_SLUG["digitalocean-dns"] == "Cloud"
    assert CATEGORY_BY_SLUG["hetzner-dns"] == "Cloud"
    assert CATEGORY_BY_SLUG["linode-dns"] == "Cloud"
    assert CATEGORY_BY_SLUG["atproto"] == "Identity"

    assert CLOUD_VENDOR_BY_SLUG["cloudflare-tunnel"] == "Cloudflare"
    assert CLOUD_VENDOR_BY_SLUG["digitalocean-dns"] == "DigitalOcean"
    assert CLOUD_VENDOR_BY_SLUG["hetzner-dns"] == "Hetzner"
    assert CLOUD_VENDOR_BY_SLUG["linode-dns"] == "Linode"

    assert CLOUD_SLUG_QUALIFIERS["digitalocean-dns"] == "DNS"
    assert CLOUD_SLUG_QUALIFIERS["hetzner-dns"] == "DNS"
    assert CLOUD_SLUG_QUALIFIERS["linode-dns"] == "DNS"
    assert SLUG_DISPLAY_OVERRIDES["digitalocean-dns"] == "DigitalOcean"
    assert SLUG_DISPLAY_OVERRIDES["hetzner-dns"] == "Hetzner"
    assert SLUG_DISPLAY_OVERRIDES["linode-dns"] == "Linode"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("a1b2c3d4-e5f6-7890-abcd-ef1234567890.cfargotunnel.com", True),
        ("A1B2C3D4-E5F6-7890-ABCD-EF1234567890.CFARGOTUNNEL.COM.", True),
        ("not-a-uuid.cfargotunnel.com", False),
        ("cfargotunnel.com", False),
        ("a1b2c3d4-e5f6-7890-abcd-ef1234567890.cfargotunnel.com.evil.invalid", False),
        ("a1b2c3d4-e5f6-7890-abcd-ef1234567890.evilcfargotunnel.com", False),
        ("prefix.a1b2c3d4-e5f6-7890-abcd-ef1234567890.cfargotunnel.com", False),
    ],
)
async def test_cloudflare_tunnel_cname_and_surface_target_boundaries(
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    expected: bool,
) -> None:
    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("www.alpha.invalid", "CNAME"): [target], ("alpha.invalid", "CNAME"): []}),
    )
    ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(ctx, "alpha.invalid")
    assert ("cloudflare-tunnel" in ctx.slugs) is expected

    rules = tuple(sorted(get_cname_target_rules(), key=lambda r: -len(r.pattern)))
    app, infra = classify_chain([target], rules)
    assert app is None
    if expected:
        assert infra is not None
        assert infra.slug == "cloudflare-tunnel"
    else:
        assert infra is None or infra.slug != "cloudflare-tunnel"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ns_host", "expected_slug"),
    [
        ("ns1.vercel-dns.com", "vercel"),
        ("NS2.VERCEL-DNS.COM.", "vercel"),
        ("ns3.vercel-dns.com", None),
        ("ns1.vercel-dns.com.evil.invalid", None),
        ("hydrogen.ns.hetzner.com", "hetzner-dns"),
        ("OXYGEN.NS.HETZNER.COM.", "hetzner-dns"),
        ("helium.ns.hetzner.de", "hetzner-dns"),
        ("ns1.first-ns.de", "hetzner-dns"),
        ("robotns2.second-ns.de", "hetzner-dns"),
        ("robotns3.second-ns.com", "hetzner-dns"),
        ("hydrogen.ns.hetzner.com.evil.invalid", None),
        ("ns1.hetzner.com", None),
        ("ns1.digitalocean.com", "digitalocean-dns"),
        ("NS2.DIGITALOCEAN.COM.", "digitalocean-dns"),
        ("ns3.digitalocean.com", "digitalocean-dns"),
        ("ns4.digitalocean.com", None),
        ("ns1.digitalocean.com.evil.invalid", None),
        ("ns1.linode.com", "linode-dns"),
        ("NS3.LINODE.COM.", "linode-dns"),
        ("ns5.linode.com", "linode-dns"),
        ("ns6.linode.com", None),
        ("ns1.linode.com.evil.invalid", None),
    ],
)
async def test_wave2_nameserver_rules_are_exact_and_label_bounded(
    monkeypatch: pytest.MonkeyPatch,
    ns_host: str,
    expected_slug: str | None,
) -> None:
    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "NS"): [ns_host]}))
    ctx = dns_base.DetectionCtx()
    await dns_infra.detect_ns(ctx, "alpha.invalid")
    if expected_slug is None:
        assert not ({"vercel", "hetzner-dns", "digitalocean-dns", "linode-dns"} & ctx.slugs)
    else:
        assert expected_slug in ctx.slugs


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("records", "expected"),
    [
        ({("_atproto.alpha.invalid", "TXT"): ["did=did:plc:ewvi7nxzyoun6zhxrhs64oiz"]}, True),
        ({("_atproto.alpha.invalid", "TXT"): ["did=did:web:alpha.invalid"]}, True),
        ({("alpha.invalid", "TXT"): ["did=did:plc:ewvi7nxzyoun6zhxrhs64oiz"]}, False),
        ({("not_atproto.alpha.invalid", "TXT"): ["did=did:plc:ewvi7nxzyoun6zhxrhs64oiz"]}, False),
        ({("_atproto.alpha.invalid", "TXT"): ["did="]}, False),
        ({("_atproto.alpha.invalid", "TXT"): ["did=not-a-did"]}, False),
        ({("_atproto.alpha.invalid", "TXT"): ["did=did:plc:"]}, False),
        ({("_atproto.alpha.invalid", "TXT"): ["did=did:123:abc"]}, False),
        ({("_atproto.alpha.invalid", "TXT"): ["did=did:plc:abc trailing"]}, False),
        (
            {
                ("_atproto.alpha.invalid", "TXT"): ["did=did:plc:wildcardecho123"],
                ("_vercel.alpha.invalid", "TXT"): ["did=did:plc:wildcardecho123"],
            },
            False,
        ),
    ],
)
async def test_atproto_subdomain_txt_boundaries_and_wildcard_guard(
    monkeypatch: pytest.MonkeyPatch,
    records: dict[tuple[str, str], list[str]],
    expected: bool,
) -> None:
    monkeypatch.setattr(dns_base, "safe_resolve", _resolver(records))
    ctx = dns_base.DetectionCtx()
    await dns_infra.detect_subdomain_txt(ctx, "alpha.invalid")
    assert ("atproto" in ctx.slugs) is expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("txt_value", "expected_slug"),
    [
        ("v=spf1 include:_spf.protonmail.ch ~all", "protonmail"),
        ("v=spf1 include:_SPF.PROTONMAIL.CH -all", "protonmail"),
        ("v=spf1 include:_spf.protonmail.ch.evil.invalid ~all", None),
        ("note mentioning _spf.protonmail.ch without spf syntax", None),
        ("v=spf1 include:spf.messagingengine.com ~all", "fastmail"),
        ("v=spf1 include:SPF.MESSAGINGENGINE.COM -all", "fastmail"),
        ("v=spf1 include:spf.messagingengine.com.evil.invalid ~all", None),
        ("note mentioning spf.messagingengine.com without spf syntax", None),
        ("v=spf1 include:icloud.com ~all", "icloud-mail"),
        ("v=spf1 include:ICLOUD.COM -all", "icloud-mail"),
        ("v=spf1 include:icloud.com.evil.invalid ~all", None),
        ("note mentioning icloud.com without spf syntax", None),
    ],
)
async def test_protonmail_and_fastmail_spf_rules_are_label_bounded(
    monkeypatch: pytest.MonkeyPatch,
    txt_value: str,
    expected_slug: str | None,
) -> None:
    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "TXT"): [txt_value]}))
    ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(ctx, "alpha.invalid")
    if expected_slug is None:
        assert not ({"protonmail", "fastmail", "icloud-mail"} & ctx.slugs)
    else:
        assert expected_slug in ctx.slugs


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("dmarc_value", "expected"),
    [
        ("v=DMARC1; p=none; rua=mailto:re+synth@dmarc.inbound.postmarkapp.com", True),
        ("v=DMARC1; p=reject; rua=mailto:re+synth@INBOUND.POSTMARKAPP.COM", True),
        ("v=DMARC1; p=none; rua=mailto:dmarc@postmarkapp.com", False),
        ("v=DMARC1; p=none; rua=mailto:re+synth@inbound.postmarkapp.com.evil.invalid", False),
    ],
)
async def test_postmark_narrowed_dmarc_rua_boundaries(
    monkeypatch: pytest.MonkeyPatch,
    dmarc_value: str,
    expected: bool,
) -> None:
    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("_dmarc.alpha.invalid", "TXT"): [dmarc_value]}))
    ctx = dns_base.DetectionCtx()
    await dns_email.detect_email_security(ctx, "alpha.invalid")
    assert ("postmark" in ctx.slugs) is expected


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("synthetic-org.github.io", True),
        ("SYNTHETIC-ORG.GITHUB.IO.", True),
        ("synthetic-org.github.io.evil.invalid", False),
        ("evilgithub.io", False),
    ],
)
def test_github_pages_cname_target_boundaries(target: str, expected: bool) -> None:
    rules = tuple(sorted(get_cname_target_rules(), key=lambda r: -len(r.pattern)))
    app, infra = classify_chain([target], rules)
    assert infra is None
    if expected:
        assert app is not None
        assert app.slug == "github-pages"
    else:
        assert app is None or app.slug != "github-pages"


@pytest.mark.parametrize(
    ("txt_value", "expected"),
    [
        ("google-site-verification=synthetic-token-001", True),
        ("GOOGLE-SITE-VERIFICATION=synthetic-token-001", True),
        ("prefix google-site-verification=synthetic-token-001", False),
    ],
)
def test_google_site_txt_prefix_anchored(txt_value: str, expected: bool) -> None:
    matched_slugs = {det.slug for det in match_txt_all(txt_value, get_txt_patterns())}
    assert ("google-site" in matched_slugs) is expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("orange-pond-0a04b7203.2.azurestaticapps.net", True),
        ("SYNTHETIC-APP.AZURESTATICAPPS.NET.", True),
        ("orange-pond.azurestaticapps.net.evil.invalid", False),
        ("evilazurestaticapps.net", False),
    ],
)
async def test_azure_static_web_apps_cname_and_surface_boundaries(
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    expected: bool,
) -> None:
    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("www.alpha.invalid", "CNAME"): [target], ("alpha.invalid", "CNAME"): []}),
    )
    ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(ctx, "alpha.invalid")
    assert ("azure-static-web-apps" in ctx.slugs) is expected

    rules = tuple(sorted(get_cname_target_rules(), key=lambda r: -len(r.pattern)))
    app, infra = classify_chain([target], rules)
    assert app is None
    if expected:
        assert infra is not None
        assert infra.slug == "azure-static-web-apps"
    else:
        assert infra is None or infra.slug != "azure-static-web-apps"


@pytest.mark.parametrize(
    ("target", "expected_slug", "expected_tier"),
    [
        ("synthetic-svc.onrender.com", "render", "application"),
        ("SYNTHETIC-SVC.ONRENDER.COM.", "render", "application"),
        ("synthetic-svc.onrender.com.evil.invalid", None, None),
        ("synth-edge.z01.azurefd.net", "azure-cdn", "infrastructure"),
        ("synth-edge.z01.azurefd.net.evil.invalid", None, None),
    ],
)
def test_render_and_azure_front_door_surface_boundaries(
    target: str,
    expected_slug: str | None,
    expected_tier: str | None,
) -> None:
    rules = tuple(sorted(get_cname_target_rules(), key=lambda r: -len(r.pattern)))
    app, infra = classify_chain([target], rules)
    if expected_slug is None:
        assert app is None
        assert infra is None
    elif expected_tier == "application":
        assert app is not None
        assert app.slug == expected_slug
        assert infra is None
    else:
        assert app is None
        assert infra is not None
        assert infra.slug == expected_slug


@pytest.mark.asyncio
async def test_wave2_empty_and_degraded_sources_give_no_vendor_credit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver(
            {},
            fail_for={
                ("alpha.invalid", "NS"),
                ("alpha.invalid", "TXT"),
                ("_dmarc.alpha.invalid", "TXT"),
                ("_atproto.alpha.invalid", "TXT"),
                ("www.alpha.invalid", "CNAME"),
            },
        ),
    )
    ctx = dns_base.DetectionCtx()
    await dns_infra.detect_ns(ctx, "alpha.invalid")
    await dns_infra.detect_cname_infra(ctx, "alpha.invalid")
    await dns_infra.detect_subdomain_txt(ctx, "alpha.invalid")
    await dns_email.detect_txt(ctx, "alpha.invalid")
    await dns_email.detect_email_security(ctx, "alpha.invalid")

    wave2_slugs = {
        "vercel",
        "cloudflare-tunnel",
        "hetzner-dns",
        "digitalocean-dns",
        "linode-dns",
        "atproto",
        "protonmail",
        "fastmail",
        "icloud-mail",
        "postmark",
        "github-pages",
        "google-site",
        "render",
        "azure-static-web-apps",
        "azure-cdn",
    }
    assert not (wave2_slugs & ctx.slugs)
    assert "dns:ns" in ctx.degraded_sources
    assert "dns:subdomain_txt" in ctx.degraded_sources
