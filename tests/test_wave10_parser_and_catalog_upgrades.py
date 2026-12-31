"""Regression and verification tests for Wave 10 parser fixes and 2025-2026 catalog upgrades."""

from __future__ import annotations

import base64
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import pytest

from recon_tool.constants import SVC_MTA_STS
from recon_tool.email_security import observed_email_control_services
from recon_tool.fingerprints import (
    get_cname_target_rules,
    get_spf_patterns,
    get_txt_patterns,
    load_fingerprints,
    match_txt,
)
from recon_tool.formatter.classify import canonical_cloud_vendor
from recon_tool.formatter.classify_tables import CATEGORY_BY_SLUG
from recon_tool.models import ConfidenceLevel, EvidenceRecord, TenantInfo
from recon_tool.motifs import load_motifs, match_chain_motifs
from recon_tool.posture import analyze_posture
from recon_tool.signals import SignalContext, evaluate_signals
from recon_tool.sources import cert_issuer, dns_base, dns_email, dns_infra, dns_tables
from recon_tool.sources.dns_tables import classify_chain, match_spf_targets
from recon_tool.sovereignty_insights import sovereignty_insights

# Globally routable IANA example.com IPv4 address for offline mocked PTR tests.
_EXAMPLE_IPV4 = "93.184.216.34"
_EXAMPLE_PTR_NAME = "34.216.184.93.in-addr.arpa"


def _resolver(
    records: dict[tuple[str, str], list[str]],
    *,
    fail_for: set[tuple[str, str]] | None = None,
    recorded_queries: list[tuple[str, str]] | None = None,
) -> Callable[..., Awaitable[list[str]]]:
    failed = fail_for or set()

    async def _fake(
        domain: str,
        rdtype: str,
        degraded_sources: set[str] | None = None,
        degraded_name: str | None = None,
        **_kwargs: object,
    ) -> list[str]:
        key = (domain.lower().rstrip("."), rdtype.upper())
        if recorded_queries is not None:
            recorded_queries.append(key)
        if key in failed:
            if degraded_sources is not None and degraded_name:
                degraded_sources.add(degraded_name)
            return []
        return list(records.get(key, []))

    return _fake


def _pem_cert(first_byte: int = 0x30, body_len: int = 48) -> str:
    raw = bytes([first_byte]) + b"\x82\x00\x2c" + (b"\x01" * body_len)
    b64 = base64.b64encode(raw).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----"


@dataclass(frozen=True)
class _FakeSovereigntyCtx:
    cloud_instance: str | None = None
    tenant_region_sub_scope: str | None = None
    msgraph_host: str | None = None
    evidence: tuple[EvidenceRecord, ...] = ()
    services: frozenset[str] = frozenset()
    slugs: frozenset[str] = frozenset()
    evidence_bound: bool = True


# ---------------------------------------------------------------------------
# Part A: Parser and engine bug fixes
# ---------------------------------------------------------------------------


class TestEspDkimSelectorsFix:
    @pytest.mark.asyncio
    async def test_sendgrid_s1_not_misattributed_to_mailchimp(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        queries: list[tuple[str, str]] = []
        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver(
                {("s1._domainkey.alpha.invalid", "CNAME"): ["s1.domainkey.u12345.wl123.sendgrid.net."]},
                recorded_queries=queries,
            ),
        )
        ctx = dns_base.DetectionCtx()
        await dns_email.detect_dkim(ctx, "alpha.invalid")
        assert "sendgrid" in ctx.slugs
        assert "mailchimp" not in ctx.slugs
        # Shared selectors like s1 and s2 must be queried at most once per lookup.
        s1_queries = [q for q in queries if q == ("s1._domainkey.alpha.invalid", "CNAME")]
        s2_queries = [q for q in queries if q == ("s2._domainkey.alpha.invalid", "CNAME")]
        assert len(s1_queries) == 1
        assert len(s2_queries) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("selector", "target", "expected_slug"),
        [
            ("k1", "dkim.mcsv.net.", "mailchimp"),
            ("k2", "dkim2.mcsv.net.", "mailchimp"),
            ("k3", "dkim3.mcsv.net.", "mailchimp"),
            ("s2", "s2.domainkey.u12345.wl123.sendgrid.net.", "sendgrid"),
            ("pdk1", "pdk1.domainkey.mailgun.org.", "mailgun"),
            ("brevo1", "b1.alpha.invalid.dkim.brevo.com.", "brevo"),
            ("fm1", "fm1.alpha.invalid.dkim.fmhosted.com.", "fastmail"),
            ("protonmail", "protonmail.domainkey.example.domains.protonmail.ch.", "protonmail"),
            ("key1", "key1.alpha.invalid._domainkey.migadu.com.", "migadu"),
            ("ms1", "ms1._domainkey.mailersend.net.", "mailersend"),
            ("s1", "s1._domainkey.tutanota.de.", "tuta"),
            ("cka", "dkim.ck-dkim.com.", "kit"),
        ],
    )
    async def test_verified_esp_dkim_selectors(
        self,
        monkeypatch: pytest.MonkeyPatch,
        selector: str,
        target: str,
        expected_slug: str,
    ) -> None:
        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({(f"{selector}._domainkey.alpha.invalid", "CNAME"): [target]}),
        )
        ctx = dns_base.DetectionCtx()
        await dns_email.detect_dkim(ctx, "alpha.invalid")
        assert expected_slug in ctx.slugs

    def test_dead_postmark_pm_selector_removed(self) -> None:
        assert not any(
            sel == "pm" and suffix == "dkim.pstmrk.com" for sel, suffix, _, _ in dns_tables.ESP_DKIM_SELECTORS
        )


class TestHostingPtrSuffixAndRegions:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("ptr", "expected_slug", "expected_region"),
        [
            ("ec2-93-184-216-34.compute-1.amazonaws.com.", "aws-ec2", None),
            ("ec2-93-184-216-34.us-west-2.compute.amazonaws.com.", "aws-ec2", "us-west-2"),
            ("ec2-93-184-216-34.cn-north-1.compute.amazonaws.com.cn.", "aws-ec2", "cn-north-1"),
            ("lb-123.cn-northwest-1.elb.amazonaws.com.cn.", "aws-elb", "cn-northwest-1"),
            ("server-93-184-216-34.iad12.r.cloudfront.net.", "aws-cloudfront", None),
            ("droplet-1.droplets.digitalocean.com.", "digitalocean", None),
            ("93-184-216-34.pub.instances.scw.cloud.", "scaleway", None),
            ("93-184-216-34.rev.poneytelecom.eu.", "scaleway", None),
            ("app.swedencentral.cloudapp.azure.com.", "azure-vm", "swedencentral"),
        ],
    )
    async def test_ptr_hosting_positive_and_region_extraction(
        self,
        monkeypatch: pytest.MonkeyPatch,
        ptr: str,
        expected_slug: str,
        expected_region: str | None,
    ) -> None:
        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver(
                {
                    ("alpha.invalid", "A"): [_EXAMPLE_IPV4],
                    (_EXAMPLE_PTR_NAME, "PTR"): [ptr],
                }
            ),
        )
        ctx = dns_base.DetectionCtx()
        await dns_infra.detect_hosting_from_a_record(ctx, "alpha.invalid")
        assert expected_slug in ctx.slugs
        if expected_region is not None:
            assert any(f"({expected_region})" in rec.raw_value for rec in ctx.evidence)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "spoofed_ptr",
        [
            "ec2-93-184-216-34.compute-1.amazonaws.com.attacker.invalid.",
            "fake.r.cloudfront.net.evil.invalid.",
            "fake.pub.instances.scw.cloud.evil.invalid.",
            "app.eastus.cloudapp.azure.com.evil.invalid.",
        ],
    )
    async def test_ptr_hosting_rejects_suffix_spoofing(
        self,
        monkeypatch: pytest.MonkeyPatch,
        spoofed_ptr: str,
    ) -> None:
        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver(
                {
                    ("alpha.invalid", "A"): [_EXAMPLE_IPV4],
                    (_EXAMPLE_PTR_NAME, "PTR"): [spoofed_ptr],
                }
            ),
        )
        ctx = dns_base.DetectionCtx()
        await dns_infra.detect_hosting_from_a_record(ctx, "alpha.invalid")
        assert not ctx.slugs

    def test_unreachable_ec2_internal_removed(self) -> None:
        assert not any(suffix == "ec2.internal" for suffix, _, _, _ in dns_tables.HOSTING_PTR_PATTERNS)


class TestBimiPemChainValidation:
    @staticmethod
    def _has_pem_shape(text: str) -> bool:
        return dns_email.has_certificate_pem_shape(text)

    def test_single_and_multi_cert_chains_accepted(self) -> None:
        one = _pem_cert()
        two = f"{_pem_cert()}\n{_pem_cert()}\n"
        eight = "\n".join(_pem_cert() for _ in range(8))
        assert self._has_pem_shape(one) is True
        assert self._has_pem_shape(two) is True
        assert self._has_pem_shape(eight) is True

    def test_invalid_pem_shapes_rejected(self) -> None:
        nine = "\n".join(_pem_cert() for _ in range(9))
        stray_text = f"comment\n{_pem_cert()}"
        trailing_text = f"{_pem_cert()}\njunk"
        bad_b64 = "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----"
        non_der_seq = _pem_cert(first_byte=0x31)
        assert self._has_pem_shape("") is False
        assert self._has_pem_shape(nine) is False
        assert self._has_pem_shape(stray_text) is False
        assert self._has_pem_shape(trailing_text) is False
        assert self._has_pem_shape(bad_b64) is False
        assert self._has_pem_shape(non_der_seq) is False


class TestMtaStsAndTlsRptFixes:
    @pytest.mark.asyncio
    async def test_mta_sts_non_degraded_invalid_policy_revokes_credit(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def _fake_fetch(_domain: str, _degraded: set[str]) -> str | None:
            return None

        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({("_mta-sts.alpha.invalid", "TXT"): ["v=STSv1; id=20261231"]}),
        )
        monkeypatch.setattr(dns_email, "_fetch_mta_sts_policy", _fake_fetch)
        ctx = dns_base.DetectionCtx()
        await dns_email.detect_email_security(ctx, "alpha.invalid")
        assert any(rec.slug == "mta-sts-invalid" for rec in ctx.evidence)
        assert SVC_MTA_STS not in ctx.services
        assert SVC_MTA_STS not in observed_email_control_services(ctx.evidence)

    @pytest.mark.asyncio
    async def test_mta_sts_degraded_fetch_preserves_txt_credit(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def _fake_fetch(_domain: str, degraded: set[str]) -> str | None:
            degraded.add("http:mta_sts_policy")
            return None

        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({("_mta-sts.alpha.invalid", "TXT"): ["v=STSv1; id=20261231"]}),
        )
        monkeypatch.setattr(dns_email, "_fetch_mta_sts_policy", _fake_fetch)
        ctx = dns_base.DetectionCtx()
        await dns_email.detect_email_security(ctx, "alpha.invalid")
        assert any(rec.slug == "mta-sts" for rec in ctx.evidence)
        assert not any(rec.slug == "mta-sts-invalid" for rec in ctx.evidence)
        assert SVC_MTA_STS in ctx.services
        assert SVC_MTA_STS in observed_email_control_services(ctx.evidence)

    @pytest.mark.asyncio
    async def test_mta_sts_mode_none_discards_credit(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def _fake_fetch(_domain: str, _degraded: set[str]) -> str | None:
            return "none"

        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({("_mta-sts.alpha.invalid", "TXT"): ["v=STSv1; id=20261231"]}),
        )
        monkeypatch.setattr(dns_email, "_fetch_mta_sts_policy", _fake_fetch)
        ctx = dns_base.DetectionCtx()
        await dns_email.detect_email_security(ctx, "alpha.invalid")
        assert ctx.mta_sts_mode == "none"
        assert SVC_MTA_STS not in ctx.services
        assert SVC_MTA_STS not in observed_email_control_services(ctx.evidence)

    @pytest.mark.asyncio
    async def test_mta_sts_enforce_awards_credit(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def _fake_fetch(_domain: str, _degraded: set[str]) -> str | None:
            return "enforce"

        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({("_mta-sts.alpha.invalid", "TXT"): ["v=STSv1; id=20261231"]}),
        )
        monkeypatch.setattr(dns_email, "_fetch_mta_sts_policy", _fake_fetch)
        ctx = dns_base.DetectionCtx()
        await dns_email.detect_email_security(ctx, "alpha.invalid")
        assert "mta-sts-enforce" in ctx.slugs
        assert SVC_MTA_STS in ctx.services
        assert SVC_MTA_STS in observed_email_control_services(ctx.evidence)

    @pytest.mark.asyncio
    async def test_apex_tls_rpt_txt_does_not_bypass_rfc8460_subdomain(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({("alpha.invalid", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@alpha.invalid"]}),
        )
        ctx = dns_base.DetectionCtx()
        await dns_email.detect_txt(ctx, "alpha.invalid")
        assert "tls-rpt" not in ctx.slugs
        assert "TLS-RPT" not in ctx.services

        monkeypatch.setattr(
            dns_base,
            "safe_resolve",
            _resolver({("_smtp._tls.alpha.invalid", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@alpha.invalid"]}),
        )
        valid_ctx = dns_base.DetectionCtx()
        await dns_email.detect_email_security(valid_ctx, "alpha.invalid")
        assert "tls-rpt" in valid_ctx.slugs
        assert "TLS-RPT" in valid_ctx.services


class TestSovereigntyAndCertIssuerFixes:
    def test_china_graph_host_corrected(self) -> None:
        china_ctx = _FakeSovereigntyCtx(msgraph_host="microsoftgraph.chinacloudapi.cn")
        insights = sovereignty_insights(china_ctx)
        assert len(insights) == 1
        assert "21Vianet" in insights[0]

        bogus_ctx = _FakeSovereigntyCtx(msgraph_host="microsoftgraphchina.cn")
        assert sovereignty_insights(bogus_ctx) == []

    def test_dod_graph_host_and_dodcon_subscope(self) -> None:
        dod_graph = sovereignty_insights(_FakeSovereigntyCtx(msgraph_host="dod-graph.microsoft.us"))
        assert len(dod_graph) == 1
        assert "GCC High / DoD" in dod_graph[0]

        dodcon = sovereignty_insights(
            _FakeSovereigntyCtx(
                cloud_instance="login.microsoftonline.us",
                tenant_region_sub_scope="DODCON",
            )
        )
        assert len(dodcon) == 1
        assert "GCC High / DoD" in dodcon[0]

    def test_entra_external_id_ciamlogin(self) -> None:
        insights = sovereignty_insights(_FakeSovereigntyCtx(cloud_instance="tenant.ciamlogin.com"))
        assert len(insights) == 1
        assert "Entra External ID" in insights[0]

    @pytest.mark.parametrize(
        ("raw_issuer", "expected"),
        [
            ("C=US, O=Google Trust Services LLC, CN=WE1", "Google Trust Services"),
            ("C=US, O=Google Trust Services, CN=WR2", "Google Trust Services"),
            ("C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1", "DigiCert"),
            ('C=US, O="DigiCert, Inc.", CN=DigiCert TLS RSA SHA256 2020 CA1', "DigiCert"),
            ("C=BE, O=GlobalSign nv-sa, CN=GlobalSign GCC R6 AlphaSSL CA 2023", "GlobalSign"),
            ("C=GR, O=Hellenic Academic and Research Institutions CA, CN=HARICA TLS RSA Root CA 2021", "HARICA"),
            ("C=GR, O=Hellenic Academic and Research Institutions Cert. Authority", "HARICA"),
            ('C=US, O="GoDaddy.com, Inc.", CN=Go Daddy Secure Certificate Authority - G2', "GoDaddy"),
            ('C=US, O="The Go Daddy Group, Inc."', "GoDaddy"),
            ('C=US, O="Entrust, Inc.", CN=Entrust Certification Authority - L1K', "Entrust"),
            ("C=GB, O=COMODO CA Limited, CN=COMODO RSA Domain Validation Secure Server CA", "Sectigo"),
            ("C=GB, O=Sectigo Limited, CN=Sectigo RSA Domain Validation Secure Server CA", "Sectigo"),
        ],
    )
    def test_cert_issuer_canonicalization(self, raw_issuer: str, expected: str) -> None:
        assert cert_issuer.issuer_display_name(raw_issuer) == expected


# ---------------------------------------------------------------------------
# Part B: 2025-2026 Catalog, Motif, Signal, and Posture Upgrades
# ---------------------------------------------------------------------------


class TestWave10CatalogUpgrades:
    @pytest.mark.parametrize(
        ("slug", "positive", "lookalike"),
        [
            ("mcp-registry", "v=MCPv1; k=ed25519; p=AAAA", "unrelated-v=MCPv1; k=ed25519"),
            ("replit", "replit-verify=abc123", "prefix-replit-verify=abc123"),
            ("snowflake", "snowflake-verification=token123", "prefix-snowflake-verification=token123"),
            ("clickhouse-cloud", "clickhouse-verification=token123", "prefix-clickhouse-verification=token123"),
            ("attio", "attio-domain-verification=token123", "prefix-attio-domain-verification=token123"),
            ("lovable", "lovable_verification=token123", "prefix-lovable_verification=token123"),
            ("windsurf", "windsurf-verification=token123", "prefix-windsurf-verification=token123"),
            ("tollbit", "tollbit-domain-verification=token123", "prefix-tollbit-domain-verification=token123"),
        ],
    )
    def test_txt_rules_positive_and_lookalike(self, slug: str, positive: str, lookalike: str) -> None:
        patterns = get_txt_patterns()
        for value in (positive, positive.upper()):
            hit = match_txt(value, patterns)
            assert hit is not None
            assert hit.slug == slug
        assert match_txt(lookalike, patterns) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("slug", "positive", "lookalike"),
        [
            ("vercel", "abc123.vercel-dns-017.com.", "abc123.evil-vercel-dns-017.com."),
            ("vercel", "cname.vercel-dns-0.com.", "sub.cname.vercel-dns-0.com."),
            ("netlify", "apex-loadbalancer.netlify.com.", "evil-apex-loadbalancer.netlify.com."),
            ("cloudflare-pages", "demo.pages.dev.", "demo.evilpages.dev."),
            ("github-pages", "org.github.io.", "org.evilgithub.io."),
            ("heroku", "app.herokudns.com.", "app.evilherokudns.com."),
            ("wpengine", "site.wpenginepowered.com.", "site.evilwpenginepowered.com."),
            ("wpengine", "site.wpeproxy.com.", "site.evilwpeproxy.com."),
            ("bunnycdn", "pull.b-cdn.net.", "pull.evilb-cdn.net."),
            ("akamai", "edge.akamaized.net.", "edge.evilakamaized.net."),
            ("akamai", "gtm.akadns.net.", "gtm.evilakadns.net."),
            ("aws-s3", "bucket.s3.us-east-1.amazonaws.com.", "bucket.s3.us-east-1.amazonaws.com.evil.invalid."),
            ("aws-app-runner", "svc.us-east-1.awsapprunner.com.", "svc.evilawsapprunner.com."),
            ("azure-container-apps", "app.eastus.azurecontainerapps.io.", "app.evilazurecontainerapps.io."),
            ("pantheon", "live-site.pantheonsite.io.", "live-site.evilpantheonsite.io."),
            ("convex", "convex.domains.", "sub.convex.domains."),
            ("gcore", "cdn.gcdn.co.", "cdn.evilgcdn.co."),
            ("scaleway", "bucket.s3.fr-par.scw.cloud.", "bucket.evilscw.cloud."),
            ("okta", "org.okta-dnssec.com.", "org.evilokta-dnssec.com."),
            ("okta", "org.okta-gov.com.", "org.evilokta-gov.com."),
            ("imperva", "abc.impervadns.net.", "abc.evilimpervadns.net."),
            ("cyberark", "tenant.cyberark.cloud.", "tenant.evilcyberark.cloud."),
            ("notion", "external.notion.site.", "evil.external.notion.site."),
            ("bolt-new", "site-dns.bolt.host.", "evil-site-dns.bolt.host."),
            ("gamma", "sites.gamma.app.", "evilsites.gamma.app."),
            ("huggingface-spaces", "org-space.hf.space.", "org-space.evilhf.space."),
        ],
    )
    async def test_cname_rules_positive_and_lookalike(
        self,
        monkeypatch: pytest.MonkeyPatch,
        slug: str,
        positive: str,
        lookalike: str,
    ) -> None:
        for candidate, expected in ((positive, True), (positive.upper(), True), (lookalike, False)):
            monkeypatch.setattr(
                dns_base,
                "safe_resolve",
                _resolver({("www.alpha.invalid", "CNAME"): [candidate]}),
            )
            ctx = dns_base.DetectionCtx()
            await dns_infra.detect_cname_infra(ctx, "alpha.invalid")
            assert (slug in ctx.slugs) is expected

    @pytest.mark.parametrize(
        ("slug", "positive", "lookalike"),
        [
            ("descope", "cname.usw2.descope.com.", "cname.usw2.descope.com.evil.invalid."),
            ("stytch", "cname.stytch.com.", "cname.evilstytch.com."),
            ("grafana-cloud", "stack.grafana.net.", "stack.evilgrafana.net."),
            ("front", "kb.frontkb.com.", "kb.evilfrontkb.com."),
            ("mixpanel", "api-proxy-eu.mixpanel.com.", "evil-api-proxy.mixpanel.com."),
            ("posthog", "eu-proxy-direct.i.posthog.com.", "evil-proxy.i.posthog.com."),
            ("customerio", "e-eu.customeriomail.com.", "evil.customeriomail.com."),
            ("optimizely", "cname.optimizely-edge.com.", "evil.optimizely-edge.com."),
            ("simple-analytics", "simpleanalyticsexternal.com.", "evil.simpleanalyticsexternal.com."),
            ("simple-analytics", "external.simpleanalytics.com.", "evil.external.simpleanalytics.com."),
            ("modal", "app.modal.domains.", "app.evilmodal.domains."),
            ("sourcegraph", "team.sourcegraphcloud.com.", "team.evilsourcegraphcloud.com."),
            ("sdmarc", "mta-certs.sendmarc.com.", "evil-mta-certs.sendmarc.com."),
            ("coreweave", "app.ord1.ingress.coreweave.cloud.", "app.evilcoreweave.cloud."),
        ],
    )
    def test_cname_target_rules_positive_and_lookalike(self, slug: str, positive: str, lookalike: str) -> None:
        rules = get_cname_target_rules()
        app, infra = classify_chain([positive], rules)
        matched_slugs = {r.slug for r in (app, infra) if r is not None}
        assert slug in matched_slugs

        bad_app, bad_infra = classify_chain([lookalike], rules)
        bad_slugs = {r.slug for r in (bad_app, bad_infra) if r is not None}
        assert slug not in bad_slugs

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("slug", "positive", "lookalike"),
        [
            ("azure-dns", "ns1-01.azure-dns.com.", "ns1-01.azure-dns.attacker.invalid."),
            ("ultradns", "pdns1.ultradns.co.uk.", "pdns1.ultradns.attacker.invalid."),
            ("namecheap-dns", "dns1.registrar-servers.com.", "dns1.evilregistrar-servers.com."),
            ("squarespace-dns", "ns-cloud-a1.squarespacedns.com.", "ns1.evilsquarespacedns.com."),
            ("ionos-dns", "ns1042.ui-dns.de.", "ns1042.evilui-dns.de."),
            ("ovhcloud-dns", "dns101.ovh.net.", "dns101.evilovh.net."),
            ("porkbun-dns", "curitiba.ns.porkbun.com.", "evil.porkbun.com."),
            ("scaleway-dns", "ns0.dom.scw.cloud.", "ns0.evil.dom.scw.cloud.invalid."),
            ("gcore", "ns1.gcorelabs.net.", "ns1.evilgcorelabs.net."),
        ],
    )
    async def test_ns_rules_positive_and_lookalike(
        self,
        monkeypatch: pytest.MonkeyPatch,
        slug: str,
        positive: str,
        lookalike: str,
    ) -> None:
        for candidate, expected in ((positive, True), (lookalike, False)):
            monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "NS"): [candidate]}))
            ctx = dns_base.DetectionCtx()
            await dns_infra.detect_ns(ctx, "alpha.invalid")
            assert (slug in ctx.slugs) is expected

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("slug", "positive", "lookalike"),
        [
            ("certainly-caa", "certainly.com", "evilcertainly.com"),
            ("harica-caa", "harica.gr", "evilharica.gr"),
            ("identrust-caa", "identrust.com", "evilidentrust.com"),
            ("swisssign-caa", "swisssign.com", "evilswisssign.com"),
            ("certum-caa", "certum.pl", "evilcertum.pl"),
            ("actalis-caa", "actalis.it", "evilactalis.it"),
            ("godaddy-caa", "starfieldtech.com", "evilstarfieldtech.com"),
            ("digicert", "thawte.com", "evilthawte.com"),
            ("digicert", "geotrust.com", "evilgeotrust.com"),
            ("sectigo", "usertrust.com", "evilusertrust.com"),
        ],
    )
    async def test_caa_rules_positive_and_lookalike(
        self,
        monkeypatch: pytest.MonkeyPatch,
        slug: str,
        positive: str,
        lookalike: str,
    ) -> None:
        for issuer, expected in ((positive, True), (lookalike, False)):
            monkeypatch.setattr(
                dns_base,
                "safe_resolve",
                _resolver({("alpha.invalid", "CAA"): [f'0 issue "{issuer}"']}),
            )
            ctx = dns_base.DetectionCtx()
            await dns_infra.detect_caa(ctx, "alpha.invalid")
            assert (slug in ctx.slugs) is expected

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("slug", "positive", "lookalike"),
        [
            ("microsoft365", "tenant.mail.protection.partner.outlook.cn", "evil.outlook.cn"),
            ("zoho", "mx.zohomail.com", "mx.evilzohomail.com"),
            ("zoho", "mx.zoho.eu", "mx.evilzoho.eu"),
            ("sophos", "mx-01-us-east-2.prod.hydra.sophos.com", "mx.evilsophos.com"),
            ("mxrecord", "mailstream-east.mxrecord.io", "mailstream.evilmxrecord.io"),
            ("mxrecord", "mailstream.area1.cloudflare.net", "mailstream.evil.cloudflare.net"),
            ("resend", "inbound-smtp.us-east-1.forge.rmta.net", "inbound.evilrmta.net"),
            ("mailersend", "mta.mailersend.net", "mta.evilmailersend.net"),
            ("tuta", "mail.tutanota.de", "evil.tutanota.de"),
        ],
    )
    async def test_mx_rules_positive_and_lookalike(
        self,
        monkeypatch: pytest.MonkeyPatch,
        slug: str,
        positive: str,
        lookalike: str,
    ) -> None:
        for host, expected in ((positive, True), (lookalike, False)):
            monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "MX"): [f"10 {host}."]}))
            ctx = dns_base.DetectionCtx()
            await dns_email.detect_mx(ctx, "alpha.invalid")
            assert (slug in ctx.slugs) is expected

    @pytest.mark.parametrize(
        ("slug", "positive", "lookalike"),
        [
            ("microsoft365", "spf.protection.partner.outlook.cn", "evil.outlook.cn"),
            ("zoho", "zohomail.com", "evilzohomail.com"),
            ("zoho", "zoho.eu", "evilzoho.eu"),
            ("brevo", "spf.brevo.com", "evilbrevo.com"),
            ("valimail", "_spf.vali.email", "evil-vali.email"),
            ("mailersend", "_spf.mailersend.net", "evilmailersend.net"),
            ("tuta", "spf.tutanota.de", "eviltutanota.de"),
            ("sophos", "_spf.us.ctr.sophos.com", "evilsophos.com"),
            ("barracuda", "spf.ess.de.barracudanetworks.com", "evil.barracudanetworks.com"),
            ("proofpoint", "_spf-eu.ppe-hosted.com", "evil.ppe-hosted.com"),
            ("hornetsecurity", "spf.hornetsecurity.com", "evilhornetsecurity.com"),
        ],
    )
    def test_spf_rules_positive_and_lookalike(self, slug: str, positive: str, lookalike: str) -> None:
        patterns = get_spf_patterns()
        hits = match_spf_targets((positive,), patterns)
        assert any(det.slug == slug for det in hits)
        bad_hits = match_spf_targets((lookalike,), patterns)
        assert not any(det.slug == slug for det in bad_hits)

    @pytest.mark.asyncio
    async def test_dmarc_rua_narrowing_and_sendmarc_attribution(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cases = (
            ("cloudflare-email-analytics", "dmarc-reports.cloudflare.net", "unrelated.cloudflare.net"),
            ("cisa-dmarc", "dmarc.cyber.dhs.gov", "mail.dhs.gov"),
            ("dmarcian", "eu.dmarcian.eu", "eu.evildmarcian.eu"),
            ("sdmarc", "reports.sdmarc.net", "reports.evilsdmarc.net"),
        )
        for slug, positive_host, negative_host in cases:
            for host, expected in ((positive_host, True), (negative_host, False)):
                monkeypatch.setattr(
                    dns_base,
                    "safe_resolve",
                    _resolver({("_dmarc.alpha.invalid", "TXT"): [f"v=DMARC1; p=reject; rua=mailto:dmarc@{host}"]}),
                )
                ctx = dns_base.DetectionCtx()
                await dns_email.detect_email_security(ctx, "alpha.invalid")
                assert (slug in ctx.slugs) is expected

        catalog = {fp.slug: fp for fp in load_fingerprints()}
        assert catalog["sdmarc"].name == "Sendmarc"
        assert catalog["mxrecord"].name == "Cloudflare Email Security (Area 1)"
        assert "mailprotector" not in catalog
        assert "tls-rpt" not in catalog

    def test_motifs_updated_and_added(self) -> None:
        motifs = load_motifs()
        by_name = {m.name: m for m in motifs}
        assert "Edgecast/Edgio" in by_name["msecnd_to_zeta"].display_name
        assert "Zeta Global" not in by_name["msecnd_to_zeta"].description

        assert any(
            m.motif_name == "akamai_to_gcp"
            for m in match_chain_motifs(["www.alpha.invalid", "a.edgekey.net", "app.appspot.com"], motifs)
        )
        assert any(
            m.motif_name == "cloudflare_to_vercel"
            for m in match_chain_motifs(["www.alpha.invalid", "cdn.cloudflare.net", "cname.vercel-dns-017.com"], motifs)
        )
        assert any(
            m.motif_name == "cloudflare_to_shopify"
            for m in match_chain_motifs(["shop.alpha.invalid", "proxy.cloudflare.net", "shops.myshopify.com"], motifs)
        )
        assert any(
            m.motif_name == "azurefd_to_azure_origin"
            for m in match_chain_motifs(
                ["app.alpha.invalid", "edge.azurefd.net", "site.azurestaticapps.net"],
                motifs,
            )
        )

    def test_signals_posture_and_classify_tables_sync(self) -> None:
        assert CATEGORY_BY_SLUG["scaleway"] == "Cloud"
        assert CATEGORY_BY_SLUG["coreweave"] == "Cloud"
        assert CATEGORY_BY_SLUG["mcp-registry"] == "AI"
        assert canonical_cloud_vendor("scaleway") == "Scaleway"
        assert canonical_cloud_vendor("coreweave") == "CoreWeave"

        ai_signals = evaluate_signals(SignalContext(detected_slugs=frozenset({"modal"})))
        assert any(s.name == "AI Adoption" for s in ai_signals)

        # mcp-registry is a discovery verification marker and must not fire AI Adoption alone.
        mcp_signals = evaluate_signals(SignalContext(detected_slugs=frozenset({"mcp-registry"})))
        assert not any(s.name == "AI Adoption" for s in mcp_signals)

        info = TenantInfo(
            tenant_id=None,
            display_name="Synthetic Org",
            default_domain="synthetic.onmicrosoft.com",
            queried_domain="alpha.invalid",
            confidence=ConfidenceLevel.HIGH,
            sources=("dns",),
            slugs=("mailersend", "resend"),
            evidence=(
                EvidenceRecord("SPF", "include:_spf.mailersend.net", "MailerSend", "mailersend"),
                EvidenceRecord("MX", "inbound-smtp.us-east-1.forge.rmta.net", "Resend", "resend"),
            ),
        )
        outbound_posture = analyze_posture(info)
        assert any("Multiple email-sender vendor indicators observed" in p.statement for p in outbound_posture)

        dmarc_signals = evaluate_signals(SignalContext(detected_slugs=frozenset({"sdmarc"})))
        assert any(s.name == "DMARC Governance Investment" for s in dmarc_signals)
