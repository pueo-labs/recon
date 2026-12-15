"""Regression tests for the six-node cross-channel shared-derivation sensitivity audit."""

from __future__ import annotations

import pytest

from recon_tool.bayesian_observations import signals_from_tenant_info
from recon_tool.models import EvidenceRecord, TenantInfo
from validation.cross_channel_sensitivity import (
    FED,
    GW,
    GWS,
    M365,
    MODERN,
    OKTA,
    audit_cross_channel_shared_derivations,
    verify_exact_32_state_ve_agreement,
)


def test_exact_32_state_joint_matches_variable_elimination_across_all_masks() -> None:
    assert verify_exact_32_state_ve_agreement() == 192


def test_cross_channel_shared_derivations_quantify_google_and_provider_propagation() -> None:
    rows = audit_cross_channel_shared_derivations()
    assert len(rows) == 24
    assert all(r.undefined_vertices == 0 for r in rows)
    by_key = {(r.pair, r.target): r for r in rows}

    # d-separation: email_gateway_present is unaffected by identity-only shared pairs.
    for row in rows:
        if row.target == GW:
            assert row.independent == pytest.approx(0.1800, abs=1e-6)
            assert row.comonotonic == pytest.approx(0.1800, abs=1e-6)
            assert row.lower == pytest.approx(0.1800, abs=1e-6)
            assert row.upper == pytest.approx(0.1800, abs=1e-6)

    # Google Identity Okta redirect (deduplicated) still couples GWS + Okta and propagates to MODERN.
    gws_okta_pair = ("google_workspace_tenant_observed", "okta_idp_observed")
    gws_case = by_key[(gws_okta_pair, GWS)]
    assert gws_case.independent == pytest.approx(0.9295, abs=0.0001)
    assert gws_case.comonotonic == pytest.approx(0.6701, abs=0.0001)
    assert gws_case.lower == pytest.approx(0.6158, abs=0.0001)
    assert gws_case.upper == pytest.approx(1.0, abs=0.0001)

    okta_case = by_key[(gws_okta_pair, OKTA)]
    assert okta_case.independent == pytest.approx(0.8562, abs=0.0001)
    assert okta_case.comonotonic == pytest.approx(0.6173, abs=0.0001)

    modern_from_gws_okta = by_key[(gws_okta_pair, MODERN)]
    assert modern_from_gws_okta.independent == pytest.approx(0.9376, abs=0.0001)
    assert modern_from_gws_okta.comonotonic == pytest.approx(0.7885, abs=0.0001)
    assert modern_from_gws_okta.lower == pytest.approx(0.7603, abs=0.0001)

    # Google Identity non-Okta Federated couples GWS + FED and propagates to MODERN.
    gws_fed_pair = ("google_workspace_tenant_observed", "federated_sso_hub")
    assert by_key[(gws_fed_pair, GWS)].independent == pytest.approx(0.9330, abs=0.0001)
    assert by_key[(gws_fed_pair, GWS)].comonotonic == pytest.approx(0.7627, abs=0.0001)
    assert by_key[(gws_fed_pair, FED)].independent == pytest.approx(0.9141, abs=0.0001)
    assert by_key[(gws_fed_pair, FED)].comonotonic == pytest.approx(0.7482, abs=0.0001)
    assert by_key[(gws_fed_pair, MODERN)].independent == pytest.approx(0.9407, abs=0.0001)
    assert by_key[(gws_fed_pair, MODERN)].comonotonic == pytest.approx(0.8331, abs=0.0001)

    # GetUserRealm Federated couples M365 + FED and propagates to MODERN.
    m365_fed_pair = ("m365_tenant_observed", "federated_sso_hub")
    assert by_key[(m365_fed_pair, M365)].independent == pytest.approx(0.9717, abs=0.0001)
    assert by_key[(m365_fed_pair, M365)].comonotonic == pytest.approx(0.8636, abs=0.0001)
    assert by_key[(m365_fed_pair, MODERN)].independent == pytest.approx(0.9479, abs=0.0001)
    assert by_key[(m365_fed_pair, MODERN)].comonotonic == pytest.approx(0.8805, abs=0.0001)


def test_runtime_signal_derivation_channel_boundaries_and_disjointness() -> None:
    # Single Google-to-Okta redirect emits GWS + Okta and suppresses federated_sso_hub.
    gws_okta = TenantInfo(
        tenant_id=None,
        display_name="alpha.invalid",
        default_domain="",
        queried_domain="alpha.invalid",
        google_auth_type="Federated",
        google_idp_name="Okta",
    )
    assert signals_from_tenant_info(gws_okta) == {"google_workspace_tenant_observed", "okta_idp_observed"}

    # Single Google non-Okta Federated response emits GWS + federated_sso_hub.
    gws_fed = TenantInfo(
        tenant_id=None,
        display_name="alpha.invalid",
        default_domain="",
        queried_domain="alpha.invalid",
        google_auth_type="Federated",
        google_idp_name="PingFederate",
    )
    assert signals_from_tenant_info(gws_fed) == {"google_workspace_tenant_observed", "federated_sso_hub"}

    # Single GetUserRealm Federated response emits M365 + federated_sso_hub.
    m365_fed = TenantInfo(
        tenant_id=None,
        display_name="alpha.invalid",
        default_domain="",
        queried_domain="alpha.invalid",
        auth_type="Federated",
    )
    assert signals_from_tenant_info(m365_fed) == {"m365_tenant_observed", "federated_sso_hub"}

    # CDN and AWS hosting signals stay strictly disjoint on CloudFront vs Cloudflare CNAMEs.
    cf_only = TenantInfo(
        tenant_id=None,
        display_name="alpha.invalid",
        default_domain="",
        queried_domain="alpha.invalid",
        evidence=(EvidenceRecord("CNAME", "d111111abcdef8.cloudfront.net", "AWS CloudFront", "aws-cloudfront"),),
    )
    assert signals_from_tenant_info(cf_only) == {"aws_endpoint_cname_observed"}

    cdn_only = TenantInfo(
        tenant_id=None,
        display_name="alpha.invalid",
        default_domain="",
        queried_domain="alpha.invalid",
        evidence=(EvidenceRecord("CNAME", "edge.cloudflare.net", "Cloudflare", "cloudflare"),),
    )
    assert signals_from_tenant_info(cdn_only) == {"cdn_cname_observed"}

    # Bare TXT/NS/CAA verification evidence cannot fire provider, identity, or infra nodes.
    bare_txt = TenantInfo(
        tenant_id=None,
        display_name="alpha.invalid",
        default_domain="",
        queried_domain="alpha.invalid",
        evidence=(
            EvidenceRecord("TXT", "MS=ms12345678", "Microsoft 365", "microsoft365"),
            EvidenceRecord("TXT", "google-site-verification=abc", "Google", "google-workspace"),
            EvidenceRecord("TXT", "okta-verify=abc", "Okta", "okta"),
            EvidenceRecord("NS", "ns-1.awsdns-01.com", "AWS Route 53", "aws"),
            EvidenceRecord("CAA", "0 issue amazon.com", "AWS ACM", "aws-acm"),
        ),
    )
    assert signals_from_tenant_info(bare_txt) == set()

    # Degraded policy channels withhold derived policy signals even if fields/evidence exist.
    degraded_policy = TenantInfo(
        tenant_id=None,
        display_name="alpha.invalid",
        default_domain="",
        queried_domain="alpha.invalid",
        dmarc_policy="reject",
        mta_sts_mode="enforce",
        evidence=(EvidenceRecord("SPF", "v=spf1 -all", "SPF: strict (-all)", "spf-strict"),),
        degraded_sources=("dns:dmarc", "dns:apex_txt", "dns:mta_sts"),
    )
    assert signals_from_tenant_info(degraded_policy) == set()
