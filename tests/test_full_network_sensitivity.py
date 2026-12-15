"""Regression tests for the complete nine-node Bayesian and fusion mathematical audit."""

from __future__ import annotations

import pytest

from recon_tool.fusion import SOURCE_PRIORS, compute_slug_posteriors
from recon_tool.models import EvidenceRecord
from validation.full_network_sensitivity import (
    AWS,
    CDN,
    GW,
    GWS,
    M365,
    POLICY,
    audit_fusion_saturation,
    audit_modern_provider_credal_bounds,
    audit_operator_prior_sensitivity,
    audit_root_node_credal_bounds,
    verify_multi_source_equivalences,
)


def test_isolated_and_gateway_credal_bounds_stay_inside_display_bands() -> None:
    rows = audit_root_node_credal_bounds(delta=0.2)
    assert len(rows) == 6
    by_key = {(r.node, bool(r.fired)): r for r in rows}

    for row in rows:
        assert row.display_low <= row.credal_low <= row.posterior <= row.credal_high <= row.display_high

    cdn_fired = by_key[(CDN, True)]
    assert cdn_fired.posterior == pytest.approx(0.9617, abs=0.0001)
    assert cdn_fired.credal_low == pytest.approx(0.9536, abs=0.0001)
    assert cdn_fired.credal_high == pytest.approx(0.9696, abs=0.0001)
    assert cdn_fired.crossover_prior == pytest.approx(0.0316, abs=0.0001)

    aws_fired = by_key[(AWS, True)]
    assert aws_fired.posterior == pytest.approx(0.9189, abs=0.0001)
    assert aws_fired.credal_low == pytest.approx(0.9011, abs=0.0001)
    assert aws_fired.credal_high == pytest.approx(0.9362, abs=0.0001)
    assert aws_fired.crossover_prior == pytest.approx(0.0556, abs=0.0001)

    gw_fired = by_key[(GW, True)]
    assert gw_fired.posterior == pytest.approx(0.9081, abs=0.0001)
    assert gw_fired.credal_low == pytest.approx(0.8895, abs=0.0001)
    assert gw_fired.credal_high == pytest.approx(0.9266, abs=0.0001)
    assert gw_fired.crossover_prior == pytest.approx(0.0217, abs=0.0001)


def test_modern_provider_11_parameter_credal_bounds_stay_inside_display_bands() -> None:
    rows = audit_modern_provider_credal_bounds(delta=0.2)
    assert len(rows) == 8
    by_fired = {r.fired: r for r in rows}

    for row in rows:
        assert row.display_low <= row.credal_low <= row.posterior <= row.credal_high <= row.display_high

    none_fired = by_fired[()]
    assert none_fired.posterior == pytest.approx(0.5563, abs=0.0001)
    assert none_fired.credal_low == pytest.approx(0.5451, abs=0.0001)
    assert none_fired.credal_high == pytest.approx(0.5676, abs=0.0001)

    gw_only = by_fired[("email_gateway_mx_observed",)]
    assert gw_only.posterior == pytest.approx(0.8690, abs=0.0001)
    assert gw_only.credal_low == pytest.approx(0.8437, abs=0.0001)
    assert gw_only.credal_high == pytest.approx(0.8946, abs=0.0001)

    all_three = by_fired[("m365_tenant_observed", "google_workspace_tenant_observed", "email_gateway_mx_observed")]
    assert all_three.posterior == pytest.approx(0.9831, abs=0.0001)
    assert all_three.credal_low == pytest.approx(0.9778, abs=0.0001)
    assert all_three.credal_high == pytest.approx(0.9877, abs=0.0001)


def test_operator_prior_sensitivity_and_crossover_thresholds_across_all_six_roots() -> None:
    rows = audit_operator_prior_sensitivity()
    assert len(rows) == 14
    by_key = {(r.node, r.scenario): r for r in rows}

    # Hideable single-signal nodes stay above 0.50 at p0=0.05 except aws_hosting (p0* = 0.0556).
    assert by_key[(M365, "m365_tenant_observed only")].posterior_at_005 == pytest.approx(0.6250, abs=0.0001)
    assert by_key[(GWS, "google_workspace_tenant_observed only")].posterior_at_005 == pytest.approx(0.5476, abs=0.0001)
    assert by_key[(GW, "email_gateway_mx_observed only")].posterior_at_005 == pytest.approx(0.7031, abs=0.0001)
    assert by_key[(CDN, "cdn_cname_observed only")].posterior_at_005 == pytest.approx(0.6174, abs=0.0001)

    aws_row = by_key[(AWS, "aws_endpoint_cname_observed only")]
    assert aws_row.posterior_at_005 == pytest.approx(0.4722, abs=0.0001)
    assert aws_row.posterior_at_005 < 0.50
    assert aws_row.crossover_prior == pytest.approx(0.0556, abs=0.0001)

    # Declarative policy node has elevated prior crossovers when SPF/MTA-STS are absent.
    policy_absent = by_key[(POLICY, "all declarative signals absent")]
    assert policy_absent.posterior_at_005 == pytest.approx(0.0012, abs=0.0001)
    assert policy_absent.posterior_at_default == pytest.approx(0.0368, abs=0.0001)
    assert policy_absent.posterior_at_085 == pytest.approx(0.1170, abs=0.0001)
    assert policy_absent.crossover_prior == pytest.approx(0.9771, abs=0.0001)

    policy_quarantine = by_key[(POLICY, "dmarc_quarantine only (SPF/MTA-STS absent)")]
    assert policy_quarantine.posterior_at_005 == pytest.approx(0.1043, abs=0.0001)
    assert policy_quarantine.posterior_at_default == pytest.approx(0.7830, abs=0.0001)
    assert policy_quarantine.crossover_prior == pytest.approx(0.3114, abs=0.0001)

    policy_reject = by_key[(POLICY, "dmarc_reject only (SPF/MTA-STS absent)")]
    assert policy_reject.posterior_at_005 == pytest.approx(0.3275, abs=0.0001)
    assert policy_reject.posterior_at_default == pytest.approx(0.9379, abs=0.0001)
    assert policy_reject.crossover_prior == pytest.approx(0.0976, abs=0.0001)


def test_fusion_additive_beta_saturation_equivalences_and_deduplication() -> None:
    rows = audit_fusion_saturation()
    assert len(rows) == len(SOURCE_PRIORS)
    by_type = {r.source_type: r for r in rows}

    assert by_type["OIDC"].scores_by_k[0] == (1, pytest.approx(0.9167, abs=0.0001))
    assert by_type["USERREALM"].scores_by_k[0] == (1, pytest.approx(0.9048, abs=0.0001))
    assert by_type["MX"].scores_by_k[0] == (1, pytest.approx(0.8889, abs=0.0001))
    assert by_type["TXT"].k_to_reach_mx == 8
    assert by_type["TXT"].k_to_reach_userrealm == 10
    assert by_type["TXT"].k_to_reach_oidc == 12
    assert by_type["CNAME"].k_to_reach_mx == 14
    assert by_type["CNAME"].k_to_reach_oidc == 20
    assert by_type["A"].k_to_reach_mx == 28
    assert by_type["A"].k_to_reach_oidc == 40

    s_ur, s_oidc, _ = verify_multi_source_equivalences()
    assert s_ur == pytest.approx(0.9048, abs=1e-4)
    assert s_oidc == pytest.approx(0.9167, abs=1e-4)

    # Identical (slug, source_type, raw_value) tuples add zero additional weight.
    duplicated = tuple(EvidenceRecord("TXT", "same-token", f"Rule {idx}", "alpha") for idx in range(12))
    single = (EvidenceRecord("TXT", "same-token", "Rule 0", "alpha"),)
    assert compute_slug_posteriors(duplicated) == compute_slug_posteriors(single)
