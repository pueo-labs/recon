"""Regression tests for the coupled four-node identity subgraph sensitivity audit."""

from __future__ import annotations

import random

import pytest

from recon_tool.bayesian import infer, load_network
from validation.identity_sensitivity import (
    FED,
    GWS,
    IDENTITY_NODES,
    M365,
    OKTA,
    audit_parameters,
    audit_shared_response,
    exact_posteriors,
    extract_identity_model,
)
from validation.policy_sensitivity import cell_bounds


def test_identity_parameter_enumeration_matches_ve_and_collapses_at_zero() -> None:
    rows = audit_parameters(0.2)
    zero_rows = audit_parameters(0.0)
    assert len(rows) == 64
    assert len({(r.target, r.fired) for r in rows}) == 64
    assert all(0.0 < r.lower <= r.posterior <= r.upper < 1.0 for r in rows)
    assert all(r.lower == pytest.approx(r.posterior) and r.upper == pytest.approx(r.posterior) for r in zero_rows)


def test_identity_credal_counts_and_backward_propagation() -> None:
    rows = audit_parameters(0.2)
    tol = 0.00005
    outside = [r for r in rows if r.lower < r.display_low - tol or r.upper > r.display_high + tol]
    crossing = [r for r in rows if r.lower < 0.5 < r.upper]

    assert len(outside) == 3
    assert {r.target for r in outside} == {FED}
    assert len(crossing) == 7

    okta_only_m365 = next(r for r in rows if r.target == M365 and r.fired == ("okta_idp_observed",))
    assert okta_only_m365.posterior == pytest.approx(0.4979, abs=0.0001)
    assert okta_only_m365.lower < 0.5 < okta_only_m365.upper


def test_random_interior_parameter_draws_stay_inside_exact_vertex_bounds() -> None:
    net = load_network()
    model = extract_identity_model(net)
    delta = 0.2
    by_key = {(r.target, r.fired): r for r in audit_parameters(delta)}
    rng = random.Random(1729)  # noqa: S311 - deterministic sensitivity test fixture.

    f_bounds = tuple(cell_bounds((p, 1.0 - p), 0, delta) for p in model.cpt_f)
    o_bounds = tuple(cell_bounds((p, 1.0 - p), 0, delta) for p in model.cpt_o)
    l_bounds = tuple(
        (cell_bounds((p1, 1.0 - p1), 0, delta), cell_bounds((p0, 1.0 - p0), 0, delta)) for p1, p0 in model.likelihoods
    )

    test_masks = (
        (False, False, False, True),
        (False, False, True, True),
        (True, False, True, False),
        (True, True, True, True),
    )
    for _ in range(100):
        cpt_f = (
            rng.uniform(*f_bounds[0]),
            rng.uniform(*f_bounds[1]),
            rng.uniform(*f_bounds[2]),
            rng.uniform(*f_bounds[3]),
        )
        cpt_o = (rng.uniform(*o_bounds[0]), rng.uniform(*o_bounds[1]))
        ratios_all = tuple(rng.uniform(*p1b) / rng.uniform(*p0b) for p1b, p0b in l_bounds)
        for flags in test_masks:
            fired = tuple(model.signals[i] for i in range(4) if flags[i])
            ratios = (
                ratios_all[0] if flags[0] else 1.0,
                ratios_all[1] if flags[1] else 1.0,
                ratios_all[2] if flags[2] else 1.0,
                ratios_all[3] if flags[3] else 1.0,
            )
            posts = exact_posteriors(model.prior_m, model.prior_g, cpt_f, cpt_o, ratios)
            for idx, name in enumerate(IDENTITY_NODES):
                case = by_key[(name, fired)]
                assert case.lower - 1e-12 <= posts[idx] <= case.upper + 1e-12


def test_shared_response_frechet_bounds_quantify_double_counting() -> None:
    rows = audit_shared_response()
    assert len(rows) == 32
    assert all(r.undefined_vertices == 0 for r in rows)
    assert sum(r.lower < 0.5 < r.upper for r in rows) == 1

    fed_okta_fed = next(
        r
        for r in rows
        if r.pair == ("federated_sso_hub", "okta_idp_observed")
        and r.fired == ("federated_sso_hub", "okta_idp_observed")
        and r.target == FED
    )
    assert fed_okta_fed.independent == pytest.approx(0.9855, abs=0.0001)
    assert fed_okta_fed.comonotonic == pytest.approx(0.8182, abs=0.0001)
    assert fed_okta_fed.lower == pytest.approx(0.7958, abs=0.0001)
    assert fed_okta_fed.upper == pytest.approx(1.0, abs=0.0001)

    fed_okta_okta = next(
        r
        for r in rows
        if r.pair == ("federated_sso_hub", "okta_idp_observed")
        and r.fired == ("federated_sso_hub", "okta_idp_observed")
        and r.target == OKTA
    )
    assert fed_okta_okta.independent == pytest.approx(0.9407, abs=0.0001)
    assert fed_okta_okta.comonotonic == pytest.approx(0.7801, abs=0.0001)

    m365_fed_m365 = next(
        r
        for r in rows
        if r.pair == ("m365_tenant_observed", "federated_sso_hub")
        and r.fired == ("m365_tenant_observed", "federated_sso_hub")
        and r.target == M365
    )
    assert m365_fed_m365.independent == pytest.approx(0.9717, abs=0.0001)
    assert m365_fed_m365.comonotonic == pytest.approx(0.8636, abs=0.0001)


def test_bare_verification_slug_leaves_identity_posteriors_at_prior() -> None:
    net = load_network()
    empty = {p.name: p.posterior for p in infer(net, [], [], priors_override={}).posteriors}
    txt_only = {p.name: p.posterior for p in infer(net, ["okta"], [], priors_override={}).posteriors}
    for name in (M365, GWS, FED, OKTA):
        assert txt_only[name] == empty[name]
