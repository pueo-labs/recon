"""Exact differential, cache-invalidation, fallback, and Beta-PPF tests for compiled inference."""

from __future__ import annotations

import math
from collections.abc import Mapping
from itertools import product

import pytest

from recon_tool.bayesian import BayesianNetwork, infer, load_network
from recon_tool.bayesian_compiled import (
    clear_compiled_network_cache,
    compile_network,
    evaluate_component,
    evaluate_inference_marginals,
)
from recon_tool.bayesian_interval import beta_ppf, credible_interval
from recon_tool.bayesian_models import Evidence, Node


def _node_evidence_factor(node: Node, bit: int, fired_signals: frozenset[str]) -> float:
    weight = 1.0
    if node.missingness != "declarative":
        for ev in node.evidence:
            if ev.name in fired_signals:
                weight *= ev.likelihood_present if bit else ev.likelihood_absent
        return weight
    fired_groups = {ev.group for ev in node.evidence if ev.group and ev.name in fired_signals}
    group_abs = {g: (lp, la) for g, lp, la in node.group_absence}
    seen_groups: set[str] = set()
    for ev in node.evidence:
        if ev.name in fired_signals:
            weight *= ev.likelihood_present if bit else ev.likelihood_absent
        elif ev.group:
            if ev.group not in fired_groups and ev.group not in seen_groups:
                seen_groups.add(ev.group)
                lp, la = group_abs[ev.group]
                weight *= lp if bit else la
        else:
            weight *= (1.0 - ev.likelihood_present) if bit else (1.0 - ev.likelihood_absent)
    return weight


def _exact_joint_marginals(
    net: BayesianNetwork,
    fired_signals: frozenset[str],
) -> dict[str, float]:
    """Independent brute-force 2^N exact summation reference over a small binary DAG."""
    nodes = net.nodes
    n = len(nodes)
    idx_by_name = {node.name: idx for idx, node in enumerate(nodes)}
    present_sums = [0.0] * n
    total = 0.0

    for state in range(1 << n):
        w = 1.0
        for i, node in enumerate(nodes):
            bit = (state >> i) & 1
            if not node.parents:
                p_pres = node.prior if node.prior is not None else 0.5
            else:
                key = ",".join(
                    f"{p}={'present' if ((state >> idx_by_name[p]) & 1) else 'absent'}" for p in node.parents
                )
                p_pres = node.cpt[key]
            w *= (p_pres if bit else (1.0 - p_pres)) * _node_evidence_factor(node, bit, fired_signals)
        total += w
        for i in range(n):
            if (state >> i) & 1:
                present_sums[i] += w

    return {node.name: present_sums[i] / total for i, node in enumerate(nodes)}


def _ref_beta_cf(alpha: float, beta: float, x: float) -> float:
    min_float = 1e-300
    qab, qap, qam = alpha + beta, alpha + 1.0, alpha - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    d = 1.0 / (min_float if abs(d) < min_float else d)
    h = d
    for m in range(1, 200):
        m2 = 2 * m
        aa = m * (beta - m) * x / ((qam + m2) * (alpha + m2))
        d = 1.0 + aa * d
        d = 1.0 / (min_float if abs(d) < min_float else d)
        c = 1.0 + aa / c
        c = min_float if abs(c) < min_float else c
        h *= d * c
        aa = -(alpha + m) * (qab + m) * x / ((alpha + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = 1.0 / (min_float if abs(d) < min_float else d)
        c = 1.0 + aa / c
        c = min_float if abs(c) < min_float else c
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 3e-14:
            break
    return h


def _reference_bisection_beta_ppf(q: float, alpha: float, beta: float) -> float:
    """Independent 64-step bisection reference for Beta quantile differential checks."""
    if q <= 0.0:
        return 0.0
    if q >= 1.0:
        return 1.0
    log_inv_b = math.lgamma(alpha + beta) - math.lgamma(alpha) - math.lgamma(beta)
    threshold = (alpha + 1.0) / (alpha + beta + 2.0)
    lo, hi = 0.0, 1.0
    for _ in range(64):
        mid = 0.5 * (lo + hi)
        if mid <= 0.0:
            cdf = 0.0
        elif mid >= 1.0:
            cdf = 1.0
        else:
            density = math.exp(log_inv_b + alpha * math.log(mid) + beta * math.log1p(-mid))
            if mid < threshold:
                cdf = density * _ref_beta_cf(alpha, beta, mid) / alpha
            else:
                cdf = 1.0 - density * _ref_beta_cf(beta, alpha, 1.0 - mid) / beta
        if cdf < q:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def _dummy_fallback(
    nodes: tuple[Node, ...],
    _node_ev: Mapping[str, tuple[float, float] | None],
) -> tuple[dict[str, dict[str, float]], float]:
    return ({n.name: {"present": 0.5, "absent": 0.5} for n in nodes}, 1.0)


def test_compiled_matches_exact_joint_summation_across_all_coupled_signal_masks() -> None:
    net = load_network()
    coupled_signals = (
        "m365_tenant_observed",
        "google_workspace_tenant_observed",
        "email_gateway_mx_observed",
        "federated_sso_hub",
        "okta_idp_observed",
    )
    for bits in product((False, True), repeat=len(coupled_signals)):
        fired = tuple(sig for sig, on in zip(coupled_signals, bits, strict=True) if on)
        result = infer(net, (), fired, priors_override={})
        ref = _exact_joint_marginals(net, frozenset(fired))
        for post in result.posteriors:
            expected = round(ref[post.name], 4)
            assert post.posterior == expected, f"Mismatch on {post.name} for {fired}: {post.posterior} vs {expected}"


def test_compiled_cache_isolates_priors_override_and_in_place_cpt_mutation() -> None:
    clear_compiled_network_cache()
    net = load_network()
    default_res = infer(net, (), (), priors_override={})
    override_res = infer(net, (), (), priors_override={"m365_tenant": 0.72})

    by_default = {p.name: p.posterior for p in default_res.posteriors}
    by_override = {p.name: p.posterior for p in override_res.posteriors}
    assert by_default["m365_tenant"] == 0.3
    assert by_override["m365_tenant"] == 0.72
    assert by_override["federated_identity"] > by_default["federated_identity"]

    mutable_cpt = {"root=present": 0.8, "root=absent": 0.1}
    custom = BayesianNetwork(
        version=1,
        nodes=(
            Node(name="root", description="r", parents=(), prior=0.5, cpt={}, evidence=()),
            Node(name="child", description="c", parents=("root",), prior=None, cpt=mutable_cpt, evidence=()),
        ),
    )
    first = {p.name: p.posterior for p in infer(custom, (), (), priors_override={}).posteriors}
    assert first["child"] == 0.45

    # In-place mutation changes the structural key, invalidating cached prior joint.
    mutable_cpt["root=present"] = 0.2
    second = {p.name: p.posterior for p in infer(custom, (), (), priors_override={}).posteriors}
    assert second["child"] == 0.15


def test_compiled_handles_empty_deterministic_large_chain_and_shared_unit_networks() -> None:
    empty = BayesianNetwork(version=1, nodes=())
    assert infer(empty, (), (), priors_override={}).posteriors == ()

    # Deterministic 0/1 prior and CPT boundary values stay exact and do not trip underflow.
    det = BayesianNetwork(
        version=1,
        nodes=(
            Node(
                name="zero_root",
                description="z",
                parents=(),
                prior=0.0,
                cpt={},
                evidence=(Evidence(kind="signal", name="sig_z", likelihood_present=0.9, likelihood_absent=0.1),),
            ),
            Node(
                name="det_parent",
                description="p",
                parents=(),
                prior=1.0,
                cpt={},
                evidence=(Evidence(kind="signal", name="sig_p", likelihood_present=0.9, likelihood_absent=0.1),),
            ),
            Node(
                name="det_child",
                description="c",
                parents=("det_parent",),
                prior=None,
                cpt={"det_parent=present": 1.0, "det_parent=absent": 0.0},
                evidence=(),
            ),
        ),
    )
    det_res = {p.name: p.posterior for p in infer(det, (), ("sig_z", "sig_p"), priors_override={}).posteriors}
    assert det_res == {"zero_root": 0.0, "det_parent": 1.0, "det_child": 1.0}

    # 13-node connected DAG (> _MAX_DENSE_COMPONENT_NODES=12) exercises exact VE fallback,
    # including a 2-parent CPT node, a prior=None root (0.5 default), multi-node evidence,
    # and cross-component mass propagation from _ve_component_fallback.
    chain_nodes: list[Node] = [
        Node(
            name="n0",
            description="root0",
            parents=(),
            prior=0.4,
            cpt={},
            evidence=(Evidence(kind="signal", name="s0", likelihood_present=0.9, likelihood_absent=0.1),),
        ),
        Node(
            name="n1",
            description="root1_default_prior",
            parents=(),
            prior=None,
            cpt={},
            evidence=(),
        ),
        Node(
            name="n2",
            description="two_parent_child",
            parents=("n0", "n1"),
            prior=None,
            cpt={
                "n0=present,n1=present": 0.91,
                "n0=present,n1=absent": 0.67,
                "n0=absent,n1=present": 0.31,
                "n0=absent,n1=absent": 0.09,
            },
            evidence=(Evidence(kind="signal", name="s2", likelihood_present=0.8, likelihood_absent=0.2),),
        ),
    ]
    for i in range(3, 13):
        prev = f"n{i - 1}"
        chain_nodes.append(
            Node(
                name=f"n{i}",
                description=f"step {i}",
                parents=(prev,),
                prior=None,
                cpt={f"{prev}=present": 0.85, f"{prev}=absent": 0.15},
                evidence=(),
            )
        )
    chain = BayesianNetwork(version=1, nodes=tuple(chain_nodes))
    compiled_chain = compile_network(chain, _dummy_fallback)
    assert len(compiled_chain.components) == 1
    assert compiled_chain.components[0].use_ve_fallback is True
    # Run via public infer() so the real VE fallback computes exact DAG posteriors and counterfactuals.
    clear_compiled_network_cache()
    prior_chain = {p.name: p.posterior for p in infer(chain, (), (), priors_override={}).posteriors}
    assert prior_chain["n0"] == 0.4
    assert prior_chain["n1"] == 0.5
    expected_prior_n2 = 0.4 * 0.5 * 0.91 + 0.4 * 0.5 * 0.67 + 0.6 * 0.5 * 0.31 + 0.6 * 0.5 * 0.09
    assert prior_chain["n2"] == round(expected_prior_n2, 4)

    chain_inf = infer(chain, (), ("s0", "s2"), priors_override={})
    chain_res = {p.name: p.posterior for p in chain_inf.posteriors}
    # Hand-computed joint over (n0, n1, n2) given s0 and s2:
    p_n0_1_n1_1 = 0.4 * 0.5 * 0.9 * (0.91 * 0.8 + 0.09 * 0.2)
    p_n0_1_n1_0 = 0.4 * 0.5 * 0.9 * (0.67 * 0.8 + 0.33 * 0.2)
    p_n0_0_n1_1 = 0.6 * 0.5 * 0.1 * (0.31 * 0.8 + 0.69 * 0.2)
    p_n0_0_n1_0 = 0.6 * 0.5 * 0.1 * (0.09 * 0.8 + 0.91 * 0.2)
    z_joint = p_n0_1_n1_1 + p_n0_1_n1_0 + p_n0_0_n1_1 + p_n0_0_n1_0
    expected_n0 = (p_n0_1_n1_1 + p_n0_1_n1_0) / z_joint
    expected_n1 = (p_n0_1_n1_1 + p_n0_0_n1_1) / z_joint
    expected_n2 = (0.4 * 0.5 * 0.9 * (0.91 * 0.8 + 0.67 * 0.8) + 0.6 * 0.5 * 0.1 * (0.31 * 0.8 + 0.09 * 0.8)) / z_joint
    assert chain_res["n0"] == round(expected_n0, 4)
    assert chain_res["n1"] == round(expected_n1, 4)
    assert chain_res["n2"] == round(expected_n2, 4)
    assert chain_res["n3"] == round(expected_n2 * 0.85 + (1.0 - expected_n2) * 0.15, 4)

    # Cross-component scale check: 13-node VE fallback component (scale=1e-200) + isolated node (scale=1e-200)
    # must raise factor multiplication underflow via _ve_component_fallback's exact unnormalized mass.
    extreme_nodes = list(chain_nodes)
    extreme_nodes[0] = Node(
        name="n0",
        description="extreme_root",
        parents=(),
        prior=0.5,
        cpt={},
        evidence=(Evidence(kind="signal", name="s_ext_1", likelihood_present=1e-200, likelihood_absent=1e-200),),
    )
    extreme_nodes.append(
        Node(
            name="iso_ext",
            description="isolated_extreme",
            parents=(),
            prior=0.5,
            cpt={},
            evidence=(Evidence(kind="signal", name="s_ext_2", likelihood_present=1e-200, likelihood_absent=1e-200),),
        )
    )
    extreme_net = BayesianNetwork(version=1, nodes=tuple(extreme_nodes))
    with pytest.raises(FloatingPointError, match="factor multiplication underflow"):
        infer(extreme_net, (), ("s_ext_1", "s_ext_2"), priors_override={})

    # Shared correlation-group unit across two disconnected components updates both on counterfactual masking.
    shared = BayesianNetwork(
        version=1,
        nodes=(
            Node(
                name="a",
                description="a",
                parents=(),
                prior=0.3,
                cpt={},
                evidence=(
                    Evidence(kind="signal", name="sa", likelihood_present=0.9, likelihood_absent=0.1, group="g"),
                ),
            ),
            Node(
                name="b",
                description="b",
                parents=(),
                prior=0.3,
                cpt={},
                evidence=(
                    Evidence(kind="signal", name="sb", likelihood_present=0.9, likelihood_absent=0.1, group="g"),
                ),
            ),
        ),
    )
    shared_res = infer(shared, (), ("sa", "sb"), priors_override={})
    for post in shared_res.posteriors:
        assert post.unit_counterfactuals[0].unit == "g"
        assert post.unit_counterfactuals[0].posterior_without == 0.3


def test_compiled_lru_eviction_and_unmapped_unit_branch() -> None:
    clear_compiled_network_cache()
    for idx in range(70):
        net = BayesianNetwork(
            version=1,
            nodes=(Node(name=f"node_{idx}", description="x", parents=(), prior=0.25, cpt={}, evidence=()),),
        )
        compile_network(net, _dummy_fallback)

    # Unmapped unit in active_units returns main_marginals unchanged without failing.
    single = BayesianNetwork(
        version=1,
        nodes=(Node(name="solo", description="s", parents=(), prior=0.4, cpt={}, evidence=()),),
    )
    compiled = compile_network(single, _dummy_fallback)
    main_m, cf_m = evaluate_inference_marginals(
        compiled,
        [("unmapped_unit", "signal", "fired")],
        {"solo": None},
        lambda _u, _nodes: {},
        _dummy_fallback,
    )
    assert cf_m["unmapped_unit"] == main_m

    # Direct underflow guard on single-node component.
    with pytest.raises(FloatingPointError, match="factor multiplication underflow"):
        evaluate_component(compiled.components[0], {"solo": (1e-308, 0.5)}, _dummy_fallback)


def test_safeguarded_newton_beta_ppf_matches_bisection_reference() -> None:
    probs = (1e-5, 0.005, 0.02, 0.1, 0.25, 0.5, 0.75, 0.9, 0.98, 0.995, 1.0 - 1e-5)
    n_effs = (4.0, 5.0, 8.0, 20.0, 100.0)
    quantiles = (0.0, 0.001, 0.025, 0.1, 0.5, 0.9, 0.975, 0.999, 1.0)
    for p in probs:
        for n_eff in n_effs:
            alpha = p * n_eff
            beta = (1.0 - p) * n_eff
            for q in quantiles:
                fast = beta_ppf(q, alpha, beta)
                ref = _reference_bisection_beta_ppf(q, alpha, beta)
                assert abs(fast - ref) < 1e-12, f"Mismatch for q={q}, a={alpha}, b={beta}: {fast} vs {ref}"

    # Boundary branches on credible_interval.
    assert credible_interval(0.5, 0.0) == (0.0, 1.0)
    assert credible_interval(0.5, 4.0, width=0.0) == (0.5, 0.5)
    assert credible_interval(0.5, 4.0, width=1.0) == (0.0, 1.0)
    assert credible_interval(0.0, 4.0) == (0.0, 0.0)
    assert credible_interval(1.0, 4.0) == (1.0, 1.0)
