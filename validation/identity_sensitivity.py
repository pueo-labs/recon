"""Exact, finite sensitivity audit for the coupled four-node identity subgraph.

Experiment 1 cross-checks exact 16-state latent-joint summation against variable
elimination across all 16 hideable signal subsets and varies normalized CPT and
likelihood columns by a relative tolerance while holding root priors fixed.

Experiment 2 holds each node's single-signal marginals fixed and varies the
joint firing law of a shared-response signal pair across its Frechet endpoints.
"""

from __future__ import annotations

from itertools import product
from math import fsum, isclose
from typing import NamedTuple

from recon_tool.bayesian import infer, load_network
from recon_tool.bayesian_models import BayesianNetwork
from validation.policy_sensitivity import cell_bounds

M365 = "m365_tenant"
GWS = "google_workspace_tenant"
FED = "federated_identity"
OKTA = "okta_idp"
IDENTITY_NODES: tuple[str, str, str, str] = (M365, GWS, FED, OKTA)

SHARED_RESPONSE_PAIRS: tuple[tuple[int, int], ...] = (
    (2, 3),  # federated_sso_hub + okta_idp_observed from one redirect
    (0, 2),  # m365_tenant_observed + federated_sso_hub from one GetUserRealm
)

_STATES: tuple[tuple[int, int, int, int], ...] = tuple((m, g, f, o) for m, g, f, o in product((0, 1), repeat=4))


class IdentityModel(NamedTuple):
    prior_m: float
    prior_g: float
    cpt_f: tuple[float, float, float, float]
    cpt_o: tuple[float, float]
    signals: tuple[str, str, str, str]
    likelihoods: tuple[tuple[float, float], tuple[float, float], tuple[float, float], tuple[float, float]]


class ParameterCase(NamedTuple):
    target: str
    fired: tuple[str, ...]
    posterior: float
    lower: float
    upper: float
    display_low: float
    display_high: float


class SharedResponseCase(NamedTuple):
    pair: tuple[str, str]
    target: str
    fired: tuple[str, ...]
    independent: float
    comonotonic: float
    lower: float
    upper: float
    undefined_vertices: int


def _single_signal_likelihood(net: BayesianNetwork, node_name: str) -> tuple[str, tuple[float, float]]:
    node = net.get(node_name)
    if node.missingness != "hideable" or len(node.evidence) != 1:
        raise ValueError(f"Identity node {node_name} observation model changed; review the finite audit")
    ev = node.evidence[0]
    if not (0 < ev.likelihood_present < 1 and 0 < ev.likelihood_absent < 1):
        raise ValueError(f"Expected strictly interior likelihoods for {node_name}")
    return ev.name, (ev.likelihood_present, ev.likelihood_absent)


def extract_identity_model(net: BayesianNetwork) -> IdentityModel:
    """Validate and extract the four-node identity subgraph from the shipped network."""
    m_node = net.get(M365)
    g_node = net.get(GWS)
    f_node = net.get(FED)
    o_node = net.get(OKTA)
    if m_node.prior is None or g_node.prior is None or m_node.parents or g_node.parents:
        raise ValueError("Expected M365 and GWS to be root prior nodes")
    if f_node.parents != (M365, GWS) or o_node.parents != (FED,):
        raise ValueError("Identity subgraph parent topology changed; review the finite audit")

    cpt_f = (
        f_node.cpt["m365_tenant=absent,google_workspace_tenant=absent"],
        f_node.cpt["m365_tenant=absent,google_workspace_tenant=present"],
        f_node.cpt["m365_tenant=present,google_workspace_tenant=absent"],
        f_node.cpt["m365_tenant=present,google_workspace_tenant=present"],
    )
    cpt_o = (
        o_node.cpt["federated_identity=absent"],
        o_node.cpt["federated_identity=present"],
    )
    extracted = tuple(_single_signal_likelihood(net, name) for name in IDENTITY_NODES)
    signals = (extracted[0][0], extracted[1][0], extracted[2][0], extracted[3][0])
    likelihoods = (extracted[0][1], extracted[1][1], extracted[2][1], extracted[3][1])
    return IdentityModel(m_node.prior, g_node.prior, cpt_f, cpt_o, signals, likelihoods)


def _state_prior_weights(
    prior_m: float,
    prior_g: float,
    cpt_f: tuple[float, float, float, float],
    cpt_o: tuple[float, float],
) -> tuple[float, ...]:
    weights: list[float] = []
    for m, g, f, o in _STATES:
        pm = prior_m if m else 1.0 - prior_m
        pg = prior_g if g else 1.0 - prior_g
        pf_pos = cpt_f[(m << 1) | g]
        pf = pf_pos if f else 1.0 - pf_pos
        po_pos = cpt_o[f]
        po = po_pos if o else 1.0 - po_pos
        weights.append(pm * pg * pf * po)
    return tuple(weights)


def exact_posteriors(
    prior_m: float,
    prior_g: float,
    cpt_f: tuple[float, float, float, float],
    cpt_o: tuple[float, float],
    ratios: tuple[float, float, float, float],
) -> tuple[float, float, float, float]:
    """Compute exact marginal posteriors for (M365, GWS, FED, OKTA) over all 16 latent states."""
    prior_weights = _state_prior_weights(prior_m, prior_g, cpt_f, cpt_o)
    joint: list[float] = []
    for state, base in zip(_STATES, prior_weights, strict=True):
        factor = 1.0
        for idx in range(4):
            if state[idx]:
                factor *= ratios[idx]
        joint.append(base * factor)
    total = fsum(joint)
    if total <= 0.0:
        raise ValueError("Zero total probability mass for strictly interior identity model")
    return (
        fsum(w for s, w in zip(_STATES, joint, strict=True) if s[0]) / total,
        fsum(w for s, w in zip(_STATES, joint, strict=True) if s[1]) / total,
        fsum(w for s, w in zip(_STATES, joint, strict=True) if s[2]) / total,
        fsum(w for s, w in zip(_STATES, joint, strict=True) if s[3]) / total,
    )


def _ratio_interval(likelihood: tuple[float, float], delta: float) -> tuple[float, float]:
    present, absent = likelihood
    p_lo, p_hi = cell_bounds((present, 1.0 - present), 0, delta)
    a_lo, a_hi = cell_bounds((absent, 1.0 - absent), 0, delta)
    return p_lo / a_hi, p_hi / a_lo


def _vertex_bounds(
    model: IdentityModel,
    fired_flags: tuple[bool, bool, bool, bool],
    delta: float,
) -> tuple[tuple[float, float], tuple[float, float], tuple[float, float], tuple[float, float]]:
    """Exact global extrema via multilinear fractional-linear vertex enumeration."""
    f_bounds = tuple(cell_bounds((p, 1.0 - p), 0, delta) for p in model.cpt_f)
    o_bounds = tuple(cell_bounds((p, 1.0 - p), 0, delta) for p in model.cpt_o)
    r_options: tuple[tuple[float, ...], ...] = tuple(
        _ratio_interval(model.likelihoods[i], delta) if fired_flags[i] else (1.0,) for i in range(4)
    )
    lows = [1.0, 1.0, 1.0, 1.0]
    highs = [0.0, 0.0, 0.0, 0.0]
    for f0, f1, f2, f3 in product(*f_bounds):
        for o0, o1 in product(*o_bounds):
            prior_weights = _state_prior_weights(model.prior_m, model.prior_g, (f0, f1, f2, f3), (o0, o1))
            for r0, r1, r2, r3 in product(*r_options):
                ratios = (r0, r1, r2, r3)
                joint = [
                    base
                    * (ratios[0] if s[0] else 1.0)
                    * (ratios[1] if s[1] else 1.0)
                    * (ratios[2] if s[2] else 1.0)
                    * (ratios[3] if s[3] else 1.0)
                    for s, base in zip(_STATES, prior_weights, strict=True)
                ]
                total = fsum(joint)
                for idx in range(4):
                    post = fsum(w for s, w in zip(_STATES, joint, strict=True) if s[idx]) / total
                    if post < lows[idx]:
                        lows[idx] = post
                    if post > highs[idx]:
                        highs[idx] = post
    return ((lows[0], highs[0]), (lows[1], highs[1]), (lows[2], highs[2]), (lows[3], highs[3]))


def audit_parameters(delta: float = 0.2) -> list[ParameterCase]:
    """Enumerate all 16 fired-signal subsets and compute exact credal bounds per node."""
    net = load_network()
    model = extract_identity_model(net)
    rows: list[ParameterCase] = []
    for bits in product((False, True), repeat=4):
        flags = (bits[0], bits[1], bits[2], bits[3])
        fired = tuple(model.signals[i] for i in range(4) if flags[i])
        ratios = (
            model.likelihoods[0][0] / model.likelihoods[0][1] if flags[0] else 1.0,
            model.likelihoods[1][0] / model.likelihoods[1][1] if flags[1] else 1.0,
            model.likelihoods[2][0] / model.likelihoods[2][1] if flags[2] else 1.0,
            model.likelihoods[3][0] / model.likelihoods[3][1] if flags[3] else 1.0,
        )
        direct = exact_posteriors(model.prior_m, model.prior_g, model.cpt_f, model.cpt_o, ratios)
        bounds = _vertex_bounds(model, flags, delta)
        result = infer(net, [], fired, priors_override={})
        by_name = {p.name: p for p in result.posteriors}
        for idx, name in enumerate(IDENTITY_NODES):
            observed = by_name[name]
            if abs(observed.posterior - direct[idx]) > 0.0000500001:
                raise ValueError(f"Direct joint and variable elimination disagree on {name} for {fired}")
            rows.append(
                ParameterCase(
                    target=name,
                    fired=fired,
                    posterior=direct[idx],
                    lower=bounds[idx][0],
                    upper=bounds[idx][1],
                    display_low=observed.interval_low,
                    display_high=observed.interval_high,
                )
            )
    return rows


def _coupled_posteriors(
    prior_weights: tuple[float, ...],
    model: IdentityModel,
    flags: tuple[bool, bool, bool, bool],
    pair: tuple[int, int],
    joint_table: tuple[float, float, float, float],
) -> tuple[float, float, float, float] | None:
    """Compute marginal posteriors when a fired signal pair follows joint_table(xi, xj)."""
    i, j = pair
    weights: list[float] = []
    for state, base in zip(_STATES, prior_weights, strict=True):
        factor = joint_table[(state[i] << 1) | state[j]]
        for idx in range(4):
            if idx in pair or not flags[idx]:
                continue
            p_yes, p_no = model.likelihoods[idx]
            factor *= p_yes if state[idx] else p_no
        weights.append(base * factor)
    total = fsum(weights)
    if total <= 0.0:
        return None
    return (
        fsum(w for s, w in zip(_STATES, weights, strict=True) if s[0]) / total,
        fsum(w for s, w in zip(_STATES, weights, strict=True) if s[1]) / total,
        fsum(w for s, w in zip(_STATES, weights, strict=True) if s[2]) / total,
        fsum(w for s, w in zip(_STATES, weights, strict=True) if s[3]) / total,
    )


def _frechet_cell_endpoints(model: IdentityModel, pair: tuple[int, int]) -> tuple[tuple[float, float], ...]:
    i, j = pair
    endpoints: list[tuple[float, float]] = []
    for xi, xj in ((0, 0), (0, 1), (1, 0), (1, 1)):
        u = model.likelihoods[i][0] if xi else model.likelihoods[i][1]
        v = model.likelihoods[j][0] if xj else model.likelihoods[j][1]
        endpoints.append((max(0.0, u + v - 1.0), min(u, v)))
    return tuple(endpoints)


def audit_shared_response() -> list[SharedResponseCase]:
    """Evaluate exact Frechet bounds when a shared identity response emits two signals."""
    net = load_network()
    model = extract_identity_model(net)
    prior_weights = _state_prior_weights(model.prior_m, model.prior_g, model.cpt_f, model.cpt_o)
    rows: list[SharedResponseCase] = []
    for pair in SHARED_RESPONSE_PAIRS:
        i, j = pair
        pair_names = (model.signals[i], model.signals[j])
        endpoints = _frechet_cell_endpoints(model, pair)
        independent_table = tuple(
            (model.likelihoods[i][0] if xi else model.likelihoods[i][1])
            * (model.likelihoods[j][0] if xj else model.likelihoods[j][1])
            for xi, xj in ((0, 0), (0, 1), (1, 0), (1, 1))
        )
        comonotonic_table = (endpoints[0][1], endpoints[1][1], endpoints[2][1], endpoints[3][1])
        for bits in product((False, True), repeat=4):
            flags = (bits[0], bits[1], bits[2], bits[3])
            if not (flags[i] and flags[j]):
                continue
            fired = tuple(model.signals[k] for k in range(4) if flags[k])
            indep = _coupled_posteriors(
                prior_weights,
                model,
                flags,
                pair,
                (independent_table[0], independent_table[1], independent_table[2], independent_table[3]),
            )
            comono = _coupled_posteriors(prior_weights, model, flags, pair, comonotonic_table)
            if indep is None or comono is None:
                raise ValueError(f"Expected positive mass for independent and comonotonic tables on {fired}")
            vertex_vals: list[tuple[float, float, float, float]] = []
            undefined = 0
            for q00, q01, q10, q11 in product(*endpoints):
                res = _coupled_posteriors(prior_weights, model, flags, pair, (q00, q01, q10, q11))
                if res is None:
                    undefined += 1
                else:
                    vertex_vals.append(res)
            for idx, name in enumerate(IDENTITY_NODES):
                col = [v[idx] for v in vertex_vals]
                lo, hi = min(col), max(col)
                if not (lo - 1e-12 <= indep[idx] <= hi + 1e-12):
                    raise ValueError(f"Independent posterior outside Frechet bounds for {name} on {fired}")
                if not isclose(comono[idx], max(lo, min(hi, comono[idx])), abs_tol=1e-12):
                    raise ValueError(f"Comonotonic posterior outside Frechet bounds for {name} on {fired}")
                rows.append(
                    SharedResponseCase(
                        pair=pair_names,
                        target=name,
                        fired=fired,
                        independent=indep[idx],
                        comonotonic=comono[idx],
                        lower=lo,
                        upper=hi,
                        undefined_vertices=undefined,
                    )
                )
    return rows


if __name__ == "__main__":
    print("Coupled identity subgraph: +/-20% normalized CPT and likelihood bounds")
    for param_case in audit_parameters():
        print(param_case)
    print("\nCoupled identity subgraph: fixed marginals, Frechet shared-response coupling")
    for shared_case in audit_shared_response():
        print(shared_case)
