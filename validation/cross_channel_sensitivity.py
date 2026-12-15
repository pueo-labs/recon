"""Exact finite cross-channel shared-derivation audit for the coupled identity and provider subgraph.

Complements ``validation/identity_sensitivity.py`` by extending exact latent-joint
summation to all five evidence-bearing nodes coupled to
``email_security_modern_provider`` (32 latent states) and evaluating all four
single-response / shared-derivation pairs emitted by
``recon_tool.bayesian_observations.signals_from_tenant_info()``.
"""

from __future__ import annotations

from itertools import product
from math import fsum, isclose
from typing import NamedTuple

from recon_tool.bayesian import infer, load_network
from recon_tool.bayesian_models import BayesianNetwork

M365 = "m365_tenant"
GWS = "google_workspace_tenant"
GW = "email_gateway_present"
FED = "federated_identity"
OKTA = "okta_idp"
MODERN = "email_security_modern_provider"

COUPLED_EVIDENCE_NODES: tuple[str, str, str, str, str] = (M365, GWS, GW, FED, OKTA)
REPORTED_NODES: tuple[str, str, str, str, str, str] = (M365, GWS, GW, FED, OKTA, MODERN)

# All four runtime shared-response pairs from bayesian_observations._role_observations:
#   (0, 3): single GetUserRealm Federated response -> m365_tenant_observed + federated_sso_hub
#   (1, 3): single Google Identity non-Okta Federated response -> google_workspace_tenant_observed + federated_sso_hub
#   (1, 4): single Google Identity Okta redirect -> google_workspace_tenant_observed + okta_idp_observed
#   (3, 4): co-occurring federation + Okta redirect -> federated_sso_hub + okta_idp_observed
CROSS_CHANNEL_SHARED_PAIRS: tuple[tuple[int, int, str], ...] = (
    (0, 3, "GetUserRealm Federated response"),
    (1, 3, "Google Identity non-Okta Federated response"),
    (1, 4, "Google Identity Okta redirect (deduplicated)"),
    (3, 4, "Federated + Okta redirect pair"),
)

_STATES_5: tuple[tuple[int, int, int, int, int], ...] = tuple(
    (m, g, gw, f, o) for m, g, gw, f, o in product((0, 1), repeat=5)
)


class CoupledProviderModel(NamedTuple):
    prior_m: float
    prior_g: float
    prior_gw: float
    cpt_f: tuple[float, float, float, float]
    cpt_o: tuple[float, float]
    cpt_modern: tuple[float, float, float, float, float, float, float, float]
    signals: tuple[str, str, str, str, str]
    likelihoods: tuple[
        tuple[float, float],
        tuple[float, float],
        tuple[float, float],
        tuple[float, float],
        tuple[float, float],
    ]


class CrossChannelCase(NamedTuple):
    mechanism: str
    pair: tuple[str, str]
    target: str
    fired: tuple[str, ...]
    independent: float
    comonotonic: float
    lower: float
    upper: float
    undefined_vertices: int


def _single_hideable_signal(net: BayesianNetwork, node_name: str) -> tuple[str, tuple[float, float]]:
    node = net.get(node_name)
    if node.missingness != "hideable" or len(node.evidence) != 1:
        raise ValueError(f"Expected single hideable binding on {node_name}")
    ev = node.evidence[0]
    if not (0.0 < ev.likelihood_present < 1.0 and 0.0 < ev.likelihood_absent < 1.0):
        raise ValueError(f"Expected strictly interior likelihoods on {node_name}")
    return ev.name, (ev.likelihood_present, ev.likelihood_absent)


def extract_coupled_model(net: BayesianNetwork) -> CoupledProviderModel:
    """Validate and extract the six-node identity + modern-provider subgraph."""
    m_node = net.get(M365)
    g_node = net.get(GWS)
    gw_node = net.get(GW)
    f_node = net.get(FED)
    o_node = net.get(OKTA)
    mod_node = net.get(MODERN)

    if (
        m_node.prior is None
        or g_node.prior is None
        or gw_node.prior is None
        or m_node.parents
        or g_node.parents
        or gw_node.parents
    ):
        raise ValueError("Expected M365, GWS, and email_gateway_present to be root prior nodes")
    if f_node.parents != (M365, GWS) or o_node.parents != (FED,):
        raise ValueError("Identity parent topology changed")
    if mod_node.parents != (M365, GWS, GW) or mod_node.evidence:
        raise ValueError("email_security_modern_provider topology or evidence changed")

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
    cpt_mod_list: list[float] = []
    for m, g, gw in product(("absent", "present"), repeat=3):
        key = f"m365_tenant={m},google_workspace_tenant={g},email_gateway_present={gw}"
        cpt_mod_list.append(mod_node.cpt[key])
    cpt_modern = (
        cpt_mod_list[0],
        cpt_mod_list[1],
        cpt_mod_list[2],
        cpt_mod_list[3],
        cpt_mod_list[4],
        cpt_mod_list[5],
        cpt_mod_list[6],
        cpt_mod_list[7],
    )

    extracted = tuple(_single_hideable_signal(net, name) for name in COUPLED_EVIDENCE_NODES)
    signals = (
        extracted[0][0],
        extracted[1][0],
        extracted[2][0],
        extracted[3][0],
        extracted[4][0],
    )
    likelihoods = (
        extracted[0][1],
        extracted[1][1],
        extracted[2][1],
        extracted[3][1],
        extracted[4][1],
    )
    return CoupledProviderModel(
        prior_m=m_node.prior,
        prior_g=g_node.prior,
        prior_gw=gw_node.prior,
        cpt_f=cpt_f,
        cpt_o=cpt_o,
        cpt_modern=cpt_modern,
        signals=signals,
        likelihoods=likelihoods,
    )


def _prior_weights(model: CoupledProviderModel) -> tuple[float, ...]:
    weights: list[float] = []
    for m, g, gw, f, o in _STATES_5:
        pm = model.prior_m if m else 1.0 - model.prior_m
        pg = model.prior_g if g else 1.0 - model.prior_g
        pgw = model.prior_gw if gw else 1.0 - model.prior_gw
        pf_pos = model.cpt_f[(m << 1) | g]
        pf = pf_pos if f else 1.0 - pf_pos
        po_pos = model.cpt_o[f]
        po = po_pos if o else 1.0 - po_pos
        weights.append(pm * pg * pgw * pf * po)
    return tuple(weights)


def _marginals_from_joint(
    model: CoupledProviderModel,
    joint: list[float],
) -> tuple[float, float, float, float, float, float] | None:
    total = fsum(joint)
    if total <= 0.0:
        return None
    p_m = fsum(w for s, w in zip(_STATES_5, joint, strict=True) if s[0]) / total
    p_g = fsum(w for s, w in zip(_STATES_5, joint, strict=True) if s[1]) / total
    p_gw = fsum(w for s, w in zip(_STATES_5, joint, strict=True) if s[2]) / total
    p_f = fsum(w for s, w in zip(_STATES_5, joint, strict=True) if s[3]) / total
    p_o = fsum(w for s, w in zip(_STATES_5, joint, strict=True) if s[4]) / total
    p_mod = fsum(w * model.cpt_modern[(s[0] << 2) | (s[1] << 1) | s[2]] for s, w in zip(_STATES_5, joint, strict=True))
    return (p_m, p_g, p_gw, p_f, p_o, p_mod / total)


def verify_exact_32_state_ve_agreement() -> int:
    """Cross-check exact 32-state summation against variable elimination across all 32 masks."""
    net = load_network()
    model = extract_coupled_model(net)
    priors = _prior_weights(model)
    checked = 0
    for bits in product((False, True), repeat=5):
        fired = tuple(model.signals[i] for i in range(5) if bits[i])
        joint: list[float] = []
        for state, base in zip(_STATES_5, priors, strict=True):
            factor = 1.0
            for idx in range(5):
                if bits[idx]:
                    p_yes, p_no = model.likelihoods[idx]
                    factor *= p_yes if state[idx] else p_no
            joint.append(base * factor)
        direct = _marginals_from_joint(model, joint)
        if direct is None:
            raise ValueError(f"Zero total mass for mask {fired}")
        ve = {p.name: p.posterior for p in infer(net, [], fired, priors_override={}).posteriors}
        for idx, name in enumerate(REPORTED_NODES):
            if abs(ve[name] - direct[idx]) > 0.0000500001:
                raise ValueError(f"VE disagreement on {name} for {fired}: {ve[name]} vs {direct[idx]}")
            checked += 1
    return checked


def _frechet_endpoints(model: CoupledProviderModel, i: int, j: int) -> tuple[tuple[float, float], ...]:
    out: list[tuple[float, float]] = []
    for xi, xj in ((0, 0), (0, 1), (1, 0), (1, 1)):
        u = model.likelihoods[i][0] if xi else model.likelihoods[i][1]
        v = model.likelihoods[j][0] if xj else model.likelihoods[j][1]
        out.append((max(0.0, u + v - 1.0), min(u, v)))
    return tuple(out)


def _coupled_marginals(
    priors: tuple[float, ...],
    model: CoupledProviderModel,
    flags: tuple[bool, bool, bool, bool, bool],
    pair: tuple[int, int],
    joint_table: tuple[float, float, float, float],
) -> tuple[float, float, float, float, float, float] | None:
    i, j = pair
    joint: list[float] = []
    for state, base in zip(_STATES_5, priors, strict=True):
        factor = joint_table[(state[i] << 1) | state[j]]
        for idx in range(5):
            if idx in pair or not flags[idx]:
                continue
            p_yes, p_no = model.likelihoods[idx]
            factor *= p_yes if state[idx] else p_no
        joint.append(base * factor)
    return _marginals_from_joint(model, joint)


def audit_cross_channel_shared_derivations() -> list[CrossChannelCase]:
    """Evaluate exact Frechet bounds for all four runtime shared-response pairs on minimal pair firings."""
    net = load_network()
    model = extract_coupled_model(net)
    priors = _prior_weights(model)
    rows: list[CrossChannelCase] = []
    for i, j, mechanism in CROSS_CHANNEL_SHARED_PAIRS:
        pair = (i, j)
        pair_names = (model.signals[i], model.signals[j])
        endpoints = _frechet_endpoints(model, i, j)
        indep_list = [
            (model.likelihoods[i][0] if xi else model.likelihoods[i][1])
            * (model.likelihoods[j][0] if xj else model.likelihoods[j][1])
            for xi, xj in ((0, 0), (0, 1), (1, 0), (1, 1))
        ]
        indep_table = (indep_list[0], indep_list[1], indep_list[2], indep_list[3])
        comono_table = (endpoints[0][1], endpoints[1][1], endpoints[2][1], endpoints[3][1])

        flags = tuple(k in pair for k in range(5))
        typed_flags = (flags[0], flags[1], flags[2], flags[3], flags[4])
        fired = tuple(model.signals[k] for k in range(5) if typed_flags[k])

        indep = _coupled_marginals(priors, model, typed_flags, pair, indep_table)
        comono = _coupled_marginals(priors, model, typed_flags, pair, comono_table)
        if indep is None or comono is None:
            raise ValueError(f"Unexpected zero mass on {fired}")

        vertex_vals: list[tuple[float, float, float, float, float, float]] = []
        undefined = 0
        for q00, q01, q10, q11 in product(*endpoints):
            res = _coupled_marginals(priors, model, typed_flags, pair, (q00, q01, q10, q11))
            if res is None:
                undefined += 1
            else:
                vertex_vals.append(res)

        for idx, name in enumerate(REPORTED_NODES):
            col = [v[idx] for v in vertex_vals]
            lo, hi = min(col), max(col)
            if not (lo - 1e-12 <= indep[idx] <= hi + 1e-12):
                raise ValueError(f"Independent posterior outside Frechet bounds for {name} on {fired}")
            if not isclose(comono[idx], max(lo, min(hi, comono[idx])), abs_tol=1e-12):
                raise ValueError(f"Comonotonic posterior outside Frechet bounds for {name} on {fired}")
            rows.append(
                CrossChannelCase(
                    mechanism=mechanism,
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
    checked = verify_exact_32_state_ve_agreement()
    print(f"Verified exact 32-state agreement with variable elimination across {checked} node-mask evaluations.")
    for case in audit_cross_channel_shared_derivations():
        delta_pp = (case.independent - case.comonotonic) * 100.0
        print(
            f"{case.mechanism:44s} | {case.target:30s} | indep={case.independent:.4f} "
            f"comono={case.comonotonic:.4f} (diff={delta_pp:+5.2f} pp) "
            f"frechet=[{case.lower:.4f}, {case.upper:.4f}]"
        )
