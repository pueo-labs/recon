"""Exact finite mathematical audit for all nine Bayesian nodes and per-slug fusion.

Covers the remaining previously unaudited analytical surfaces:
1. +/-20% normalized likelihood and CPT credal bounds vs the 80% Beta display band
   for ``cdn_fronting``, ``aws_hosting``, ``email_gateway_present``, and all eight
   parent-signal profiles of ``email_security_modern_provider``.
2. Exact operator prior sensitivity (``~/.recon/priors.yaml`` over ``[0.05, 0.85]``)
   and closed-form 0.50 crossover thresholds ``p0* = 1 / (1 + LR)`` across all six
   root nodes of the shipped network.
3. Exact additive Beta saturation curves and cross-source equivalence thresholds
   for ``recon_tool.fusion.compute_slug_posteriors``.
"""

from __future__ import annotations

from itertools import product
from math import ceil, fsum, isclose
from typing import NamedTuple

from recon_tool.bayesian import infer, load_network
from recon_tool.bayesian_models import BayesianNetwork
from recon_tool.fusion import SOURCE_PRIORS, SOURCE_WEIGHTS, compute_slug_posteriors
from recon_tool.models import EvidenceRecord
from validation.policy_sensitivity import cell_bounds

M365 = "m365_tenant"
GWS = "google_workspace_tenant"
GW = "email_gateway_present"
POLICY = "email_security_policy_enforcing"
MODERN = "email_security_modern_provider"
CDN = "cdn_fronting"
AWS = "aws_hosting"

ROOT_NODES: tuple[str, ...] = (M365, GWS, GW, POLICY, CDN, AWS)
ISOLATED_AND_GATEWAY_NODES: tuple[str, ...] = (CDN, AWS, GW)
MODERN_PARENTS: tuple[str, str, str] = (M365, GWS, GW)

_ROUND_TOL = 0.0000500001


class RootNodeCredalCase(NamedTuple):
    node: str
    fired: tuple[str, ...]
    posterior: float
    credal_low: float
    credal_high: float
    display_low: float
    display_high: float
    likelihood_ratio: float
    crossover_prior: float


class ModernProviderCredalCase(NamedTuple):
    fired: tuple[str, ...]
    posterior: float
    credal_low: float
    credal_high: float
    display_low: float
    display_high: float


class PriorSensitivityCase(NamedTuple):
    node: str
    scenario: str
    fired: tuple[str, ...]
    default_prior: float
    posterior_at_005: float
    posterior_at_default: float
    posterior_at_085: float
    effective_lr: float
    crossover_prior: float


class FusionSaturationRow(NamedTuple):
    source_type: str
    alpha_prior: float
    beta_prior: float
    weight: float
    scores_by_k: tuple[tuple[int, float], ...]
    k_to_reach_mx: int
    k_to_reach_userrealm: int
    k_to_reach_oidc: int


def _single_signal_params(net: BayesianNetwork, node_name: str) -> tuple[float, str, float, float]:
    node = net.get(node_name)
    if node.prior is None or node.parents or node.missingness != "hideable" or len(node.evidence) != 1:
        raise ValueError(f"Expected single-signal hideable root node for {node_name}")
    ev = node.evidence[0]
    return node.prior, ev.name, ev.likelihood_present, ev.likelihood_absent


def _bayes_binary(prior: float, yes: float, no: float) -> float:
    denom = prior * yes + (1.0 - prior) * no
    return prior * yes / denom


def _single_node_credal_range(prior: float, yes: float, no: float, delta: float) -> tuple[float, float]:
    yes_lo, yes_hi = cell_bounds((yes, 1.0 - yes), 0, delta)
    no_lo, no_hi = cell_bounds((no, 1.0 - no), 0, delta)
    return _bayes_binary(prior, yes_lo, no_hi), _bayes_binary(prior, yes_hi, no_lo)


def audit_root_node_credal_bounds(delta: float = 0.2) -> list[RootNodeCredalCase]:
    """Compute exact +/-delta normalized credal bounds for CDN, AWS, and email gateway."""
    net = load_network()
    rows: list[RootNodeCredalCase] = []
    for node_name in ISOLATED_AND_GATEWAY_NODES:
        prior, signal, yes, no = _single_signal_params(net, node_name)
        lr = yes / no
        crossover = 1.0 / (1.0 + lr)
        for is_fired in (False, True):
            fired = (signal,) if is_fired else ()
            posterior = _bayes_binary(prior, yes, no) if is_fired else prior
            if is_fired:
                lo, hi = _single_node_credal_range(prior, yes, no, delta)
            else:
                lo, hi = prior, prior
            res = infer(net, [], fired, priors_override={})
            observed = next(p for p in res.posteriors if p.name == node_name)
            if abs(observed.posterior - posterior) > _ROUND_TOL:
                msg = f"Inference disagreement on {node_name} ({fired}): {observed.posterior} vs {posterior}"
                raise ValueError(msg)
            rows.append(
                RootNodeCredalCase(
                    node=node_name,
                    fired=fired,
                    posterior=posterior,
                    credal_low=lo,
                    credal_high=hi,
                    display_low=observed.interval_low,
                    display_high=observed.interval_high,
                    likelihood_ratio=lr,
                    crossover_prior=crossover,
                )
            )
    return rows


def _modern_cpt_tuple(net: BayesianNetwork) -> tuple[float, ...]:
    mod_node = net.get(MODERN)
    if mod_node.parents != MODERN_PARENTS or mod_node.evidence:
        raise ValueError("email_security_modern_provider topology or evidence changed")
    return tuple(
        mod_node.cpt[f"{M365}={m},{GWS}={g},{GW}={gw}"] for m, g, gw in product(("absent", "present"), repeat=3)
    )


def _modern_marginal(parent_probs: tuple[float, float, float], cpt: tuple[float, ...]) -> float:
    pm, pg, pgw = parent_probs
    total = 0.0
    for idx, (m, g, gw) in enumerate(product((0, 1), repeat=3)):
        w_m = pm if m else 1.0 - pm
        w_g = pg if g else 1.0 - pg
        w_gw = pgw if gw else 1.0 - pgw
        total += w_m * w_g * w_gw * cpt[idx]
    return total


def audit_modern_provider_credal_bounds(delta: float = 0.2) -> list[ModernProviderCredalCase]:
    """Compute exact global +/-delta credal bounds across all 8 parent-signal combinations.

    Because the three parents (M365, GWS, gateway) are mutually independent given only
    their own direct signals, P(modern | E) is multilinear in (p_m, p_g, p_gw) and
    monotone increasing in every CPT entry q_k. Its exact global extrema over the
    11-parameter continuous credal set therefore occur at the 8 parent-box vertices
    paired with all-low or all-high CPT bounds.
    """
    net = load_network()
    cpt = _modern_cpt_tuple(net)
    cpt_lo = tuple(cell_bounds((q, 1.0 - q), 0, delta)[0] for q in cpt)
    cpt_hi = tuple(cell_bounds((q, 1.0 - q), 0, delta)[1] for q in cpt)
    parent_specs = tuple(_single_signal_params(net, name) for name in MODERN_PARENTS)

    rows: list[ModernProviderCredalCase] = []
    for bits in product((False, True), repeat=3):
        fired = tuple(spec[1] for spec, bit in zip(parent_specs, bits, strict=True) if bit)
        base_probs: list[float] = []
        boxes: list[tuple[float, float]] = []
        for (prior, _sig, yes, no), bit in zip(parent_specs, bits, strict=True):
            if bit:
                base_probs.append(_bayes_binary(prior, yes, no))
                boxes.append(_single_node_credal_range(prior, yes, no, delta))
            else:
                base_probs.append(prior)
                boxes.append((prior, prior))

        posterior = _modern_marginal((base_probs[0], base_probs[1], base_probs[2]), cpt)
        low_vals = [_modern_marginal((pm, pg, pgw), cpt_lo) for pm, pg, pgw in product(*boxes)]
        high_vals = [_modern_marginal((pm, pg, pgw), cpt_hi) for pm, pg, pgw in product(*boxes)]

        res = infer(net, [], fired, priors_override={})
        observed = next(p for p in res.posteriors if p.name == MODERN)
        if abs(observed.posterior - posterior) > _ROUND_TOL:
            raise ValueError(f"Inference disagreement on {MODERN} ({fired}): {observed.posterior} vs {posterior}")
        rows.append(
            ModernProviderCredalCase(
                fired=fired,
                posterior=posterior,
                credal_low=min(low_vals),
                credal_high=max(high_vals),
                display_low=observed.interval_low,
                display_high=observed.interval_high,
            )
        )
    return rows


def _policy_profile_lr(net: BayesianNetwork, fired: tuple[str, ...]) -> float:
    node = net.get(POLICY)
    ((group_name, grp_yes, grp_no),) = node.group_absence
    fired_set = set(fired)
    group_rules = [e for e in node.evidence if e.group == group_name]
    single_rules = [e for e in node.evidence if e.group is None]

    matched_group = [e for e in group_rules if e.name in fired_set]
    if matched_group:
        yes, no = matched_group[0].likelihood_present, matched_group[0].likelihood_absent
    else:
        yes, no = grp_yes, grp_no
    for ev in single_rules:
        if ev.name in fired_set:
            yes *= ev.likelihood_present
            no *= ev.likelihood_absent
        else:
            yes *= 1.0 - ev.likelihood_present
            no *= 1.0 - ev.likelihood_absent
    return yes / no


def _check_prior_row(
    net: BayesianNetwork,
    node_name: str,
    scenario: str,
    fired: tuple[str, ...],
    lr: float,
) -> PriorSensitivityCase:
    default_prior = net.get(node_name).prior
    if default_prior is None:
        raise ValueError(f"Expected root prior on {node_name}")
    evaluated: list[float] = []
    for p0 in (0.05, default_prior, 0.85):
        analytic = _bayes_binary(p0, lr, 1.0)
        res = infer(net, [], fired, priors_override={node_name: p0})
        observed = next(p for p in res.posteriors if p.name == node_name)
        if abs(observed.posterior - analytic) > _ROUND_TOL:
            raise ValueError(f"Prior sweep disagreement on {node_name} at p0={p0}: {observed.posterior} vs {analytic}")
        evaluated.append(analytic)
    return PriorSensitivityCase(
        node=node_name,
        scenario=scenario,
        fired=fired,
        default_prior=default_prior,
        posterior_at_005=evaluated[0],
        posterior_at_default=evaluated[1],
        posterior_at_085=evaluated[2],
        effective_lr=lr,
        crossover_prior=1.0 / (1.0 + lr),
    )


def audit_operator_prior_sensitivity() -> list[PriorSensitivityCase]:
    """Audit ~/.recon/priors.yaml sensitivity across [0.05, 0.85] for all six root nodes."""
    net = load_network()
    rows: list[PriorSensitivityCase] = []
    for node_name in (M365, GWS, GW, CDN, AWS):
        _prior, signal, yes, no = _single_signal_params(net, node_name)
        rows.append(_check_prior_row(net, node_name, "no signals", (), 1.0))
        rows.append(_check_prior_row(net, node_name, f"{signal} only", (signal,), yes / no))

    policy_profiles: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("all declarative signals absent", ()),
        ("dmarc_quarantine only (SPF/MTA-STS absent)", ("dmarc_quarantine",)),
        ("dmarc_reject only (SPF/MTA-STS absent)", ("dmarc_reject",)),
        ("dmarc_reject + spf_strict (MTA-STS absent)", ("dmarc_reject", "spf_strict")),
    )
    for label, fired in policy_profiles:
        lr = _policy_profile_lr(net, fired)
        rows.append(_check_prior_row(net, POLICY, label, fired, lr))
    return rows


def _k_for_target(alpha: float, beta: float, weight: float, target: float) -> int:
    """Smallest integer k >= 1 such that (alpha + k*weight) / (alpha + beta + k*weight) >= target."""
    needed = (target * (alpha + beta) - alpha) / ((1.0 - target) * weight)
    if needed <= 1.0:
        return 1
    k = ceil(needed - 1e-12)
    while (alpha + k * weight) / (alpha + beta + k * weight) + 1e-12 < target:
        k += 1
    return k


def audit_fusion_saturation(counts: tuple[int, ...] = (1, 2, 3, 5, 10, 12)) -> list[FusionSaturationRow]:
    """Verify exact additive Beta saturation and cross-source equivalences in fusion.py."""
    mx_one = (SOURCE_PRIORS["MX"][0] + SOURCE_WEIGHTS["MX"]) / (
        SOURCE_PRIORS["MX"][0] + SOURCE_PRIORS["MX"][1] + SOURCE_WEIGHTS["MX"]
    )
    userrealm_one = (SOURCE_PRIORS["USERREALM"][0] + SOURCE_WEIGHTS["USERREALM"]) / (
        SOURCE_PRIORS["USERREALM"][0] + SOURCE_PRIORS["USERREALM"][1] + SOURCE_WEIGHTS["USERREALM"]
    )
    oidc_one = (SOURCE_PRIORS["OIDC"][0] + SOURCE_WEIGHTS["OIDC"]) / (
        SOURCE_PRIORS["OIDC"][0] + SOURCE_PRIORS["OIDC"][1] + SOURCE_WEIGHTS["OIDC"]
    )

    rows: list[FusionSaturationRow] = []
    for source_type, (alpha, beta) in SOURCE_PRIORS.items():
        weight = SOURCE_WEIGHTS[source_type]
        scored: list[tuple[int, float]] = []
        prev = 0.0
        for k in counts:
            analytic = (alpha + k * weight) / (alpha + beta + k * weight)
            if analytic <= prev:
                raise ValueError(f"Expected strict monotonic growth for {source_type} at k={k}")
            prev = analytic
            evidence = tuple(
                EvidenceRecord(source_type, f"synthetic-{source_type.lower()}-{idx}.invalid", "Synthetic", "synthetic")
                for idx in range(k)
            )
            ((_, runtime_score),) = compute_slug_posteriors(evidence)
            if not isclose(runtime_score, round(analytic, 4), abs_tol=1e-12):
                raise ValueError(f"fusion.py disagreement on {source_type} k={k}: {runtime_score} vs {analytic}")
            scored.append((k, analytic))
        rows.append(
            FusionSaturationRow(
                source_type=source_type,
                alpha_prior=alpha,
                beta_prior=beta,
                weight=weight,
                scores_by_k=tuple(scored),
                k_to_reach_mx=_k_for_target(alpha, beta, weight, mx_one),
                k_to_reach_userrealm=_k_for_target(alpha, beta, weight, userrealm_one),
                k_to_reach_oidc=_k_for_target(alpha, beta, weight, oidc_one),
            )
        )
    return rows


def verify_multi_source_equivalences() -> tuple[float, float, float]:
    """Confirm exact cross-source score ties between distinct additive combinations."""
    ten_txt = tuple(EvidenceRecord("TXT", f"tok-{i}", "Synthetic", "alpha") for i in range(10))
    one_ur = (EvidenceRecord("USERREALM", "Federated", "Synthetic", "alpha"),)
    twelve_txt = tuple(EvidenceRecord("TXT", f"tok-{i}", "Synthetic", "alpha") for i in range(12))
    mx_plus_two_txt = (
        EvidenceRecord("MX", "10 mx.alpha.invalid", "Synthetic", "alpha"),
        EvidenceRecord("TXT", "tok-0", "Synthetic", "alpha"),
        EvidenceRecord("TXT", "tok-1", "Synthetic", "alpha"),
    )
    one_oidc = (EvidenceRecord("OIDC", "tenant-id", "Synthetic", "alpha"),)

    ((_, s_ten_txt),) = compute_slug_posteriors(ten_txt)
    ((_, s_one_ur),) = compute_slug_posteriors(one_ur)
    ((_, s_twelve_txt),) = compute_slug_posteriors(twelve_txt)
    ((_, s_mx_two_txt),) = compute_slug_posteriors(mx_plus_two_txt)
    ((_, s_one_oidc),) = compute_slug_posteriors(one_oidc)
    if s_ten_txt != s_one_ur or not (s_twelve_txt == s_mx_two_txt == s_one_oidc):
        raise ValueError("Cross-source fusion equivalence check failed")
    return s_ten_txt, s_twelve_txt, fsum((s_ten_txt, s_twelve_txt)) / 2.0


if __name__ == "__main__":
    print("=== Isolated and gateway root node +/-20% credal bounds ===")
    for row in audit_root_node_credal_bounds():
        print(
            f"{row.node:22s} | fired={row.fired!s:32s} | post={row.posterior:.4f} "
            f"credal=[{row.credal_low:.4f}, {row.credal_high:.4f}] "
            f"beta80=[{row.display_low:.4f}, {row.display_high:.4f}] p0*={row.crossover_prior:.4f}"
        )

    print("\n=== email_security_modern_provider +/-20% credal bounds (all 8 parent masks) ===")
    for mrow in audit_modern_provider_credal_bounds():
        print(
            f"fired={mrow.fired!s:78s} | post={mrow.posterior:.4f} "
            f"credal=[{mrow.credal_low:.4f}, {mrow.credal_high:.4f}] "
            f"beta80=[{mrow.display_low:.4f}, {mrow.display_high:.4f}]"
        )

    print("\n=== Operator prior sensitivity [0.05, 0.85] across all 6 root nodes ===")
    for prow in audit_operator_prior_sensitivity():
        print(
            f"{prow.node:32s} | {prow.scenario:44s} | p05={prow.posterior_at_005:.4f} "
            f"def({prow.default_prior:.2f})={prow.posterior_at_default:.4f} "
            f"p85={prow.posterior_at_085:.4f} | LR={prow.effective_lr:6.2f} p0*={prow.crossover_prior:.4f}"
        )

    print("\n=== fusion.py additive Beta saturation and equivalence thresholds ===")
    for frow in audit_fusion_saturation():
        scores = " ".join(f"k{k}={v:.4f}" for k, v in frow.scores_by_k)
        print(
            f"{frow.source_type:14s} ({frow.alpha_prior:3.1f},{frow.beta_prior:3.1f},w={frow.weight:3.1f}) | "
            f"{scores} | >=MX:{frow.k_to_reach_mx:2d} "
            f">=UR:{frow.k_to_reach_userrealm:2d} >=OIDC:{frow.k_to_reach_oidc:2d}"
        )
    s_ur, s_oidc, _ = verify_multi_source_equivalences()
    print(f"Verified exact ties: 10*TXT == 1*USERREALM ({s_ur:.4f}); 12*TXT == MX+2*TXT == 1*OIDC ({s_oidc:.4f}).")
