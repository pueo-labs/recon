# Uncertainty-band perturbation experiment (2026-06)

Historical experiment. The recorded measurements are unchanged. The current
[display rule](../docs/statistical-assurance.md#evidence-responsive-uncertainty-band)
uses Beta quantiles throughout. The December 14 sensitivity fix also preserves
interior likelihoods below 0.02 during nonzero perturbations. Do not attribute
the historical table to that implementation.

Harness: `validation/interval_coverage.py`. CI gate:
`tests/test_interval_coverage.py`. Synthetic-only, offline, fixed-seed, and free
to run.

## Question

In the June experiment, `interval_low` and `interval_high` used an 80 percent
evidence-responsive uncertainty band centered on the committed Bayesian model's
posterior. For posterior `p` and hand-set effective display mass `n_eff`, the
post-inference display uses `alpha = p * n_eff` and
`beta = (1 - p) * n_eff`. When both parameters are at least one, it uses central
80 percent Beta quantiles if they contain `p`; otherwise it uses a clamped
mean-centered normal approximation. This mixed rule ensures the reported mean
stays in the displayed band.

This experiment asks one finite sensitivity question:

> Under selected multiplicative perturbations of the evidence likelihoods, how
> often does the shipped model's band contain the perturbed model's conditional
> probability?

This is scenario containment. It is not:

- Bayesian credible interval coverage;
- frequentist confidence interval coverage;
- empirical coverage against real-world truth;
- a bound over all CPT, prior, dependence, or missingness uncertainty;
- evidence that the 80 percent nominal width has a calibrated interpretation.

## Method

For each perturbation level `delta`:

1. Copy the shipped network.
2. Scale each evidence likelihood and declarative `group_absence` value by an
   independently sampled factor in `[1 - delta, 1 + delta]`, clipped to the open
   unit interval.
3. Sample synthetic states and independent Bernoulli bindings. This stress
   generator can fire mutually exclusive bindings together and independently
   jittered columns need not sum to one. Its normalized factor calculations
   do not define a coherent categorical observation experiment. See the
   [separate normalized audit](../docs/evidence-sensitivity.md).
4. Run the shipped model on those observations.
5. Compute the perturbed network's conditional probability through the separate
   full-joint reference implementation.
6. Record whether the shipped uncertainty band contains that conditional.

At `delta = 0`, the perturbed world equals the shipped model, so total
containment is a construction sanity check. It is not validation evidence.

The harness also reports a fully observed Bernoulli diagnostic in which every
binding's fired or non-fired outcome is observed and every non-fire contributes
its complement. This is a nonfire-informative synthetic model, not a MAR
missing-data mechanism. The shipped policy ignores non-fire for hideable nodes.
That comparison measures a synthetic conditioning mismatch; it does not reveal
the real observation mechanism. Aggregate JSON retains the historical keys
`mar_coverage` and `mar_fired_coverage` only so recorded artifacts and consumers
remain readable. Those names do not assert MAR semantics.

## Recorded results

Configuration: seed 1729, 10 worlds, 300 samples per perturbation level.

| delta | worst node containment | worst fired containment | first node to degrade |
|---|---:|---:|---|
| 0.00 | 1.000 | 1.000 | none, construction row |
| 0.10 | 1.000 | 1.000 | none |
| 0.20 | 0.999 | 0.999 | `email_security_policy_enforcing` |
| 0.30 | 1.000 | 1.000 | none |
| 0.50 | 0.985 | 0.980 | `email_security_policy_enforcing` |
| 0.70 | 0.958 | 0.963 | `email_security_policy_enforcing`, `google_workspace_tenant` |

The non-monotone sampled rows are expected from finite random perturbation sets;
they are another reason not to read the table as a nested uncertainty bound.

At `delta = 0.2`, every recorded node exceeded 0.999 containment in this finite
scenario. At larger perturbations, the narrow policy-node band degraded first.
This establishes that the harness can detect at least some over-tightening and
that the historical band had substantial slack for the sampled scenarios. It does
not establish general parameter robustness.

## CI gate

The reduced gate uses three worlds and 80 samples at `delta = 0.2`:

- `delta = 0` must have total containment as a truth-path sanity check;
- `delta = 0.2` must meet the historical nominal 0.80 threshold for every node
  in the sampled scenario;
- `delta = 1.0` must make at least one node fall below total containment, proving
  the check can fail;
- hand-computed anchors check the fully observed Bernoulli likelihood path and empty-evidence
  enumeration.

The threshold is a regression contract for this experiment, not a statistical
coverage guarantee.

## Residual gaps

- Priors and CPT rows are not perturbed.
- Dependency groups and conditional-independence assumptions are fixed.
- Missingness policies are fixed.
- Perturbations are independent and multiplicative, not learned from data.
- A finite sampled set cannot establish worst-case bounds.
- The band remains centered on the potentially wrong shipped posterior.

The original product-quality ablation was [cancelled before collection](../docs/statistical-assurance.md#validation-that-remains-necessary). The
claim-robustness envelope proposed in `docs/correlation.md` addresses explicit
model sets and evidence transformations rather than reinterpreting this display
band.

## Post-#453 re-measurement (2026-12-22)

Following [#453](https://github.com/pueo-labs/recon/pull/453) (which replaced the
discontinuous normal-approximation fallback `_mean_centered_interval` for
boundary-skewed Betas with continuous exact Beta quantiles in
`src/recon_tool/bayesian_interval.py`, and scoped cross-source conflicts per
affected node) and [#462](https://github.com/pueo-labs/recon/pull/462), the
recorded 10 worlds x 300 samples sweep (`seed=1729`, `delta=0.20`) was rerun
against `v2.32.2` (`dcb1754a`) to resolve
[#508](https://github.com/pueo-labs/recon/issues/508):

| node | n | fired | cov | cov\|f | width |
|---|---:|---:|---:|---:|---:|
| `federated_identity` | 3000 | 760 | 0.973 | 0.895 | 0.441 |
| `email_security_policy_enforcing` | 3000 | 2100 | 0.994 | 0.992 | 0.163 |
| all other 7 nodes | 3000 | varies | 1.000 | 1.000 | - |

Differential comparison against the pre-`#453` `_mean_centered_interval`
fallback on the exact same 3,000 draws confirms the cause: when `federated_sso_hub`
fires, `(1 - posterior) * n_eff < 1.0`, so the old branch substituted a wider
mean-centered normal band (`mean_width=0.456`, `cov=1.000`, `cov|f=1.000`),
whereas the continuous exact Beta quantile produces `mean_width=0.441`,
`cov=0.973`, `cov|f=0.895`. Both remain well above the nominal 0.80 display
width and the 0.80 gated test floor in `tests/test_interval_coverage.py`. No
model weights or interval semantics changed.
