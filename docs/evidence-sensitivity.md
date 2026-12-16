# How much can one assumption change the answer?

Offline review, 2026-12-14. The calculations use the v2.27.10 model and graph
implementation. They change no decisions in the CLI or server.

**Read the public evidence first.** A published policy is observable. The
chance that a model assigns to a claim depends on its assumptions. Two
names on a certificate share an observation. One broad certificate can
account for every apparent connection between otherwise unrelated groups.

## Email policy under two kinds of uncertainty

The [model](../src/recon_tool/data/bayesian_network.yaml) gives the isolated
email-policy node a prior of 0.62. Let $Y$ denote that node and $e$ a
particular combination of public observations. For likelihoods
$a=P(e\mid Y=1)$ and $b=P(e\mid Y=0)$, direct Bayes gives

$$
m=0.62a+0.38b,\qquad p=\frac{0.62a}{m}.
$$

When $m=0$ the conditional probability is undefined. Exclude that combination
of parameters for this observation. A failed source contributes a factor of
one in both states. It is different from a successful observation of neither
enforcing DMARC outcome.

DMARC has three observed outcomes (reject, quarantine, neither). Strict SPF
and MTA-STS enforce each have two. Allowing each unit to be unavailable
gives $4\times3\times3=36$ cases, including 12 fully observed ones. The
[finite audit](../validation/policy_sensitivity.py) compares direct Bayes
with variable elimination to four-decimal output precision. Within **each**
of the eight availability masks, predictive mass sums to one and
$\sum_e m(e)p(e)=0.62$. Pooling masks as if they were observations from a
single distribution would count that mass eight times.

### Change parameters while keeping independence

Allow every outcome probability in each conditional column to move by at
most 20 percent of its own value, keeping each column normalized. Include
the complementary outcomes. For a cell $x$, the largest feasible movement
in either direction is

$$
r=0.2\min(x,1-x).
$$

The cell can move by $0.2x$, but the other cells together can absorb only
$0.2(1-x)$. Distributing the offset in proportion to their masses attains
the smaller limit. For example, 0.86 can range from 0.832 to 0.888.
With separate columns and independent units, multiply the lower or upper
cell limits for each observed unit. The smallest posterior combines the
lower $a$ with the upper $b$. Reverse them for the largest. Different rows
can require different parameters.

**Five of 36 cases** extend beyond the displayed Beta band, including four of
12 fully observed cases, allowing 0.00005 for rounding. For reject, strict SPF
and MTA-STS enforce, the mean is 0.9966, the displayed band is
[0.9966, 1.0000], and the sensitivity range is [0.9897, 0.9989].
Three of 36 ranges cross 0.5. These are unweighted case counts. They give
neither a real-world error rate nor an estimate of interval coverage.

### Change dependence while keeping marginals

For [#461](https://github.com/pueo-labs/recon/issues/461), retain the prior
and DMARC column, keeping DMARC conditionally separate. Within each state,
let $u$ and $v$ be the MTA-STS and strict SPF probabilities. A joint table
has cells $(q,u-q,v-q,1-u-v+q)$ in the order both, MTA-STS only, SPF only,
neither. Nonnegativity gives the sharp
[Frechet bounds](https://doi.org/10.1007/s42519-021-00231-x)
$\max(0,u+v-1)\le q\le\min(u,v)$. The product $q=uv$ recovers the original
independent calculation. The endpoint tables below preserve the same marginals.

| State | Both | MTA-STS only | SPF only | Neither |
|---|---:|---:|---:|---:|
| Present, low | 0 | 0.06 | 0.53 | 0.41 |
| Present, high | 0.06 | 0 | 0.47 | 0.47 |
| Absent, low | 0 | 0.01 | 0.27 | 0.72 |
| Absent, high | 0.01 | 0 | 0.26 | 0.73 |

For each outcome the likelihood is affine in each state's $q$. Monotonicity
of Bayes in the two likelihoods lets us check just four endpoint combinations,
skipping zero-mass combinations. Sum across any unavailable unit before
conditioning. With either supporting unit unavailable, the remaining
marginal is fixed and the dependence effect vanishes.

**Nine of 36 ranges cross 0.5.** Eight span [0, 1] because the boundary tables
allow the observed outcome to have zero probability in either state. Strictly
positive tables can approach those extremes. The ninth has DMARC unavailable
and both supporting observations successfully negative. Its range is
[0.4782, 0.5158]. None of this changes a published declaration. No evidence
here establishes that the extreme dependencies occur in practice.

## Coupled identity subgraph under parameter and shared-response uncertainty

The email-policy node above is an isolated root. The shipped
[identity subgraph](../src/recon_tool/data/bayesian_network.yaml) couples four
binary hideable nodes: $M$ (`m365_tenant`, prior 0.30) and $G$
(`google_workspace_tenant`, prior 0.25) feed $F$ (`federated_identity`), which
in turn feeds $O$ (`okta_idp`). Each node binds one binary role-bearing signal
($m$, $g$, $f$, $o$) under the hideable absence convention (an unfired signal
contributes likelihood ratio 1). That gives $2^4=16$ fired-signal subsets and
64 query-node pairs. The
[coupled identity audit](../validation/identity_sensitivity.py) cross-checks
exact 16-state latent-joint summation against variable elimination to
four-decimal output precision across all 64 pairs.

### Vary CPT and likelihood columns together

Hold the root priors fixed ($0.30$ and $0.25$) and allow every conditional
probability column in the six CPT entries ($P(F=1\mid M,G)$ and $P(O=1\mid F)$)
and every active fired-signal likelihood column to move by at most
$r=0.2\min(x,1-x)$ while remaining normalized in $(0,1)$. Holding all other
coordinates fixed, any marginal posterior $P(X=1\mid E)$ is a ratio of positive
affine functions in each binary CPT entry and in each active signal's
likelihood ratio $L_{k,1}/L_{k,0}$. Because a positive affine ratio is monotone
on any closed interval, the exact global minimum and maximum over the full
parameter hyperrectangle are attained at vertices of the independent interval
box (at most $2^{6+4}=1{,}024$ vertices per query, with no sampling).

**Three of 64 cases** extend beyond the shipped Beta display band (all three on
`federated_identity` when three or four identity signals fire together, where
the Beta lower edge sits near 0.991 to 0.995 while the 20 percent credal lower
bound reaches 0.980 to 0.987). **Seven of 64 cases** cross 0.5, including four
on `m365_tenant` driven by backward belief propagation from `federated_identity`
or `okta_idp`: observing `okta_idp_observed` alone raises `m365_tenant` from
0.3000 to 0.4979, with a credal range of [0.4075, 0.5968].

| Fired signals | Target node | Posterior | 20% credal range | Displayed Beta band |
|---|---|---:|---|---|
| none | `federated_identity` | 0.2420 | [0.1936, 0.2904] | [0.0313, 0.5250] |
| `okta_idp_observed` | `m365_tenant` | 0.4979 | [0.4075, 0.5968] | [0.1940, 0.8024] |
| `okta_idp_observed` | `federated_identity` | 0.7908 | [0.6585, 0.8783] | [0.5213, 0.9803] |
| `federated_sso_hub`, `okta_idp_observed` | `federated_identity` | 0.9855 | [0.9659, 0.9940] | [0.9648, 1.0000] |
| `m365_tenant_observed`, `federated_sso_hub`, `okta_idp_observed` | `federated_identity` | 0.9941 | [0.9844, 0.9979] | [0.9941, 1.0000] |

### Vary shared-response dependence at fixed marginals

As documented in
[shared-response characterization](shared-response-characterization.md), one
public identity-discovery HTTP response often emits two model signals together:
one federated redirect naming Okta emits `federated_sso_hub` and
`okta_idp_observed`, and one federated Microsoft GetUserRealm response emits
`m365_tenant_observed` and `federated_sso_hub`. The shipped model multiplies
their single-signal likelihoods as conditionally independent units.

Hold each signal's single-node marginals $u_{x_i}=P(s_i=1\mid X_i=x_i)$ and
$v_{x_j}=P(s_j=1\mid X_j=x_j)$ fixed for every joint state
$(x_i,x_j)\in\lbrace 0,1\rbrace^2$. Frechet-Hoeffding nonnegativity bounds the
joint firing probability to

$$
\max(0,u_{x_i}+v_{x_j}-1)\le q(x_i,x_j)\le\min(u_{x_i},v_{x_j}).
$$

Evaluating all $2^4=16$ endpoint tables (zero undefined vertices across all 32
applicable query-node pairs) separates two distinct quantities: the unrestricted
Frechet range and the **comonotonic** (all-upper-Frechet) point
$q(x_i,x_j)=\min(u_{x_i},v_{x_j})$, which models complete positive coupling
where the rarer signal always co-fires with the commoner signal from the same
response.

| Shared-response pair | Target node | Independent | Comonotonic | Frechet range |
|---|---|---:|---:|---|
| `federated_sso_hub`, `okta_idp_observed` | `federated_identity` | 0.9855 | 0.8182 | [0.7958, 1.0000] |
| `federated_sso_hub`, `okta_idp_observed` | `okta_idp` | 0.9407 | 0.7801 | [0.7632, 1.0000] |
| `federated_sso_hub`, `okta_idp_observed` | `m365_tenant` | 0.5681 | 0.5078 | [0.4997, 0.5733] |
| `m365_tenant_observed`, `federated_sso_hub` | `m365_tenant` | 0.9717 | 0.8636 | [0.8489, 1.0000] |
| `m365_tenant_observed`, `federated_sso_hub` | `federated_identity` | 0.9342 | 0.8313 | [0.8196, 1.0000] |

Unlike the email-policy table, the identity subgraph never collapses to [0, 1]
because both positive-state marginals exceed 0.90. Even so, counting one shared
redirect as two conditionally independent observations inflates
`federated_identity` by 16.7 percentage points and `okta_idp` by 16.1 percentage
points relative to the comonotonic single-response law, and shifts
`m365_tenant` across 0.5 at the lower Frechet endpoint (1 of 32 cases).

### Cross-channel shared derivations and modern-provider propagation

Extending exact latent-joint summation from the four-node identity subgraph to
the full six-node coupled component ($M$, $G$, `email_gateway_present`, $F$,
$O$, and the evidence-free child `email_security_modern_provider`, $2^5=32$
latent states) tests how all four runtime shared-response pairs from
`signals_from_tenant_info()` propagate beyond identity nodes into the modern
email-provider posterior. The
[cross-channel audit](../validation/cross_channel_sensitivity.py) checks exact
32-state agreement with variable elimination across all 192 node-mask
evaluations (zero undefined vertices across all $2^4=16$ Frechet endpoint
tables per pair):

| Shared-response mechanism | Signal pair | Target node | Independent | Comonotonic | Inflation (pp) | Frechet range |
|---|---|---|---:|---:|---:|---|
| GetUserRealm Federated response | `m365_tenant_observed`, `federated_sso_hub` | `m365_tenant` | 0.9717 | 0.8636 | +10.81 | [0.8489, 1.0000] |
| GetUserRealm Federated response | `m365_tenant_observed`, `federated_sso_hub` | `federated_identity` | 0.9342 | 0.8313 | +10.29 | [0.8196, 1.0000] |
| GetUserRealm Federated response | `m365_tenant_observed`, `federated_sso_hub` | `email_security_modern_provider` | 0.9479 | 0.8805 | +6.74 | [0.8721, 0.9590] |
| Google Identity non-Okta Federated | `google_workspace_tenant_observed`, `federated_sso_hub` | `google_workspace_tenant` | 0.9330 | 0.7627 | +17.03 | [0.7297, 1.0000] |
| Google Identity non-Okta Federated | `google_workspace_tenant_observed`, `federated_sso_hub` | `federated_identity` | 0.9141 | 0.7482 | +16.58 | [0.7178, 1.0000] |
| Google Identity non-Okta Federated | `google_workspace_tenant_observed`, `federated_sso_hub` | `email_security_modern_provider` | 0.9407 | 0.8331 | +10.76 | [0.8154, 0.9612] |
| Google Identity Okta redirect (dedup) | `google_workspace_tenant_observed`, `okta_idp_observed` | `google_workspace_tenant` | 0.9295 | 0.6701 | +25.94 | [0.6158, 1.0000] |
| Google Identity Okta redirect (dedup) | `google_workspace_tenant_observed`, `okta_idp_observed` | `okta_idp` | 0.8562 | 0.6173 | +23.89 | [0.5801, 1.0000] |
| Google Identity Okta redirect (dedup) | `google_workspace_tenant_observed`, `okta_idp_observed` | `federated_identity` | 0.8749 | 0.6705 | +20.44 | [0.6427, 0.9751] |
| Google Identity Okta redirect (dedup) | `google_workspace_tenant_observed`, `okta_idp_observed` | `email_security_modern_provider` | 0.9376 | 0.7885 | +14.91 | [0.7603, 0.9611] |
| Federated + Okta redirect pair | `federated_sso_hub`, `okta_idp_observed` | `federated_identity` | 0.9855 | 0.8182 | +16.73 | [0.7958, 1.0000] |
| Federated + Okta redirect pair | `federated_sso_hub`, `okta_idp_observed` | `email_security_modern_provider` | 0.8197 | 0.7604 | +5.93 | [0.7525, 0.8249] |

Two structural properties stand out. First, even after the Google Identity
deduplication rule suppresses `federated_sso_hub` on an Okta redirect, the
single redirect still emits both `google_workspace_tenant_observed` and
`okta_idp_observed`, inflating `google_workspace_tenant` by +25.94 percentage
points, `okta_idp` by +23.89 percentage points, `federated_identity` by +20.44
percentage points, and the downstream `email_security_modern_provider` node by
+14.91 percentage points relative to the comonotonic law. Second,
`email_gateway_present` remains invariant at its exact prior (`0.1800`, Frechet
range `[0.1800, 0.1800]`, 0.00 pp shift) across all four pairs because
`email_security_modern_provider` is an unobserved collider that d-separates the
gateway root from the identity subgraph. Runtime adapter checks in
[the cross-channel tests](../tests/test_cross_channel_sensitivity.py) also
verify that `cdn_cname_observed` and `aws_endpoint_cname_observed` remain
strictly disjoint on slugs, bare TXT, NS, and CAA records fire zero signals,
and degraded `dns:dmarc`, `dns:apex_txt`, and `dns:mta_sts` lookups withhold
policy signals rather than treating collection failure as absence.

### End-to-end worked trace across three regimes

Consider one synthetic domain (`alpha.invalid`) under three distinct public
observation regimes to see how the deterministic catalog, the four-state claim
contract, and the Bayesian diagnostic stay separated:

1. **Observed federated redirect naming Okta:** DNS and identity discovery
   succeed and return a federated redirect to an Okta host, emitting
   `federated_sso_hub` and `okta_idp_observed`. The claim contract records
   observed federation and Okta redirect indicators; the shipped independent
   model computes `federated_identity = 0.9855` ([0.9648, 1.0000]) and
   `okta_idp = 0.9407` ([0.8182, 0.9999]), while the shared-response audit
   above cautions that single-response coupling lowers those figures to 0.8182
   and 0.7801.
2. **Identity-discovery failure (degraded source):** Identity discovery times
   out and DNS shows no role-bearing identity signal. No identity signal fires,
   the claim contract reports the identity channel unavailable rather than
   confirmed absent, and the hideable-node LR = 1 convention leaves
   `m365_tenant = 0.3000`, `federated_identity = 0.2420`, and
   `okta_idp = 0.0764` unchanged at their priors.
3. **Planted verification TXT token only:** The apex publishes an `okta-verify=`
   TXT token with no federated redirect or identity-host CNAME. The catalog
   records the public verification indicator in `Services`, but the Bayesian
   adapter emits neither `federated_sso_hub` nor `okta_idp_observed` from a
   bare verification TXT record. Every identity node remains at its exact prior
   (0.3000, 0.2420, 0.0764), separating stale or planted administrative tokens
   from role-bearing identity evidence.

## Full nine-node credal bounds, prior sensitivity, and per-slug saturation

The [full-network and fusion audit](../validation/full_network_sensitivity.py)
completes exact finite sensitivity coverage across all remaining nodes of the
nine-node Bayesian network (`cdn_fronting`, `aws_hosting`,
`email_gateway_present`, and `email_security_modern_provider`), sweeps local
operator prior overrides (`priors.yaml` in recon's resolved config directory,
XDG config dir or legacy `~/.recon/priors.yaml`) across all six root nodes,
and derives closed-form saturation and cross-source equivalence thresholds for
`recon_tool.fusion.compute_slug_posteriors()`.

### Remaining root nodes and modern-provider credal bounds

Applying the same normalized +/-20 percent cell-perturbation class to
`cdn_fronting`, `aws_hosting`, and `email_gateway_present`, and evaluating the
exact global extrema of `email_security_modern_provider` across all 11 continuous
parameters (eight CPT cells plus three parent signal likelihoods, attained
exactly at the $2^3=8$ parent-posterior box vertices by multilinearity), shows
that every normalized credal interval stays strictly inside the shipped 80
percent Beta display band:

| Node and fired signal profile | Posterior | +/-20% credal range | 80% Beta display band |
|---|---:|---|---|
| `cdn_fronting` (`cdn_cname_observed`) | 0.9617 | [0.9536, 0.9696] | [0.8771, 1.0000] |
| `aws_hosting` (`aws_endpoint_cname_observed`) | 0.9189 | [0.9011, 0.9362] | [0.7673, 0.9994] |
| `email_gateway_present` (`email_gateway_mx_observed`) | 0.9081 | [0.8895, 0.9266] | [0.7444, 0.9988] |
| `email_security_modern_provider` (no parent signals) | 0.5563 | [0.5451, 0.5676] | [0.2464, 0.8498] |
| `email_security_modern_provider` (`email_gateway_mx_observed`) | 0.8690 | [0.8437, 0.8946] | [0.6498, 0.9970] |
| `email_security_modern_provider` (`google_workspace_tenant_observed`) | 0.8976 | [0.8771, 0.9181] | [0.7063, 0.9992] |
| `email_security_modern_provider` (`m365_tenant_observed`) | 0.9192 | [0.9028, 0.9354] | [0.7548, 0.9998] |
| `email_security_modern_provider` (all three parent signals) | 0.9831 | [0.9778, 0.9877] | [0.9602, 1.0000] |

The widest normalized credal spread on `email_security_modern_provider` is 5.09
percentage points (gateway-only, `[0.8437, 0.8946]`), well inside its 34.72
percentage-point display band (`[0.6498, 0.9970]`).

### Operator prior sensitivity across all six root nodes

For a root node whose observed signal profile carries net likelihood ratio
$\mathrm{LR}=P(E\mid H=1)/P(E\mid H=0)$, the posterior crosses 0.50 at the
exact prior threshold $p_0^*=1/(1+\mathrm{LR})$. Sweeping local
local `priors.yaml` overrides across $p_0\in[0.05,0.85]$ (cross-checked
against `bayesian.infer()`):

| Root node and evidence profile | Default $p_0$ | $P(H\mid E)$ at $p_0=0.05$ | At default | At $p_0=0.85$ | Effective LR | Crossover $p_0^*$ |
|---|---:|---:|---:|---:|---:|---:|
| `m365_tenant` (`m365_tenant_observed`) | 0.30 | 0.6250 | 0.9314 | 0.9945 | 31.67 | 0.0306 |
| `google_workspace_tenant` (`google_workspace_tenant_observed`) | 0.25 | 0.5476 | 0.8846 | 0.9924 | 23.00 | 0.0417 |
| `email_gateway_present` (`email_gateway_mx_observed`) | 0.18 | 0.7031 | 0.9081 | 0.9961 | 45.00 | 0.0217 |
| `cdn_fronting` (`cdn_cname_observed`) | 0.45 | 0.6174 | 0.9617 | 0.9943 | 30.67 | 0.0316 |
| `aws_hosting` (`aws_endpoint_cname_observed`) | 0.40 | 0.4722 | 0.9189 | 0.9897 | 17.00 | 0.0556 |
| `email_security_policy_enforcing` (all absent) | 0.62 | 0.0012 | 0.0368 | 0.1170 | 0.02 | 0.9771 |
| `email_security_policy_enforcing` (`dmarc_quarantine` only) | 0.62 | 0.1043 | 0.7830 | 0.9261 | 2.21 | 0.3114 |
| `email_security_policy_enforcing` (`dmarc_reject` only) | 0.62 | 0.3275 | 0.9379 | 0.9813 | 9.25 | 0.0976 |
| `email_security_policy_enforcing` (`dmarc_reject` + `spf_strict`) | 0.62 | 0.5975 | 0.9787 | 0.9938 | 28.20 | 0.0342 |

Two boundary behaviors matter for local prior overrides. Among hideable
single-signal nodes, `aws_hosting` has the lowest likelihood ratio (`17.0`), so
lowering its prior to `0.05` moves even a fired `aws_endpoint_cname_observed`
posterior below `0.50` (`0.4722`). On the declarative policy node, observed
absence of strict SPF and MTA-STS reduces the net likelihood ratio of
`dmarc_quarantine` alone to `2.21` ($p_0^*=0.3114$) and `dmarc_reject` alone to
`9.25` ($p_0^*=0.0976$), so aggressively low prior overrides flip single-control
enforcement posteriors below `0.50`.

### Per-slug additive Beta saturation and cross-source equivalences

In `recon_tool.fusion.compute_slug_posteriors()`, each distinct
`(slug, source_type, raw_value)` adds positive mass $w_s$ while holding
$\beta_s$ fixed at the strongest observed source prior:

$$
\mu(s, k) = \frac{\alpha_s + k w_s}{\alpha_s + \beta_s + k w_s}.
$$

Because $\beta_s$ never increases, scores are strictly monotone in $k$ toward
$1.0$ with no disconfirming likelihood term. Repeated copies of an identical
`(slug, source_type, raw_value)` add zero weight, whereas distinct values from
weaker channels eventually match or exceed single strong identity or routing
observations:

| Source type | Prior $(\alpha, \beta)$ and weight $w$ | $k=1$ | $k=5$ | $k=10$ | $k$ to reach 1 `MX` (0.8889) | $k$ to reach 1 `USERREALM` (0.9048) | $k$ to reach 1 `OIDC` (0.9167) |
|---|---|---:|---:|---:|---:|---:|---:|
| `OIDC`, `HTTP` | (8.0, 1.0), $w=3.0$ | 0.9167 | 0.9583 | 0.9744 | 1 | 1 | 1 |
| `USERREALM` | (7.0, 1.0), $w=2.5$ | 0.9048 | 0.9512 | 0.9697 | 1 | 1 | 2 |
| `DKIM` | (6.0, 1.0), $w=2.5$ | 0.8947 | 0.9487 | 0.9688 | 1 | 2 | 2 |
| `MX` | (6.0, 1.0), $w=2.0$ | 0.8889 | 0.9412 | 0.9630 | 1 | 2 | 3 |
| `TXT`, `NS`, `SRV` | (4.0, 2.0), $w=1.5$ | 0.7333 | 0.8519 | 0.9048 | 8 | 10 | 12 |
| `DMARC_RUA`, `SUBDOMAIN_TXT` | (3.0, 2.0), $w=1.5$ | 0.6923 | 0.8400 | 0.9000 | 9 | 11 | 13 |
| `CAA` | (4.0, 2.0), $w=1.0$ | 0.7143 | 0.8182 | 0.8750 | 12 | 15 | 18 |
| `SPF` | (3.0, 2.0), $w=1.0$ | 0.6667 | 0.8000 | 0.8667 | 13 | 16 | 19 |
| `CNAME` | (2.0, 2.0), $w=1.0$ | 0.6000 | 0.7778 | 0.8571 | 14 | 17 | 20 |
| `A` | (2.0, 2.0), $w=0.5$ | 0.5556 | 0.6923 | 0.7778 | 28 | 34 | 40 |

Exact multi-source ties illustrate why `slug_confidences` must be read as an
evidence-strength summary rather than a calibrated probability: ten distinct
`TXT` records tie one `USERREALM` response (`0.9048`), and twelve distinct
`TXT` records or `1 MX + 2 TXT` tie one `OIDC` tenant-ID response (`0.9167`).

## One broad certificate

The [preregistration](https://github.com/pueo-labs/recon/issues/459#issuecomment-7702084556)
fixes 12 synthetic hosts. A covers 0 through 2, B covers 3 through 5, and H
covers everyone. Hosts 6 through 11 are unrelated singletons. A nomination is
a pair put in the same community. There are six positive pairs and 60 negative
pairs by construction. Keep all 12 hosts when removing witnesses.

The [comparison](../validation/ct_projection.py) uses the shipped per-component
Louvain routine and seed 1729 throughout. Each distinct SAN set of size $k$
contributes either one per pair or $1/\binom{k}{2}$ per pair. The third arm
connects each host directly to the witness with weight one and counts only
host co-membership. It uses ordinary modularity on a two-mode graph.
The unit arm must match the public cluster report on these uncapped fixtures.

| Input | Unit clique false pairs | Fixed total mass false pairs | Incidence false pairs |
|---|---:|---:|---:|
| H, A, B | 33 | 15 | 15 |
| Repeat H | 33 | 15 | 15 |
| Remove A | 33 | 33 | 33 |
| Remove H | 0 | 0 | 0 |

Every arm retained all six true pairs in these four cases. H alone supports
all 15 pairs among the singletons. The unit arm also grouped A with those six
hosts, adding 18 false pairs. Removing A added those same 18 pairs to the
other two arms. The three within-A pairs then relied on H alone in all arms.
Repeating H changed occurrence counts without adding a distinct witness.
Removing H left only the two triples.

As a degree-preserving reference, keep H and enumerate all ten unordered
splits of hosts 0 through 5 into triples. The original is one split. Each
other split recovered two true pairs and nominated 37 false pairs for unit
weight or 19 for each alternative. This tiny reference cannot establish
population performance or select a production algorithm.

## The cost of withholding a grouping

The [second preregistration](https://github.com/pueo-labs/recon/issues/460#issuecomment-7702526260)
uses separate fixtures. Withhold an entire displayed group on construction
clipping or if any member pair lacks two distinct directly shared SAN sets.
Only the display is screened. The original entries stay intact. The
[replay](../validation/ct_abstention.py) records withheld members and reasons.

| Fixture | Eligible pairs | True pairs | Shipped true / false | Screened true / false |
|---|---:|---:|---:|---:|
| Four hosts, full witness and all triples | 6 | 6 | 6 / 0 | 6 / 0 |
| Four hosts, one witness | 6 | 6 | 6 / 0 | 0 / 0 |
| Eight unrelated co-tenants | 28 | 0 | 0 / 28 | 0 / 0 |
| Two well-supported groups plus a bridge | 28 | 12 | 12 / 0 | 12 / 0 |
| Two groups plus four unrelated hosts on a broad witness | 66 | 12 | 12 / 6 | 12 / 0 |
| One genuine 61-host group, clipped | 1830 | 1830 | 1225 / 0 | 0 / 0 |

On the five intact fixtures, pair coverage (nominations over eligible pairs)
fell from 70/134 to 30/134. Recall fell from 36/36 to 30/36. All 34 false
pairs disappeared, at the cost of every true pair in the single-witness
fixture. Its duplicate replay changed nothing and is excluded from totals.
All eight seeds gave the same counts on each intact case.

The clipped case keeps 61 hosts in the denominator. Construction kept 60
and display kept 50, yielding 1,225 pairs. Across all six cases the shipped
and screened arms cover 1,295/1,964 and 30/1,964 pairs, respectively.
They recover 1,261/1,866 and 30/1,866 true pairs, with zero and three full
abstentions. Withholding everything gives six abstentions, zero coverage,
zero recall and undefined precision. One Windows CPython 3.15.2 run took
0.065 seconds for all cases including the replay and seed checks, excluding
imports and serialization. This is a fixture timing only.

**Retain the current diagnostic with the shared-infrastructure caveat.**
The screen failed the predeclared 80 percent recall floor on the intact
single-witness case. The aggregate intact recall would have hidden that
failure. No change to the default grouping or public fields follows.

## Reproduce offline

~~~bash
uv run python -m validation.policy_sensitivity
uv run python -m validation.identity_sensitivity
uv run python -m validation.cross_channel_sensitivity
uv run python -m validation.full_network_sensitivity
uv run python -m validation.ct_projection
uv run python -m validation.ct_abstention
uv run pytest tests/test_policy_assurance.py tests/test_identity_sensitivity.py tests/test_cross_channel_sensitivity.py tests/test_full_network_sensitivity.py tests/test_ct_projection.py
~~~

The [statistical assurance dossier](statistical-assurance.md) records the
evidence required for an empirical claim. The [literature review](related-work.md)
explains why missing observations, correlated evidence and independent labels
need separate treatment.
