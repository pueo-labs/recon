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
uv run python -m validation.ct_projection
uv run python -m validation.ct_abstention
uv run pytest tests/test_policy_assurance.py tests/test_identity_sensitivity.py tests/test_cross_channel_sensitivity.py tests/test_ct_projection.py
~~~

The [statistical assurance dossier](statistical-assurance.md) records the
evidence required for an empirical claim. The [literature review](related-work.md)
explains why missing observations, correlated evidence and independent labels
need separate treatment.
