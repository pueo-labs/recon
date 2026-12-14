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
uv run python -m validation.ct_projection
uv run python -m validation.ct_abstention
uv run pytest tests/test_policy_assurance.py tests/test_ct_projection.py
~~~

The [statistical assurance dossier](statistical-assurance.md) records the
evidence required for an empirical claim. The [literature review](related-work.md)
explains why missing observations, correlated evidence and independent labels
need separate treatment.
