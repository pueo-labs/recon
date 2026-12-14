# How recon Works

This is the plain-language model overview. For the formal math and prior art,
read [correlation.md](correlation.md). For runtime caps and exact exit codes,
read [operational-contract.md](operational-contract.md).

## The Core Claim

recon answers one narrow family of questions:

What was observed around this domain's public namespace? Which narrow claims
follow from those observations? Which alternatives, conflicts, and unknowns
remain? What evidence would overturn or resolve the result?

The domain is a query coordinate, not an organization identifier. The answer is
a hedged observation with provenance, not a security verdict. The tool can say
"DMARC policy is `p=none`" or "a Microsoft tenant namespace was returned." It
should not say "this organization is secure," "these domains have one owner,"
or "this control is exploitable."

Four questions stay separate: how a value was constructed, whether its source
was successfully observed, whether the narrow claim is supported, conflicted,
disconfirmed within its public model, or unresolved, and when the constituent
observations were made. One lookup is an observation window, not an atomic
snapshot across every provider.

## Inputs

recon collects from three public source families:

| Source | Examples | What it can reveal |
|---|---|---|
| DNS | MX, TXT, SPF, DMARC, DKIM, BIMI, CNAME, NS, SRV, CAA | Email providers, gateways, SaaS verification tokens, DNS providers, routing chains |
| Certificate transparency | SAN names, issuers, issuance timing | Related public hostnames, co-issued names, certificate bursts, CT graph structure |
| Identity discovery | Microsoft OIDC, UserRealm, Google identity discovery | Tenant hints, auth style, cloud instance, federation indicators |

The default path uses bounded public observations. DNS queries go through the
configured recursive resolver, so authoritative DNS infrastructure may observe
resulting resolver traffic. The only default target-owned HTTP or application
request is the standard MTA-STS policy fetch. Google CSE and BIMI VMC direct
probes require `--direct-probes`. The BIMI probe records a plausible certificate
document as an observation; it does not treat unverified certificate-subject
text as corporate identity.

## Normalization

By default, recon validates the input, strips browser paste artifacts, and
reduces the target to the registrable apex:

```text
https://www.mail.example.co.uk/path -> example.co.uk
mail.example.co.uk                 -> example.co.uk
mail.example.co.uk --exact         -> mail.example.co.uk
```

This matches where the high-signal records usually live: MX, SPF, DMARC,
tenant-domain bindings, and CT parent scope.

## Subdomains and External Surface

After apex collection, recon enriches a bounded set of public subdomains from
certificate transparency and common high-signal prefixes. This is still passive
DNS work: recon resolves DNS records and CNAME chains, but it does not open web
pages, scan ports, authenticate, or enumerate target services.

Subdomain evidence answers a different question from apex evidence. Apex MX,
TXT, SPF, DMARC, and tenant discovery describe the domain-level posture.
Subdomain CNAME chains describe where visible public hostnames appear to point.
`cname_target` classifications therefore stay in `surface_attributions` and do
not become apex service or slug claims.

A separate compatibility path performs bounded lightweight DNS enrichment for
names already present in `related_domains`. Non-`cname_target` services and
slugs found by those follow-up results can fold into the top-level inventory,
but their raw records are not promoted into apex `evidence`, `detection_scores`,
email-provider fields, or exposure controls. Top-level `services` and `slugs`
must therefore still be read as scoped public-pattern inventory, never as proof
that the apex uses a product.

Output detail depends on the surface:

- The default panel and MCP `lookup_tenant(format="text")` show a compact
  provider-count summary such as `Subdomain surface: Azure App Service (33)`.
- `--full` and `--domains` show the per-subdomain `External surface` section.
- `--json` and MCP JSON-shaped lookup records include the full
  `surface_attributions` array.
- Unmatched CNAME chains are shown as `Unclassified surface` hints in the panel
  and can be emitted for discovery with `--include-unclassified`.

An attribution is an observation about a public CNAME chain, not proof that the
service is active, reachable, or owned by the queried organization.

## Evidence to Slugs

A fingerprint slug is a stable identifier for one observed pattern. Examples:

- `microsoft365`
- `google-workspace`
- `proofpoint`
- `cloudflare`
- `okta`

Slugs come from YAML catalog entries. Each entry names the observable record
shape it matches and, when available, links to vendor documentation. Custom
local entries are additive and live in recon's resolved config directory:
an absolute `RECON_CONFIG_DIR`, else an existing legacy `~/.recon/`, else
`$XDG_CONFIG_HOME/recon`. Run `recon doctor` for the resolved path.

A slug is an observed pattern identifier, not a product-use claim. Different
patterns with the same vendor label can have different subjects and semantics:
an administrative token, routing target, and provider-attested tenant response
must not be flattened into interchangeable corroboration.

## Slugs to Signals

Signals combine slugs and metadata into analyst-readable observations. A signal
might require a minimum number of slugs, a DMARC policy value, a CNAME motif, or
the absence of an expected declared control.

Signals are deterministic and data-driven. They do not call the network and they
do not use a model.

For example, `DMARC p=reject (t=y, counted as quarantine)` preserves both the
published request and the level used for the control count. Testing steps the
policy down one level. [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html)
marks `pct` historic. For compatibility recon still counts `pct=0` as none
and steps partial percentages down one level before applying testing. A mail
receiver makes its own delivery decision.

The first machine-enforced internal claim contract now covers the exact
observation that a fresh valid apex DMARC record declares `p=reject`. It keeps
positive and explicit-disconfirming certificates separate, names collection
and time state, and drives the opt-in schema 2.2 cohort-summary denominator
through transient claim-state and effective-policy projections. Schema 2.1
remains the compatibility default. No per-domain dossier or annotation is
emitted.
The broader registry is still future work;
[claim-contracts.md](claim-contracts.md) records the exact boundary and proving
tests.

## Graph Structure

Certificate and CNAME data can reveal structure even when individual labels are
randomized or sparse. recon therefore derives:

- CNAME chain motifs.
- CT co-occurrence communities.
- Wildcard SAN sibling sets.
- Deployment bursts.
- Batch-scope ecosystem hyperedges when the operator supplies a batch.

These outputs describe observed public structure. A shared provider-attested
identifier, routing target, administrative token, historical certificate, broad
vendor, and public issuer are different relation types. They do not prove
ownership or business relationship and must not collapse into one relatedness
score.

## Model-Relative Bayesian Diagnostics

The fusion layer maps observed slugs and signals into a small manually encoded
Bayesian network. Treat it as an advanced diagnostic. The CLI enables it by
default; pass `--no-fusion` for the deterministic path, or `--fusion` to pin
it on. MCP exposes `get_posteriors` and `explain_dag` as explicit tools. The
omitted CLI choice would change to off only at a conditional v3 major
boundary, if one ships. The separate batch ecosystem hypergraph remains opt-in
through `--include-ecosystem`. Fusion produces exact posteriors for the
committed model and evidence-responsive uncertainty bands for high-level
claims such as:

- Microsoft 365 tenant present.
- Google Workspace tenant present.
- Federated identity indicators present.
- Email-policy enforcement observable.
- CDN fronting observable.

The point estimate and band are model-relative. Mutually exclusive evidence
groups (such as `dmarc_policy`) conserve total likelihood mass across their
outcomes and absence row so prior expectations are preserved under the model.
For posterior `p` in `(0, 1)` and hand-set effective display mass `n_eff`, the
band uses continuous exact 80 percent Beta quantiles with
`alpha = p * n_eff`, `beta = (1 - p) * n_eff`, widened only when needed to
contain `p` (`min(q_low, p)` and `max(q_high, p)`), with degenerate endpoint
bands at exact `0` and `1`. Conflict penalties are scoped per affected node
rather than globally, and leave-one-unit-out counterfactuals cover both local
and cross-node active units (`|delta| >= 0.01`). The band is not a Bayesian
credible interval over CPT uncertainty and has no general frequentist coverage
claim. `sparse=true` identifies the minimum effective-mass case. The public
channel may still require an unresolved result even when the model emits a
number.

The [worked sensitivity examples](evidence-sensitivity.md) show how the same
records can support different model values under different assumptions.

The network has no runtime training, bundled estimator, or imported intelligence
database. Parameters live in committed YAML; some are hand-elicited and some
were manually informed by a dated development corpus. Validation and drift tests
establish faithful computation, not that those parameters track reality or
generalize beyond the development cohort.

The panel keeps `Confidence` and `Model support` separate. `Confidence` is the
deterministic source/corroboration tier. `Model support`, when present, describes
where the weakest emitted claim's model-relative mean and uncertainty band sit
against the model threshold. It is not calibrated confidence.

## Provenance

Every high-level claim should trace back to an observable or an explicit
successful-empty observation opportunity:

```text
DNS TXT or MX or CNAME
-> fingerprint slug
-> signal or posterior binding
-> panel insight or JSON field
```

Plain `--explain` renders the panel, per-source status, and flat deterministic
explanation records:

```bash
recon alpha.invalid --explain
```

Use `--json --explain` when automation needs the structured terminal-provenance
DAG:

```bash
recon alpha.invalid --json --explain
```

The structured explanation DAG preserves the stable schema-version-1
`provenance_complete` and `disconnected_terminals` reachability diagnostics. It
also reports `exact_provenance_complete` and
`lineage_disconnected_terminals`. The stronger pair requires an explicit
evidence to exact rule to terminal path. Seeding unrelated evidence cannot
complete that path.

Built-in generated insights retain the exact emitting rule plus supporting
evidence occurrences or bounded observation scope before rendering. Each flat
and graph terminal identifies its lineage as exact, exact-rule-only,
reconstructed, or unsupported. Simple positive signal and posture rules can
retain exact slug support; metadata, negative-condition, confidence, legacy
text, and proxy-matched paths remain qualified when their support is incomplete
or reconstructed. Hardening prompts separately expose an exact generator ID,
an explicit observation state, satisfied typed predicates, canonical bounded
scope, and retained evidence when the claim is positive or compound. The first DMARC
claim contract separately binds its evaluator atom to the collector-retained raw
record. The exposure index now derives its exact-evidence floor and bounded
ceiling from a complete nine-component ledger. Each component retains its
generator, basis state, typed predicates, observation scope, point weight, and
supporting record evidence. Comparisons carry one ledger per namespace;
simulation-only changes use a distinct hypothetical state. Static guidance
families are complete across all 29 audited claim families; per-query
observation timestamps remain open work.

Use `recon alpha.invalid --explain-dag` for the separate Bayesian
evidence-to-network renderer in text, DOT, or Mermaid form. That diagnostic does
not emit the structured `explanation_dag` object or its terminal-completeness
fields.

When collection degraded, `--explain-dag` prefixes text, DOT, and Mermaid
output with `degraded_sources` and the Bayesian `collection-masked units`. This
distinguishes a structurally unobserved dependency unit from a successfully
observed public absence.

## Caching and Partial Results

recon caches TenantInfo results and CT subdomain lookups locally. Payloads are
bound to their validated domain keys, and malformed or changed files degrade to
a miss. Normal lookups and cache commands reduce a host to its registrable apex;
`--exact` keeps, inspects, or clears an independent literal-host key. CT
providers are best-effort and can be stale, rate-limited, or unavailable. A
degraded source is named in output rather than hidden.

For maintainer corpus work, certificate-transparency validation is deliberately
multi-session and aggregate-only. The closed plan is
[c3-ct-validation-plan.md](c3-ct-validation-plan.md); end users do not need it
for normal lookups.

Partial results are valid when at least one source returned clean evidence.
The result reports `partial`, `degraded_sources`, and CT attempt metadata so an
operator can decide whether to retry. A declarative Bayesian absence is counted
only when its relevant public channel completed. Transient apex TXT, DMARC,
MTA-STS, or MX collection failures mask the affected inference or reporting
channel as unobserved; a successful empty DNS response remains an observed
absence. Exposure and cohort output therefore do not turn an unavailable DMARC,
MTA-STS, or MX channel into a negative control or a missing-configuration gap.
Hardening guidance treats a missing MTA-STS TXT declaration as a DNS-only
non-observation. It names the HTTP policy scope only when one valid TXT record
activated that request and the HTTP observation completed without a valid mode.
DMARC guidance is emitted only when the retained raw record agrees with the
policy state used by the rule. Invalid or ambiguous retained DMARC material is
reported as an evidence-backed review prompt with a distinct basis, not as
record absence.

Current delta output compares two rendered snapshots. It suppresses additions
that previous degradation makes unconfirmable, removals that current
degradation makes unconfirmable, and dependent scalar changes unless both
endpoints had the required observation opportunity. It still cannot distinguish
a public-fact change from a catalog, model, collection-option, cache, vantage,
time-evaluation, or software interpretation change. The correlation roadmap
requires replayable observation capsules before making stronger temporal
claims.

## What Not To Infer

Do not infer:

- Internal workloads.
- Active service versions.
- Exploitability.
- Company ownership from shared tokens or CT co-issuance.
- Use of SaaS products that leave no public DNS or CT footprint.
- Organization size from a tenant-domain count or SPF complexity.
- License tier, device enrollment, or fleet composition from public vendor
  indicators.
- Active security-stack or SASE / ZTNA deployment from administrative tokens
  or generic vendor fingerprints.
- A mail-delivery path from provider slugs without functional MX evidence.
- DKIM from the combination of an email gateway and enforcing DMARC.
- A specific external IdP vendor from a generic federated-namespace result.
- Security maturity from a score or a sparse panel.

Those are outside recon's evidence model.

## Where To Go Next

- [limitations.md](limitations.md): public-channel and model limits.
- [schema.md](schema.md): exact JSON fields.
- [mcp.md](mcp.md): agent-facing local tool surface.
- [assurance-case.md](assurance-case.md): promises mapped to tests.
- [data-handling-policy.md](data-handling-policy.md): public repo disclosure
  rules.
