# Documentation

Project docs live here. Repository-root files stay at the root only when
tooling or reader expectations make the root location useful: `README.md`,
`ROADMAP.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`,
`CODE_OF_CONDUCT.md`, `LICENSE`, `THIRD-PARTY-NOTICES.md`, `CITATION.cff`, and
`AGENTS.md`.

The docs are grouped by who you are. The first three sections cover using and
building against recon. The rest are maintainer working documents: accurate and
public, but not written for a first-time reader.

## Using recon

| Need | Read |
|---|---|
| Definitions of recon's load-bearing terms | [glossary.md](glossary.md) |
| First overview | [../README.md](../README.md) |
| Install, update, uninstall, and first commands | [getting-started.md](getting-started.md) |
| Diagnose launchers, interpreter ownership, and installer lock recovery | [launcher-installation.md](launcher-installation.md) |
| Run an evidence-first defensive review | [defender-workflow.md](defender-workflow.md) |
| Produce and interpret a bounded single-namespace review artifact | [review-bundles.md](review-bundles.md) |
| How to report a result without overstating it | [reporting-observations.md](reporting-observations.md) |
| Plain-language model overview | [how-it-works.md](how-it-works.md) |
| What recon can and cannot see | [limitations.md](limitations.md) |
| Known weak areas and conservative wording | [weak-areas.md](weak-areas.md) |
| Wire recon into an MCP client | [mcp.md](mcp.md) |
| Inspect the schema-pinned Agent Plugins candidate | [../agents/agent-plugin/README.md](../agents/agent-plugin/README.md) |
| Rules versus agent judgment when driving recon from an agent | [agentic-balance.md](agentic-balance.md) |
| Generated CLI command and flag reference | [cli-surface.md](cli-surface.md) |
| Expected latency and cost | [performance.md](performance.md) |
| Legal and query-exposure notes | [legal.md](legal.md) |
| What leaves your machine | [adr/0011-public-metadata-collection-boundary.md](adr/0011-public-metadata-collection-boundary.md) |
| Capture, replay, and compare caller-owned observations | [observation-capsules.md](observation-capsules.md) |
| Store opt-in local run history and compare saved runs offline | [local-run-history.md](local-run-history.md) |
| Linux and Omarchy environment execution | [omarchy-and-linux.md](omarchy-and-linux.md) |
| Upgrade from v1.x to v2.0 | [migration-v2.md](migration-v2.md) |

## Building against recon

| Contract | Read |
|---|---|
| JSON output schema | [schema.md](schema.md) |
| Machine-readable JSON Schema | [recon-schema.json](recon-schema.json) |
| Observation-capsule JSON Schema | [observation-capsule-schema.json](observation-capsule-schema.json) |
| NamespaceReviewBundle v1 JSON Schema | [review-bundle-schema.json](review-bundle-schema.json) |
| Stable surfaces and SemVer policy | [stability.md](stability.md) |
| Runtime timeouts, caps, cache, and exit codes | [operational-contract.md](operational-contract.md) |
| Consume JSON safely in scripts | [automation-examples.md](automation-examples.md) |
| Cohort-summary and reducer output | [aggregate-state.md](aggregate-state.md) |
| Fingerprint schema | [fingerprints.md](fingerprints.md) |
| Signal schema | [signals.md](signals.md) |
| Security threat model and trust boundaries | [security.md](security.md) |
| Supply-chain and release integrity, including consumer verification | [supply-chain.md](supply-chain.md) |
| Generated CLI, MCP, schema, and maintainer context inventory | [surface-inventory.json](surface-inventory.json) |
| Generated cross-surface parity matrix (one record in every shape) | [surface-parity.md](surface-parity.md) |

`cli-surface.md`, `surface-inventory.json`, and `recon://surface-inventory` are
generated discovery context, not stable runtime contracts. See
[ADR-0007](adr/0007-surface-inventory-discovery-context.md).

## Contributing

| Topic | Read |
|---|---|
| Contribution workflow | [../CONTRIBUTING.md](../CONTRIBUTING.md) |
| Engineering practices | [engineering-practices.md](engineering-practices.md) |
| Effective typing, measured baseline and exact legacy exceptions | [typing-policy.md](typing-policy.md) |
| Operator layout, visual semantics and brand direction | [design-language.md](design-language.md) |
| Linux terminal and native-panel qualification evidence | [interface-qualification-2026-10-20.md](interface-qualification-2026-10-20.md) |
| Catalog growth and quality strategy | [catalog-strategy.md](catalog-strategy.md) |
| Corpus planning, catalog-round skills, and promotion limits | [catalog-maintenance.md](catalog-maintenance.md) |
| Data-handling policy | [data-handling-policy.md](data-handling-policy.md) |
| Cut and verify a release | [release-process.md](release-process.md) |
| Local validation workspace | [../validation/README.md](../validation/README.md) |
| Agent integration scaffolds | [../agents/README.md](../agents/README.md) |
| Current platform research and bounded integration opportunities | [agent-platform-research.md](agent-platform-research.md) |
| Architecture decision records | [adr/README.md](adr/README.md) |
| Native acceleration decision | [adr/0010-evidence-gated-native-acceleration.md](adr/0010-evidence-gated-native-acceleration.md) |

## Project plans and process

Maintainer working documents. They describe intended work and its gates, not
shipped behavior; [../CHANGELOG.md](../CHANGELOG.md) is the record of what
actually shipped.

| Topic | Read |
|---|---|
| Canonical plan, acceptance evidence, and stop rules | [roadmap.md](roadmap.md) |
| Current step-back audit and phased execution plan | [strategic-gap-audit.md](strategic-gap-audit.md) |
| Frozen v2.11 product-quality decision rule, written before any run | [quality-baseline-preregistration.md](quality-baseline-preregistration.md) |
| Frozen v2.11 evaluation population, sampling design, and private commitments | [quality-evaluation-frame-declaration.md](quality-evaluation-frame-declaration.md) |
| Frozen v2.14 catalog rank selection and aggregate commitments | [catalog-rank-round-declaration.md](catalog-rank-round-declaration.md) |
| Frozen v2.14 regional source, selection, and aggregate commitments | [catalog-regional-round-declaration.md](catalog-regional-round-declaration.md) |
| Aggregate-only v2.14 regional result and protected-main replay | [../validation/2026-08-13-catalog-regional-round.md](../validation/2026-08-13-catalog-regional-round.md) |
| Closed v2.14 vendor-seed label, denominator, bounded source acquisition, receipt binding, exclusion, and disclosure protocol | [catalog-vendor-seed-round-declaration.md](catalog-vendor-seed-round-declaration.md) |
| Aggregate-only v2.14 vendor-seed result and non-promotion disposition | [../validation/2026-08-14-catalog-vendor-seed-round.md](../validation/2026-08-14-catalog-vendor-seed-round.md) |
| Closed v2.14 prior-sample drift commitments and comparison semantics | [catalog-drift-round-declaration.md](catalog-drift-round-declaration.md) |
| Aggregate-only v2.14 drift result, measurement-surface disposition, and non-promotion decision | [../validation/2026-08-14-catalog-drift-round.md](../validation/2026-08-14-catalog-drift-round.md) |
| Exact disclosure-safe v2.14 drift reducer output | [../validation/2026-08-14-catalog-drift-aggregate.json](../validation/2026-08-14-catalog-drift-aggregate.json) |
| Frozen v2.15 representative-client portability frame, standards snapshot, privacy boundary, and stop rules | [agent-portability-evaluation-declaration.md](agent-portability-evaluation-declaration.md) |
| Machine-readable v2.15 agent-portability contract | [agent-portability-evaluation-contract.json](agent-portability-evaluation-contract.json) |
| Disclosure-safe v2.15 local preflight stop and zero-session disposition | [../validation/2026-08-14-agent-portability-preflight.md](../validation/2026-08-14-agent-portability-preflight.md) |
| Aggregate-safe product-quality scorecard harness | `scripts/quality_scorecard.py` |
| Dependency-ordered implementation plan | [engineering-refinement-plan.md](engineering-refinement-plan.md) |
| Structural maintainability audit, pinned to the revision it measured | [structural-maintainability.md](structural-maintainability.md) |
| Completed MCP 2026 compatibility matrix and adoption gate | [mcp-2026-07-28-readiness.md](mcp-2026-07-28-readiness.md) |
| Draft optional remote MCP and cloud framework, not provider-validated | [optional-cloud-deployment-plan.md](optional-cloud-deployment-plan.md) |
| Run maintainer validation safely | [maintainer-validation.md](maintainer-validation.md) |
| Maintainer loop contract | [maintainer-loop-runbook.md](maintainer-loop-runbook.md) |
| October dependency, bug and security review | [maintenance-review-2026-10-08.md](maintenance-review-2026-10-08.md) |
| OpenSSF Scorecard and Best Practices posture | [openssf-posture.md](openssf-posture.md) |
| OpenSSF Best Practices Badge readiness | [openssf-badge-readiness.md](openssf-badge-readiness.md) |

## Research and assurance

The formal model, its assurance story, and the separate publication track.
Public-list numbers are robustness checks rather than population rates.
Model-relative diagnostics do not establish independently calibrated
probabilities of product use; see the statistical-assurance dossier below.

| Topic | Read |
|---|---|
| Formal correlation model and robustness research program | [correlation.md](correlation.md) |
| Shared-response identity deductions and source-withdrawal characterization | [shared-response-characterization.md](shared-response-characterization.md) |
| Statistical-assurance dossier | [statistical-assurance.md](statistical-assurance.md) |
| Worked examples of probability, dependence and certificate sensitivity | [evidence-sensitivity.md](evidence-sensitivity.md) |
| Bayesian CPT discipline | [bayesian-cpt-discipline.md](bayesian-cpt-discipline.md) |
| Audit-ready claim to mechanism to test map | [assurance-case.md](assurance-case.md) |
| Traceability matrix | [traceability-matrix.md](traceability-matrix.md) |
| Internal proof-carrying claim contracts | [claim-contracts.md](claim-contracts.md) |
| Fail-closed material default-claim taxonomy | [default-claim-audit.md](default-claim-audit.md) |
| Related work and positioning | [related-work.md](related-work.md) |
| Artifact review guide | [artifact-review.md](artifact-review.md) |
| Submission freeze checklist | [submission-freeze-checklist.md](submission-freeze-checklist.md) |
| Archive readiness checklist | [archive-readiness.md](archive-readiness.md) |
| Outside public replication runbook | [replication-runbook.md](replication-runbook.md) |
| External write-up readiness plan and gates | [external-writeup-plan.md](external-writeup-plan.md) |
| Paper claim map | [paper-claim-map.md](paper-claim-map.md) |
| Paper figure package | [paper-figures.md](paper-figures.md) |
| Paper outline | [paper-outline.md](paper-outline.md) |
| Paper draft | [paper-draft.md](paper-draft.md) |
| Public label snapshot and public-list sampling decision | [public-label-snapshot-decision.md](public-label-snapshot-decision.md) |
| M365 tenancy corroboration decision | [m365-tenancy-decision.md](m365-tenancy-decision.md) |

## Historical records

These preserve completed decisions and audit receipts. They are not the current
roadmap or the current security posture.

| Record | Read |
|---|---|
| Completed roadmap history | [roadmap-history.md](roadmap-history.md) |
| Resolved security-audit findings | [security-audit-resolutions.md](security-audit-resolutions.md) |
| Closed certificate-transparency validation plan | [c3-ct-validation-plan.md](c3-ct-validation-plan.md) |
| Historical public claim audit refresh | [2026-06-29-scorecard-gate-claim-audit.md](../validation/2026-06-29-scorecard-gate-claim-audit.md) |
| Historical submission-freeze local proof | [2026-06-30-submission-freeze-local-proof.md](../validation/2026-06-30-submission-freeze-local-proof.md) |

## Governance and release records

| Record | Read |
|---|---|
| Shipped changes | [../CHANGELOG.md](../CHANGELOG.md) |
| Security policy and reporting | [../SECURITY.md](../SECURITY.md) |
| Community conduct | [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) |
| Apache 2.0 license | [../LICENSE](../LICENSE) |
| Third-party notices | [../THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md) |
| Citation metadata | [../CITATION.cff](../CITATION.cff) |
| Portable agent guidance | [../AGENTS.md](../AGENTS.md) |

## What Not To Put Here

Live validation corpora, real-company result JSON, and generated private-run
summaries stay under gitignored validation workspaces. Do not move them into
`docs/`.
