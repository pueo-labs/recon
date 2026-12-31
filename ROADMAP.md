# Roadmap

The canonical product plan is [docs/roadmap.md](docs/roadmap.md). Shipped work
belongs in [CHANGELOG.md](CHANGELOG.md), and detailed historical planning belongs
in [docs/roadmap-history.md](docs/roadmap-history.md). This file is the short
operator and contributor view: current state, next work, boundaries, and gates.

## Status

recon **v2.35.0** is the current production baseline. The CLI, versioned JSON,
local stdio MCP server, bounded public-metadata collectors, fail-closed claim
audit, MCP dual-SDK matrix, and verified release path are complete. Local
execution is the default, and the project does not operate a hosted service.
Optional cloud materials remain a draft and are not a validated production
deployment.

The resolver and detection engine are feature-complete. The stable lookup,
briefing, full connection map, batch, capsule, and NamespaceReviewBundle
surfaces share one evidence and claim discipline. New product work must solve a
named operator handoff that the existing surfaces cannot solve. The shipped
v2.19 assurance batch includes compatible fixes, documented catalog indicators,
operator-display corrections and a PR-first release workflow. It adds no
collector and does not expand the inference model.

The evidence-semantic audit is complete: 30 families are complete. 0 material
runtime families carry incomplete lineage. Fail-closed inventory spans 93 score
or quantitative fields. Production MCP stays on `mcp>=2.0.0,<3`, with exact
1.28.1 rollback, 2.0.0 production-floor, and 2.4.1 locked-baseline rows blocking
in CI.

Release verification binds each published artifact to its exact tag, workflow,
signer, and commit digest and requires SBOM provenance. One
digest-bound v2.6.3 historical exception preserves that release's
distribution-only bundle while
still requiring SBOM structure validation. Later releases fail if provenance is
absent.

## Resume here

Use best-effort public evidence. Assume the organization will never confirm
its private inventory. Verify the published rule, test synthetic matches,
lookalikes and missing sources, then check the wording against what the
evidence can support. Keep unresolved questions visible. The
[worked sensitivity examples](docs/evidence-sensitivity.md) explain why
the model and graph defaults stay unchanged.

The December 14-15 waves cover DMARC qualifiers, the [December 14-22 verified
catalog rounds](docs/catalog-maintenance.md#december-22-wave-9-reference-rechecks)
(890 entries, 1,162 detections, 425 dated / 36.6 percent, including nine
lookalike-hardened CNAME/TXT rules, the December 16-17 first-party refresh,
and the December 22 Wave 8 and Wave 9 reference rechecks),
[offline artifact
checks](docs/observation-capsules.md#compare), the opt-in resumable CertSpotter
CT fallback queue (`recon ct-queue`, #480), opt-in local SQLite run history and
read-only local MCP comparisons (`recon history`,
[local run history](docs/local-run-history.md), qualified on Codex CLI `0.177.4`,
#481), pure-Python
prefix-indexed TXT matching, summary-mode render skipping, scoped SSRF-safe
HTTP connection pooling, immutable identity-keyed `CatalogViews` batch caching,
component-compiled exact Bayesian inference with safeguarded Newton-bisection
Beta PPF caching (33x single-domain / 48x 100-domain inference speedup), and
10,000-domain synthetic batch tail characterization ([performance
checkpoint](docs/performance.md#component-compiled-bayesian-inference-and-safeguarded-beta-ppf-v2310)),
plus the complete nine-node Bayesian and `fusion.py` mathematical sensitivity
audits ([evidence sensitivity](docs/evidence-sensitivity.md#full-nine-node-credal-bounds-prior-sensitivity-and-per-slug-saturation)),
the `v2.32.1` polish batch (#490 through #495), the post-`v2.32.1` claim-truth,
insight-curation, renderer-caveat, MCP input-schema, CLI discovery-hint, and
Wave 7 catalog passes (#502 through #504), and the December 22 engineering and
currency waves (#514, #519 through #523, #526, #527: Exchange hyphenated DKIM,
`crt.sh` completeness, lookup-scoped encrypted DNS pooling, EDNS0/AD/negative-SOA
metadata Stage 1 and ADR-0020 additive schema `1.1` provenance envelope Stage 2
under #512, MCP single-flight request sharing and bounded soft deadlines, Wave 8
and Wave 9 catalog rechecks, source-ingestion sanitization, and MCP SDK 2.4.1 /
registry publisher `v1.8.41`), plus the pre-`v2.34.1` bug-hunt and security-audit
hardening passes (#535, #536: ReviewBundle MCP schema `1.1` alignment, soft-deadline
and cache-reconstructed history fidelity, DoH pool retirement, URL/chain delimiter
validation, Rich/OSC 8 and Unicode CSV neutralization, read-only history SQLite
enforcement, and installer TLS pinning), plus installer test isolation
(#542), Python 3.15.3 / uv 0.14.0 toolchain currency and Dependabot `uv`
Python 3.11 split-resolution fixes (#534), and ClusterFuzzLite / MCP Registry
publisher currency (`v1.8.42`), plus the December 26-31 waves: local history
deletion privacy boundaries, rollback checks, and 100-case synthetic restore
benchmark (#548, #553), CertSpotter terminal `Link` header pagination and CT
failure diagnostics (#562), Dependabot Terraform/pre-commit coverage and
Typer/Cosmic Ray/ClusterFuzzLite refreshes (#552, #563), the
[December 31 Wave 10 parser hardening and catalog expansion](docs/catalog-maintenance.md#december-31-wave-10-parser-hardening-and-catalog-expansion)
and follow-up hardening pass (#565, #566: 924 entries, 735 unique slugs,
1,285 detections, 559 dated / 43.5 percent; regex/input security hardening,
12 logic and catalog bug fixes, Python 3.15 PEP 810 `__lazy_modules__`,
stat-keyed Bayesian loader caching, and shared `CSafeLoader` loading).
Check the [changelog](CHANGELOG.md) for version boundaries. The
[v2.34.2 release](https://github.com/pueo-labs/recon/releases/tag/v2.34.2)
passed hosted CI and artifact verification.
The public Scorecard service could not evaluate SAST on recent revisions
(upstream `ossf/scorecard#5382`, tracked in
[#464](https://github.com/pueo-labs/recon/issues/464), closed as an external
third-party limitation) without lowering the required score; code-owned
CodeQL stays blocking on every PR and push to `main`.

1. Continue the catalog freshness queue using the
   [maintenance procedure](docs/catalog-maintenance.md#monthly-due-work-and-review-receipts):
   revisit the retained unprinted-literal patterns (`elevenlabs`, `trendmicro`
   `^tmes=`, `cisco-intersight`, and `bigcommerce` `bigcommerce.net` at
   `2026-07-25`, plus `clerk`, `openai`, and `stripe` `^stripe-verification=`)
   when first-party public docs publish those exact strings, and continue
   auditing never-reviewed rules in `productivity.yaml`, `security.yaml`,
   `surface.yaml`, `verifications.yaml`, and `verticals.yaml`.
   Keep private inputs local and publish only supported patterns and fixtures.
2. Run a live human [first-time reader exercise](docs/roadmap.md#measure-the-first-evidence-handoff)
   on synthetic cases (the December 15 synthetic 4-scenario replay closed five
   renderer and curation defects in #502; live human comprehension remains
   unmeasured).
3. Keep fixing reproducible defects through the
   [maintenance waves](docs/roadmap.md#maintenance-waves). Run
   `uv sync --locked` and `uv run python scripts/check.py` before pushing.
   Follow the [release process](docs/release-process.md) for user-visible changes.

For post-quantum migration, use the
[defender handoff](docs/defender-workflow.md#post-quantum-migration-handoff).
The [research gate](docs/roadmap.md#post-quantum-migration-evidence) defines
when caller-supplied cryptographic evidence would warrant a prototype.

## Current release and next steps

v2.17.12 shipped the stable engine's bounded audience-composition tranche for
admins, defenders, consultants, and analysts. It did not expand collection,
infer ownership, or add a security rating.

v2.18.0 shipped **NamespaceReviewBundle v1**. It is a caller-owned,
deterministic evidence handoff for one namespace. Its baseline bypasses the
lookup-result cache, keeps direct probes off, records CT as an explicit choice,
retains evidence and candidate identifiers, distinguishes completed and failed
workflows, and renders one role-neutral human report. Its digest detects content
modification but is not a signature or proof of collector identity. A future
operator-supplied set extension remains deferred until real use demonstrates a
handoff the single-namespace contract cannot solve.

See [the changelog](CHANGELOG.md) for later milestones and the
[Linux interface qualification](docs/interface-qualification-2026-10-20.md)
for the desktop acceptance checks. Python 3.15.3 is the pinned local and
container interpreter. CI tests 3.11 through 3.15 and includes a free-threaded
probe. Jobs that sync the project use `uv sync --locked` with `UV_LOCKED`.

`main` is the single integration and release branch. Short-lived implementation
and release-preparation branches merge through required checks and are deleted
after merge. GitHub Release and PyPI must agree before publication is complete. The final
release job verifies human maintainer ownership and original sealed evidence;
GitHub promotion remains an explicit human handoff.

The [executable acceptance loop](docs/roadmap.md#autonomous-improvement-acceptance)
continues to require positive/negative fixtures, provenance, and the full gate.
Distinct-source dependency correction remains a separate question to
characterize before changing model weights.

The ordered work is:

1. Fix compatibility, rendering, diagnostic, or provenance defects found by
   black-box use.
2. Keep the monthly fingerprint-freshness loop current. The closed 5,199-row
   drift round remains a measurement contract, not a source of automatic
   catalog promotion.
3. Run renderer parity review on every release that changes human output.
4. Keep the 30-family claim audit, all three MCP SDK pins, full test gate, release
   provenance, and channel parity blocking.
5. Use concrete bug reports and reproducible operator examples to justify any
   new composition surface.
6. Provide thin, independently removable desktop integrations (such as the
   keyboard-first Omarchy Quickshell plugin in `integrations/omarchy/`) that reuse
   existing structured CLI JSON outputs and domain-validation logic without
   shell interpolation or background daemons. The Omarchy panel defaults to no
   bar slot, with native settings and explicit lookup, baseline, copy and terminal
   actions. Optional automatic watching remains separate follow-up scope.

The v2.19 maintenance releases shipped updater recovery, module isolation,
regex admission, vendor-neutral agent-discovery declarations, supplied-domain
service workflows, and SPF, DKIM, BIMI and TLS-RPT admission corrections.
The default panel remains compact. Cryptographic verification and full SPF
evaluation remain outside the product. Protocol currency does not imply that
every agent harness or portable plugin client has been exercised.

The [October maintenance review](docs/maintenance-review-2026-10-08.md) records
the 2026-10-08 dependency refresh and its synchronized build constraints, plus
SPF record selection, TXT byte fidelity and bounded local MCP inputs. Those
changes shipped through the checked PR and release workflow; see the changelog.
The dependency audit still uses the frozen export with pip resolution disabled.

For correlation, prioritize the accuracy of the public observation and the
honesty of its explanation: documented vendor patterns, synthetic positive and
lookalike cases, duplicate-evidence checks, and sparse or failed collection.
Keep numerical diagnostics visibly model-relative. Independent calibration is
unestablished; no replacement population study, company interviews, or private
inventory collection is planned or required for maintenance. The cancelled
M365 frame remains closed. The
[canonical assurance priorities](docs/roadmap.md#current-assurance-priorities)
define this practical loop. General robustness envelopes remain conditional
research rather than a promised product feature.

The September assurance pass makes that order concrete: preserve collection
caveats across output formats, correct unsupported catalog claims before
growing coverage, make profile-specific installation diagnostics reproducible,
and exercise the installed wheel outside its source checkout. The
[claim-review ledger](validation/2026-09-05-catalog-claim-review.md) records
retirements and a separate unpromoted research queue. Passing these gates is
bounded implementation evidence, not enterprise certification, calibrated
accuracy, or proof that any named organization should adopt recon.

The portable Agent Plugins candidate remains an offline maintainer track. Its
schema validation and frozen client preflight are useful readiness evidence,
not a compatibility claim or conformance claim. Resume the paired client frame
only under the frozen rules in
[the agent-portability declaration](docs/agent-portability-evaluation-declaration.md).

## Version path (order of operations)

There are no calendar estimates. Patch releases remain available for security,
silent-failure, and contract-preserving fixes.

| Version | State | Boundary |
|---|---|---|
| v2.10 through v2.14 | Shipped | Evidence audit, MCP v2 adoption, the structural fusion decision, caller-held capsules, and catalog-quality measurement |
| v2.15 | Shipped | Default-view claim clarity, accessible `--plain`, and pre-collection validation |
| v2.16 | Shipped | One shared briefing across panel, plain, Markdown, and MCP text, plus renderer parity gates |
| v2.17 | Shipped | Additive downstream connection map while preserving briefing cuts |
| v2.18 | Shipped | NamespaceReviewBundle v1 plus contract-preserving fixes and maintenance |
| v2.19 | Shipped | Catalog and operator assurance, reproducible builds, and reviewed release preparation |
| v2.20 | Shipped | Installation and update recovery, accessible prose, and the native Omarchy panel |
| v2.21 | Shipped; maintenance continues | Collection truth, the Python 3.15 toolchain, and the interface rules from the October issue sweep |
| v2.22 through v2.26 | Shipped | Collection isolation, catalog tooling, typing, operator fixes and the encrypted DNS view |
| v2.27 | Shipped | Registry publication, catalog reviews, evidence sensitivity and offline artifact integrity |
| v2.28 through v2.31 | Shipped | Pure-Python TXT/batch/Bayesian performance work, nine-node sensitivity audits, and verified catalog waves |
| v2.32 | Shipped | Opt-in resumable CertSpotter CT fallback queue, local SQLite run history with read-only local MCP tools, and claim-truth, renderer, schema, and catalog polish |
| v2.33 | Shipped | Lookup-scoped encrypted DNS pooling, caller-safe EDNS0/AD metadata Stage 1, MCP single-flight request sharing and bounded soft deadlines, Wave 8 catalog refresh, source-ingestion hardening, and MCP SDK 2.4.1 / registry publisher v1.8.41 currency |
| v2.34 | Shipped | ADR-0020 additive schema 1.1 DNS provenance envelope (`unavailable_reasons` and `expires_at`), Wave 9 catalog verification (425/1,162 dated), ClusterFuzzLite base-builder refresh, overhauled README with pipeline diagram, bug-hunt and security-audit hardening (#535, #536), and Python 3.15.3 / uv 0.14.0 toolchain currency (#534, #542) |
| v2.35 | Prepared for release | Wave 10 parser hardening and 130 verified 2025-2026 fingerprints (924 entries, 735 slugs, 1,285 detections; 559 dated / 43.5 percent), CertSpotter terminal Link header pagination and CT diagnostics (#562), regex/input security hardening, 12 logic and catalog bug fixes, Python 3.15 PEP 810 lazy imports and Bayesian loader caching (#565, #566), plus refreshed synthetic visuals and agent-ready README |
| v3.0, conditional | Not scheduled | Exists only if a genuine claim or observation contract change cannot remain additive; otherwise v2 remains current |

The fusion omitted-choice change is claim-neutral compatibility debt. The
implicit v2 default stays enabled and silent. `--fusion` and `--no-fusion` pin
behavior if an operator wants a fixed choice. A default change may ride a
genuine major boundary if one is required, but it does not justify a major
release by itself.

## Standing loops

| Loop | Cadence | Pass condition |
|---|---|---|
| Fingerprint freshness | Monthly and on a known vendor change or missed detection | Promoted rules have current public or disclosure-safe support, fictional positives, lookalike negatives, scoped wording, and provenance tests |
| Catalog drift | Quarterly or by declared window | Frozen thresholds hold; comparisons across unequal catalog digests are withheld; no promotion comes from the drift frame |
| Black-box renderer review | Per human-surface release | Compact surfaces keep their intended cuts and agree on claim meaning |
| Claim audit | Every material claim change | All discovered claim families remain fail closed with exact or explicitly bounded lineage |
| MCP compatibility | CI and SDK events | Exact 1.28.1, 2.0.0, and 2.4.1 rows remain green |
| Dependency and supply chain | Weekly, on advisory, and per release | CI, CodeQL, Scorecard, secrets scan, dependency audit, SBOM, provenance, and artifact parity remain green |
| Release readiness | Every release | Main, tag, GitHub Release, and PyPI identify one commit and one artifact set |

Catalog detail lives in [docs/catalog-strategy.md](docs/catalog-strategy.md).
The executable [maintenance workflow](docs/catalog-maintenance.md) starts with
a harness-neutral skill and fictional offline example, then separates private
corpus planning, bounded collection, rule triage and monthly reference receipts.
New rounds must bind their
actual exclusions and preserve untouched holdouts; a classified-surface uplift
is not independent precision or permission for automatic promotion.
Quality and publication evidence lives in
[docs/strategic-gap-audit.md](docs/strategic-gap-audit.md). External submission
work must rerun the
[submission freeze checklist](docs/submission-freeze-checklist.md). The
[2026-06-30 local proof](validation/2026-06-30-submission-freeze-local-proof.md)
is the most recent historical public proof memo, not a freeze of the current
package.

## Active tracks

1. **Evidence-semantic integrity:** maintenance at the highest trust rank. Any
   new or stronger claim surface reopens the fail-closed audit.
2. **MCP compatibility:** keep both supported SDK generations and complete
   local resource/tool diagnostics green.
3. **Product quality:** stability soak, operator feedback, renderer parity, and
   reproducible black-box tests. Preserve complete accessibility guidance and
   incomplete-comparison diagnostics across human surfaces. Do not substitute
   feature count for quality.
4. **Catalog quality:** continue bounded freshness and drift work. Do not stamp
   unverifiable dates or promote from evaluation holdouts.
5. **Vendor-role visibility:** the human renderer decision is complete. Any
   change to stable `slugs` remains at the claim-envelope boundary.
6. **Optional operator-hosted access:** lower-priority draft work only. Local CLI
   and stdio MCP remain complete; the project does not operate a service.

## What Is Deliberately Not Next

| Work | Gate that could unblock it |
|---|---|
| New collectors, scores, or inference machinery | Demonstrated operator miss plus the existing evidence and stability gates |
| Set-level NamespaceReviewBundle | Stable single-namespace use plus a named consumer; membership remains caller-supplied |
| Broad catalog growth | Independently reviewed vendor evidence and the precision budget |
| Portable Agent Plugins promotion | Reproducible install, discovery, launch, update, and failure evidence from every frozen representative client |
| OKF knowledge export | Named consumer, v0.2 mapping, lifecycle model, and privacy review |
| More cloud provider infrastructure | Named operator and provider-specific validation |
| Project-operated public multi-tenant service | Separate product, governance, and funding decision |
| Native acceleration | Product-shaped profiling and the ADR-0010 evidence gates |
| Overall security or maturity rating | Out of scope; recon reports bounded public observations |

## Invariants

**Collection boundary:** public metadata only. DNS queries may be observed by
recursive and authoritative infrastructure. MTA-STS is the sole default
target-owned HTTP request. Google CSE and BIMI certificate probes are explicit
opt-in direct probes. No credentials, scanning, exploit checks, or generic
target application crawling.

**Claim discipline:** a domain is a query coordinate, not an organization
identifier. Sparse stays sparse. Source failure is unavailable, never negative.
Parent-platform presence is not child-product use. The public-evidence index is
not an overall security rating.

**Data handling:** no committed real-target corpus. Examples use synthetic or
reserved namespaces. Public validation artifacts are aggregate-only or carry a
disclosure-safe basis.

**Surface stability:** CLI, JSON, MCP, cache, and import changes follow
[docs/stability.md](docs/stability.md). Briefing and full-map surfaces keep their
separate jobs. Portable formats remain additive projections and never silently
replace stable JSON or MCP contracts.

## Where to read more

| Question | Document |
|---|---|
| Canonical plan and detailed gates | [docs/roadmap.md](docs/roadmap.md) |
| Historical planning | [docs/roadmap-history.md](docs/roadmap-history.md) |
| Shipped changes | [CHANGELOG.md](CHANGELOG.md) |
| Evidence and quality proof | [docs/strategic-gap-audit.md](docs/strategic-gap-audit.md) |
| Claim audit | [docs/default-claim-audit.md](docs/default-claim-audit.md) |
| Catalog maintenance | [docs/catalog-strategy.md](docs/catalog-strategy.md) |
| Release process | [docs/release-process.md](docs/release-process.md) |
| Publication freeze | [docs/submission-freeze-checklist.md](docs/submission-freeze-checklist.md) |
