# JSON Output Schema

This document is the stable contract for `recon <domain> --json` output,
current as of v2.0. Any field marked **stable** will not change shape or type
between patch or minor releases; removing or renaming one requires a major
version bump and a deprecation window. Consumers should ignore unknown fields:
additive changes (new fields) are non-breaking within the 2.x line.

For the broader stability policy, see [`stability.md`](stability.md).

`docs/surface-inventory.json`, `docs/cli-surface.md`, and
`recon://surface-inventory` are generated discovery context and drift guards,
not stable runtime API contracts.
[ADR-0007](adr/0007-surface-inventory-discovery-context.md) records the promotion gate.

Conformance tests at `tests/test_json_schema_contract.py` assert that every
documented field is present and correctly typed on a fixture TenantInfo.

---

## Output modes

`recon` emits more than one JSON shape. The top-level object documented
below is the shape of one mode only: a successful single-domain lookup.
The table tells you what to expect from each mode so you can pick a parser
without guessing.

| Invocation | Top-level shape | Per-record shape |
|---|---|---|
| `recon <domain> --json` | a single object | the top-level object below (success), or exit code 2/3 with no JSON on validation/no-data failures |
| `recon batch <file> --json` | a bare JSON array, one element per order-preserved deduplicated key | each element is either a success object (the top-level object below) or a `BatchErrorRecord`; valid URL, sub-host, and apex variants that normalize to one canonical apex share one key |
| `recon batch <file> --json --include-ecosystem` | a `BatchResult` wrapper object `{domains, ecosystem_hyperedges}` | `domains` elements are success objects or `BatchErrorRecord`; the wrapper remains present even when no domain resolves |
| `recon batch <file> --json --include-ecosystem --summary --summary-schema 2.2` | the same `BatchResult` wrapper with additive `cohort_summary` | ordered domain records and ecosystem hyperedges remain present; `cohort_summary` is aggregate-only and names no domain |
| `recon batch <file> --ndjson` | one JSON object per line (newline-delimited) | each line is a success object or a `BatchErrorRecord` |
| `recon delta <domain> --json` / `recon <domain> --compare <file> --json` | a single `DeltaReport` object | n/a |
| `recon review <domain> --json` | a single NamespaceReviewBundle success or typed collection-failure object | the separate ReviewBundle schema below; a failed baseline retains exit code 3 or 4 |
| `recon capsule capture <domain> --json` | a write-receipt object; the full capsule is written to the caller-owned file | the capsule file uses its separate schema below |
| `recon capsule replay <file> --json` | a single `observation_capsule_replay` object | n/a |
| `recon capsule compare <before> <after> --json` | a single `observation_capsule_delta` object | n/a |
| `recon batch <file> --summary --json` | a single `cohort_summary` object (`record_type: "cohort_summary"`, `schema_version: "2.1"` by default; select `--summary-schema 2.2` explicitly) | n/a (aggregate-only; no per-domain records) |
| `recon doctor --json` / `recon doctor --client=<name> --json` | a single doctor report object `{schema_version, mode, recon_version, checks, summary, notes}` | each `checks` element is `{name, status, detail, next}`; see [Doctor report](#doctor-report-recon-doctor---json) |

The machine-readable form of each shape lives in
[`recon-schema.json`](recon-schema.json): the document root is the
single-domain success object; `$defs/BatchArray`, `$defs/BatchResult`,
`$defs/CohortSummary`, `$defs/BatchNdjsonRecord`, `$defs/BatchErrorRecord`, and
`$defs/DeltaReport` cover the rest.

Observation capsules are intentionally outside `recon-schema.json`, so adding
them does not widen the stable v2 lookup object. Capsule files, offline replay
records, and classified capsule deltas use the separate Draft 2020-12
[`observation-capsule-schema.json`](observation-capsule-schema.json). See
[`observation-capsules.md`](observation-capsules.md) for collection, replay,
comparison, integrity, privacy, and retention semantics. The small capture
write receipt is command status, not a retained evidence artifact.

### Doctor report (`recon doctor --json`)

`recon doctor --json` and `recon doctor --client=<name> --json` render the same
check list as the human view, as one JSON object on stdout with no human
header and no terminal escape codes. The process exit code matches the human
view: `1` for a failed default-mode check, `3` for a failed `--client` check,
and `0` when only `warn` or `info` rows are present. `--json` is refused with
exit code `2` for `--fix` (which writes files rather than reporting checks) and
`--mcp` (whose stdout is already the `mcpServers` reference config).

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | `1`. Raised only for a breaking change to this object. |
| `mode` | string | `doctor` or `client`. |
| `recon_version` | string | The running package version. |
| `client` | string | `--client` mode only: the inspected client name. |
| `checks` | array | One object per rendered row, in display order. |
| `checks[].name` | string | Row label, for example `DNS resolution`. |
| `checks[].status` | string | `ok`, `warn`, `fail`, or `info`, the same word the human row prints. |
| `checks[].detail` | string | Row detail text. |
| `checks[].next` | string or null | Next step for a failed or warning row; null when none applies. |
| `summary.status` | string | Worst status present: `fail`, `warn`, or `ok` (`info` rows never raise it). |
| `summary.ok` / `warn` / `fail` / `info` / `total` | integer | Row counts. |
| `summary.message` | string | The closing line the human view prints. |
| `summary.next` | string or null | The first failing row's next step, else the first warning's, else null. |
| `summary.exit_code` | integer | The process exit code. |
| `notes` | array of strings | `--client` teaching notes; empty in default mode. |

Row names and detail text are diagnostics, not a contract: automation should
key on `status`, the counts, and `exit_code`. This object is outside
`recon-schema.json` and additive fields may appear in a minor release.

NamespaceReviewBundle artifacts are also intentionally outside
`recon-schema.json`. `recon review <domain> --json`, its optional `--output`
file, and MCP `build_review_bundle` use the separate self-contained Draft
2020-12 [`review-bundle-schema.json`](review-bundle-schema.json). See
[`review-bundles.md`](review-bundles.md) for fresh collection, failure,
integrity, privacy, rendering, and retention semantics.

The `cohort_summary` mode (`recon batch --summary`) is a versioned aggregate-only
document, distinct from the `"2.0"` single-domain record. The released 2.1
contract remains the default. `--summary-schema 2.2` opts into fresh
contract-scoped DMARC rates, corrected missing-value handling, and explicit
metric kinds. The downstream reducer exposes the same selection through
`--schema-version`; its 2.2 DMARC projection is atemporal because stable tenant
JSON omits observation time. These cohort identifiers select exact contracts;
they are not package SemVer ranges. Changing the default or removing 2.1 would
require the deprecation window and package-major release in
[`stability.md`](stability.md). Neither version reports per-domain records, and
the two transient 2.2 projections are never emitted. Shape and small-cell policy are documented in
[`aggregate-state.md`](aggregate-state.md). It is not part of the v2.0
single-domain contract. Its 2.1 and 2.2 shapes are mirrored under
`$defs/CohortSummary` in `recon-schema.json`; the optional
`BatchResult.cohort_summary` field embeds the same selected contract when
`--summary` and `--include-ecosystem` are combined.

### `BatchErrorRecord` (batch / NDJSON only)

When a single domain in a batch run fails (input validation or a lookup
error), recon emits an error record in place of the success object rather
than dropping the domain silently:

```json
{"domain": "not a domain", "error": "invalid domain syntax", "error_kind": "validation", "record_type": "error"}
```

Four keys: `domain` and `error` (both strings), `error_kind` (enum:
`validation`, `lookup`, `timeout`), and `record_type` (const `"error"`).
`error_kind` follows the structured failure path and must not be inferred from
words in `error`. Unexpected internal per-domain failures use `lookup` with a
stable redacted message; full exception detail is not part of this contract.
The shape is disjoint from the single-domain success object (which carries
dozens of required fields), so a consumer can branch on the key set alone.
The deterministic envelope-classification rule a consumer should apply to any
batch / NDJSON record:

- `record_type` is `"error"` and the key set is exactly `{domain, error, error_kind, record_type}` -> error record;
- `record_type` is `"lookup"` and the key set is a superset of the required single-domain fields -> success object;
- an explicit, unknown `record_type` -> malformed, reject;
- records without `record_type` use the documented pre-v2.0 key-set fallback;
- anything else -> malformed, reject.

That rule is implemented for in-process consumers as
`recon_tool.schema_contract.classify_batch_record`, and exercised against a
synthetic batch sample in `tests/test_batch_ndjson_schema.py`. A success
object in batch `--json` may carry the extra batch-only cross-domain fields
described under [Batch-only cross-domain fields](#batch-only-cross-domain-fields-batch---json);
those keep it a superset of the required set, so the rule still classifies
it as a success object. The helper classifies envelopes; it does not validate
property types, enum values, or nested objects. Consumers that require full
record validation must apply `docs/recon-schema.json` or the byte-identical
packaged schema after classification.

---

## Exit codes

The CLI returns a small, stable set of process exit codes so a script can
branch on the outcome without parsing output. They are defined in
[`src/recon_tool/exit_codes.py`](../src/recon_tool/exit_codes.py) and shared by
the CLI and the MCP server entry point.

| Code | Name | Meaning |
|---|---|---|
| `0` | success | The command completed and produced its output. |
| `1` | general error | An explicitly handled command or server failure that is neither validation, no-data, nor a caught pipeline case, such as a missing optional MCP dependency or failed doctor check. It is also Python's default if an exception escapes before the CLI last-resort handler is active, or from an alternate entry point without that handler. |
| `2` | validation error | Input recon rejected before doing work: a malformed domain, a missing file, mutually exclusive flags, or a refused unsafe invocation. No JSON is emitted on this path. |
| `3` | no data | The target resolved but no information was available, or `recon delta` had no cached baseline. No JSON is emitted on this path. |
| `4` | internal error | A network or pipeline failure recon caught and classified, or an unexpected runtime crash caught by the CLI last-resort handler. |

Notes for scripters:

- Codes `2`, `3`, and `4` are emitted deliberately by the lookup and delta
  paths; the top-level CLI crash handler also emits `4`. Code `1` covers
  explicitly handled general failures and pre-handler fallbacks; `0` is
  success. `recon delta` and `recon <domain> --compare <file>` follow the same
  contract.
- For a single-domain lookup, only `error_type="no_data"` maps to `3`.
  Aggregate timeout, `all_sources_failed`, and unknown structured resolver
  failures are caught pipeline failures and map to `4`. When every DNS query
  times out or finds no usable nameserver and every identity endpoint fails,
  the lookup is `all_sources_failed` (exit `4`), not an empty success. An
  apex NXDOMAIN is a clean observed-empty answer and still exits `0`.
- A first `recon delta` call with no cached snapshot maps to `3`, performs no
  live resolution, and emits no delta payload. Run the ordinary lookup once to
  establish the baseline.
- Capsule parse, integrity, domain, timestamp, existing-output, and schema
  failures map to `2`. A caught live capture pipeline failure maps to `4`.
  Replay and comparison perform no network calls.
- On `2`, `3`, and `4` the `--json` modes write no JSON to stdout, so a consumer
  should check the exit code before parsing. On success, `--verbose` diagnostics
  use stderr and do not prefix the JSON payload.
- `recon fingerprints check` (the bundled fingerprint validator) returns `0`
  when every entry passes, `1` when any entry fails or a duplicate slug is
  found, and `2` when the path is missing or holds no YAML.

---

## Top-level object

A successful single-domain `recon <domain> --json` lookup returns one object
with the following fields. Other JSON modes use the shapes in the output-mode
table above. Field order in emitted JSON is not guaranteed; use the key name.

### Core identity

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `tenant_id` | string | yes | UUID | stable | Microsoft 365 tenant UUID when observed. `null` means no UUID was observed; it does not distinguish a non-M365 domain from unavailable, incomplete, or non-disclosing tenant discovery. |
| `display_name` | string | no | n/a | stable | Best available public display label, which may be an identity-provider federation brand; falls back to the queried domain. It is not a verified legal organization name or ownership claim. |
| `display_name_verified` | bool | no | `false` | stable | Additive; always `false` on current records. recon never verifies `display_name`: it is a provider-reported string (for Microsoft 365, the GetUserRealm federation brand name, which the tenant administrator sets) or the queried-domain fallback. The panel, `--plain`, `--md` and MCP text mark a provider-reported name `(unverified)`. Optional in the schema so older records still validate; treat absence as `false`. |
| `default_domain` | string | no | n/a | stable | Primary domain within the tenant. Falls back to the queried domain when no tenant was detected. |
| `queried_domain` | string | no | n/a | stable | The registrable apex (eTLD+1) recon analyzed, after validating and normalizing the input. A pasted URL or sub-host is reduced to its apex (`mail.example.co.uk` → `example.co.uk`); `--exact` keeps the literal host. |

### Provider & confidence

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `provider` | string | no | n/a | stable | Evidence-role summary of MX delivery paths, gateways, and possible downstream indicators (e.g. `"Microsoft 365 (MX delivery path) + Proofpoint gateway (MX delivery path)"`). Joined entries have no primary or secondary ordering semantics and do not prove complete product use. |
| `confidence` | string | no | `high \| medium \| low` | stable | Deterministic merged-output summary tier derived from source, same-claim corroboration, and degradation heuristics; not confidence in every claim or a calibrated probability. |
| `evidence_confidence` | string | no | `high \| medium \| low` | stable | Count-based confidence from distinct, error-free sources contributing useful data. |
| `inference_confidence` | string | no | `high \| medium \| low` | stable | Strength of the strongest error-free, same-claim corroboration chain; unrelated claims do not combine. |
| `region` | string | yes | e.g. `NA`, `EU`, `WW` | stable | Geographic region when detectable via OIDC. |
| `auth_type` | string | yes | `Federated \| Managed` | stable | M365 authentication style. |
| `google_auth_type` | string | yes | `Federated \| Managed` | stable | Google Workspace authentication style. |
| `google_idp_name` | string | yes | e.g. `Okta`, `Ping Identity` | stable | Third-party IdP name for GWS when detectable. |
| `primary_email_provider` | string | yes | n/a | stable | Schema-compatible field containing provider names observed directly in MX. Joined values are an unordered set and do not assert primacy. |
| `likely_primary_email_provider` | string | yes | n/a | stable | Possible downstream provider indicator from non-MX role evidence when MX names only a gateway. It is not a primary-provider claim. |
| `email_gateway` | string | yes | n/a | stable | MX-detected email security gateway (Proofpoint, Mimecast, etc.). |

### Sources & degradation

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `sources` | `list[string]` | no | subset of source names | stable | Distinct source names from error-free results that contributed useful data. |
| `partial` | bool | no | n/a | stable | `true` when a **core** source or core collector-channel marker is in `degraded_sources`. CT-only degradation does not flip this flag, matching `docs/recon-schema.json`. |
| `degraded_sources` | `list[string]` | no | n/a | stable | Stable source, collector-channel, or detector identifiers that failed or were unavailable, such as `dns_records`, `dns:dmarc`, `dns:mx`, or `detector:email_security`. Values can be finer-grained than top-level `sources`; an unavailable channel is unobserved, not a negative result. |
| `dns_name_status` | string | n/a (conditional) | `nxdomain` | stable | Conditional and additive: present only when the configured resolver returned NXDOMAIN for the queried name itself (the registrable apex, or the literal host under `--exact`) and returned no NOERROR response for it. A clean, observed-empty response, so it is not listed in `degraded_sources`, does not change `partial`, and does not change the exit code. It is not DNSSEC-validated denial. The field is absent for NoAnswer, resolver failure, a missing subdomain under an existing apex, and older records, so absence does not establish that the name exists. |
| `reserved_name` | bool | n/a (conditional) | `true` | stable | Conditional and additive: present only as `true` when `queried_domain` is, or sits below, a reserved special-use name: `example.com`, `example.net`, `example.org`, `.example`, `.test`, `.invalid`, `.localhost` (RFC 2606, RFC 6761), `.local` (RFC 6762), `.onion` (RFC 7686), `.alt` (RFC 9476), and the forward special-use names under `arpa` (`home.arpa`, `ipv4only.arpa`, `resolver.arpa`, `service.arpa`, `6tisch.arpa`, `eap-noob.arpa`). Public answers for such a name are residue, not evidence about an organization; human surfaces print `Reserved name: results are public residue, not an organization.` under the title. Absent for every other name and for older records. |

### Services & detection

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `services` | `list[string]` | no | n/a | stable | Human-readable labels derived from public fingerprints and reviewed rules; not proof of active product use. |
| `slugs` | `list[string]` | no | n/a | stable | Stable identifiers for observed **fingerprint-catalog pattern** matches; not product-use claims. Aggregated from per-source detections, so a vendor observed only through an identity endpoint (OIDC discovery, GetUserRealm) is **not** listed here. See the note below. |
| `detection_scores` | object | no | `{slug: score_level}` | stable | Per-slug evidence-strength level (`"low" \| "medium" \| "high"`), not a probability or truth confidence. Derived from retained `evidence` records, whose slug set is a **superset** of `slugs`. See the note below. |
| `insights` | `list[string]` | no | n/a | stable | Derived, hedged observations from public evidence. Exact wording may evolve; they are not verified private-state intelligence or proof of product use. |
| `connection_map` | object | no | n/a | stable | Derived grouping of the same observed vendors and related hosts the briefing already collected. Always emitted. `lanes` follow the panel display categories (Email, Identity, Cloud, Security, AI, Data & Analytics, Collaboration, Business Apps); empty `entries` mean no catalog match in that lane (unresolved, not proof the product is unused). `related_host_classes` keeps every `related_domains` name under a first-label class (`auth.`, `shop.`, `other.`). `explicit_absences` copies `email_gateway` and `mta_sts_mode` (null stays null). Does not replace `services`, `slugs`, `related_domains`, or `surface_attributions`. See [`ConnectionMap`](#connectionmap). |

> **`slugs` is not the full vendor list.** `slugs` answers "which catalog
> patterns matched", and the catalog matches DNS records. `detection_scores`,
> `slug_confidences`, and `evidence` answer "which vendors did any source
> observe", and identity endpoints are sources too. A record can therefore
> carry `tenant_id`, `auth_type: Federated`, `cloud_instance`, a
> `microsoft365` entry in `detection_scores`, and `microsoft365` evidence
> rows, while `slugs` and `services` omit `microsoft365` because no DNS
> pattern matched. That is the documented behavior, not a dropped detection.
> A consumer asking "is this an M365 tenant?" should read `tenant_id` and
> `detection_scores`, never `slugs` alone.
>
> The **compact panel** half of this is settled:
> [ADR-0015](adr/0015-role-split-vendor-claims-in-the-default-view.md) makes the
> default view name a mail vendor and an identity vendor separately, with their
> roles, when the two differ, so a reader who stops at the panel no longer forms
> a single wrong primary. That changed the rendering only. Whether `slugs`
> itself should carry identity-observed vendors remains open and cannot change
> silently, because `slugs` is a stable field; it is tracked in
> [ROADMAP.md](../ROADMAP.md) against the v3 claim-envelope boundary.

### Domains

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `domain_count` | int | no | `0+` | stable | Number of domain strings retained from bounded public tenant-discovery responses. It is not organization size or guaranteed tenant cardinality. |
| `tenant_domains` | `list[string]` | no | n/a | stable | Domain strings retained from bounded public tenant-discovery responses. The list may be incomplete and does not establish ownership or an exhaustive tenant namespace. |
| `related_domains` | `list[string]` | no | n/a | stable | Domain names linked by bounded CT, CNAME, Exchange/identity endpoint, autodiscover, or DKIM tenant-domain breadcrumbs. A degraded CNAME-classification pass does not erase names retained from a separately successful CT path; `surface_attributions` can therefore be empty while this list is populated. The stable field name does not imply ownership or an organizational relationship. |
| `surface_attributions` | `list[SurfaceAttribution]` | no | n/a | stable | Per-subdomain attribution of each related domain to a SaaS or infrastructure provider, from CNAME-chain classification. Empty when nothing classified. See the [`SurfaceAttribution`](#surfaceattribution) nested object. |

### Email security

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `email_security_score` | int | no | `0-5` | stable | Compatibility count of five observed-present public controls: effectively enforcing DMARC, DKIM selectors, SPF strict (`-all`), MTA-STS in effect, and BIMI. Since v2.7.1 an MTA-STS policy fetched with RFC 8461 `mode: none` does not count, because that mode means the policy is not in effect; a domain that published and then disabled MTA-STS previously scored the same as one enforcing it. The `mta_sts_mode` field still reports `none`, so the observation stays visible. If a constituent channel is unavailable, the count is incomplete; consult `degraded_sources` rather than treating uncounted controls as completed negatives. |
| `dmarc_policy` | string | yes | `reject \| quarantine \| none` | stable | Parser-valid explicit apex `p=` value. Under RFC 9989, a missing or invalid `p`, or invalid `sp` or `np`, can invoke an effective-none fallback only when `rua` contains a syntactically valid URI. recon retains the DMARC service and raw evidence for that fallback but leaves this field null rather than fabricating an explicit `p=none`. |
| `dmarc_pct` | int | yes | `0-100` | stable | Historic RFC 7489 `pct=` parameter retained as a compatibility extension; RFC 9989 removed it from the active grammar. |
| `mta_sts_mode` | string | yes | `enforce \| testing \| none` | stable | MTA-STS policy mode. |
| `site_verification_tokens` | `list[string]` | no | n/a | stable | TXT tokens observed on the apex (`google-site-verification=`, `MS=`, etc.). |

### CT / certificate intelligence

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `ct_provider_used` | string | yes | `crt.sh \| certspotter \| crt.sh (cached) \| certspotter (cached)` | best-effort | Which CT provider answered, or `(cached)` suffix when data came from the per-domain CT cache. CT best-effort: not in the required set, may be absent. |
| `ct_subdomain_count` | int | no | `0+` | stable | Number of subdomains returned after filtering. |
| `ct_cache_age_days` | int | yes | `0+` | best-effort | Age of the CT cache entry in days when cached data was used. `null` when from a live provider. CT best-effort: not in the required set, may be absent. |
| `ct_attempt_outcome` | string | yes | open string | best-effort | CT-pipeline telemetry (which provider path was tried, or why CT was skipped). Best-effort and **not** part of the guaranteed stable contract; the value set may grow. |
| `cert_summary` | object | yes | n/a | stable | Nested object: `{cert_count, issuer_diversity, issuance_velocity, newest_cert_age_days, oldest_cert_age_days, top_issuers}`. `null` when no CT data was obtained. |

### Sovereignty & Microsoft tenant metadata

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `cloud_instance` | string | yes | open string; known: `microsoftonline.com`, `microsoftonline.us`, `partner.microsoftonline.cn` | stable | Microsoft cloud-sovereignty host from M365 OIDC discovery. Open string (not a closed enum) since v2.0 (SH4); Microsoft controls the value. |
| `tenant_region_sub_scope` | string | yes | `GCC \| DOD \| USGov` | stable | Gov-cloud disambiguation from M365 OIDC. |
| `msgraph_host` | string | yes | `graph.microsoft.com \| graph.microsoft.us` | stable | Authoritative Microsoft Graph host. |

### Additional metadata

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `lexical_observations` | `list[string]` | no | n/a | stable | Hedged observations from CT subdomain lexical taxonomy. |
| `bimi_identity` | object | yes | n/a | stable | BIMI VMC identity from a trust-validated source: `{organization, country, state, locality, trademark}`. The current opt-in document probe does not populate this field from an unverified certificate subject. |
| `evidence_conflicts` | `list[EvidenceConflict]` | no | n/a | stable (v1.7+) | Disagreements among the six tracked merged fields: each entry preserves the candidate values from 2+ sources. An empty array means no disagreement was recorded for those fields, not that every claim-bearing field agreed. |
| `chain_motifs` | `list[ChainMotif]` | no | n/a | stable (v1.7+) | CNAME chain motifs that fired on related subdomains, for example Cloudflare to AWS origin or Akamai to Azure origin. Observable proxy/origin shape only; never an ownership claim. Catalog at [`src/recon_tool/data/motifs.yaml`](../src/recon_tool/data/motifs.yaml). |
| `infrastructure_clusters` | `InfrastructureClusterReport` | no | always | stable (v1.8+) | CT co-occurrence community detection report. `algorithm` ∈ {`louvain`, `connected_components`, `skipped`}; `modularity` is 0.0 in fallback / skipped paths. `partition_stability` / `stability_runs` (additive, 2.2.0+) report the Louvain seed-sweep consensus (mean pairwise ARI; null outside the Louvain path). Members sorted; clusters sorted by size desc. |
| `fingerprint_metadata` | `dict[string, FingerprintMetadata]` | no | always | stable (v1.8+) | Per-slug `{product_family, parent_vendor, bimi_org}` typed catalog or grouping metadata. Slugs without metadata are omitted. Empty object when nothing applies. It drives exact batch hyperedge labels and never implies ownership, administrative control, or a business relationship. |

### Bayesian fusion fields (stable v2.0+)

| Field | Type | Nullable | Values | Stability | Description |
|---|---|---|---|---|---|
| `slug_confidences` | `object` | no | map `{slug: score}`, `score` in `[0, 1]` | stable (v2.0+) | Per-slug evidence-strength scores from a Beta-shaped additive heuristic over retained positive evidence occurrences, parallel to `detection_scores`. Occurrences are not asserted independent, and scores are not externally calibrated probabilities. Populated only when fusion runs (see `fusion_enabled`). Reshaped from a positional pair array to an object map in v2.0 (SH2). See [`fusion.py`](../src/recon_tool/fusion.py). |
| `posterior_observations` | `list[PosteriorObservation]` | no | always present (empty when fusion off) | stable (v2.0+) | Model-relative marginal posteriors over the Bayesian network's high-level claims (M365 tenant, federated identity, email-policy enforcement, CDN fronting, and so on), each with an 80% evidence-responsive uncertainty band. Populated only when fusion runs (see `fusion_enabled`); empty array otherwise. See the [`PosteriorObservation`](#posteriorobservation-v20) nested object. |
| `fusion_enabled` | bool | no | n/a | stable (v2.0+) | True when the evidence-strength and Bayesian-network post-processing ran (SH6). v2 preserves the historical implicit enabled CLI default during the ADR-0013 transition; explicit advanced MCP tools are unchanged. When false, `slug_confidences` is an empty object and `posterior_observations` is an empty array. When true, `slug_confidences` can still be empty if no retained evidence carries a slug, while `posterior_observations` carries the network's fixed nodes. |
| `schema_version` | string | no | `"2.0"` | stable (v2.0+) | Contract version of this record (SH7), so a detached payload can be routed across a future 2.x to 3.0 boundary. |
| `record_type` | string | no | `lookup` | stable (v2.0+) | Output-mode discriminator (SH7); `lookup` on a single-domain success object. Batch wrappers, deltas, error records, and cohort summaries carry `batch_result` / `delta` / `error` / `cohort_summary`. |

---

## Nested objects

### `cert_summary`

```json
{
  "cert_count": 42,
  "issuer_diversity": 3,
  "issuance_velocity": 7,
  "newest_cert_age_days": 2,
  "oldest_cert_age_days": 730,
  "top_issuers": ["Let's Encrypt", "DigiCert", "Sectigo"],
  "wildcard_sibling_clusters": [
    {"names": ["api.example.com", "example.com", "www.example.com"]}
  ],
  "deployment_bursts": [
    {
      "window_start": "2024-05-01T12:00:00+00:00",
      "window_end": "2024-05-01T12:00:45+00:00",
      "span_seconds": 45,
      "names": ["api.example.com", "app.example.com", "www.example.com"]
    }
  ]
}
```

| Field | Type | Stability |
|---|---|---|
| `cert_count` | int | stable |
| `issuer_diversity` | int | stable |
| `issuance_velocity` | int (certs in last 90 days) | stable |
| `newest_cert_age_days` | int | stable |
| `oldest_cert_age_days` | int | stable |
| `top_issuers` | `list[string]` (up to 3) | stable |
| `wildcard_sibling_clusters` | `list[{names: [...]}]` | stable (v1.7+): each entry's `names` is the deduplicated, sorted concrete-name SANs from a single cert that also covered ≥1 wildcard SAN. Empty when no wildcard cert produced concrete siblings. Bounded (≤10 clusters, ≤20 names per cluster). |
| `deployment_bursts` | `list[CertBurst]` | stable (v1.7+): co-issuance cohorts within a 60s window with ≥3 distinct non-wildcard SANs. Output is relative (span_seconds + names) and never claims ownership. Bounded (≤8 bursts, ≤25 names per burst). |

`top_issuers` contains short display labels, not issuer identity keys. DN
inputs use their organization attribute, with a common-name fallback; a
provider's friendly label stays readable. The bounded display parser handles
escaped separators and quoted values but is not a DN validator. Exact SSL.com
and Sectigo legal-name aliases coalesce equivalent labels before ranking.
Current cache reads also normalize retained display labels without rewriting
files or certificate counts; an old cache cannot recover frequency information
beyond its retained top labels. Previously captured capsules keep their
recorded values. Provider coverage and branding can still differ over time;
these labels do not establish cryptographic issuer identity or trust. See the
[CertSpotter issuer contract](https://sslmate.com/help/reference/ct_search_api_v1),
[SSL.com repository](https://www.ssl.com/repository/), and
[Sectigo legal repository](https://www.sectigo.com/legal).

`CertBurst`:

```json
{
  "window_start": "ISO-8601 UTC",
  "window_end": "ISO-8601 UTC",
  "span_seconds": 45,
  "names": ["a.example.com", "b.example.com", "c.example.com"]
}
```

### `EvidenceConflict` (v1.7+)

```json
{
  "field": "display_name",
  "candidates": [
    {"value": "Synthetic Delta Corp", "source": "oidc", "confidence": "high"},
    {"value": "Synthetic Delta Corporation", "source": "userrealm", "confidence": "medium"}
  ]
}
```

`field` is one of: `display_name`, `auth_type`, `region`, `tenant_id`,
`dmarc_policy`, `google_auth_type`. The conflict-aware merger picks a winner
using the contributing source result's overall completeness tier. Candidate
`confidence` is that source-result tier, not field-specific reliability or
calibrated truth confidence. The array surfaces alternates so consumers can see
what was discarded. Other claim-bearing fields do not yet have complete
first-class conflict coverage.

### `ChainMotif` (v1.7+)

```json
{
  "motif_name": "cloudflare_to_aws",
  "display_name": "Cloudflare → AWS origin",
  "confidence": "medium",
  "subdomain": "api.example.com",
  "chain": ["edge.cloudflare.net", "origin.amazonaws.com"]
}
```

`chain` is the matched subsequence of hops, not the full original CNAME chain. Each motif fires on observable structure only, never an ownership claim. The built-in motif catalog is [`src/recon_tool/data/motifs.yaml`](../src/recon_tool/data/motifs.yaml) in the source tree and can be extended via `motifs.yaml` in recon's resolved config directory (`RECON_CONFIG_DIR`, existing legacy `~/.recon/`, or XDG config dir; additive only).

Every built-in marker declares `match_mode: dns_suffix`. Its patterns must be
valid ASCII hostnames; a hop matches an exact name or a child at a DNS-label
boundary. Case and one trailing root dot are ignored for matching, while the
retained chain keeps the original hop. Deceptive names such as
`cloudflare.net.attacker.invalid` and `notcloudflare.net`, malformed labels,
wildcards and URL strings do not match a `cloudflare.net` marker. Ordered
subsequences, intermediate hops and existing catalog/chain caps are unchanged.

Custom markers accept `match_mode: dns_suffix` or `match_mode: substring`.
Omitting the field retains historical substring semantics, including legitimate
non-domain fragments such as `edge-`; recon does not guess a custom marker's
intended grammar. Select `dns_suffix` for provider-domain attribution. An unknown
mode or invalid suffix pattern rejects the custom motif. This corrects built-in
provider attribution without silently changing existing custom fragment rules;
it adds no lookup JSON fields and implies no ownership, live deployment or
independent corroboration.

### `InfrastructureClusterReport` (v1.8+)

```json
{
  "algorithm": "louvain",
  "modularity": 0.42,
  "partition_stability": 0.93,
  "stability_runs": 8,
  "node_count": 18,
  "edge_count": 31,
  "clusters": [
    {
      "cluster_id": 0,
      "size": 5,
      "members": ["api.example.com", "auth.example.com", "id.example.com",
                  "login.example.com", "sso.example.com"],
      "shared_cert_count": 12,
      "dominant_issuer": "Let's Encrypt"
    }
  ]
}
```

`algorithm` is the detection path that produced the partition:

- `louvain`: graph fits inside the 500-node cap; the Louvain heuristic returned
  a partition.
- `connected_components`: construction was clipped, the graph exceeded its
  cap, or Louvain failed. The fallback reports `modularity` of 0.0.
- `skipped`: empty graph or no edges. `clusters` is empty.

`partition_stability` (number or null, additive, 2.2.0+) is the partition
consensus across a Louvain seed sweep: the mean pairwise adjusted Rand
index between the partitions produced by `stability_runs` distinct seeds
(CAL11). 1.0 means every seed landed on the identical partition; lower values
show optimizer seed sensitivity on that one fixed graph. They do not measure CT
data stability, model stability, significance, or partition correctness. It is `null`
outside the Louvain path, where the partition is deterministic and the
measure is not applicable; the *reported* clusters always come from the
fixed shipped seed, so output stays deterministic.

Each cluster member is a SAN hostname. A cluster groups names by observed
co-issuance, which need not connect every pair directly. The cluster's
`shared_cert_count` sums certificate entries across pairs of displayed
members. One entry with three displayed names contributes three, and a
repeat contributes another three. The corresponding edge count increases
by one per entry. Louvain counts each distinct SAN set once per pair.
See the [broad certificate example](evidence-sensitivity.md#one-broad-certificate).
No grouping establishes ownership. Raw edge data is not emitted in the default `--json`
envelope; use the `export_graph` MCP tool when you need it.

### `FingerprintMetadata` (v1.8+)

```json
{
  "product_family": "Microsoft 365",
  "parent_vendor": "Microsoft",
  "bimi_org": null
}
```

All three fields are optional. At least one is non-null in every
emitted record. Surfaced under the top-level `fingerprint_metadata`
object, keyed by detected slug.

### `EcosystemHyperedge` (v1.8+, batch-only)

```json
{
  "edge_type": "top_issuer",
  "key": "Let's Encrypt",
  "members": ["a.example.com", "b.example.com"]
}
```

`edge_type` is one of:

- `top_issuer`: domains share their CT top-issuer name.
- `bimi_org`: domains share a BIMI VMC organization (light-normalised).
- `parent_vendor`: domains have ≥1 detected slug carrying the same `parent_vendor` metadata.
- `shared_slugs`: pairwise overlap of at least 3 detected slugs after the
  batch-local ubiquitous-slug filter. `key` is the comma-joined intersection.

Surfaced under the top-level `ecosystem_hyperedges` array of the batch
JSON wrapper when `recon batch --json --include-ecosystem` is run. The
batch wrapper shape is `{ecosystem_hyperedges: [...], domains: [...]}`
in that mode; otherwise the batch JSON is just the per-domain array. The
wrapper is still emitted when every domain fails, with an empty edge array and
the errors under `domains`.

The implementation retains at most 200 hyperedges and 100 members per edge.
The wrapper's additive `ecosystem_completeness` reports source-unavailable and
failed namespaces, cohort-local baseline filtering, actual indexed pair visits,
candidate/member/output caps, and a known omitted-edge lower bound. When search
stops, `unvisited_qualifying_edges_unknown` is true: the retained edge count is
not the total, and unvisited qualifying edges are not invented as an exact
omission count. `omitted_member_occurrences` counts clipping in candidate edges,
not distinct omitted namespaces. Enumeration and filtering are separate:
`pair_search_complete` can be true while heuristic filtering removed slugs.

### Batch-only cross-domain fields (`batch --json`)

In `recon batch --json` output (the non-streaming path), a per-domain
success object may carry typed overlap fields that the
single-domain contract never emits. They are populated only when the
batch surfaced a typed overlap between two or more domains, and never
appear in single-domain `--json` or in `--ndjson` (which streams each
record before the batch-wide pass can run):

| Field | Type | Emitted when |
|---|---|---|
| `shared_verification_tokens` | `list[{token, peer}]` | two or more batch domains shared a TXT verification token |
| `shared_tenant` | `list[{tenant_id, peers}]` | two or more batch domains shared an M365 `tenant_id` |
| `shared_display_name` | `list[{display_name, normalized_name, peers}]` | two or more batch domains normalized to the same display name (hedged: customer-supplied brand text, not cryptographic) |
| `correlation_completeness` | object | every resolved non-streaming batch namespace, including those with no surfaced overlap |

Tenant and display-name peer lists retain the first ten other sorted members.
Smaller groups preserve their complete peer lists. The canonical per-domain
identity/name observations remain present across the batch and can supply the
shared group representation without materializing every peer pair. Exact
`omitted_tenant_peers` and `omitted_display_name_peers` counters identify clipped
projections; they are distinct overlap types, not an ownership assertion.

Tokens on more than 200 namespaces retain the existing high-cardinality filter.
Its exact suppressed peer-entry count is `high_cardinality_token_peers` on
each affected record. Other token groups are admitted in sorted-token order,
whole and symmetric, before expanding peers. Admission is bounded by 50,000
peer entries and an 8 MiB escaped-JSON peer-payload budget (including padding
for indentation). `omitted_token_peers` and `token_output_limited` distinguish
output limitations from the high-cardinality heuristic. Counts refer to peer
entries, so multiple different reused tokens can link the same peer repeatedly.

The diagnostic also names failed and source-unavailable comparison namespaces.
`enumeration_complete: false` prevents an empty projection from being mistaken
for fully observed absence. A true value covers the declared supplied-input
projection only; it establishes neither independence nor organizational
separation. Older records lacking the diagnostic make no completeness claim.

#### Batch correlation work and memory budgets

For the supported 10,000-namespace input bound, tenant/name projection inspects
at most eleven candidates per namespace per family and emits at most ten peer
references. That is at most 220,000 candidate inspections and 200,000 emitted
identity/name references, replacing the quadratic peer copies. Token peer
materialization is separately capped as above; known omitted counts come from
group cardinalities without expanding omitted pairs.

Shared-slug candidates use sorted inverted slug postings. Disjoint namespaces
require no pair comparisons. Each posting-pair encounter, including repeated
pairs, consumes the independent 100,000-visit budget. At most 100,000 unique
pairs are retained for deduplication, at most 2,000 candidate edges per type
are materialized, and final output retains 200 edges with 100 members each.
Selection order is deterministic before truncation: sorted slug postings and
member pairs, then existing edge-type precedence and edge-key/member order.
This can change the retained large-batch sample relative to the old quadratic
scan; uncapped small-batch overlaps keep their existing meaning.

Auxiliary memory is bounded by the supplied observation indexes, those pair
and candidate limits, and the emitted peer limits. In addition to the input
indexes, the upper bounds are 100,000 pair keys, 6,000 candidate edge objects
with at most 600,000 member references, 200,000 identity/name peer references
and 50,000 token peer objects. Encoded correlation output is bounded by these
reference limits, admitted escaped token bytes and the existing identifier
validation limits. These are operation/object/output budgets, not a fixed
process RSS promise or a cap on the full batch's original per-domain evidence.

The bare JSON-array versus opt-in ecosystem-wrapper contract is unchanged.
NDJSON streams before correlation and does not run or claim this enumeration.
Human batch panels likewise report per-namespace observations without a
cross-domain absence verdict; use the structured diagnostics for correlation
limits. No extra collection, resolver option or interactive choice is added.

These are additive: they leave the record a superset of the required
single-domain fields, so the batch-record rule still classifies it as a
success object.

### `bimi_identity`

```json
{
  "organization": "Synthetic Alpha Ltd",
  "country": "US",
  "state": "WA",
  "locality": "Redmond",
  "trademark": "SYNTHETIC ALPHA"
}
```

All string fields; all except `organization` nullable. Stability: stable. The
top-level field remains null when no trust-validated identity source is
available, including when the opt-in BIMI probe observes only a certificate
document without validating its chain and VMC profile.

### `SurfaceAttribution`

One entry per classified related subdomain, in the top-level
`surface_attributions` array.

```json
{
  "subdomain": "api.example.com",
  "primary_slug": "cloudflare",
  "primary_name": "Cloudflare",
  "primary_tier": "application",
  "infra_slug": "amazonaws",
  "infra_name": "AWS"
}
```

| Field | Type | Nullable | Stability | Description |
|---|---|---|---|---|
| `subdomain` | string | no | stable | The related subdomain attributed. |
| `primary_slug` | string | no | stable | Slug of the primary provider the CNAME chain resolves to. |
| `primary_name` | string | no | stable | Human-readable primary provider name. |
| `primary_tier` | string | no | stable | Provider tier: `application` or `infrastructure`. |
| `infra_slug` | string | yes | stable | Underlying infrastructure slug when the primary fronts another provider; `null` when none. |
| `infra_name` | string | yes | stable | Human-readable infrastructure name; `null` when none. |

Derived from CNAME-chain classification of `related_domains`; observable
proxy/origin shape only, never an ownership claim.

### `ConnectionMap`

Derived grouping of observed vendors and related hosts. Always emitted on
`--json`. Built at format time; not a new collection.

```json
{
  "lanes": [
    {
      "id": "ai",
      "label": "AI",
      "entries": [
        {
          "name": "OpenAI Enterprise",
          "slug": "openai",
          "role": "public TXT account indicator",
          "hosts": [],
          "summary": "OpenAI domain-verification TXT bound to a ChatGPT Team or Enterprise tenant."
        }
      ]
    }
  ],
  "related_host_classes": [
    {
      "prefix": "auth.",
      "hosts": ["auth.example.invalid"],
      "primary_slugs": ["auth0"]
    }
  ],
  "explicit_absences": {
    "email_gateway": null,
    "mta_sts_mode": null
  }
}
```

Empty `entries` on a lane mean no catalog match in that category. That is
unresolved, not proof the product is unused. `summary` is omitted when the
catalog has no detection description. `role` is `unavailable` for
unattributed matches, which JSON and `--md --full` keep.

### `PosteriorObservation` (v2.0+)

One entry per Bayesian-network node, present in the `posterior_observations`
array when fusion runs (empty array otherwise).

```json
{
  "name": "m365_tenant",
  "description": "Domain has a Microsoft 365 / Entra tenant.",
  "posterior": 0.97,
  "interval_low": 0.91,
  "interval_high": 1.0,
  "evidence_used": ["slug:microsoft365", "slug:entra-id"],
  "n_eff": 6.0,
  "sparse": false,
  "conflict_provenance": [],
  "evidence_ranked": [
    {"kind": "slug", "name": "microsoft365", "llr": 3.4549, "influence_pct": 100.0}
  ],
  "entropy_reduction_nats": 0.4773,
  "unit_counterfactuals": [
    {"unit": "m365_indicators", "kind": "group", "observed": "fired",
     "posterior_without": 0.3, "delta": 0.67}
  ]
}
```

| Field | Type | Stability | Description |
|---|---|---|---|
| `name` | string | stable (v2.0+) | Stable node identifier matching `bayesian_network.yaml`. |
| `description` | string | stable (v2.0+) | Plain-English claim the node encodes. |
| `posterior` | number | stable (v2.0+) | P(node=present \| observed evidence) under the committed manually encoded, partly development-corpus-informed model, in `[0, 1]`. |
| `interval_low` | number | stable (v2.0+) | Lower bound of the 80% evidence-responsive uncertainty band. This is not a Bayesian credible interval or frequentist confidence interval; see `correlation.md`. |
| `interval_high` | number | stable (v2.0+) | Upper bound of the 80% evidence-responsive uncertainty band. |
| `n_eff` | number | stable (v2.0+) | Effective display mass used to construct the band; lower usually means wider for a fixed posterior. Floors at 4. |
| `sparse` | bool | stable (v2.0+) | `true` when `n_eff` is at the configured floor. It identifies the minimum display-mass case, not a calibrated uncertainty level or a statement about whether informative absence was counted. |
| `evidence_used` | `list[string]` | stable (v2.0+) | Bound observations that fired, formatted `slug:<name>` or `signal:<name>`. |
| `conflict_provenance` | `list[string]` | stable (v2.0+) | Cross-source disagreements that contributed to this node's `n_eff` penalty (v1.9.1+). Empty when none. |
| `evidence_ranked` | `list[NodeEvidence]` | stable (v1.9.3.2+) | Fired bindings ranked by absolute LLR contribution, descending (the contributing set, one per correlation group). Empty when nothing fired; omitted on batch records, whose shape predates it. |
| `entropy_reduction_nats` | number | stable, additive (2.2.0+) | Signed marginal entropy change H(prior marginal) - H(posterior) in nats. It can be negative, is not pointwise information gain, and the sum can double count dependent nodes. |
| `unit_counterfactuals` | `list[NodeUnitCounterfactual]` | stable, additive (2.2.0+) | Exact leave-one-unit-out counterfactuals for every evidence unit informative for this node, sorted by absolute `delta` descending. See the sub-table below. |

#### `NodeUnitCounterfactual` (2.2.0+)

One evidence unit's exact leave-one-out influence on the node's posterior:
the engine re-runs exact inference with the unit masked as *structurally
unobserved* (not "observed to be absent" - the distinction matters on the
declarative policy node) and reports the counterfactual. The mask is global
across the DAG, so `posterior_without` reflects everything else still
observed, including support flowing from other nodes' evidence through the
CPTs. This is an evidence counterfactual over the model, never a causal
claim about the world, and the deltas are individually exact but **not
additive** - units interact through the DAG.

| Field | Type | Description |
|---|---|---|
| `unit` | string | Evidence-unit name: a correlation-group name (`m365_indicators`, `dmarc_policy`) or an ungrouped binding's slug/signal name. |
| `kind` | string | `group`, `slug`, or `signal`. |
| `observed` | string | `fired`, or `absent` for an informative absence on a declarative node (there `delta` is typically negative). |
| `posterior_without` | number | P(node=present \| evidence with this unit masked), in `[0, 1]`. |
| `delta` | number | `posterior − posterior_without`: positive when the unit pushes the node up. |

The model, the asymmetric (MNAR) likelihood, and what the 80% interval does and
does not claim live in [`correlation.md`](correlation.md).

---

## Structured records in expanded JSON modes

Some structured arrays are conditional, so a consumer should treat their
presence as optional and never infer "always present". They are intentionally
omitted from the schema's `required` list for the same reason. Two different
conditions gate them, and the distinction matters for privacy review:

- **Present whenever the data exists, on ordinary `--json`.** `evidence` is
  emitted by any structured lookup that retained at least one evidence record;
  no flag turns it on and no flag turns it off. It is absent only when nothing
  was retained. `--plain` linearises the same field. Because evidence records
  carry target-owned public values (`raw_value` holds the observed TXT string,
  the OIDC `tenant_id`, or the GetUserRealm `FederationBrandName`), a pipeline
  that persists default `--json` persists those values. Treat it as part of the
  default envelope when writing retention rules.
- **Present only with an explicit flag.** `explanations` (`--json --explain`),
  `explanation_dag` (`--json --explain`, or
  `lookup_tenant(format="json", explain=true)` through MCP), and
  `unclassified_cname_chains` (`--include-unclassified` in structured output).
The same private catalog-maintenance option also adds
`dns_catalog_summary` and `unclassified_dns_observations`. The summary has one
row for each bounded catalog path with availability, opportunity, observed,
classified, unclassified, and truncation counts. The observation array carries
the unmatched owner and value needed for private triage. Both are diagnostic,
off by default, excluded from the stable schema and disk cache, and may contain
target-owned public DNS values. Keep their output in an ignored private
validation workspace.

Plain panel `--explain` output renders source status and flat explanations. It
does not emit the structured `explanation_dag` object.

### `evidence` (present on any structured lookup that retained evidence)

```json
[
  {
    "source_type": "TXT",
    "raw_value": "v=spf1 include:spf.protection.outlook.com ...",
    "rule_name": "SPF M365",
    "slug": "microsoft365"
  },
  ...
]
```

Stability: **stable**; the fields inside each record (`source_type`,
`raw_value`, `rule_name`, `slug`) will not change shape. Presence is
data-conditional, not flag-conditional: the array appears on plain `--json`
whenever the lookup retained evidence, and `--explain` adds `explanations` and
`explanation_dag` alongside it without changing these records.

### `explanations` (present with explained JSON through CLI or MCP)

Each flat record contains `item_name`, `item_type`, `matched_evidence`,
`fired_rules`, `confidence_derivation`, `weakening_conditions`, and
`curated_explanation`. Current versions also emit `lineage_status` and
`lineage_rule_ids`. Those two lineage fields are additive and optional in the
schema so explained v2 payloads captured before their introduction remain
valid. `lineage_rule_ids` contains at most one exact emitter ID with the current
record shape.

Stability: **stable** within the explained JSON contract. Consumers should use
`lineage_status` to distinguish exact generation-time lineage from reconstructed
or unsupported explanations.

### `explanation_dag` (present with explained JSON through CLI or MCP)

Stability: **stable, schema version 1**. The exact top-level keys are:

- `nodes`: occurrence-aware evidence and fired-rule nodes plus shared slug,
  signal, insight, observation, and confidence nodes. Fired-rule occurrences
  are terminal-scoped so an identical rule label cannot cross-connect two
  explanations.
- `edges`: directed `{source, target, relation}` records. Current relations are
  `detected-by` (evidence to slug), `matched-rule` (evidence to rule only when
  the retained `EvidenceRecord.rule_name` exactly equals the fired-rule label),
  `supports-rule` (evidence to a rule when the generation-time association was
  retained),
  `contributes-to` (slug to explanation terminal), and `fired` (rule to
  explanation terminal). When that exact rule association was not retained,
  evidence reaches the terminal through its slug and recon does not invent a
  rule-specific edge.
- `schema_version`: integer `1`.
- `provenance_complete`: `true` exactly when every signal, insight,
  observation, and confidence terminal is reachable from at least one evidence
  node.
- `disconnected_terminals`: sorted terminal node IDs that are not reachable
  from evidence. An empty list accompanies `provenance_complete=true`.
- `exact_provenance_complete`: `true` exactly when every terminal has a
  retained evidence to exact rule to terminal path.
- `lineage_disconnected_terminals`: sorted terminal node IDs without that
  stronger exact path. Every reconstructed, unsupported, exact-rule-only, or
  evidence-empty terminal appears here.

The completeness fields are additive and optional in schema version 1 so
previously captured DAG objects remain valid; current recon versions always
emit all four diagnostics. They describe the graph actually emitted. They do not
manufacture an evidence link for a conclusion whose generator did not retain
one. The flat `explanations` list remains available alongside this additive
graph.

Every terminal node and flat explanation carries a `lineage_status` of `exact`,
`exact_rule_only`, `reconstructed`, or `unsupported`. Current built-in insight
claims retain exact generation-time associations. Exact and exact-rule-only
records carry one emitter ID in `lineage_rule_ids`; the current record shape
rejects multiple rule IDs because it cannot represent a separate evidence set
for each rule without inventing cross-product edges. Legacy caller-supplied
insight strings, confidence explanations, and legacy posture proxies remain
explicitly reconstructed. Current built-in posture observations retain their
exact emitter, branch-local evidence occurrences, and typed metadata
dependencies. Evidence-backed posture rules can therefore form an exact path;
metadata-only and profile-relative observations remain exact-rule-only because
recon does not fabricate a raw record for scalar or bounded-set state.
`provenance_complete=true` retains its stable
schema-version-1 graph-reachability meaning; it does not prove exact lineage.
Use `exact_provenance_complete` and `lineage_disconnected_terminals` for that
stronger question. The first internal DMARC
claim contract retains exact evaluator lineage from a collector-retained raw
record to its signed atom. It operates after resolution and uses whole-resolution
completion time because a per-query timestamp is not retained. Its dossier is
not integrated into this stable public explanation schema.

---

## Delta output (from `recon delta <domain>` and `--compare`)

`recon delta` and `recon <domain> --compare <file>` emit a separate
`DeltaReport` structure. Documented separately to avoid conflating with the
primary `lookup` contract.

Stability: stable.

```json
{
  "domain": "alpha.invalid",
  "added_services": ["Linear"],
  "removed_services": ["Asana"],
  "added_slugs": ["linear"],
  "removed_slugs": ["asana"],
  "added_signals": [],
  "removed_signals": [],
  "changed_auth_type": {"from": "Managed", "to": "Federated"},
  "changed_dmarc_policy": null,
  "changed_email_security_score": {"from": 3, "to": 4},
  "changed_confidence": null,
  "changed_domain_count": null,
  "incomplete_comparison": null
}
```

Each `changed_*` field is either an object with `from` and `to`, or `null`.
The stable `added_services` and `removed_services` arrays retain canonical raw
service names for correlation with `TenantInfo.services`. Rich terminal output
uses those same canonical names; evidence-role qualifiers belong to tenant
service renderers, which retain the evidence context needed to support them.
`null` can mean no detected change among comparable values or that the field
was withheld; consult `incomplete_comparison.suppressed_fields` to distinguish
those cases. A null `incomplete_comparison` means the current comparator
recorded no missing-baseline or degradation-triggered suppression. It does not prove complete
observation opportunity or equivalence of collection options, software,
catalog, model, cache, time, or resolver vantage. A non-null diagnostic names
the union in `degraded_sources`, the endpoint-specific
`previous_degraded_sources` and `current_degraded_sources`, and the withheld
fields. Prior degradation can make an apparent addition unidentifiable; current
degradation can make an apparent removal unidentifiable; a dependent scalar
change requires the relevant opportunity at both endpoints. Exit codes for
`recon delta` match the main CLI; see [Exit codes](#exit-codes).

An unrecorded `services`, `slugs` or `insights` baseline is unknown, not an
observed empty set. Both directions of the corresponding comparison are
withheld and named in `suppressed_fields`; `insights` supplies the signal
comparison. An explicitly recorded `[]` permits genuine additions. Missing or
null baseline `confidence` and `domain_count` likewise suppress and name those
scalar comparisons. Minimal historical exports remain readable and can still
support comparisons for the fields they actually recorded. Suppression due
solely to missing baseline fields leaves the degraded-source arrays empty.

CT-only degradation leaves `changed_auth_type` and `changed_domain_count`
comparable. It leaves `changed_confidence` comparable only when every degraded
endpoint has a non-null `ct_provider_used`, which records successful live
fallback or cache recovery. Without that recovery marker, recon withholds the
confidence change because collection failure can itself lower confidence.

`added_signals` and `removed_signals` are best-effort reconstructions from
rendered insight text so older exported snapshots remain comparable. They are
not raw signal-registry event logs. Current collection degradation suppresses
signal removals, and previous collection degradation suppresses signal
additions, rather than turning unavailable evidence into a temporal change.

---

## What is NOT in this contract

- Rich panel formatting (whitespace, colors, row ordering within
  categories); covered by `stability.md` "What's not in the stability
  contract".
- Insight text wording; the insight types and trigger conditions are
  stable, though exact phrasing may be refined.
- Which specific fingerprints fire for a given domain. The `slugs` field
  is stable as a mechanism; the contents depend on the fingerprint database
  version and may change as new fingerprints are added or refined.
- `cache_age_in_hours`, `cache_hit`, and other internal performance metrics
  that may appear in debug/verbose output but are not part of the stable
  contract.
