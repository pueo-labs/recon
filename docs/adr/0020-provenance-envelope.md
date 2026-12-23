# ADR-0020: Define a bounded provenance envelope for capsules and review bundles

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

recon distinguishes `observed_value`, `observed_empty`, and `unavailable`
collection outcomes and retains typed internal DNS metadata on the resolver
ledger (`#512` Stage 1, [ADR-0019](0019-mcp-dns-view-isolation.md)). Before that
metadata or per-observation freshness may appear in durable artifacts,
[Track 1 of the engineering refinement plan](../engineering-refinement-plan.md)
requires a provenance-envelope ADR defining source family, record owner,
observation time, scope, freshness semantics, cache behavior, and migration
across schemas.

Adding fields in place to schema `1.0` observation capsules or review bundles
would break closed Draft 2020-12 readers (`additionalProperties: false` and strict
validator key sets), while changing the hashed `fact_id` body would break
cross-version fact identity during offline deltas. At the same time,
[ADR-0003](0003-v2-schema-lock.md) keeps the default v2 lookup JSON and
`EvidenceRecord` free of unrequested speculative fields.

## Decision

We will adopt an additive provenance envelope at schema version `1.1` for
caller-owned observation capsules and namespace review bundles, while leaving the
default v2 lookup JSON, `EvidenceRecord`, and lookup result cache unchanged.

1. **Envelope coordinates.** Each observation opportunity identifies `source_role`
   (source family), `observation_window` (`started_at`, `ended_at` in UTC),
   vantage/scope on the artifact collection object (`caller-local` vs
   TLS-authenticated `caller-safe` encrypted DNS view), and optional bounded
   `unavailable_reasons` populated exclusively from `DnsUnavailableReason`
   (`no_reachable_authority`, `network_error`, `dnssec_bogus`,
   `dnssec_indeterminate`, `signature_expired`, `stale_answer`, `servfail`,
   `refused`, `timeout`). Upstream RFC 8914 EDE free text is always dropped.
2. **Per-observation owner and freshness.** Record owner lives in the fact key or
   underlying DNS observation key without altering stable v2 records. Freshness on
   `observations` uses optional `expires_at` (ISO 8601 UTC, strictly not earlier
   than `collection.ended_at`), computed as `collection.ended_at + minimum_ttl`
   from the positive answer TTL or RFC 2308 negative SOA `minimum_ttl`. EDE codes
   3 and 19 indicate a served stale answer (`stale_answer` marker) without
   treating `minimum_ttl` as fresh authority.
3. **Content-addressed identity invariance.** A capsule fact's `fact_id` continues
   to hash only `{"source_role", "kind", "key", "value"}`. Neither
   `expires_at` nor opportunity-level `unavailable_reasons` enters `fact_id`, so
   identical observations carry the same `fact_id` across `1.0` and `1.1`.
4. **Trust boundary and negative states.** Per RFC 4035 section 4.9.3, recursive
   `AD` is trusted only from the TLS-authenticated caller-safe DNS view and forced
   to `None` on host resolution. Neither `unavailable_reasons` nor `expires_at`
   renders as a security score, DNSSEC verdict, or hardening credit, and v1
   empty-DNS claim semantics stay unresolved until Stage 3 gates pass.
5. **Migration and cache rules.** Producers emit schema `1.1` capsules and
   review bundles; validators and CLI/local-history readers accept both `"1.0"` and
   `"1.1"` (`"1.0"` continues to reject `1.1`-only properties). Cross-version
   `compare_capsules` summarizes `unavailable_reasons` consistently so comparing
   a `1.0` baseline without unavailable reasons against a `1.1` capture without
   unavailable reasons produces zero spurious changes. Lookup result caches
   continue excluding all-unavailable and deadline-cut responses.

## Consequences

- Callers inspecting `NamespaceReviewBundle`, observation capsules, or local
  history runs can distinguish failed lookup causes (such as `servfail`,
  `refused`, `timeout`, or `dnssec_bogus`) and inspect observation expiry times
  offline without extra network queries.
- Older `1.0` capsules and review bundles remain readable and replayable without
  re-collection, and unchanged `fact_id` hashes preserve cross-version deltas.
- Maintaining dual `{"1.0", "1.1"}` validation rules and closed JSON schemas adds
  explicit schema definitions for Stage 2, and public v2 JSON/MCP output stays
  isolated until a named consumer justifies an additive exposure.
