"""Ephemeral-fingerprint MCP tools: inject / list / clear, and reevaluate.

Extracted from server.py (docs/roadmap.md god-file track, app-sharing variant).
Registers its tools on the shared ``mcp`` instance imported from
``recon_tool.server.app``; the server facade imports this module to trigger
registration and re-exports the tool functions for the test surface. Imports
``recon_tool.server.app`` and ``recon_tool.server.runtime``; never the reverse.
"""

from __future__ import annotations

import logging
import uuid
from typing import Literal, cast

from typing_extensions import TypedDict

from recon_tool.formatter import format_tenant_dict
from recon_tool.mcp_client.sdk_compat import ToolError, tool_annotations
from recon_tool.server.app import internal_lookup_error, invalid_domain_message, mcp
from recon_tool.server.runtime import cache, cache_get, cache_refresh_info
from recon_tool.validator import strip_control_chars, validate_domain

logger = logging.getLogger("recon")


class EphemeralInjectionResult(TypedDict):
    """Structured MCP output for ``inject_ephemeral_fingerprint``."""

    status: str
    name: str
    slug: str
    detections_accepted: int


class EphemeralFingerprintSummary(TypedDict):
    """Structured MCP output item for ``list_ephemeral_fingerprints``."""

    name: str
    slug: str
    category: str
    confidence: str
    detection_count: int


class EphemeralClearResult(TypedDict):
    """Structured MCP output for ``clear_ephemeral_fingerprints``."""

    status: str
    removed: int


class LookupEvidenceSummary(TypedDict):
    source_type: str
    raw_value: str
    rule_name: str
    slug: str


class LookupConflictCandidate(TypedDict):
    value: str
    source: str
    confidence: Literal["high", "medium", "low"]


class LookupConflictSummary(TypedDict):
    field: str
    candidates: list[LookupConflictCandidate]


class LookupWildcardClusterSummary(TypedDict):
    names: list[str]


class LookupCertBurstSummary(TypedDict):
    window_start: str
    window_end: str
    span_seconds: int
    names: list[str]


class LookupCertSummary(TypedDict):
    cert_count: int
    issuer_diversity: int
    issuance_velocity: int
    newest_cert_age_days: int
    oldest_cert_age_days: int
    top_issuers: list[str]
    wildcard_sibling_clusters: list[LookupWildcardClusterSummary]
    deployment_bursts: list[LookupCertBurstSummary]


class LookupBimiIdentitySummary(TypedDict):
    organization: str
    country: str | None
    state: str | None
    locality: str | None
    trademark: str | None


class LookupNodeConflictSummary(TypedDict):
    field: str
    sources: list[str]
    magnitude: float


class LookupEvidenceRankSummary(TypedDict):
    kind: str
    name: str
    llr: float
    influence_pct: float


class LookupUnitCounterfactualSummary(TypedDict):
    unit: str
    kind: str
    observed: str
    posterior_without: float
    delta: float


class LookupPosteriorObservationSummary(TypedDict):
    name: str
    description: str
    posterior: float
    interval_low: float
    interval_high: float
    evidence_used: list[str]
    n_eff: float
    sparse: bool
    conflict_provenance: list[LookupNodeConflictSummary]
    evidence_ranked: list[LookupEvidenceRankSummary]
    entropy_reduction_nats: float
    unit_counterfactuals: list[LookupUnitCounterfactualSummary]


class LookupChainMotifSummary(TypedDict):
    motif_name: str
    display_name: str
    confidence: Literal["high", "medium", "low"]
    subdomain: str
    chain: list[str]


class LookupInfrastructureClusterSummary(TypedDict):
    cluster_id: int
    size: int
    members: list[str]
    shared_cert_count: int
    dominant_issuer: str | None


class LookupInfrastructureClusterEnvelope(TypedDict):
    algorithm: str
    modularity: float
    partition_stability: float | None
    stability_runs: int
    node_count: int
    edge_count: int
    clusters: list[LookupInfrastructureClusterSummary]


class LookupFingerprintMetadataSummary(TypedDict):
    vendor_domain: str | None
    admin_root: str | None
    relationship_hint: str | None
    relationship_basis: str | None


class LookupSurfaceAttributionSummary(TypedDict):
    subdomain: str
    primary_slug: str
    primary_name: str
    primary_tier: str
    infra_slug: str | None
    infra_name: str | None


class LookupResult(TypedDict):
    """Structured MCP output for ``reevaluate_domain``.

    Mirrors ``format_tenant_dict`` for the default lookup record shape. The
    CLI schema remains the stable external contract; this TypedDict gives MCP
    clients a navigable schema for the same object.
    """

    tenant_id: str | None
    display_name: str
    default_domain: str
    queried_domain: str
    provider: str
    confidence: Literal["high", "medium", "low"]
    evidence_confidence: Literal["high", "medium", "low"]
    inference_confidence: Literal["high", "medium", "low"]
    region: str | None
    auth_type: Literal["Federated", "Managed"] | None
    dmarc_policy: Literal["reject", "quarantine", "none"] | None
    domain_count: int
    sources: list[str]
    services: list[str]
    slugs: list[str]
    insights: list[str]
    tenant_domains: list[str]
    related_domains: list[str]
    partial: bool
    degraded_sources: list[str]
    google_auth_type: Literal["Federated", "Managed"] | None
    google_idp_name: str | None
    mta_sts_mode: Literal["enforce", "testing", "none"] | None
    site_verification_tokens: list[str]
    primary_email_provider: str | None
    likely_primary_email_provider: str | None
    email_gateway: str | None
    dmarc_pct: int | None
    ct_provider_used: str | None
    ct_subdomain_count: int
    ct_cache_age_days: int | None
    ct_attempt_outcome: (
        Literal[
            "cache_hit",
            "live_success",
            "live_rate_limited",
            "breaker_open",
            "live_other_failure",
            "cache_miss",
            "skipped",
        ]
        | None
    )
    slug_confidences: dict[str, float]
    posterior_observations: list[LookupPosteriorObservationSummary]
    email_security_score: int
    cloud_instance: str | None
    tenant_region_sub_scope: str | None
    msgraph_host: str | None
    lexical_observations: list[str]
    cert_summary: LookupCertSummary | None
    bimi_identity: LookupBimiIdentitySummary | None
    detection_scores: dict[str, Literal["low", "medium", "high"]]
    evidence_conflicts: list[LookupConflictSummary]
    chain_motifs: list[LookupChainMotifSummary]
    infrastructure_clusters: LookupInfrastructureClusterEnvelope
    fingerprint_metadata: dict[str, LookupFingerprintMetadataSummary]
    surface_attributions: list[LookupSurfaceAttributionSummary]
    fusion_enabled: bool
    schema_version: Literal["2.0"]
    record_type: Literal["lookup"]
    evidence: list[LookupEvidenceSummary]


def _validate_raw_detections(detections: list[dict[str, str]]) -> None:
    """Validate ephemeral detection structure and field constraints."""
    if not isinstance(detections, list):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ToolError("detections must be a list of detection objects.")
    if not detections:
        raise ToolError("At least one detection rule is required.")
    if not all(isinstance(d, dict) for d in detections):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ToolError("Each detection must be a dict with 'type' and 'pattern' keys.")

    for d in detections:
        det_type = d.get("type")
        det_pattern = d.get("pattern")
        if not isinstance(det_type, str) or not isinstance(det_pattern, str):
            raise ToolError("Detection 'type' and 'pattern' must be strings.")
        if len(det_type) > 200:
            raise ToolError("Detection type is too long (must not exceed 200 characters).")
        if len(det_pattern) > 500:
            raise ToolError("Detection pattern exceeds maximum length of 500 characters.")


@mcp.tool(
    title="Inject ephemeral fingerprint",
    annotations=tool_annotations(
        read_only=False,
        destructive=False,
        idempotent=False,
        open_world=False,
    ),
)
async def inject_ephemeral_fingerprint(
    name: str,
    slug: str,
    category: str,
    confidence: str,
    detections: list[dict[str, str]],
) -> EphemeralInjectionResult:
    """Inject a temporary fingerprint into this server process.

    The fingerprint is validated through the same pipeline as built-in
    fingerprints (regex compilation, ReDoS safety, valid detection types).
    It lives in memory only and is discarded when the server process ends.

    Scope: process-wide, not per conversation. MCP 2026-07-28 states that a
    stdio process is not a session, so every request reaching this process sees
    every injected fingerprint, including requests from a different conversation
    with the same server. Treat this as server configuration you are changing
    rather than as private scratch space, and call
    `clear_ephemeral_fingerprints()` when the experiment is done.

    Args:
        name: Display name for the fingerprint (e.g., "Synthetic Delta Platform").
        slug: Unique identifier (e.g., "delta-platform").
        category: Category name (e.g., "SaaS").
        confidence: Detection confidence - "high", "medium", or "low".
        detections: List of detection rules, each with "type" and "pattern" keys.

    Returns:
        Confirmation message or validation error.
    """
    from recon_tool.fingerprints import (
        EphemeralCapacityError,
        _validate_fingerprint,  # pyright: ignore[reportPrivateUsage]
        inject_ephemeral,
        validate_ephemeral_input_size,
    )
    from recon_tool.specificity import evaluate_pattern

    for field_val in (name, slug, category, confidence):
        if not isinstance(field_val, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ToolError("name, slug, category, and confidence must be strings.")
    _validate_raw_detections(detections)

    try:
        validate_ephemeral_input_size(
            name=name,
            slug=slug,
            category=category,
            confidence=confidence,
            detection_count=len(detections),
        )
    except (EphemeralCapacityError, ValueError) as exc:
        raise ToolError(str(exc)) from exc

    fp_dict: dict[str, object] = {
        "name": name,
        "slug": slug,
        "category": category,
        "confidence": confidence,
        "detections": [{"type": d.get("type", ""), "pattern": d.get("pattern", "")} for d in detections],
    }
    validated = _validate_fingerprint(fp_dict, "ephemeral")
    if validated is None:
        safe_name = strip_control_chars(name, max_len=64)
        raise ToolError(
            f"Validation failed for fingerprint '{safe_name}'. Check detection types, patterns, and confidence level."
        )

    # Ephemeral injection goes through the same specificity gate
    # as ``recon fingerprints check``. Schema-valid but over-broad
    # patterns (``cname:\.com$``) would false-positive on every subsequent
    # lookup in this server process. Blast radius is bounded to in-memory
    # process state, but the gate is cheap and worth enforcing.
    for det in validated.detections:
        verdict = evaluate_pattern(det.pattern, det.type)
        if verdict.threshold_exceeded:
            raise ToolError(
                f"Pattern too broad - {det.type}:{det.pattern!r} matched "
                f"{verdict.matches}/{verdict.corpus_size} "
                f"({verdict.match_rate:.1%}) of the synthetic adversarial "
                f"corpus (>1% threshold). Tighten the regex before injecting."
            )

    try:
        inject_ephemeral(validated)
    except (EphemeralCapacityError, ValueError) as exc:
        raise ToolError(str(exc)) from exc
    return {
        "status": "ok",
        "name": validated.name,
        "slug": validated.slug,
        "detections_accepted": len(validated.detections),
    }


@mcp.tool(
    title="List ephemeral fingerprints",
    annotations=tool_annotations(
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=False,
    ),
)
async def list_ephemeral_fingerprints() -> list[EphemeralFingerprintSummary]:
    """List all ephemeral fingerprints loaded in this server process.

    Returns a list of fingerprint summaries (navigable ``structuredContent``
    plus the serialized-JSON text block at the MCP layer).
    """
    from recon_tool.fingerprints import get_ephemeral

    return [
        {
            "name": fp.name,
            "slug": fp.slug,
            "category": fp.category,
            "confidence": fp.confidence,
            "detection_count": len(fp.detections),
        }
        for fp in get_ephemeral()
    ]


@mcp.tool(
    title="Clear ephemeral fingerprints",
    annotations=tool_annotations(
        read_only=False,
        destructive=True,
        idempotent=True,
        open_world=False,
    ),
)
async def clear_ephemeral_fingerprints() -> EphemeralClearResult:
    """Remove all ephemeral fingerprints from this server process.

    Returns confirmation with the count of fingerprints removed.
    """
    from dataclasses import replace

    from recon_tool.fingerprints import clear_ephemeral, get_ephemeral
    from recon_tool.fusion_apply import apply_fusion
    from recon_tool.merger import merge_results
    from recon_tool.sources.dns_replay import remove_fingerprint_projection

    removed = get_ephemeral()
    count = clear_ephemeral()
    if removed and cache:
        for domain, (_timestamp, _info, results) in list(cache.items()):
            if cache_get(domain) is None:
                continue
            stripped_results = tuple(remove_fingerprint_projection(result, removed) for result in results)
            try:
                refreshed = apply_fusion(
                    replace(
                        merge_results(list(stripped_results), domain),
                        resolved_at=_info.resolved_at,
                        resolution_vantage=_info.resolution_vantage,
                        resolution_policy_id=_info.resolution_policy_id,
                    )
                )
            except Exception:
                logger.exception(
                    "Failed to remove cleared ephemeral projections for %s",
                    domain,
                )
                cache.pop(domain, None)
                continue
            cache_refresh_info(domain, refreshed, stripped_results)
    return {"status": "ok", "removed": count}


@mcp.tool(
    title="Reevaluate cached domain",
    annotations=tool_annotations(
        read_only=False,
        destructive=True,
        idempotent=True,
        open_world=False,
    ),
)
async def reevaluate_domain(domain: str) -> LookupResult:
    """Re-evaluate a previously looked-up domain against current fingerprints.

    Uses cached raw DNS data from a prior lookup with zero network calls. Newly
    loaded apex TXT/SPF, MX, NS, and apex/root CNAME rules are replayable. Rule
    types whose owner-qualified observations are not retained in the cache must
    be evaluated by a new lookup instead.
    Useful after injecting ephemeral fingerprints to test detection hypotheses.

    Args:
        domain: Domain to re-evaluate (must have been looked up previously).

    Returns:
        Updated domain intelligence as a structured object. Raises ToolError
        (isError) when the domain is invalid or absent from the process lookup cache.
    """
    try:
        validated = validate_domain(domain)
    except ValueError as exc:
        raise ToolError(invalid_domain_message(exc)) from exc

    cached = cache_get(validated)
    if cached is None:
        raise ToolError(f"No cached data for {validated}. Run lookup_tenant first.")

    _info, results = cached

    from recon_tool.fingerprints import get_ephemeral

    replayable_types = frozenset({"txt", "spf", "mx", "ns", "cname"})
    unsupported_types = sorted(
        {
            detection.type
            for fingerprint in get_ephemeral()
            for detection in fingerprint.detections
            if detection.type not in replayable_types
        }
    )
    if unsupported_types:
        rendered = ", ".join(unsupported_types)
        raise ToolError(
            "Cached re-evaluation cannot replay owner-qualified "
            f"{rendered} observations. Run a new lookup after injection."
        )

    # Replay retained DNS observations through the current fingerprint catalog,
    # then re-run the merge pipeline. The original source results stay in the
    # cache so clearing process-local fingerprints removes their projection.
    from dataclasses import replace

    from recon_tool.fusion_apply import apply_fusion
    from recon_tool.merger import merge_results
    from recon_tool.sources.dns_replay import replay_cached_dns_fingerprints

    try:
        replayed_results = [replay_cached_dns_fingerprints(result) for result in results]
        new_info = apply_fusion(
            replace(
                merge_results(replayed_results, validated),
                resolved_at=_info.resolved_at,
                resolution_vantage=_info.resolution_vantage,
                resolution_policy_id=_info.resolution_policy_id,
            )
        )
    except Exception as exc:
        request_id = uuid.uuid4().hex[:12]
        logger.exception(
            "Re-evaluation merge failed for %s (request_id=%s)",
            validated,
            request_id,
        )
        raise ToolError(internal_lookup_error(validated, request_id, exc, action="re-evaluating")) from exc

    cache_refresh_info(validated, new_info, results)
    payload = format_tenant_dict(new_info)
    payload.setdefault("evidence", [])
    return cast(LookupResult, payload)
