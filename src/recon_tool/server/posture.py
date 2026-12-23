"""Posture MCP tools: analyze, exposure, gaps, compare, hypothesis, simulate.

Extracted from server.py (docs/roadmap.md god-file track, app-sharing variant).
Registers its tools on the shared ``mcp`` instance imported from
``recon_tool.server.app``; the server facade imports this module to trigger
registration and re-exports the tool functions for the test surface. Imports
``recon_tool.server.app`` and ``recon_tool.server.runtime``; never the reverse.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from dataclasses import replace
from typing import Literal, NotRequired, cast

from typing_extensions import TypedDict

from recon_tool.exposure_models import (
    ExposureIndexState,
    ExposureMetadataOperator,
    ExposureMetadataValue,
    HardeningMetadataOperator,
    HardeningMetadataValue,
    HardeningObservationState,
)
from recon_tool.mcp_client.sdk_compat import ToolContext, ToolError, tool_annotations
from recon_tool.server import app as server_app
from recon_tool.server.app import mcp
from recon_tool.server.posture_simulation import simulate_fixes
from recon_tool.server.runtime import (
    log_structured,
)
from recon_tool.server.tool_progress import ToolProgress, bind_domains

logger = logging.getLogger("recon")

HypothesisLikelihood = Literal["unresolved"]
HypothesisConfidence = Literal["high", "medium", "low"]


class HypothesisAssessmentResult(TypedDict):
    domain: str
    hypothesis: str
    likelihood: HypothesisLikelihood
    supporting_signals: list[str]
    contradicting_signals: list[str]
    missing_evidence: list[str]
    confidence: HypothesisConfidence
    disclaimer: str


class SimulatedGapSummary(TypedDict):
    category: str
    severity: str
    observation: str
    recommendation: str


class HardeningSimulationResult(TypedDict):
    domain: str
    current_score: int
    simulated_score: int
    score_delta: int
    current_observability: ObservabilitySummary
    simulated_observability: ObservabilitySummary
    applied_fixes: list[str]
    remaining_gaps: list[SimulatedGapSummary]
    disclaimer: str


class EvidenceReferenceSummary(TypedDict):
    source_type: str
    raw_value: str
    rule_name: str
    slug: str


class HardeningMetadataDependencySummary(TypedDict):
    field: str
    operator: HardeningMetadataOperator
    expected_value: HardeningMetadataValue
    observed_value: HardeningMetadataValue


class ExposureMetadataDependencySummary(TypedDict):
    field: str
    operator: ExposureMetadataOperator
    expected_value: ExposureMetadataValue
    observed_value: ExposureMetadataValue


class ExposureApplicabilitySummary(TypedDict):
    state: Literal["not_applicable"]
    metadata_dependencies: list[ExposureMetadataDependencySummary]
    observation_scope: list[str]
    evidence: list[EvidenceReferenceSummary]


class ExposureIndexComponentSummary(TypedDict):
    component_id: str
    control: str
    state: ExposureIndexState
    awarded_points: int
    maximum_points: int
    unconfirmable_points: int
    generator_rule_id: str
    metadata_dependencies: list[ExposureMetadataDependencySummary]
    observation_scope: list[str]
    evidence: list[EvidenceReferenceSummary]
    applicability: NotRequired[ExposureApplicabilitySummary]


class ObservabilitySummary(TypedDict):
    score_floor: int
    score_is_lower_bound: bool
    unconfirmable_absent_points: int
    score_ceiling: int
    model_maximum_points: int
    unavailable_controls: list[str]
    components: list[ExposureIndexComponentSummary]
    note: str


class EmailPostureSummary(TypedDict):
    dmarc_policy: str | None
    dkim_configured: bool
    spf_strict: bool
    mta_sts_mode: str | None
    email_gateway: str | None
    bimi_configured: bool
    email_security_score: int
    evidence: list[EvidenceReferenceSummary]


class IdentityPostureSummary(TypedDict):
    auth_type: str | None
    identity_provider: str | None
    google_auth_type: str | None
    google_idp_name: str | None
    evidence: list[EvidenceReferenceSummary]


class InfrastructureFootprintSummary(TypedDict):
    cloud_providers: list[str]
    dns_provider: str | None
    cdn_waf: list[str]
    certificate_authorities: list[str]
    evidence: list[EvidenceReferenceSummary]


class ConsistencyObservationSummary(TypedDict):
    observation: str
    category: str
    evidence: list[EvidenceReferenceSummary]


class HardeningControlSummary(TypedDict):
    name: str
    present: bool
    detail: str
    evidence: list[EvidenceReferenceSummary]


class HardeningStatusSummary(TypedDict):
    controls: list[HardeningControlSummary]


class ExposureAssessmentResult(TypedDict):
    domain: str
    posture_score: int
    posture_score_label: str
    observability: ObservabilitySummary
    email_posture: EmailPostureSummary
    identity_posture: IdentityPostureSummary
    infrastructure_footprint: InfrastructureFootprintSummary
    consistency_observations: list[ConsistencyObservationSummary]
    hardening_status: HardeningStatusSummary
    disclaimer: str
    evidence: list[EvidenceReferenceSummary]


class HardeningGapSummary(TypedDict):
    category: str
    severity: str
    observation: str
    recommendation: str
    generator_rule_id: str
    observation_state: HardeningObservationState
    observation_scope: list[str]
    metadata_dependencies: list[HardeningMetadataDependencySummary]
    absence_confirmable: bool
    evidence: list[EvidenceReferenceSummary]


class GapReportResult(TypedDict):
    domain: str
    gaps: list[HardeningGapSummary]
    disclaimer: str
    unavailable_controls: list[str]
    degraded_sources: list[str]


class PostureMetricSummary(TypedDict):
    metric_name: str
    domain_a_value: str
    domain_b_value: str


class PostureDifferenceSummary(TypedDict):
    description: str
    domain_a_has: bool
    domain_b_has: bool


class RelativeAssessmentSummary(TypedDict):
    dimension: str
    summary: str


class PostureComparisonResult(TypedDict):
    domain_a: str
    domain_b: str
    domain_a_observability: ObservabilitySummary
    domain_b_observability: ObservabilitySummary
    metrics: list[PostureMetricSummary]
    differences: list[PostureDifferenceSummary]
    relative_assessment: list[RelativeAssessmentSummary]
    disclaimer: str


class PostureObservationSummary(TypedDict):
    category: str
    salience: str
    statement: str
    related_slugs: list[str]


class ExplanationSummary(TypedDict):
    item_name: str
    item_type: str
    matched_evidence: list[EvidenceReferenceSummary]
    fired_rules: list[str]
    confidence_derivation: str
    weakening_conditions: list[str]
    curated_explanation: str
    lineage_status: Literal["exact", "exact_rule_only", "reconstructed", "unsupported"]
    lineage_rule_ids: list[str]


class PostureAnalysisEnvelope(TypedDict):
    observations: list[PostureObservationSummary]


class ProfiledPostureAnalysisEnvelope(PostureAnalysisEnvelope):
    profile_note: str


class ExplainedPostureAnalysisEnvelope(PostureAnalysisEnvelope):
    explanations: list[ExplanationSummary]


class ProfiledExplainedPostureAnalysisEnvelope(ExplainedPostureAnalysisEnvelope):
    profile_note: str


AnalyzePostureOutput = (
    list[PostureObservationSummary]
    | PostureAnalysisEnvelope
    | ProfiledPostureAnalysisEnvelope
    | ExplainedPostureAnalysisEnvelope
    | ProfiledExplainedPostureAnalysisEnvelope
)


# Keyword groups for hypothesis matching - maps keywords to signal/slug categories
_HYPOTHESIS_KEYWORDS: dict[str, list[str]] = {
    "migration": ["migration", "migrate", "transition", "moving", "switching"],
    "security": ["security", "secure", "protection", "defense", "defensive"],
    "email": ["email", "mail", "dmarc", "dkim", "spf", "mta-sts", "bimi"],
    "identity": ["identity", "sso", "federated", "okta", "entra", "auth", "authentication"],
    "cloud": ["cloud", "aws", "azure", "gcp", "saas"],
    "ai": ["ai", "artificial intelligence", "llm", "openai", "generative", "machine learning"],
    "compliance": ["compliance", "governance", "audit", "regulation"],
    "collaboration": ["collaboration", "teams", "slack", "zoom", "communication"],
    "monitoring": ["monitoring", "observability", "logging", "telemetry"],
    "cdn": ["cdn", "edge", "waf", "firewall", "cloudflare", "akamai"],
}

_HYPOTHESIS_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "be",
        "doing",
        "does",
        "for",
        "has",
        "have",
        "in",
        "indicator",
        "indicators",
        "is",
        "it",
        "not",
        "observed",
        "of",
        "organization",
        "platform",
        "public",
        "service",
        "services",
        "that",
        "the",
        "their",
        "they",
        "this",
        "to",
        "tool",
        "tools",
        "use",
        "uses",
        "using",
        "vendor",
        "vendors",
        "we",
        "with",
    }
)


def _hypothesis_terms(text: str) -> frozenset[str]:
    """Return bounded semantic terms without substring or stopword matches."""
    return frozenset(term for term in re.findall(r"[a-z0-9]+", text.casefold()) if term not in _HYPOTHESIS_STOPWORDS)


def _keyword_group_matches(terms: frozenset[str], keywords: list[str]) -> bool:
    """Whether all meaningful terms from one configured keyword are present."""
    return any((keyword_terms := _hypothesis_terms(keyword)) and keyword_terms <= terms for keyword in keywords)


def _relevant_categories(terms: frozenset[str]) -> set[str]:
    """Return categories whose keywords match terms."""
    return {cat for cat, keywords in _HYPOTHESIS_KEYWORDS.items() if _keyword_group_matches(terms, keywords)}


@mcp.tool(
    title="Analyze posture",
    annotations=tool_annotations(
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=True,
    ),
)
async def analyze_posture(
    domain: str,
    explain: bool = False,
    profile: str | None = None,
    deadline_seconds: float | None = None,
) -> AnalyzePostureOutput:
    """Analyze a domain's configuration posture and return neutral observations.

    Returns factual observations about the domain's email security, identity,
    infrastructure, SaaS footprint, certificate activity, and configuration
    consistency. Observations are neutral - they describe what is, not what
    should be.

    Args:
        domain: A domain name to analyze (e.g., "gamma.invalid")
        explain: When true, include explanation data for each posture observation.
        profile: Optional profile name (e.g. "fintech", "healthcare",
            "saas-b2b", "high-value-target", "public-sector"). Reweights
            and filters observations to the profile's lens. It may add
            explicitly profile-relative expectations from already collected
            evidence, but withholds those expectations when collection is
            degraded.
        deadline_seconds: Optional soft deadline in seconds (1.0 to 120.0).
            When reached, finished channels return and unfinished ones are
            marked unavailable without caching the partial result.

    Returns:
        A list of observation objects by default. Profile mode returns an
        envelope with ``observations`` and ``profile_note``. Explain mode
        returns an envelope with ``observations`` and ``explanations``, plus
        ``profile_note`` when a profile supplies one.
    """
    try:
        parsed_deadline = server_app.validate_deadline_seconds(deadline_seconds)
    except ValueError as exc:
        raise ToolError(f"Error: {exc}") from exc

    request_id = uuid.uuid4().hex[:12]
    start_time = time.monotonic()

    info = await server_app.resolve_single_for_tool(domain, request_id, deadline_seconds=parsed_deadline)

    from recon_tool.collection_view import collection_claim_info
    from recon_tool.formatter import format_posture_observations
    from recon_tool.posture import analyze_posture as _analyze_posture
    from recon_tool.profiles import apply_profile, compute_baseline_anomalies, list_profiles, load_profile

    info = collection_claim_info(info)
    observations = _analyze_posture(info)

    # Apply profile lens if requested. ``profile`` is typed
    # ``str | None``, but MCP arguments arrive unenforced at runtime (the same
    # caveat the detection-list guard below notes), so a truthy non-string would
    # raise ``TypeError`` on the ``profile[:100]`` slice. Guard the type and
    # treat a non-string as no lens, matching the ``None`` case.
    profile_note: str | None = None
    if isinstance(profile, str) and profile:  # pyright: ignore[reportUnnecessaryIsInstance]
        profile = profile[:100]
        prof = load_profile(profile)
        if prof is None:
            available = ", ".join(p.name for p in list_profiles()) or "(none)"
            raise ToolError(f"Unknown profile {profile!r}. Available profiles: {available}")
        anomalies = (
            ()
            if info.degraded_sources
            else compute_baseline_anomalies(
                prof,
                info.slugs,
                tuple(motif.motif_name for motif in info.chain_motifs),
            )
        )
        observations = apply_profile(tuple(observations) + anomalies, prof)
        profile_note = prof.prepend_note or prof.description

    elapsed = time.monotonic() - start_time
    log_structured(
        logging.INFO,
        "posture_analyzed",
        request_id=request_id,
        domain=info.queried_domain,
        observations=len(observations),
        elapsed_s=round(elapsed, 2),
    )

    result_list = cast(list[PostureObservationSummary], format_posture_observations(observations))

    if explain:
        from recon_tool.explanation import explain_observations, serialize_explanation
        from recon_tool.posture import load_posture_rules

        posture_rules = load_posture_rules()
        explanation_records = explain_observations(observations, posture_rules, info.evidence, info.detection_scores)
        explanations = cast(list[ExplanationSummary], [serialize_explanation(rec) for rec in explanation_records])
        if profile_note:
            return {"observations": result_list, "explanations": explanations, "profile_note": profile_note}
        return {"observations": result_list, "explanations": explanations}

    if profile_note:
        return {"observations": result_list, "profile_note": profile_note}
    return result_list


@mcp.tool(
    title="Assess exposure",
    annotations=tool_annotations(
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=True,
    ),
)
async def assess_exposure(domain: str) -> ExposureAssessmentResult:
    """Summarize a domain's public configuration evidence for defensive review.

    This is a model-bound public-evidence assessment, not an overall security
    score or certification.

    Returns a structured JSON object containing public email, identity,
    infrastructure, configuration-consistency, and hardening observations. The
    compatibility field ``posture_score`` is a 0-100 index based only on
    publicly observable controls.

    The score counts only controls with exact retained evidence, so it is a
    floor. The ``observability`` block carries the complete weighted component
    ledger, generation rule, basis state, typed predicates, bounded scope,
    retained evidence, modeled ceiling, and unavailable controls. Report the
    floor with its ceiling; a low floor can mean "quiet", not "weak".

    Args:
        domain: A domain name to assess (e.g., "gamma.invalid")

    Returns:
        JSON object with the full exposure assessment, or an error message.
    """
    request_id = uuid.uuid4().hex[:12]
    start_time = time.monotonic()

    info = await server_app.resolve_single_for_tool(domain, request_id)

    from recon_tool.exposure import assess_exposure_from_info
    from recon_tool.formatter import format_exposure_dict

    assessment = assess_exposure_from_info(info)

    log_structured(
        logging.INFO,
        "exposure_assessed",
        request_id=request_id,
        domain=info.queried_domain,
        posture_score=assessment.posture_score,
        elapsed_s=round(time.monotonic() - start_time, 2),
    )

    return cast(ExposureAssessmentResult, format_exposure_dict(assessment))


@mcp.tool(
    title="Find hardening gaps",
    annotations=tool_annotations(
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=True,
    ),
)
async def find_hardening_gaps(domain: str) -> GapReportResult:
    """Identify hardening opportunities in a domain's public configuration.

    This is a defensive review of public observations, not an overall security
    assessment or certification.

    Returns a gap-report object whose ``gaps`` array contains hardening prompts
    with an exact generator rule, typed metadata predicates, bounded observation
    scope, supporting evidence, and an ``observation_state``. The state
    separates observed weak configuration, bounded non-observation, unresolved
    hideable state, and an observed configuration inconsistency. The
    compatibility field ``absence_confirmable`` remains present. Report an
    unresolved hideable state as "not observed within the named scope", never
    as a confirmed gap.

    Args:
        domain: A domain name to analyze (e.g., "gamma.invalid")

    Returns:
        JSON object with the gap report, or an error message.
    """
    request_id = uuid.uuid4().hex[:12]
    start_time = time.monotonic()

    info = await server_app.resolve_single_for_tool(domain, request_id)

    from recon_tool.exposure import find_gaps_from_info
    from recon_tool.formatter import format_gaps_dict

    report = find_gaps_from_info(info)

    log_structured(
        logging.INFO,
        "gaps_analyzed",
        request_id=request_id,
        domain=info.queried_domain,
        gaps=len(report.gaps),
        elapsed_s=round(time.monotonic() - start_time, 2),
    )

    return cast(GapReportResult, format_gaps_dict(report))


@mcp.tool(
    title="Compare postures",
    annotations=tool_annotations(
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=True,
    ),
)
async def compare_postures(
    domain_a: str,
    domain_b: str,
    ctx: ToolContext | None = None,
) -> PostureComparisonResult:
    """Compare the public configuration evidence of two domains side by side.

    This is a model-bound comparison of public observations, not an overall
    security comparison or certification.

    Returns a structured comparison with side-by-side metrics, control
    differences, relative observations, and one exact component ledger per
    namespace. Treat each public-evidence index as a floor and bounded ceiling,
    never as an overall ranking of the two namespaces.

    Args:
        domain_a: First domain to compare (e.g., "gamma.invalid")
        domain_b: Second domain to compare (e.g., "alpha.invalid")

    Returns:
        A structured posture comparison. Raises ToolError (isError) when either
        domain is invalid or cannot be resolved (both must resolve to compare).
    """
    request_id = uuid.uuid4().hex[:12]
    start_time = time.monotonic()
    progress = ToolProgress.from_context(ctx)
    try:
        info_a, info_b = await server_app.resolve_domains_for_tool(
            (domain_a, domain_b),
            request_id,
            on_domain=bind_domains(progress),
        )

        from recon_tool.exposure import compare_postures_from_infos
        from recon_tool.formatter import format_comparison_dict

        comparison = compare_postures_from_infos(info_a, info_b)

        log_structured(
            logging.INFO,
            "postures_compared",
            request_id=request_id,
            domain_a=info_a.queried_domain,
            domain_b=info_b.queried_domain,
            elapsed_s=round(time.monotonic() - start_time, 2),
        )

        return cast(PostureComparisonResult, format_comparison_dict(comparison))
    finally:
        progress.close()


@mcp.tool(
    title="Test hypothesis",
    annotations=tool_annotations(
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=True,
    ),
)
async def test_hypothesis(domain: str, hypothesis: str) -> HypothesisAssessmentResult:
    """Test a theory about a domain against signals and evidence.

    Proposes a theory and receives related public observations; semantic
    likelihood remains explicitly unresolved. Passive catalog matches cannot
    validate active use, organizational intent, topology, or causal explanations.

    Operates purely on cached pipeline data - zero additional network calls
    beyond the initial domain resolution.

    Args:
        domain: A domain name to test against (e.g., "gamma.invalid").
        hypothesis: A theory whose related public indicators should be listed.

    Returns:
        JSON object with unresolved likelihood, related and contradicting
        observations, missing evidence, and collection confidence.
    """
    if not isinstance(hypothesis, str):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ToolError("hypothesis must be a string")
    hypothesis = hypothesis[:4000]
    resolved = await server_app.resolve_or_cache(domain)
    if isinstance(resolved, str):
        raise ToolError(resolved)

    info, _results = resolved

    from recon_tool.email_security import signal_context_from_tenant_info
    from recon_tool.signals import evaluate_signals, load_signals, signal_observation_label

    context = signal_context_from_tenant_info(info)
    signal_matches = evaluate_signals(context)
    public_signals = tuple(
        (signal, label) for signal in load_signals() if (label := signal_observation_label(signal.name)) is not None
    )
    fired_names = {m.name for m in signal_matches}

    # Map hypothesis to relevant categories via keyword matching
    hypothesis_terms = _hypothesis_terms(hypothesis)
    relevant_categories = _relevant_categories(hypothesis_terms)

    # Find supporting and contradicting signals
    supporting: list[str] = []
    contradicting: list[str] = []
    missing: list[str] = []

    for sig, public_label in public_signals:
        # Check if signal is relevant to hypothesis via keyword matching
        sig_terms = _hypothesis_terms(f"{public_label} {sig.description} {sig.category} {sig.explain}")
        is_relevant = bool(hypothesis_terms & sig_terms) or any(
            _keyword_group_matches(sig_terms, keywords)
            for cat, keywords in _HYPOTHESIS_KEYWORDS.items()
            if cat in relevant_categories
        )
        if not is_relevant:
            continue

        if sig.name in fired_names:
            supporting.append(public_label)
        else:
            # Check if it contradicts or is just missing
            has_contradiction_slugs = sig.contradicts and any(
                slug in context.detected_slugs for slug in sig.contradicts
            )
            if has_contradiction_slugs:
                contradicting.append(public_label)
            else:
                missing.append(
                    f"Observation '{public_label}' did not fire; "
                    f"detecting additional slugs ({', '.join(sig.candidates[:3])}) "
                    f"could strengthen or weaken this hypothesis"
                    if sig.candidates
                    else f"Observation '{public_label}' did not fire; metadata conditions not met"
                )

    # Passive indicator co-observation cannot identify the truth of an
    # arbitrary semantic hypothesis. Counts of loosely related catalog rules
    # must never be converted into strong, moderate, or unsupported verdicts.
    likelihood: HypothesisLikelihood = "unresolved"

    # Determine confidence based on data completeness
    if info.degraded_sources:
        confidence: HypothesisConfidence = "low"
    elif len(info.sources) >= 3:
        confidence = "high"
    else:
        confidence = "medium"

    result: HypothesisAssessmentResult = {
        "domain": info.queried_domain,
        "hypothesis": hypothesis,
        "likelihood": likelihood,
        "supporting_signals": supporting,
        "contradicting_signals": contradicting,
        "missing_evidence": missing,
        "confidence": confidence,
        "disclaimer": (
            "Likelihood is unresolved. Related entries are public indicators and "
            "observations; they do not confirm active use, organizational "
            "intent, topology, causation, or internal decisions."
        ),
    }
    return result


_MAX_SIMULATION_FIXES = 100
_MAX_FIX_ITEM_LENGTH = 256
_MAX_FIXES_AGGREGATE_CHARS = 4096


@mcp.tool(
    title="Simulate hardening",
    annotations=tool_annotations(
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=True,
    ),
)
async def simulate_hardening(domain: str, fixes: list[str]) -> HardeningSimulationResult:
    """Re-compute the public-evidence index with hypothetical fixes.

    Accepts a list of fix descriptions (e.g., "DMARC reject", "MTA-STS enforce")
    and simulates how the model-bound compatibility index would change if those
    fixes were applied. This is not a prediction of overall security change.

    Operates purely on cached pipeline data - zero additional network calls
    beyond the initial domain resolution.

    Args:
        domain: A domain name to simulate against (e.g., "gamma.invalid").
        fixes: Array of fix descriptions or gap slugs to hypothetically apply.

    Returns:
        JSON object with current_score, simulated_score, score_delta, both
        exact component ledgers, applied_fixes, and remaining_gaps.
    """
    if not isinstance(fixes, list):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ToolError("fixes must be a list of strings")
    if len(fixes) > _MAX_SIMULATION_FIXES:
        raise ToolError(f"Too many fixes: {len(fixes)} items (max {_MAX_SIMULATION_FIXES})")

    total_chars = 0
    for f in fixes:
        if not isinstance(f, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ToolError("each fix item must be a string")
        if len(f) > _MAX_FIX_ITEM_LENGTH:
            raise ToolError(f"Fix item exceeds maximum length of {_MAX_FIX_ITEM_LENGTH} characters")
        total_chars += len(f)
        if total_chars > _MAX_FIXES_AGGREGATE_CHARS:
            raise ToolError(f"Aggregate fixes input exceeds maximum length of {_MAX_FIXES_AGGREGATE_CHARS} characters")

    resolved = await server_app.resolve_or_cache(domain)
    if isinstance(resolved, str):
        raise ToolError(resolved)

    info, _results = resolved

    from recon_tool.email_applicability import mail_applicability
    from recon_tool.exposure import assess_exposure_from_info, find_gaps_from_info

    applicability = mail_applicability(info)
    current_assessment = assess_exposure_from_info(info, applicability=applicability)
    current_score = current_assessment.posture_score

    # Parse fixes and simulate by mutating a copy of TenantInfo fields
    applied, state = simulate_fixes(
        [f.lower() for f in fixes],
        info,
        current_assessment.index_components,
    )

    # Build the simulated TenantInfo by copying the observed one and
    # overriding only what a fix actually changes. Listing every field by hand
    # silently dropped whatever the list omitted, and the scorer reads some of
    # those fields: email_gateway alone is worth SCORE_EMAIL_GATEWAY, so an
    # empty fix list reported a negative delta and every gateway-fronted
    # simulation understated its gain. replace() cannot fall behind the model.
    sim_info = replace(
        info,
        services=tuple(sorted(state.services)),
        slugs=tuple(sorted(state.slugs)),
        dmarc_policy=state.dmarc,
        dmarc_pct=state.dmarc_pct,
        dmarc_testing=state.dmarc_testing,
        evidence=tuple(state.evidence),
        merge_conflicts=(
            replace(info.merge_conflicts, dmarc_policy=())
            if state.dmarc_changed and info.merge_conflicts is not None
            else info.merge_conflicts
        ),
        mta_sts_mode=state.mta_sts,
    )

    sim_assessment = assess_exposure_from_info(
        sim_info,
        hypothetical_components=frozenset(state.hypothetical_components),
        applicability=applicability,
    )
    simulated_score = sim_assessment.posture_score

    # Compute remaining gaps on simulated info
    sim_gap_report = find_gaps_from_info(sim_info, applicability=applicability)
    remaining_gaps: list[SimulatedGapSummary] = [
        {
            "category": gap.category,
            "severity": gap.severity,
            "observation": gap.observation,
            "recommendation": gap.recommendation,
        }
        for gap in sim_gap_report.gaps
    ]

    from recon_tool.formatter.exposure import format_observability_dict

    result: HardeningSimulationResult = {
        "domain": info.queried_domain,
        "current_score": current_score,
        "simulated_score": simulated_score,
        "score_delta": simulated_score - current_score,
        "current_observability": cast(ObservabilitySummary, format_observability_dict(current_assessment)),
        "simulated_observability": cast(ObservabilitySummary, format_observability_dict(sim_assessment)),
        "applied_fixes": applied,
        "remaining_gaps": remaining_gaps,
        "disclaimer": (
            "This simulation performs index arithmetic over the listed hypothetical public-control evidence. "
            "Its delta is not a prediction, priority ranking, guarantee, or measure of overall security change."
        ),
    }
    return result
