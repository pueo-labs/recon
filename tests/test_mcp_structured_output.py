# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportArgumentType=none, reportIndexIssue=none, reportOperatorIssue=none
# pyright: reportUnknownArgumentType=none, reportUnknownVariableType=none
"""Contract guard for the MCP structured-output revision (stable 2025-11-25 spec).

The data tools return objects rather than JSON strings, so FastMCP surfaces them
as navigable ``structuredContent`` with a generated ``outputSchema`` while still
including the serialized-JSON text block for backward compatibility. These tests
pin that contract through the same dispatch the stdio transport uses
(``mcp.call_tool`` / ``mcp.list_tools``), so a regression to string returns or a
dropped schema fails CI.

Narrative tools (lookup_tenant, chain_lookup, reload_data, explain_dag) render
prose/DOT and intentionally stay text; they are not asserted here.
"""

from __future__ import annotations

import asyncio
import json
from typing import cast

import pytest

pytest.importorskip("mcp")

from recon_tool.json_limits import is_json_object
from recon_tool.mcp_client.sdk_compat import call_tool_parts, tool_schemas
from recon_tool.server import get_fingerprints, get_signals, mcp

# The data tools converted to structured output. Each must advertise an
# outputSchema so a consuming agent can validate the result it gets back.
STRUCTURED_TOOLS = frozenset(
    {
        "get_fingerprints",
        "get_signals",
        "explain_signal",
        "cluster_verification_tokens",
        "get_infrastructure_clusters",
        "export_graph",
        "inject_ephemeral_fingerprint",
        "list_ephemeral_fingerprints",
        "clear_ephemeral_fingerprints",
        "reevaluate_domain",
        "assess_exposure",
        "build_review_bundle",
        "find_hardening_gaps",
        "compare_postures",
        "analyze_posture",
        "discover_fingerprint_candidates",
        "test_hypothesis",
        "simulate_hardening",
        "get_posteriors",
    }
)


def test_exposure_applicability_schema_is_additive_and_precise() -> None:
    schema = _tool_output_schema("assess_exposure")
    definitions = schema["$defs"]
    assert is_json_object(definitions)
    component = definitions["ExposureIndexComponentSummary"]
    assert is_json_object(component)
    required = component["required"]
    assert isinstance(required, list)
    assert "applicability" not in cast(list[object], required)
    properties = component["properties"]
    assert is_json_object(properties)
    reference = properties["applicability"]
    assert is_json_object(reference)
    assert reference["$ref"] == "#/$defs/ExposureApplicabilitySummary"
    applicability = definitions["ExposureApplicabilitySummary"]
    assert is_json_object(applicability)
    proof_properties = applicability["properties"]
    assert is_json_object(proof_properties)
    state_properties = proof_properties["state"]
    assert is_json_object(state_properties)
    assert state_properties["const"] == "not_applicable"
    assert applicability["required"] == ["state", "metadata_dependencies", "observation_scope", "evidence"]


def test_structured_tools_advertise_output_schema() -> None:
    """Every converted data tool exposes an outputSchema in tools/list."""
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    missing = [name for name in STRUCTURED_TOOLS if name in tools and tool_schemas(tools[name])[1] is None]
    assert not missing, f"these structured tools have no outputSchema: {missing}"


def _array_result_item_schema(tool_name: str) -> dict[str, object]:
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    schema = tool_schemas(tools[tool_name])[1]
    assert isinstance(schema, dict)
    result = schema["properties"]["result"]
    assert isinstance(result, dict)
    item_ref = result["items"]["$ref"]
    assert isinstance(item_ref, str)
    def_name = item_ref.removeprefix("#/$defs/")
    item_schema = schema["$defs"][def_name]
    assert isinstance(item_schema, dict)
    return item_schema


def _tool_output_schema(tool_name: str) -> dict[str, object]:
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    schema = tool_schemas(tools[tool_name])[1]
    assert isinstance(schema, dict)
    return schema


def test_get_fingerprints_output_schema_has_precise_items() -> None:
    """The catalog list output schema names the fields on each fingerprint."""
    item_schema = _array_result_item_schema("get_fingerprints")
    properties = item_schema["properties"]

    assert set(item_schema["required"]) == {
        "name",
        "slug",
        "category",
        "confidence",
        "match_mode",
        "provider_group",
        "display_group",
        "detection_types",
    }
    assert properties["slug"]["type"] == "string"
    assert properties["detection_types"]["items"]["type"] == "string"


def test_get_signals_output_schema_has_precise_items() -> None:
    """The signal list output schema names nested metadata conditions."""
    item_schema = _array_result_item_schema("get_signals")
    properties = item_schema["properties"]

    assert set(item_schema["required"]) == {
        "name",
        "category",
        "confidence",
        "description",
        "candidates",
        "min_matches",
        "metadata",
        "contradicts",
        "requires_signals",
        "explain",
        "layer",
    }
    assert properties["candidates"]["items"]["type"] == "string"
    metadata_items = properties["metadata"]["items"]
    assert metadata_items["$ref"] == "#/$defs/SignalMetadataSummary"


def test_explain_signal_output_schema_has_precise_variants() -> None:
    """Signal explanation advertises static and domain-evaluation variants."""
    schema = _tool_output_schema("explain_signal")
    assert schema["type"] == "object"
    assert schema["required"] == ["result"]
    if "title" in schema:
        assert schema["title"] == "explain_signalOutput"

    result = schema["properties"]["result"]
    variant_refs = {entry["$ref"] for entry in result["anyOf"]}
    assert variant_refs == {
        "#/$defs/SignalDefinitionResult",
        "#/$defs/SignalEvaluationResult",
    }

    definition = schema["$defs"]["SignalDefinitionResult"]
    assert set(definition["required"]) == {
        "name",
        "category",
        "confidence",
        "description",
        "explain",
        "layer",
        "trigger_conditions",
        "weakening_conditions",
    }

    evaluation = schema["$defs"]["SignalEvaluationResult"]
    assert {"domain", "fired", "matched_slugs", "matched_evidence", "domain_weakening_conditions"} <= set(
        evaluation["required"]
    )
    assert evaluation["properties"]["matched_evidence"]["items"]["$ref"] == "#/$defs/SignalEvidenceSummary"
    assert schema["$defs"]["SignalTriggerConditions"]["properties"]["metadata"]["items"]["$ref"] == (
        "#/$defs/SignalMetadataSummary"
    )


def test_ephemeral_fingerprint_output_schemas_are_precise() -> None:
    """Process-local ephemeral tools advertise their simple result shapes."""
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}

    inject_schema = tool_schemas(tools["inject_ephemeral_fingerprint"])[1]
    assert isinstance(inject_schema, dict)
    assert inject_schema["title"] == "EphemeralInjectionResult"
    assert set(inject_schema["required"]) == {"status", "name", "slug", "detections_accepted"}
    assert inject_schema["properties"]["detections_accepted"]["type"] == "integer"

    clear_schema = tool_schemas(tools["clear_ephemeral_fingerprints"])[1]
    assert isinstance(clear_schema, dict)
    assert clear_schema["title"] == "EphemeralClearResult"
    assert set(clear_schema["required"]) == {"status", "removed"}
    assert clear_schema["properties"]["removed"]["type"] == "integer"

    item_schema = _array_result_item_schema("list_ephemeral_fingerprints")
    assert set(item_schema["required"]) == {"name", "slug", "category", "confidence", "detection_count"}
    assert item_schema["properties"]["detection_count"]["type"] == "integer"


def test_reevaluate_domain_output_schema_mirrors_lookup_record() -> None:
    """Re-evaluation advertises the full lookup record shape it returns."""
    schema = _tool_output_schema("reevaluate_domain")
    assert schema["title"] == "LookupResult"

    required = set(schema["required"])
    assert {
        "tenant_id",
        "display_name",
        "queried_domain",
        "provider",
        "confidence",
        "posterior_observations",
        "infrastructure_clusters",
        "surface_attributions",
        "evidence",
        "schema_version",
        "record_type",
    } <= required
    assert "unclassified_cname_chains" not in schema["properties"]

    props = schema["properties"]
    assert props["confidence"]["enum"] == ["high", "medium", "low"]
    assert props["schema_version"]["const"] == "2.0"
    assert props["record_type"]["const"] == "lookup"
    assert props["posterior_observations"]["items"]["$ref"] == "#/$defs/LookupPosteriorObservationSummary"
    assert props["infrastructure_clusters"]["$ref"] == "#/$defs/LookupInfrastructureClusterEnvelope"
    assert props["surface_attributions"]["items"]["$ref"] == "#/$defs/LookupSurfaceAttributionSummary"
    assert props["evidence"]["items"]["$ref"] == "#/$defs/LookupEvidenceSummary"

    posterior = schema["$defs"]["LookupPosteriorObservationSummary"]
    assert {"evidence_ranked", "unit_counterfactuals", "conflict_provenance"} <= set(posterior["required"])
    assert posterior["properties"]["unit_counterfactuals"]["items"]["$ref"] == (
        "#/$defs/LookupUnitCounterfactualSummary"
    )


def test_graph_output_schemas_are_precise() -> None:
    """Graph data tools advertise their stable envelope fields."""
    cluster_schema = _tool_output_schema("cluster_verification_tokens")
    assert cluster_schema["title"] == "VerificationTokenClusterResult"
    assert set(cluster_schema["required"]) == {
        "clusters",
        "errors",
        "peer_limit_per_domain",
        "peers_omitted",
        "selection_rule",
        "raw_request",
        "disclaimer",
    }
    cluster_props = cluster_schema["properties"]
    assert cluster_props["clusters"]["additionalProperties"]["items"]["$ref"] == "#/$defs/SharedVerificationPeer"
    assert cluster_props["errors"]["items"]["$ref"] == "#/$defs/DomainToolError"
    assert cluster_props["peers_omitted"]["additionalProperties"]["type"] == "integer"

    infra_schema = _tool_output_schema("get_infrastructure_clusters")
    assert infra_schema["title"] == "InfrastructureClusterEnvelope"
    assert set(infra_schema["required"]) == {
        "domain",
        "algorithm",
        "modularity",
        "partition_stability",
        "stability_runs",
        "node_count",
        "edge_count",
        "member_limit_per_cluster",
        "selection_rule",
        "raw_request",
        "clusters",
    }
    infra_props = infra_schema["properties"]
    assert infra_props["clusters"]["items"]["$ref"] == "#/$defs/InfrastructureClusterSummary"
    summary = infra_schema["$defs"]["InfrastructureClusterSummary"]
    assert "members_omitted" in summary["required"]

    export_schema = _tool_output_schema("export_graph")
    assert export_schema["title"] == "GraphExportEnvelope"
    assert set(export_schema["required"]) == {
        "domain",
        "algorithm",
        "node_count",
        "edge_count",
        "node_limit",
        "edge_limit",
        "nodes_omitted",
        "edges_omitted",
        "cluster_assignment_omitted",
        "selection_rule",
        "raw_request",
        "nodes",
        "edges",
        "cluster_assignment",
        "disclaimer",
    }
    export_props = export_schema["properties"]
    assert export_props["edges"]["items"]["$ref"] == "#/$defs/GraphEdgeSummary"
    assert export_props["cluster_assignment"]["additionalProperties"]["type"] == "integer"


def test_agentic_posture_output_schemas_are_precise() -> None:
    """Compact agent-facing posture helpers advertise their result envelopes."""
    hypothesis_schema = _tool_output_schema("test_hypothesis")
    assert hypothesis_schema["title"] == "HypothesisAssessmentResult"
    assert set(hypothesis_schema["required"]) == {
        "domain",
        "hypothesis",
        "likelihood",
        "supporting_signals",
        "contradicting_signals",
        "missing_evidence",
        "confidence",
        "disclaimer",
    }
    hypothesis_props = hypothesis_schema["properties"]
    assert hypothesis_props["likelihood"]["const"] == "unresolved"
    assert hypothesis_props["confidence"]["enum"] == ["high", "medium", "low"]
    assert hypothesis_props["supporting_signals"]["items"]["type"] == "string"

    simulation_schema = _tool_output_schema("simulate_hardening")
    assert simulation_schema["title"] == "HardeningSimulationResult"
    assert set(simulation_schema["required"]) == {
        "domain",
        "current_score",
        "simulated_score",
        "score_delta",
        "current_observability",
        "simulated_observability",
        "applied_fixes",
        "remaining_gaps",
        "disclaimer",
    }
    simulation_props = simulation_schema["properties"]
    assert simulation_props["current_observability"]["$ref"] == "#/$defs/ObservabilitySummary"
    assert simulation_props["simulated_observability"]["$ref"] == "#/$defs/ObservabilitySummary"
    assert simulation_props["remaining_gaps"]["items"]["$ref"] == "#/$defs/SimulatedGapSummary"
    assert simulation_props["applied_fixes"]["items"]["type"] == "string"


def test_get_posteriors_output_schema_is_precise() -> None:
    """Posterior blocks advertise node and counterfactual record shapes."""
    schema = _tool_output_schema("get_posteriors")
    assert schema["title"] == "PosteriorBlockResult"
    assert set(schema["required"]) == {
        "domain",
        "degraded_sources",
        "collection_masked_units",
        "entropy_reduction_nats",
        "evidence_count",
        "conflict_count",
        "sparse_count",
        "posteriors",
    }

    props = schema["properties"]
    assert props["degraded_sources"]["items"]["type"] == "string"
    assert props["collection_masked_units"]["items"]["type"] == "string"
    assert props["posteriors"]["items"]["$ref"] == "#/$defs/PosteriorNodeSummary"
    assert props["sparse_count"]["type"] == "integer"

    node = schema["$defs"]["PosteriorNodeSummary"]
    assert set(node["required"]) == {
        "name",
        "description",
        "posterior",
        "interval_low",
        "interval_high",
        "evidence_used",
        "n_eff",
        "sparse",
        "entropy_reduction_nats",
        "unit_counterfactuals",
    }
    assert node["properties"]["unit_counterfactuals"]["items"]["$ref"] == "#/$defs/UnitCounterfactualSummary"

    counterfactual = schema["$defs"]["UnitCounterfactualSummary"]
    assert set(counterfactual["required"]) == {"unit", "kind", "observed", "posterior_without", "delta"}
    assert counterfactual["properties"]["posterior_without"]["type"] == "number"


def test_discover_fingerprint_candidates_schema_has_precise_items() -> None:
    """Discovery candidate lists advertise suffix and sample chain fields."""
    schema = _tool_output_schema("discover_fingerprint_candidates")
    assert schema["properties"]["result"]["items"]["$ref"] == "#/$defs/FingerprintCandidate"

    item_schema = schema["$defs"]["FingerprintCandidate"]
    assert item_schema["title"] == "FingerprintCandidate"
    assert set(item_schema["required"]) == {"suffix", "count", "samples"}
    assert item_schema["properties"]["count"]["type"] == "integer"
    assert item_schema["properties"]["samples"]["items"]["$ref"] == "#/$defs/FingerprintCandidateSample"

    sample = schema["$defs"]["FingerprintCandidateSample"]
    assert set(sample["required"]) == {"subdomain", "terminal", "chain"}
    assert sample["properties"]["chain"]["items"]["type"] == "string"


def test_exposure_report_output_schemas_are_precise() -> None:
    """Exposure report tools advertise their nested report envelopes."""
    assessment_schema = _tool_output_schema("assess_exposure")
    assert assessment_schema["title"] == "ExposureAssessmentResult"
    assert set(assessment_schema["required"]) == {
        "domain",
        "posture_score",
        "posture_score_label",
        "observability",
        "email_posture",
        "identity_posture",
        "infrastructure_footprint",
        "consistency_observations",
        "hardening_status",
        "disclaimer",
        "evidence",
    }
    assessment_props = assessment_schema["properties"]
    assert assessment_props["observability"]["$ref"] == "#/$defs/ObservabilitySummary"
    assert assessment_props["email_posture"]["$ref"] == "#/$defs/EmailPostureSummary"
    assert assessment_props["hardening_status"]["$ref"] == "#/$defs/HardeningStatusSummary"
    assert assessment_props["evidence"]["items"]["$ref"] == "#/$defs/EvidenceReferenceSummary"
    email = assessment_schema["$defs"]["EmailPostureSummary"]
    assert email["properties"]["email_security_score"]["type"] == "integer"
    observability = assessment_schema["$defs"]["ObservabilitySummary"]
    assert set(observability["required"]) == {
        "score_floor",
        "score_is_lower_bound",
        "unconfirmable_absent_points",
        "score_ceiling",
        "model_maximum_points",
        "unavailable_controls",
        "components",
        "note",
    }
    assert observability["properties"]["unavailable_controls"]["items"]["type"] == "string"
    assert observability["properties"]["components"]["items"]["$ref"] == "#/$defs/ExposureIndexComponentSummary"
    component = assessment_schema["$defs"]["ExposureIndexComponentSummary"]
    assert component["properties"]["state"]["enum"] == [
        "observed_value",
        "observed_empty",
        "unresolved",
        "unavailable",
        "hypothetical_value",
    ]
    assert component["properties"]["evidence"]["items"]["$ref"] == "#/$defs/EvidenceReferenceSummary"

    gaps_schema = _tool_output_schema("find_hardening_gaps")
    assert gaps_schema["title"] == "GapReportResult"
    assert set(gaps_schema["required"]) == {
        "domain",
        "gaps",
        "disclaimer",
        "unavailable_controls",
        "degraded_sources",
    }
    assert gaps_schema["properties"]["gaps"]["items"]["$ref"] == "#/$defs/HardeningGapSummary"
    assert gaps_schema["properties"]["unavailable_controls"]["items"]["type"] == "string"
    assert gaps_schema["properties"]["degraded_sources"]["items"]["type"] == "string"
    gap = gaps_schema["$defs"]["HardeningGapSummary"]
    assert set(gap["required"]) == {
        "category",
        "severity",
        "observation",
        "recommendation",
        "generator_rule_id",
        "observation_state",
        "observation_scope",
        "metadata_dependencies",
        "absence_confirmable",
        "evidence",
    }
    assert gap["properties"]["absence_confirmable"]["type"] == "boolean"
    assert set(gap["properties"]["observation_state"]["enum"]) == {
        "observed_weak_configuration",
        "bounded_non_observation",
        "unresolved_hideable_state",
        "observed_configuration_inconsistency",
    }
    assert gap["properties"]["observation_scope"]["items"]["type"] == "string"
    assert gap["properties"]["metadata_dependencies"]["items"]["$ref"] == ("#/$defs/HardeningMetadataDependencySummary")
    assert gap["properties"]["evidence"]["items"]["$ref"] == "#/$defs/EvidenceReferenceSummary"

    comparison_schema = _tool_output_schema("compare_postures")
    assert comparison_schema["title"] == "PostureComparisonResult"
    assert set(comparison_schema["required"]) == {
        "domain_a",
        "domain_b",
        "domain_a_observability",
        "domain_b_observability",
        "metrics",
        "differences",
        "relative_assessment",
        "disclaimer",
    }
    comparison_props = comparison_schema["properties"]
    assert comparison_props["domain_a_observability"]["$ref"] == "#/$defs/ObservabilitySummary"
    assert comparison_props["domain_b_observability"]["$ref"] == "#/$defs/ObservabilitySummary"
    assert comparison_props["metrics"]["items"]["$ref"] == "#/$defs/PostureMetricSummary"
    assert comparison_props["differences"]["items"]["$ref"] == "#/$defs/PostureDifferenceSummary"
    assert comparison_props["relative_assessment"]["items"]["$ref"] == "#/$defs/RelativeAssessmentSummary"


def test_analyze_posture_output_schema_has_precise_variants() -> None:
    """Posture analysis advertises list, profiled, and explained variants."""
    schema = _tool_output_schema("analyze_posture")
    assert schema["type"] == "object"
    assert schema["required"] == ["result"]
    if "title" in schema:
        assert schema["title"] == "analyze_postureOutput"

    result = schema["properties"]["result"]
    variant_refs = {entry["$ref"] if "$ref" in entry else entry["items"]["$ref"] for entry in result["anyOf"]}
    assert variant_refs == {
        "#/$defs/PostureObservationSummary",
        "#/$defs/PostureAnalysisEnvelope",
        "#/$defs/ProfiledPostureAnalysisEnvelope",
        "#/$defs/ExplainedPostureAnalysisEnvelope",
        "#/$defs/ProfiledExplainedPostureAnalysisEnvelope",
    }

    observation = schema["$defs"]["PostureObservationSummary"]
    assert set(observation["required"]) == {"category", "salience", "statement", "related_slugs"}
    assert observation["properties"]["related_slugs"]["items"]["type"] == "string"

    explained = schema["$defs"]["ExplainedPostureAnalysisEnvelope"]
    assert set(explained["required"]) == {"observations", "explanations"}
    explanation = schema["$defs"]["ExplanationSummary"]
    assert explanation["properties"]["matched_evidence"]["items"]["$ref"] == "#/$defs/EvidenceReferenceSummary"
    assert {"lineage_status", "lineage_rule_ids"}.issubset(explanation["required"])
    assert set(explanation["properties"]["lineage_status"]["enum"]) == {
        "exact",
        "exact_rule_only",
        "reconstructed",
        "unsupported",
    }
    assert explanation["properties"]["lineage_rule_ids"]["items"] == {"type": "string"}

    profiled = schema["$defs"]["ProfiledExplainedPostureAnalysisEnvelope"]
    assert "profile_note" in profiled["required"]


def test_get_fingerprints_emits_navigable_structured_content() -> None:
    """call_tool surfaces the list as real structured data (not a JSON-string
    blob) plus a serialized-JSON text block for back-compat."""
    content, structured = call_tool_parts(asyncio.run(mcp.call_tool("get_fingerprints", {"limit": 3})))

    # structuredContent is the navigable object, not a stringified blob. FastMCP
    # wraps a top-level list under "result"; the entries are real dicts.
    assert isinstance(structured, dict)
    items = structured["result"]
    assert isinstance(items, list)
    assert items
    assert all(isinstance(entry, dict) for entry in items)
    assert "slug" in items[0]

    # Back-compat: FastMCP also emits the data as text content (one serialized
    # JSON block per list element), so a text-only consumer still sees it.
    assert content, "expected TextContent block(s) for backward compatibility"
    parsed_items = [json.loads(block.text) for block in content]
    assert parsed_items == items


def test_direct_call_returns_python_objects_not_strings() -> None:
    """Calling the tool functions directly yields Python objects, the basis for
    the structured surface (a regression to ``json.dumps`` would return str)."""
    fingerprints = asyncio.run(get_fingerprints(limit=1))
    signals = asyncio.run(get_signals(layer=1))
    assert isinstance(fingerprints, list)
    assert isinstance(signals, list)
