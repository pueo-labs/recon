# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportUnknownArgumentType=none, reportUnknownVariableType=none
"""Non-Rich data serializers for TenantInfo.

The json-dict (the shared ``format_tenant_dict``), json, plain, and CSV
renderers, split out of ``formatter.py`` so the data-shaping layer lives apart
from the Rich panel code. Depends only on the models and the shared
classification helpers; it does no Rich rendering and imports nothing from
``formatter``. ``formatter`` re-exports the public serializers so the
``recon_tool.formatter`` import surface is unchanged.
"""

from __future__ import annotations

import json
import unicodedata
from typing import Any

from recon_tool.catalog_views import get_catalog_views
from recon_tool.email_security import compute_email_security_score
from recon_tool.fingerprints import load_fingerprints
from recon_tool.formatter.briefing import BriefingView
from recon_tool.formatter.caveats import (
    DISPLAY_NAME_QUALIFIER,
    display_name_is_reported,
    is_reserved_name,
    reserved_name_statement,
)
from recon_tool.formatter.classify import provider_line
from recon_tool.formatter.collection_status import (
    cache_reuse_note,
    collection_note_parts,
    low_confidence_guidance,
    name_nxdomain_statement,
    project_collection_status,
)
from recon_tool.models import TenantInfo, serialize_conflicts_array
from recon_tool.source_status import ObservationChannel, SourceStatus
from recon_tool.validator import strip_control_chars

_CATALOG_RECORD_TYPES = (
    "cname_target",
    "cname",
    "txt",
    "spf",
    "mx",
    "ns",
    "caa",
    "dmarc_rua",
    "subdomain_txt",
    "srv",
)
_CATALOG_CHANNELS: dict[str, tuple[ObservationChannel, ...]] = {
    "cname_target": ("cname",),
    "cname": ("cname",),
    "txt": ("apex_txt",),
    "spf": ("apex_txt",),
    "mx": ("mx",),
    "ns": ("ns",),
    "caa": ("caa",),
    "dmarc_rua": ("dmarc", "dmarc_rua"),
    "subdomain_txt": ("subdomain_txt",),
    "srv": ("srv",),
}


def _catalog_summary_rows(info: TenantInfo) -> list[dict[str, Any]]:
    """Render complete, count-only status rows for each bounded catalog path."""
    by_type = {summary.record_type: summary for summary in info.dns_catalog_summaries}
    status = SourceStatus.from_degraded_sources(info.degraded_sources)
    rows: list[dict[str, Any]] = []
    for record_type in _CATALOG_RECORD_TYPES:
        summary = by_type.get(record_type)
        path_degraded = any(status.channel_unavailable(channel) for channel in _CATALOG_CHANNELS[record_type])
        if summary is None:
            availability = "unavailable" if path_degraded else "unmeasured"
            opportunities = observed = classified = unclassified = 0
            truncated = False
        else:
            availability = "partial" if path_degraded else "available"
            opportunities = summary.opportunity_count
            observed = summary.observed_count
            classified = summary.classified_count
            unclassified = summary.unclassified_count
            truncated = summary.truncated
        rows.append(
            {
                "record_type": record_type,
                "availability": availability,
                "opportunity_count": opportunities,
                "observed_count": observed,
                "classified_count": classified,
                "unclassified_count": unclassified,
                "truncated": truncated,
            }
        )
    return rows


def format_tenant_dict(info: TenantInfo, *, include_unclassified: bool = False) -> dict[str, Any]:
    """Build a dict representation of TenantInfo (shared by JSON and batch).

    When ``include_unclassified`` is True, the resulting dict adds an
    ``unclassified_cname_chains``, ``dns_catalog_summary``, and
    ``unclassified_dns_observations`` diagnostics for the private catalog
    discovery loop. Off by default to keep the v2.0 schema contract narrow.
    """
    from recon_tool.collection_view import collection_observable_evidence, collection_observable_info
    from recon_tool.formatter.connection_map import build_connection_map
    from recon_tool.merger import compute_email_topology

    info = collection_observable_info(info)
    primary_email_provider, email_gateway, likely_primary_email_provider = compute_email_topology(
        collection_observable_evidence(info)
    )
    provider = provider_line(info, _observable=True)
    d: dict[str, Any] = {
        "tenant_id": info.tenant_id,
        "display_name": info.display_name,
        # Additive: recon never verifies the display name. It is the
        # provider-reported brand string, or the queried-domain fallback.
        "display_name_verified": False,
        "default_domain": info.default_domain,
        "queried_domain": info.queried_domain,
        "resolution_vantage": info.resolution_vantage,
        "resolution_policy_id": info.resolution_policy_id,
        "provider": provider,
        "confidence": info.confidence.value,
        "evidence_confidence": info.evidence_confidence.value,
        "inference_confidence": info.inference_confidence.value,
        "region": info.region,
        "auth_type": info.auth_type,
        "dmarc_policy": info.dmarc_policy,
        "domain_count": info.domain_count,
        "sources": list(info.sources),
        "services": list(info.services),
        # Emit slugs explicitly. TenantInfo.slugs is the
        # canonical detected-fact identifier set - downstream
        # tooling matching on specific slugs had to read them out
        # of `detection_scores` before, which was awkward.
        "slugs": list(info.slugs),
        "insights": list(info.insights),
        "tenant_domains": list(info.tenant_domains),
        "related_domains": list(info.related_domains),
        # `partial` means "result is meaningfully incomplete". Reserve it for
        # core-source or core-channel failures (OIDC, identity, DNS), not
        # CT-provider degradation. crt.sh is chronically flaky and CertSpotter
        # rate-limits frequently; the CT pipeline handles both gracefully via
        # fallback + cache, so their degradation should NOT flip the global
        # `partial` flag. The per-source status is still surfaced in the
        # `degraded_sources` list for consumers who want the detail.
        "partial": any(src not in {"crt.sh", "certspotter"} for src in info.degraded_sources),
        "degraded_sources": list(info.degraded_sources),
        "google_auth_type": info.google_auth_type,
        "google_idp_name": info.google_idp_name,
        "mta_sts_mode": info.mta_sts_mode,
        "site_verification_tokens": list(info.site_verification_tokens),
        "primary_email_provider": primary_email_provider,
        "likely_primary_email_provider": likely_primary_email_provider,
        "email_gateway": email_gateway,
        "dmarc_pct": info.dmarc_pct,
        "ct_provider_used": info.ct_provider_used,
        "ct_subdomain_count": info.ct_subdomain_count,
        "ct_cache_age_days": info.ct_cache_age_days,
        "ct_attempt_outcome": info.ct_attempt_outcome,
        "slug_confidences": dict(info.slug_confidences),
        # v1.9 Bayesian network, populated unless fusion is disabled.
        # ``conflict_provenance`` is always present per posterior;
        # empty list when no cross-source conflicts lowered band display mass.
        # ``evidence_ranked`` ranks fired bindings by absolute
        # LLR contribution so consumers can surface the highest-leverage
        # evidence per node. Empty list when no bindings fired.
        "posterior_observations": [
            {
                "name": p.name,
                "description": p.description,
                "posterior": p.posterior,
                "interval_low": p.interval_low,
                "interval_high": p.interval_high,
                "evidence_used": list(p.evidence_used),
                "n_eff": p.n_eff,
                "sparse": p.sparse,
                "conflict_provenance": [
                    {
                        "field": c.field,
                        "sources": list(c.sources),
                        "magnitude": c.magnitude,
                    }
                    for c in p.conflict_provenance
                ],
                "evidence_ranked": [
                    {
                        "kind": e.kind,
                        "name": e.name,
                        "llr": e.llr,
                        "influence_pct": e.influence_pct,
                    }
                    for e in p.evidence_ranked
                ],
                # 2.2.0 evidence-semantics diagnostics (schema-additive):
                # the node's share of the recovered information, and the
                # exact leave-one-unit-out counterfactual per informative
                # evidence unit.
                "entropy_reduction_nats": p.entropy_reduction_nats,
                "unit_counterfactuals": [
                    {
                        "unit": c.unit,
                        "kind": c.kind,
                        "observed": c.observed,
                        "posterior_without": c.posterior_without,
                        "delta": c.delta,
                    }
                    for c in p.unit_counterfactuals
                ],
            }
            for p in info.posterior_observations
        ],
        # Surface email_security_score at the top level of --json
        # (previously only available inside the insights string).
        "email_security_score": compute_email_security_score(info),
        # Sovereignty + lexical fields
        "cloud_instance": info.cloud_instance,
        "tenant_region_sub_scope": info.tenant_region_sub_scope,
        "msgraph_host": info.msgraph_host,
        "lexical_observations": list(info.lexical_observations),
    }
    # v2.0 schema contract: always present (null when unavailable).
    if info.cert_summary is not None:
        d["cert_summary"] = {
            "cert_count": info.cert_summary.cert_count,
            "issuer_diversity": info.cert_summary.issuer_diversity,
            "issuance_velocity": info.cert_summary.issuance_velocity,
            "newest_cert_age_days": info.cert_summary.newest_cert_age_days,
            "oldest_cert_age_days": info.cert_summary.oldest_cert_age_days,
            "top_issuers": list(info.cert_summary.top_issuers),
            # Wildcard SAN sibling clusters; empty list when no
            # wildcard cert produced siblings.
            "wildcard_sibling_clusters": [
                {"names": list(cluster)} for cluster in info.cert_summary.wildcard_sibling_clusters
            ],
            # Temporal CT issuance bursts; relative window deltas only.
            "deployment_bursts": [
                {
                    "window_start": burst.window_start,
                    "window_end": burst.window_end,
                    "span_seconds": burst.span_seconds,
                    "names": list(burst.names),
                }
                for burst in info.cert_summary.deployment_bursts
            ],
        }
    else:
        d["cert_summary"] = None
    # Reserved until VMC chain and profile validation can support identity.
    d["bimi_identity"] = None
    if info.evidence:
        d["evidence"] = [
            {
                "source_type": ev.source_type,
                "raw_value": ev.raw_value,
                "rule_name": ev.rule_name,
                "slug": ev.slug,
            }
            for ev in info.evidence
        ]
    # v2.0 schema contract: always present (empty dict when no detections).
    d["detection_scores"] = dict(info.detection_scores)
    # Cross-source evidence conflicts - top-level array. Always
    # emitted (empty list when none). Each entry is
    # {field, candidates: [{value, source, confidence}, ...]}. The
    # legacy `conflicts` dict under --explain is unchanged for
    # backwards compatibility.
    d["evidence_conflicts"] = serialize_conflicts_array(info.merge_conflicts)
    # Chain motifs - observed CDN/edge → origin shapes from CNAME
    # chain analysis. Always emitted (empty list when none). Each entry
    # is one motif firing on one related subdomain.
    d["chain_motifs"] = [
        {
            "motif_name": cm.motif_name,
            "display_name": cm.display_name,
            "confidence": cm.confidence,
            "subdomain": cm.subdomain,
            "chain": list(cm.chain),
        }
        for cm in info.chain_motifs
    ]
    # Infrastructure clusters - community detection over the CT
    # SAN co-occurrence graph. Always emitted as a stable envelope; the
    # ``algorithm`` field reflects which path produced the partition
    # ("louvain" | "connected_components" | "skipped"). Empty
    # ``clusters`` when no graph could be built.
    if info.infrastructure_clusters is not None:
        ic = info.infrastructure_clusters
        d["infrastructure_clusters"] = {
            "algorithm": ic.algorithm,
            "modularity": ic.modularity,
            # 2.2.0 (schema-additive): partition consensus across a Louvain
            # seed sweep (mean pairwise adjusted Rand index; CAL11). null
            # outside the Louvain path, where the partition is deterministic
            # and the measure is not applicable.
            "partition_stability": ic.partition_stability,
            "stability_runs": ic.stability_runs,
            "node_count": ic.node_count,
            "edge_count": ic.edge_count,
            "clusters": [
                {
                    "cluster_id": c.cluster_id,
                    "size": c.size,
                    "members": list(c.members),
                    "shared_cert_count": c.shared_cert_count,
                    "dominant_issuer": c.dominant_issuer,
                }
                for c in ic.clusters
            ],
        }
    else:
        d["infrastructure_clusters"] = {
            "algorithm": "skipped",
            "modularity": 0.0,
            "partition_stability": None,
            "stability_runs": 0,
            "node_count": 0,
            "edge_count": 0,
            "clusters": [],
        }
    # Note: ``edges`` from the InfrastructureClusterReport is intentionally
    # NOT serialized into the default --json envelope. Raw edges can run
    # into the thousands on heavy targets and would balloon the contract.
    # They surface only via the MCP ``export_graph`` tool, which is the
    # explicit consumer path for graph-rendering pipelines.

    # Per-slug relationship metadata. Always emitted; entries
    # appear only for slugs that fired AND have at least one populated
    # field. Empty object when no detected slug carries metadata. Drives
    # the ecosystem hypergraph and downstream display logic - never
    # an ownership claim, just descriptive hints from the fingerprint
    # YAML.
    metadata_lookup = get_catalog_views(load_fingerprints()).slug_to_relationship_metadata
    detected_slug_set = set(info.slugs)
    fingerprint_metadata: dict[str, dict[str, str | None]] = {}
    for slug in sorted(detected_slug_set):
        meta = metadata_lookup.get(slug)
        if meta is None:
            continue
        # Skip entries where every field is None.
        if all(v is None for v in meta.values()):
            continue
        fingerprint_metadata[slug] = dict(meta)
    d["fingerprint_metadata"] = fingerprint_metadata
    d["connection_map"] = build_connection_map(info, _observable=True)
    # External surface attributions - per-subdomain SaaS attribution
    # from CNAME chain classification. Always emitted (empty list when none).
    d["surface_attributions"] = [
        {
            "subdomain": sa.subdomain,
            "primary_slug": sa.primary_slug,
            "primary_name": sa.primary_name,
            "primary_tier": sa.primary_tier,
            "infra_slug": sa.infra_slug,
            "infra_name": sa.infra_name,
        }
        for sa in info.surface_attributions
    ]
    # Opt-in unclassified-chain emission. Off by default keeps the
    # schema narrow; on for the fingerprint-discovery loop.
    if include_unclassified:
        d["unclassified_cname_chains"] = [
            {"subdomain": uc.subdomain, "chain": list(uc.chain)} for uc in info.unclassified_cname_chains
        ]
        d["dns_catalog_summary"] = _catalog_summary_rows(info)
        d["unclassified_dns_observations"] = [
            {
                "record_type": observation.record_type,
                "owner": observation.owner,
                "value": observation.value,
            }
            for observation in info.unclassified_dns_observations
        ]
    # SH6: disambiguate "fusion off" from "fusion ran, found none". The Bayesian
    # layer always emits its nine node posteriors when it runs, so a non-empty
    # posterior_observations means fusion was computed (slug_confidences /
    # posterior_observations being empty then means "off", not "no signal").
    d["fusion_enabled"] = bool(info.posterior_observations)
    # Conditional, additive: present only when the resolver returned NXDOMAIN
    # for the queried name. Absence does not establish that the name exists.
    if info.dns_name_status is not None:
        d["dns_name_status"] = info.dns_name_status
    # Conditional, additive: present only when the queried name is a reserved
    # special-use name, whose public answers are residue, not an organization.
    if is_reserved_name(info):
        d["reserved_name"] = True
    # SH7: self-describing payload. record_type discriminates the four object
    # output modes for a consumer (such as an agent) handed a bare payload
    # without the invocation context; schema_version lets a detached payload be
    # routed across a future 2.x to 3.0 boundary.
    d["schema_version"] = "2.0"
    d["record_type"] = "lookup"
    return d


def format_tenant_json(info: TenantInfo, *, include_unclassified: bool = False) -> str:
    """Format TenantInfo as a JSON string."""
    return json.dumps(format_tenant_dict(info, include_unclassified=include_unclassified), indent=2)


_PLAIN_PROSE_KEYS = frozenset(
    {
        "insights",
        "next",
        "collection_note",
        "dns_name_note",
        "reserved_name_note",
        "evidence_roles",
        "insights_note",
        "related_domains_note",
    }
)


def _plain_value(value: Any, key: str) -> str:
    """Keep owned prose complete and make bounded source values explicit."""
    text = str(value)
    cleaned = strip_control_chars(text, max_len=len(text))
    if key in _PLAIN_PROSE_KEYS or isinstance(value, _QualifiedText):
        return cleaned
    bounded = strip_control_chars(cleaned)
    return bounded + " [truncated; see --json]" if len(bounded) < len(cleaned) else bounded


def plain_lines(value: Any, key: str, indent: int) -> list[str]:
    """Render one (key, value) as linear, indented `key: value` lines.

    Recurses into dicts and lists. No color, no box-drawing, no markup - a
    greppable, screen-reader-friendly serialization. Strings are control-char
    stripped (the same untrusted-content discipline the panel/markdown sinks
    use). Owned insight and guidance prose stays complete; other values retain
    the shared display bound and name any truncation. Empty/None values are
    omitted to keep the output scannable.
    """
    pad = "  " * indent
    if value is None or value == "" or value == [] or value == {}:
        return []
    if isinstance(value, dict):
        children: list[str] = []
        for k, v in value.items():
            children.extend(plain_lines(v, str(k), indent + 1))
        return [f"{pad}{key}:", *children] if children else []
    if isinstance(value, list):
        children = []
        for item in value:
            if isinstance(item, dict | list):
                children.extend(plain_lines(item, "-", indent + 1))
            else:
                children.append(f"{pad}  - {_plain_value(item, key)}")
        return [f"{pad}{key}:", *children] if children else []
    return [f"{pad}{key}: {_plain_value(value, key)}"]


_PANEL_KEY_ORDER: tuple[str, ...] = (
    "queried_domain",
    "display_name",
    # On a role split the roles lead and `provider` follows as the MX-delivery
    # summary it has always been, so a reader hears the roles first and a
    # `grep provider:` written against any other record still matches. On every
    # other record the role keys are absent and this is the historical order.
    "mail",
    "identity",
    "provider",
    "tenant_id",
    "region",
    "default_domain",
    "auth_type",
    "confidence",
    "source_count",
    "dns_name_note",
    "services",
    # Email posture the panel folds into its Services/Email row. Keeping these
    # as their own keys preserves the fact in linear form without reproducing
    # the panel's prose assembly.
    "dmarc_policy",
    "mta_sts_mode",
    "related_domains",
    "related_domains_note",
    "insights",
    "insights_note",
)


def _plain_panel_data(
    data: dict[str, Any],
    info: TenantInfo,
    *,
    detailed: bool,
    confidence_mode: str,
) -> dict[str, Any]:
    """Reduce the full record to the rows the default panel shows.

    ADR-0016. The panel's own claims, in the panel's order, under the stable
    schema names so a ``grep tenant_id:`` written against the full record still
    matches. Keys the panel does not show are dropped rather than emptied, and
    the lists the panel cuts are cut here too, with a sibling ``_note`` key
    naming what was withheld.
    """
    from recon_tool.formatter.briefing import build_briefing

    view = build_briefing(info, confidence_mode=confidence_mode, detailed=detailed)
    _apply_briefing_cuts(data, view)
    nxdomain = name_nxdomain_statement(info)
    if nxdomain is not None:
        data["dns_name_note"] = nxdomain
    panel: dict[str, Any] = {}
    for key in _PANEL_KEY_ORDER:
        if key in {"mail", "identity"}:
            # Only present on a role split; ADR-0015 leaves every other record
            # with the single `provider` row. The view already applies the
            # default/detailed role-label split (ADR-0012).
            if view.is_split:
                panel[key] = view.mail if key == "mail" else view.identity
            continue
        if key == "source_count":
            panel[key] = view.source_count
            continue
        # On a split this key repeats the vendor `mail:` just named, so a screen
        # reader hears one word twice. ADR-0012 compacts evidence roles out of
        # the default view; the role is kept here, and only here, because it is
        # what makes the second hearing a different fact rather than a stutter.
        # The detailed split falls through to the record's own provider value.
        if key == "provider" and view.is_split and not detailed and data.get(key):
            panel[key] = view.provider_on_split
            continue
        # The panel prints the tenant's own default domain only when it differs
        # from the one queried; repeating it otherwise is noise.
        if key == "default_domain" and data.get("default_domain") == data.get("queried_domain"):
            continue
        value = data.get(key)
        if value in (None, "", [], {}):
            continue
        panel[key] = value
    caveats = collection_note_parts(project_collection_status(info))
    if caveats:
        panel["collection_note"] = "; ".join(caveats) + "."
    guidance = low_confidence_guidance(info, detailed=detailed)
    if guidance is not None:
        panel["next"] = guidance
    return panel


def _with_role_keys(data: dict[str, Any], view: BriefingView) -> dict[str, Any]:
    """Return ``data`` with ``mail``/``identity`` inserted just before ``provider``.

    Additive: no key is removed and ``provider`` keeps its value. The order
    mirrors the default view, roles first, so the split reads the same on the
    complete record as it does on the briefing.
    """
    out: dict[str, Any] = {}
    for key, value in data.items():
        if key == "provider":
            out["mail"] = view.mail
            out["identity"] = view.identity
        out[key] = value
    return out


def _apply_briefing_cuts(data: dict[str, Any], view: BriefingView) -> None:
    """Cut ``related_domains`` and ``insights`` the way the panel cuts them.

    A rich record carries dozens of related hostnames and a long insight list.
    Reproducing them in full turned the accessibility surface back into a roll
    call, so the linear view takes the panel's own selection and states the
    remainder rather than implying it showed everything. Mutates ``data`` in
    place so the note lands beside the list it describes.

    The selection and both note strings come from the shared ``BriefingView``,
    so ``--md`` and the MCP text surface make exactly the same cut. The note
    names ``--plain --full``: the command this reader types, and a different
    destination from the panel's own footer, whose ``--full`` stays curated. One
    record can carry two remainders; each note naming its own ``--full`` is what
    keeps that from reading as a contradiction.
    """
    if data.get("related_domains"):
        data["related_domains"] = list(view.related_shown)
        note = view.related_note()
        if note is not None:
            data["related_domains_note"] = note

    if data.get("insights"):
        data["insights"] = list(view.insights_display)
        note = view.insights_note()
        if note is not None:
            data["insights_note"] = note


def format_tenant_plain(
    info: TenantInfo,
    *,
    include_unclassified: bool = False,
    detailed: bool = False,
    full: bool = False,
    confidence_mode: str = "hedged",
) -> str:
    """Format TenantInfo as plain, linear, greppable text (no Rich panel).

    ADR-0016. By default this renders the **default panel's rows** as
    ``key: value`` lines a screen reader reads linearly and ``grep``/``awk`` can
    slice, with no color or box-drawing: the accessibility complement to the
    panel, rather than a second machine surface.

    ``full`` restores the complete structured record, which is what this
    renderer emitted unconditionally before 2.15. That output is unchanged, so
    a caller that wants every field adds ``--full`` and loses nothing.

    Either way it tracks the panel's default/detailed split (ADR-0012):
    ``detailed`` keeps every evidence-role qualifier, and the default compacts
    them and says so. ``confidence_mode`` reaches the insight lines for the same
    reason: the linear view is the panel, so a flag that changes the panel's
    wording has to change this too. ``--json`` stays the machine contract and is
    unaffected.
    """
    from recon_tool.collection_view import collection_observable_info
    from recon_tool.formatter.classify import (
        categorize_services,
        compact_categorized_services,
        compact_provider_line,
    )

    observable = collection_observable_info(info)
    data = format_tenant_dict(observable, include_unclassified=include_unclassified)
    categorized = categorize_services(observable)
    compacted_count = 0
    dropped_count = 0
    if not detailed:
        categorized, compacted_count, dropped_count = compact_categorized_services(categorized)
        data["provider"] = compact_provider_line(str(data["provider"]))
    data["services"] = [service for services in categorized.values() for service in services]
    notes: list[str] = []
    if compacted_count:
        notes.append("roles omitted, use --explain")
    if dropped_count:
        noun = "match" if dropped_count == 1 else "matches"
        notes.append(f"{dropped_count} unattributed {noun} omitted, use --full")
    if notes:
        data["evidence_roles"] = "; ".join(notes)
    if not full:
        data = _plain_panel_data(data, observable, detailed=detailed, confidence_mode=confidence_mode)
        if notes:
            data["evidence_roles"] = "; ".join(notes)
    else:
        # The complete record is the surface the docs tell parsers to use, so it
        # must carry the 2.15 role split too: additively, before `provider`, so a
        # `grep mail:` written against the default view still matches here.
        from recon_tool.formatter.briefing import build_briefing

        view = build_briefing(observable, confidence_mode=confidence_mode, detailed=detailed)
        if view.is_split:
            data = _with_role_keys(data, view)
    # A reused result names its earlier collection on both the default and the
    # complete linear view. The key is human-surface only; lookup JSON keeps
    # cached_at and resolved_at out of the stable contract.
    reuse_note = cache_reuse_note(info)
    if reuse_note is not None:
        data["cache_note"] = reuse_note
    data = _with_plain_caveats(data, observable)
    lines: list[str] = []
    for key, value in data.items():
        lines.extend(plain_lines(value, str(key), 0))
    return "\n".join(lines)


class _QualifiedText(str):
    """A plain value already bounded and qualified by recon; not re-truncated."""

    __slots__ = ()


def _with_plain_caveats(data: dict[str, Any], info: TenantInfo) -> dict[str, Any]:
    """Qualify ``display_name`` and add the reserved-name note after it.

    The same two caveats the panel, ``--md`` and MCP text carry
    (``formatter/caveats.py``). The display name is bounded before the
    qualifier is appended, so the shared display bound can never cut the
    ``(unverified)`` word off. When ``display_name`` is omitted on a sparse
    or empty record, ``reserved_name_note`` still follows ``queried_domain``.
    """
    reserved = reserved_name_statement(info)
    out: dict[str, Any] = {}
    placed_reserved = False
    for key, value in data.items():
        if key != "display_name":
            out[key] = value
            if key == "queried_domain" and reserved is not None and "display_name" not in data:
                out["reserved_name_note"] = reserved
                placed_reserved = True
            continue
        out[key] = _qualified_plain_display_name(value) if display_name_is_reported(info) else value
        if reserved is not None:
            out["reserved_name_note"] = reserved
            placed_reserved = True
    if reserved is not None and not placed_reserved:
        out["reserved_name_note"] = reserved
    return out


def _qualified_plain_display_name(value: object) -> object:
    """Bound a provider-reported display name, then append its qualifier."""
    if not isinstance(value, str):
        return value
    cleaned = strip_control_chars(value, max_len=len(value))
    bounded = strip_control_chars(cleaned)
    if len(bounded) < len(cleaned):
        bounded += " [truncated; see --json]"
    return _QualifiedText(f"{bounded} {DISPLAY_NAME_QUALIFIER}")


# ── CSV output ───────────────────────────────────────────────────────────

CSV_COLUMNS: tuple[str, ...] = (
    "domain",
    "provider",
    "display_name",
    "tenant_id",
    "auth_type",
    "confidence",
    "email_security_score",
    "service_count",
    "dmarc_policy",
    "mta_sts_mode",
    "google_auth_type",
    "error",
)


_CSV_FORMULA_PREFIXES = frozenset(("=", "+", "-", "@", "\t", "\r", "\n"))


def _csv_safe(value: str) -> str:
    """Strip terminal control characters and neutralize formula prefixes.

    Spreadsheet applications (Excel, LibreOffice, Google Sheets)
    interpret cells starting with ``=``, ``+``, ``-``, ``@``, ``\\t``,
    ``\\r``, or ``\\n`` as formulas. Some import paths also trim
    leading spaces before formula detection. ``display_name`` comes from the
    GetUserRealm ``FederationBrandName`` response, which is
    attacker-controllable for any domain the user chooses to
    look up. A tenant name like ``=HYPERLINK("http://...")`` would
    execute on open.

    Neutralization strategy: prefix the value with a single quote so
    the spreadsheet treats the cell as literal text. The quote is
    visible in the cell but not in the underlying data consumers
    doing machine parsing - those should use the ``--json`` output
    anyway; ``--csv`` is explicitly the human-spreadsheet path.

    The same attacker-controlled values also reach a terminal whenever the
    operator inspects the file, so strip control characters first, exactly as
    the panel, markdown, and plain-text sinks already do. A CSV is routinely
    read with ``cat``, where a raw ESC or OSC sequence would still act on the
    terminal, and an interior newline would forge a record boundary for a
    line-oriented consumer.
    """
    if not value:
        return value
    value = strip_control_chars(value)
    if not value:
        return value
    idx = 0
    while idx < len(value) and (value[idx].isspace() or unicodedata.category(value[idx]) == "Cf"):
        idx += 1
    candidate = value[idx:]
    if candidate and candidate[0] in _CSV_FORMULA_PREFIXES:
        return "'" + value
    return value


def format_tenant_csv_row(info: TenantInfo) -> dict[str, str]:
    """Build a dict of CSV column values for a single TenantInfo.

    Every textual field passes through ``_csv_safe`` so a malicious
    ``FederationBrandName`` (or any other attacker-influenced field)
    can't execute as a formula when the CSV is opened in a spreadsheet.
    """
    from recon_tool.collection_view import collection_observable_info

    info = collection_observable_info(info)
    provider = provider_line(info)
    return {
        "domain": _csv_safe(info.queried_domain),
        "provider": _csv_safe(provider),
        "display_name": _csv_safe(info.display_name),
        "tenant_id": _csv_safe(info.tenant_id or ""),
        "auth_type": _csv_safe(info.auth_type or ""),
        "confidence": info.confidence.value,
        "email_security_score": str(compute_email_security_score(info)),
        "service_count": str(len(info.services)),
        "dmarc_policy": _csv_safe(info.dmarc_policy or ""),
        "mta_sts_mode": _csv_safe(info.mta_sts_mode or ""),
        "google_auth_type": _csv_safe(info.google_auth_type or ""),
        "error": "",
    }


def format_batch_csv(infos: list[tuple[str, TenantInfo | None, str | None]]) -> str:
    """Format a list of (domain, info_or_none, error_or_none) as RFC 4180 CSV.

    Returns a string with header row + one data row per domain.
    """
    import csv
    import io

    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)

    for domain, info, error in infos:
        if info is not None:
            row_dict = format_tenant_csv_row(info)
            writer.writerow([_csv_safe(row_dict[col]) for col in CSV_COLUMNS])
        else:
            row = dict.fromkeys(CSV_COLUMNS, "")
            row["domain"] = _csv_safe(domain)
            row["error"] = _csv_safe(error or "Unknown lookup failure")
            writer.writerow([row[column] for column in CSV_COLUMNS])

    return buf.getvalue()
