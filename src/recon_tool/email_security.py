"""Email-security and signal-context helpers shared across output surfaces."""

from __future__ import annotations

from collections.abc import Iterable

from recon_tool.constants import (
    SVC_BIMI,
    SVC_DKIM,
    SVC_DKIM_EXCHANGE,
    SVC_DKIM_GOOGLE,
    SVC_DMARC,
    SVC_MTA_STS,
    SVC_SPF_SOFTFAIL,
    SVC_SPF_STRICT,
)
from recon_tool.models import EvidenceRecord, SignalContext, TenantInfo

# Names that assert this namespace publishes an email-control or mail-routing
# record. Related-domain enrichment must not lend them to the queried apex.
_SVC_TLS_RPT = "TLS-RPT"
_SVC_NULL_MX = "Null MX (domain does not accept email)"
_SVC_CUSTOM_MX = "Custom or unclassified MX"
_SVC_SPF_OBSERVED = "SPF record observed"
_SPF_CONTROL_BY_SLUG = {
    "spf-strict": SVC_SPF_STRICT,
    "spf-softfail": SVC_SPF_SOFTFAIL,
    "spf": _SVC_SPF_OBSERVED,
}

_EMAIL_CONTROL_SERVICES = frozenset(
    {
        SVC_DMARC,
        SVC_DKIM,
        SVC_DKIM_EXCHANGE,
        SVC_DKIM_GOOGLE,
        SVC_SPF_STRICT,
        SVC_SPF_SOFTFAIL,
        _SVC_SPF_OBSERVED,
        SVC_MTA_STS,
        SVC_BIMI,
        _SVC_TLS_RPT,
        _SVC_NULL_MX,
        _SVC_CUSTOM_MX,
    }
)

# Slug counterparts of the control services above, plus parser-owned variants
# the same detectors emit. A control slug states that the queried namespace
# publishes that record, so it may only survive when the queried namespace's
# own evidence carries it.
_EMAIL_CONTROL_SLUGS = frozenset(
    {
        "bimi",
        "bimi-vmc",
        "dkim",
        "dkim-exchange",
        "dmarc",
        "dmarc-invalid",
        "mta-sts",
        "mta-sts-enforce",
        "mta-sts-invalid",
        "null-mx",
        "self-hosted-mail",
        "spf",
        "spf-softfail",
        "spf-strict",
        "tls-rpt",
    }
)


def observed_email_control_services(evidence: Iterable[EvidenceRecord]) -> set[str]:
    """Project evidence into only the email controls its record type proves."""
    controls: set[str] = set()
    mta_sts_not_in_effect = False
    for record in evidence:
        source_type = record.source_type.upper()
        if source_type == "DMARC" and record.slug == "dmarc":
            controls.add(SVC_DMARC)
        elif source_type == "DKIM":
            controls.add(record.rule_name if record.rule_name in _EMAIL_CONTROL_SERVICES else SVC_DKIM)
        elif source_type == "SPF" and record.slug in _SPF_CONTROL_BY_SLUG:
            controls.add(_SPF_CONTROL_BY_SLUG[record.slug])
        elif source_type in {"MTA_STS", "MTA_STS_POLICY"}:
            # dns_email records a fetched policy as ``mode: <mode>`` or
            # ``policy: invalid`` when a non-degraded fetch returned 404 or
            # an unparseable policy. RFC 8461 mode "none" and invalid/missing
            # policy files mean MTA-STS is not in effect and revoke TXT credit.
            if source_type == "MTA_STS_POLICY" and record.raw_value.strip().lower() in {
                "mode: none",
                "policy: invalid",
            }:
                mta_sts_not_in_effect = True
            elif record.slug != "mta-sts-invalid":
                controls.add(SVC_MTA_STS)
        elif source_type == "BIMI":
            controls.add(SVC_BIMI)
        elif source_type == "TXT" and record.slug == "tls-rpt":
            controls.add(_SVC_TLS_RPT)
        elif source_type == "MX" and record.slug == "null-mx":
            controls.add(_SVC_NULL_MX)
        elif source_type == "MX" and record.slug == "self-hosted-mail":
            controls.add(_SVC_CUSTOM_MX)
    if mta_sts_not_in_effect:
        controls.discard(SVC_MTA_STS)
    return controls


def claim_safe_email_services(
    services: Iterable[str],
    evidence: Iterable[EvidenceRecord],
) -> set[str]:
    """Replace name-based email-control claims with record-role evidence.

    Catalog and ephemeral fingerprint names are user-extensible. They may be
    useful inventory labels, but a matching label cannot stand in for a DMARC,
    DKIM, SPF, MTA-STS, or BIMI record. This projection preserves every
    non-control service and reconstructs the control subset from typed evidence.
    """
    projected = set(services)
    projected.difference_update(_EMAIL_CONTROL_SERVICES)
    projected.update(observed_email_control_services(evidence))
    return projected


def claim_safe_email_slugs(
    slugs: Iterable[str],
    evidence: Iterable[EvidenceRecord],
) -> set[str]:
    """Drop email-control slugs the queried namespace's own records do not carry.

    The slug counterpart of :func:`claim_safe_email_services`. Related-domain
    enrichment unions another namespace's detections into the queried one, and
    a control slug asserts that this namespace publishes that record. Keeping a
    borrowed one would let a neighbouring domain's DMARC or MTA-STS appear as
    the queried domain's own. Every non-control slug is preserved, since those
    are inventory labels rather than record claims.
    """
    observed = {record.slug for record in evidence if record.slug}
    return {slug for slug in slugs if slug not in _EMAIL_CONTROL_SLUGS or slug in observed}


def compute_email_security_score(info: TenantInfo) -> int:
    """Compute the email security score surfaced in JSON and CSV output.

    DMARC is credited only when the effective policy is enforcing
    (``reject`` or ``quarantine`` after ``pct=`` and ``t=`` downgrades). A
    monitoring-only ``p=none`` record does not count. Delta mode reuses this
    helper so it compares like with like against a prior export.
    """
    from recon_tool.exposure_observability import ObservableEmailState

    return ObservableEmailState.from_info(info).security_score


def signal_context_from_tenant_info(info: TenantInfo) -> SignalContext:
    """Build the canonical signal metadata context for a resolved tenant.

    CLI explanation and MCP tools evaluate signals outside the merge pipeline.
    Keeping this helper beside the canonical email-security score prevents those
    surfaces from drifting when signal metadata gains new derived fields.
    """
    from recon_tool.collection_view import collection_observable_info

    info = collection_observable_info(info)
    return signal_context_from_observable_info(info)


def unavailable_signal_metadata_fields(degraded_sources: tuple[str, ...]) -> frozenset[str]:
    """Return signal metadata fields masked by degraded collection channels."""
    from recon_tool.source_status import SourceStatus

    status = SourceStatus.from_degraded_sources(degraded_sources)
    unavailable_fields: set[str] = set()
    if status.channel_unavailable("dmarc"):
        unavailable_fields.update({"dmarc_policy", "dmarc_effective_policy", "dmarc_pct"})
    if status.channel_unavailable("apex_txt"):
        unavailable_fields.add("spf_include_count")
    if status.channel_unavailable("mx"):
        unavailable_fields.update({"primary_email_provider", "likely_primary_email_provider"})
    if any(status.channel_unavailable(channel) for channel in ("dmarc", "dkim", "apex_txt", "mta_sts", "bimi")):
        unavailable_fields.add("email_security_score")
    return frozenset(unavailable_fields)


def signal_context_from_observable_info(info: TenantInfo) -> SignalContext:
    """Build signal context from an already collection-projected TenantInfo."""
    from recon_tool.exposure_observability import ObservableEmailState

    observed = ObservableEmailState.from_info(info)
    return SignalContext(
        detected_slugs=frozenset(info.slugs),
        dmarc_policy=observed.dmarc_policy,
        dmarc_effective_policy=observed.effective_dmarc_policy,
        auth_type=info.auth_type,
        email_security_score=compute_email_security_score(info),
        spf_include_count=info.spf_include_count if observed.spf_available else 0,
        issuance_velocity=info.cert_summary.issuance_velocity if info.cert_summary is not None else None,
        dmarc_pct=info.dmarc_pct if observed.dmarc_available else None,
        primary_email_provider=info.primary_email_provider,
        likely_primary_email_provider=info.likely_primary_email_provider,
        unavailable_metadata_fields=unavailable_signal_metadata_fields(info.degraded_sources),
    )


def signal_context_metadata(context: SignalContext) -> dict[str, object]:
    """Return explanation metadata using the same fields signal evaluation sees."""
    return {
        "dmarc_policy": context.dmarc_policy,
        "dmarc_effective_policy": context.dmarc_effective_policy,
        "auth_type": context.auth_type,
        "email_security_score": context.email_security_score,
        "spf_include_count": context.spf_include_count,
        "issuance_velocity": context.issuance_velocity,
        "dmarc_pct": context.dmarc_pct,
        "primary_email_provider": context.primary_email_provider,
        "likely_primary_email_provider": context.likely_primary_email_provider,
    }
