"""Microsoft sovereign-cloud insight generation with field-exact lineage."""

from __future__ import annotations

from typing import Protocol

from recon_tool.insight_claims import InsightEvidenceContext, claim_text
from recon_tool.models import EvidenceRecord
from recon_tool.validator import host_has_suffix


class SovereigntyContext(InsightEvidenceContext, Protocol):
    """OIDC metadata consumed by the sovereignty classifier."""

    @property
    def cloud_instance(self) -> str | None: ...

    @property
    def tenant_region_sub_scope(self) -> str | None: ...

    @property
    def msgraph_host(self) -> str | None: ...


def _metadata_evidence(
    ctx: SovereigntyContext,
    field_names: tuple[str, ...],
) -> tuple[EvidenceRecord, ...]:
    """Select only OIDC metadata fields used by the rendered branch."""
    prefixes = tuple(f"{field_name}=".casefold() for field_name in field_names)
    return tuple(
        record
        for record in ctx.evidence
        if record.rule_name == "OIDC Discovery metadata" and record.raw_value.casefold().startswith(prefixes)
    )


def _observed_details(ctx: SovereigntyContext, field_names: tuple[str, ...]) -> str:
    """Render only metadata fields actually observed and classified."""
    values = {
        "cloud_instance_name": ctx.cloud_instance,
        "tenant_region_sub_scope": ctx.tenant_region_sub_scope,
        "msgraph_host": ctx.msgraph_host,
    }
    return ", ".join(f"{field_name}={values[field_name]}" for field_name in field_names if values[field_name])


def _sovereignty_claim(
    text: str,
    ctx: SovereigntyContext,
    field_names: tuple[str, ...],
) -> str:
    """Associate a scalar OIDC classification with its exact metadata fields."""
    return claim_text(
        text,
        evidence=_metadata_evidence(ctx, field_names),
        scope=("identity:oidc_discovery",),
        allows_scope_only=True,
    )


def _us_gov_sovereignty_claim(
    ctx: SovereigntyContext,
    cloud_instance: str,
    sub_scope: str,
    msgraph_host: str,
) -> str | None:
    """Classify US Government GCC / GCC High / DoD tenant indicators."""
    us_fields: list[str] = []
    if host_has_suffix(cloud_instance, "microsoftonline.us"):
        us_fields.append("cloud_instance_name")
    is_dod_graph = host_has_suffix(msgraph_host, "dod-graph.microsoft.us")
    if is_dod_graph or host_has_suffix(msgraph_host, "graph.microsoft.us"):
        us_fields.append("msgraph_host")
    if not us_fields:
        return None

    is_gcch_dod = bool(sub_scope and sub_scope.upper() in ("DOD", "DODCON", "GCCH"))
    if is_gcch_dod or is_dod_graph:
        if is_gcch_dod:
            us_fields.append("tenant_region_sub_scope")
        text = f"Likely US Government GCC High / DoD tenant (observed {_observed_details(ctx, tuple(us_fields))})"
    else:
        text = (
            f"Likely US Government Community Cloud (GCC) tenant (observed {_observed_details(ctx, tuple(us_fields))})"
        )
    return _sovereignty_claim(text, ctx, tuple(us_fields))


def _china_sovereignty_claim(
    ctx: SovereigntyContext,
    cloud_instance: str,
    msgraph_host: str,
) -> str | None:
    """Classify Azure China 21Vianet tenant indicators."""
    china_fields: list[str] = []
    if host_has_suffix(cloud_instance, "partner.microsoftonline.cn"):
        china_fields.append("cloud_instance_name")
    if host_has_suffix(msgraph_host, "microsoftgraph.chinacloudapi.cn"):
        china_fields.append("msgraph_host")
    if not china_fields:
        return None
    fields = tuple(china_fields)
    text = f"Likely Azure China 21Vianet tenant (observed {_observed_details(ctx, fields)})"
    return _sovereignty_claim(text, ctx, fields)


def sovereignty_insights(ctx: SovereigntyContext) -> list[str]:
    """Surface hedged Microsoft tenant sovereignty observations."""
    cloud_instance = (ctx.cloud_instance or "").lower()
    sub_scope = (ctx.tenant_region_sub_scope or "").strip()
    msgraph_host = (ctx.msgraph_host or "").lower()
    if not cloud_instance and not sub_scope and not msgraph_host:
        return []

    us_claim = _us_gov_sovereignty_claim(ctx, cloud_instance, sub_scope, msgraph_host)
    if us_claim is not None:
        return [us_claim]

    china_claim = _china_sovereignty_claim(ctx, cloud_instance, msgraph_host)
    if china_claim is not None:
        return [china_claim]

    for suffix, label in (
        ("b2clogin.com", "Azure AD B2C tenant"),
        ("ciamlogin.com", "Likely Microsoft Entra External ID tenant"),
    ):
        if host_has_suffix(cloud_instance, suffix):
            fields = ("cloud_instance_name",)
            text = f"{label} (observed {_observed_details(ctx, fields)})"
            return [_sovereignty_claim(text, ctx, fields)]

    if cloud_instance and not host_has_suffix(cloud_instance, "microsoftonline.com"):
        fields = ("cloud_instance_name",)
        text = f"Non-commercial Microsoft cloud instance observed: {ctx.cloud_instance}"
        return [_sovereignty_claim(text, ctx, fields)]

    return []
