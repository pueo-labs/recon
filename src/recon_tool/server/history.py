"""Narrowly scoped read-only MCP tools for opt-in local run history.

Access boundary:
- Local stdio MCP mode ONLY. Strictly excluded from remote HTTP MCP mode both
  by tool removal in ``remote_server.py`` and by a runtime defense-in-depth
  guard here.
- Requires an explicit separate local agent-read scope via
  ``RECON_HISTORY_AGENT_SCOPE`` (comma-separated domains or ``*.apex`` suffix
  patterns). Enabling ``RECON_HISTORY_ENABLED`` for CLI recording does NOT
  authorize MCP reads.
- Read-only and offline: performs zero network calls, zero live collection,
  and exposes no arbitrary filesystem paths, SQL queries, import, export,
  deletion, or retention controls.
"""

from __future__ import annotations

import contextlib
import contextvars
import os
from collections.abc import Generator
from typing import Annotated, Any

from pydantic import Field
from typing_extensions import TypedDict

from recon_tool.history import (
    UNTRUSTED_DATA_NOTICE,
    HistoryCompareCategory,
    HistoryCompareOptions,
    HistoryConfig,
    HistoryFactKind,
    HistoryListQuery,
    HistoryRunSummary,
    HistorySourceRole,
    compare_runs,
    domain_in_scope,
    get_run,
    list_runs,
)
from recon_tool.mcp_client.sdk_compat import ToolError, tool_annotations
from recon_tool.server.app import mcp
from recon_tool.validator import strip_control_chars, validate_domain

__all__ = [
    "HISTORY_MCP_TOOL_NAMES",
    "compare_history_runs",
    "get_history_run",
    "is_remote_mcp_active",
    "list_history_runs",
    "remote_mcp_request_scope",
]

HISTORY_MCP_TOOL_NAMES = frozenset({"list_history_runs", "get_history_run", "compare_history_runs"})

_REMOTE_REQUEST_CTX: contextvars.ContextVar[bool] = contextvars.ContextVar("recon_remote_mcp_request", default=False)
_MAX_MCP_LIST_LIMIT = 100
_MAX_MCP_FACTS = 500


class HistoryRunSummaryPayload(TypedDict):
    """Structured summary item returned by ``list_history_runs`` and ``get_history_run``."""

    run_id: str
    content_digest: str
    queried_domain: str
    recorded_at: str
    started_at: str
    ended_at: str
    as_of: str
    origin: str
    vantage: str
    ct_enabled: bool
    direct_probes: bool
    recon_version: str
    normalizer_version: str
    catalog_digest: str
    model_digest: str
    provider: str | None
    confidence_tier: str | None
    degraded_sources: list[str]
    source_states: dict[str, str]
    has_capsule: bool
    error_type: str | None
    error_message: str | None


class HistoryFactReference(TypedDict):
    """One saved normalized fact reference with stable content-derived fact_id."""

    fact_id: str
    source_role: str
    kind: str
    key: str
    value: Any


class HistoryRunListResult(TypedDict):
    """Structured response returned by ``list_history_runs``."""

    record_type: str
    agent_read_scope: list[str]
    total_in_scope: int
    returned: int
    runs: list[HistoryRunSummaryPayload]
    network_calls: int
    untrusted_data_notice: str


class HistoryRunDetailResult(TypedDict):
    """Structured response returned by ``get_history_run``."""

    record_type: str
    summary: HistoryRunSummaryPayload
    receipt: dict[str, Any]
    fact_count: int
    facts_truncated: bool
    facts: list[HistoryFactReference]
    network_calls: int
    untrusted_data_notice: str


class HistoryCompareResult(TypedDict):
    """Structured response returned by ``compare_history_runs``."""

    record_type: str
    before_run_id: str
    after_run_id: str
    queried_domain: str
    category_filter: str | None
    change_support_summary: list[str]
    comparison: dict[str, Any]
    network_calls: int
    untrusted_data_notice: str


@contextlib.contextmanager
def remote_mcp_request_scope() -> Generator[None, None, None]:
    """Mark the current async task as handling a remote HTTP MCP request."""
    token = _REMOTE_REQUEST_CTX.set(True)
    try:
        yield
    finally:
        _REMOTE_REQUEST_CTX.reset(token)


def is_remote_mcp_active() -> bool:
    """Return True when remote HTTP MCP mode is active or configured in environment."""
    if _REMOTE_REQUEST_CTX.get():
        return True
    return bool(os.environ.get("RECON_REMOTE_AUTH_MODE") or os.environ.get("RECON_REMOTE_BEARER_TOKEN"))


def _require_local_agent_scope() -> HistoryConfig:
    if is_remote_mcp_active():
        raise ToolError("Local run history tools are disabled in remote MCP mode.")
    try:
        cfg = HistoryConfig.from_environ()
    except ValueError as exc:
        raise ToolError(f"Invalid local history configuration: {strip_control_chars(str(exc))}") from exc
    if not cfg.agent_scope:
        raise ToolError(
            "Local history agent reads are disabled. Set RECON_HISTORY_AGENT_SCOPE to an explicit local domain "
            "allowlist to authorize read-only MCP history queries."
        )
    return cfg


def _to_summary_payload(item: HistoryRunSummary) -> HistoryRunSummaryPayload:
    return {
        "run_id": item.run_id,
        "content_digest": item.content_digest,
        "queried_domain": item.queried_domain,
        "recorded_at": item.recorded_at,
        "started_at": item.started_at,
        "ended_at": item.ended_at,
        "as_of": item.as_of,
        "origin": item.origin,
        "vantage": item.vantage,
        "ct_enabled": item.ct_enabled,
        "direct_probes": item.direct_probes,
        "recon_version": item.recon_version,
        "normalizer_version": item.normalizer_version,
        "catalog_digest": item.catalog_digest,
        "model_digest": item.model_digest,
        "provider": item.provider,
        "confidence_tier": item.confidence,
        "degraded_sources": list(item.degraded_sources),
        "source_states": dict(item.source_states),
        "has_capsule": item.has_capsule,
        "error_type": item.error_type,
        "error_message": item.error_message,
    }


@mcp.tool(
    title="List local history runs",
    annotations=tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=False),
)
async def list_history_runs(
    domain: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: Annotated[int, Field(ge=1, le=_MAX_MCP_LIST_LIMIT, strict=True)] = 20,
) -> HistoryRunListResult:
    """List saved local run receipts chronologically for domains inside RECON_HISTORY_AGENT_SCOPE.

    Strictly read-only and offline (zero network calls). Requires an explicit
    local RECON_HISTORY_AGENT_SCOPE allowlist and is disabled in remote MCP mode.
    """
    cfg = _require_local_agent_scope()
    if isinstance(limit, bool) or limit < 1 or limit > _MAX_MCP_LIST_LIMIT:
        raise ToolError(f"limit must be an integer between 1 and {_MAX_MCP_LIST_LIMIT}")
    normalized_domain: str | None = None
    if domain is not None:
        try:
            normalized_domain = validate_domain(domain, apex=False)
        except ValueError as exc:
            raise ToolError(f"Invalid domain: {strip_control_chars(str(exc))}") from exc
        if not domain_in_scope(normalized_domain, cfg.agent_scope):
            raise ToolError(f"Domain {normalized_domain} is outside the configured RECON_HISTORY_AGENT_SCOPE.")
    try:
        items, total = list_runs(
            cfg.store_dir,
            query=HistoryListQuery(
                domain=normalized_domain,
                allowed_scope=cfg.agent_scope,
                since=since,
                until=until,
                limit=limit,
            ),
        )
    except ValueError as exc:
        raise ToolError(f"Invalid history query: {strip_control_chars(str(exc))}") from exc
    return {
        "record_type": "local_history_list",
        "agent_read_scope": list(cfg.agent_scope),
        "total_in_scope": total,
        "returned": len(items),
        "runs": [_to_summary_payload(item) for item in items],
        "network_calls": 0,
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
    }


_HISTORY_RUN_UNAVAILABLE_MSG = "Requested run not found or outside the configured RECON_HISTORY_AGENT_SCOPE."


@mcp.tool(
    title="Inspect saved history run",
    annotations=tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=False),
)
async def get_history_run(
    run_id: str,
    fact_kind: HistoryFactKind | None = None,
    source_role: HistorySourceRole | None = None,
) -> HistoryRunDetailResult:
    """Inspect one saved local run receipt and its indexed fact references.

    Strictly read-only and offline (zero network calls). Refuses runs outside
    RECON_HISTORY_AGENT_SCOPE without exposing their contents.

    Optional filters:
    - fact_kind: normalized_object, normalized_scalar, normalized_set_member, or retained_dns_record.
    - source_role: dns_records, google_identity, google_workspace, oidc_discovery, or user_realm.
    """
    cfg = _require_local_agent_scope()
    try:
        detail = get_run(cfg.store_dir, run_id, fact_kind=fact_kind, source_role=source_role)
    except KeyError as exc:
        raise ToolError(_HISTORY_RUN_UNAVAILABLE_MSG) from exc
    except ValueError as exc:
        raise ToolError(strip_control_chars(str(exc))) from exc
    if not domain_in_scope(detail.summary.queried_domain, cfg.agent_scope):
        raise ToolError(_HISTORY_RUN_UNAVAILABLE_MSG)
    sliced = detail.facts[:_MAX_MCP_FACTS]
    facts: list[HistoryFactReference] = [
        {
            "fact_id": str(f["fact_id"]),
            "source_role": str(f["source_role"]),
            "kind": str(f["kind"]),
            "key": str(f["key"]),
            "value": f["value"],
        }
        for f in sliced
    ]
    return {
        "record_type": "local_history_run",
        "summary": _to_summary_payload(detail.summary),
        "receipt": detail.receipt,
        "fact_count": detail.fact_count,
        "facts_truncated": detail.fact_count > _MAX_MCP_FACTS,
        "facts": facts,
        "network_calls": 0,
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
    }


@mcp.tool(
    title="Compare saved history runs",
    annotations=tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=False),
)
async def compare_history_runs(
    before_run_id: str,
    after_run_id: str,
    category: HistoryCompareCategory | None = None,
    before_as_of: str | None = None,
    after_as_of: str | None = None,
) -> HistoryCompareResult:
    """Compare two saved runs offline, preserving withheld-source and interpretation boundaries.

    Strictly read-only and offline (zero network calls). Both runs must belong
    to a domain authorized in RECON_HISTORY_AGENT_SCOPE. Pass category="email"
    to focus confirmed observation diffs on email controls while retaining full
    withheld-role, collection-regime, time-evaluation, and interpretation sections.
    """
    cfg = _require_local_agent_scope()
    try:
        before_detail = get_run(cfg.store_dir, before_run_id)
        after_detail = get_run(cfg.store_dir, after_run_id)
    except KeyError as exc:
        raise ToolError(_HISTORY_RUN_UNAVAILABLE_MSG) from exc
    except ValueError as exc:
        raise ToolError(strip_control_chars(str(exc))) from exc
    if not domain_in_scope(before_detail.summary.queried_domain, cfg.agent_scope) or not domain_in_scope(
        after_detail.summary.queried_domain, cfg.agent_scope
    ):
        raise ToolError(_HISTORY_RUN_UNAVAILABLE_MSG)
    try:
        comp = compare_runs(
            cfg.store_dir,
            before_run_id,
            after_run_id,
            options=HistoryCompareOptions(
                before_as_of=before_as_of,
                after_as_of=after_as_of,
                category=category,
            ),
        )
    except KeyError as exc:
        raise ToolError(_HISTORY_RUN_UNAVAILABLE_MSG) from exc
    except ValueError as exc:
        raise ToolError(strip_control_chars(str(exc))) from exc
    return {
        "record_type": "local_history_comparison",
        "before_run_id": comp.before_run_id,
        "after_run_id": comp.after_run_id,
        "queried_domain": comp.queried_domain,
        "category_filter": comp.category_filter,
        "change_support_summary": list(comp.change_support_summary),
        "comparison": comp.delta,
        "network_calls": 0,
        "untrusted_data_notice": comp.untrusted_data_notice,
    }
