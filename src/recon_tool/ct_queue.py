"""Opt-in durable local batch fallback queue for resumable CertSpotter CT collection.

Designed for operator-admitted defensive inventory batches when crt.sh is
unavailable. Keeps normal single-domain lookups unchanged, never performs silent
daemon retries, never stores credentials or raw third-party response bodies, and
never promotes partial, truncated, or page-capped responses to complete.
"""

from __future__ import annotations

__lazy_modules__: frozenset[str] = frozenset(
    [
        "httpx",
        "recon_tool.ct_cache",
        "recon_tool.http",
        "recon_tool.infra_graph",
        "recon_tool.json_limits",
        "recon_tool.network_policy",
        "recon_tool.sources.cert_issuer",
        "recon_tool.validator",
    ]
)

import math
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, cast

import httpx

from recon_tool.ct_budget import (
    BudgetPolicy,
    BudgetSnapshot,
    CTRequestBudget,
    ct_fallback_state_dir,
    exclusive_file_lock,
    write_json_atomic,
)
from recon_tool.ct_cache import CT_CACHE_TTL, CTCacheEntry, CTCacheRecord, ct_cache_get, ct_cache_store
from recon_tool.http import http_client
from recon_tool.infra_graph import build_infrastructure_clusters
from recon_tool.json_limits import is_json_object, load_bounded_json_file
from recon_tool.models import CertSummary, InfrastructureClusterReport
from recon_tool.network_policy import current_policy
from recon_tool.sources.cert_issuer import certspotter_error_code, certspotter_link_has_no_more_results
from recon_tool.sources.cert_providers import MAX_SUBDOMAINS, build_cert_summary, filter_subdomains
from recon_tool.validator import is_safe_dns_name, strip_control_chars, validate_domain

__all__ = [
    "CertSpotterLivePageFetcher",
    "PageFetcher",
    "PageOutcome",
    "QueueConfig",
    "QueueItem",
    "QueueProgressEvent",
    "QueueRunOptions",
    "QueueRunSummary",
    "QueueStatus",
    "clear_queue",
    "enqueue_domains",
    "inspect_queue",
    "parse_certspotter_response",
    "resolve_queue_path",
    "run_queue",
]

QueueStatus = Literal["pending", "deferred", "partial", "complete", "unavailable"]
PageOutcomeKind = Literal["page", "rate_limited", "timeout", "transient_error", "terminal_error", "truncated"]

_QUEUE_VERSION = 1
_MAX_QUEUE_BYTES = 16 * 1024 * 1024
_MAX_RAW_NAMES = MAX_SUBDOMAINS * 10
_MAX_CERT_ENTRIES = MAX_SUBDOMAINS * 10
_MAX_SANS_PER_CERT = 2000
_SAFE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
_CERTSPOTTER_TIMEOUT_S = 8.0
_TRANSIENT_DEFER_S = 60.0


@dataclass(frozen=True)
class PageOutcome:
    """Result of a single resumable CertSpotter page transport attempt."""

    kind: PageOutcomeKind
    issuances: tuple[Mapping[str, Any], ...] = ()
    last_id: str | None = None
    complete: bool = False
    retry_after_s: float | None = None
    error: str | None = None


class PageFetcher(Protocol):
    """Single-page async fetcher abstraction (live provider or test fake)."""

    def fetch_page(self, domain: str, after_cursor: str | None) -> Awaitable[PageOutcome]: ...


@dataclass(frozen=True)
class QueueConfig:
    """Durable non-secret configuration for one local CT fallback queue."""

    provider: str = "certspotter"
    profile: str = "anonymous"
    freshness_ttl_s: int = CT_CACHE_TTL
    max_failures_per_domain: int = 3
    max_pages_per_domain: int = 20
    budget_policy: BudgetPolicy = field(default_factory=BudgetPolicy)

    def __post_init__(self) -> None:
        if _SAFE_NAME_RE.fullmatch(self.provider) is None:
            raise ValueError("Queue provider must be a safe identifier")
        if _SAFE_NAME_RE.fullmatch(self.profile) is None:
            raise ValueError("Queue profile must be a non-secret safe identifier")
        if isinstance(self.freshness_ttl_s, bool) or not 1 <= self.freshness_ttl_s <= CT_CACHE_TTL:
            msg = f"freshness_ttl_s must be between 1 and {CT_CACHE_TTL} seconds"
            raise ValueError(msg)
        if isinstance(self.max_failures_per_domain, bool) or not 1 <= self.max_failures_per_domain <= 20:
            raise ValueError("max_failures_per_domain must be between 1 and 20")
        if isinstance(self.max_pages_per_domain, bool) or not 1 <= self.max_pages_per_domain <= 200:
            raise ValueError("max_pages_per_domain must be between 1 and 200")


@dataclass(frozen=True)
class QueueItem:
    """Durable per-domain state inside an opt-in CT fallback queue."""

    domain: str
    status: QueueStatus = "pending"
    after_cursor: str | None = None
    pages_fetched: int = 0
    wire_attempts: int = 0
    consecutive_failures: int = 0
    not_before: float | None = None
    defer_reason: str | None = None
    last_error: str | None = None
    complete_empty: bool = False
    provenance: str | None = None
    subdomain_count: int = 0
    updated_at: str = ""
    pending_raw_names: tuple[str, ...] = ()
    pending_cert_entries: tuple[dict[str, str | int | list[str] | None], ...] = ()


@dataclass(frozen=True)
class QueueProgressEvent:
    """Structured progress update emitted after each queue transition."""

    domain: str
    status: QueueStatus
    provenance: str | None
    defer_reason: str | None
    wire_attempts: int
    pages_fetched: int
    subdomain_count: int
    complete_empty: bool


@dataclass(frozen=True)
class QueueRunSummary:
    """Summary returned by ``run_queue`` and ``inspect_queue``."""

    queue_path: str
    provider: str
    profile: str
    total: int
    complete: int
    complete_empty: int
    partial: int
    deferred: int
    pending: int
    unavailable: int
    wire_attempts_this_run: int
    settled_from_cache_this_run: int
    stopped_by_operator: bool
    next_eligible_at: float | None
    budget: BudgetSnapshot
    items: tuple[QueueItem, ...]


def _iso_utc(now: float) -> str:
    return datetime.fromtimestamp(now, tz=UTC).isoformat()


def resolve_queue_path(name_or_path: str | Path = "default", *, state_root: Path | None = None) -> Path:
    """Resolve a named queue under ``state_dir() / 'ct-fallback'`` or an explicit JSON path."""
    root = state_root if state_root is not None else ct_fallback_state_dir()
    if isinstance(name_or_path, Path) or "/" in str(name_or_path) or "\\" in str(name_or_path):
        candidate = Path(name_or_path)
        if candidate.is_dir():
            raise ValueError("Queue path must be a file, not a directory")
        return candidate
    name = str(name_or_path).strip()
    if _SAFE_NAME_RE.fullmatch(name) is None:
        raise ValueError("Queue name must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    return root / f"queue-{name}.json"


def _lock_path_for(queue_path: Path) -> Path:
    return queue_path.parent / f".{queue_path.name}.lock"


def _parse_retry_after_header(resp: httpx.Response) -> float | None:
    raw = resp.headers.get("retry-after")
    if not raw:
        return None
    try:
        seconds = float(raw.strip())
    except (TypeError, ValueError):
        return None
    if not math.isfinite(seconds) or seconds < 0.0:
        return None
    return seconds


def _extract_issuance_fields(
    issuance: Mapping[str, Any],
) -> tuple[list[str], dict[str, str | int | list[str] | None], str | None]:
    issuance_id = issuance.get("id")
    last_id = str(issuance_id) if isinstance(issuance_id, str | int) and not isinstance(issuance_id, bool) else None
    raw_names = issuance.get("dns_names", [])
    sans: list[str] = []
    if isinstance(raw_names, list):
        for raw_name in cast("list[object]", raw_names):
            if len(sans) >= _MAX_SANS_PER_CERT:
                break
            if isinstance(raw_name, str):
                stripped = raw_name.strip()
                if stripped and is_safe_dns_name(stripped):
                    sans.append(stripped)
    issuer_obj = issuance.get("issuer")
    issuer_name: str | None = None
    if isinstance(issuer_obj, Mapping):
        issuer_map = cast("Mapping[str, object]", issuer_obj)
        candidate = issuer_map.get("friendly_name") or issuer_map.get("name")
        if isinstance(candidate, str):
            issuer_name = candidate
    not_before = issuance.get("not_before")
    not_after = issuance.get("not_after")
    entry: dict[str, str | int | list[str] | None] = {
        "issuer_id": issuer_name,
        "issuer_name": issuer_name,
        "not_before": not_before if isinstance(not_before, str) else None,
        "not_after": not_after if isinstance(not_after, str) else None,
        "dns_names": sans,
    }
    return sans, entry, last_id


class CertSpotterLivePageFetcher:
    """Single-page CertSpotter fetcher using Recon's SSRF-safe HTTP client."""

    def __init__(self, *, timeout_s: float = _CERTSPOTTER_TIMEOUT_S) -> None:
        self._timeout_s = timeout_s

    async def fetch_page(self, domain: str, after_cursor: str | None) -> PageOutcome:
        params: dict[str, str | list[str]] = {
            "domain": domain,
            "include_subdomains": "true",
            "expand": ["dns_names", "issuer"],
        }
        if after_cursor is not None:
            params["after"] = after_cursor
        try:
            async with http_client(timeout=self._timeout_s, retry_transient=False) as client:
                resp = await client.get(_CERTSPOTTER_URL, params=params)
        except httpx.TimeoutException as exc:
            return PageOutcome(kind="timeout", error=f"CertSpotter timed out: {exc}")
        except httpx.HTTPError as exc:
            return PageOutcome(kind="transient_error", error=f"CertSpotter transport error: {exc}")
        return parse_certspotter_response(resp, domain)


def _parse_page_payload(payload: object, *, terminal_link: bool = False) -> PageOutcome:
    if not isinstance(payload, list):
        return PageOutcome(kind="truncated", error="CertSpotter payload was not a JSON array")
    raw_items = cast("list[object]", payload)
    if not raw_items:
        return PageOutcome(kind="page", issuances=(), last_id=None, complete=True)
    issuances: list[Mapping[str, Any]] = []
    last_id: str | None = None
    for entry in raw_items:
        if not isinstance(entry, Mapping):
            return PageOutcome(kind="truncated", error="CertSpotter page contained a non-object issuance")
        mapped = cast("Mapping[str, Any]", entry)
        issuances.append(mapped)
        raw_id = mapped.get("id")
        if isinstance(raw_id, str | int) and not isinstance(raw_id, bool):
            last_id = str(raw_id)
    if last_id is None:
        return PageOutcome(kind="truncated", error="CertSpotter non-empty page lacked an issuance cursor id")
    return PageOutcome(kind="page", issuances=tuple(issuances), last_id=last_id, complete=terminal_link)


def parse_certspotter_response(resp: httpx.Response, domain: str) -> PageOutcome:
    """Classify one CertSpotter HTTP response into a resumable page outcome."""
    if resp.status_code == 429:
        retry_after = _parse_retry_after_header(resp)
        return PageOutcome(kind="rate_limited", retry_after_s=retry_after, error="CertSpotter returned HTTP 429")
    if 500 <= resp.status_code < 600:
        retry_after = _parse_retry_after_header(resp)
        code = certspotter_error_code(resp)
        detail = f" ({code})" if code else ""
        return PageOutcome(
            kind="transient_error",
            retry_after_s=retry_after,
            error=f"CertSpotter returned HTTP {resp.status_code}{detail}",
        )
    if resp.status_code != 200:
        return PageOutcome(kind="terminal_error", error=f"CertSpotter returned HTTP {resp.status_code} for {domain}")
    try:
        payload: object = resp.json()
    except (ValueError, RecursionError) as exc:
        return PageOutcome(kind="truncated", error=f"CertSpotter returned invalid or truncated JSON: {exc}")
    terminal_link = certspotter_link_has_no_more_results(resp.headers.get("link"))
    return _parse_page_payload(payload, terminal_link=terminal_link)


def _item_to_dict(item: QueueItem) -> dict[str, object]:
    return {
        "domain": item.domain,
        "status": item.status,
        "after_cursor": item.after_cursor,
        "pages_fetched": item.pages_fetched,
        "wire_attempts": item.wire_attempts,
        "consecutive_failures": item.consecutive_failures,
        "not_before": item.not_before,
        "defer_reason": item.defer_reason,
        "last_error": item.last_error,
        "complete_empty": item.complete_empty,
        "provenance": item.provenance,
        "subdomain_count": item.subdomain_count,
        "updated_at": item.updated_at,
        "pending_raw_names": list(item.pending_raw_names),
        "pending_cert_entries": list(item.pending_cert_entries),
    }


def _opt_str(raw: Mapping[str, Any], key: str) -> str | None:
    val = raw.get(key)
    return val if isinstance(val, str) else None


def _opt_float(raw: Mapping[str, Any], key: str) -> float | None:
    val = raw.get(key)
    if isinstance(val, bool) or not isinstance(val, int | float):
        return None
    fval = float(val)
    return fval if math.isfinite(fval) else None


def _nonneg_int(raw: Mapping[str, Any], key: str) -> int:
    val = raw.get(key)
    return val if not isinstance(val, bool) and isinstance(val, int) and val >= 0 else 0


def _item_from_dict(raw: Mapping[str, Any]) -> QueueItem:
    domain = validate_domain(str(raw.get("domain", "")))
    status_raw = raw.get("status")
    valid_statuses: tuple[QueueStatus, ...] = ("pending", "deferred", "partial", "complete", "unavailable")
    status: QueueStatus = "pending"
    if status_raw in valid_statuses:
        status = status_raw
    names_raw = raw.get("pending_raw_names", [])
    names = (
        tuple(x for x in cast("list[object]", names_raw) if isinstance(x, str)) if isinstance(names_raw, list) else ()
    )
    entries_raw = raw.get("pending_cert_entries", [])
    entries: list[dict[str, str | int | list[str] | None]] = []
    if isinstance(entries_raw, list):
        for entry in cast("list[object]", entries_raw):
            if isinstance(entry, dict):
                entries.append(cast("dict[str, str | int | list[str] | None]", entry))
    return QueueItem(
        domain=domain,
        status=status,
        after_cursor=_opt_str(raw, "after_cursor"),
        pages_fetched=_nonneg_int(raw, "pages_fetched"),
        wire_attempts=_nonneg_int(raw, "wire_attempts"),
        consecutive_failures=_nonneg_int(raw, "consecutive_failures"),
        not_before=_opt_float(raw, "not_before"),
        defer_reason=_opt_str(raw, "defer_reason"),
        last_error=_opt_str(raw, "last_error"),
        complete_empty=raw.get("complete_empty") is True,
        provenance=_opt_str(raw, "provenance"),
        subdomain_count=_nonneg_int(raw, "subdomain_count"),
        updated_at=_opt_str(raw, "updated_at") or "",
        pending_raw_names=names,
        pending_cert_entries=tuple(entries),
    )


def _config_to_dict(config: QueueConfig) -> dict[str, object]:
    return {
        "provider": config.provider,
        "profile": config.profile,
        "freshness_ttl_s": config.freshness_ttl_s,
        "max_failures_per_domain": config.max_failures_per_domain,
        "max_pages_per_domain": config.max_pages_per_domain,
        "budget_policy": {
            "max_per_day": config.budget_policy.max_per_day,
            "max_per_hour": config.budget_policy.max_per_hour,
            "min_interval_s": config.budget_policy.min_interval_s,
            "allow_higher_than_anonymous": config.budget_policy.allow_higher_than_anonymous,
        },
    }


def _config_from_dict(raw: Mapping[str, Any]) -> QueueConfig:
    bp_raw = raw.get("budget_policy")
    bp_map: Mapping[str, Any] = cast("Mapping[str, Any]", bp_raw) if isinstance(bp_raw, Mapping) else {}
    default_bp = BudgetPolicy()
    min_interval = _opt_float(bp_map, "min_interval_s")
    policy = BudgetPolicy(
        max_per_day=_nonneg_int(bp_map, "max_per_day") or default_bp.max_per_day,
        max_per_hour=_nonneg_int(bp_map, "max_per_hour") or default_bp.max_per_hour,
        min_interval_s=default_bp.min_interval_s if min_interval is None else min_interval,
        allow_higher_than_anonymous=bp_map.get("allow_higher_than_anonymous") is True,
    )
    return QueueConfig(
        provider=_opt_str(raw, "provider") or "certspotter",
        profile=_opt_str(raw, "profile") or "anonymous",
        freshness_ttl_s=_nonneg_int(raw, "freshness_ttl_s") or CT_CACHE_TTL,
        max_failures_per_domain=_nonneg_int(raw, "max_failures_per_domain") or 3,
        max_pages_per_domain=_nonneg_int(raw, "max_pages_per_domain") or 20,
        budget_policy=policy,
    )


@dataclass
class _QueueDoc:
    config: QueueConfig
    resolution_policy_id: str
    items: list[QueueItem]


def _load_queue_unlocked(path: Path, default_config: QueueConfig | None = None) -> _QueueDoc:
    if not path.exists():
        return _QueueDoc(
            config=default_config or QueueConfig(),
            resolution_policy_id=current_policy().identity,
            items=[],
        )
    raw, _stat, _age = load_bounded_json_file(path, maximum_bytes=_MAX_QUEUE_BYTES)
    if not is_json_object(raw) or raw.get("version") != _QUEUE_VERSION:
        raise ValueError(f"Invalid or unsupported CT fallback queue file: {path}")
    cfg_raw = raw.get("config")
    config = _config_from_dict(cast("Mapping[str, Any]", cfg_raw)) if isinstance(cfg_raw, Mapping) else QueueConfig()
    policy_id = raw.get("resolution_policy_id")
    resolved_policy = policy_id if isinstance(policy_id, str) else current_policy().identity
    items_raw = raw.get("items", [])
    items: list[QueueItem] = []
    if isinstance(items_raw, list):
        for entry in cast("list[object]", items_raw):
            if isinstance(entry, Mapping):
                items.append(_item_from_dict(cast("Mapping[str, Any]", entry)))
    return _QueueDoc(config=config, resolution_policy_id=resolved_policy, items=items)


def _save_queue_unlocked(path: Path, doc: _QueueDoc) -> None:
    payload: dict[str, object] = {
        "version": _QUEUE_VERSION,
        "resolution_policy_id": doc.resolution_policy_id,
        "config": _config_to_dict(doc.config),
        "items": [_item_to_dict(item) for item in doc.items],
    }
    write_json_atomic(path, payload)


@dataclass(frozen=True)
class _SummaryStats:
    now: float
    wire_attempts_this_run: int = 0
    settled_from_cache_this_run: int = 0
    stopped_by_operator: bool = False


def _build_summary(
    path: Path,
    doc: _QueueDoc,
    budget: CTRequestBudget,
    stats: _SummaryStats,
) -> QueueRunSummary:
    counts: dict[QueueStatus, int] = {
        "complete": 0,
        "partial": 0,
        "deferred": 0,
        "pending": 0,
        "unavailable": 0,
    }
    complete_empty = 0
    next_times: list[float] = []
    for item in doc.items:
        counts[item.status] += 1
        if item.status == "complete" and item.complete_empty:
            complete_empty += 1
        if item.status == "deferred" and item.not_before is not None and item.not_before > stats.now:
            next_times.append(item.not_before)
    snap = budget.snapshot(stats.now)
    if snap.backoff_until is not None:
        next_times.append(snap.backoff_until)
    if snap.next_eligible_at is not None:
        next_times.append(snap.next_eligible_at)
    return QueueRunSummary(
        queue_path=str(path),
        provider=doc.config.provider,
        profile=doc.config.profile,
        total=len(doc.items),
        complete=counts["complete"],
        complete_empty=complete_empty,
        partial=counts["partial"],
        deferred=counts["deferred"],
        pending=counts["pending"],
        unavailable=counts["unavailable"],
        wire_attempts_this_run=stats.wire_attempts_this_run,
        settled_from_cache_this_run=stats.settled_from_cache_this_run,
        stopped_by_operator=stats.stopped_by_operator,
        next_eligible_at=min(next_times) if next_times else None,
        budget=snap,
        items=tuple(doc.items),
    )


def enqueue_domains(
    queue_path: Path,
    domains: Iterable[str],
    *,
    config: QueueConfig | None = None,
    state_root: Path | None = None,
    clock: Callable[[], float] | None = None,
) -> QueueRunSummary:
    """Admit operator-supplied domains into a durable CT fallback queue.

    Already-admitted or settled domains keep their existing status and progress.
    """
    now = (clock or time.time)()
    normalized: list[str] = []
    seen_input: set[str] = set()
    for index, raw in enumerate(domains, start=1):
        try:
            domain = validate_domain(raw)
        except ValueError as exc:
            detail = strip_control_chars(str(exc))
            raise ValueError(f"Entry {index}: {detail}. No domains were admitted.") from exc
        if domain not in seen_input:
            seen_input.add(domain)
            normalized.append(domain)
    with exclusive_file_lock(_lock_path_for(queue_path)):
        doc = _load_queue_unlocked(queue_path, default_config=config)
        if config is not None and not doc.items:
            doc.config = config
        existing = {item.domain for item in doc.items}
        iso_now = _iso_utc(now)
        for domain in normalized:
            if domain not in existing:
                doc.items.append(QueueItem(domain=domain, status="pending", updated_at=iso_now))
                existing.add(domain)
        _save_queue_unlocked(queue_path, doc)
    budget = CTRequestBudget(
        provider=doc.config.provider,
        profile=doc.config.profile,
        policy=doc.config.budget_policy,
        state_root=state_root or queue_path.parent,
        clock=clock,
    )
    return _build_summary(queue_path, doc, budget, _SummaryStats(now=now))


def inspect_queue(
    queue_path: Path,
    *,
    state_root: Path | None = None,
    clock: Callable[[], float] | None = None,
) -> QueueRunSummary:
    """Inspect a durable CT fallback queue without performing any network calls."""
    now = (clock or time.time)()
    with exclusive_file_lock(_lock_path_for(queue_path)):
        doc = _load_queue_unlocked(queue_path)
    budget = CTRequestBudget(
        provider=doc.config.provider,
        profile=doc.config.profile,
        policy=doc.config.budget_policy,
        state_root=state_root or queue_path.parent,
        clock=clock,
    )
    return _build_summary(queue_path, doc, budget, _SummaryStats(now=now))


def clear_queue(queue_path: Path) -> bool:
    """Delete one queue file and its lock file. Returns True if queue existed."""
    existed = False
    if queue_path.exists():
        queue_path.unlink()
        existed = True
    lock = _lock_path_for(queue_path)
    if lock.exists():
        lock.unlink()
    return existed


def _emit(cb: Callable[[QueueProgressEvent], None] | None, item: QueueItem) -> None:
    if cb is None:
        return
    cb(
        QueueProgressEvent(
            domain=item.domain,
            status=item.status,
            provenance=item.provenance,
            defer_reason=item.defer_reason,
            wire_attempts=item.wire_attempts,
            pages_fetched=item.pages_fetched,
            subdomain_count=item.subdomain_count,
            complete_empty=item.complete_empty,
        )
    )


def _accumulate_page(
    item: QueueItem,
    issuances: Sequence[Mapping[str, Any]],
) -> tuple[tuple[str, ...], tuple[dict[str, str | int | list[str] | None], ...], bool]:
    raw_names = list(item.pending_raw_names)
    cert_entries = list(item.pending_cert_entries)
    capped = False
    for issuance in issuances:
        if len(cert_entries) >= _MAX_CERT_ENTRIES:
            capped = True
            break
        sans, entry, _last_id = _extract_issuance_fields(issuance)
        remaining = max(_MAX_RAW_NAMES - len(raw_names), 0)
        retained = sans[:remaining]
        if len(retained) < len(sans):
            capped = True
        raw_names.extend(retained)
        entry["dns_names"] = retained
        cert_entries.append(entry)
    return tuple(raw_names), tuple(cert_entries), capped


def _finalize_item(
    item: QueueItem,
    *,
    provider: str,
    now: float,
    cache_store: Callable[[CTCacheRecord], None],
) -> QueueItem:
    subdomains = filter_subdomains(list(item.pending_raw_names), item.domain)
    now_dt = datetime.fromtimestamp(now, tz=UTC)
    entries_list = list(item.pending_cert_entries)
    cert_summary: CertSummary | None = build_cert_summary(entries_list, now_dt) if entries_list else None
    clusters: InfrastructureClusterReport | None = build_infrastructure_clusters(entries_list) if entries_list else None
    cache_store(
        CTCacheRecord(
            domain=item.domain,
            subdomains=subdomains,
            cert_summary=cert_summary,
            provider_used=provider,
            infrastructure_clusters=clusters,
            complete=True,
        )
    )
    is_empty = len(subdomains) == 0 and cert_summary is None
    return replace(
        item,
        status="complete",
        after_cursor=None,
        not_before=None,
        defer_reason=None,
        last_error=None,
        complete_empty=is_empty,
        provenance=f"{provider}_live",
        subdomain_count=len(subdomains),
        updated_at=_iso_utc(now),
        pending_raw_names=(),
        pending_cert_entries=(),
    )


def _persist_item(queue_path: Path, updated: QueueItem) -> QueueItem:
    with exclusive_file_lock(_lock_path_for(queue_path)):
        doc = _load_queue_unlocked(queue_path)
        for idx, current in enumerate(doc.items):
            if current.domain == updated.domain:
                doc.items[idx] = updated
                break
        _save_queue_unlocked(queue_path, doc)
    return updated


def _read_item(queue_path: Path, domain: str) -> QueueItem | None:
    with exclusive_file_lock(_lock_path_for(queue_path)):
        doc = _load_queue_unlocked(queue_path)
        for item in doc.items:
            if item.domain == domain:
                return item
    return None


def _try_settle_from_cache(
    item: QueueItem,
    *,
    config: QueueConfig,
    now: float,
    cache_get: Callable[[str, int], CTCacheEntry | None],
) -> QueueItem | None:
    if item.pages_fetched > 0 or item.after_cursor is not None:
        return None
    cached = cache_get(item.domain, config.freshness_ttl_s)
    if cached is None or cached.complete is not True:
        return None
    is_empty = len(cached.subdomains) == 0 and cached.cert_summary is None
    return replace(
        item,
        status="complete",
        after_cursor=None,
        not_before=None,
        defer_reason=None,
        last_error=None,
        complete_empty=is_empty,
        provenance="ct_cache_complete",
        subdomain_count=len(cached.subdomains),
        updated_at=_iso_utc(now),
        pending_raw_names=(),
        pending_cert_entries=(),
    )


def _apply_non_page_outcome(
    item: QueueItem,
    outcome: PageOutcome,
    *,
    config: QueueConfig,
    budget: CTRequestBudget,
    now: float,
) -> QueueItem:
    if outcome.kind == "rate_limited":
        deferred_until = budget.record_rate_limit(retry_after_s=outcome.retry_after_s, now=now)
        return replace(
            item,
            status="deferred",
            not_before=deferred_until,
            defer_reason="server_429",
            last_error=outcome.error or "HTTP 429",
            updated_at=_iso_utc(now),
        )
    backoff_until = budget.record_transport_failure(now=now)
    failures = item.consecutive_failures + 1
    if outcome.kind == "terminal_error" or failures >= config.max_failures_per_domain:
        return replace(
            item,
            status="unavailable",
            consecutive_failures=failures,
            not_before=None,
            defer_reason=None,
            last_error=outcome.error or outcome.kind,
            updated_at=_iso_utc(now),
        )
    if outcome.kind == "truncated" and item.pages_fetched > 0:
        return replace(
            item,
            status="partial",
            consecutive_failures=failures,
            not_before=max(now + _TRANSIENT_DEFER_S, backoff_until),
            defer_reason="truncated_page",
            last_error=outcome.error or "truncated",
            updated_at=_iso_utc(now),
        )
    retry_until = now + outcome.retry_after_s if outcome.retry_after_s is not None else 0.0
    return replace(
        item,
        status="deferred",
        consecutive_failures=failures,
        not_before=max(now + _TRANSIENT_DEFER_S, backoff_until, retry_until),
        defer_reason=outcome.kind,
        last_error=outcome.error or outcome.kind,
        updated_at=_iso_utc(now),
    )


def _apply_page_outcome(
    ctx: _RunContext,
    item: QueueItem,
    outcome: PageOutcome,
    now: float,
) -> tuple[QueueItem, bool]:
    ctx.budget.record_success(now=now)
    if outcome.complete and not outcome.issuances:
        return _finalize_item(item, provider=ctx.config.provider, now=now, cache_store=ctx.cache_store), True
    raw_names, cert_entries, capped = _accumulate_page(item, outcome.issuances)
    pages_fetched = item.pages_fetched + 1
    if outcome.complete and not capped:
        completed_item = replace(
            item,
            pages_fetched=pages_fetched,
            consecutive_failures=0,
            pending_raw_names=raw_names,
            pending_cert_entries=cert_entries,
        )
        return _finalize_item(completed_item, provider=ctx.config.provider, now=now, cache_store=ctx.cache_store), True
    subdomains = filter_subdomains(list(raw_names), item.domain)
    now_dt = datetime.fromtimestamp(now, tz=UTC)
    cert_summary = build_cert_summary(list(cert_entries), now_dt) if cert_entries else None
    clusters = build_infrastructure_clusters(list(cert_entries)) if cert_entries else None
    ctx.cache_store(
        CTCacheRecord(
            domain=item.domain,
            subdomains=subdomains,
            cert_summary=cert_summary,
            provider_used=ctx.config.provider,
            infrastructure_clusters=clusters,
            complete=False,
        )
    )
    hit_cap = capped or pages_fetched >= ctx.config.max_pages_per_domain
    updated = replace(
        item,
        status="partial",
        after_cursor=outcome.last_id,
        pages_fetched=pages_fetched,
        consecutive_failures=0,
        not_before=None,
        defer_reason="local_page_cap_reached" if hit_cap else None,
        last_error=None,
        provenance=f"{ctx.config.provider}_partial",
        subdomain_count=len(subdomains),
        updated_at=_iso_utc(now),
        pending_raw_names=raw_names,
        pending_cert_entries=cert_entries,
    )
    return updated, hit_cap


@dataclass(frozen=True)
class _RunContext:
    queue_path: Path
    config: QueueConfig
    budget: CTRequestBudget
    fetcher: PageFetcher
    stop_requested: Callable[[], bool] | None
    on_progress: Callable[[QueueProgressEvent], None] | None
    clock: Callable[[], float]
    cache_get: Callable[[str, int], CTCacheEntry | None]
    cache_store: Callable[[CTCacheRecord], None]


@dataclass(frozen=True)
class QueueRunOptions:
    """Optional runtime dependencies and bounds for ``run_queue``."""

    fetcher: PageFetcher | None = None
    budget: CTRequestBudget | None = None
    max_requests: int | None = None
    stop_requested: Callable[[], bool] | None = None
    on_progress: Callable[[QueueProgressEvent], None] | None = None
    state_root: Path | None = None
    clock: Callable[[], float] | None = None
    cache_get: Callable[[str, int], CTCacheEntry | None] | None = None
    cache_store: Callable[[CTCacheRecord], None] | None = None


async def _fetch_pages_for_item(
    ctx: _RunContext,
    item: QueueItem,
    *,
    remaining_requests: int | None,
) -> tuple[int, bool, bool]:
    """Run bounded page attempts for one active item. Returns (wire_used, stopped, budget_blocked)."""
    wire_used = 0
    while True:
        if (ctx.stop_requested is not None and ctx.stop_requested()) or (
            remaining_requests is not None and wire_used >= remaining_requests
        ):
            return wire_used, True, False
        now = ctx.clock()
        reservation = ctx.budget.try_reserve(now=now)
        if not reservation.granted:
            deferred = replace(
                item,
                status="deferred",
                not_before=reservation.deferred_until,
                defer_reason=reservation.reason,
                updated_at=_iso_utc(now),
            )
            _emit(ctx.on_progress, _persist_item(ctx.queue_path, deferred))
            return wire_used, False, True
        wire_used += 1
        item = replace(item, wire_attempts=item.wire_attempts + 1)
        outcome = await ctx.fetcher.fetch_page(item.domain, item.after_cursor)
        now = ctx.clock()
        if outcome.kind == "page":
            item, done = _apply_page_outcome(ctx, item, outcome, now)
            _emit(ctx.on_progress, _persist_item(ctx.queue_path, item))
            if done:
                return wire_used, False, False
            continue
        item = _apply_non_page_outcome(item, outcome, config=ctx.config, budget=ctx.budget, now=now)
        _emit(ctx.on_progress, _persist_item(ctx.queue_path, item))
        return wire_used, False, outcome.kind == "rate_limited"


async def _process_one_domain(
    ctx: _RunContext,
    domain: str,
    *,
    remaining_requests: int | None,
) -> tuple[int, int, bool, bool]:
    """Process one queue item. Returns (wire_used, cache_settled, stopped, budget_blocked)."""
    item = _read_item(ctx.queue_path, domain)
    now = ctx.clock()
    if (
        item is None
        or item.status in ("complete", "unavailable")
        or (item.status == "deferred" and item.not_before is not None and now < item.not_before)
    ):
        return 0, 0, False, False

    settled = _try_settle_from_cache(item, config=ctx.config, now=now, cache_get=ctx.cache_get)
    if settled is not None:
        _emit(ctx.on_progress, _persist_item(ctx.queue_path, settled))
        return 0, 1, False, False

    wire_used, stopped, blocked = await _fetch_pages_for_item(ctx, item, remaining_requests=remaining_requests)
    return wire_used, 0, stopped, blocked


async def run_queue(
    queue_path: Path,
    *,
    options: QueueRunOptions | None = None,
) -> QueueRunSummary:
    """Explicitly run or resume a durable local CT fallback queue."""
    opts = options or QueueRunOptions()
    if opts.max_requests is not None and (isinstance(opts.max_requests, bool) or opts.max_requests < 1):
        raise ValueError("max_requests must be a positive integer")
    now_fn = opts.clock or time.time
    with exclusive_file_lock(_lock_path_for(queue_path)):
        doc = _load_queue_unlocked(queue_path)
    active_budget = opts.budget or CTRequestBudget(
        provider=doc.config.provider,
        profile=doc.config.profile,
        policy=doc.config.budget_policy,
        state_root=opts.state_root or queue_path.parent,
        clock=now_fn,
    )
    ctx = _RunContext(
        queue_path=queue_path,
        config=doc.config,
        budget=active_budget,
        fetcher=opts.fetcher or CertSpotterLivePageFetcher(),
        stop_requested=opts.stop_requested,
        on_progress=opts.on_progress,
        clock=now_fn,
        cache_get=opts.cache_get or ct_cache_get,
        cache_store=opts.cache_store or ct_cache_store,
    )

    wire_total = cache_total = 0
    stopped = budget_blocked = False

    for domain in [item.domain for item in doc.items]:
        if ctx.stop_requested is not None and ctx.stop_requested():
            stopped = True
            break
        if budget_blocked:
            # Even when wire budget is exhausted, fresh verified complete cache
            # entries can still settle without sending any wire traffic.
            current = _read_item(queue_path, domain)
            if current is not None and current.status not in ("complete", "unavailable"):
                settled = _try_settle_from_cache(current, config=doc.config, now=now_fn(), cache_get=ctx.cache_get)
                if settled is not None:
                    _emit(ctx.on_progress, _persist_item(queue_path, settled))
                    cache_total += 1
            continue
        remaining = None if opts.max_requests is None else max(opts.max_requests - wire_total, 0)
        if remaining == 0:
            stopped = True
            break
        w_used, c_used, did_stop, did_block = await _process_one_domain(ctx, domain, remaining_requests=remaining)
        wire_total += w_used
        cache_total += c_used
        if did_stop:
            stopped = True
            break
        if did_block:
            budget_blocked = True

    with exclusive_file_lock(_lock_path_for(queue_path)):
        final_doc = _load_queue_unlocked(queue_path)
    stats = _SummaryStats(
        now=now_fn(),
        wire_attempts_this_run=wire_total,
        settled_from_cache_this_run=cache_total,
        stopped_by_operator=stopped,
    )
    return _build_summary(queue_path, final_doc, active_budget, stats)
