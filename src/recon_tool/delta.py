# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportUnknownArgumentType=none, reportUnknownVariableType=none
"""Delta engine — compares two domain intelligence snapshots.

Computes structured diffs between a previous JSON export and a live
TenantInfo, surfacing what changed over time. Uses set operations for
ordering-independent comparison of services, slugs, and signals.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from recon_tool.collection_view import (
    _IDENTITY_SOURCE_MARKERS,  # pyright: ignore[reportPrivateUsage]
    claim_contract_insights,
    collection_observable_info,
)
from recon_tool.email_security import compute_email_security_score
from recon_tool.json_limits import exceeds_json_nesting_limit
from recon_tool.models import DeltaComparisonIncomplete, DeltaReport, TenantInfo
from recon_tool.source_status import ObservationChannel, SourceStatus
from recon_tool.validator import strip_control_chars

logger = logging.getLogger("recon")

_MAX_PREVIOUS_EXPORT_BYTES = 5 * 1024 * 1024
_EMAIL_SCORE_CHANNELS: tuple[ObservationChannel, ...] = ("dmarc", "dkim", "apex_txt", "mta_sts", "bimi")
_CT_DEGRADATION_MARKERS = frozenset({"crt.sh", "certspotter"})

__all__ = [
    "compute_delta",
    "load_previous",
    "validate_snapshot_domain",
]


@dataclass(frozen=True, slots=True)
class _CollectionDeltas:
    """Set-valued deltas that share endpoint observability rules."""

    added_services: tuple[str, ...]
    removed_services: tuple[str, ...]
    added_slugs: tuple[str, ...]
    removed_slugs: tuple[str, ...]
    added_signals: tuple[str, ...]
    removed_signals: tuple[str, ...]


def load_previous(path: Path) -> dict[str, Any]:
    """Load and validate a previous JSON export file.

    Raises:
        FileNotFoundError: If the file does not exist.
        ValueError: If the file contains invalid JSON.
    """
    if not path.exists():
        raise FileNotFoundError(f"Previous export not found: {path}")
    with path.open("rb") as handle:
        raw = handle.read(_MAX_PREVIOUS_EXPORT_BYTES + 1)
    if len(raw) > _MAX_PREVIOUS_EXPORT_BYTES:
        raise ValueError(
            f"Previous export exceeds maximum size of {_MAX_PREVIOUS_EXPORT_BYTES // (1024 * 1024)} MiB: {path}"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 in {path} at byte {exc.start}") from exc
    if exceeds_json_nesting_limit(text):
        raise ValueError(f"Invalid JSON in {path}: document is too deeply nested")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
    except RecursionError as exc:
        raise ValueError(f"Invalid JSON in {path}: document is too deeply nested") from exc
    except ValueError as exc:
        raise ValueError(f"Invalid JSON in {path}: value exceeds supported limits") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}, got {type(data).__name__}")
    _validate_previous_snapshot(data)
    return data


_MAX_SNAPSHOT_LIST_ITEMS = 1000
_MAX_SNAPSHOT_STRING_LEN = 512
_MAX_SNAPSHOT_LIST_AGGREGATE_CHARS = 65536


def _string_list_field(previous_json: dict[str, Any], field: str) -> list[str]:
    value = previous_json.get(field, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"Previous snapshot field '{field}' must be a list of strings")
    if len(value) > _MAX_SNAPSHOT_LIST_ITEMS:
        raise ValueError(f"Previous snapshot field '{field}' exceeds {_MAX_SNAPSHOT_LIST_ITEMS} items")
    total_chars = 0
    cleaned: list[str] = []
    for item in value:
        if len(item) > _MAX_SNAPSHOT_STRING_LEN:
            raise ValueError(f"Previous snapshot string in '{field}' exceeds {_MAX_SNAPSHOT_STRING_LEN} characters")
        total_chars += len(item)
        if total_chars > _MAX_SNAPSHOT_LIST_AGGREGATE_CHARS:
            raise ValueError(
                f"Previous snapshot field '{field}' exceeds aggregate "
                f"character limit of {_MAX_SNAPSHOT_LIST_AGGREGATE_CHARS}"
            )
        cleaned.append(strip_control_chars(item, _MAX_SNAPSHOT_STRING_LEN))
    return cleaned


def _optional_str_field(previous_json: dict[str, Any], field: str) -> str | None:
    value = previous_json.get(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Previous snapshot field '{field}' must be a string or null")
    if len(value) > _MAX_SNAPSHOT_STRING_LEN:
        raise ValueError(f"Previous snapshot field '{field}' exceeds {_MAX_SNAPSHOT_STRING_LEN} characters")
    return strip_control_chars(value, _MAX_SNAPSHOT_STRING_LEN)


def _optional_int_field(
    previous_json: dict[str, Any],
    field: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    value = previous_json.get(field)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Previous snapshot field '{field}' must be an integer or null")
    if minimum is not None and value < minimum:
        raise ValueError(f"Previous snapshot field '{field}' must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"Previous snapshot field '{field}' must be at most {maximum}")
    return value


def _optional_enum_field(previous_json: dict[str, Any], field: str, allowed: frozenset[str]) -> str | None:
    value = _optional_str_field(previous_json, field)
    if value is not None and value not in allowed:
        choices = ", ".join(sorted(allowed))
        raise ValueError(f"Previous snapshot field '{field}' must be one of {choices}, or null")
    return value


def _validate_previous_snapshot(previous_json: dict[str, Any]) -> None:
    for field in ("services", "slugs", "insights", "degraded_sources"):
        if field in previous_json:
            previous_json[field] = _string_list_field(previous_json, field)
    for field in ("queried_domain", "ct_provider_used"):
        if field in previous_json:
            previous_json[field] = _optional_str_field(previous_json, field)
    _optional_int_field(previous_json, "domain_count", minimum=0)
    _optional_int_field(previous_json, "email_security_score", minimum=0, maximum=5)
    _optional_enum_field(previous_json, "auth_type", frozenset({"Federated", "Managed"}))
    _optional_enum_field(previous_json, "dmarc_policy", frozenset({"none", "quarantine", "reject"}))
    _optional_enum_field(previous_json, "confidence", frozenset({"high", "low", "medium"}))


def validate_snapshot_domain(previous_json: dict[str, Any], current_domain: str) -> None:
    """Reject a snapshot that explicitly names a different queried domain."""
    previous_domain = _optional_str_field(previous_json, "queried_domain")
    if previous_domain is not None and previous_domain != current_domain:
        raise ValueError(
            f"Previous snapshot domain {previous_domain!r} does not match current domain {current_domain!r}"
        )


def _extract_signal_labels(insights: list[str] | tuple[str, ...]) -> set[str]:
    """Extract claim-safe public signal labels from rendered insights.

    A signal insight renders as ``"{signal name}: {matched products}"`` or, when
    the signal fires with no matched slugs, as the bare ``"{signal name}"``. The
    matched-products list is humanized (``"Google Workspace"``, with spaces and
    qualifiers), so it cannot be distinguished from prose by RHS syntax. The
    only safe discriminator is an exact name in the declarative signal catalog.
    Unknown historical prose is ignored instead of being promoted into a signal.
    """
    from recon_tool.signals import signal_observation_label, signal_rule_names_from_observation

    labels: set[str] = set()
    for insight in claim_contract_insights(insights):
        for rule_name in signal_rule_names_from_observation(insight):
            if (label := signal_observation_label(rule_name)) is not None:
                labels.add(label)
    return labels


def _previous_collection_view(
    previous_json: dict[str, Any],
    status: SourceStatus,
) -> tuple[dict[str, Any], bool, TenantInfo | None]:
    """Project a prior snapshot through the same collection contract as live data.

    Current cache exports contain enough provenance to mask stale values retained
    after a failed subchannel. Very old minimal exports may not. In that case the
    boolean is false so removals are withheld instead of treating retained raw
    values as confirmed prior observations.
    """
    visible = dict(previous_json)
    visible["insights"] = list(claim_contract_insights(_string_list_field(previous_json, "insights")))
    # Identity markers are source names, not ObservationChannels, so they leave
    # ``unavailable_channels`` empty. Gating on channels alone let a snapshot
    # whose identity source had failed keep its retained raw slugs, and the next
    # run then reported those as removals the prior run never actually observed.
    # ``collection_observable_result`` uses exactly this pair of conditions.
    if not status.unavailable_channels and status.degraded_sources.isdisjoint(_IDENTITY_SOURCE_MARKERS):
        from recon_tool.cache import tenant_info_from_dict

        try:
            return visible, True, tenant_info_from_dict(previous_json)
        except (TypeError, ValueError):
            return visible, True, None

    from recon_tool.cache import tenant_info_from_dict

    try:
        observable = collection_observable_info(tenant_info_from_dict(previous_json))
    except (TypeError, ValueError):
        return visible, False, None
    visible.update(
        services=list(observable.services),
        slugs=list(observable.slugs),
        insights=list(observable.insights),
    )
    return visible, True, observable


def _set_delta(
    previous: set[str],
    current: set[str],
    *,
    allow_additions: bool,
    allow_removals: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return sorted changes only when both endpoints support each direction."""
    added = tuple(sorted(current - previous)) if allow_additions else ()
    removed = tuple(sorted(previous - current)) if allow_removals else ()
    return added, removed


def _initial_suppressed_fields(
    previous_degraded_sources: tuple[str, ...],
    current_degraded_sources: tuple[str, ...],
    *,
    auth_comparison_available: bool,
    domain_count_comparison_available: bool,
    confidence_comparison_available: bool,
) -> set[str]:
    """Name comparisons whose required endpoint had no observation opportunity."""
    suppressed: set[str] = set()
    if previous_degraded_sources:
        suppressed.update({"added_services", "added_slugs", "added_signals"})
    if current_degraded_sources:
        suppressed.update({"removed_services", "removed_slugs", "removed_signals"})
    if not auth_comparison_available:
        suppressed.add("changed_auth_type")
    if not domain_count_comparison_available:
        suppressed.add("changed_domain_count")
    if not confidence_comparison_available:
        suppressed.add("changed_confidence")
    return suppressed


def _confidence_endpoint_available(
    degraded_sources: frozenset[str],
    ct_provider_used: str | None,
) -> bool:
    """Whether one endpoint's confidence is comparable across collection state.

    Non-CT degradation can change confidence directly. CT-only degradation is
    comparable only when the snapshot explicitly records that a live provider
    or cached CT result recovered the collection, matching the merger's
    confidence-downgrade rule.
    """
    if not degraded_sources:
        return True
    return degraded_sources <= _CT_DEGRADATION_MARKERS and bool(ct_provider_used)


def _unrecorded_comparisons(previous_json: dict[str, Any]) -> set[str]:
    """Name unsupported historical comparisons before projection fills defaults."""
    suppressed: set[str] = set()
    for key, label in (("services", "services"), ("slugs", "slugs"), ("insights", "signals")):
        if key not in previous_json:
            suppressed.update({f"added_{label}", f"removed_{label}"})
    for key in ("confidence", "domain_count"):
        if previous_json.get(key) is None:
            suppressed.add(f"changed_{key}")
    return suppressed


def _collection_deltas(
    previous_json: dict[str, Any],
    current: TenantInfo,
    *,
    recorded_fields: frozenset[str],
    allow_additions: bool,
    allow_removals: bool,
) -> _CollectionDeltas:
    """Compare observable collection fields under directional opportunity rules."""
    added_services_raw, removed_services_raw = _set_delta(
        set(_string_list_field(previous_json, "services")),
        set(current.services),
        allow_additions=allow_additions and "services" in recorded_fields,
        allow_removals=allow_removals and "services" in recorded_fields,
    )
    added_slugs, removed_slugs = _set_delta(
        set(_string_list_field(previous_json, "slugs")),
        set(current.slugs),
        allow_additions=allow_additions and "slugs" in recorded_fields,
        allow_removals=allow_removals and "slugs" in recorded_fields,
    )
    added_signals, removed_signals = _set_delta(
        _extract_signal_labels(_string_list_field(previous_json, "insights")),
        _extract_signal_labels(current.insights),
        allow_additions=allow_additions and "insights" in recorded_fields,
        allow_removals=allow_removals and "insights" in recorded_fields,
    )
    return _CollectionDeltas(
        added_services=added_services_raw,
        removed_services=removed_services_raw,
        added_slugs=added_slugs,
        removed_slugs=removed_slugs,
        added_signals=added_signals,
        removed_signals=removed_signals,
    )


def _recorded_scalar_change(
    previous_json: dict[str, Any],
    key: str,
    current_value: str | None,
    suppressed_fields: set[str],
    *,
    comparable: bool,
) -> tuple[str | None, str | None] | None:
    """Report a scalar transition only when the snapshot recorded the field.

    Gate on key presence, not value. A recorded null is a real observation, and
    comparing it is how a newly added control surfaces as a change, so a full
    export is unaffected. A snapshot that never carried the key recorded
    nothing, and reporting null-to-value as a transition invented a change its
    baseline cannot support, so that case is suppressed and named instead.
    """
    if key not in previous_json or not comparable:
        suppressed_fields.add(f"changed_{key}")
        return None
    previous_value = _optional_str_field(previous_json, key)
    if previous_value != current_value:
        return previous_value, current_value
    return None


def compute_delta(previous_json: dict[str, Any], current: TenantInfo) -> DeltaReport:
    """Compare a deserialized JSON export against a live TenantInfo.

    Uses set operations for services, slugs, and signals to correctly
    identify additions and removals regardless of ordering.
    Unrecorded fields in older exports are unavailable comparisons, distinct
    from explicitly recorded empty arrays or observed null scalar values.
    """
    _validate_previous_snapshot(previous_json)
    validate_snapshot_domain(previous_json, current.queried_domain)
    previous_source_status = SourceStatus.from_degraded_sources(_string_list_field(previous_json, "degraded_sources"))
    current_source_status = SourceStatus.from_degraded_sources(current.degraded_sources)
    previous_degraded_sources = tuple(sorted(previous_source_status.degraded_sources))
    current_degraded_sources = tuple(sorted(current_source_status.degraded_sources))
    degraded_sources = tuple(sorted(previous_source_status.degraded_sources | current_source_status.degraded_sources))
    combined_degradation = previous_source_status.degraded_sources | current_source_status.degraded_sources
    auth_comparison_available = combined_degradation.isdisjoint(
        {"identity:user_realm", "source:user_realm", "user_realm"}
    )
    domain_count_comparison_available = combined_degradation.isdisjoint(
        {"identity:autodiscover", "source:user_realm", "user_realm"}
    )
    confidence_comparison_available = _confidence_endpoint_available(
        previous_source_status.degraded_sources,
        _optional_str_field(previous_json, "ct_provider_used"),
    ) and _confidence_endpoint_available(
        current_source_status.degraded_sources,
        current.ct_provider_used,
    )
    suppressed_fields = _initial_suppressed_fields(
        previous_degraded_sources,
        current_degraded_sources,
        auth_comparison_available=auth_comparison_available,
        domain_count_comparison_available=domain_count_comparison_available,
        confidence_comparison_available=confidence_comparison_available,
    )
    recorded_fields = frozenset(previous_json)
    suppressed_fields.update(_unrecorded_comparisons(previous_json))
    observable_previous, previous_projection_complete, previous_info = _previous_collection_view(
        previous_json,
        previous_source_status,
    )
    if not previous_projection_complete:
        suppressed_fields.update({"removed_services", "removed_slugs", "removed_signals"})
    observable_current = collection_observable_info(current)
    collection_deltas = _collection_deltas(
        observable_previous,
        observable_current,
        recorded_fields=recorded_fields,
        allow_additions=not previous_degraded_sources,
        allow_removals=not current_degraded_sources and previous_projection_complete,
    )

    # Scalar field comparisons
    changed_auth_type = _recorded_scalar_change(
        previous_json,
        "auth_type",
        observable_current.auth_type,
        suppressed_fields,
        comparable=auth_comparison_available,
    )
    changed_dmarc_policy = _recorded_scalar_change(
        previous_json,
        "dmarc_policy",
        observable_current.dmarc_policy,
        suppressed_fields,
        comparable=not (
            previous_source_status.channel_unavailable("dmarc") or current_source_status.channel_unavailable("dmarc")
        ),
    )

    changed_confidence: tuple[str, str] | None = None
    prev_confidence = _optional_str_field(previous_json, "confidence")
    curr_confidence = observable_current.confidence.value
    if confidence_comparison_available and prev_confidence is not None and prev_confidence != curr_confidence:
        changed_confidence = (prev_confidence, curr_confidence)

    changed_domain_count: tuple[int, int] | None = None
    prev_domain_count = _optional_int_field(previous_json, "domain_count", minimum=0)
    curr_domain_count = observable_current.domain_count
    if domain_count_comparison_available and prev_domain_count is not None and prev_domain_count != curr_domain_count:
        changed_domain_count = (prev_domain_count, curr_domain_count)

    # Email security score comparison
    changed_email_security_score: tuple[int | None, int | None] | None = None
    prev_score = _optional_int_field(previous_json, "email_security_score", minimum=0, maximum=5)
    if (
        prev_score is None
        and previous_info is not None
        and ("evidence" in previous_json or "services" in previous_json)
    ):
        # The score is derived, not stored, so the cache export has no such key
        # and only the `--compare` export shape carries one. Reading the key
        # alone made this field permanently null for `recon delta`, which the
        # command's own help promises to report. Derive it from the same
        # projected snapshot the other comparisons use when prior records exist.
        prev_score = compute_email_security_score(previous_info)
    curr_score = compute_email_security_score(observable_current)
    if prev_score is None or any(
        previous_source_status.channel_unavailable(channel) or current_source_status.channel_unavailable(channel)
        for channel in _EMAIL_SCORE_CHANNELS
    ):
        suppressed_fields.add("changed_email_security_score")
    elif prev_score != curr_score:
        changed_email_security_score = (prev_score, curr_score)

    incomplete_comparison = None
    if suppressed_fields:
        incomplete_comparison = DeltaComparisonIncomplete(
            degraded_sources=degraded_sources,
            suppressed_fields=tuple(sorted(suppressed_fields)),
            previous_degraded_sources=previous_degraded_sources,
            current_degraded_sources=current_degraded_sources,
        )

    return DeltaReport(
        domain=current.queried_domain,
        added_services=collection_deltas.added_services,
        removed_services=collection_deltas.removed_services,
        added_slugs=collection_deltas.added_slugs,
        removed_slugs=collection_deltas.removed_slugs,
        added_signals=collection_deltas.added_signals,
        removed_signals=collection_deltas.removed_signals,
        changed_auth_type=changed_auth_type,
        changed_dmarc_policy=changed_dmarc_policy,
        changed_email_security_score=changed_email_security_score,
        changed_confidence=changed_confidence,
        changed_domain_count=changed_domain_count,
        incomplete_comparison=incomplete_comparison,
    )
