"""Thread-safe immutable derived lookup tables for the loaded fingerprint catalog.

Hot formatter, serialization, and batch-ecosystem paths previously rebuilt
per-catalog dictionaries and scanned all 1,147 detection descriptions on every
single domain. This module materializes those read-only projections once per
``tuple[Fingerprint, ...]`` object returned by ``load_fingerprints()``.

Caching keys strictly on exact tuple identity (``is``) when the caller passes
a ``tuple``. Any catalog reload, ephemeral fingerprint mutation, or test
monkeypatch returning a new tuple (or a mutable list) immediately misses the
cache and computes fresh views with zero stale state.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from recon_tool.fingerprints import Fingerprint

__all__ = [
    "CatalogViews",
    "clear_catalog_views_cache",
    "first_sentence",
    "get_catalog_views",
]

_EMPTY_STR_MAP: Mapping[str, str] = MappingProxyType({})


def first_sentence(text: str) -> str:
    """Return the first sentence of a catalog description, or empty."""
    cleaned = " ".join(text.split())
    if not cleaned:
        return ""
    for index, char in enumerate(cleaned):
        if char == "." and (index + 1 == len(cleaned) or cleaned[index + 1] == " "):
            return cleaned[: index + 1]
    return cleaned


@dataclass(frozen=True)
class CatalogViews:
    """Immutable lookup projections derived from one fingerprint tuple."""

    slug_to_name: Mapping[str, str]
    name_to_slug: Mapping[str, str]
    display_name_to_slug: Mapping[str, str]
    slug_to_provider_group: Mapping[str, str]
    slug_to_parent_vendor: Mapping[str, str]
    slug_to_relationship_metadata: Mapping[str, Mapping[str, str | None]]
    summaries_by_slug: Mapping[str, tuple[tuple[str, str], ...]]
    summary_by_slug_and_type: Mapping[str, Mapping[str, str]]


def _build_views(fingerprints: Sequence[Fingerprint]) -> CatalogViews:
    slug_to_name: dict[str, str] = {}
    name_to_slug: dict[str, str] = {}
    slug_to_provider_group: dict[str, str] = {}
    slug_to_parent_vendor: dict[str, str] = {}
    relationship_metadata: dict[str, Mapping[str, str | None]] = {}
    raw_summaries: dict[str, list[tuple[str, str]]] = {}
    seen_summary_types: dict[str, set[str]] = {}

    for fp in fingerprints:
        slug_to_name[fp.slug] = fp.name
        name_to_slug[fp.name] = fp.slug
        if fp.provider_group is not None:
            slug_to_provider_group[fp.slug] = fp.provider_group
        if fp.parent_vendor is not None:
            slug_to_parent_vendor[fp.slug] = fp.parent_vendor
        if fp.product_family is not None or fp.parent_vendor is not None or fp.bimi_org is not None:
            relationship_metadata[fp.slug] = MappingProxyType(
                {
                    "product_family": fp.product_family,
                    "parent_vendor": fp.parent_vendor,
                    "bimi_org": fp.bimi_org,
                }
            )
        rows = raw_summaries.setdefault(fp.slug, [])
        seen = seen_summary_types.setdefault(fp.slug, set())
        for detection in fp.detections:
            if detection.type in seen:
                continue
            sentence = first_sentence(detection.description)
            if not sentence:
                continue
            rows.append((detection.type, sentence))
            seen.add(detection.type)

    from recon_tool.formatter.classify_tables import SLUG_DISPLAY_OVERRIDES

    display_name_to_slug = dict(name_to_slug)
    for slug, override_name in SLUG_DISPLAY_OVERRIDES.items():
        display_name_to_slug.setdefault(override_name, slug)

    summaries_by_slug: dict[str, tuple[tuple[str, str], ...]] = {}
    summary_by_slug_and_type: dict[str, Mapping[str, str]] = {}
    for slug, rows in raw_summaries.items():
        frozen_rows = tuple(rows)
        summaries_by_slug[slug] = frozen_rows
        summary_by_slug_and_type[slug] = MappingProxyType(dict(frozen_rows)) if frozen_rows else _EMPTY_STR_MAP

    return CatalogViews(
        slug_to_name=MappingProxyType(slug_to_name),
        name_to_slug=MappingProxyType(name_to_slug),
        display_name_to_slug=MappingProxyType(display_name_to_slug),
        slug_to_provider_group=MappingProxyType(slug_to_provider_group),
        slug_to_parent_vendor=MappingProxyType(slug_to_parent_vendor),
        slug_to_relationship_metadata=MappingProxyType(relationship_metadata),
        summaries_by_slug=MappingProxyType(summaries_by_slug),
        summary_by_slug_and_type=MappingProxyType(summary_by_slug_and_type),
    )


class _ViewsCacheState:
    __slots__ = ("entry",)

    def __init__(self) -> None:
        self.entry: tuple[tuple[Fingerprint, ...], CatalogViews] | None = None


_CACHE_LOCK = threading.RLock()
_cache_state = _ViewsCacheState()


def get_catalog_views(fingerprints: Sequence[Fingerprint]) -> CatalogViews:
    """Return immutable catalog projections cached by exact tuple identity."""
    if not isinstance(fingerprints, tuple):
        return _build_views(fingerprints)
    cached = _cache_state.entry
    if cached is not None and cached[0] is fingerprints:
        return cached[1]
    with _CACHE_LOCK:
        cached = _cache_state.entry
        if cached is not None and cached[0] is fingerprints:
            return cached[1]
        views = _build_views(fingerprints)
        _cache_state.entry = (fingerprints, views)
        return views


def clear_catalog_views_cache() -> None:
    """Drop the cached CatalogViews entry (for tests and explicit resets)."""
    with _CACHE_LOCK:
        _cache_state.entry = None
