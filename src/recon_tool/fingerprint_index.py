"""Indexed dispatch for TXT fingerprint pattern collections.

Almost all built-in TXT fingerprint rules are anchored ASCII literal prefixes
(``^vendor-verification=``). Running hundreds of separate regex searches per
TXT record pays dispatch overhead on every non-matching rule.

This module pre-partitions an immutable pattern tuple into:

- 1-char and 2-char bucketed anchored ASCII literal prefixes,
- plain ASCII literal substrings, and
- precompiled general regular expressions.

For ASCII inputs (ordinary DNS TXT records), matching inspects only the
relevant prefix bucket plus the tiny substring and regex tails, then restores
exact catalog order. Non-ASCII inputs fall back directly to ``re.IGNORECASE``
matching so Unicode case-folding edge cases remain identical to the reference
regex semantics.
"""

from __future__ import annotations

import re
import threading
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Generic, Protocol, TypeVar, cast

from recon_tool.regex_safety import compile_regex

__all__ = [
    "TxtPatternIndex",
    "clear_txt_pattern_index_cache",
    "get_txt_pattern_index",
    "match_txt_reference",
]

# Regex metacharacters. Patterns containing none of these (outside a single
# leading '^') have exact literal semantics on ASCII subjects under IGNORECASE.
_REGEX_META = frozenset(r"\.^$*+?{}[]|()")

# Mirror regex_safety._MAX_PATTERN_LENGTH so oversized patterns are ignored
# identically to compile_regex().
_MAX_PATTERN_LENGTH = 500

# Tiny bounded cache of immutable pattern tuples -> compiled indexes.
# Holding a strong reference to the tuple guarantees its object id cannot be
# recycled while cached, making pointer-identity lookup sound and O(1).
_MAX_INDEX_CACHE_ENTRIES = 8


class _HasPattern(Protocol):
    @property
    def pattern(self) -> str: ...


T_co = TypeVar("T_co", bound=_HasPattern, covariant=True)
T = TypeVar("T", bound=_HasPattern)


def _is_plain_ascii_literal(text: str) -> bool:
    """Return True when *text* is nonempty ASCII with zero regex metacharacters."""
    return bool(text) and text.isascii() and not any(ch in _REGEX_META for ch in text)


def match_txt_reference(txt_value: str, patterns: tuple[T, ...] | list[T]) -> tuple[T, ...]:
    """Reference regex matcher preserving exact catalog order."""
    matches: list[T] = []
    for det in patterns:
        compiled = compile_regex(det.pattern, re.IGNORECASE)
        if compiled is not None and compiled.search(txt_value):
            matches.append(det)
    return tuple(matches)


@dataclass(frozen=True, slots=True)
class TxtPatternIndex(Generic[T_co]):
    """Immutable indexed representation of a TXT pattern tuple."""

    patterns: tuple[T_co, ...]
    prefix1: Mapping[str, tuple[tuple[int, str, T_co], ...]]
    prefix2: Mapping[str, tuple[tuple[int, str, T_co], ...]]
    substrings: tuple[tuple[int, str, T_co], ...]
    regexes: tuple[tuple[int, re.Pattern[str], T_co], ...]

    @classmethod
    def from_patterns(cls, patterns: tuple[T, ...]) -> TxtPatternIndex[T]:
        """Partition *patterns* once into prefix buckets, substrings, and regexes."""
        p1: dict[str, list[tuple[int, str, T]]] = {}
        p2: dict[str, list[tuple[int, str, T]]] = {}
        substrings: list[tuple[int, str, T]] = []
        regexes: list[tuple[int, re.Pattern[str], T]] = []

        for idx, det in enumerate(patterns):
            raw = det.pattern
            if not raw or len(raw) > _MAX_PATTERN_LENGTH:
                continue
            if raw.startswith("^") and _is_plain_ascii_literal(raw[1:]):
                lit = raw[1:].lower()
                if len(lit) >= 2:
                    p2.setdefault(lit[:2], []).append((idx, lit, det))
                else:
                    p1.setdefault(lit, []).append((idx, lit, det))
                continue
            if _is_plain_ascii_literal(raw):
                substrings.append((idx, raw.lower(), det))
                continue
            compiled = compile_regex(raw, re.IGNORECASE)
            if compiled is not None:
                regexes.append((idx, compiled, det))

        return TxtPatternIndex(
            patterns=patterns,
            prefix1={k: tuple(v) for k, v in p1.items()},
            prefix2={k: tuple(v) for k, v in p2.items()},
            substrings=tuple(substrings),
            regexes=tuple(regexes),
        )

    def _match_prefixes(self, txt_lower: str, hits: list[tuple[int, T_co]]) -> None:
        if not txt_lower:
            return
        for bucket in (
            self.prefix1.get(txt_lower[0]),
            self.prefix2.get(txt_lower[:2]) if len(txt_lower) >= 2 else None,
        ):
            if bucket is None:
                continue
            for idx, lit, det in bucket:
                if txt_lower.startswith(lit):
                    hits.append((idx, det))

    def match_all(self, txt_value: str) -> tuple[T_co, ...]:
        """Match *txt_value* against all indexed patterns in exact catalog order."""
        if not txt_value.isascii():
            return match_txt_reference(txt_value, self.patterns)

        txt_lower = txt_value.lower()
        hits: list[tuple[int, T_co]] = []
        self._match_prefixes(txt_lower, hits)
        hits.extend((idx, det) for idx, lit, det in self.substrings if lit in txt_lower)
        hits.extend((idx, det) for idx, compiled, det in self.regexes if compiled.search(txt_value))

        if len(hits) <= 1:
            return (hits[0][1],) if hits else ()
        hits.sort(key=lambda item: item[0])
        return tuple(det for _, det in hits)


_cache_lock = threading.RLock()
_index_cache: OrderedDict[int, tuple[tuple[_HasPattern, ...], TxtPatternIndex[_HasPattern]]] = OrderedDict()


def get_txt_pattern_index(patterns: tuple[T, ...]) -> TxtPatternIndex[T]:
    """Return the cached :class:`TxtPatternIndex` for an immutable pattern tuple."""
    key = id(patterns)
    with _cache_lock:
        cached = _index_cache.get(key)
        if cached is not None and cached[0] is patterns:
            _index_cache.move_to_end(key)
            return cast(TxtPatternIndex[T], cached[1])

    built = TxtPatternIndex.from_patterns(patterns)
    with _cache_lock:
        cached = _index_cache.get(key)
        if cached is not None and cached[0] is patterns:
            _index_cache.move_to_end(key)
            return cast(TxtPatternIndex[T], cached[1])
        _index_cache[key] = (patterns, built)
        if len(_index_cache) > _MAX_INDEX_CACHE_ENTRIES:
            _index_cache.popitem(last=False)
    return built


def clear_txt_pattern_index_cache() -> None:
    """Clear all cached TXT pattern indexes after catalog invalidation."""
    with _cache_lock:
        _index_cache.clear()
