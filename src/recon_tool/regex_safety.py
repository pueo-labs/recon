"""Validate configurable regular expressions before compilation."""

from __future__ import annotations

import logging
import re
from functools import lru_cache

logger = logging.getLogger("recon")

# Hard cap on pattern length. This is not sufficient by itself; structural
# checks below reject the backtracking shapes accepted by Python's regex engine.
_MAX_PATTERN_LENGTH = 500
# Numeric repeat counts encode work independently of source/subject length,
# particularly for zero-width assertions. The catalog uses bounds below 16.
_MAX_NUMERIC_REPEAT = 1024

# Keep compiled catalog expressions outside ``re``'s implementation-private
# cache. The shipped catalog plus the bounded ephemeral allowance fit within
# this ceiling, while custom catalogs cannot grow the long-lived MCP process
# without limit. Each retained key is also bounded by ``_MAX_PATTERN_LENGTH``.
_MAX_COMPILED_REGEX_CACHE_SIZE = 2048


@lru_cache(maxsize=_MAX_COMPILED_REGEX_CACHE_SIZE)
def _compile_regex_cached(pattern: str, flags: int) -> re.Pattern[str]:
    """Compile one bounded expression for immutable cross-call reuse."""
    return re.compile(pattern, flags)


def compile_regex(pattern: str, flags: int | re.RegexFlag = 0) -> re.Pattern[str] | None:
    """Return a cached compiled expression, or ``None`` for invalid input.

    Structural ReDoS admission remains the responsibility of
    :func:`validate_regex`. Matchers use this helper defensively because their
    public or test-facing pattern collections can still contain malformed
    objects. Oversized values are rejected before they can become cache keys.
    """
    if not pattern or len(pattern) > _MAX_PATTERN_LENGTH:
        return None
    try:
        return _compile_regex_cached(pattern, int(flags))
    except (OverflowError, ValueError, re.error):
        return None


def clear_compiled_regex_cache() -> None:
    """Drop every compiled expression after a catalog generation changes."""
    _compile_regex_cached.cache_clear()


_REDOS_RE = re.compile(
    r"\([^)]*[+*][^)]*\)[+*{]"  # (group-with-quantifier) then +, *, or {n}
    r"|"
    r"(?:[+*]\??\.\*[+*])"  # quantifier + .* + quantifier
    r"|"
    r"(?:\.[+*]\??\.[+*]\??\.[+*])"  # three adjacent quantified atoms
)

_LITERAL_BRANCH_RE = re.compile(r"(?:[a-zA-Z0-9_/-]|\\[.\^$*+?{}\[\]\\()|/-])+")
_INLINE_FLAGS_RE = re.compile(r"\(\?([aiLmsux]*)(?:-([imsx]+))?([:)])")


def _character_class_end(pattern: str, opening: int) -> int:
    """Find the end of a class, retaining escaped and initial literal brackets."""
    index, length = opening + 1, len(pattern)
    if index < length and pattern[index] == "^":
        index += 1
    if index < length and pattern[index] == "]":
        index += 1
    while index < length and pattern[index] != "]":
        index += 2 if pattern[index] == "\\" else 1
    return min(index + 1, length)


def _comment_end(pattern: str, index: int, terminator: str) -> int:
    """Skip comment tokens, including escaped delimiters and escaped newlines."""
    while index < len(pattern) and pattern[index] != terminator:
        index += 2 if pattern[index] == "\\" else 1
    return min(index + 1, len(pattern))


def _normalize_regex_syntax(pattern: str) -> str:
    """Remove comments and verbose whitespace before every structural check.

    This is a lexer for ignored syntax, not a replacement regex parser. Keep
    escapes, classes and flag groups intact, track scoped verbose mode, and
    compile the original expression after admission. Removing ignored text
    restores adjacency between a group and its quantifier.
    """
    output: list[str] = []
    modes: list[bool] = []
    index, verbose = 0, False
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            output.append(pattern[index : index + 2])
            index += 2
        elif char == "[":
            end = _character_class_end(pattern, index)
            output.append(pattern[index:end])
            index = end
        elif pattern.startswith("(?#", index):
            index = _comment_end(pattern, index + 3, ")")
        elif verbose and char == "#":
            index = _comment_end(pattern, index + 1, "\n")
        elif verbose and char in " \t\n\r\v\f":
            index += 1
        elif char == "(" and (flags := _INLINE_FLAGS_RE.match(pattern, index)):
            if flags[3] == ":":
                modes.append(verbose)
            verbose = (verbose or "x" in flags[1]) and "x" not in (flags[2] or "")
            output.append(flags[0])
            index = flags.end()
        else:
            if char == "(":
                modes.append(verbose)
            elif char == ")" and modes:
                verbose = modes.pop()
            output.append(char)
            index += 1
    return "".join(output)


def _disjoint_literal_branches(body: str) -> bool:
    """Prove a repeated alternation is a prefix-free set of ASCII literals.

    Anything requiring regex interpretation, including nested groups, encoded
    characters, empty branches, or assertions, fails closed. Merely comparing
    regex source text misses equivalent ways to match the same characters.
    """
    body = re.sub(r"^\?[aimsxLu-]*:", "", body)
    branches = re.split(r"(?<!\\)\|", body)
    if any(_LITERAL_BRANCH_RE.fullmatch(branch) is None for branch in branches):
        return False
    literals = [re.sub(r"\\(.)", r"\1", branch).casefold() for branch in branches]
    return all(
        not first.startswith(second) and not second.startswith(first)
        for index, first in enumerate(literals)
        for second in literals[index + 1 :]
    )


_ASCII_SAMPLE = tuple(chr(code) for code in range(128))
_NUMERIC_REPEAT_RE = re.compile(r"\{([0-9]*)(?:,([0-9]*))?\}")
_HEX_ESCAPE_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})")
_ANCHOR_TOKENS = frozenset({"^", "$"})
_BOUNDARY_ALT_TOKENS = frozenset({"^", "$", r"\.", ";", ",", ":"})


def _has_backreference_or_lookaround(pattern: str) -> bool:
    """Reject backreferences and lookarounds outside character classes."""
    index, length = 0, len(pattern)
    while index < length:
        char = pattern[index]
        if char == "\\":
            if index + 1 < length and pattern[index + 1] in "123456789":
                return True
            index += 2
            continue
        if char == "[":
            index = _character_class_end(pattern, index)
            continue
        if pattern.startswith(("(?=", "(?!", "(?<=", "(?<!", "(?P="), index):
            return True
        index += 1
    return False


def _is_anchor_boundary_alt(body: str) -> bool:
    """Recognize harmless anchor-or-delimiter alternations such as ``(?:^|\\.)``."""
    stripped = re.sub(r"^\?[aimsxLu-]*:", "", body)
    branches = re.split(r"(?<!\\)\|", stripped)
    if len(branches) < 2:
        return False
    return any(branch in _ANCHOR_TOKENS for branch in branches) and all(
        branch in _BOUNDARY_ALT_TOKENS for branch in branches
    )


def _alternation_redos(pattern: str, *, ephemeral: bool = False) -> bool:
    """Check quantified, optional, chained, and ephemeral alternation groups."""
    stack: list[tuple[int, bool, bool]] = []
    # Replace escaped atoms and classes with equal-width placeholders so the
    # scan keeps source offsets without treating their punctuation as syntax.
    structural = _strip_escapes_and_classes(pattern, preserve_width=True)
    total_alt_groups = 0
    unsafe_alt_groups = 0
    last_unsafe_close = -2
    for index, char in enumerate(structural):
        if char == "(":
            stack.append((index, False, False))
        elif char == "|" and stack:
            opening, _, unsafe_child = stack[-1]
            stack[-1] = (opening, True, unsafe_child)
        elif char == ")" and stack:
            opening, has_direct_alt, unsafe_child = stack.pop()
            body = pattern[opening + 1 : index]
            is_disjoint = _disjoint_literal_branches(body) if has_direct_alt else True
            if has_direct_alt:
                total_alt_groups += 1
                if ephemeral and (total_alt_groups > 1 or not is_disjoint):
                    return True
            group_unsafe = (has_direct_alt and not is_disjoint) or unsafe_child
            if not group_unsafe:
                continue
            if stack:
                parent_open, parent_alt, _ = stack[-1]
                stack[-1] = (parent_open, parent_alt, True)
            following = structural[index + 1 : index + 2]
            if following and following in "+*{?":
                return True
            if has_direct_alt and not _is_anchor_boundary_alt(body):
                unsafe_alt_groups += 1
                if unsafe_alt_groups > 3 or opening == last_unsafe_close + 1:
                    return True
                last_unsafe_close = index
    return False


def _matching_group_end(pattern: str, opening: int) -> int:
    """Return the index of the closing ``)`` matching ``opening``, or ``len(pattern)``."""
    depth = 0
    index, length = opening, len(pattern)
    while index < length:
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if char == "[":
            index = _character_class_end(pattern, index)
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return length


def _consume_repeating_quantifier(pattern: str, index: int) -> tuple[bool, int]:
    """Consume a quantifier starting at ``index`` and report whether it repeats."""
    repeating, end = False, index
    if index < len(pattern):
        char = pattern[index]
        if char in "+*":
            end = index + 1 + (1 if index + 1 < len(pattern) and pattern[index + 1] in "?+" else 0)
            repeating = True
        elif char == "?":
            end = index + 1
        elif char == "{" and (match := _NUMERIC_REPEAT_RE.match(pattern, index)) is not None:
            low_s, high_s = match.groups()
            end = match.end() + (1 if match.end() < len(pattern) and pattern[match.end()] in "?+" else 0)
            if low_s or high_s:
                has_comma = "," in match.group(0)
                repeating = high_s == "" or int(high_s) > 1 if has_comma else int(low_s) > 1
    return repeating, end


@lru_cache(maxsize=512)
def _atom_char_set(atom: str) -> frozenset[str] | None:
    """Return ASCII characters matched by a single non-group atom, or ``None`` if opaque."""
    if not atom or atom.startswith("("):
        return None
    try:
        compiled = re.compile(atom, re.IGNORECASE)
    except re.error:
        return None
    return frozenset(ch for ch in _ASCII_SAMPLE if compiled.fullmatch(ch) is not None)


def _atoms_overlap(left: frozenset[str] | None, right: frozenset[str] | None) -> bool:
    """Return whether two adjacent repeating atoms can match a shared character."""
    if left is None or right is None:
        return True
    return not left.isdisjoint(right)


def _next_atom(pattern: str, index: int) -> tuple[str, int, bool]:
    """Read the next regex atom starting at ``index``: ``(atom, end, is_group)``."""
    char = pattern[index]
    if char == "\\":
        hex_match = _HEX_ESCAPE_RE.match(pattern, index)
        end = hex_match.end() if hex_match is not None else min(index + 2, len(pattern))
        return pattern[index:end], end, False
    if char == "[":
        end = _character_class_end(pattern, index)
        return pattern[index:end], end, False
    if char == "(":
        close = _matching_group_end(pattern, index)
        end = min(close + 1, len(pattern))
        return pattern[index:end], end, True
    return char, index + 1, False


def _has_adjacent_overlapping_quantifiers(pattern: str) -> bool:
    """Reject adjacent repeating atoms whose matched character sets overlap."""
    index, length = 0, len(pattern)
    prev_repeating = False
    prev_chars: frozenset[str] | None = None
    while index < length:
        if pattern[index] == "|":
            prev_repeating = False
            prev_chars = None
            index += 1
            continue
        atom, after_atom, is_group = _next_atom(pattern, index)
        if is_group and len(atom) >= 2 and atom.endswith(")"):
            inner = atom[1:-1]
            inner = re.sub(r"^\?[aimsxLu-]*:", "", inner)
            if _has_adjacent_overlapping_quantifiers(inner):
                return True
        repeating, next_index = _consume_repeating_quantifier(pattern, after_atom)
        if repeating:
            current_chars = None if is_group else _atom_char_set(atom)
            if prev_repeating and _atoms_overlap(prev_chars, current_chars):
                return True
            prev_repeating = True
            prev_chars = current_chars
        else:
            prev_repeating = False
            prev_chars = None
        index = next_index
    return False


def _strip_escapes_and_classes(pattern: str, *, preserve_width: bool = False) -> str:
    """Remove escaped characters and character classes for structural scans."""
    output: list[str] = []
    index, length = 0, len(pattern)
    while index < length:
        char = pattern[index]
        if char == "\\":
            if preserve_width:
                output.append("_" * min(2, length - index))
            index += 2
            continue
        if char == "[":
            opening = index
            index = _character_class_end(pattern, index)
            if preserve_width:
                output.append("_" * (index - opening))
            continue
        output.append(char)
        index += 1
    return "".join(output)


def _is_quantifier_at(cleaned: str, index: int) -> bool:
    """Whether the character at ``index`` repeats the atom before it.

    ``?`` carries three meanings and only one of them repeats: it makes the
    preceding atom optional in ``a?``, but it opens a group construct in
    ``(?:`` and ``(?=``, and it makes a preceding quantifier lazy in ``a+?``.
    Distinguishing them is what lets the nested-quantifier scan below count
    ``?`` at all without rejecting every non-capturing group.
    """
    char = cleaned[index]
    if char in "*+{":
        return True
    if char != "?":
        return False
    previous = cleaned[index - 1] if index else ""
    return previous not in {"(", "*", "+", "?", "}"}


def _has_nested_quantifier(pattern: str) -> bool:
    """Return whether a quantified group contains another quantifier.

    ``?`` counts as an inner quantifier. Omitting it admitted ``(a?){50}a{50}$``,
    which backtracks catastrophically: 49 subject characters were enough to run
    past a minute, far below the pattern-length cap that was assumed to bound
    whatever this heuristic misses.
    """
    cleaned = _strip_escapes_and_classes(pattern)
    stack: list[int] = []
    for index, char in enumerate(cleaned):
        if char == "(":
            stack.append(index)
        elif char == ")" and stack:
            opening = stack.pop()
            following = cleaned[index + 1] if index + 1 < len(cleaned) else ""
            if (
                following
                and following in "+*{"
                and any(_is_quantifier_at(cleaned, inner) for inner in range(opening + 1, index))
            ):
                return True
    return False


def _repetition_operator_count(pattern: str) -> int:
    """Count repetition operators outside escapes and character classes."""
    cleaned = _strip_escapes_and_classes(pattern)
    return sum(1 for index in range(len(cleaned)) if _is_quantifier_at(cleaned, index))


def _excessive_numeric_repeat(pattern: str) -> bool:
    """Bound genuine numeric repetitions, retaining escaped/class literals."""
    cleaned = _strip_escapes_and_classes(pattern, preserve_width=True)
    for match in re.finditer(r"\{([0-9]*)(?:,([0-9]*))?\}", cleaned):
        for bound in match.groups():
            if bound and int(bound) > _MAX_NUMERIC_REPEAT:
                return True
    return False


def validate_regex(pattern: str, source: str) -> bool:
    """Return whether a pattern compiles and meets the accepted complexity bounds.

    The validation rejects empty and oversized patterns, backreferences,
    lookarounds, recognized ambiguous backtracking structures, and invalid
    syntax. Process-injected expressions use a stricter deterministic subset
    with at most one repetition operator and at most one disjoint alternation
    group.
    """
    if not pattern:
        logger.warning("Empty regex pattern in %s - skipped", source)
        return False
    if len(pattern) > _MAX_PATTERN_LENGTH:
        logger.warning(
            "Regex pattern too long (%d chars) in %s - skipped",
            len(pattern),
            source,
        )
        return False
    normalized = _normalize_regex_syntax(pattern)
    is_ephemeral = source.startswith("ephemeral:")
    if (
        _has_backreference_or_lookaround(normalized)
        or _excessive_numeric_repeat(normalized)
        or _REDOS_RE.search(normalized)
        or _alternation_redos(normalized, ephemeral=is_ephemeral)
        or _has_nested_quantifier(normalized)
        or _has_adjacent_overlapping_quantifiers(normalized)
    ):
        logger.warning(
            "Potentially unsafe regex (complexity bounds) %r in %s - skipped",
            pattern,
            source,
        )
        return False
    if is_ephemeral and _repetition_operator_count(normalized) > 1:
        logger.warning(
            "Ephemeral regex contains multiple repetition operators %r in %s - skipped",
            pattern,
            source,
        )
        return False
    try:
        _compile_regex_cached(pattern, 0)
    except (OverflowError, re.error) as exc:
        logger.warning("Invalid regex %r in %s: %s - skipped", pattern, source, exc)
        return False
    return True
