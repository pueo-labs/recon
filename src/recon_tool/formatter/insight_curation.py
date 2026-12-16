"""Insight curation for the default panel.

Split out of ``panel.py`` so the panel module keeps shrinking under the
file-size ratchet, and because this is editorial *policy* - which insight
lines are laundry lists, restatements of the Services block, or overlapping
wordings of one underlying signal - rather than rendering. It depends on
nothing but the insight strings themselves and does no Rich rendering, so it
is testable in isolation and readable without the panel around it.

The name is public because pyright-strict forbids cross-module access to
underscore names; ``panel.py`` calls it directly.
"""

from __future__ import annotations

from recon_tool.signals import Signal, load_signals, signal_rule_names_from_observation


def _signal_specificity(rule_names: tuple[str, ...], signals_by_name: dict[str, Signal]) -> tuple[int, int] | None:
    """Return ``(-min_matches, candidate_count)`` for pure slug-set signals, else None.

    Signals with metadata conditions (for example DMARC enforcement, SPF
    include count, or email-security score thresholds) assert a distinct fact
    beyond the matched indicator list and are never collapsed into pure
    slug-set observations.
    """
    pure_signals = [
        signal for name in rule_names if (signal := signals_by_name.get(name)) is not None and not signal.metadata
    ]
    if not pure_signals:
        return None
    return min((-signal.min_matches, len(signal.candidates)) for signal in pure_signals)


def _pure_signal_indicator_key(
    line: str,
    signals_by_name: dict[str, Signal],
) -> tuple[frozenset[str], tuple[int, int]] | None:
    """Return ``(indicators, specificity)`` for a pure slug-set signal observation."""
    _prefix, separator, details = line.partition(": ")
    if not separator or not details.strip():
        return None
    rule_names = signal_rule_names_from_observation(line)
    specificity = _signal_specificity(rule_names, signals_by_name) if rule_names else None
    if specificity is None:
        return None
    indicators = frozenset(part.strip().casefold() for part in details.split(",") if part.strip())
    return (indicators, specificity) if indicators else None


def _collapse_identical_signal_indicators(curated: list[str]) -> list[str]:
    """Collapse co-firing pure-slug signals that name the exact same indicator set.

    Multiple declarative rules can fire on the same matched indicators (for
    example ``AI Adoption``, ``Agentic AI Infrastructure``, and ``AI Platform
    Diversity`` on ``OpenAI, Anthropic``). On the capped default surfaces, keep
    only the most specific rule's wording at the earliest position of its group
    so capped insight slots carry distinct observations. Full, JSON, and
    explain surfaces retain every rule identifier unchanged.
    """
    signals_by_name = {signal.name: signal for signal in load_signals()}
    groups: dict[frozenset[str], list[tuple[int, tuple[int, int]]]] = {}
    for index, line in enumerate(curated):
        parsed = _pure_signal_indicator_key(line, signals_by_name)
        if parsed is not None:
            indicators, specificity = parsed
            groups.setdefault(indicators, []).append((index, specificity))

    drop_indices: set[int] = set()
    replacements: dict[int, str] = {}
    for entries in groups.values():
        if len(entries) < 2:
            continue
        first_index = entries[0][0]
        winner_index = min(entries, key=lambda item: (item[1][0], item[1][1], item[0]))[0]
        replacements[first_index] = curated[winner_index]
        drop_indices.update(index for index, _specificity in entries if index != first_index)

    if not drop_indices:
        return curated
    return [replacements.get(index, line) for index, line in enumerate(curated) if index not in drop_indices]


def collapse_dual_provider_family(curated: list[str]) -> list[str]:
    """Keep at most one wording when dual Microsoft/Google provider lines overlap."""
    dual_family_prefixes = (
        "Dual Email Provider:",
        "Dual Email Delivery Path:",
        "Secondary Email Provider Observed:",
    )
    dual_family_rules = frozenset(
        {
            "Dual Email Provider",
            "Dual Email Delivery Path",
            "Secondary Email Provider Observed",
        }
    )

    def _is_dual_line(line: str) -> bool:
        if any(line.startswith(pfx) for pfx in dual_family_prefixes):
            return True
        return any(rule in dual_family_rules for rule in signal_rule_names_from_observation(line))

    has_canonical_dual = any(
        line.startswith(("Dual provider:", "Provider indicators co-observed:"))
        or "Google + Microsoft coexistence" in line
        for line in curated
    )
    if has_canonical_dual:
        return [line for line in curated if not _is_dual_line(line)]
    family_lines = [line for line in curated if _is_dual_line(line)]
    if len(family_lines) < 2:
        return curated
    pref_order = (
        "Dual Email Delivery Path",
        "Dual Email Provider",
        "Secondary Email Provider Observed",
    )

    def _matches_rule(line: str, rule: str) -> bool:
        return line.startswith(f"{rule}:") or rule in signal_rule_names_from_observation(line)

    chosen = next(
        (line for rule in pref_order for line in family_lines if _matches_rule(line, rule)),
        None,
    )
    return [line for line in curated if line not in family_lines or line == chosen]


def curate_insights(insights: tuple[str, ...], *, collapse_same_indicators: bool = True) -> list[str]:
    """Filter and deduplicate insights for the default panel.

    Two kinds of cleanup:

    1. **Drop laundry-list dumps.** Prefixes like ``"Security stack:"``,
       ``"Security-vendor indicators observed:"``, ``"Infrastructure:"``,
       ``"PKI:"``, and ``"Google Workspace module indicators observed:"``
       all duplicate information that
       the Services block already shows in a categorized, deduped
       form. Low-signal organizational-size hints
       (``"mid-size organization"``, ``"domains in tenant"``) read as
       padding and add nothing.

    2. **Collapse overlapping signal families.** Real runs often
       trigger three or four signals about the same underlying pattern
       because `signals.yaml` has multiple rules covering it from
       different angles. On a dual-provider run (M365 tenant + Google
       Workspace via DKIM) the Insights block used to show:

           Dual provider: Google + Microsoft coexistence
           Dual Email Provider: microsoft365, google-workspace
           Dual Email Delivery Path: microsoft365, google-workspace
           Secondary Email Provider Observed: google-workspace

       Four different wordings of the same fact. The curator collapses
       these into a single canonical line, keeping the highest-
       signal wording and dropping the rest.

    The collapse rules are intentionally narrow: only overlapping
    signals that describe the same underlying pattern. Real distinct
    signals ("Edge Layering" vs "Zero Trust Pattern Observed") never collapse
    into each other.
    """
    drop_prefixes = (
        "Security stack:",
        "Security-vendor indicators observed:",
        "Network-security vendor indicator",
        "Device-management vendor indicator",
        "Infrastructure:",
        "PKI:",
        "CAA issuer authorization observed:",
        "Google Workspace modules:",  # module list also belongs in Services
        "Google Workspace module indicators observed:",
    )
    # Drop insights that restate what the Services
    # block or header already shows. These follow a "Label: slug1, slug2"
    # pattern where the slugs are visible in the categorized Services
    # section. They add zero interpretation - just a differently-worded
    # service list. Keep insights that synthesize (scores, topology,
    # tier inference, migration patterns, security observations).
    restatement_prefixes = (
        # Legacy raw-name prefixes retained for cached TenantInfo entries.
        "Multi-Cloud:",
        "Dev & Engineering Heavy:",
        "Heavy Outbound Stack:",
        "Modern Collaboration:",
        "Google Cloud Investment:",
        "Google-Native Identity:",
        "Dual provider:",
        "Provider indicators co-observed:",
        "Dual Email Provider:",
        "Dual Email Delivery Path:",
        "Google MTA-STS Enforcing:",
        "AI Platform Diversity:",
        "AI Adoption:",  # bare form; "Without Governance" variant kept (security context)
        "Enterprise Security Stack:",
        "Digital Transformation:",
        "Email gateway:",  # already in Provider line
        "MX gateway observed:",
        "Email Gateway Topology:",
        "Email delivery path:",
        "Secondary Email Provider Observed:",
    )
    # Current claim-safe signal rules whose wording only restates the Services
    # block or Provider/Auth header. AI indicator signals stay outside this set
    # so co-firing AI rules collapse to one distinct slot on capped views.
    restatement_signal_rules = frozenset(
        {
            "Multi-Cloud",
            "Dev & Engineering Heavy",
            "Heavy Outbound Stack",
            "Modern Collaboration",
            "Google Cloud Investment",
            "Google-Native Identity",
            "Dual Email Provider",
            "Dual Email Delivery Path",
            "Google MTA-STS Enforcing",
            "Enterprise Security Stack",
            "Digital Transformation",
            "Email Gateway Topology",
            "Secondary Email Provider Observed",
        }
    )
    curated: list[str] = []
    for line in insights:
        if any(line.startswith(pfx) for pfx in drop_prefixes):
            continue
        if any(line.startswith(pfx) for pfx in restatement_prefixes):
            continue
        if any(rule in restatement_signal_rules for rule in signal_rule_names_from_observation(line)):
            continue
        lower = line.lower()
        if "mid-size organization" in lower or "domains in tenant" in lower:
            continue
        curated.append(line)

    # ── Collapse overlapping signal families ──────────────────────────
    curated = collapse_dual_provider_family(curated)

    # ── Email security aux-note dedup ──────────────────────────────
    # The score line ("Email security: <inventory>") already
    # names what's present/absent. The auxiliary "DMARC: none", "No
    # DMARC record at apex", "No DKIM at common selectors" insights
    # restate the same observation in prose. Keep the score line on
    # the default panel; the aux notes stay in the raw `insights`
    # JSON field for consumers that want them.
    has_score_line = any(line.startswith("Email security:") for line in curated)
    if has_score_line:
        curated = [
            line
            for line in curated
            if not line.startswith("No DMARC record")
            and not line.startswith("No valid DMARC policy record")
            and not line.startswith("No DKIM at common selectors")
            and not line.startswith("No DKIM selectors observed")
            and not line.startswith("DKIM not observed")
            and not line.startswith("DMARC: none")
        ]

    # ── Google Workspace identity echo dedup ───────────────────────
    # The insight "Google Workspace: Managed identity (Google-native)"
    # restates the Auth line AND the Identity row in the Services
    # block. On domains with minimal signal this is the third time
    # the same fact appears in the panel. Drop it - the Auth line
    # already says "Managed (Google Workspace)" and the Services
    # block carries the slug detection.
    result = [
        line
        for line in curated
        if line != "Google Workspace: Managed identity (Google-native)"
        and not line.startswith("Google Workspace: Managed identity")
    ]
    if collapse_same_indicators:
        return _collapse_identical_signal_indicators(result)
    return result

    # Note on the "Cloud-managed identity indicators" insight: the
    # dedup for dual-provider targets happens upstream in
    # insights._auth_insights, which refuses to emit the line when
    # google_auth_type is set (the Auth line's compound format
    # "Managed (Entra ID + Google Workspace)" already carries the
    # same fact). On pure M365 targets the insight DOES fire and
    # the Auth line just says "Managed", so both surfaces carry
    # distinct information - no dedup needed here.
