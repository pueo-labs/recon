"""Differential, property, lifecycle, and edge-case tests for indexed TXT matching."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from typer.testing import CliRunner

from recon_tool.cli import app
from recon_tool.fingerprint_index import (
    TxtPatternIndex,
    clear_txt_pattern_index_cache,
    get_txt_pattern_index,
    match_txt_reference,
)
from recon_tool.fingerprints import (
    Detection,
    DetectionRule,
    Fingerprint,
    clear_ephemeral,
    get_txt_patterns,
    inject_ephemeral,
    match_txt,
    match_txt_all,
    reload_fingerprints,
)
from recon_tool.models import ConfidenceLevel, TenantInfo


def _det(pattern: str, slug: str) -> Detection:
    return Detection(pattern=pattern, name=f"Vendor {slug}", slug=slug, category="Testing", confidence="high")


def test_builtin_catalog_index_partition_and_differential_parity() -> None:
    """Indexed TXT matching agrees identically with the regex reference on all built-ins."""
    patterns = get_txt_patterns()
    index = get_txt_pattern_index(patterns)
    assert len(index.prefix2) > 0
    assert len(index.regexes) < len(patterns)

    # Probe every built-in literal prefix (both exact and uppercase) plus non-matches,
    # multiline strings, empty strings, and deceptive substring offsets.
    probes: list[str] = [
        "",
        "a",
        "v=spf1 include:_spf.example.invalid -all",
        "fictional-verification-token-0001",
        "MS=ms12345678",
        "ms=ms12345678",
        "OSSRH-12345",
        "ossrh-99999",
        "prefix\nMS=ms12345678",
        "leading-noise google-site-verification=abc",
        "ANTHROPIC-DOMAIN-VERIFICATION-token123",
    ]
    for det in patterns:
        raw = det.pattern
        if raw.startswith("^"):
            body = raw[1:]
            probes.append(body + "synthetic")
            probes.append(body.upper() + "SYNTHETIC")
            probes.append("x-" + body + "synthetic")
        else:
            probes.append(raw)
            probes.append("prefix-" + raw.upper() + "-suffix")

    for probe in probes:
        assert match_txt_all(probe, patterns) == match_txt_reference(probe, patterns), f"Mismatch on {probe!r}"
        expected_first = match_txt_reference(probe, patterns)
        assert match_txt(probe, patterns) == (expected_first[0] if expected_first else None)


def test_exact_order_and_edge_pattern_buckets() -> None:
    """1-char prefixes, 2-char prefixes, substrings, regexes, invalid, and oversized patterns preserve order."""
    patterns = (
        _det("^z", "one-char"),
        _det("zebra", "substring"),
        _det("^ze", "two-char"),
        _det("^zeb[a-z]+=", "regex"),
        _det("", "empty"),
        _det("[unclosed", "invalid"),
        _det("^" + "a" * 505, "oversized"),
        _det("^", "bare-anchor"),
    )
    for sample in ("", "z", "ze", "zebra=1", "ZEBRA=1", "prefix-zebra", "x\nzebra=1"):
        assert match_txt_all(sample, patterns) == match_txt_reference(sample, patterns)
        assert match_txt_all(sample, list(patterns)) == match_txt_reference(sample, patterns)


def test_non_ascii_fallback_matches_re_ignorecase_semantics() -> None:
    """Unicode case-folding edge cases (e.g. Kelvin sign, long s) match re.IGNORECASE exactly."""
    patterns = (
        _det("^k=", "k-prefix"),
        _det("^s=", "s-prefix"),
        _det("^klaviyo-site-verification=", "klaviyo"),
        _det("caf\u00e9", "non-ascii-pattern"),
    )
    for sample in (
        "\u212a=123",  # Kelvin sign matches 'k' under re.IGNORECASE
        "\u017f=123",  # Latin small letter long s matches 's' under re.IGNORECASE
        "\u212alaviyo-site-verification=abc",
        "CAF\u00c9-token",
        "normal-ascii",
    ):
        assert match_txt_all(sample, patterns) == match_txt_reference(sample, patterns)


def test_index_cache_eviction_and_catalog_invalidation() -> None:
    """Cache enforces its size bound and clears on ephemeral/reload lifecycle events."""
    clear_txt_pattern_index_cache()
    tuples = [(_det(f"^vendor{i}=", f"v{i}"),) for i in range(12)]
    indexes = [get_txt_pattern_index(t) for t in tuples]
    # Most recent entry is a cache hit by identity.
    assert get_txt_pattern_index(tuples[-1]) is indexes[-1]
    # Oldest entry was evicted beyond the 8-entry cap and rebuilds cleanly.
    rebuilt = get_txt_pattern_index(tuples[0])
    assert isinstance(rebuilt, TxtPatternIndex)
    assert rebuilt is not indexes[0]

    # Ephemeral injection and reload invalidate both detections and TXT index cache.
    before = get_txt_patterns()
    before_idx = get_txt_pattern_index(before)
    ephemeral_fp = Fingerprint(
        name="Synthetic Ephemeral TXT Vendor",
        slug="synthetic-ephemeral-txt-index",
        category="Testing",
        confidence="high",
        m365=False,
        detections=(DetectionRule(type="txt", pattern="^synthetic-ephem-idx="),),
    )
    try:
        inject_ephemeral(ephemeral_fp)
        after = get_txt_patterns()
        assert match_txt("synthetic-ephem-idx=abc", after) is not None
        assert get_txt_pattern_index(after) is not before_idx
    finally:
        clear_ephemeral()
        reload_fingerprints()
    assert match_txt("synthetic-ephem-idx=abc", get_txt_patterns()) is None


@settings(max_examples=120, deadline=None)
@given(sample=st.text(max_size=120))
def test_hypothesis_differential_parity_against_builtin_catalog(sample: str) -> None:
    """Arbitrary ASCII and Unicode inputs match the reference regex implementation."""
    patterns = get_txt_patterns()
    assert match_txt_all(sample, patterns) == match_txt_reference(sample, patterns)


def test_batch_summary_only_skips_discarded_per_domain_rendering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`recon batch --summary` (without --include-ecosystem) avoids constructing discarded panels/dicts."""
    domains = tmp_path / "domains.txt"
    domains.write_text("alpha.invalid\nbeta.invalid\n", encoding="utf-8")

    async def fake_resolve(domain: str, **_kwargs: object) -> tuple[TenantInfo, list[object]]:
        return (
            TenantInfo(
                tenant_id=None,
                queried_domain=domain,
                default_domain=domain,
                display_name=f"Synthetic {domain}",
                confidence=ConfidenceLevel.MEDIUM,
                sources=("dns_records",),
            ),
            [],
        )

    def forbid_render(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Per-domain panel/dict renderer should not run in summary-only mode")

    monkeypatch.setattr("recon_tool.resolver.resolve_tenant", AsyncMock(side_effect=fake_resolve))
    monkeypatch.setattr("recon_tool.formatter.render_tenant_panel", forbid_render)
    monkeypatch.setattr("recon_tool.formatter.format_tenant_dict", forbid_render)

    runner = CliRunner()
    res_panel = runner.invoke(app, ["batch", str(domains), "--summary"])
    assert res_panel.exit_code == 0, res_panel.output

    res_json = runner.invoke(app, ["batch", str(domains), "--summary", "--json"])
    assert res_json.exit_code == 0, res_json.output
    payload = json.loads(res_json.stdout)
    assert payload["record_type"] == "cohort_summary"
    assert payload["n"] == 2
