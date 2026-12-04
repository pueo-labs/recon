"""Synthetic controls for the December reference rechecks."""

import pytest

from recon_tool.fingerprints import get_cname_patterns, get_txt_patterns, match_txt_all
from recon_tool.sources.dns_tables import cname_pattern_matches


@pytest.mark.parametrize(
    ("slug", "positive", "lookalike"),
    [
        ("anthropic", "anthropic-domain-verification-synthetic=value", "anthropic-domain-verification=value"),
        ("mistral", "mistral-domain-verification=synthetic", "mistral-domain-verification-synthetic"),
        ("emma", "e2ma-verification=synthetic", "e2ma-verification-synthetic"),
    ],
)
def test_verification_txt_observes_the_documented_delimiter(slug: str, positive: str, lookalike: str) -> None:
    rules = get_txt_patterns()
    assert slug in {match.slug for match in match_txt_all(positive, rules)}
    assert slug not in {match.slug for match in match_txt_all(lookalike, rules)}
    assert slug not in {match.slug for match in match_txt_all("", rules)}


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("s123.t.eloqua.com", True),
        ("s123.t.eloqua.com.", True),
        ("other.eloqua.com", False),
        ("sxyz.t.eloqua.com", False),
        ("s123.t.eloqua.com.example.org", False),
    ],
)
def test_eloqua_cname_requires_the_tracking_target_shape(target: str, expected: bool) -> None:
    rules = [rule for rule in get_cname_patterns() if rule.slug == "eloqua"]
    assert rules
    assert any(cname_pattern_matches(target, rule.pattern) for rule in rules) is expected
