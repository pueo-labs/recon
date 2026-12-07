"""Synthetic controls for the December reference rechecks."""

import pytest

from recon_tool.fingerprints import (
    get_cname_patterns,
    get_ns_patterns,
    get_spf_patterns,
    get_txt_patterns,
    match_txt_all,
)
from recon_tool.sources.dns_tables import cname_pattern_matches, host_has_suffix, match_spf_targets, spf_targets


@pytest.mark.parametrize(
    ("slug", "positive", "lookalike"),
    [
        ("anthropic", "anthropic-domain-verification-synthetic=value", "anthropic-domain-verification=value"),
        ("mistral", "mistral-domain-verification=synthetic", "mistral-domain-verification-synthetic"),
        ("emma", "e2ma-verification=synthetic", "e2ma-verification-synthetic"),
        ("klaviyo", "klaviyo-site-verification=synthetic", "klaviyo-site-verification-synthetic"),
        ("yandex", "yandex-verification: synthetic", "yandex-verification=synthetic"),
        ("mongodb", "mongodb-site-verification=0123456789abcdef0123456789abcdef", "mongodb-site-verification-token"),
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


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("links.iterable.com", True),
        ("links.iterable.com.", True),
        ("links.eu.iterable.com", True),
        ("links.eu.iterable.com.", True),
        ("other.iterable.com", False),
        ("links.us.iterable.com", False),
        ("links.iterable.com.example.invalid", False),
        ("", False),
    ],
)
def test_iterable_cname_requires_documented_tracking_targets(target: str, expected: bool) -> None:
    rules = [rule for rule in get_cname_patterns() if rule.slug == "iterable"]
    assert rules
    assert any(cname_pattern_matches(target, rule.pattern) for rule in rules) is expected


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("go.pardot.com", True),
        ("go.pardot.com.", True),
        ("go.demo.pardot.com", True),
        ("go.demo.pardot.com.", True),
        ("other.pardot.com", False),
        ("go.staging.pardot.com", False),
        ("go.pardot.com.example.invalid", False),
        ("", False),
    ],
)
def test_pardot_cname_requires_documented_tracker_targets(target: str, expected: bool) -> None:
    rules = [rule for rule in get_cname_patterns() if rule.slug == "pardot"]
    assert rules
    assert any(cname_pattern_matches(target, rule.pattern) for rule in rules) is expected


@pytest.mark.parametrize(
    ("slug", "positive", "lookalike"),
    [
        ("kartra", "account.kartra.com", "account.kartra.com.example.invalid"),
        ("pendo", "app-content.example.pendo.io", "app-content.pendo.io.example.invalid"),
    ],
)
def test_account_scoped_cname_rules_match_vendor_suffix_and_reject_lookalikes(
    slug: str, positive: str, lookalike: str
) -> None:
    rules = [rule for rule in get_cname_patterns() if rule.slug == slug]
    assert rules
    assert any(cname_pattern_matches(positive, rule.pattern) for rule in rules) is True
    assert any(cname_pattern_matches(lookalike, rule.pattern) for rule in rules) is False
    assert any(cname_pattern_matches("", rule.pattern) for rule in rules) is False


def test_salesforce_spf_and_afternic_ns_rechecked_rules_match_and_reject_lookalikes() -> None:
    spf_rules = get_spf_patterns()
    positive_spf = match_spf_targets(spf_targets("v=spf1 include:_spf.salesforce.com ~all"), spf_rules)
    lookalike_spf = match_spf_targets(
        spf_targets("v=spf1 include:_spf.salesforce.com.example.invalid ~all"),
        spf_rules,
    )
    assert any(rule.slug == "salesforce" and rule.pattern == "_spf.salesforce.com" for rule in positive_spf)
    assert not any(rule.slug == "salesforce" for rule in lookalike_spf)
    assert match_spf_targets(spf_targets(""), spf_rules) == []

    afternic_rules = [rule for rule in get_ns_patterns() if rule.slug == "afternic"]
    assert afternic_rules
    assert any(host_has_suffix("ns1.afternic.com", rule.pattern) for rule in afternic_rules)
    assert any(host_has_suffix("ns2.afternic.com", rule.pattern) for rule in afternic_rules)
    assert not any(host_has_suffix("ns1.afternic.com.example.invalid", rule.pattern) for rule in afternic_rules)
    assert not any(host_has_suffix("", rule.pattern) for rule in afternic_rules)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("tenant-cd123.edge.tenants.auth0.com", True),
        ("tenant-cd123.edge.tenants.us.auth0.com", True),
        ("tenant-cd123.edge.tenants.eu.auth0.com.", True),
        ("tenant-cd123.edge.tenants.au.auth0.com", True),
        ("tenant-cd123.edge.tenants.jp.auth0.com", True),
        ("example.auth0.com", False),
        ("edge.tenants.us.auth0.com", False),
        ("tenant-cd123.edge.tenants.us.auth0.com.example.invalid", False),
        ("", False),
    ],
)
def test_auth0_cname_requires_documented_edge_tenants_target(target: str, expected: bool) -> None:
    rules = [rule for rule in get_cname_patterns() if rule.slug == "auth0"]
    assert rules
    assert any(cname_pattern_matches(target, rule.pattern) for rule in rules) is expected


@pytest.mark.parametrize(
    ("txt_value", "expected"),
    [
        ("OSSRH-00000", True),
        ("OSSRH-123456", True),
        ("OSSRH-", False),
        ("OSSRH-abc", False),
        ("prefix OSSRH-00000", False),
        ("", False),
    ],
)
def test_sonatype_ossrh_txt_requires_exact_ticket_form(txt_value: str, expected: bool) -> None:
    rules = get_txt_patterns()
    matched = {match.slug for match in match_txt_all(txt_value, rules)}
    assert ("sonatype" in matched) is expected
