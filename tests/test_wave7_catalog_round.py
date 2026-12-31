"""Provenance, lookalike-hardening, false-positive, and degraded-source tests for Wave 7 catalog updates."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from recon_tool.fingerprints import DetectionRule, get_cname_target_rules, load_fingerprints
from recon_tool.sources import dns_base, dns_email, dns_infra
from recon_tool.sources.dns_tables import classify_chain


def _resolver(
    records: dict[tuple[str, str], list[str]],
    *,
    fail_for: set[tuple[str, str]] | None = None,
) -> Callable[..., Awaitable[list[str]]]:
    failed = fail_for or set()

    async def resolve(
        name: str,
        record_type: str,
        degraded_sources: set[str] | None = None,
        degraded_name: str | None = None,
        **_kwargs: object,
    ) -> list[str]:
        key = (name.lower().rstrip("."), record_type)
        if key in failed:
            if degraded_sources is not None and degraded_name:
                degraded_sources.add(degraded_name)
            return []
        return records.get(key, [])

    return resolve


def _find_rule(slug: str, rule_type: str, pattern: str) -> DetectionRule:
    matches = [
        rule
        for fingerprint in load_fingerprints()
        if fingerprint.slug == slug
        for rule in fingerprint.detections
        if rule.type == rule_type and rule.pattern == pattern
    ]
    assert len(matches) == 1
    return matches[0]


_WAVE7_VERIFIED_RULES = (
    ("salesforce", "cname_target", "siteforce.com"),
    ("easydmarc", "spf", "_d.easydmarc.pro"),
    ("valimail-legacy-spf", "spf", "_nspf.vali.email"),
    ("webflow", "cname", r"^cdn\.webflow\.com\.?$"),
    ("webflow", "subdomain_txt", "_webflow:^one-time-verification="),
    ("ssl-com-caa", "caa", "ssl.com"),
    ("globalsign-caa", "caa", "globalsign.com"),
    ("godaddy-caa", "caa", "godaddy.com"),
    ("entrust-caa", "caa", "entrust.net"),
    ("atlassian", "txt", "^atlassian-domain-verification="),
    ("monday", "txt", "^monday-domain-verification="),
    ("zoom", "txt", "^ZOOM_verify_"),
    ("knowbe4", "txt", "^knowbe4-site-verification="),
    ("hibp", "txt", "^have-i-been-pwned-verification="),
    ("duo", "txt", "^duo_sso_verification="),
    ("snyk", "txt", "^snyk-site-verification="),
    ("workspace-one", "cname", "workspaceoneaccess.com"),
    ("workspace-one", "cname", "vmwareidentity.com"),
)


@pytest.mark.parametrize(("slug", "rule_type", "pattern"), _WAVE7_VERIFIED_RULES)
def test_wave7_rules_carry_verified_date_and_hedged_wording(
    slug: str,
    rule_type: str,
    pattern: str,
) -> None:
    rule = _find_rule(slug, rule_type, pattern)
    assert rule.verified == "2026-12-15"
    assert rule.reference.startswith("https://")
    lower = rule.description.lower()
    assert "indicates the org" not in lower


@pytest.mark.asyncio
async def test_wave7_zscaler_uses_match_mode_all_and_rejects_unrelated_txt_mentions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bare 'zscaler' TXT mentions must not false-positive standalone."""
    zscaler_txt_entries = [
        fp for fp in load_fingerprints() if fp.slug == "zscaler" and any(d.type == "txt" for d in fp.detections)
    ]
    assert len(zscaler_txt_entries) == 1
    assert zscaler_txt_entries[0].match_mode == "any"
    assert [rule.pattern for rule in zscaler_txt_entries[0].detections] == ["^zscaler-domain-verification="]
    assert all(not rule.verified for rule in zscaler_txt_entries[0].detections)

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver({("alpha.invalid", "TXT"): ["zscaler-domain-verification=abc123def"]}),
    )
    pos_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(pos_ctx, "alpha.invalid")
    pos_ctx.enforce_match_mode_all()
    assert "zscaler" in pos_ctx.slugs

    monkeypatch.setattr(
        dns_base,
        "safe_resolve",
        _resolver(
            {
                ("alpha.invalid", "TXT"): [
                    "contact-note=not-zscaler-vendor",
                    "x-note=evaluated zscaler in 2024",
                ]
            }
        ),
    )
    neg_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(neg_ctx, "alpha.invalid")
    neg_ctx.enforce_match_mode_all()
    assert "zscaler" not in neg_ctx.slugs


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("slug", "valid_txt", "lookalike_txt"),
    [
        ("atlassian", "atlassian-domain-verification=abc123xyz", "note=atlassian-domain-verification=abc123xyz"),
        ("monday", "monday-domain-verification=abc123xyz", "note=monday-domain-verification=abc123xyz"),
        ("zoom", "ZOOM_verify_abc123xyz", "note=ZOOM_verify_abc123xyz"),
        ("knowbe4", "knowbe4-site-verification=abc123xyz", "note=knowbe4-site-verification=abc123xyz"),
        ("hibp", "have-i-been-pwned-verification=abc123xyz", "note=have-i-been-pwned-verification=abc123xyz"),
        ("duo", "duo_sso_verification=abc123xyz", "note=duo_sso_verification=abc123xyz"),
        ("snyk", "snyk-site-verification=abc123xyz", "note=not-snyk-site-verification=abc123xyz"),
    ],
)
async def test_wave7_txt_rules_match_prefixed_reject_lookalikes_and_handle_degraded(
    monkeypatch: pytest.MonkeyPatch,
    slug: str,
    valid_txt: str,
    lookalike_txt: str,
) -> None:
    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "TXT"): [valid_txt]}))
    pos_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(pos_ctx, "alpha.invalid")
    pos_ctx.enforce_match_mode_all()
    assert slug in pos_ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("alpha.invalid", "TXT"): [lookalike_txt]}))
    neg_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(neg_ctx, "alpha.invalid")
    neg_ctx.enforce_match_mode_all()
    assert slug not in neg_ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("alpha.invalid", "TXT")}))
    degraded_ctx = dns_base.DetectionCtx()
    await dns_email.detect_txt(degraded_ctx, "alpha.invalid")
    assert slug not in degraded_ctx.slugs
    assert "dns:apex_txt" in degraded_ctx.degraded_sources


def test_wave7_salesforce_siteforce_cname_target_case_folds_and_rejects_lookalikes() -> None:
    rules = get_cname_target_rules()
    for candidate in (
        "portal.alpha.invalid.00d000000000001eaa.live.siteforce.com",
        "PORTAL.ALPHA.INVALID.00D000000000001EAA.LIVE.SITEFORCE.COM.",
    ):
        app, _infra = classify_chain([candidate], rules)
        assert app is not None
        assert app.slug == "salesforce"
        assert app.pattern == "siteforce.com"

    for bad in ("notsiteforce.com", "live.siteforce.com.attacker.invalid"):
        bad_app, bad_infra = classify_chain([bad], rules)
        assert bad_app is None or bad_app.slug != "salesforce"
        assert bad_infra is None or bad_infra.slug != "salesforce"


@pytest.mark.asyncio
async def test_wave7_workspace_one_hardened_cnames_match_valid_reject_lookalikes_and_handle_degraded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for valid in ("tenant.workspaceoneaccess.com.", "TENANT.VMWAREIDENTITY.COM."):
        monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("www.alpha.invalid", "CNAME"): [valid]}))
        ctx = dns_base.DetectionCtx()
        await dns_infra.detect_cname_infra(ctx, "alpha.invalid")
        assert "workspace-one" in ctx.slugs

    for bad in (
        "evilworkspaceoneaccess.com.",
        "evilvmwareidentity.com.",
        "tenant.workspaceoneaccess.com.evil.invalid.",
        "tenant.vmwareidentity.com.evil.invalid.",
    ):
        monkeypatch.setattr(dns_base, "safe_resolve", _resolver({("www.alpha.invalid", "CNAME"): [bad]}))
        bad_ctx = dns_base.DetectionCtx()
        await dns_infra.detect_cname_infra(bad_ctx, "alpha.invalid")
        assert "workspace-one" not in bad_ctx.slugs

    monkeypatch.setattr(dns_base, "safe_resolve", _resolver({}, fail_for={("www.alpha.invalid", "CNAME")}))
    degraded_ctx = dns_base.DetectionCtx()
    await dns_infra.detect_cname_infra(degraded_ctx, "alpha.invalid")
    assert "workspace-one" not in degraded_ctx.slugs
    assert "dns:cname" in degraded_ctx.degraded_sources
