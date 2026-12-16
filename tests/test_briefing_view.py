"""The shared briefing view: one definition every renderer consumes.

`build_briefing` bundles the selection helpers (role split, related-domain and
insight cuts, confidence scalars) into one object so `--md` and the MCP text
surface make the same cut the panel and `--plain` already make. These pins are
the contract the surface-parity gate builds on: the numbers here are what every
renderer must show for the same record.
"""

from __future__ import annotations

from dataclasses import replace

from recon_tool.formatter.briefing import build_briefing
from tests.test_role_split_panel import single_vendor_info, split_info


def _rich(**over: object):
    """A record whose lists the briefing must cut and whose insights it curates."""
    fields: dict[str, object] = {
        "related_domains": (
            "login.beta.invalid",
            "sso.beta.invalid",
            *(f"host{i}.beta.invalid" for i in range(90)),
            "*.beta.invalid",
            "tenant.onmicrosoft.com",
        ),
        "insights": (
            "Email security: observed controls: DMARC reject, DKIM",
            "Federated identity observed; external IdP not identified",
            "Provider indicators co-observed: Microsoft 365, Google Workspace",
            "MX gateway observed: Proofpoint",
            "Certificate issuance concentrated at one issuer",
            "Legacy protocol indicator observed",
            "Tenant region reported as NA",
        ),
    }
    fields.update(over)
    return replace(split_info(), **fields)


def test_split_carries_the_roles_and_the_tagged_provider() -> None:
    view = build_briefing(split_info(), confidence_mode="hedged", detailed=False)

    assert view.is_split
    assert view.mail == "Google Workspace"
    assert view.identity == "Microsoft 365"
    # The provider the linear surfaces keep after the roles carries its role.
    assert view.provider_on_split == "Google Workspace (MX delivery path)"


def test_detailed_keeps_the_role_qualifier_on_mail() -> None:
    default = build_briefing(split_info(), confidence_mode="hedged", detailed=False)
    detailed = build_briefing(split_info(), confidence_mode="hedged", detailed=True)

    assert "MX delivery path" not in (default.mail or "")
    assert "MX delivery path" in (detailed.mail or "")


def test_single_vendor_has_no_roles() -> None:
    view = build_briefing(single_vendor_info(), confidence_mode="hedged", detailed=False)

    assert not view.is_split
    assert view.mail is None
    assert view.identity is None
    assert view.provider_on_split is None
    assert view.provider


def test_class_named_hosts_outrank_cdn_and_e2e_test_hosts() -> None:
    """Company B shape: a cdn/e2e/test run must not hide sso./shop./workday."""
    from recon_tool.formatter.briefing import high_signal_related

    related = (
        "api.beta.invalid",
        "cdn.e2eprod1.beta.invalid",
        "cdn.e2eprod2.beta.invalid",
        "cdn.shrm.test.beta.invalid",
        "cdn.ssocm.corp.beta.invalid",
        "sso.beta.invalid",
        "shop.beta.invalid",
        "workday.beta.invalid",
        "auth.beta.invalid",
        "idp.beta.invalid",
        "accounts.beta.invalid",
        "random.beta.invalid",
    )
    picked, total = high_signal_related(related)

    assert total == 12
    assert picked[0] == "auth.beta.invalid"
    assert "sso.beta.invalid" in picked
    assert "shop.beta.invalid" in picked
    assert "workday.beta.invalid" in picked
    assert "idp.beta.invalid" in picked
    assert "accounts.beta.invalid" in picked
    assert "api.beta.invalid" in picked
    assert all("e2eprod" not in name and ".test." not in name for name in picked)
    assert "cdn.ssocm.corp.beta.invalid" not in picked
    assert "random.beta.invalid" in picked


def test_cdn_hosts_still_fill_when_no_class_named_hosts() -> None:
    from recon_tool.formatter.briefing import high_signal_related

    related = tuple(f"cdn{i}.beta.invalid" for i in range(12))
    picked, total = high_signal_related(related)

    assert total == 12
    assert picked == list(related[:8])


def test_related_note_reconciles_against_the_record() -> None:
    view = build_briefing(_rich(), confidence_mode="hedged", detailed=False)

    assert len(view.related_shown) == 8
    assert view.related_total == 94  # every entry --full prints, wildcards included
    assert view.related_note() == "94 total, 86 more, use --plain --full to see all"


def test_insight_note_counts_the_record_not_the_curated_set() -> None:
    view = build_briefing(_rich(), confidence_mode="hedged", detailed=False)

    # Two of the seven are curated away, so the panel's overflow and the record
    # remainder differ: the note the linear surfaces show counts the record.
    assert view.insights_record_total == 7
    assert len(view.insights_display) + _note_more(view.insights_note()) == 7


def test_a_curated_line_is_still_a_withheld_line() -> None:
    """Under the cap, still missing lines, so the note must still fire."""
    view = build_briefing(
        _rich(
            insights=(
                "Email security: observed controls: DMARC reject, DKIM",
                "Federated identity observed; external IdP not identified",
                "Certificate issuance concentrated at one issuer",
                "Provider indicators co-observed: Microsoft 365, Google Workspace",
                "MX gateway observed: Proofpoint",
            )
        ),
        confidence_mode="hedged",
        detailed=False,
    )

    assert len(view.insights_display) == 3
    assert view.insights_note() == "2 more, use --plain --full to see all"


def test_no_note_when_nothing_withheld() -> None:
    view = build_briefing(single_vendor_info(), confidence_mode="hedged", detailed=False)

    assert view.related_note() is None
    assert view.insights_note() is None


def test_view_is_frozen() -> None:
    view = build_briefing(split_info(), confidence_mode="hedged", detailed=False)

    try:
        view.provider = "mutated"  # type: ignore[misc]
    except AttributeError:
        return
    raise AssertionError("BriefingView must be immutable")


def _note_more(note: str | None) -> int:
    assert note is not None
    (more,) = (int(w) for w in note.split() if w.isdigit() and f"{w} more" in note)
    return more


def test_cofiring_ai_signals_with_same_indicators_collapse_on_default_surfaces() -> None:
    """Issue #494: identical-indicator AI signals take one capped briefing slot."""
    from io import StringIO

    from rich.console import Console

    from recon_tool.formatter import (
        format_tenant_dict,
        format_tenant_markdown,
        format_tenant_plain,
        render_tenant_panel,
    )
    from recon_tool.insight_pipeline import build_insights_with_signals
    from recon_tool.models import EvidenceRecord

    evidence = (
        EvidenceRecord(
            source_type="TXT", raw_value="openai-domain-verification=abc", rule_name="OpenAI", slug="openai"
        ),
        EvidenceRecord(
            source_type="TXT",
            raw_value="anthropic-domain-verification=def",
            rule_name="Anthropic",
            slug="anthropic",
        ),
    )
    generated = build_insights_with_signals(
        services={"OpenAI", "Anthropic"},
        slugs={"openai", "anthropic"},
        auth_type=None,
        dmarc_policy=None,
        domain_count=0,
        evidence=evidence,
    )
    # All three AI rules fire in raw insights with the same two matched indicators.
    ai_raw = [line for line in generated if "OpenAI, Anthropic" in line]
    assert ai_raw == [
        "AI-platform indicators observed: OpenAI, Anthropic",
        "Multiple AI or automation-platform indicators observed: OpenAI, Anthropic",
        "Multiple AI-platform indicators observed: OpenAI, Anthropic",
    ]

    insights = (
        "Unrelated observation 1",
        ai_raw[0],
        "Unrelated observation 2",
        "Unrelated observation 3",
        ai_raw[1],
        ai_raw[2],
        "Unrelated email-control observation 4",
    )
    info = _rich(insights=insights, slugs=("openai", "anthropic"), evidence=evidence)

    # Default briefing (shared by --plain, --md, MCP text) collapses the 3 AI rules to 1 most-specific line,
    # keeping all 4 unrelated observations inside the 5-line cap.
    view = build_briefing(info, confidence_mode="hedged", detailed=False)
    assert view.insights_display == (
        "Unrelated observation 1",
        "Multiple AI-platform indicators observed: OpenAI, Anthropic",
        "Unrelated observation 2",
        "Unrelated observation 3",
        "Unrelated email-control observation 4",
    )
    assert view.insights_record_total == 7
    assert view.insights_note() == "2 more, use --plain --full to see all"

    # Default panel shows one AI line and surfaces the fourth unrelated observation.
    panel_buf = StringIO()
    Console(file=panel_buf, width=120, no_color=True).print(render_tenant_panel(info))
    panel_default = panel_buf.getvalue()
    assert panel_default.count("OpenAI, Anthropic") == 1
    assert "Multiple AI-platform indicators observed: OpenAI, Anthropic" in panel_default
    assert "Unrelated email-control observation 4" in panel_default

    # Default markdown and plain collapse to 1 AI line; --full retains all 3.
    assert format_tenant_plain(info).count("OpenAI, Anthropic") == 1
    assert format_tenant_markdown(info).count(r"OpenAI\, Anthropic") == 1

    # --full panel, --plain --full, --md --full, and --json retain all three rules.
    full_buf = StringIO()
    Console(file=full_buf, width=120, no_color=True).print(render_tenant_panel(info, verbose=True))
    assert full_buf.getvalue().count("OpenAI, Anthropic") == 3
    assert format_tenant_plain(info, full=True).count("OpenAI, Anthropic") == 3
    assert format_tenant_markdown(info, full=True).count(r"OpenAI\, Anthropic") == 3
    assert format_tenant_dict(info)["insights"] == list(insights)


def test_cofiring_signals_with_different_indicators_stay_distinct() -> None:
    """Only signals matching the exact same indicator set collapse."""
    from recon_tool.formatter.insight_curation import curate_insights

    lines = (
        "AI-platform indicators observed: OpenAI, Anthropic",
        "Multiple AI or automation-platform indicators observed: OpenAI, Anthropic, Dify",
        "Multiple AI-platform indicators observed: OpenAI, Anthropic",
    )
    curated = curate_insights(lines)
    assert curated == [
        "Multiple AI-platform indicators observed: OpenAI, Anthropic",
        "Multiple AI or automation-platform indicators observed: OpenAI, Anthropic, Dify",
    ]


def test_metadata_conditioned_signal_never_collapses_into_slug_signal() -> None:
    """Signals with metadata predicates carry distinct facts and never collapse into pure slug signals."""
    from recon_tool.formatter.insight_curation import curate_insights

    lines = (
        "AI-platform indicators observed: Okta",
        "Identity-vendor indicator with complex SPF delegation observed: Okta",
    )
    assert curate_insights(lines) == list(lines)


def test_email_security_colon_line_promotes_first_within_five_line_cap() -> None:
    """Current 'Email security:' wording promotes ahead of other insights without exceeding the 5-line cap."""
    from recon_tool.formatter.briefing import briefing_insights

    insights = (
        "Federated identity observed; identity-vendor indicators: Okta",
        "Certificate issuance concentrated at one issuer",
        "Email security: observed controls: DMARC reject, DKIM",
        "Legacy protocol indicator observed",
        "Tenant region reported as NA",
        "CDN fronting observed at the apex",
    )
    info = _rich(insights=insights)
    score_line, ordered = briefing_insights(info, "hedged")
    assert score_line == "Email security: observed controls: DMARC reject, DKIM"
    assert score_line not in ordered

    view = build_briefing(info, confidence_mode="hedged", detailed=False)
    assert view.insights_display[0] == "Email security: observed controls: DMARC reject, DKIM"
    assert len(view.insights_display) == 5
    assert view.insights_note() == "1 more, use --plain --full to see all"


def test_curate_insights_drops_current_claim_safe_restatements_and_caa_dump() -> None:
    """Claim-safe labels that only restate Services or Provider rows are curated out of default views."""
    from recon_tool.formatter.insight_curation import collapse_dual_provider_family, curate_insights

    lines = (
        "Federated identity observed; identity-vendor indicators: Okta",
        "Email security: observed controls: DMARC reject, DKIM",
        "CAA issuer authorization observed: Let's Encrypt",
        "Multiple security-vendor indicators observed: Proofpoint, Okta",
        "Collaboration-platform indicators observed: Slack, Notion, Miro",
        "Multiple AI, collaboration, or cloud-platform indicators observed: Slack, Notion, Miro, Vercel",
        "Email-security vendor and primary-provider indicators co-observed: Proofpoint",
        "Microsoft 365 and Google Workspace indicators co-observed: Microsoft 365, Google Workspace",
        "Secondary email-service indicator co-observed with an MX-based primary: Google Workspace",
        "AI-platform indicators observed: OpenAI",
    )
    assert curate_insights(lines) == [
        "Federated identity observed; identity-vendor indicators: Okta",
        "Email security: observed controls: DMARC reject, DKIM",
        "AI-platform indicators observed: OpenAI",
    ]

    # Dual-provider family collapse also handles current claim-safe labels directly.
    collapsed = collapse_dual_provider_family(
        [
            "Secondary email-service indicator co-observed with an MX-based primary: Google Workspace",
            "Microsoft 365 and Google Workspace indicators co-observed: Microsoft 365, Google Workspace",
        ]
    )
    assert collapsed == ["Microsoft 365 and Google Workspace indicators co-observed: Microsoft 365, Google Workspace"]
