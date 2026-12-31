#!/usr/bin/env python3
"""Generate the deterministic synthetic terminal image embedded in README."""

from __future__ import annotations

import argparse
import io
import re
from decimal import Decimal
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

from recon_tool.cli.source_ladder import print_health_line
from recon_tool.collection_progress import ProgressEvent, UnitOutcome
from recon_tool.constants import SVC_DKIM, SVC_DMARC, SVC_MTA_STS, SVC_SPF_STRICT
from recon_tool.formatter import render_tenant_panel
from recon_tool.formatter.source_ladder import LadderState
from recon_tool.models import ConfidenceLevel, EvidenceRecord, TenantInfo

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "docs" / "assets" / "terminal-demo.svg"
DEFAULT_README = ROOT / "README.md"
_TERMINAL_WIDTH = 82
_TERMINAL_HEIGHT = 25
_TRANSCRIPT_START = "<!-- terminal-demo-transcript:start -->"
_TRANSCRIPT_END = "<!-- terminal-demo-transcript:end -->"
_VIEWBOX_RE = re.compile(r'viewBox="0 0 ([0-9]+(?:\.[0-9]+)?) ([0-9]+(?:\.[0-9]+)?)"')

_MODERN_TERMINAL_THEME = TerminalTheme(
    background=(11, 18, 32),
    foreground=(226, 232, 240),
    normal=[
        (15, 23, 42),
        (248, 113, 113),
        (74, 222, 128),
        (250, 204, 21),
        (96, 165, 250),
        (196, 181, 253),
        (34, 211, 238),
        (203, 213, 225),
    ],
    bright=[
        (71, 85, 105),
        (252, 165, 165),
        (134, 239, 172),
        (253, 224, 71),
        (147, 197, 253),
        (221, 214, 254),
        (103, 232, 249),
        (248, 250, 252),
    ],
)

_MODERN_TERMINAL_SVG = """<svg class="rich-terminal"
    role="img"
    aria-labelledby="recon-demo-accessible-title recon-demo-accessible-description"
    viewBox="0 0 {width} {height}"
    xmlns="http://www.w3.org/2000/svg">
    <title id="recon-demo-accessible-title">recon synthetic terminal demo</title>
    <desc id="recon-demo-accessible-description">
      Synthetic output for Example Industries Ltd (example.com) showing public email, identity,
      cloud, security, AI, data and analytics, collaboration, related-domain, and insight observations.
    </desc>
    <style>
    .{unique_id}-matrix {{
        font-family: "JetBrains Mono", "Cascadia Mono", "DejaVu Sans Mono", "Liberation Mono", monospace;
        font-size: {char_height}px;
        line-height: {line_height}px;
        font-variant-east-asian: full-width;
        font-feature-settings: "liga" 0;
    }}
    .{unique_id}-title {{
        fill: #f8fafc;
        font-family: Inter, system-ui, sans-serif;
        font-size: 15px;
        font-weight: 650;
        letter-spacing: 0.2px;
    }}
    .{unique_id}-subtitle {{
        fill: #94a3b8;
        font-family: Inter, system-ui, sans-serif;
        font-size: 13px;
        font-weight: 500;
        letter-spacing: 0.2px;
    }}
    {styles}
    </style>
    <defs>
    <clipPath id="{unique_id}-clip-terminal">
      <rect x="0" y="0" width="{terminal_width}" height="{terminal_height}" />
    </clipPath>
    {lines}
    </defs>
    <rect fill="#0b1220" stroke="#334155" stroke-width="1" x="0.5" y="0.5" width="__FW__" height="__FH__" rx="14"/>
    <path fill="#111827" d="M 15 1 H __HA__ A 14 14 0 0 1 __HR__ 15 V 41 H 1 V 15 A 14 14 0 0 1 15 1 Z"/>
    <line x1="1" y1="41" x2="__HR__" y2="41" stroke="#253247" stroke-width="1"/>
    <g fill="none" stroke="#67e8f9" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
      <rect x="18" y="14" width="18" height="13" rx="3"/>
      <path d="M 22 18 L 25 20.5 L 22 23 M 28 23 H 32"/>
    </g>
    <text class="{unique_id}-title" x="46" y="26">recon</text>
    <text class="{unique_id}-subtitle" x="98" y="26">synthetic example.com</text>
    <text class="{unique_id}-subtitle" text-anchor="end" x="997" y="26">generated fixture</text>
    <g transform="translate({terminal_x}, {terminal_y})" clip-path="url(#{unique_id}-clip-terminal)">
    {backgrounds}
    <g class="{unique_id}-matrix">
    {matrix}
    </g>
    </g>
</svg>
"""


def demo_tenant_info() -> TenantInfo:
    """Return a realistic public-output fixture using only reserved names.

    Example Industries is a fictional demo company, not a real customer. The
    queried coordinate is IANA-reserved ``example.com``, so the fixture reads
    like a familiar domain without naming a real registrable one.
    """
    return TenantInfo(
        tenant_id="a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        display_name="Example Industries Ltd",
        default_domain="example-industries.onmicrosoft.example.com",
        queried_domain="example.com",
        confidence=ConfidenceLevel.HIGH,
        region="NA",
        sources=("dns_records", "oidc_discovery", "user_realm"),
        services=(
            "Microsoft 365",
            "Google Workspace",
            "Proofpoint",
            SVC_DMARC,
            SVC_DKIM,
            SVC_SPF_STRICT,
            SVC_MTA_STS,
            "Okta",
            "Slack",
            "Atlassian (Jira/Confluence)",
            "GitHub",
            "Zoom",
            "Cloudflare",
            "AWS Route 53",
            "Wiz",
            "Anthropic (Claude)",
            "Snowflake",
            "Datadog",
        ),
        slugs=(
            "microsoft365",
            "google-workspace",
            "proofpoint",
            "dmarc",
            "dkim",
            "spf-strict",
            "mta-sts",
            "okta",
            "slack",
            "atlassian",
            "github",
            "zoom",
            "cloudflare",
            "aws-route53",
            "wiz",
            "anthropic",
            "snowflake",
            "datadog",
        ),
        auth_type="Federated",
        dmarc_policy="reject",
        domain_count=3,
        tenant_domains=(
            "example.com",
            "example-industries.onmicrosoft.example.com",
            "mail.example.com",
        ),
        related_domains=(
            "login.example.com",
            "status.example.com",
            "support.example.com",
        ),
        insights=(
            "Provider indicators co-observed: Microsoft 365, Google Workspace",
            "Federated identity observed; identity-vendor indicators: Okta",
            "Email security: observed controls: DMARC reject, DKIM, SPF strict, MTA-STS",
            "MX gateway observed: Proofpoint",
        ),
        evidence=(
            EvidenceRecord(
                "MX",
                "10 synthetic-example.mail.protection.outlook.com",
                "Microsoft 365",
                "microsoft365",
            ),
            EvidenceRecord("MX", "20 mx.proofpoint.example", "Proofpoint", "proofpoint"),
            EvidenceRecord("DMARC", "v=DMARC1; p=reject; pct=100", SVC_DMARC, "dmarc"),
            EvidenceRecord(
                "DKIM",
                "selector1._domainkey.example.com",
                SVC_DKIM,
                "dkim",
            ),
            EvidenceRecord("SPF", "v=spf1 include:mail.example -all", SVC_SPF_STRICT, "spf-strict"),
            EvidenceRecord("MTA_STS_POLICY", "mode: enforce", SVC_MTA_STS, "mta-sts-enforce"),
            EvidenceRecord("CNAME", "login.example.com -> login.vendor.example.com", "Okta", "okta"),
            EvidenceRecord("TXT", "google-site-verification=synthetic", "Google Workspace", "google-workspace"),
            EvidenceRecord("TXT", "slack-domain-verification=synthetic", "Slack", "slack"),
            EvidenceRecord(
                "CNAME",
                "status.example.com -> status.vendor.example.com",
                "Atlassian (Jira/Confluence)",
                "atlassian",
            ),
            EvidenceRecord("TXT", "github-challenge-example=synthetic", "GitHub", "github"),
            EvidenceRecord("TXT", "ZOOM_verify_synthetic", "Zoom", "zoom"),
            EvidenceRecord(
                "CNAME",
                "support.example.com -> edge.vendor.example.com",
                "Cloudflare",
                "cloudflare",
            ),
            EvidenceRecord("NS", "ns-001.dns.example", "AWS Route 53", "aws-route53"),
            EvidenceRecord("TXT", "wiz-domain-verification=synthetic", "Wiz", "wiz"),
            EvidenceRecord(
                "TXT",
                "anthropic-domain-verification-synthetic",
                "Anthropic (Claude)",
                "anthropic",
            ),
            EvidenceRecord("TXT", "snowflake-verification=synthetic", "Snowflake", "snowflake"),
            EvidenceRecord("TXT", "datadog-domain-verification=synthetic", "Datadog", "datadog"),
        ),
        evidence_confidence=ConfidenceLevel.HIGH,
        inference_confidence=ConfidenceLevel.HIGH,
        detection_scores=(
            ("microsoft365", "high"),
            ("proofpoint", "high"),
            ("okta", "medium"),
            ("cloudflare", "medium"),
            ("google-workspace", "medium"),
            ("anthropic", "high"),
            ("snowflake", "medium"),
        ),
        mta_sts_mode="enforce",
        primary_email_provider="Microsoft 365",
        email_gateway="Proofpoint",
        dmarc_pct=100,
        ct_provider_used="crt.sh",
        ct_subdomain_count=18,
    )


def _render_demo(console: Console) -> None:
    """Write the fixed command and real default panel to one console."""
    prompt = Text("demo@recon", style="bold green")
    prompt.append(":~", style="bold cyan")
    prompt.append("$ ", style="bold white")
    prompt.append("recon ", style="bold white")
    prompt.append("example.com", style="bold cyan")
    # Label the transcript itself, not just the prose beside it. A reader who
    # skims straight to the panel would otherwise take this line as a captured
    # run; recon ships no offline demo mode, so a live `recon example.com`
    # never reproduces the panel below.
    prompt.append("    # synthetic fixture, not a captured run", style="dim")
    console.print(prompt)
    state = LadderState.planned(skip_ct=False, active_probes=False)
    for unit in state.units:
        outcome = UnitOutcome("no_match" if unit == "google_identity" else "match")
        state.apply(ProgressEvent(unit, "done", outcome=outcome))
    print_health_line(state, console)
    console.print(render_tenant_panel(demo_tenant_info()))


def _format_svg_number(value: Decimal) -> str:
    """Format an exact SVG coordinate without trailing fractional zeros."""
    normalized = format(value.normalize(), "f")
    return normalized.rstrip("0").rstrip(".") if "." in normalized else normalized


def _apply_exact_frame_bounds(svg: str) -> str:
    """Size the outer rounded frame to viewBox - 1 so all four edges stay unclipped."""
    match = _VIEWBOX_RE.search(svg)
    if match is None:
        raise ValueError("Generated terminal SVG is missing viewBox dimensions")
    viewbox_width = Decimal(match.group(1))
    viewbox_height = Decimal(match.group(2))
    frame_w = viewbox_width - Decimal("1")
    frame_h = viewbox_height - Decimal("1")
    header_right = frame_w
    header_arc_x = header_right - Decimal("14")
    return (
        svg.replace("__FW__", _format_svg_number(frame_w))
        .replace("__FH__", _format_svg_number(frame_h))
        .replace("__HR__", _format_svg_number(header_right))
        .replace("__HA__", _format_svg_number(header_arc_x))
    )


def render_terminal_demo_text() -> str:
    """Render the accessible plain-text equivalent of the terminal image."""
    stream = io.StringIO()
    console = Console(file=stream, width=_TERMINAL_WIDTH, no_color=True, legacy_windows=False)
    _render_demo(console)
    return stream.getvalue()


def render_terminal_demo_svg() -> str:
    """Render the real default panel into a self-contained deterministic SVG."""
    stream = io.StringIO()
    console = Console(
        file=stream,
        width=_TERMINAL_WIDTH,
        height=_TERMINAL_HEIGHT,
        record=True,
        force_terminal=True,
        color_system="truecolor",
        legacy_windows=False,
    )
    _render_demo(console)
    svg = console.export_svg(
        title="",
        theme=_MODERN_TERMINAL_THEME,
        code_format=_MODERN_TERMINAL_SVG,
        unique_id="recon-demo",
    )
    bounded = _apply_exact_frame_bounds(svg)
    normalized = bounded.replace("\r\n", "\n")
    return "\n".join(line.rstrip() for line in normalized.splitlines()) + "\n"


def _readme_with_current_transcript(readme: str) -> str:
    """Replace the single marked README transcript with current plain output."""
    if readme.count(_TRANSCRIPT_START) != 1 or readme.count(_TRANSCRIPT_END) != 1:
        raise ValueError("README must contain exactly one terminal demo transcript region")
    start = readme.index(_TRANSCRIPT_START)
    end = readme.index(_TRANSCRIPT_END, start) + len(_TRANSCRIPT_END)
    transcript = render_terminal_demo_text()
    replacement = (
        f"{_TRANSCRIPT_START}\n"
        "<details>\n"
        "<summary>Accessible text transcript</summary>\n\n"
        f"```text\n{transcript}```\n\n"
        "</details>\n"
        f"{_TRANSCRIPT_END}"
    )
    return readme[:start] + replacement + readme[end:]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="Fail when the committed image differs.")
    args = parser.parse_args(argv)

    expected = render_terminal_demo_svg()
    updates_default_asset = args.output.resolve() == DEFAULT_OUTPUT.resolve()
    readme_bytes = DEFAULT_README.read_bytes() if updates_default_asset else b""
    readme = readme_bytes.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    expected_readme = _readme_with_current_transcript(readme) if updates_default_asset else ""
    if args.check:
        stale_asset = not args.output.is_file() or args.output.read_bytes() != expected.encode("utf-8")
        stale_readme = updates_default_asset and readme_bytes != expected_readme.encode("utf-8")
        if stale_asset or stale_readme:
            stale = [str(args.output)] if stale_asset else []
            if stale_readme:
                stale.append(str(DEFAULT_README))
            print(f"FAIL: {', '.join(stale)} differs from the deterministic terminal demo.")
            return 1
        print(f"PASS: {args.output} and its README transcript are current.")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(expected, encoding="utf-8", newline="\n")
    if updates_default_asset:
        DEFAULT_README.write_text(expected_readme, encoding="utf-8", newline="\n")
    print(f"Wrote {args.output}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
