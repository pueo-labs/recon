#!/usr/bin/env python3
"""Generate aggregate-safe SVG figures for the external paper package."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from itertools import pairwise
from pathlib import Path
from typing import TypedDict, Unpack
from xml.sax.saxutils import escape

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "assets" / "paper"
NETWORK_PATH = ROOT / "src" / "recon_tool" / "data" / "bayesian_network.yaml"

NODE_ORDER = (
    "m365_tenant",
    "google_workspace_tenant",
    "federated_identity",
    "okta_idp",
    "email_gateway_present",
    "email_security_modern_provider",
    "email_security_policy_enforcing",
    "cdn_fronting",
    "aws_hosting",
)

FIGURE_NAMES = (
    "assurance-architecture.svg",
    "bayesian-dag.svg",
    "calibration-reliability.svg",
    "interval-width-vs-evidence.svg",
)

COLORS = {
    "ink": "#0f172a",
    "slate": "#334155",
    "muted": "#475569",
    "subtle": "#64748b",
    "border": "#cbd5e1",
    "grid": "#e2e8f0",
    "panel": "#f8fafc",
    "panel_alt": "#f1f5f9",
    "blue": "#2563eb",
    "blue_soft": "#eff6ff",
    "cyan": "#0891b2",
    "cyan_soft": "#ecfeff",
    "green": "#059669",
    "green_soft": "#ecfdf5",
    "amber": "#d97706",
    "amber_soft": "#fffbeb",
    "purple": "#7c3aed",
    "purple_soft": "#f5f3ff",
    "white": "#ffffff",
}

FONT_SANS = "Inter, Segoe UI, system-ui, -apple-system, Arial, sans-serif"
FONT_MONO = "JetBrains Mono, Cascadia Mono, Consolas, monospace"

Point = tuple[float, float]
BoxSize = tuple[float, float]
ChartFrame = tuple[float, float, float, float]


class _TextStyle(TypedDict, total=False):
    """Supported SVG text attributes."""

    size: int
    weight: int
    fill: str
    anchor: str
    family: str
    rotate: float


def _tag(name: str, attrs: Mapping[str, object], content: str | None = None) -> str:
    rendered = " ".join(f'{key}="{escape(str(value), {chr(34): "&quot;"})}"' for key, value in attrs.items())
    if content is None:
        return f"<{name} {rendered} />"
    return f"<{name} {rendered}>{content}</{name}>"


def _text(pos: Point, value: str, **style: Unpack[_TextStyle]) -> str:
    x, y = pos
    rx = round(x, 2)
    ry = round(y, 2)
    attrs: dict[str, object] = {
        "x": rx,
        "y": ry,
        "font-family": str(style.get("family", FONT_SANS)),
        "font-size": int(style.get("size", 15)),
        "font-weight": int(style.get("weight", 400)),
        "fill": str(style.get("fill", COLORS["ink"])),
        "text-anchor": str(style.get("anchor", "start")),
    }
    if "rotate" in style:
        angle = round(float(style["rotate"]), 2)
        attrs["transform"] = f"rotate({angle} {rx} {ry})"
    return _tag("text", attrs, escape(value))


def _rect(pos: Point, size: BoxSize, fill: str, stroke: str = COLORS["border"], *, rx: int = 10) -> str:
    x, y = pos
    width, height = size
    return _tag(
        "rect",
        {
            "x": round(x, 2),
            "y": round(y, 2),
            "width": round(width, 2),
            "height": round(height, 2),
            "rx": rx,
            "fill": fill,
            "stroke": stroke,
            "stroke-width": 1.25,
        },
    )


def _card(pos: Point, size: BoxSize, fill: str, stroke: str = COLORS["border"]) -> str:
    x, y = pos
    width, height = size
    return _tag(
        "rect",
        {
            "x": round(x, 2),
            "y": round(y, 2),
            "width": round(width, 2),
            "height": round(height, 2),
            "rx": 12,
            "fill": fill,
            "stroke": stroke,
            "stroke-width": 1.4,
            "filter": "url(#card-shadow)",
        },
    )


def _line(start: Point, end: Point, stroke: str, *, width: float = 2.0, dash: str = "") -> str:
    x1, y1 = start
    x2, y2 = end
    attrs: dict[str, object] = {
        "x1": round(x1, 2),
        "y1": round(y1, 2),
        "x2": round(x2, 2),
        "y2": round(y2, 2),
        "stroke": stroke,
        "stroke-width": width,
        "stroke-linecap": "round",
    }
    if dash:
        attrs["stroke-dasharray"] = dash
    return _tag("line", attrs)


def _circle(cx: float, cy: float, radius: float, fill: str, stroke: str = COLORS["white"]) -> str:
    return _tag(
        "circle",
        {
            "cx": round(cx, 2),
            "cy": round(cy, 2),
            "r": round(radius, 2),
            "fill": fill,
            "stroke": stroke,
            "stroke-width": 2,
        },
    )


def _svg(width: int, height: int, body: list[str], *, title: str) -> str:
    defs = """
  <defs>
    <filter id="card-shadow" x="-6%" y="-6%" width="112%" height="118%">
      <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#0f172a" flood-opacity="0.06" />
    </filter>
    <marker id="arrow" markerWidth="10" markerHeight="8" refX="8.5" refY="4" orient="auto">
      <path d="M0,0.5 L9,4 L0,7.5 L2.2,4 Z" fill="#475569" />
    </marker>
  </defs>""".strip()
    body_text = "\n  ".join([defs, *body])
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">\n'
        f'  <title id="title">{escape(title)}</title>\n'
        '  <desc id="desc">Aggregate-safe paper figure generated from committed recon artifacts.</desc>\n'
        f"  {_rect((0.5, 0.5), (width - 1, height - 1), COLORS['white'], COLORS['grid'], rx=14)}\n"
        f"  {body_text}\n"
        "</svg>\n"
    )


def _load_network() -> dict[str, dict[str, object]]:
    raw = yaml.safe_load(NETWORK_PATH.read_text(encoding="utf-8"))
    nodes = {str(node["name"]): dict(node) for node in raw["nodes"]}
    if set(nodes) != set(NODE_ORDER):
        missing = sorted(set(NODE_ORDER) - set(nodes))
        extra = sorted(set(nodes) - set(NODE_ORDER))
        raise RuntimeError(f"Bayesian network figure layout drifted: missing={missing}, extra={extra}")
    return nodes


def _wrap(lines: list[str], x: float, y: float, *, size: int = 13, step: int = 20) -> list[str]:
    return [_text((x, y + index * step), line, size=size, fill=COLORS["muted"]) for index, line in enumerate(lines)]


def _header(title: str, subtitle: str) -> list[str]:
    return [
        _text((44, 44), title, size=22, weight=700, fill=COLORS["ink"]),
        _text((44, 68), subtitle, size=13, weight=500, fill=COLORS["subtle"]),
    ]


def render_assurance_architecture() -> str:
    body: list[str] = _header(
        "Figure 1. Assurance architecture and evidence tiers",
        "Deterministic observation pipeline from public DNS, CT, and identity endpoints to hedged output",
    )
    stages = [
        (
            "01",
            "Public observations",
            ["DNS, CT, identity endpoints", "No credentials or active scan"],
            COLORS["blue"],
            COLORS["blue_soft"],
        ),
        (
            "02",
            "Evidence DAG",
            ["Records to slugs to rules", "Every conclusion traceable"],
            COLORS["cyan"],
            COLORS["cyan_soft"],
        ),
        (
            "03",
            "Nine-node inference",
            ["Exact variable elimination", "Intervals widen on sparse evidence"],
            COLORS["purple"],
            COLORS["purple_soft"],
        ),
        (
            "04",
            "Hedged output",
            ["Observation, not verdict", "Sparse means cannot tell"],
            COLORS["green"],
            COLORS["green_soft"],
        ),
    ]
    x = 44.0
    card_w, card_h = 228.0, 142.0
    for index, (step, title, lines, color, soft) in enumerate(stages):
        body.append(_card((x, 96), (card_w, card_h), COLORS["white"], color))
        body.append(_rect((x + 1, 97), (card_w - 2, 6), color, color, rx=3))
        body.append(_rect((x + 16, 114), (34, 22), soft, color, rx=6))
        body.append(_text((x + 33, 129), step, size=11, weight=700, fill=color, anchor="middle", family=FONT_MONO))
        body.append(_text((x + 16, 160), title, size=16, weight=700, fill=COLORS["ink"]))
        body.extend(_wrap(lines, x + 16, 185, size=13, step=20))
        if index < len(stages) - 1:
            body.append(
                _tag(
                    "line",
                    {
                        "x1": round(x + card_w + 5, 2),
                        "y1": 167,
                        "x2": round(x + card_w + 35, 2),
                        "y2": 167,
                        "stroke": COLORS["muted"],
                        "stroke-width": 2.2,
                        "marker-end": "url(#arrow)",
                    },
                )
            )
        x += card_w + 40.0

    body.append(_text((44, 294), "Validation tiering by who controls the evidence", size=18, weight=700))
    body.append(
        _text(
            (44, 316),
            "Each claim stays bounded by what public observers can actually check without credentials",
            size=13,
            fill=COLORS["subtle"],
        )
    )
    tiers = [
        ("Provider attested", "M365 channel split, GWS one-sided", "Tier 1", COLORS["blue"], COLORS["blue_soft"]),
        (
            "Public declaration",
            "DMARC policy consistency plus residual negative",
            "Tier 2",
            COLORS["green"],
            COLORS["green_soft"],
        ),
        ("Hideable", "Structural guarantees only", "Tier 3", COLORS["amber"], COLORS["amber_soft"]),
    ]
    for index, (title, detail, badge, color, soft) in enumerate(tiers):
        y = 336.0 + index * 70.0
        body.append(_card((44, y), (1032, 54), COLORS["white"], COLORS["border"]))
        body.append(_rect((44, y), (6, 54), color, color, rx=3))
        body.append(_rect((64, y + 15), (62, 24), soft, color, rx=6))
        body.append(_text((95, y + 31), badge, size=11, weight=700, fill=color, anchor="middle", family=FONT_MONO))
        body.append(_text((144, y + 33), title, size=15, weight=700, fill=color))
        body.append(_text((344, y + 33), detail, size=14, fill=COLORS["slate"]))

    body.append(_rect((44, 562), (1032, 74), COLORS["panel"], COLORS["grid"], rx=10))
    body.extend(
        _wrap(
            [
                "Publication boundary: public and synthetic proof rows are reproducible by reviewers.",
                "Private-corpus rows are committed only as aggregate memos with small-cell suppression.",
            ],
            64,
            591,
            size=13,
            step=22,
        )
    )
    return _svg(1120, 668, body, title="Assurance architecture")


def _node_style(name: str) -> tuple[str, str]:
    if name in {"m365_tenant", "google_workspace_tenant"}:
        return COLORS["blue"], COLORS["blue_soft"]
    if name == "email_security_policy_enforcing":
        return COLORS["green"], COLORS["green_soft"]
    if name == "email_security_modern_provider":
        return COLORS["purple"], COLORS["purple_soft"]
    return COLORS["amber"], COLORS["amber_soft"]


def _node_meta(node: Mapping[str, object]) -> str:
    prior = node.get("prior")
    parents = node.get("parents")
    evidence = node.get("evidence")
    parent_count = len(parents) if isinstance(parents, list) else 0
    binding_count = len(evidence) if isinstance(evidence, list) else 0
    if isinstance(prior, (int, float)):
        unit_label = "binding" if binding_count == 1 else "bindings"
        return f"prior {float(prior):.2f} | {binding_count} {unit_label}"
    parent_label = "parent" if parent_count == 1 else "parents"
    if binding_count == 0:
        return f"{parent_count} {parent_label} | derived"
    unit_label = "binding" if binding_count == 1 else "bindings"
    return f"{parent_count} {parent_label} | {binding_count} {unit_label}"


def _bezier_edge(start: Point, end: Point, *, bend: float = 0.0) -> str:
    x1, y1 = start
    x2, y2 = end
    mid_y = (y1 + y2) / 2.0 + bend
    d = f"M {x1:.1f} {y1:.1f} C {x1:.1f} {mid_y:.1f}, {x2:.1f} {mid_y:.1f}, {x2:.1f} {y2:.1f}"
    return _tag(
        "path",
        {
            "d": d,
            "fill": "none",
            "stroke": COLORS["muted"],
            "stroke-width": 2.0,
            "marker-end": "url(#arrow)",
        },
    )


def render_bayesian_dag() -> str:
    nodes = _load_network()
    boxes: dict[str, tuple[float, float, float, float]] = {
        "m365_tenant": (48.0, 124.0, 196.0, 74.0),
        "google_workspace_tenant": (286.0, 124.0, 196.0, 74.0),
        "email_gateway_present": (524.0, 124.0, 196.0, 74.0),
        "federated_identity": (122.0, 278.0, 196.0, 74.0),
        "email_security_modern_provider": (450.0, 278.0, 210.0, 74.0),
        "okta_idp": (122.0, 424.0, 196.0, 74.0),
        "email_security_policy_enforcing": (804.0, 124.0, 238.0, 74.0),
        "cdn_fronting": (804.0, 278.0, 238.0, 74.0),
        "aws_hosting": (804.0, 424.0, 238.0, 74.0),
    }
    labels = {
        "m365_tenant": "M365 tenant",
        "google_workspace_tenant": "Google Workspace",
        "federated_identity": "Federated identity",
        "okta_idp": "Okta IdP",
        "email_gateway_present": "Email gateway",
        "email_security_modern_provider": "Modern mail provider",
        "email_security_policy_enforcing": "Enforcing mail policy",
        "cdn_fronting": "CDN fronting",
        "aws_hosting": "AWS hosting",
    }
    port_offsets: dict[tuple[str, str], tuple[float, float, float]] = {
        ("m365_tenant", "federated_identity"): (-14.0, -26.0, 0.0),
        ("google_workspace_tenant", "federated_identity"): (-26.0, 26.0, 0.0),
        ("federated_identity", "okta_idp"): (0.0, 0.0, 0.0),
        ("m365_tenant", "email_security_modern_provider"): (28.0, -48.0, 10.0),
        ("google_workspace_tenant", "email_security_modern_provider"): (26.0, 0.0, 0.0),
        ("email_gateway_present", "email_security_modern_provider"): (0.0, 46.0, 0.0),
    }

    body = _header(
        "Figure 2. Nine-node Bayesian network",
        "Exact topology, priors, and local binding counts from the committed network specification",
    )
    body.append(_rect((772, 92), (300, 426), COLORS["panel"], COLORS["grid"], rx=12))
    body.append(
        _text(
            (922, 111),
            "Independent nodes",
            size=11,
            weight=700,
            fill=COLORS["subtle"],
            anchor="middle",
            family=FONT_MONO,
        )
    )

    for child, node in nodes.items():
        parents = node.get("parents", [])
        if not isinstance(parents, list):
            raise RuntimeError(f"Bayesian network node {child!r} has a non-list parents field")
        for parent in parents:
            parent_name = str(parent)
            px, py, pw, ph = boxes[parent_name]
            cx, cy, cw, _ch = boxes[child]
            dx_start, dx_end, bend = port_offsets.get((parent_name, child), (0.0, 0.0, 0.0))
            body.append(_bezier_edge((px + pw / 2 + dx_start, py + ph), (cx + cw / 2 + dx_end, cy - 3), bend=bend))

    for name in NODE_ORDER:
        x, y, w, h = boxes[name]
        color, soft = _node_style(name)
        body.append(_card((x, y), (w, h), COLORS["white"], color))
        body.append(_rect((x + 1, y + 1), (w - 2, 6), color, color, rx=3))
        body.append(_text((x + w / 2, y + 34), labels[name], size=14, weight=700, fill=COLORS["ink"], anchor="middle"))
        body.append(_rect((x + 16, y + 44), (w - 32, 20), soft, soft, rx=5))
        body.append(
            _text(
                (x + w / 2, y + 58),
                _node_meta(nodes[name]),
                size=11,
                weight=600,
                fill=color,
                anchor="middle",
                family=FONT_MONO,
            )
        )

    legend = [
        ("Provider attested", COLORS["blue"]),
        ("Public declaration", COLORS["green"]),
        ("Hideable or operator controlled", COLORS["amber"]),
        ("Derived provider claim", COLORS["purple"]),
    ]
    body.append(_rect((48, 540), (1000, 48), COLORS["panel"], COLORS["grid"], rx=10))
    legend_x = [70.0, 290.0, 515.0, 810.0]
    for (label, color), lx in zip(legend, legend_x, strict=True):
        body.append(_rect((lx, 555), (18, 18), color, color, rx=5))
        body.append(_text((lx + 26, 569), label, size=13, weight=500, fill=COLORS["slate"]))
    return _svg(1100, 618, body, title="Bayesian DAG")


def _chart_xy(point: Point, frame: ChartFrame) -> tuple[float, float]:
    x, y = point
    left, top, width, height = frame
    return left + x * width, top + (1.0 - y) * height


def render_calibration_reliability() -> str:
    left, top, width, height = 98.0, 102.0, 520.0, 308.0
    frame = (left, top, width, height)
    hist_top, hist_height = 448.0, 104.0
    hist_bottom = hist_top + hist_height

    body = _header(
        "Figure 3. Public-list reliability bins with posterior histogram",
        "Aggregated public-list reliability curve (top) paired with non-overlapping bin counts (bottom)",
    )
    body.append(_rect((left, top), (width, height), COLORS["panel"], COLORS["grid"], rx=6))
    for tick in range(6):
        value = tick / 5
        x, y = _chart_xy((value, value), frame)
        body.append(_line((left, y), (left + width, y), COLORS["grid"], width=1))
        body.append(_line((x, top), (x, top + height), COLORS["grid"], width=1))
        body.append(_text((left - 14, y + 4), f"{value:.1f}", size=12, fill=COLORS["muted"], anchor="end"))
    body.append(_line((left, top + height), (left + width, top + height), COLORS["ink"], width=1.6))
    body.append(_line((left, top), (left, top + height), COLORS["ink"], width=1.6))
    body.append(
        _line(_chart_xy((0.0, 0.0), frame), _chart_xy((1.0, 1.0), frame), COLORS["subtle"], width=1.6, dash="6 5")
    )

    # Separate lower histogram panel with clean 0..400 count axis.
    body.append(_rect((left, hist_top), (width, hist_height), COLORS["panel"], COLORS["grid"], rx=6))
    body.append(
        _text((left, hist_top - 10), "Posterior-bin sample count (n)", size=12, weight=600, fill=COLORS["slate"])
    )
    for count_tick in (0, 200, 400):
        hy = hist_bottom - (count_tick / 400.0) * hist_height
        body.append(_line((left, hy), (left + width, hy), COLORS["grid"], width=1))
        body.append(_text((left - 14, hy + 4), str(count_tick), size=11, fill=COLORS["muted"], anchor="end"))
    body.append(_line((left, hist_bottom), (left + width, hist_bottom), COLORS["ink"], width=1.6))
    body.append(_line((left, hist_top), (left, hist_bottom), COLORS["ink"], width=1.6))
    for tick in range(6):
        value = tick / 5
        x = left + value * width
        body.append(_text((x, hist_bottom + 24), f"{value:.1f}", size=12, fill=COLORS["muted"], anchor="middle"))

    # (predicted, observed, count, color, label_dx, label_dy, anchor, bar_x_offset)
    points: list[tuple[float, float, int, str, float, float, str, float]] = [
        (0.05, 0.0, 78, COLORS["green"], 16.0, -4.0, "start", -7.0),
        (0.85, 1.0, 88, COLORS["green"], -14.0, 22.0, "end", -7.0),
        (0.95, 1.0, 399, COLORS["green"], 0.0, -21.0, "middle", -23.0),
        (0.25, 0.611, 18, COLORS["purple"], 14.0, 6.0, "start", -15.0),
        (0.25, 0.667, 27, COLORS["purple"], 14.0, -4.0, "start", 1.0),
        (0.95, 0.995, 186, COLORS["purple"], 0.0, 32.0, "middle", -7.0),
        (0.95, 0.993, 145, COLORS["purple"], 0.0, 48.0, "middle", 9.0),
    ]
    for predicted, observed, count, color, ldx, ldy, anchor, bar_dx in points:
        cx, cy = _chart_xy((predicted, observed), frame)
        radius = min(16.0, 5.0 + count**0.5 / 2.2)
        body.append(_circle(cx, cy, radius, color))
        body.append(_text((cx + ldx, cy + ldy), f"n={count}", size=11, weight=600, fill=color, anchor=anchor))
        bar_h = max(4.0, (count / 400.0) * (hist_height - 8.0))
        body.append(_rect((cx + bar_dx, hist_bottom - bar_h), (14, bar_h), color, color, rx=3))

    body.append(
        _text((left + width / 2, hist_bottom + 54), "Predicted posterior bin", size=14, weight=600, anchor="middle")
    )
    body.append(_text((30, top + height / 2), "Observed rate", size=14, weight=600, anchor="middle", rotate=-90))

    # Right editorial card with generous margins so zero text overflows.
    side_x = 656.0
    body.append(_card((side_x, top), (380, 398), COLORS["white"], COLORS["border"]))
    body.append(_text((side_x + 22, top + 34), "Source data", size=17, weight=700, fill=COLORS["ink"]))
    body.extend(
        _wrap(
            [
                "Public-list aggregates only.",
                "Circle and bar size show posterior-bin count.",
                "DMARC bins pool Lists A, B, and C.",
                "M365 bins show published Lists A and B",
                "low and high bins.",
                "Diagonal line is perfect reliability.",
                "Dependency-qualified, not independent calibration.",
            ],
            side_x + 22,
            top + 66,
            size=13,
            step=24,
        )
    )
    body.append(_line((side_x + 22, top + 250), (side_x + 358, top + 250), COLORS["grid"], width=1.2))
    body.append(_rect((side_x + 22, top + 272), (18, 18), COLORS["green"], COLORS["green"], rx=5))
    body.append(_text((side_x + 50, top + 286), "DMARC full posterior", size=14, weight=600, fill=COLORS["ink"]))
    body.append(_rect((side_x + 22, top + 308), (18, 18), COLORS["purple"], COLORS["purple"], rx=5))
    body.append(_text((side_x + 50, top + 322), "M365 DNS-only predictor", size=14, weight=600, fill=COLORS["ink"]))
    body.append(_line((side_x + 22, top + 352), (side_x + 42, top + 352), COLORS["subtle"], width=2.0, dash="5 4"))
    body.append(_text((side_x + 50, top + 357), "Perfect reliability diagonal", size=13, fill=COLORS["muted"]))
    return _svg(1080, 640, body, title="Selected-list reliability bins")


def render_interval_width() -> str:
    body = _header(
        "Figure 4. Observed band width by display-mass bucket",
        "Descriptive mean 80% Beta uncertainty-band width across public Lists A, B, and C",
    )
    left, top, width, height = 104.0, 104.0, 616.0, 368.0
    buckets = ["ceiling", "5-6", "7-9"]
    grouped = [0.552, 0.193, 0.050]
    ungrouped = [0.452, 0.175, None]
    max_y = 0.60

    body.append(_rect((left, top), (width, height), COLORS["panel"], COLORS["grid"], rx=6))
    for tick in range(5):
        value = tick * 0.15
        y = top + height - (value / max_y) * height
        body.append(_line((left, y), (left + width, y), COLORS["grid"], width=1))
        body.append(_text((left - 14, y + 4), f"{value:.2f}", size=12, fill=COLORS["muted"], anchor="end"))
    body.append(_line((left, top + height), (left + width, top + height), COLORS["ink"], width=1.6))
    body.append(_line((left, top), (left, top + height), COLORS["ink"], width=1.6))

    def point(index: int, value: float) -> tuple[float, float]:
        x = left + 104.0 + index * 204.0
        y = top + height - (value / max_y) * height
        return x, y

    grouped_points = [point(index, value) for index, value in enumerate(grouped)]
    ungrouped_points = [point(index, value) for index, value in enumerate(ungrouped) if value is not None]
    for start, end in pairwise(grouped_points):
        body.append(_line(start, end, COLORS["blue"], width=3.0))
    for start, end in pairwise(ungrouped_points):
        body.append(_line(start, end, COLORS["amber"], width=3.0))

    for index, value in enumerate(grouped):
        x, y = point(index, value)
        body.append(_circle(x, y, 8.5, COLORS["blue"]))
        body.append(_text((x, y - 16), f"{value:.3f}", size=12, weight=700, fill=COLORS["blue"], anchor="middle"))
    for index, value in enumerate(ungrouped):
        if value is None:
            empty_x = left + 104.0 + index * 204.0
            body.append(
                _text(
                    (empty_x, top + height - 8),
                    "ungrouped: empty",
                    size=11,
                    weight=600,
                    fill=COLORS["amber"],
                    anchor="middle",
                )
            )
            continue
        x, y = point(index, value)
        body.append(_circle(x, y, 8.5, COLORS["amber"]))
        body.append(_text((x, y + 26), f"{value:.3f}", size=12, weight=700, fill=COLORS["amber"], anchor="middle"))

    for index, label in enumerate(buckets):
        x = left + 104.0 + index * 204.0
        body.append(_text((x, top + height + 30), label, size=14, weight=600, fill=COLORS["ink"], anchor="middle"))
    body.append(
        _text(
            (left + width / 2, top + height + 64), "Effective display-mass bucket", size=14, weight=600, anchor="middle"
        )
    )
    body.append(
        _text(
            (30, top + height / 2), "Mean 80% uncertainty-band width", size=14, weight=600, anchor="middle", rotate=-90
        )
    )

    side_x = 754.0
    body.append(_card((side_x, top), (336, 368), COLORS["white"], COLORS["border"]))
    body.append(_text((side_x + 22, top + 34), "Series and scope", size=17, weight=700, fill=COLORS["ink"]))
    body.append(_rect((side_x + 22, top + 56), (18, 18), COLORS["blue"], COLORS["blue"], rx=5))
    body.append(_text((side_x + 50, top + 70), "Grouped nodes", size=14, weight=600, fill=COLORS["ink"]))
    body.append(_rect((side_x + 22, top + 88), (18, 18), COLORS["amber"], COLORS["amber"], rx=5))
    body.append(_text((side_x + 50, top + 102), "Ungrouped nodes", size=14, weight=600, fill=COLORS["ink"]))
    body.append(_line((side_x + 22, top + 128), (side_x + 314, top + 128), COLORS["grid"], width=1.2))
    body.extend(
        _wrap(
            [
                "Values are means across public",
                "Lists A, B, and C.",
                "Grouped nodes stay wider at",
                "matched low evidence.",
                "The 7-9 ungrouped bucket is empty",
                "in the public lists.",
                "Descriptive only:",
                "no monotonicity or coverage claim.",
            ],
            side_x + 22,
            top + 158,
            size=13,
            step=23,
        )
    )
    return _svg(1120, 588, body, title="Observed uncertainty-band width by display mass")


def build_assets() -> dict[str, str]:
    return {
        "assurance-architecture.svg": render_assurance_architecture(),
        "bayesian-dag.svg": render_bayesian_dag(),
        "calibration-reliability.svg": render_calibration_reliability(),
        "interval-width-vs-evidence.svg": render_interval_width(),
    }


def write_assets(output_dir: Path, *, check: bool) -> int:
    assets = build_assets()
    output_dir.mkdir(parents=True, exist_ok=True)
    mismatches: list[str] = []
    for name, content in assets.items():
        path = output_dir / name
        if check:
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                mismatches.append(str(path.relative_to(ROOT)))
        else:
            path.write_text(content, encoding="utf-8")
    if mismatches:
        print("Paper figure assets are stale:")
        for path in mismatches:
            print(f"  {path}")
        print("Regenerate with: uv run python scripts/generate_paper_figures.py")
        return 1
    if not check:
        print(f"Wrote {len(assets)} paper figure assets to {output_dir.relative_to(ROOT)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=OUT_DIR)
    parser.add_argument("--check", action="store_true", help="Fail if committed assets differ from generated SVGs.")
    args = parser.parse_args(argv)
    output_dir = args.output_dir if args.output_dir.is_absolute() else ROOT / args.output_dir
    return write_assets(output_dir, check=args.check)


if __name__ == "__main__":
    raise SystemExit(main())
