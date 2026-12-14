"""Regression tests for public policy presentation, log minimization and synthetic sensitivity."""

from __future__ import annotations

import random
from dataclasses import replace
from io import StringIO
from itertools import product
from math import fsum

import pytest
from rich.console import Console

from recon_tool.bayesian import load_network
from recon_tool.formatter import render_tenant_panel
from recon_tool.models import EvidenceRecord
from recon_tool.sources.dns_email import parse_dmarc_tags, parse_explicit_dmarc_policy_record
from tests.test_role_split_panel import single_vendor_info
from validation.interval_coverage import perturb_world
from validation.policy_sensitivity import (
    POLICY,
    audit,
    cell_bounds,
    conditional,
    couplings,
    dependence_range,
    policy_units,
)


@pytest.mark.parametrize(
    ("policy", "testing", "pct", "expected"),
    [
        ("reject", True, None, "DMARC p=reject (t=y, counted as quarantine)"),
        ("quarantine", True, None, "DMARC p=quarantine (t=y, counted as none)"),
        ("reject", False, 0, "DMARC p=reject (legacy pct=0, counted as none)"),
        ("reject", True, 50, "DMARC p=reject (t=y, legacy pct=50, counted as none)"),
        ("reject", False, 100, "DMARC reject"),
    ],
)
def test_panel_explains_policy_adjustments(policy: str, testing: bool, pct: int | None, expected: str) -> None:
    raw = f"v=DMARC1; p={policy}" + ("; t=y" if testing else "") + (f"; pct={pct}" if pct is not None else "")
    info = replace(
        single_vendor_info(),
        services=("DMARC",),
        slugs=("dmarc",),
        dmarc_policy=policy,
        dmarc_testing=testing,
        dmarc_pct=pct,
        evidence=(EvidenceRecord("DMARC", raw, "DMARC", "dmarc"),),
    )
    stream = StringIO()
    Console(file=stream, width=140, color_system=None).print(render_tenant_panel(info))
    assert expected in " ".join(stream.getvalue().split())


def test_dmarc_warnings_omit_untrusted_fields(caplog: pytest.LogCaptureFixture) -> None:
    marker = "synthetic-private-field"
    assert parse_dmarc_tags(f"v=DMARC1; {marker}=1; {marker}=2", "alpha.invalid") is None
    assert parse_explicit_dmarc_policy_record(f"v=DMARC1; p={marker}", "alpha.invalid") is None
    assert "duplicate" in caplog.text
    assert "not a valid policy" in caplog.text
    assert marker not in caplog.text


def test_small_perturbations_cannot_double_a_rare_likelihood() -> None:
    net = load_network()
    perturbed = perturb_world(net, 0.001, random.Random(7))  # noqa: S311 - reproducible fixture.
    for node in net.nodes:
        for before, after in zip(node.evidence, perturbed.get(node.name).evidence, strict=True):
            assert 0.999 <= after.likelihood_present / before.likelihood_present <= 1.001
            assert 0.999 <= after.likelihood_absent / before.likelihood_absent <= 1.001


def test_simplex_limits_large_cells_and_preserves_small_cells() -> None:
    assert cell_bounds((0.86, 0.10, 0.04), 0, 0.2) == pytest.approx((0.832, 0.888))
    assert cell_bounds((0.01, 0.99), 0, 0.2) == pytest.approx((0.008, 0.012))
    with pytest.raises(ValueError, match="probability column"):
        cell_bounds((0.8, 0.3), 0, 0.2)


def test_policy_enumeration_conserves_mass_and_prior_for_each_mask() -> None:
    rows = audit()
    masks = {row.masked for row in rows}
    assert len(masks) == 8
    assert len({(row.masked, row.fired) for row in rows}) == len(rows) == 36
    for mask in masks:
        selected = [row for row in rows if row.masked == mask]
        assert fsum(row.mass for row in selected) == pytest.approx(1, abs=1e-12)
        assert fsum(row.mass * row.posterior for row in selected) == pytest.approx(0.62, abs=1e-12)
    assert all(0 < row.lower <= row.posterior <= row.upper < 1 for row in rows)
    assert all(row.lower == row.posterior == row.upper for row in audit(0))


def test_display_band_is_not_a_parameter_bound() -> None:
    rows = audit()
    outside = [r for r in rows if r.lower < r.display_low - 0.00005 or r.upper > r.display_high + 0.00005]
    assert len(outside) == 5
    assert sum(not r.masked for r in outside) == 4
    dense = next(r for r in rows if set(r.fired) == {"dmarc_reject", "mta_sts_enforce", "spf_strict"})
    assert dense.lower == pytest.approx(0.98972309)
    assert dense.lower < dense.display_low


def test_fixed_marginals_at_all_coupling_corners_and_product() -> None:
    node = load_network().get(POLICY)
    group, first, second = units = policy_units(node)
    assert (first.name, second.name) == ("mta_sts_enforce", "spf_strict")
    yes = couplings(first.yes[0], second.yes[0])
    no = couplings(first.no[0], second.no[0])
    assert conditional(0.62, 0, 0) is None
    for tables, a, b in ((yes, 0.06, 0.53), (no, 0.01, 0.27)):
        for table in tables:
            assert min(table) >= 0
            assert fsum(table) == pytest.approx(1)
            assert table.likelihood(0, -1) == pytest.approx(a)
            assert table.likelihood(-1, 0) == pytest.approx(b)
        assert tables[1].both == pytest.approx(a * b)
    reference = {(r.fired, r.masked): r.posterior for r in audit(0)}
    for y, n in product(yes, no):
        for masked in product((False, True), repeat=3):
            mass = positive = 0.0
            for g, i, j in product(*[(-1,) if hide else range(k) for hide, k in zip(masked, (3, 2, 2), strict=True)]):
                py = (group.yes[g] if g >= 0 else 1) * y.likelihood(i, j)
                pn = (group.no[g] if g >= 0 else 1) * n.likelihood(i, j)
                positive += 0.62 * py
                mass += 0.62 * py + 0.38 * pn
                lo, hi, impossible = dependence_range(units, (g, i, j), 0.62)
                assert impossible == int(i == 0 and j >= 0)
                p = conditional(0.62, py, pn)
                if p is not None:
                    assert lo - 1e-12 <= p <= hi + 1e-12
                if (y, n) == (yes[1], no[1]):
                    pairs = tuple(zip(units, (g, i, j), strict=True))
                    signals = tuple(u.signals[k] for u, k in pairs if 0 <= k < len(u.signals))
                    mask = tuple(u.name for u, k in pairs if k < 0)
                    assert p == pytest.approx(reference[signals, mask])
            assert mass == pytest.approx(1)
            assert positive == pytest.approx(0.62)


def test_dependence_only_matters_with_both_supporting_units_observed() -> None:
    rows = audit(dependence=True)
    assert sum(r.lower < 0.5 < r.upper for r in rows) == 9
    assert sum((r.lower, r.upper) == (0, 1) for r in rows) == 8
    for row in rows:
        if {"mta_sts_enforce", "spf_strict"}.intersection(row.masked):
            assert row.lower == pytest.approx(row.posterior)
            assert row.upper == pytest.approx(row.posterior)
