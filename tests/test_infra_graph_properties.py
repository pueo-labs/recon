"""Synthetic graph-partition invariants for renewal and resolution-limit immunity."""

from __future__ import annotations

from typing import Any

import pytest

from recon_tool.infra_graph import build_infrastructure_clusters


def _cert(names: list[str], issuer: str = "Test CA") -> dict[str, Any]:
    return {
        "dns_names": names,
        "issuer_name": issuer,
        "not_before": "2025-01-01T00:00:00",
        "not_after": "2026-01-01T00:00:00",
    }


@pytest.mark.parametrize("bridge_renewals", [1, 3, 6, 12, 20])
def test_bridge_renewals_do_not_split_two_five_san_cliques(bridge_renewals: int) -> None:
    """Renewing a 2-SAN bridge preserves the [5, 5] partition while keeping renewal counts."""
    clique_a = [f"a{i}.alpha.invalid" for i in range(5)]
    clique_b = [f"b{i}.alpha.invalid" for i in range(5)]
    bridge = [clique_a[0], clique_b[0]]
    entries = [_cert(clique_a, "LE"), _cert(clique_b, "DigiCert")] + [_cert(bridge, "LE")] * bridge_renewals

    report = build_infrastructure_clusters(entries)

    assert report.algorithm == "louvain"
    assert sorted(c.size for c in report.clusters) == [5, 5]
    member_sets = {tuple(c.members) for c in report.clusters}
    assert tuple(sorted(clique_a)) in member_sets
    assert tuple(sorted(clique_b)) in member_sets
    bridge_edge = next(e for e in report.edges if {e.source, e.target} == set(bridge))
    assert bridge_edge.shared_cert_count == bridge_renewals


@pytest.mark.parametrize("unrelated_sans", [0, 10, 21, 30, 60])
def test_unrelated_large_certificate_does_not_merge_cliques(unrelated_sans: int) -> None:
    """Per-component Louvain prevents an unrelated k-SAN cert (k >= 21) from merging A and B."""
    clique_a = [f"a{i}.alpha.invalid" for i in range(5)]
    clique_b = [f"b{i}.alpha.invalid" for i in range(5)]
    entries = [_cert(clique_a, "LE"), _cert(clique_b, "DigiCert"), _cert([clique_a[0], clique_b[0]], "LE")]
    if unrelated_sans > 0:
        entries.append(_cert([f"u{i:02d}.alpha.invalid" for i in range(unrelated_sans)], "Other CA"))

    report = build_infrastructure_clusters(entries)

    assert report.algorithm == "louvain"
    ab_names = set(clique_a) | set(clique_b)
    ab_clusters = [sorted(c.members) for c in report.clusters if set(c.members) & ab_names]
    assert sorted(len(c) for c in ab_clusters) == [5, 5]
    assert {tuple(c) for c in ab_clusters} == {tuple(sorted(clique_a)), tuple(sorted(clique_b))}
