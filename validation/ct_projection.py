"""Frozen offline witness-removal comparison for issue 459. No input or collection."""

from __future__ import annotations

import json
from itertools import combinations
from math import comb
from typing import Literal

import networkx as nx

from recon_tool.infra_graph import _louvain_partition, build_infrastructure_clusters

Arm = Literal["unit", "fixed", "incidence"]
Witness = tuple[str, ...]
Pair = tuple[str, str]
ARMS: tuple[Arm, ...] = ("unit", "fixed", "incidence")
HOSTS = tuple(f"h{i:02d}.invalid" for i in range(12))
A, B = HOSTS[:3], HOSTS[3:6]
BASE = (HOSTS, A, B)
CASES = {"base": BASE, "repeat_H": (*BASE, HOSTS), "without_A": (HOSTS, B), "without_H": (A, B)}
TRUTH = frozenset(pair for group in (A, B) for pair in combinations(group, 2))


def graph_for(witnesses: tuple[Witness, ...], arm: Arm) -> nx.Graph[str]:
    """One vertex per host, plus one per distinct witness in the incidence arm."""
    graph: nx.Graph[str] = nx.Graph()
    graph.add_nodes_from(HOSTS)
    for index, names in enumerate(sorted({tuple(sorted(set(row))) for row in witnesses})):
        if arm == "incidence":
            graph.add_weighted_edges_from((host, f"w{index}", 1.0) for host in names)
            continue
        mass = 1.0 if arm == "unit" else 1.0 / comb(len(names), 2)
        for u, v in combinations(names, 2):
            previous = float(graph[u][v]["weight"]) if graph.has_edge(u, v) else 0.0
            graph.add_edge(u, v, weight=previous + mass)
    return graph


def nominations(witnesses: tuple[Witness, ...], arm: Arm) -> set[Pair]:
    """Count host co-membership only. Isolates cannot nominate a pair."""
    groups, _, _ = _louvain_partition(graph_for(witnesses, arm))
    pairs = {pair for group in groups for pair in combinations(sorted(group.intersection(HOSTS)), 2)}
    if arm == "unit":
        shipped = build_infrastructure_clusters([{"dns_names": list(row)} for row in witnesses])
        public = {pair for cluster in shipped.clusters for pair in combinations(cluster.members, 2)}
        if shipped.algorithm != "louvain" or pairs != public:
            raise ValueError("Unit arm diverges from the shipped fixture partition")
    return pairs


def balanced_splits() -> list[tuple[Witness, ...]]:
    """Fix host zero in the first triple to enumerate each unordered split once."""
    return [
        (HOSTS, (HOSTS[0], *others), tuple(h for h in HOSTS[1:6] if h not in others))
        for others in combinations(HOSTS[1:6], 2)
    ]


def _counts(pairs: set[Pair]) -> tuple[int, int]:
    return len(pairs & TRUTH), len(pairs - TRUTH)


def _pair_ids(pairs: set[Pair]) -> list[str]:
    return [f"{HOSTS.index(u)}-{HOSTS.index(v)}" for u, v in sorted(pairs)]


def compare(arm: Arm) -> dict[str, object]:
    """Report exact synthetic pair deltas and occurrence-level provenance."""
    baseline = nominations(BASE, arm)
    result: dict[str, object] = {}
    for case, witnesses in CASES.items():
        pairs = nominations(witnesses, arm)
        result[case] = {
            "true_false": _counts(pairs),
            "added": _pair_ids(pairs - baseline),
            "lost": _pair_ids(baseline - pairs),
            "support": {
                label: {
                    "occurrences": witnesses.count(row),
                    "pairs": _pair_ids(pairs.intersection(combinations(row, 2))),
                }
                for label, row in zip(("H", "A", "B"), BASE, strict=True)
                if row in witnesses
            },
        }
    result["degree_reference_true_false"] = [_counts(nominations(rows, arm)) for rows in balanced_splits()]
    return result


if __name__ == "__main__":
    print(json.dumps({arm: compare(arm) for arm in ARMS}, indent=2))
