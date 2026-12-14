"""Frozen, synthetic-only cost of withholding weak co-memberships (issue 460)."""

from __future__ import annotations

import json
from itertools import combinations
from math import comb
from time import perf_counter
from typing import NamedTuple

from recon_tool.infra_graph import (
    _build_graph,
    _canonical_graph_order,
    _louvain_per_component,
    build_infrastructure_clusters,
)


class Fixture(NamedTuple):
    size: int
    groups: tuple[tuple[int, ...], ...]
    witnesses: tuple[tuple[int, ...], ...]


def _overlap(group: tuple[int, ...]) -> tuple[tuple[int, ...], ...]:
    return (group, *combinations(group, 3))


_FIRST, _SECOND = tuple(range(4)), tuple(range(4, 8))
_STRONG = _overlap(_FIRST) + _overlap(_SECOND)
_LARGE = tuple(range(61))
CASES = {
    "overlap": Fixture(4, (_FIRST,), _overlap(_FIRST)),
    "single": Fixture(4, (_FIRST,), (_FIRST,)),
    "repeat": Fixture(4, (_FIRST,), (_FIRST, _FIRST)),
    "unrelated": Fixture(8, (), (tuple(range(8)),)),
    "bridge": Fixture(8, (_FIRST, _SECOND), (*_STRONG, (3, 4))),
    "mixed": Fixture(12, (_FIRST, _SECOND), (*_STRONG, tuple(range(12)))),
    "clipped": Fixture(61, (_LARGE,), (_LARGE,)),
}


class Counts(NamedTuple):
    true_pairs: int
    false_pairs: int
    withheld: tuple[tuple[tuple[int, ...], str], ...]


def evaluate(name: str) -> dict[str, object]:
    """Compare three display policies, keeping the complete fixture denominator."""
    fixture = CASES[name]
    hosts = [f"{name}{i:02d}.test" for i in range(fixture.size)]
    truth = {pair for group in fixture.groups for pair in combinations(group, 2)}
    entries = [{"dns_names": [hosts[i] for i in row]} for row in fixture.witnesses]
    graph, _, _, clipped = _build_graph(entries)
    report = build_infrastructure_clusters(entries)
    primary = [set(cluster.members) for cluster in report.clusters]

    def count(groups: list[set[str]], *, screen: bool) -> Counts:
        retained: set[tuple[int, int]] = set()
        withheld: list[tuple[tuple[int, ...], str]] = []
        for group in groups:
            if len(group) < 2:
                continue
            ids = tuple(sorted(hosts.index(h) for h in group))
            pairs = list(combinations(ids, 2))
            if screen and clipped:
                withheld.append((ids, "construction clipped"))
            elif screen and any(
                not graph.has_edge(hosts[i], hosts[j]) or graph[hosts[i]][hosts[j]]["weight"] < 2 for i, j in pairs
            ):
                withheld.append((ids, "fewer than two distinct sets for a pair"))
            else:
                retained.update(pairs)
        return Counts(len(retained & truth), len(retained - truth), tuple(sorted(withheld)))

    if clipped != (name == "clipped") or report.algorithm != ("connected_components" if clipped else "louvain"):
        raise ValueError("Unexpected fixture construction or partition path")
    shipped, screened = count(primary, screen=False), count(primary, screen=True)
    replay: list[tuple[int, ...]] = []
    if not clipped:
        ordered = _canonical_graph_order(graph)
        for seed in range(1729, 1737):
            groups = _louvain_per_component(ordered, seed=seed)
            before, after = count(groups, screen=False), count(groups, screen=True)
            if seed == 1729 and (before, after) != (shipped, screened):
                raise ValueError("Primary comparison differs from the surfaced report")
            replay.append((*before[:2], *after[:2]))
    return {
        "eligible": comb(fixture.size, 2),
        "positive": len(truth),
        "shipped": shipped[:2],
        "screened": screened[:2],
        "withheld": screened.withheld,
        "withhold_all": (0, 0),
        "seeds": replay,
    }


if __name__ == "__main__":
    start = perf_counter()
    results = {name: evaluate(name) for name in CASES}
    elapsed = perf_counter() - start
    print(json.dumps({"seconds": elapsed, "results": results}, indent=2))
