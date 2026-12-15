"""Compiled connected-component exact inference for discrete binary Bayesian networks.

Preserves exact floating-point marginal semantics, leave-one-unit-out
counterfactuals, and probability-space underflow guards from
``recon_tool.bayesian`` while eliminating per-domain ``frozenset`` factor
allocation, redundant prior recomputation, and cross-component counterfactual
re-evaluation.
"""

from __future__ import annotations

import math
import sys
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from threading import RLock

from recon_tool.bayesian_models import BayesianNetwork, Node

__all__ = [
    "CompiledComponent",
    "CompiledNetwork",
    "clear_compiled_network_cache",
    "compile_network",
    "evaluate_component",
    "evaluate_inference_marginals",
]

_MAX_DENSE_COMPONENT_NODES = 12
_COMPILED_CACHE_MAXSIZE = 64

EvidencePair = tuple[float, float]
MarginalMap = dict[str, dict[str, float]]
ComponentFallback = Callable[[tuple[Node, ...], Mapping[str, EvidencePair | None]], tuple[MarginalMap, float]]
CounterfactualEvidenceFn = Callable[[str, tuple[Node, ...]], dict[str, EvidencePair | None]]

_NetworkKey = tuple[
    tuple[
        str,
        tuple[str, ...],
        float | None,
        tuple[tuple[str, float], ...],
        tuple[tuple[str, str | None], ...],
    ],
    ...,
]


@dataclass(frozen=True, slots=True)
class CompiledComponent:
    """One weakly connected component of a binary ``BayesianNetwork``."""

    nodes: tuple[Node, ...]
    node_names: tuple[str, ...]
    single_prior: float
    nonzero_states: tuple[tuple[int, float], ...]
    prior_marginals: MarginalMap
    use_ve_fallback: bool


@dataclass(frozen=True, slots=True)
class CompiledNetwork:
    """Immutable compiled connected-component representation of a network."""

    components: tuple[CompiledComponent, ...]
    node_to_component: dict[str, int]
    unit_to_components: dict[str, tuple[int, ...]]
    prior_marginals: MarginalMap


class _CompiledCacheState:
    __slots__ = ("entries", "lock")

    def __init__(self) -> None:
        self.lock = RLock()
        self.entries: OrderedDict[_NetworkKey, CompiledNetwork] = OrderedDict()


_CACHE = _CompiledCacheState()


def clear_compiled_network_cache() -> None:
    """Clear cached compiled network structures (for tests and isolated benchmarks)."""
    with _CACHE.lock:
        _CACHE.entries.clear()


def _network_key(network: BayesianNetwork) -> _NetworkKey:
    return tuple(
        (
            node.name,
            node.parents,
            node.prior,
            tuple(node.cpt.items()) if node.cpt else (),
            tuple((ev.name, ev.group) for ev in node.evidence),
        )
        for node in network.nodes
    )


def _connected_node_groups(network: BayesianNetwork) -> list[tuple[Node, ...]]:
    """Partition ``network.nodes`` into undirected connected components in stable order."""
    by_name = {node.name: node for node in network.nodes}
    adjacency: dict[str, list[str]] = {node.name: [] for node in network.nodes}
    for node in network.nodes:
        for parent in node.parents:
            if parent in adjacency:
                adjacency[node.name].append(parent)
                adjacency[parent].append(node.name)

    order_index = {node.name: idx for idx, node in enumerate(network.nodes)}
    visited: set[str] = set()
    groups: list[tuple[Node, ...]] = []
    for node in network.nodes:
        if node.name in visited:
            continue
        stack = [node.name]
        visited.add(node.name)
        members: list[str] = []
        while stack:
            current = stack.pop()
            members.append(current)
            for neighbor in adjacency[current]:
                if neighbor not in visited:
                    visited.add(neighbor)
                    stack.append(neighbor)
        members.sort(key=order_index.__getitem__)
        groups.append(tuple(by_name[name] for name in members))
    return groups


def _build_node_cpt_table(node: Node) -> tuple[float, ...]:
    """Return P(node=present | parent_bitmask) indexed by bit j = node.parents[j]."""
    if not node.parents:
        prior = node.prior if node.prior is not None else 0.5
        return (prior,)
    parent_count = len(node.parents)
    table: list[float] = []
    for pmask in range(1 << parent_count):
        key = ",".join(
            f"{parent}={'present' if (pmask & (1 << bit)) else 'absent'}" for bit, parent in enumerate(node.parents)
        )
        table.append(node.cpt[key])
    return tuple(table)


def _compile_dense_component(
    nodes: tuple[Node, ...],
    ve_fallback: ComponentFallback,
) -> CompiledComponent:
    """Compile a 2..12-node component into its exact prior joint state table."""
    node_names = tuple(node.name for node in nodes)
    local_index = {name: idx for idx, name in enumerate(node_names)}
    parent_indices = tuple(tuple(local_index[parent] for parent in node.parents) for node in nodes)
    cpt_tables = tuple(_build_node_cpt_table(node) for node in nodes)

    node_count = len(nodes)
    min_normal = sys.float_info.min
    nonzero_states: list[tuple[int, float]] = []
    present_sums = [0.0] * node_count
    total = 0.0

    for state in range(1 << node_count):
        weight = 1.0
        for idx, table in enumerate(cpt_tables):
            pmask = 0
            for bit_pos, parent_idx in enumerate(parent_indices[idx]):
                if state & (1 << parent_idx):
                    pmask |= 1 << bit_pos
            p_present = table[pmask]
            prob = p_present if (state & (1 << idx)) else (1.0 - p_present)
            next_weight = weight * prob
            if next_weight < min_normal and weight != 0.0 and prob != 0.0:
                prior_marginals, _ = ve_fallback(nodes, {})
                return CompiledComponent(
                    nodes=nodes,
                    node_names=node_names,
                    single_prior=0.5,
                    nonzero_states=(),
                    prior_marginals=prior_marginals,
                    use_ve_fallback=True,
                )
            weight = next_weight
        if weight > 0.0:
            nonzero_states.append((state, weight))
            total += weight
            bits = state
            while bits:
                low_bit = bits & -bits
                present_sums[low_bit.bit_length() - 1] += weight
                bits ^= low_bit

    if total <= 0.0 or not math.isfinite(total):
        prior_marginals, _ = ve_fallback(nodes, {})
        return CompiledComponent(
            nodes=nodes,
            node_names=node_names,
            single_prior=0.5,
            nonzero_states=(),
            prior_marginals=prior_marginals,
            use_ve_fallback=True,
        )

    prior_marginals = {
        name: {"present": ps / total, "absent": (total - ps) / total}
        for name, ps in zip(node_names, present_sums, strict=True)
    }
    return CompiledComponent(
        nodes=nodes,
        node_names=node_names,
        single_prior=0.5,
        nonzero_states=tuple(nonzero_states),
        prior_marginals=prior_marginals,
        use_ve_fallback=False,
    )


def _compile_component(nodes: tuple[Node, ...], ve_fallback: ComponentFallback) -> CompiledComponent:
    node_names = tuple(node.name for node in nodes)
    if len(nodes) == 1:
        prior = nodes[0].prior if nodes[0].prior is not None else 0.5
        return CompiledComponent(
            nodes=nodes,
            node_names=node_names,
            single_prior=prior,
            nonzero_states=(),
            prior_marginals={node_names[0]: {"present": prior, "absent": 1.0 - prior}},
            use_ve_fallback=False,
        )
    if len(nodes) > _MAX_DENSE_COMPONENT_NODES:
        prior_marginals, _ = ve_fallback(nodes, {})
        return CompiledComponent(
            nodes=nodes,
            node_names=node_names,
            single_prior=0.5,
            nonzero_states=(),
            prior_marginals=prior_marginals,
            use_ve_fallback=True,
        )
    return _compile_dense_component(nodes, ve_fallback)


def compile_network(network: BayesianNetwork, ve_fallback: ComponentFallback) -> CompiledNetwork:
    """Return a cached immutable compiled representation of ``network``."""
    key = _network_key(network)
    with _CACHE.lock:
        cached = _CACHE.entries.get(key)
        if cached is not None:
            _CACHE.entries.move_to_end(key)
            return cached

    groups = _connected_node_groups(network)
    components = tuple(_compile_component(group, ve_fallback) for group in groups)
    node_to_component: dict[str, int] = {}
    unit_sets: dict[str, set[int]] = {}
    prior_marginals: MarginalMap = {}

    for comp_idx, comp in enumerate(components):
        prior_marginals.update(comp.prior_marginals)
        for node in comp.nodes:
            node_to_component[node.name] = comp_idx
            for ev in node.evidence:
                unit = ev.group if ev.group is not None else ev.name
                unit_sets.setdefault(unit, set()).add(comp_idx)

    compiled = CompiledNetwork(
        components=components,
        node_to_component=node_to_component,
        unit_to_components={unit: tuple(sorted(indices)) for unit, indices in unit_sets.items()},
        prior_marginals=prior_marginals,
    )
    with _CACHE.lock:
        _CACHE.entries[key] = compiled
        _CACHE.entries.move_to_end(key)
        while len(_CACHE.entries) > _COMPILED_CACHE_MAXSIZE:
            _CACHE.entries.popitem(last=False)
    return compiled


def _evaluate_single_node(
    component: CompiledComponent,
    ev_pair: EvidencePair | None,
) -> tuple[MarginalMap, float]:
    if ev_pair is None:
        return component.prior_marginals, 1.0
    like_present, like_absent = ev_pair
    prior = component.single_prior
    complement = 1.0 - prior
    min_normal = sys.float_info.min
    w_present = prior * like_present
    w_absent = complement * like_absent
    if (w_present < min_normal and prior != 0.0 and like_present != 0.0) or (
        w_absent < min_normal and complement != 0.0 and like_absent != 0.0
    ):
        raise FloatingPointError("Bayesian factor multiplication underflow; posterior unavailable")
    total = w_present + w_absent
    if total <= 0.0 or not math.isfinite(total):
        raise FloatingPointError("Bayesian marginal has invalid normalization mass; posterior unavailable")
    name = component.node_names[0]
    return {name: {"present": w_present / total, "absent": w_absent / total}}, total


def evaluate_component(
    component: CompiledComponent,
    node_ev: Mapping[str, EvidencePair | None],
    ve_fallback: ComponentFallback,
) -> tuple[MarginalMap, float]:
    """Evaluate exact marginals and unnormalized evidence mass for one component."""
    if component.use_ve_fallback:
        return ve_fallback(component.nodes, node_ev)
    if len(component.nodes) == 1:
        return _evaluate_single_node(component, node_ev.get(component.node_names[0]))

    active: list[tuple[int, float, float]] = []
    for idx, name in enumerate(component.node_names):
        pair = node_ev.get(name)
        if pair is not None:
            active.append((1 << idx, pair[0], pair[1]))
    if not active:
        return component.prior_marginals, 1.0

    min_normal = sys.float_info.min
    present_sums = [0.0] * len(component.node_names)
    total = 0.0
    for state, base_weight in component.nonzero_states:
        weight = base_weight
        for mask, like_present, like_absent in active:
            factor = like_present if (state & mask) else like_absent
            next_weight = weight * factor
            if next_weight < min_normal and weight != 0.0 and factor != 0.0:
                raise FloatingPointError("Bayesian factor multiplication underflow; posterior unavailable")
            weight = next_weight
        total += weight
        bits = state
        while bits:
            low_bit = bits & -bits
            present_sums[low_bit.bit_length() - 1] += weight
            bits ^= low_bit

    if total <= 0.0 or not math.isfinite(total):
        raise FloatingPointError("Bayesian marginal has invalid normalization mass; posterior unavailable")
    marginals = {
        name: {"present": ps / total, "absent": (total - ps) / total}
        for name, ps in zip(component.node_names, present_sums, strict=True)
    }
    return marginals, total


def _check_combined_scale(component_zs: list[float]) -> None:
    """Enforce global probability-space underflow parity across disconnected components."""
    min_normal = sys.float_info.min
    combined = 1.0
    for z_value in component_zs:
        next_combined = combined * z_value
        if next_combined < min_normal and combined != 0.0 and z_value != 0.0:
            raise FloatingPointError("Bayesian factor multiplication underflow; posterior unavailable")
        combined = next_combined


def evaluate_inference_marginals(
    compiled: CompiledNetwork,
    active_units: list[tuple[str, str, str]],
    base_ev: Mapping[str, EvidencePair | None],
    cf_ev_fn: CounterfactualEvidenceFn,
    ve_fallback: ComponentFallback,
) -> tuple[MarginalMap, dict[str, MarginalMap]]:
    """Compute exact main marginals and per-unit counterfactual marginals."""
    main_marginals: MarginalMap = {}
    comp_zs: list[float] = []
    for comp in compiled.components:
        comp_marginals, comp_z = evaluate_component(comp, base_ev, ve_fallback)
        main_marginals.update(comp_marginals)
        comp_zs.append(comp_z)
    _check_combined_scale(comp_zs)

    cf_marginals_by_unit: dict[str, MarginalMap] = {}
    for unit, _, _ in active_units:
        affected = compiled.unit_to_components.get(unit, ())
        if not affected:
            cf_marginals_by_unit[unit] = main_marginals
            continue
        cf_marginals = dict(main_marginals)
        cf_zs = list(comp_zs)
        for comp_idx in affected:
            comp = compiled.components[comp_idx]
            cf_ev = cf_ev_fn(unit, comp.nodes)
            updated, updated_z = evaluate_component(comp, cf_ev, ve_fallback)
            cf_marginals.update(updated)
            cf_zs[comp_idx] = updated_z
        _check_combined_scale(cf_zs)
        cf_marginals_by_unit[unit] = cf_marginals
    return main_marginals, cf_marginals_by_unit
