"""Exact, finite sensitivity audit for the isolated declarative policy node.

One experiment varies normalized conditional columns. A separate experiment
fixes the marginal probabilities and varies dependence between the supporting
units. Both keep the prior fixed. Each row can require different parameters.
"""

from __future__ import annotations

from itertools import product
from math import fsum, isclose, prod
from typing import NamedTuple

from recon_tool.bayesian import infer, load_network
from recon_tool.bayesian_models import Node

POLICY = "email_security_policy_enforcing"


class Case(NamedTuple):
    fired: tuple[str, ...]
    masked: tuple[str, ...]
    mass: float
    posterior: float
    lower: float
    upper: float
    display_low: float
    display_high: float


class Unit(NamedTuple):
    name: str
    signals: tuple[str, ...]
    yes: tuple[float, ...]
    no: tuple[float, ...]


class Coupling(NamedTuple):
    """Conditional cells in order both, first only, second only, neither."""

    both: float
    first: float
    second: float
    neither: float

    def likelihood(self, first: int, second: int) -> float:
        """Marginalize missing outcomes. Zero denotes a fired binding."""
        return fsum(
            value for index, value in enumerate(self) if first in (-1, index // 2) and second in (-1, index % 2)
        )


def couplings(a: float, b: float) -> tuple[Coupling, ...]:
    """Frechet endpoints and the independent table at fixed binary marginals."""
    if not (0 <= a <= 1 and 0 <= b <= 1):
        raise ValueError("Expected probability marginals")
    return tuple(Coupling(q, a - q, b - q, max(0.0, 1 - a - b + q)) for q in (max(0.0, a + b - 1), a * b, min(a, b)))


def conditional(prior: float, yes: float, no: float) -> float | None:
    """An impossible observation has no conditional probability."""
    mass = prior * yes + (1 - prior) * no
    return prior * yes / mass if mass > 0 else None


def dependence_range(units: tuple[Unit, ...], outcomes: tuple[int, ...], prior: float) -> tuple[float, float, int]:
    """Evaluate the four extreme joint laws with DMARC conditionally separate."""
    group, first, second = units
    g, a, b = outcomes
    yes = couplings(first.yes[0], second.yes[0])
    no = couplings(first.no[0], second.no[0])
    d_yes, d_no = (group.yes[g], group.no[g]) if g >= 0 else (1.0, 1.0)
    values = [
        conditional(prior, d_yes * y.likelihood(a, b), d_no * n.likelihood(a, b)) for y, n in product(yes[::2], no[::2])
    ]
    possible = [p for p in values if p is not None]
    return min(possible), max(possible), values.count(None)


def policy_units(node: Node) -> tuple[Unit, ...]:
    """Read the categorical and two binary observation units independently."""
    ((group, absent_yes, absent_no),) = node.group_absence
    grouped = tuple(e for e in node.evidence if e.group == group)
    singles = tuple(e for e in node.evidence if e.group is None)
    if len(grouped) != 2 or len(singles) != 2 or len(node.evidence) != 4 or node.missingness != "declarative":
        raise ValueError("Policy observation model changed, review the finite audit")
    categorical = Unit(
        group,
        tuple(e.name for e in grouped),
        (*[e.likelihood_present for e in grouped], absent_yes),
        (*[e.likelihood_absent for e in grouped], absent_no),
    )
    return (
        categorical,
        *(
            Unit(
                e.name,
                (e.name,),
                (e.likelihood_present, 1 - e.likelihood_present),
                (e.likelihood_absent, 1 - e.likelihood_absent),
            )
            for e in singles
        ),
    )


def cell_bounds(column: tuple[float, ...], index: int, delta: float) -> tuple[float, float]:
    """Sharp extrema of one cell after reserving mass for every other outcome."""
    if not 0 <= delta < 1 or not isclose(fsum(column), 1, rel_tol=1e-12) or not all(0 < p < 1 for p in column):
        raise ValueError("Expected a positive probability column and 0 <= delta < 1")
    p = column[index]
    radius = delta * min(p, 1 - p)
    return p - radius, p + radius


def _likelihood(
    units: tuple[Unit, ...], outcomes: tuple[int, ...], delta: float, *, present: bool
) -> tuple[float, float, float]:
    columns = [(unit.yes if present else unit.no, i) for unit, i in zip(units, outcomes, strict=True) if i >= 0]
    bounds = [cell_bounds(col, i, delta) for col, i in columns]
    return prod(col[i] for col, i in columns), prod(lo for lo, _ in bounds), prod(hi for _, hi in bounds)


def audit(delta: float = 0.2, *, dependence: bool = False) -> list[Case]:
    """Enumerate every observable outcome and every channel mask, without sampling."""
    net = load_network()
    node = net.get(POLICY)
    prior = node.prior
    if prior is None or node.parents or any(POLICY in n.parents for n in net.nodes):
        raise ValueError("The direct Bayes reference requires an isolated prior node")
    units = policy_units(node)
    rows: list[Case] = []
    # -1 masks the unit, and the last nonnegative index is observed absence.
    for outcomes in product(*(range(-1, len(u.yes)) for u in units)):
        pairs = tuple(zip(units, outcomes, strict=True))
        fired = tuple(u.signals[i] for u, i in pairs if 0 <= i < len(u.signals))
        masked = tuple(u.name for u, i in pairs if i == -1)
        yes, yes_lo, yes_hi = _likelihood(units, outcomes, delta, present=True)
        no, no_lo, no_hi = _likelihood(units, outcomes, delta, present=False)
        mass = prior * yes + (1 - prior) * no
        posterior = prior * yes / mass
        if dependence:
            lower, upper, _ = dependence_range(units, outcomes, prior)
        else:
            lower = prior * yes_lo / (prior * yes_lo + (1 - prior) * no_hi)
            upper = prior * yes_hi / (prior * yes_hi + (1 - prior) * no_lo)
        result = infer(net, [], fired, masked_units=masked, priors_override={})
        observed = next(p for p in result.posteriors if p.name == POLICY)
        if abs(observed.posterior - posterior) > 0.0000500001:
            raise ValueError(f"Direct Bayes and variable elimination disagree for {fired}, {masked}")
        rows.append(Case(fired, masked, mass, posterior, lower, upper, observed.interval_low, observed.interval_high))
    return rows


if __name__ == "__main__":
    for dependent in (False, True):
        print("Fixed marginals, variable dependence" if dependent else "Independent units, 20% relative changes")
        for case in audit(dependence=dependent):
            print(case)
