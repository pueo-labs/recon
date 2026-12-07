"""Calibration estimators shared by validation harnesses.

The older validation memos report fixed-width-bin ECE using each bin midpoint as
the representative confidence. That is useful for continuity, but it blends two
things: model error and estimator error from arbitrary bin placement. This module
adds the paper-facing estimator:

1. Sort predictions into approximately equal-mass bins without splitting equal
   score values across bins. Sparse tails therefore do not dominate through
   empty fixed-width intervals, and arbitrary input order cannot change which
   labels accompany a tied score in a bin.
2. Use the in-bin mean confidence, not the bin midpoint.
3. Apply a deterministic naive iid row bootstrap as a sensitivity diagnostic.
   Its percentile range has no coverage interpretation for the selected,
   dependent validation rows.

All functions are pure and aggregate-only. They receive already de-identified
posterior and label lists and never know domain names.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from itertools import pairwise


@dataclass(frozen=True)
class EqualMassBin:
    """One equal-mass reliability bin."""

    bin_low: float
    bin_high: float
    mean_confidence: float
    empirical_rate: float
    count: int


@dataclass(frozen=True)
class CalibratedEceNoiseFloor:
    """Finite-sample ECE noise floor for a perfectly calibrated predictor.

    Simulated by drawing independent Bernoulli(p) outcomes for the observed
    predictions ``p`` and evaluating ``mean_confidence_ece``. Useful for
    distinguishing genuine miscalibration from finite-sample upward bias.
    """

    mean: float
    p95: float
    replicates: int
    bins: int


@dataclass(frozen=True)
class EceBootstrapSummary:
    """ECE estimate plus naive iid row-bootstrap diagnostic ranges.

    Field names retain ``ci_*`` (percentile range) for compatibility with
    recorded artifacts. ``basic_ci_low`` and ``basic_ci_high`` provide the
    first-order bias-corrected basic (reverse-percentile) interval
    ``[2 * estimate - q_hi, 2 * estimate - q_lo]`` clamped to ``[0, 1]`` so
    finite-sample upward bias in resampled ECE does not exclude the point
    estimate. Neither range is a population coverage interval when validation
    rows are clustered or selected.
    """

    estimate: float
    ci_low: float
    ci_high: float
    confidence_level: float
    bootstrap_samples: int
    bins: int
    basic_ci_low: float | None = None
    basic_ci_high: float | None = None


def _validate_inputs(predicted: list[float], outcome: list[int], bins: int) -> None:
    if bins < 1:
        raise ValueError("bins must be a positive integer")
    if len(predicted) != len(outcome):
        raise ValueError("predicted and outcome must have the same length")
    for p in predicted:
        if not 0.0 <= p <= 1.0:
            raise ValueError("predicted probabilities must be in [0, 1]")
    for o in outcome:
        if o not in (0, 1):
            raise ValueError("outcomes must be binary 0 or 1")


def equal_mass_reliability_bins(predicted: list[float], outcome: list[int], bins: int = 10) -> list[EqualMassBin]:
    """Return tie-preserving reliability bins with near-equal counts.

    Records are sorted by posterior, but equal posterior values are indivisible:
    every row at one score stays in the same bin. Boundaries are selected at
    distinct-score group boundaries nearest the cumulative equal-mass targets,
    subject to leaving at least one score group for every remaining bin. The
    result therefore has at most ``bins`` non-empty bins and may have fewer when
    there are fewer distinct scores.
    """
    _validate_inputs(predicted, outcome, bins)
    n = len(predicted)
    if n == 0:
        return []

    pairs = sorted(zip(predicted, outcome, strict=True), key=lambda item: item[0])
    score_groups: list[list[tuple[float, int]]] = []
    for pair in pairs:
        if not score_groups or score_groups[-1][0][0] != pair[0]:
            score_groups.append([])
        score_groups[-1].append(pair)

    bin_count = min(bins, len(score_groups))
    cumulative = [0]
    for group in score_groups:
        cumulative.append(cumulative[-1] + len(group))

    boundaries = [0]
    start = 0
    for bin_index in range(1, bin_count):
        min_end = start + 1
        groups_remaining = bin_count - bin_index
        max_end = len(score_groups) - groups_remaining
        target = bin_index * n / bin_count
        end = min(
            range(min_end, max_end + 1),
            key=lambda candidate: (abs(cumulative[candidate] - target), candidate),
        )
        boundaries.append(end)
        start = end
    boundaries.append(len(score_groups))

    out: list[EqualMassBin] = []
    for start, end in pairwise(boundaries):
        chunk = [pair for group in score_groups[start:end] for pair in group]
        confidences = [p for p, _label in chunk]
        labels = [label for _p, label in chunk]
        out.append(
            EqualMassBin(
                bin_low=confidences[0],
                bin_high=confidences[-1],
                mean_confidence=sum(confidences) / len(confidences),
                empirical_rate=sum(labels) / len(labels),
                count=len(chunk),
            )
        )
    return out


def mean_confidence_ece(predicted: list[float], outcome: list[int], bins: int = 10) -> float:
    """Tie-preserving, approximately equal-mass ECE using mean confidence."""
    table = equal_mass_reliability_bins(predicted, outcome, bins=bins)
    total = len(predicted)
    if total == 0:
        return 0.0
    return sum((row.count / total) * abs(row.mean_confidence - row.empirical_rate) for row in table)


def percentile(values: list[float], q: float) -> float:
    """Linear-interpolation percentile, with ``q`` in ``[0, 1]``."""
    if not values:
        raise ValueError("percentile of empty list")
    if not 0.0 <= q <= 1.0:
        raise ValueError("q must be in [0, 1]")
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = q * (len(ordered) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


def calibrated_ece_noise_floor(
    predicted: list[float],
    *,
    bins: int = 10,
    replicates: int = 200,
    seed: int = 1729,
) -> CalibratedEceNoiseFloor:
    """Estimate the finite-sample ECE noise floor of a perfectly calibrated predictor.

    For each replicate, draws ``outcome[i] ~ Bernoulli(predicted[i])`` and
    computes ``mean_confidence_ece`` on ``predicted``. Returns the mean and
    95th percentile of those simulated ECEs. Empty input returns zeros.
    """
    _validate_inputs(predicted, [0] * len(predicted), bins)
    if replicates < 1:
        raise ValueError("replicates must be a positive integer")
    if not predicted:
        return CalibratedEceNoiseFloor(mean=0.0, p95=0.0, replicates=replicates, bins=bins)
    rng = random.Random(seed)  # noqa: S311 - deterministic calibration baseline.
    draws = [
        mean_confidence_ece(
            predicted,
            [1 if rng.random() < p else 0 for p in predicted],
            bins=bins,
        )
        for _ in range(replicates)
    ]
    return CalibratedEceNoiseFloor(
        mean=sum(draws) / len(draws),
        p95=percentile(draws, 0.95),
        replicates=replicates,
        bins=bins,
    )


def bootstrap_mean_confidence_ece(
    predicted: list[float],
    outcome: list[int],
    *,
    bins: int = 10,
    samples: int = 400,
    confidence_level: float = 0.80,
    seed: int = 1729,
) -> EceBootstrapSummary:
    """Naively row-bootstrap the tie-preserving mean-confidence ECE.

    Returns both the legacy percentile range (``ci_low`` / ``ci_high``) and
    the first-order bias-corrected basic (reverse-percentile) range
    (``basic_ci_low`` / ``basic_ci_high``) under the supplied seed. Resampling
    treats rows as iid and does not account for clustering, shared
    infrastructure, list selection, or repeated organizations. It has no
    coverage interpretation for these validation cohorts. Empty input returns a
    zero-width zero estimate; callers should still report ``n``.
    """
    _validate_inputs(predicted, outcome, bins)
    if samples < 1:
        raise ValueError("samples must be a positive integer")
    if not 0.0 < confidence_level < 1.0:
        raise ValueError("confidence_level must be in (0, 1)")

    estimate = mean_confidence_ece(predicted, outcome, bins=bins)
    n = len(predicted)
    if n == 0:
        return EceBootstrapSummary(
            estimate=0.0,
            ci_low=0.0,
            ci_high=0.0,
            confidence_level=confidence_level,
            bootstrap_samples=samples,
            bins=bins,
            basic_ci_low=0.0,
            basic_ci_high=0.0,
        )

    rng = random.Random(seed)  # noqa: S311 - deterministic validation bootstrap.
    draws: list[float] = []
    for _ in range(samples):
        indices = [rng.randrange(n) for _sample_idx in range(n)]
        draws.append(
            mean_confidence_ece(
                [predicted[i] for i in indices],
                [outcome[i] for i in indices],
                bins=bins,
            )
        )
    tail = (1.0 - confidence_level) / 2.0
    q_low = percentile(draws, tail)
    q_high = percentile(draws, 1.0 - tail)
    basic_low = max(0.0, 2.0 * estimate - q_high)
    basic_high = min(1.0, 2.0 * estimate - q_low)
    return EceBootstrapSummary(
        estimate=estimate,
        ci_low=q_low,
        ci_high=q_high,
        confidence_level=confidence_level,
        bootstrap_samples=samples,
        bins=bins,
        basic_ci_low=min(basic_low, basic_high),
        basic_ci_high=max(basic_low, basic_high),
    )
