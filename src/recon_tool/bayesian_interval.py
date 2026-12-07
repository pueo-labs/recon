# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportUnknownMemberType=none
"""Evidence-responsive uncertainty-band arithmetic for Bayesian output."""

from __future__ import annotations

import math

import deal


def interval_is_ordered(interval: tuple[float, float]) -> bool:
    """Return true when an interval is valid and inside the unit range."""
    low, high = interval
    return 0.0 <= low <= high <= 1.0


@deal.post(interval_is_ordered)  # pyright: ignore[reportUntypedFunctionDecorator]
def credible_interval(posterior: float, n_eff: float, width: float = 0.80) -> tuple[float, float]:
    """Return the model-relative uncertainty band for a posterior.

    Uses the exact central Beta quantile via local incomplete-beta inversion
    across the full (0, 1) domain, widening an endpoint to ``posterior`` only
    when extreme skew puts the equal-tailed quantile past the mean. This avoids
    branch discontinuities while always containing the reported posterior. The
    historical function name is retained for internal compatibility; the result
    is not a Bayesian credible interval over model parameters or a frequentist
    confidence interval.
    """
    if n_eff <= 0:
        return (0.0, 1.0)
    p = _clamp_probability(posterior)
    if width <= 0:
        return (p, p)
    if width >= 1:
        return (0.0, 1.0)
    if p <= 0.0:
        return (0.0, 0.0)
    if p >= 1.0:
        return (1.0, 1.0)
    alpha = p * n_eff
    beta = (1.0 - p) * n_eff
    tail = (1.0 - width) / 2.0
    low = min(beta_ppf(tail, alpha, beta), p)
    high = max(beta_ppf(1.0 - tail, alpha, beta), p)
    return (low, high)


def _clamp_probability(value: float) -> float:
    if value <= 0.0:
        return 0.0
    if value >= 1.0:
        return 1.0
    return value


def beta_ppf(q: float, alpha: float, beta: float) -> float:
    """Return the quantile of Beta(alpha, beta) by monotone bisection."""
    if q <= 0.0:
        return 0.0
    if q >= 1.0:
        return 1.0
    lo = 0.0
    hi = 1.0
    for _ in range(64):
        mid = (lo + hi) / 2.0
        if _regularized_incomplete_beta(alpha, beta, mid) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2.0


def _regularized_incomplete_beta(alpha: float, beta: float, x: float) -> float:
    """Evaluate I_x(alpha, beta) for positive alpha and beta."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_beta_density = (
        math.lgamma(alpha + beta) - math.lgamma(alpha) - math.lgamma(beta) + alpha * math.log(x) + beta * math.log1p(-x)
    )
    beta_density = math.exp(log_beta_density)
    threshold = (alpha + 1.0) / (alpha + beta + 2.0)
    if x < threshold:
        return beta_density * _beta_continued_fraction(alpha, beta, x) / alpha
    return 1.0 - beta_density * _beta_continued_fraction(beta, alpha, 1.0 - x) / beta


def _beta_continued_fraction(alpha: float, beta: float, x: float) -> float:
    """Evaluate the continued fraction used by the incomplete beta."""
    min_float = 1e-300
    qab = alpha + beta
    qap = alpha + 1.0
    qam = alpha - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < min_float:
        d = min_float
    d = 1.0 / d
    h = d
    for iteration in range(1, 200):
        double_iteration = 2 * iteration
        aa = iteration * (beta - iteration) * x / ((qam + double_iteration) * (alpha + double_iteration))
        d = 1.0 + aa * d
        if abs(d) < min_float:
            d = min_float
        c = 1.0 + aa / c
        if abs(c) < min_float:
            c = min_float
        d = 1.0 / d
        h *= d * c

        aa = -((alpha + iteration) * (qab + iteration) * x) / ((alpha + double_iteration) * (qap + double_iteration))
        d = 1.0 + aa * d
        if abs(d) < min_float:
            d = min_float
        c = 1.0 + aa / c
        if abs(c) < min_float:
            c = min_float
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 3e-14:
            break
    return h
