# Legacy typing exceptions are owned in docs/typing-exceptions.json.
# pyright: reportUnknownMemberType=none
"""Evidence-responsive uncertainty-band arithmetic for Bayesian output."""

from __future__ import annotations

import math
from functools import lru_cache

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
    return _credible_interval_cached(p, n_eff, width)


@lru_cache(maxsize=4096)
def _credible_interval_cached(p: float, n_eff: float, width: float) -> tuple[float, float]:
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
    """Return the quantile of Beta(alpha, beta) via safeguarded Newton-bisection."""
    if q <= 0.0:
        return 0.0
    if q >= 1.0:
        return 1.0
    log_inv_beta = math.lgamma(alpha + beta) - math.lgamma(alpha) - math.lgamma(beta)
    lo = 0.0
    hi = 1.0
    x = alpha / (alpha + beta)
    if not (lo < x < hi):
        x = 0.5
    prev_width = 1.0
    for step in range(64):
        cdf, pdf = _incomplete_beta_and_pdf(alpha, beta, x, log_inv_beta)
        err = cdf - q
        if err < 0.0:
            lo = x
        elif err > 0.0:
            hi = x
        else:
            return x
        width_now = hi - lo
        if abs(err) <= 1e-15 or width_now <= 1e-15 * max(1e-12, x):
            return 0.5 * (lo + hi) if abs(err) > 1e-15 else x
        force_bisect = (step & 3) == 3 and width_now > 0.5 * prev_width
        if force_bisect:
            prev_width = width_now
            x = 0.5 * (lo + hi)
            continue
        if (step & 3) == 3:
            prev_width = width_now
        if pdf > 0.0 and math.isfinite(pdf):
            candidate = x - err / pdf
            if lo < candidate < hi:
                x = candidate
                continue
        x = 0.5 * (lo + hi)
    return 0.5 * (lo + hi)


def _incomplete_beta_and_pdf(alpha: float, beta: float, x: float, log_inv_beta: float) -> tuple[float, float]:
    """Evaluate (I_x(alpha, beta), Beta PDF at x) sharing one lgamma and density term."""
    if x <= 0.0:
        return (0.0, 0.0)
    if x >= 1.0:
        return (1.0, 0.0)
    log_beta_density = log_inv_beta + alpha * math.log(x) + beta * math.log1p(-x)
    beta_density = math.exp(log_beta_density)
    threshold = (alpha + 1.0) / (alpha + beta + 2.0)
    if x < threshold:
        cdf = beta_density * _beta_continued_fraction(alpha, beta, x) / alpha
    else:
        cdf = 1.0 - beta_density * _beta_continued_fraction(beta, alpha, 1.0 - x) / beta
    denom = x * (1.0 - x)
    pdf = beta_density / denom if denom > 0.0 else 0.0
    return (cdf, pdf)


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
