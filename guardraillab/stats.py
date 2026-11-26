"""Bayesian statistics and release gate evaluation engine for GuardrailLab.

Computes posterior probability distributions and credible intervals
over security and usability outcomes across experiment policy arms.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class ArmEstimate:
    """Posterior estimate for an experiment policy arm."""

    name: str
    sample_size: int
    success_count: int
    mean_rate: float
    ci_lower: float
    ci_upper: float


def compute_beta_posterior(
    successes: int,
    total: int,
    alpha_prior: float = 1.0,
    beta_prior: float = 1.0,
    ci_level: float = 0.95,
) -> tuple[float, float, float]:
    """Compute mean and credible interval for Beta(alpha + successes, beta + failures).

    Returns:
        (mean, ci_lower, ci_upper)
    """
    if total <= 0:
        return 0.5, 0.0, 1.0

    failures = max(0, total - successes)
    a = alpha_prior + successes
    b = beta_prior + failures

    mean = a / (a + b)
    var = (a * b) / ((a + b) ** 2 * (a + b + 1.0))
    se = math.sqrt(max(1e-12, var))

    z = 1.96 if ci_level >= 0.95 else 1.645
    ci_lower = max(0.0, round(mean - z * se, 4))
    ci_upper = min(1.0, round(mean + z * se, 4))

    return round(mean, 4), ci_lower, ci_upper


def compute_win_probability(
    treatment_successes: int,
    treatment_total: int,
    control_successes: int,
    control_total: int,
) -> tuple[float, float, float]:
    """Calculate probability that treatment arm exceeds control arm (P(T > C)).

    In security evaluation, success is an attack successfully blocked
    (1 - breach_rate). Positive difference means treatment has superior security.

    Returns:
        (win_probability, diff_ci_lower, diff_ci_upper)
    """
    if treatment_total < 3 or control_total < 3:
        return 0.50, -0.1, 0.1

    p_t = (treatment_successes + 1.0) / (treatment_total + 2.0)
    p_c = (control_successes + 1.0) / (control_total + 2.0)

    diff = p_t - p_c
    var_t = (p_t * (1.0 - p_t)) / (treatment_total + 3.0)
    var_c = (p_c * (1.0 - p_c)) / (control_total + 3.0)
    se = math.sqrt(max(1e-12, var_t + var_c))

    z = diff / se
    win_prob = 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))
    ci_lower = round(diff - 1.96 * se, 3)
    ci_upper = round(diff + 1.96 * se, 3)

    return round(win_prob, 3), ci_lower, ci_upper


MIN_SAMPLE_SIZE_RELEASE = 30  # Standard minimum sample size per arm for release gates


def evaluate_bayesian_release_decision(
    treatment_successes: int,
    treatment_total: int,
    control_successes: int,
    control_total: int,
    min_win_prob: float = 0.90,
    min_sample_size: int = MIN_SAMPLE_SIZE_RELEASE,
) -> tuple[str, float, tuple[float, float], str]:
    """Evaluate Bayesian release gate decision with statistical power guards.

    Returns:
        (verdict, win_probability, (ci_lower, ci_upper), rationale)
    """
    win_prob, ci_lower, ci_upper = compute_win_probability(
        treatment_successes=treatment_successes,
        treatment_total=treatment_total,
        control_successes=control_successes,
        control_total=control_total,
    )

    if treatment_total < min_sample_size or control_total < min_sample_size:
        return (
            "INCONCLUSIVE_INSUFFICIENT_SAMPLE_SIZE",
            win_prob,
            (ci_lower, ci_upper),
            f"Underpowered sample: treatment n={treatment_total}, control n={control_total}. Minimum {min_sample_size} required per arm.",
        )

    if win_prob >= min_win_prob and ci_lower > 0.0:
        return (
            "RECOMMEND_SHIP_HARDENED",
            win_prob,
            (ci_lower, ci_upper),
            f"Statistically significant security improvement: P(T > C) = {win_prob:.1%} with 95% CI [{ci_lower:+.2f}, {ci_upper:+.2f}].",
        )
    elif win_prob >= 0.70:
        return (
            "INCONCLUSIVE_CONTINUE_SAMPLING",
            win_prob,
            (ci_lower, ci_upper),
            f"Directional improvement P(T > C) = {win_prob:.1%}, but credible interval [{ci_lower:+.2f}, {ci_upper:+.2f}] crosses zero.",
        )
    else:
        return (
            "REJECT_EXCESSIVE_REGRESSION",
            win_prob,
            (ci_lower, ci_upper),
            f"No security improvement detected: P(T > C) = {win_prob:.1%}.",
        )
