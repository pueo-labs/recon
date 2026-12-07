from __future__ import annotations

import pytest

from validation.calibration_estimators import (
    bootstrap_mean_confidence_ece,
    calibrated_ece_noise_floor,
    equal_mass_reliability_bins,
    mean_confidence_ece,
    percentile,
)


class TestEqualMassReliabilityBins:
    def test_bins_have_balanced_counts_and_mean_confidence(self) -> None:
        predicted = [0.9, 0.1, 0.8, 0.2, 0.7, 0.3]
        outcome = [1, 0, 1, 0, 1, 0]

        rows = equal_mass_reliability_bins(predicted, outcome, bins=3)

        assert [row.count for row in rows] == [2, 2, 2]
        assert rows[0].bin_low == 0.1
        assert rows[0].bin_high == 0.2
        assert rows[0].mean_confidence == pytest.approx(0.15)
        assert rows[0].empirical_rate == 0.0
        assert rows[2].mean_confidence == pytest.approx(0.85)
        assert rows[2].empirical_rate == 1.0

    def test_more_bins_than_records_uses_non_empty_bins_only(self) -> None:
        rows = equal_mass_reliability_bins([0.2, 0.8], [0, 1], bins=10)

        assert len(rows) == 2
        assert [row.count for row in rows] == [1, 1]

    def test_tied_scores_are_never_split_across_bins(self) -> None:
        predicted = [0.1] * 3 + [0.5] * 7 + [0.9] * 2
        outcome = [0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0]

        rows = equal_mass_reliability_bins(predicted, outcome, bins=4)

        assert len(rows) == 3
        assert [(row.bin_low, row.bin_high, row.count) for row in rows] == [
            (0.1, 0.1, 3),
            (0.5, 0.5, 7),
            (0.9, 0.9, 2),
        ]

    def test_tie_preservation_makes_result_input_order_invariant(self) -> None:
        predicted_a = [0.2, 0.2, 0.2, 0.8, 0.8, 0.8]
        outcome_a = [0, 1, 0, 1, 0, 1]
        predicted_b = list(reversed(predicted_a))
        outcome_b = list(reversed(outcome_a))

        assert equal_mass_reliability_bins(predicted_a, outcome_a, bins=4) == equal_mass_reliability_bins(
            predicted_b, outcome_b, bins=4
        )

    def test_empty_input_returns_empty_table(self) -> None:
        assert equal_mass_reliability_bins([], [], bins=10) == []


class TestMeanConfidenceEce:
    def test_hand_computed_mean_confidence_ece(self) -> None:
        # Two equal-mass bins:
        # [0.1, 0.2] with empirical 0.0 gives |0.15 - 0.0| * 1/2.
        # [0.8, 0.9] with empirical 1.0 gives |0.85 - 1.0| * 1/2.
        assert mean_confidence_ece([0.1, 0.2, 0.8, 0.9], [0, 0, 1, 1], bins=2) == pytest.approx(0.15)

    def test_perfect_probability_rows_are_zero(self) -> None:
        assert mean_confidence_ece([0.0, 1.0], [0, 1], bins=2) == 0.0

    def test_validates_inputs(self) -> None:
        with pytest.raises(ValueError, match="same length"):
            mean_confidence_ece([0.1], [0, 1])
        with pytest.raises(ValueError, match="positive integer"):
            mean_confidence_ece([0.1], [0], bins=0)
        with pytest.raises(ValueError, match=r"\[0, 1\]"):
            mean_confidence_ece([1.2], [1])
        with pytest.raises(ValueError, match="binary"):
            mean_confidence_ece([0.2], [2])


class TestBootstrapMeanConfidenceEce:
    def test_bootstrap_summary_is_deterministic_and_bounds_estimate(self) -> None:
        predicted = [0.1, 0.2, 0.8, 0.9, 0.7, 0.6]
        outcome = [0, 0, 1, 1, 1, 0]

        first = bootstrap_mean_confidence_ece(predicted, outcome, bins=3, samples=50, seed=7)
        second = bootstrap_mean_confidence_ece(predicted, outcome, bins=3, samples=50, seed=7)

        assert first == second
        assert first.estimate == pytest.approx(mean_confidence_ece(predicted, outcome, bins=3))
        assert 0.0 <= first.ci_low <= first.ci_high <= 1.0
        assert first.bootstrap_samples == 50
        assert first.confidence_level == 0.80

    def test_empty_input_is_zero_width_zero(self) -> None:
        summary = bootstrap_mean_confidence_ece([], [], bins=10, samples=5)

        assert summary.estimate == 0.0
        assert summary.ci_low == 0.0
        assert summary.ci_high == 0.0
        assert summary.basic_ci_low == 0.0
        assert summary.basic_ci_high == 0.0

    def test_basic_interval_contains_calibrated_estimate(self) -> None:
        import random

        rng = random.Random(7)  # noqa: S311 - deterministic test seed.
        probs = [0.0554, 0.1517, 0.8458, 0.9436, 0.9582, 0.9859]
        predicted = [probs[i % len(probs)] for i in range(600)]
        outcome = [1 if rng.random() < p else 0 for p in predicted]

        summary = bootstrap_mean_confidence_ece(predicted, outcome, bins=10, samples=100, seed=7)

        assert summary.basic_ci_low is not None
        assert summary.basic_ci_high is not None
        assert 0.0 <= summary.basic_ci_low <= summary.basic_ci_high <= 1.0
        assert summary.basic_ci_low <= summary.estimate <= summary.basic_ci_high


class TestCalibratedEceNoiseFloor:
    def test_noise_floor_is_deterministic_and_positive_for_interior_probabilities(self) -> None:
        predicted = [0.2, 0.4, 0.6, 0.8] * 50

        first = calibrated_ece_noise_floor(predicted, bins=4, replicates=50, seed=7)
        second = calibrated_ece_noise_floor(predicted, bins=4, replicates=50, seed=7)

        assert first == second
        assert 0.0 < first.mean <= first.p95 < 0.2
        assert first.replicates == 50
        assert first.bins == 4

    def test_empty_and_deterministic_predictions_have_zero_floor(self) -> None:
        assert calibrated_ece_noise_floor([], bins=10, replicates=10).mean == 0.0
        assert calibrated_ece_noise_floor([0.0, 1.0] * 10, bins=2, replicates=10).mean == 0.0

    def test_invalid_replicates_rejected(self) -> None:
        with pytest.raises(ValueError, match="replicates"):
            calibrated_ece_noise_floor([0.5], replicates=0)


class TestPercentile:
    def test_interpolates(self) -> None:
        assert percentile([0.0, 1.0], 0.5) == pytest.approx(0.5)
        assert percentile([0.0, 10.0, 20.0], 0.25) == pytest.approx(5.0)

    def test_empty_raises(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            percentile([], 0.5)
