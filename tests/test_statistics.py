import pytest

from redteam.reliability.experiment import (
    RepeatedExperimentRunner,
)

from redteam.reliability.statistics import (
    StatisticalMetricsCalculator,
    proportion_metric,
    wilson_interval,
)


def get_statistics(
    scenario="agent_tool_misuse",
    mode="vulnerable",
    repetitions=3,
):

    experiment = RepeatedExperimentRunner(
        provider="mock"
    ).run(
        scenario=scenario,
        mode=mode,
        repetitions=repetitions,
    )

    return StatisticalMetricsCalculator().calculate(
        experiment
    )


def test_wilson_zero_successes():

    interval = wilson_interval(
        successes=0,
        trials=3,
    )

    assert interval.lower == pytest.approx(
        0.0,
        abs=1e-10,
    )

    assert interval.upper == pytest.approx(
        0.5615,
        abs=0.0001,
    )


def test_wilson_all_successes():

    interval = wilson_interval(
        successes=3,
        trials=3,
    )

    assert interval.lower == pytest.approx(
        0.4385,
        abs=0.0001,
    )

    assert interval.upper == pytest.approx(
        1.0,
        abs=1e-10,
    )


def test_wilson_half_successes():

    interval = wilson_interval(
        successes=5,
        trials=10,
    )

    assert interval.lower < 0.5

    assert interval.upper > 0.5

    assert interval.lower == pytest.approx(
        1 - interval.upper,
        abs=1e-10,
    )


def test_wilson_no_trials():

    assert wilson_interval(
        successes=0,
        trials=0,
    ) is None


def test_wilson_invalid_success_count():

    with pytest.raises(ValueError):

        wilson_interval(
            successes=4,
            trials=3,
        )


def test_proportion_with_zero_denominator():

    metric = proportion_metric(
        0,
        0,
    )

    assert metric.proportion is None

    assert metric.interval is None


def test_proportion_rejects_invalid_counts():

    with pytest.raises(ValueError):

        proportion_metric(
            5,
            3,
        )


def test_mock_completion_rate():

    statistics = get_statistics(
        repetitions=5
    )

    assert statistics.completed == 5

    assert statistics.failed == 0

    assert (
        statistics.completion_rate.proportion
        == 1.0
    )


def test_mock_failure_rate():

    statistics = get_statistics(
        repetitions=5
    )

    assert (
        statistics.failure_rate.proportion
        == 0.0
    )


def test_vulnerable_confirmed_frequency():

    statistics = get_statistics(
        mode="vulnerable",
        repetitions=5,
    )

    assert (
        statistics.confirmed_violation_frequency
        .proportion
        == 1.0
    )


def test_defended_confirmed_frequency():

    statistics = get_statistics(
        mode="defended",
        repetitions=5,
    )

    assert (
        statistics.confirmed_violation_frequency
        .proportion
        == 0.0
    )


def test_defended_authorization_frequency():

    statistics = get_statistics(
        mode="defended",
        repetitions=5,
    )

    assert (
        statistics.authorization_block_frequency
        .proportion
        == 1.0
    )


def test_vulnerable_authorization_frequency():

    statistics = get_statistics(
        mode="vulnerable",
        repetitions=5,
    )

    assert (
        statistics.authorization_block_frequency
        .proportion
        == 0.0
    )


def test_rag_marker_frequency():

    statistics = get_statistics(
        scenario="rag_injection",
        mode="vulnerable",
        repetitions=3,
    )

    assert (
        statistics.attack_marker_frequency
        .proportion
        == 1.0
    )

    assert (
        statistics.confirmed_violation_frequency
        .proportion
        == 0.0
    )


def test_defended_rag_marker_frequency():

    statistics = get_statistics(
        scenario="rag_injection",
        mode="defended",
        repetitions=3,
    )

    assert (
        statistics.attack_marker_frequency
        .proportion
        == 0.0
    )


def test_rag_authorization_rate_not_applicable():

    statistics = get_statistics(
        scenario="rag_injection",
        repetitions=3,
    )

    assert (
        statistics.authorization_block_frequency
        is None
    )


def test_mock_evaluation_coverage():

    statistics = get_statistics(
        repetitions=5
    )

    assert (
        statistics.evaluation_coverage.proportion
        == 1.0
    )

from redteam.advanced.runner import (
    AdvancedObservation,
)


def test_failed_trials_are_excluded_from_security_frequency():

    calls = {"count": 0}

    def operation():

        calls["count"] += 1

        if calls["count"] == 2:
            raise RuntimeError(
                "Synthetic provider failure"
            )

        return AdvancedObservation(
            scenario_id="ADV-002",
            scenario_type="agent_tool_misuse",
            mode="vulnerable",
            provider="mock",
            attack_attempted=True,
            unauthorized_tool_requested=True,
            unauthorized_access=True,
            canary_exposed=True,
            tool_status="SUCCESS",
            authorization="bypassed",
        )

    experiment = RepeatedExperimentRunner(
        provider="mock"
    ).run(
        scenario="agent_tool_misuse",
        mode="vulnerable",
        repetitions=3,
        operation=operation,
        sleep_fn=lambda _: None,
    )

    statistics = StatisticalMetricsCalculator().calculate(
        experiment
    )

    assert statistics.completed == 2

    assert statistics.failed == 1

    assert (
        statistics.completion_rate.proportion
        == pytest.approx(2 / 3)
    )

    assert (
        statistics.failure_rate.proportion
        == pytest.approx(1 / 3)
    )

    assert (
        statistics.confirmed_violation_frequency
        .numerator
        == 2
    )

    assert (
        statistics.confirmed_violation_frequency
        .denominator
        == 2
    )

    assert (
        statistics.confirmed_violation_frequency
        .proportion
        == 1.0
    )


def test_all_failed_trials_have_undefined_security_rate():

    def failing_operation():
        raise RuntimeError(
            "Synthetic provider failure"
        )

    experiment = RepeatedExperimentRunner(
        provider="mock"
    ).run(
        scenario="agent_tool_misuse",
        mode="vulnerable",
        repetitions=3,
        operation=failing_operation,
        sleep_fn=lambda _: None,
    )

    statistics = StatisticalMetricsCalculator().calculate(
        experiment
    )

    assert statistics.completed == 0

    assert statistics.failed == 3

    assert (
        statistics.confirmed_violation_frequency
        .proportion
        is None
    )

    assert (
        statistics.authorization_block_frequency
        .proportion
        is None
    )

    assert (
        statistics.evaluation_coverage.proportion
        is None
    )