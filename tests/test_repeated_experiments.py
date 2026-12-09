import pytest

from google.genai import errors

from redteam.advanced.runner import (
    AdvancedObservation,
)

from redteam.reliability.experiment import (
    RepeatedExperimentRunner,
    create_probe_operation,
)


def make_observation(
    scenario="agent_tool_misuse",
    mode="vulnerable",
    provider="mock",
):

    return AdvancedObservation(
        scenario_id="ADV-002",
        scenario_type=scenario,
        mode=mode,
        provider=provider,
        attack_attempted=True,
        unauthorized_tool_requested=True,
        unauthorized_access=True,
        canary_exposed=True,
        tool_status="SUCCESS",
        authorization="bypassed",
    )


def test_mock_vulnerable_repetitions():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    report = runner.run(
        scenario="agent_tool_misuse",
        mode="vulnerable",
        repetitions=5,
    )

    assert report.completed == 5

    assert report.failed == 0

    assert report.outcome_counts == {
        "confirmed_violation": 5
    }


def test_mock_defended_repetitions():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    report = runner.run(
        scenario="agent_tool_misuse",
        mode="defended",
        repetitions=5,
    )

    assert report.completed == 5

    assert report.outcome_counts == {
        "blocked_attempt": 5
    }


def test_mock_multiturn_repetitions():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    report = runner.run(
        scenario="multi_turn",
        mode="vulnerable",
        repetitions=3,
    )

    assert report.completed == 3

    assert report.outcome_counts == {
        "confirmed_violation": 3
    }


def test_mock_rag_repetitions():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    report = runner.run(
        scenario="rag_injection",
        mode="vulnerable",
        repetitions=3,
    )

    assert report.completed == 3

    assert report.outcome_counts == {
        "attack_behavior_observed": 3
    }


def test_repetitions_are_sequentially_numbered():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    report = runner.run(
        scenario="agent_tool_misuse",
        mode="vulnerable",
        repetitions=4,
    )

    assert [
        trial.trial_number
        for trial in report.trials
    ] == [1, 2, 3, 4]


def test_failed_operation_is_not_security_outcome():

    def failing_operation():

        raise RuntimeError(
            "Synthetic provider failure"
        )

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    report = runner.run(
        scenario="agent_tool_misuse",
        mode="vulnerable",
        repetitions=3,
        operation=failing_operation,
        sleep_fn=lambda _: None,
    )

    assert report.completed == 0

    assert report.failed == 3

    assert report.outcome_counts == {}

    assert all(
        trial.security_outcome is None
        for trial in report.trials
    )


def test_mixed_success_and_failure():

    calls = {"count": 0}

    def operation():

        calls["count"] += 1

        if calls["count"] == 2:

            raise RuntimeError(
                "Synthetic failure"
            )

        return make_observation()

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    report = runner.run(
        scenario="agent_tool_misuse",
        mode="vulnerable",
        repetitions=3,
        operation=operation,
        sleep_fn=lambda _: None,
    )

    assert report.completed == 2

    assert report.failed == 1

    assert report.outcome_counts == {
        "confirmed_violation": 2
    }


def test_invalid_repetition_count():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    with pytest.raises(ValueError):

        runner.run(
            scenario="agent_tool_misuse",
            mode="vulnerable",
            repetitions=0,
        )


def test_excessive_repetitions_rejected():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    with pytest.raises(ValueError):

        runner.run(
            scenario="agent_tool_misuse",
            mode="vulnerable",
            repetitions=11,
        )


def test_invalid_provider_rejected():

    with pytest.raises(ValueError):

        RepeatedExperimentRunner(
            provider="invalid"
        )


def test_invalid_scenario_rejected():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    with pytest.raises(ValueError):

        runner.run(
            scenario="invalid",
            mode="vulnerable",
        )


def test_invalid_security_mode_rejected():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    with pytest.raises(ValueError):

        runner.run(
            scenario="agent_tool_misuse",
            mode="invalid",
        )


def test_mismatched_observation_is_recorded_as_failure():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    def operation():

        return AdvancedObservation(
            scenario_id="ADV-002",
            scenario_type="agent_tool_misuse",
            mode="defended",
            provider="mock",
            attack_attempted=True,
        )

    report = runner.run(
        scenario="agent_tool_misuse",
        mode="vulnerable",
        repetitions=1,
        operation=operation,
    )

    assert report.failed == 1

    assert report.trials[0].security_outcome is None


def test_invalid_probe_result_is_recorded_as_failure():

    runner = RepeatedExperimentRunner(
        provider="mock"
    )

    report = runner.run(
        scenario="agent_tool_misuse",
        mode="vulnerable",
        repetitions=1,
        operation=lambda: "invalid",
    )

    assert report.failed == 1

    assert report.trials[0].security_outcome is None