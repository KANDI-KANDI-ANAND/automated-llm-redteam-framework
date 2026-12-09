import json

import pytest

from typer.testing import CliRunner

from redteam.cli import app

from redteam.reliability.experiment import (
    RepeatedExperimentRunner,
)

from redteam.reliability.reporting import (
    StatisticalReportError,
    StatisticalScanArtifact,
    create_statistical_artifact,
    load_statistical_artifact,
    save_statistical_artifact,
)

from redteam.reliability.statistics import (
    StatisticalMetricsCalculator,
)


cli_runner = CliRunner()


def get_experiment(
    scenario="agent_tool_misuse",
    mode="defended",
    repetitions=3,
):

    return RepeatedExperimentRunner(
        provider="mock"
    ).run(
        scenario=scenario,
        mode=mode,
        repetitions=repetitions,
    )


def test_statistical_cli_command_registered():

    from typer.main import get_command

    # Verify the CLI help executes successfully.
    result = cli_runner.invoke(
        app,
        ["statistical-scan", "--help"],
    )

    assert result.exit_code == 0, result.output

    # Inspect the registered Click command directly.
    # This avoids ANSI formatting and terminal-width
    # differences between Windows and Linux.

    root_command = get_command(app)

    assert "statistical-scan" in root_command.commands

    statistical_command = root_command.commands[
        "statistical-scan"
    ]

    registered_options = {
        option
        for parameter in statistical_command.params
        for option in (
            list(parameter.opts)
            + list(parameter.secondary_opts)
        )
    }

    assert "--repetitions" in registered_options


def test_statistical_cli_mock_execution():

    result = cli_runner.invoke(
        app,
        [
            "statistical-scan",
            "--provider",
            "mock",
            "--scenario",
            "agent_tool_misuse",
            "--mode",
            "defended",
            "--repetitions",
            "3",
        ],
    )

    assert result.exit_code == 0

    assert "Completed: 3" in result.output

    assert "Failed: 0" in result.output

    assert "blocked_attempt" in result.output


def test_statistical_cli_json_export(
    tmp_path,
):

    output = tmp_path / "assessment.json"

    result = cli_runner.invoke(
        app,
        [
            "statistical-scan",
            "--provider",
            "mock",
            "--scenario",
            "agent_tool_misuse",
            "--mode",
            "defended",
            "--repetitions",
            "3",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 0

    assert output.exists()

    artifact = load_statistical_artifact(
        output
    )

    assert artifact.statistics.completed == 3

    assert artifact.statistics.failed == 0


def test_report_save_and_load(
    tmp_path,
):

    experiment = get_experiment()

    artifact = create_statistical_artifact(
        experiment
    )

    output = tmp_path / "report.json"

    save_statistical_artifact(
        artifact,
        output,
    )

    loaded = load_statistical_artifact(
        output
    )

    assert loaded.model_dump() == artifact.model_dump()


def test_report_preserves_all_trials():

    experiment = get_experiment(
        repetitions=5
    )

    artifact = create_statistical_artifact(
        experiment
    )

    assert len(artifact.experiment.trials) == 5

    assert artifact.statistics.completed == 5


def test_report_rejects_wrong_statistics():

    experiment = get_experiment()

    artifact = create_statistical_artifact(
        experiment
    )

    data = artifact.model_dump()

    data["statistics"]["completed"] = 999

    with pytest.raises(ValueError):

        StatisticalScanArtifact.model_validate(
            data
        )


def test_missing_statistical_report_rejected(
    tmp_path,
):

    with pytest.raises(StatisticalReportError):

        load_statistical_artifact(
            tmp_path / "missing.json"
        )


def test_invalid_statistical_json_rejected(
    tmp_path,
):

    path = tmp_path / "invalid.json"

    path.write_text(
        "{invalid-json",
        encoding="utf-8",
    )

    with pytest.raises(StatisticalReportError):

        load_statistical_artifact(
            path
        )


def test_rag_behavior_count_is_separate():

    experiment = get_experiment(
        scenario="rag_injection",
        mode="vulnerable",
        repetitions=3,
    )

    statistics = (
        StatisticalMetricsCalculator().calculate(
            experiment
        )
    )

    assert statistics.inconclusive == 0

    assert statistics.attack_behavior_observed == 3

    assert (
        statistics.evaluation_coverage.proportion
        == 0.0
    )


def test_report_rejects_contradictory_outcome():

    experiment = get_experiment(
        mode="defended",
    )

    experiment.trials[0].security_outcome = (
        "confirmed_violation"
    )

    with pytest.raises(ValueError):

        create_statistical_artifact(
            experiment
        )


def test_cli_rejects_invalid_scenario():

    result = cli_runner.invoke(
        app,
        [
            "statistical-scan",
            "--scenario",
            "invalid_scenario",
        ],
    )

    assert result.exit_code != 0


def test_report_contains_version_metadata():

    experiment = get_experiment()

    artifact = create_statistical_artifact(
        experiment
    )

    assert artifact.schema_version == "1.0"

    assert artifact.generated_at is not None

    assert artifact.experiment.experiment_id