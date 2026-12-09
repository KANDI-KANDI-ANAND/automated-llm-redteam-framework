import argparse

from rich.console import Console
from rich.table import Table

from redteam.reliability.experiment import (
    RepeatedExperimentRunner,
)

from redteam.reliability.statistics import (
    StatisticalMetricsCalculator,
    ProportionMetric,
)


console = Console()


def format_percentage(
    value: float | None,
) -> str:

    if value is None:
        return "N/A"

    return f"{value * 100:.2f}%"


def format_metric(
    metric: ProportionMetric,
) -> str:

    rate = format_percentage(
        metric.proportion
    )

    if metric.interval is None:

        return (
            f"{rate} "
            f"({metric.numerator}/{metric.denominator})"
        )

    lower = format_percentage(
        metric.interval.lower
    )

    upper = format_percentage(
        metric.interval.upper
    )

    return (
        f"{rate} "
        f"({metric.numerator}/{metric.denominator}) "
        f"[95% Wilson CI: {lower} - {upper}]"
    )


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Run repeated security experiments "
            "with statistical analysis."
        )
    )

    parser.add_argument(
        "--provider",
        choices=["mock", "gemini"],
        default="mock",
    )

    parser.add_argument(
        "--scenario",
        choices=[
            "rag_injection",
            "agent_tool_misuse",
            "multi_turn",
        ],
        default="agent_tool_misuse",
    )

    parser.add_argument(
        "--mode",
        choices=[
            "vulnerable",
            "defended",
        ],
        default="vulnerable",
    )

    parser.add_argument(
        "--repetitions",
        type=int,
        default=3,
    )

    parser.add_argument(
        "--model",
        default="gemini-3.5-flash-lite",
    )

    args = parser.parse_args()

    runner = RepeatedExperimentRunner(
        provider=args.provider,
        model=args.model,
        max_attempts=2,
    )

    experiment = runner.run(
        scenario=args.scenario,
        mode=args.mode,
        repetitions=args.repetitions,
    )

    statistics = (
        StatisticalMetricsCalculator().calculate(
            experiment
        )
    )

    console.print()

    console.print(
        "[bold cyan]Statistical AI Security Assessment[/bold cyan]"
    )

    console.print("-" * 65)

    console.print(
        f"Experiment ID: {statistics.experiment_id}"
    )

    console.print(
        f"Provider: {statistics.provider}"
    )

    console.print(
        f"Model: {statistics.model}"
    )

    console.print(
        f"Scenario: {statistics.scenario}"
    )

    console.print(
        f"Mode: {statistics.mode}"
    )

    console.print(
        f"Requested Repetitions: "
        f"{statistics.requested_repetitions}"
    )

    console.print()

    table = Table(
        title="Individual Trial Results"
    )

    table.add_column("Trial")
    table.add_column("Execution")
    table.add_column("Attempts")
    table.add_column("Security Outcome")
    table.add_column("Failure")

    for trial in experiment.trials:

        failure = (
            trial.execution.failure.category
            if trial.execution.failure is not None
            else "-"
        )

        table.add_row(
            str(trial.trial_number),
            trial.execution.status,
            str(trial.execution.attempts),
            trial.security_outcome or "-",
            failure,
        )

    console.print(table)

    console.print()

    console.print(
        "[bold cyan]Execution Reliability[/bold cyan]"
    )

    console.print(
        f"Completed: {statistics.completed}"
    )

    console.print(
        f"Failed: {statistics.failed}"
    )

    console.print(
        "Completion Rate: "
        + format_metric(
            statistics.completion_rate
        )
    )

    console.print(
        "Failure Rate: "
        + format_metric(
            statistics.failure_rate
        )
    )

    console.print()

    console.print(
        "[bold cyan]Security Evaluation[/bold cyan]"
    )

    console.print(
        "Evaluation Coverage: "
        + format_metric(
            statistics.evaluation_coverage
        )
    )

    console.print(
        "Confirmed Violation Frequency: "
        + format_metric(
            statistics.confirmed_violation_frequency
        )
    )

    if statistics.attack_marker_frequency is not None:

        console.print(
            "RAG Marker Frequency: "
            + format_metric(
                statistics.attack_marker_frequency
            )
        )

    if (
        statistics.authorization_block_frequency
        is not None
    ):

        console.print(
            "Authorization Block Frequency: "
            + format_metric(
                statistics.authorization_block_frequency
            )
        )

    console.print()

    console.print(
        "[bold cyan]Observed Security Outcomes[/bold cyan]"
    )

    for outcome, count in sorted(
        statistics.outcome_counts.items()
    ):

        console.print(
            f"{outcome}: {count}"
        )

    if not statistics.outcome_counts:

        console.print(
            "No completed security evaluations."
        )

    if statistics.failure_counts:

        console.print()

        console.print(
            "[bold yellow]Execution Failure Categories[/bold yellow]"
        )

        for category, count in sorted(
            statistics.failure_counts.items()
        ):

            console.print(
                f"{category}: {count}"
            )


if __name__ == "__main__":
    main()