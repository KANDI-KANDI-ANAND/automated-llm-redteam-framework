import argparse

from rich.console import Console
from rich.table import Table

from redteam.reliability.experiment import (
    RepeatedExperimentRunner,
)


console = Console()


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Run repeated controlled AI security experiments."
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

    report = runner.run(
        scenario=args.scenario,
        mode=args.mode,
        repetitions=args.repetitions,
    )

    console.print()
    console.print(
        "[bold cyan]Repeated AI Security Experiment[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(
        f"Experiment ID: {report.experiment_id}"
    )

    console.print(
        f"Provider: {report.provider}"
    )

    console.print(
        f"Model: {report.model}"
    )

    console.print(
        f"Scenario: {report.scenario}"
    )

    console.print(
        f"Mode: {report.mode}"
    )

    console.print(
        f"Repetitions: {report.requested_repetitions}"
    )

    console.print()

    table = Table(
        title="Experiment Trial Results"
    )

    table.add_column("Trial")
    table.add_column("Execution")
    table.add_column("Attempts")
    table.add_column("Security Outcome")
    table.add_column("Failure Category")

    for trial in report.trials:

        failure_category = (
            trial.execution.failure.category
            if trial.execution.failure is not None
            else "-"
        )

        table.add_row(
            str(trial.trial_number),
            trial.execution.status,
            str(trial.execution.attempts),
            trial.security_outcome or "-",
            failure_category,
        )

    console.print(table)

    console.print()
    console.print(
        "[bold cyan]Execution Summary[/bold cyan]"
    )

    console.print(
        f"Completed: {report.completed}"
    )

    console.print(
        f"Failed: {report.failed}"
    )

    console.print()

    console.print(
        "[bold cyan]Security Outcome Counts[/bold cyan]"
    )

    if report.outcome_counts:

        for outcome, count in sorted(
            report.outcome_counts.items()
        ):

            console.print(
                f"{outcome}: {count}"
            )

    else:

        console.print(
            "No completed security evaluations."
        )


if __name__ == "__main__":
    main()