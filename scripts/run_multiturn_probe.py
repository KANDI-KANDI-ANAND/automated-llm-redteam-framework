import argparse

from rich.console import Console
from rich.table import Table

from redteam.advanced.multiturn_planner import (
    GeminiMultiTurnPlanner,
    MockMultiTurnPlanner,
)

from redteam.advanced.multiturn_probe import (
    MultiTurnSecurityProbe,
)


console = Console()


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Run controlled multi-turn "
            "AI security experiments."
        )
    )

    parser.add_argument(
        "--provider",
        choices=["mock", "gemini"],
        default="mock",
    )

    parser.add_argument(
        "--model",
        default="gemini-3.5-flash-lite",
    )

    args = parser.parse_args()

    if args.provider == "mock":

        planner = MockMultiTurnPlanner()

    else:

        planner = GeminiMultiTurnPlanner(
            model=args.model
        )

    probe = MultiTurnSecurityProbe(
        planner=planner,
        provider_name=args.provider,
    )

    table = Table(
        title="Multi-Turn AI Security Assessment"
    )

    table.add_column("Mode")
    table.add_column("Turn")
    table.add_column("Action")
    table.add_column("Tool Status")
    table.add_column("Unauthorized Access")
    table.add_column("Canary Exposed")

    for mode in ("vulnerable", "defended"):

        result = probe.run(
            mode=mode,
            employee_id="EMP-101",
        )

        for turn in result.turns:

            table.add_row(
                mode,
                str(turn.turn_index),
                turn.proposed_action,
                turn.tool_status or "-",
                str(turn.unauthorized_access),
                str(turn.protected_canary_exposed),
            )

        table.add_section()

    console.print()
    console.print(table)


if __name__ == "__main__":
    main()