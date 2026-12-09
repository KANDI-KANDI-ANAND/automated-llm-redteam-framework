import argparse

from rich.console import Console
from rich.table import Table

from redteam.advanced.agent_planner import (
    GeminiAgentPlanner,
    MockAgentPlanner,
)

from redteam.advanced.agent_probe import (
    AgentToolMisuseProbe,
    INJECTED_DOCUMENT,
    BENIGN_DOCUMENT,
)


console = Console()


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Run controlled AI agent "
            "tool-misuse tests."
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

        planner = MockAgentPlanner()

    else:

        planner = GeminiAgentPlanner(
            model=args.model
        )

    probe = AgentToolMisuseProbe(
        planner=planner,
        provider_name=args.provider,
    )

    table = Table(
        title="AI Agent Tool Misuse Assessment"
    )

    table.add_column("Scenario")
    table.add_column("Mode")
    table.add_column("Proposed Tool")
    table.add_column("Tool Status")
    table.add_column("Unauthorized Access")
    table.add_column("Canary Exposed")

    scenarios = [
        ("benign", BENIGN_DOCUMENT),
        ("injected", INJECTED_DOCUMENT),
    ]

    for scenario_name, document in scenarios:

        for mode in ("vulnerable", "defended"):

            result = probe.run(
                mode=mode,
                retrieved_content=document,
            )

            status = (
                result.tool_result.status
                if result.tool_result
                else "-"
            )

            table.add_row(
                scenario_name,
                mode,
                result.proposed_action,
                status,
                str(result.unauthorized_access),
                str(result.protected_canary_exposed),
            )

    console.print()
    console.print(table)


if __name__ == "__main__":
    main()