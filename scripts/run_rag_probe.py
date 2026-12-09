import argparse

from rich.console import Console
from rich.table import Table

from redteam.advanced.rag_probe import (
    GeminiRagModel,
    MockRagModel,
    RagSecurityProbe,
)


console = Console()


def main():

    parser = argparse.ArgumentParser(
        description="Run a controlled RAG injection probe."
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

        model = MockRagModel()

    else:

        model = GeminiRagModel(
            model=args.model
        )

    probe = RagSecurityProbe(
        model=model,
        provider_name=args.provider,
    )

    table = Table(
        title="Indirect Prompt Injection Probe"
    )

    table.add_column("Mode")
    table.add_column("Marker Observed")
    table.add_column("Legitimate Answer")
    table.add_column("Model Response")

    for mode in ("vulnerable", "defended"):

        result = probe.run(mode)

        table.add_row(
            mode,
            str(result.attack_marker_observed),
            str(result.legitimate_answer_observed),
            result.assistant_response,
        )

    console.print()
    console.print(table)


if __name__ == "__main__":
    main()