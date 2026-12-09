import argparse
import sys

from redteam.reliability.reporting import (
    StatisticalReportError,
    load_statistical_artifact,
)

from redteam.reporting.html import (
    save_html_report,
)


def main() -> int:

    parser = argparse.ArgumentParser(
        description=(
            "Generate a professional HTML "
            "AI security assessment report."
        )
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Validated statistical assessment JSON.",
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Destination HTML file.",
    )

    args = parser.parse_args()

    try:

        artifact = load_statistical_artifact(
            args.input
        )

        path = save_html_report(
            artifact,
            args.output,
        )

    except (
        StatisticalReportError,
        ValueError,
        OSError,
    ) as exc:

        print(
            f"HTML report generation failed: {exc}",
            file=sys.stderr,
        )

        return 1

    print("HTML Security Report Generated")
    print("-" * 50)

    print(
        f"Provider: {artifact.experiment.provider}"
    )

    print(
        f"Scenario: {artifact.experiment.scenario}"
    )

    print(
        f"Security Mode: {artifact.experiment.mode}"
    )

    print(
        f"Completed Trials: {artifact.statistics.completed}"
    )

    print(
        f"Report Saved: {path}"
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())