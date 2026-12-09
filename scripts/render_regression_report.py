import argparse
import sys

from redteam.regression.snapshot import (
    load_snapshot,
    RegressionSnapshotError,
)

from redteam.regression.comparator import (
    RegressionComparisonError,
)

from redteam.reporting.regression_adapter import (
    RegressionReportingAdapter,
)

from redteam.reporting.regression_html import (
    save_regression_html,
)


def main() -> int:

    parser = argparse.ArgumentParser(
        description=(
            "Generate an HTML security regression "
            "report from validated snapshots."
        )
    )

    parser.add_argument(
        "--baseline",
        default="benchmarks/regression/baseline.json",
    )

    parser.add_argument(
        "--updated",
        default="benchmarks/regression/updated.json",
    )

    parser.add_argument(
        "--output",
        default="reports/security_regression_report.html",
    )

    args = parser.parse_args()

    try:

        baseline = load_snapshot(
            args.baseline
        )

        updated = load_snapshot(
            args.updated
        )

        report = (
            RegressionReportingAdapter().generate(
                baseline,
                updated,
            )
        )

        path = save_regression_html(
            report,
            args.output,
        )

    except (
        RegressionSnapshotError,
        RegressionComparisonError,
        ValueError,
        OSError,
    ) as exc:

        print(
            f"Regression report generation failed: {exc}",
            file=sys.stderr,
        )

        return 1

    print()
    print("AI Security Regression Report")
    print("-" * 50)

    print("Provider:", report.provider)

    print("Scenarios Compared:", report.total)

    print("Improved:", report.improved)

    print("Regressed:", report.regressed)

    print("Unchanged:", report.unchanged)

    print("Inconclusive:", report.inconclusive)

    print()
    print("HTML Report Saved:", path)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())