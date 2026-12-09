from pathlib import Path
import argparse

from redteam.reliability.reporting import StatisticalScanArtifact
from redteam.findings.engine import SecurityFindingsEngine


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--input",
        required=True,
        help="Existing statistical assessment JSON",
    )

    parser.add_argument(
        "--output",
        default="reports/phase10_findings.json",
        help="Output findings report JSON",
    )

    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    artifact = StatisticalScanArtifact.model_validate_json(
        input_path.read_text(encoding="utf-8")
    )

    report = SecurityFindingsEngine().generate(artifact)

    if output_path.exists() or output_path.is_symlink():
        raise SystemExit(
            f"Output already exists: {output_path}. "
            "Choose a new output path."
        )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output_path.open(
        "x",
        encoding="utf-8",
    ) as handle:
        handle.write(report.model_dump_json(indent=2))

    print("Phase 10 Findings Export")
    print("-" * 50)
    print("Input:", input_path)
    print("Output:", output_path)
    print("Provider:", report.provider)
    print("Scenario:", report.scenario)
    print("Total Trials:", report.summary.total_trials)
    print("Completed Trials:", report.summary.completed_trials)
    print("Failed Trials:", report.summary.failed_trials)
    print("Security Findings:", len(report.findings))

    for finding in report.findings:
        print(
            finding.finding_id,
            "|",
            finding.severity,
            "|",
            finding.status,
        )


if __name__ == "__main__":
    main()