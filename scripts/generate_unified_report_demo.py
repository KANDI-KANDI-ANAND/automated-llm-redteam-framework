from pathlib import Path

from redteam.tools.bandit_adapter import (
    BanditAdapter,
)

from redteam.tools.pip_audit_adapter import (
    PipAuditAdapter,
)

from redteam.tools.semgrep_adapter import (
    SemgrepAdapter,
)

from redteam.findings.normalizers import (
    normalize_bandit,
    normalize_pip_audit,
    normalize_semgrep,
)

from redteam.findings.unified_engine import (
    UnifiedFindingsEngine,
)

from redteam.reporting.unified_models import (
    ScannerCoverage,
    UnifiedReportBundle,
)

from redteam.reporting.unified_reports import (
    write_unified_reports,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def main():

    print()
    print("Unified Security Report Generation")
    print("-" * 60)

    bandit_target = (
        PROJECT_ROOT
        / "examples"
        / "bandit_demo"
        / "vulnerable_example.py"
    )

    semgrep_target = (
        PROJECT_ROOT
        / "examples"
        / "semgrep_demo"
    )

    print()
    print("[1/3] Running Bandit...")

    bandit_result = BanditAdapter().scan(
        bandit_target
    )

    print("[2/3] Running pip-audit...")

    dependency_result = PipAuditAdapter().audit()

    print("[3/3] Running Semgrep...")

    semgrep_result = SemgrepAdapter().scan(
        semgrep_target
    )

    findings = []

    findings.extend(
        normalize_bandit(
            bandit_result
        )
    )

    findings.extend(
        normalize_pip_audit(
            dependency_result
        )
    )

    findings.extend(
        normalize_semgrep(
            semgrep_result
        )
    )

    assessment = UnifiedFindingsEngine().generate(
        findings
    )

    bundle = UnifiedReportBundle(
        title="Unified Security Assessment",
        project_name=(
            "Automated LLM Red Teaming "
            "& Security Regression Framework"
        ),
        assessment=assessment,
        scanner_coverage=[
            ScannerCoverage(
                source="bandit",
                status="completed",
                scanner_version=(
                    bandit_result.scanner_version
                ),
                target=str(bandit_target),
                scanned_items=(
                    bandit_result.scanned_files
                ),
                skipped_items=0,
                notes=[
                    "Controlled static-analysis "
                    "demonstration target."
                ],
            ),
            ScannerCoverage(
                source="pip-audit",
                status="completed",
                scanner_version=(
                    dependency_result.scanner_version
                ),
                target=dependency_result.source,
                scanned_items=(
                    dependency_result.audited_dependencies
                ),
                skipped_items=(
                    dependency_result.skipped_dependencies
                ),
                notes=[
                    "Python dependency advisory assessment."
                ],
            ),
            ScannerCoverage(
                source="semgrep",
                status="completed",
                scanner_version=(
                    semgrep_result.scanner_version
                ),
                target=str(semgrep_target),
                scanned_items=None,
                skipped_items=0,
                notes=[
                    "Semgrep completed successfully.",
                    "Exact scanned-file count is not "
                    "exposed by the current adapter.",
                ],
            ),
            ScannerCoverage(
                source="ai-redteam",
                status="not_run",
                notes=[
                    "Phase 10 AI findings were not "
                    "included in this scanner demonstration.",
                ],
            ),
        ],
        limitations=[
            "This report includes intentionally "
            "insecure demonstration source files.",
            "A real Phase 10 AI security assessment "
            "was not executed in this demonstration.",
            "Static findings require security review.",
        ],
    )

    output_dir = (
        PROJECT_ROOT
        / "reports"
        / "unified"
    )

    json_path, html_path = write_unified_reports(
        bundle,
        output_dir,
        filename_prefix=(
            "phase11e_unified_assessment"
        ),
        overwrite=True,
    )

    print()
    print("Report Generation Completed")
    print("-" * 60)

    print(
        "Total Findings:",
        assessment.total_findings,
    )

    print(
        "Completed Scanners:",
        bundle.completed_scanners,
    )

    print(
        "Scanners Not Run:",
        bundle.not_run_scanners,
    )

    print(
        "JSON Report:",
        json_path,
    )

    print(
        "HTML Report:",
        html_path,
    )

    print()
    print(
        "RESULT: UNIFIED REPORTS GENERATED"
    )


if __name__ == "__main__":
    main()