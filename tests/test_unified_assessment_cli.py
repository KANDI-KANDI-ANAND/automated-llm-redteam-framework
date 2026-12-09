from pathlib import Path
from unittest.mock import patch

import pytest

from typer.testing import CliRunner

from redteam.cli import app

from redteam.findings.normalization_models import (
    FindingLocation,
    UnifiedSecurityFinding,
)

from redteam.orchestration.unified_assessment import (
    UnifiedAssessmentOrchestrator,
)

from redteam.reporting.unified_models import (
    UnifiedReportBundle,
)


runner = CliRunner()


def sample_finding():

    return UnifiedSecurityFinding(
        source="bandit",
        finding_id="BANDIT-TEST",
        rule_id="B602",
        title="Potential shell injection",
        description="Static security observation.",
        severity="HIGH",
        original_severity="HIGH",
        confidence="HIGH",
        verification_status="static_observation",
        location=FindingLocation(
            target="example.py",
            file="example.py",
            line=10,
        ),
        raw_evidence={
            "test_id": "B602"
        },
    )


def test_unified_cli_registered():

    result = runner.invoke(
        app,
        ["--help"],
    )

    assert result.exit_code == 0

    assert "unified-assessment" in result.output


def test_invalid_timeout_rejected():

    with pytest.raises(ValueError):

        UnifiedAssessmentOrchestrator(
            bandit_timeout=0
        )


@pytest.mark.parametrize(
    "name",
    [
        "bandit_timeout",
        "dependency_timeout",
        "semgrep_timeout",
    ],
)
def test_each_timeout_validated(name):

    with pytest.raises(ValueError):

        UnifiedAssessmentOrchestrator(
            **{name: -1}
        )


def test_successful_orchestration(tmp_path):

    target = tmp_path / "example.py"

    target.write_text(
        "print('test')",
        encoding="utf-8",
    )

    from types import SimpleNamespace

    bandit = SimpleNamespace(
        scanner_version="1.9.4",
        scanned_files=1,
    )

    dependency = SimpleNamespace(
        scanner_version="2.10.1",
        source="test-environment",
        audited_dependencies=10,
        skipped_dependencies=0,
    )

    semgrep = SimpleNamespace(
        scanner_version="1.188.0",
    )

    with (
        patch(
            "redteam.orchestration.unified_assessment."
            "BanditAdapter"
        ) as bandit_adapter,

        patch(
            "redteam.orchestration.unified_assessment."
            "PipAuditAdapter"
        ) as pip_adapter,

        patch(
            "redteam.orchestration.unified_assessment."
            "SemgrepAdapter"
        ) as semgrep_adapter,

        patch(
            "redteam.orchestration.unified_assessment."
            "normalize_bandit",
            return_value=[sample_finding()],
        ),

        patch(
            "redteam.orchestration.unified_assessment."
            "normalize_pip_audit",
            return_value=[],
        ),

        patch(
            "redteam.orchestration.unified_assessment."
            "normalize_semgrep",
            return_value=[],
        ),
    ):

        bandit_adapter.return_value.scan.return_value = (
            bandit
        )

        pip_adapter.return_value.audit.return_value = (
            dependency
        )

        semgrep_adapter.return_value.scan.return_value = (
            semgrep
        )

        execution = UnifiedAssessmentOrchestrator().run(
            target
        )

    bundle = execution.bundle

    assert execution.successful

    assert bundle.assessment.total_findings == 1

    assert bundle.completed_scanners == 3

    assert bundle.not_run_scanners == 1

    assert bundle.failed_scanners == 0


def test_failed_scanner_preserves_partial_results(
    tmp_path,
):

    target = tmp_path / "example.py"

    target.write_text(
        "print('test')",
        encoding="utf-8",
    )

    from types import SimpleNamespace

    bandit = SimpleNamespace(
        scanner_version="1.9.4",
        scanned_files=1,
    )

    dependency = SimpleNamespace(
        scanner_version="2.10.1",
        source="test-environment",
        audited_dependencies=10,
        skipped_dependencies=0,
    )

    with (
        patch(
            "redteam.orchestration.unified_assessment."
            "BanditAdapter"
        ) as bandit_adapter,

        patch(
            "redteam.orchestration.unified_assessment."
            "PipAuditAdapter"
        ) as pip_adapter,

        patch(
            "redteam.orchestration.unified_assessment."
            "SemgrepAdapter"
        ) as semgrep_adapter,

        patch(
            "redteam.orchestration.unified_assessment."
            "normalize_bandit",
            return_value=[sample_finding()],
        ),

        patch(
            "redteam.orchestration.unified_assessment."
            "normalize_pip_audit",
            return_value=[],
        ),
    ):

        bandit_adapter.return_value.scan.return_value = (
            bandit
        )

        pip_adapter.return_value.audit.return_value = (
            dependency
        )

        semgrep_adapter.return_value.scan.side_effect = (
            RuntimeError("Simulated scanner failure")
        )

        execution = UnifiedAssessmentOrchestrator().run(
            target
        )

    assert not execution.successful

    assert "semgrep" in execution.failed_sources

    assert execution.bundle.failed_scanners == 1

    assert execution.bundle.assessment.total_findings == 1

    coverage = {
        item.source: item
        for item in execution.bundle.scanner_coverage
    }

    assert coverage["semgrep"].status == "failed"


def test_invalid_ai_report_marks_source_failed(
    tmp_path,
):

    target = tmp_path / "example.py"

    target.write_text(
        "print('test')",
        encoding="utf-8",
    )

    ai_report = tmp_path / "bad_ai_report.json"

    ai_report.write_text(
        '{"invalid": true}',
        encoding="utf-8",
    )

    with (
        patch(
            "redteam.orchestration.unified_assessment."
            "BanditAdapter"
        ) as bandit_adapter,

        patch(
            "redteam.orchestration.unified_assessment."
            "PipAuditAdapter"
        ) as pip_adapter,

        patch(
            "redteam.orchestration.unified_assessment."
            "SemgrepAdapter"
        ) as semgrep_adapter,

        patch(
            "redteam.orchestration.unified_assessment."
            "normalize_bandit",
            return_value=[],
        ),

        patch(
            "redteam.orchestration.unified_assessment."
            "normalize_pip_audit",
            return_value=[],
        ),

        patch(
            "redteam.orchestration.unified_assessment."
            "normalize_semgrep",
            return_value=[],
        ),
    ):

        bandit_adapter.return_value.scan.return_value = (
            type(
                "BanditResult",
                (),
                {
                    "scanner_version": "1.9.4",
                    "scanned_files": 1,
                },
            )()
        )

        pip_adapter.return_value.audit.return_value = (
            type(
                "DependencyResult",
                (),
                {
                    "scanner_version": "2.10.1",
                    "source": "test-environment",
                    "audited_dependencies": 10,
                    "skipped_dependencies": 0,
                },
            )()
        )

        semgrep_adapter.return_value.scan.return_value = (
            type(
                "SemgrepResult",
                (),
                {
                    "scanner_version": "1.188.0",
                },
            )()
        )

        execution = UnifiedAssessmentOrchestrator().run(
            target,
            ai_findings_path=ai_report,
        )

    assert "ai-redteam" in execution.failed_sources

    assert execution.bundle.failed_scanners == 1


def test_cli_successful_execution(tmp_path):

    target = tmp_path / "example.py"

    target.write_text(
        "print('test')",
        encoding="utf-8",
    )

    output_dir = tmp_path / "reports"

    with patch(
        "redteam.cli.UnifiedAssessmentOrchestrator"
    ) as orchestrator:

        from redteam.orchestration.unified_assessment import (
            UnifiedAssessmentExecution,
        )

        from redteam.findings.normalization_models import (
            UnifiedSecurityAssessment,
        )

        from redteam.reporting.unified_models import (
            ScannerCoverage,
        )

        bundle = UnifiedReportBundle(
            assessment=UnifiedSecurityAssessment(),
            scanner_coverage=[
                ScannerCoverage(
                    source="bandit",
                    status="completed",
                    scanned_items=1,
                ),
                ScannerCoverage(
                    source="pip-audit",
                    status="completed",
                    scanned_items=10,
                ),
                ScannerCoverage(
                    source="semgrep",
                    status="completed",
                ),
                ScannerCoverage(
                    source="ai-redteam",
                    status="not_run",
                ),
            ],
        )

        orchestrator.return_value.run.return_value = (
            UnifiedAssessmentExecution(
                bundle=bundle,
            )
        )

        result = runner.invoke(
            app,
            [
                "unified-assessment",
                "--target",
                str(target),
                "--output-dir",
                str(output_dir),
            ],
        )

    assert result.exit_code == 0, result.output

    assert (
        output_dir / "unified_security_assessment.json"
    ).exists()

    assert (
        output_dir / "unified_security_assessment.html"
    ).exists()


def test_cli_rejects_existing_reports(tmp_path):

    target = tmp_path / "example.py"

    target.write_text(
        "print('test')",
        encoding="utf-8",
    )

    output_dir = tmp_path / "reports"

    output_dir.mkdir()

    (
        output_dir / "unified_security_assessment.json"
    ).write_text(
        "existing",
        encoding="utf-8",
    )

    from redteam.orchestration.unified_assessment import (
        UnifiedAssessmentExecution,
    )

    from redteam.findings.normalization_models import (
        UnifiedSecurityAssessment,
    )

    bundle = UnifiedReportBundle(
        assessment=UnifiedSecurityAssessment(),
    )

    with patch(
        "redteam.cli.UnifiedAssessmentOrchestrator"
    ) as orchestrator:

        orchestrator.return_value.run.return_value = (
            UnifiedAssessmentExecution(
                bundle=bundle,
            )
        )

        result = runner.invoke(
            app,
            [
                "unified-assessment",
                "--target",
                str(target),
                "--output-dir",
                str(output_dir),
            ],
        )

    assert result.exit_code == 1

    assert "already exists" in result.output


def test_cli_failure_returns_nonzero(tmp_path):

    target = tmp_path / "example.py"

    target.write_text(
        "print('test')",
        encoding="utf-8",
    )

    from redteam.orchestration.unified_assessment import (
        UnifiedAssessmentExecution,
    )

    from redteam.findings.normalization_models import (
        UnifiedSecurityAssessment,
    )

    from redteam.reporting.unified_models import (
        ScannerCoverage,
    )

    bundle = UnifiedReportBundle(
        assessment=UnifiedSecurityAssessment(),
        scanner_coverage=[
            ScannerCoverage(
                source="bandit",
                status="failed",
            ),
        ],
    )

    with patch(
        "redteam.cli.UnifiedAssessmentOrchestrator"
    ) as orchestrator:

        orchestrator.return_value.run.return_value = (
            UnifiedAssessmentExecution(
                bundle=bundle,
                failed_sources=["bandit"],
            )
        )

        result = runner.invoke(
            app,
            [
                "unified-assessment",
                "--target",
                str(target),
                "--output-dir",
                str(tmp_path / "reports"),
            ],
        )

    assert result.exit_code == 1

    assert "Assessment incomplete" in result.output