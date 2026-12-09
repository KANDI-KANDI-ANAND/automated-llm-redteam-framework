from unittest.mock import patch

from typer.testing import CliRunner

from redteam.cli import app

from redteam.tools.pip_audit_adapter import (
    PipAuditExecutionError,
)

from redteam.tools.pip_audit_models import (
    DependencyAuditResult,
)


runner = CliRunner()


def make_clean_result():

    return DependencyAuditResult(
        scanner_version="2.10.1",
        source="test-environment",
        return_code=0,
        dependencies=[
            {
                "name": "requests",
                "version": "2.32.5",
                "vulns": [],
            }
        ],
        fixes=[],
    )


def make_vulnerable_result():

    return DependencyAuditResult(
        scanner_version="2.10.1",
        source="test-environment",
        return_code=1,
        dependencies=[
            {
                "name": "example-package",
                "version": "1.0.0",
                "vulns": [
                    {
                        "id": "PYSEC-TEST-001",
                        "aliases": [],
                        "fix_versions": ["1.0.1"],
                    }
                ],
            }
        ],
        fixes=[],
    )


def test_dependency_audit_command_registered():

    result = runner.invoke(
        app,
        ["--help"],
    )

    assert result.exit_code == 0

    assert "dependency-audit" in result.output


def test_clean_dependency_audit_cli():

    with patch(
        "redteam.cli.PipAuditAdapter",
    ) as adapter:

        adapter.return_value.audit.return_value = (
            make_clean_result()
        )

        result = runner.invoke(
            app,
            ["dependency-audit"],
        )

    assert result.exit_code == 0, result.output

    assert "Known Vulnerabilities: 0" in result.output
    assert "Audited Dependencies: 1" in result.output
    assert "no known vulnerabilities" in result.output.lower()


def test_vulnerable_dependency_audit_cli():

    with patch(
        "redteam.cli.PipAuditAdapter",
    ) as adapter:

        adapter.return_value.audit.return_value = (
            make_vulnerable_result()
        )

        result = runner.invoke(
            app,
            ["dependency-audit"],
        )

    assert result.exit_code == 0, result.output

    assert "Known Vulnerabilities: 1" in result.output
    assert "PYSEC-TEST-001" in result.output
    assert "1.0.1" in result.output


def test_scanner_failure_cli():

    with patch(
        "redteam.cli.PipAuditAdapter",
    ) as adapter:

        adapter.return_value.audit.side_effect = (
            PipAuditExecutionError(
                "Simulated scanner failure"
            )
        )

        result = runner.invoke(
            app,
            ["dependency-audit"],
        )

    assert result.exit_code == 1

    assert "Dependency audit failed" in result.output
    assert "Simulated scanner failure" in result.output


def test_skipped_dependencies_cli():

    audit = DependencyAuditResult(
        scanner_version="2.10.1",
        source="test-environment",
        return_code=0,
        dependencies=[
            {
                "name": "unresolved-package",
                "skip_reason": "Dependency resolution failed",
            }
        ],
    )

    with patch(
        "redteam.cli.PipAuditAdapter",
    ) as adapter:

        adapter.return_value.audit.return_value = audit

        result = runner.invoke(
            app,
            ["dependency-audit"],
        )

    assert result.exit_code == 0, result.output

    assert "Skipped Dependencies: 1" in result.output
    assert "unresolved-package" in result.output
    assert "not audited" in result.output.lower()