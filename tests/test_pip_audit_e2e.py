import json
import subprocess

from unittest.mock import patch

from typer.testing import CliRunner

from redteam.cli import app


runner = CliRunner()


def test_dependency_audit_full_cli_pipeline():

    payload = {
        "dependencies": [
            {
                "name": "example-package",
                "version": "1.0.0",
                "vulns": [
                    {
                        "id": "PYSEC-TEST-001",
                        "aliases": ["CVE-TEST-0001"],
                        "fix_versions": ["1.0.1"],
                    }
                ],
            }
        ],
        "fixes": [],
    }

    process = subprocess.CompletedProcess(
        args=[],
        returncode=1,
        stdout=json.dumps(payload),
        stderr="",
    )

    with patch(
        "redteam.tools.pip_audit_adapter.version",
        return_value="2.10.1",
    ):
        with patch(
            "redteam.tools.pip_audit_adapter.subprocess.run",
            return_value=process,
        ):
            result = runner.invoke(
                app,
                ["dependency-audit"],
            )

    assert result.exit_code == 0, result.output

    assert "Known Vulnerabilities: 1" in result.output

    assert "PYSEC-TEST-001" in result.output

    assert "example-package" in result.output

    assert "1.0.1" in result.output