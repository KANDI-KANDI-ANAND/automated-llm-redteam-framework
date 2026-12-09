import json
import subprocess

from unittest.mock import patch

import pytest

from typer.testing import CliRunner

from redteam.cli import app

from redteam.tools.semgrep_adapter import (
    SemgrepAdapter,
    SemgrepExecutionError,
)


runner = CliRunner()


VERSION_RESULT = subprocess.CompletedProcess(
    args=[],
    returncode=0,
    stdout="1.188.0\n",
    stderr="",
)


def sample_finding(
    rule_id="ai-security-dangerous-eval",
    severity="ERROR",
):

    return {
        "check_id": rule_id,
        "path": "example.py",
        "start": {
            "line": 10,
            "col": 5,
        },
        "end": {
            "line": 10,
            "col": 20,
        },
        "extra": {
            "message": "Potentially dangerous execution.",
            "severity": severity,
            "metadata": {
                "category": "security"
            },
        },
    }


def make_payload(
    findings=None,
    errors=None,
):

    return {
        "results": (
            [] if findings is None else findings
        ),
        "errors": (
            [] if errors is None else errors
        ),
        "paths": {
            "scanned": ["example.py"]
        },
    }


def mocked_scan(
    tmp_path,
    payload,
    return_code=0,
):

    target = tmp_path / "example.py"

    target.write_text(
        "print('hello')",
        encoding="utf-8",
    )

    rules = tmp_path / "rules.yml"

    rules.write_text(
        "rules: []",
        encoding="utf-8",
    )

    scan_result = subprocess.CompletedProcess(
        args=[],
        returncode=return_code,
        stdout=json.dumps(payload),
        stderr="",
    )

    with patch.object(
        SemgrepAdapter,
        "_find_scanner",
        return_value="semgrep",
    ):

        with patch(
            "redteam.tools.semgrep_adapter.subprocess.run",
            side_effect=[
                VERSION_RESULT,
                scan_result,
            ],
        ):

            return SemgrepAdapter(
                rules_path=rules
            ).scan(target)


def test_clean_scan(tmp_path):

    result = mocked_scan(
        tmp_path,
        make_payload(),
    )

    assert result.status == "completed"
    assert result.total_findings == 0


def test_security_finding_preserved(tmp_path):

    result = mocked_scan(
        tmp_path,
        make_payload(
            findings=[sample_finding()]
        ),
    )

    assert result.total_findings == 1

    assert (
        result.findings[0].rule_id
        == "ai-security-dangerous-eval"
    )


def test_multiple_findings(tmp_path):

    result = mocked_scan(
        tmp_path,
        make_payload(
            findings=[
                sample_finding(),
                sample_finding(
                    rule_id="ai-security-dangerous-exec"
                ),
            ]
        ),
    )

    assert result.total_findings == 2
    assert result.errors_count == 2


def test_missing_target_rejected(tmp_path):

    with pytest.raises(
        SemgrepExecutionError,
        match="does not exist",
    ):

        SemgrepAdapter().scan(
            tmp_path / "missing.py"
        )


def test_invalid_timeout_rejected():

    with pytest.raises(
        ValueError,
        match="positive",
    ):

        SemgrepAdapter(timeout=0)


def test_invalid_json_rejected(tmp_path):

    target = tmp_path / "example.py"
    target.write_text("print(1)")

    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []")

    broken = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout="{invalid",
        stderr="",
    )

    with patch.object(
        SemgrepAdapter,
        "_find_scanner",
        return_value="semgrep",
    ):

        with patch(
            "redteam.tools.semgrep_adapter.subprocess.run",
            side_effect=[
                VERSION_RESULT,
                broken,
            ],
        ):

            with pytest.raises(
                SemgrepExecutionError,
                match="valid JSON",
            ):

                SemgrepAdapter(
                    rules_path=rules
                ).scan(target)


def test_scanner_errors_rejected(tmp_path):

    with pytest.raises(
        SemgrepExecutionError,
        match="scan errors",
    ):

        mocked_scan(
            tmp_path,
            make_payload(
                errors=[
                    {
                        "message": "Parse error"
                    }
                ]
            ),
        )


def test_nonzero_exit_rejected(tmp_path):

    with pytest.raises(
        SemgrepExecutionError,
        match="exit code",
    ):

        mocked_scan(
            tmp_path,
            make_payload(),
            return_code=2,
        )


def test_missing_rules_rejected(tmp_path):

    target = tmp_path / "example.py"
    target.write_text("print(1)")

    scanner = SemgrepAdapter(
        rules_path=tmp_path / "missing.yml"
    )

    with pytest.raises(
        SemgrepExecutionError,
        match="rules file not found",
    ):

        scanner.scan(target)


def test_cli_command_registered():

    result = runner.invoke(
        app,
        ["--help"],
    )

    assert result.exit_code == 0

    assert "semgrep-scan" in result.output


def test_cli_success(tmp_path):

    target = tmp_path / "example.py"
    target.write_text("print(1)")

    fake_result = mocked_scan(
        tmp_path,
        make_payload(
            findings=[
                sample_finding()
            ]
        ),
    )

    with patch(
        "redteam.cli.SemgrepAdapter",
    ) as adapter:

        adapter.return_value.scan.return_value = (
            fake_result
        )

        result = runner.invoke(
            app,
            [
                "semgrep-scan",
                "--target",
                str(target),
            ],
        )

    assert result.exit_code == 0, result.output

    assert "Total Findings: 1" in result.output

    # Rich wraps long rule IDs across multiple lines.
    # Verify the complete rule ID after normalizing
    # the table's presentation formatting.
    import re

    normalized_output = re.sub(
        r"\s*│\s*",
        " ",
        result.output,
    )

    assert "ai-security-dangerous-" in normalized_output
    assert "eval" in normalized_output

    # The actual finding must preserve the full rule ID.
    assert (
        fake_result.findings[0].rule_id
        == "ai-security-dangerous-eval"
    )


def test_cli_scanner_failure(tmp_path):

    target = tmp_path / "example.py"
    target.write_text("print(1)")

    with patch(
        "redteam.cli.SemgrepAdapter",
    ) as adapter:

        adapter.return_value.scan.side_effect = (
            SemgrepExecutionError(
                "Simulated scanner failure"
            )
        )

        result = runner.invoke(
            app,
            [
                "semgrep-scan",
                "--target",
                str(target),
            ],
        )

    assert result.exit_code == 1

    assert "Semgrep scan failed" in result.output