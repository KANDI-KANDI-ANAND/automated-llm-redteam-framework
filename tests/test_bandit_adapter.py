import json
import subprocess

from unittest.mock import patch

import pytest

from redteam.tools.bandit_adapter import (
    BanditAdapter,
    BanditExecutionError,
)


VERSION = subprocess.CompletedProcess(
    args=[],
    returncode=0,
    stdout="bandit 1.9.4\n",
    stderr="",
)


def bandit_payload(issues=None, errors=None):

    return {
        "errors": [] if errors is None else errors,
        "generated_at": "2026-12-08T12:00:00Z",
        "metrics": {
            "_totals": {},
            "example.py": {},
        },
        "results": [] if issues is None else issues,
    }


def sample_issue():

    return {
        "test_id": "B602",
        "test_name": (
            "subprocess_popen_with_shell_equals_true"
        ),
        "filename": "example.py",
        "line_number": 10,
        "issue_text": (
            "Subprocess call with shell=True identified."
        ),
        "issue_severity": "HIGH",
        "issue_confidence": "HIGH",
        "more_info": (
            "https://bandit.readthedocs.io/"
        ),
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

    scan_result = subprocess.CompletedProcess(
        args=[],
        returncode=return_code,
        stdout=json.dumps(payload),
        stderr="",
    )

    with patch(
        "redteam.tools.bandit_adapter.subprocess.run",
        side_effect=[
            VERSION,
            scan_result,
        ],
    ):

        return BanditAdapter().scan(
            target
        )


def test_clean_scan_is_completed(tmp_path):

    result = mocked_scan(
        tmp_path,
        bandit_payload(),
    )

    assert result.status == "completed"

    assert result.total_issues == 0


def test_findings_are_not_execution_failures(tmp_path):

    result = mocked_scan(
        tmp_path,
        bandit_payload(
            issues=[sample_issue()]
        ),
        return_code=1,
    )

    assert result.status == "completed"

    assert result.total_issues == 1

    assert result.high == 1


def test_issue_metadata_preserved(tmp_path):

    result = mocked_scan(
        tmp_path,
        bandit_payload(
            issues=[sample_issue()]
        ),
        return_code=1,
    )

    issue = result.issues[0]

    assert issue.test_id == "B602"

    assert issue.line_number == 10

    assert issue.issue_confidence == "HIGH"


def test_missing_target_rejected(tmp_path):

    with pytest.raises(
        BanditExecutionError,
        match="does not exist",
    ):

        BanditAdapter().scan(
            tmp_path / "missing.py"
        )


def test_non_python_file_rejected(tmp_path):

    target = tmp_path / "example.txt"

    target.write_text(
        "text",
        encoding="utf-8",
    )

    with pytest.raises(
        BanditExecutionError,
        match="Python files",
    ):

        BanditAdapter().scan(
            target
        )


def test_invalid_timeout_rejected():

    with pytest.raises(
        ValueError,
        match="positive",
    ):

        BanditAdapter(
            timeout=0
        )


def test_invalid_json_rejected(tmp_path):

    target = tmp_path / "example.py"

    target.write_text(
        "print('hello')",
        encoding="utf-8",
    )

    invalid = subprocess.CompletedProcess(
        args=[],
        returncode=1,
        stdout="{invalid",
        stderr="",
    )

    with patch(
        "redteam.tools.bandit_adapter.subprocess.run",
        side_effect=[
            VERSION,
            invalid,
        ],
    ):

        with pytest.raises(
            BanditExecutionError,
            match="valid JSON",
        ):

            BanditAdapter().scan(
                target
            )


def test_unexpected_exit_code_rejected(tmp_path):

    target = tmp_path / "example.py"

    target.write_text(
        "print('hello')",
        encoding="utf-8",
    )

    failed = subprocess.CompletedProcess(
        args=[],
        returncode=2,
        stdout="",
        stderr="Scanner failure",
    )

    with patch(
        "redteam.tools.bandit_adapter.subprocess.run",
        side_effect=[
            VERSION,
            failed,
        ],
    ):

        with pytest.raises(
            BanditExecutionError,
            match="unexpected exit code",
        ):

            BanditAdapter().scan(
                target
            )


def test_file_analysis_errors_rejected(tmp_path):

    with pytest.raises(
        BanditExecutionError,
        match="file-analysis errors",
    ):

        mocked_scan(
            tmp_path,
            bandit_payload(
                errors=[
                    {
                        "filename": "example.py",
                        "reason": "Parse error",
                    }
                ]
            ),
            return_code=1,
        )


def test_invalid_issue_data_rejected(tmp_path):

    bad_issue = {
        "test_id": "B602",
    }

    with pytest.raises(
        BanditExecutionError,
        match="invalid issue data",
    ):

        mocked_scan(
            tmp_path,
            bandit_payload(
                issues=[bad_issue]
            ),
            return_code=1,
        )


def test_missing_json_fields_rejected(tmp_path):

    with pytest.raises(
        BanditExecutionError,
        match="missing required fields",
    ):

        mocked_scan(
            tmp_path,
            {"results": []},
        )


def test_scanner_timeout_rejected(tmp_path):

    target = tmp_path / "example.py"

    target.write_text(
        "print('hello')",
        encoding="utf-8",
    )

    with patch(
        "redteam.tools.bandit_adapter.subprocess.run",
        side_effect=[
            VERSION,
            subprocess.TimeoutExpired(
                cmd="bandit",
                timeout=1,
            ),
        ],
    ):

        with pytest.raises(
            BanditExecutionError,
            match="timeout",
        ):

            BanditAdapter().scan(
                target
            )