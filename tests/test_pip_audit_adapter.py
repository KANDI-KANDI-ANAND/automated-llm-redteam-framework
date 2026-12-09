import json
import subprocess

from unittest.mock import patch

import pytest

from importlib.metadata import PackageNotFoundError

from redteam.tools.pip_audit_adapter import (
    PipAuditAdapter,
    PipAuditExecutionError,
)


def clean_payload():
    return {
        "dependencies": [
            {
                "name": "requests",
                "version": "2.32.5",
                "vulns": [],
            }
        ],
        "fixes": [],
    }


def vulnerable_payload():
    return {
        "dependencies": [
            {
                "name": "example-package",
                "version": "1.0.0",
                "vulns": [
                    {
                        "id": "PYSEC-TEST-001",
                        "fix_versions": ["1.0.1"],
                        "aliases": ["CVE-TEST-0001"],
                        "description": "Synthetic vulnerability",
                    }
                ],
            }
        ],
        "fixes": [],
    }


def mocked_audit(
    payload,
    return_code=0,
    stderr="",
):
    process = subprocess.CompletedProcess(
        args=[],
        returncode=return_code,
        stdout=json.dumps(payload),
        stderr=stderr,
    )

    with patch(
        "redteam.tools.pip_audit_adapter.version",
        return_value="2.10.1",
    ):
        with patch(
            "redteam.tools.pip_audit_adapter.subprocess.run",
            return_value=process,
        ):
            return PipAuditAdapter().audit()


# --------------------------------------------------
# Successful audits
# --------------------------------------------------


def test_clean_dependency_audit():

    result = mocked_audit(
        clean_payload()
    )

    assert result.status == "completed"

    assert result.return_code == 0

    assert result.total_dependencies == 1

    assert result.total_vulnerabilities == 0

    assert result.is_clean is True


def test_vulnerable_dependency_audit():

    result = mocked_audit(
        vulnerable_payload(),
        return_code=1,
    )

    assert result.status == "completed"

    assert result.return_code == 1

    assert result.vulnerable_dependencies == 1

    assert result.total_vulnerabilities == 1

    assert result.is_clean is False


def test_vulnerability_metadata_preserved():

    result = mocked_audit(
        vulnerable_payload(),
        return_code=1,
    )

    vulnerability = (
        result.dependencies[0].vulns[0]
    )

    assert vulnerability.id == "PYSEC-TEST-001"

    assert vulnerability.fix_versions == [
        "1.0.1"
    ]

    assert vulnerability.aliases == [
        "CVE-TEST-0001"
    ]


# --------------------------------------------------
# Scanner availability and execution
# --------------------------------------------------


def test_missing_pip_audit_rejected():

    with patch(
        "redteam.tools.pip_audit_adapter.version",
        side_effect=PackageNotFoundError(
            "pip-audit"
        ),
    ):

        with pytest.raises(
            PipAuditExecutionError,
            match="not installed",
        ):

            PipAuditAdapter().audit()


def test_scanner_timeout_rejected():

    with patch(
        "redteam.tools.pip_audit_adapter.version",
        return_value="2.10.1",
    ):
        with patch(
            "redteam.tools.pip_audit_adapter.subprocess.run",
            side_effect=subprocess.TimeoutExpired(
                cmd="pip-audit",
                timeout=1,
            ),
        ):

            with pytest.raises(
                PipAuditExecutionError,
                match="timeout",
            ):

                PipAuditAdapter(timeout=1).audit()


def test_unexpected_exit_code_rejected():

    with pytest.raises(
        PipAuditExecutionError,
        match="exit code",
    ):

        mocked_audit(
            clean_payload(),
            return_code=2,
            stderr="Scanner execution failed",
        )


# --------------------------------------------------
# Invalid evidence
# --------------------------------------------------


def test_invalid_json_rejected():

    process = subprocess.CompletedProcess(
        args=[],
        returncode=1,
        stdout="{invalid json",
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

            with pytest.raises(
                PipAuditExecutionError,
                match="valid JSON",
            ):

                PipAuditAdapter().audit()


def test_missing_json_fields_rejected():

    with pytest.raises(
        PipAuditExecutionError,
        match="missing required fields",
    ):

        mocked_audit(
            {"dependencies": []}
        )


def test_invalid_dependency_evidence_rejected():

    payload = {
        "dependencies": [
            {
                "name": "example-package",
                "vulns": [],
            }
        ],
        "fixes": [],
    }

    with pytest.raises(
        PipAuditExecutionError,
        match="invalid dependency evidence",
    ):

        mocked_audit(payload)


# --------------------------------------------------
# Contradictory scanner results
# --------------------------------------------------


def test_zero_exit_code_with_vulnerabilities_rejected():

    with pytest.raises(
        PipAuditExecutionError,
        match="contradicts",
    ):

        mocked_audit(
            vulnerable_payload(),
            return_code=0,
        )


def test_nonzero_exit_without_vulnerabilities_rejected():

    with pytest.raises(
        PipAuditExecutionError,
        match="without vulnerability evidence",
    ):

        mocked_audit(
            clean_payload(),
            return_code=1,
        )


def test_invalid_timeout_rejected():

    with pytest.raises(
        ValueError,
        match="positive",
    ):

        PipAuditAdapter(timeout=0)