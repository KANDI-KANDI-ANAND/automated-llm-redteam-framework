import json
import subprocess
import sys

from importlib.metadata import (
    PackageNotFoundError,
    version,
)
from pathlib import Path

from pydantic import ValidationError

from redteam.tools.pip_audit_models import (
    DependencyAuditResult,
)


class PipAuditExecutionError(RuntimeError):
    """
    Raised when pip-audit cannot produce
    a valid dependency assessment.
    """


class PipAuditAdapter:
    """
    Audit dependencies installed in the
    current Python environment.

    Uses the interpreter running this framework.
    Does not install or upgrade dependencies.
    """

    def __init__(self, timeout: int = 120):

        if timeout <= 0:
            raise ValueError(
                "Timeout must be positive."
            )

        self.timeout = timeout

    @staticmethod
    def _scanner_version() -> str:

        try:
            return version("pip-audit")

        except PackageNotFoundError as exc:
            raise PipAuditExecutionError(
                "pip-audit is not installed."
            ) from exc

    def audit(self) -> DependencyAuditResult:

        scanner_version = self._scanner_version()

        command = [
            sys.executable,
            "-m",
            "pip_audit",
            "--format",
            "json",
        ]

        try:
            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=self.timeout,
                check=False,
            )

        except subprocess.TimeoutExpired as exc:
            raise PipAuditExecutionError(
                "Dependency audit exceeded "
                "the configured timeout."
            ) from exc

        except (OSError, UnicodeError) as exc:
            raise PipAuditExecutionError(
                "Unable to execute pip-audit."
            ) from exc

        if process.returncode not in (0, 1):
            raise PipAuditExecutionError(
                "pip-audit failed with exit code "
                f"{process.returncode}: "
                f"{process.stderr.strip()[:500]}"
            )

        try:
            payload = json.loads(
                process.stdout
            )

        except json.JSONDecodeError as exc:
            raise PipAuditExecutionError(
                "pip-audit did not return valid JSON."
            ) from exc

        if not isinstance(payload, dict):
            raise PipAuditExecutionError(
                "pip-audit JSON must be an object."
            )

        if (
            "dependencies" not in payload
            or "fixes" not in payload
        ):
            raise PipAuditExecutionError(
                "pip-audit JSON is missing "
                "required fields."
            )

        if (
            not isinstance(payload["dependencies"], list)
            or not isinstance(payload["fixes"], list)
        ):
            raise PipAuditExecutionError(
                "pip-audit JSON has invalid structures."
            )

        try:
            result = DependencyAuditResult.model_validate(
                {
                    "scanner_version": scanner_version,
                    "source": str(
                        Path(sys.executable).resolve()
                    ),
                    "return_code": process.returncode,
                    "dependencies": payload["dependencies"],
                    "fixes": payload["fixes"],
                }
            )

        except ValidationError as exc:
            raise PipAuditExecutionError(
                "pip-audit returned invalid "
                "dependency evidence."
            ) from exc

        # Exit status and vulnerability counts
        # must describe the same outcome.
        if (
            process.returncode == 0
            and result.total_vulnerabilities > 0
        ):
            raise PipAuditExecutionError(
                "Scanner exit code contradicts "
                "reported vulnerabilities."
            )

        if (
            process.returncode == 1
            and result.total_vulnerabilities == 0
        ):
            raise PipAuditExecutionError(
                "Scanner returned a failure status "
                "without vulnerability evidence."
            )

        return result