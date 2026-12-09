import json
import subprocess
import sys

from pathlib import Path

from redteam.tools.bandit_models import (
    BanditIssue,
    BanditScanResult,
)


class BanditExecutionError(RuntimeError):
    """
    Raised when Bandit cannot complete
    a valid security scan.
    """


class BanditAdapter:
    """
    Execute Bandit against explicitly selected
    local Python source files or directories.

    The adapter does not execute target Python
    source code.
    """

    def __init__(
        self,
        timeout: int = 60,
    ):

        if timeout <= 0:
            raise ValueError(
                "Timeout must be positive."
            )

        self.timeout = timeout

    @staticmethod
    def _validate_target(
        target: str | Path,
    ) -> Path:

        path = Path(target)

        if not path.exists():
            raise BanditExecutionError(
                f"Scan target does not exist: {path}"
            )

        if not (
            path.is_file()
            or path.is_dir()
        ):
            raise BanditExecutionError(
                "Scan target must be a file "
                "or directory."
            )

        if (
            path.is_file()
            and path.suffix.lower() != ".py"
        ):
            raise BanditExecutionError(
                "Individual scan targets must "
                "be Python files."
            )

        return path.resolve()

    @staticmethod
    def _scanner_version() -> str:

        try:

            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "bandit",
                    "--version",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

        except (
            OSError,
            subprocess.TimeoutExpired,
        ) as exc:

            raise BanditExecutionError(
                "Unable to execute Bandit."
            ) from exc

        if result.returncode != 0:
            raise BanditExecutionError(
                "Bandit is not installed or "
                "could not start."
            )

        output = (
            result.stdout.strip()
            or result.stderr.strip()
        )

        first_line = output.splitlines()

        if not first_line:
            raise BanditExecutionError(
                "Bandit did not return version information."
            )

        return first_line[0]

    def scan(
        self,
        target: str | Path,
    ) -> BanditScanResult:

        path = self._validate_target(
            target
        )

        version = self._scanner_version()

        command = [
            sys.executable,
            "-m",
            "bandit",
            "-f",
            "json",
            "-q",
        ]

        if path.is_dir():
            command.append("-r")

        command.append(str(path))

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

            raise BanditExecutionError(
                "Bandit scan exceeded the configured timeout."
            ) from exc

        except OSError as exc:

            raise BanditExecutionError(
                "Bandit scan could not be executed."
            ) from exc

        # Bandit can return 1 when findings exist.
        # Do not confuse this with a scanner failure.
        if process.returncode not in (0, 1):

            raise BanditExecutionError(
                "Bandit terminated with an unexpected "
                f"exit code: {process.returncode}"
            )

        try:

            payload = json.loads(
                process.stdout
            )

        except (
            json.JSONDecodeError,
            TypeError,
        ) as exc:

            raise BanditExecutionError(
                "Bandit did not return valid JSON."
            ) from exc

        if not isinstance(payload, dict):
            raise BanditExecutionError(
                "Bandit JSON must contain an object."
            )

        if not all(
            key in payload
            for key in ("results", "errors", "metrics")
        ):
            raise BanditExecutionError(
                "Bandit JSON is missing required fields."
            )

        results = payload["results"]
        errors = payload["errors"]
        metrics = payload["metrics"]

        if (
            not isinstance(results, list)
            or not isinstance(errors, list)
            or not isinstance(metrics, dict)
        ):
            raise BanditExecutionError(
                "Bandit JSON has invalid result structures."
            )

        if errors:
            raise BanditExecutionError(
                "Bandit reported file-analysis errors. "
                "The scan cannot be considered complete."
            )

        try:

            issues = [
                BanditIssue.model_validate(item)
                for item in results
            ]

        except ValueError as exc:

            raise BanditExecutionError(
                "Bandit returned invalid issue data."
            ) from exc

        # Bandit's JSON metrics use per-file keys
        # and a special aggregate key: "_totals".
        file_metrics = [
            key
            for key in metrics
            if key != "_totals"
        ]

        return BanditScanResult(
            scanner_version=version,
            target=str(path),
            return_code=process.returncode,
            issues=issues,
            scanned_files=len(file_metrics),
            generated_at=payload.get("generated_at"),
        )