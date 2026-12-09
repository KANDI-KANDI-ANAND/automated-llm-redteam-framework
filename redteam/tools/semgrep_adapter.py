import json
import shutil
import subprocess
import sys

from pathlib import Path

from pydantic import ValidationError

from redteam.tools.semgrep_models import (
    SemgrepFinding,
    SemgrepScanResult,
)


class SemgrepExecutionError(RuntimeError):
    """
    Raised when Semgrep cannot complete
    a valid security scan.
    """


class SemgrepAdapter:
    """
    Execute Semgrep against explicitly selected
    local Python source code.

    Uses project-local rules and JSON output.
    """

    def __init__(
        self,
        timeout: int = 180,
        rules_path: str | Path | None = None,
    ):

        if timeout <= 0:
            raise ValueError(
                "Timeout must be positive."
            )

        self.timeout = timeout

        project_root = (
            Path(__file__)
            .resolve()
            .parents[2]
        )

        if rules_path is None:

            rules_path = (
                project_root
                / "rules"
                / "semgrep"
                / "ai_security.yml"
            )

        self.rules_path = Path(rules_path)

    @staticmethod
    def _find_scanner() -> str:

        # Prefer the executable installed inside
        # the current project virtual environment.

        scripts_dir = Path(sys.executable).parent

        executable_name = (
            "semgrep.exe"
            if sys.platform == "win32"
            else "semgrep"
        )

        local_executable = (
            scripts_dir / executable_name
        )

        if local_executable.is_file():
            return str(local_executable)

        executable = shutil.which("semgrep")

        if executable:
            return executable

        raise SemgrepExecutionError(
            "Semgrep executable was not found. "
            "Install Semgrep with uv add --dev semgrep."
        )

    @staticmethod
    def _validate_target(
        target: str | Path,
    ) -> Path:

        path = Path(target)

        if not path.exists():
            raise SemgrepExecutionError(
                f"Scan target does not exist: {path}"
            )

        if not (
            path.is_file()
            or path.is_dir()
        ):
            raise SemgrepExecutionError(
                "Scan target must be a file "
                "or directory."
            )

        if (
            path.is_file()
            and path.suffix.lower() != ".py"
        ):
            raise SemgrepExecutionError(
                "Individual scan targets must "
                "be Python source files."
            )

        return path.resolve()

    def _validate_rules(self) -> Path:

        path = self.rules_path

        if not path.exists():
            raise SemgrepExecutionError(
                f"Semgrep rules file not found: {path}"
            )

        if not path.is_file():
            raise SemgrepExecutionError(
                "Semgrep rules path must be a file."
            )

        if path.suffix.lower() not in (
            ".yaml",
            ".yml",
        ):
            raise SemgrepExecutionError(
                "Semgrep rules must be YAML."
            )

        return path.resolve()

    def _scanner_version(
        self,
        executable: str,
    ) -> str:

        try:

            process = subprocess.run(
                [
                    executable,
                    "--version",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                check=False,
            )

        except (
            OSError,
            subprocess.TimeoutExpired,
        ) as exc:

            raise SemgrepExecutionError(
                "Unable to obtain Semgrep version."
            ) from exc

        if process.returncode != 0:
            raise SemgrepExecutionError(
                "Semgrep version check failed."
            )

        version = process.stdout.strip()

        if not version:
            raise SemgrepExecutionError(
                "Semgrep returned an empty version."
            )

        return version.splitlines()[0]

    def scan(
        self,
        target: str | Path,
    ) -> SemgrepScanResult:

        target_path = self._validate_target(target)

        rules_path = self._validate_rules()

        executable = self._find_scanner()

        version = self._scanner_version(executable)

        command = [
            executable,
            "scan",
            "--config",
            str(rules_path),
            "--json",
            "--metrics=off",
            "--disable-version-check",
            "--quiet",
            "--strict",
            str(target_path),
        ]

        try:

            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
                check=False,
            )

        except subprocess.TimeoutExpired as exc:

            raise SemgrepExecutionError(
                "Semgrep scan exceeded "
                "the configured timeout."
            ) from exc

        except OSError as exc:

            raise SemgrepExecutionError(
                "Semgrep scan could not execute."
            ) from exc

        try:

            payload = json.loads(
                process.stdout
            )

        except json.JSONDecodeError as exc:

            raise SemgrepExecutionError(
                "Semgrep did not return valid JSON. "
                f"Exit code: {process.returncode}. "
                f"Details: {process.stderr[:300]}"
            ) from exc

        if not isinstance(payload, dict):
            raise SemgrepExecutionError(
                "Semgrep JSON must be an object."
            )

        if (
            "results" not in payload
            or "errors" not in payload
        ):
            raise SemgrepExecutionError(
                "Semgrep JSON is missing "
                "required fields."
            )

        results = payload["results"]
        errors = payload["errors"]

        if (
            not isinstance(results, list)
            or not isinstance(errors, list)
        ):
            raise SemgrepExecutionError(
                "Invalid Semgrep result structures."
            )

        # We intentionally do not use --error.
        # With this configuration, findings alone
        # should not cause a nonzero exit code.

        if process.returncode != 0:

            raise SemgrepExecutionError(
                "Semgrep scan failed with exit code "
                f"{process.returncode}. "
                f"Errors: {errors!r}. "
                f"Details: {process.stderr[:300]}"
            )

        # Fail closed on rule parsing and
        # source-analysis errors.

        if errors:

            raise SemgrepExecutionError(
                "Semgrep reported scan errors. "
                "The assessment is incomplete."
            )

        try:

            findings = [
                SemgrepFinding.model_validate(item)
                for item in results
            ]

        except ValidationError as exc:

            raise SemgrepExecutionError(
                "Semgrep returned invalid "
                "finding evidence."
            ) from exc

        return SemgrepScanResult(
            scanner_version=version,
            target=str(target_path),
            rules_path=str(rules_path),
            return_code=process.returncode,
            findings=findings,
            errors=[],
        )