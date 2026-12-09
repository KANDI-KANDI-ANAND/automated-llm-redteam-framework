from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)


class SemgrepPosition(BaseModel):
    model_config = ConfigDict(extra="ignore")

    line: int = Field(ge=1)
    col: int = Field(ge=1)


class SemgrepFindingExtra(BaseModel):
    model_config = ConfigDict(extra="ignore")

    message: str = Field(min_length=1)

    severity: str = Field(min_length=1)

    metadata: dict = Field(default_factory=dict)

    lines: str | None = None


class SemgrepFinding(BaseModel):
    model_config = ConfigDict(extra="ignore")

    check_id: str = Field(min_length=1)

    path: str = Field(min_length=1)

    start: SemgrepPosition

    end: SemgrepPosition

    extra: SemgrepFindingExtra

    @property
    def rule_id(self) -> str:
        return self.check_id

    @property
    def severity(self) -> str:
        return self.extra.severity

    @property
    def message(self) -> str:
        return self.extra.message

    @property
    def location(self) -> str:
        return (
            f"{self.path}:"
            f"{self.start.line}:"
            f"{self.start.col}"
        )


class SemgrepScanResult(BaseModel):
    """
    Validated result of a completed Semgrep scan.

    Findings are static-analysis observations,
    not automatically confirmed vulnerabilities.
    """

    scanner: Literal["semgrep"] = "semgrep"

    scanner_version: str = Field(min_length=1)

    status: Literal["completed"] = "completed"

    target: str = Field(min_length=1)

    rules_path: str = Field(min_length=1)

    return_code: int

    findings: list[SemgrepFinding]

    errors: list = Field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def errors_count(self) -> int:
        return sum(
            finding.severity.upper() == "ERROR"
            for finding in self.findings
        )

    @property
    def warnings_count(self) -> int:
        return sum(
            finding.severity.upper() == "WARNING"
            for finding in self.findings
        )

    @property
    def info_count(self) -> int:
        return sum(
            finding.severity.upper() == "INFO"
            for finding in self.findings
        )