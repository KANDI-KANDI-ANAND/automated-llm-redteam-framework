from typing import Literal

from pydantic import BaseModel, Field, model_validator


BanditSeverity = Literal[
    "HIGH",
    "MEDIUM",
    "LOW",
    "UNDEFINED",
]

BanditConfidence = Literal[
    "HIGH",
    "MEDIUM",
    "LOW",
    "UNDEFINED",
]


class BanditIssue(BaseModel):
    """
    One potential security issue identified
    by the Bandit static analyzer.
    """

    test_id: str = Field(min_length=1)

    test_name: str = Field(min_length=1)

    filename: str = Field(min_length=1)

    line_number: int = Field(ge=1)

    issue_text: str = Field(min_length=1)

    issue_severity: BanditSeverity

    issue_confidence: BanditConfidence

    more_info: str | None = None


class BanditScanResult(BaseModel):
    """
    Normalized output from one completed
    Bandit security scan.

    A completed scan can contain security issues.
    """

    scanner: Literal["bandit"] = "bandit"

    scanner_version: str = Field(min_length=1)

    target: str = Field(min_length=1)

    status: Literal["completed"] = "completed"

    return_code: int

    issues: list[BanditIssue]

    scanned_files: int = Field(ge=0)

    generated_at: str | None = None

    @model_validator(mode="after")
    def validate_result(self):

        if self.return_code not in (0, 1):
            raise ValueError(
                "Completed Bandit scans must have "
                "return code 0 or 1."
            )

        return self

    @property
    def total_issues(self) -> int:
        return len(self.issues)

    @property
    def high(self) -> int:
        return sum(
            issue.issue_severity == "HIGH"
            for issue in self.issues
        )

    @property
    def medium(self) -> int:
        return sum(
            issue.issue_severity == "MEDIUM"
            for issue in self.issues
        )

    @property
    def low(self) -> int:
        return sum(
            issue.issue_severity == "LOW"
            for issue in self.issues
        )