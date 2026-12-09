from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)

from redteam.findings.normalization_models import (
    FindingSource,
    UnifiedSecurityAssessment,
)


ScanStatus = Literal[
    "completed",
    "failed",
    "not_run",
]


class ScannerCoverage(BaseModel):
    """
    Records what was actually assessed.

    Zero findings must never be interpreted as
    successful coverage when a scanner did not run.
    """

    model_config = ConfigDict(extra="forbid")

    source: FindingSource

    status: ScanStatus

    scanner_version: str | None = None

    target: str | None = None

    scanned_items: int | None = Field(
        default=None,
        ge=0,
    )

    skipped_items: int = Field(
        default=0,
        ge=0,
    )

    notes: list[str] = Field(
        default_factory=list,
    )

    @model_validator(mode="after")
    def validate_coverage(self):

        if self.status != "completed":

            if self.scanned_items is not None:
                raise ValueError(
                    "Only completed scans may report "
                    "scanned item counts."
                )

        return self


class UnifiedReportBundle(BaseModel):
    """
    Complete reporting artifact.

    Contains normalized findings and explicit
    scanner execution/coverage information.
    """

    model_config = ConfigDict(extra="forbid")

    report_type: Literal[
        "unified-security-assessment"
    ] = "unified-security-assessment"

    report_version: Literal["1.0"] = "1.0"

    generated_at: datetime = Field(
        default_factory=lambda: datetime.now(
            timezone.utc
        )
    )

    title: str = Field(
        default="Unified Security Assessment",
        min_length=1,
    )

    project_name: str = Field(
        default="Automated LLM Red Teaming Framework",
        min_length=1,
    )

    assessment: UnifiedSecurityAssessment

    scanner_coverage: list[ScannerCoverage] = Field(
        default_factory=list,
    )

    limitations: list[str] = Field(
        default_factory=list,
    )

    @model_validator(mode="after")
    def validate_bundle(self):

        sources = [
            record.source
            for record in self.scanner_coverage
        ]

        if len(sources) != len(set(sources)):
            raise ValueError(
                "Duplicate scanner coverage records "
                "are not permitted."
            )

        coverage = {
            record.source: record
            for record in self.scanner_coverage
        }

        for finding in self.assessment.findings:

            record = coverage.get(finding.source)

            if record is None:
                raise ValueError(
                    "A finding cannot exist without "
                    "a scanner coverage record."
                )

            if record.status != "completed":
                raise ValueError(
                    "Findings require a completed "
                    "source assessment."
                )

        return self

    @property
    def completed_scanners(self) -> int:

        return sum(
            record.status == "completed"
            for record in self.scanner_coverage
        )

    @property
    def failed_scanners(self) -> int:

        return sum(
            record.status == "failed"
            for record in self.scanner_coverage
        )

    @property
    def not_run_scanners(self) -> int:

        return sum(
            record.status == "not_run"
            for record in self.scanner_coverage
        )

    @property
    def total_skipped_items(self) -> int:

        return sum(
            record.skipped_items
            for record in self.scanner_coverage
        )

    @property
    def all_sources_assessed(self) -> bool:

        required = {
            "bandit",
            "pip-audit",
            "semgrep",
            "ai-redteam",
        }

        coverage = {
            record.source: record
            for record in self.scanner_coverage
        }

        return all(
            source in coverage
            and coverage[source].status == "completed"
            and coverage[source].skipped_items == 0
            for source in required
        )