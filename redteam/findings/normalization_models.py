from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


FindingSource = Literal[
    "bandit",
    "pip-audit",
    "semgrep",
    "ai-redteam",
]

NormalizedSeverity = Literal[
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO",
    "UNKNOWN",
]

VerificationStatus = Literal[
    "static_observation",
    "dependency_advisory",
    "confirmed_synthetic",
    "confirmed_observed",
    "needs_review",
    "informational",
]

ConfidenceLevel = Literal[
    "HIGH",
    "MEDIUM",
    "LOW",
    "UNKNOWN",
]


class FindingLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1)

    file: str | None = None
    line: int | None = Field(default=None, ge=1)
    column: int | None = Field(default=None, ge=1)

    package: str | None = None
    package_version: str | None = None


class UnifiedSecurityFinding(BaseModel):
    """
    One security finding from an original evidence source.

    Normalization must not upgrade a scanner warning
    into a confirmed vulnerability.
    """

    model_config = ConfigDict(extra="forbid")

    source: FindingSource

    finding_id: str = Field(min_length=1)

    rule_id: str = Field(min_length=1)

    title: str = Field(min_length=1)

    description: str = Field(min_length=1)

    severity: NormalizedSeverity

    original_severity: str | None = None

    confidence: ConfidenceLevel = "UNKNOWN"

    verification_status: VerificationStatus

    location: FindingLocation

    remediation: str | None = None

    references: list[str] = Field(default_factory=list)

    # Original evidence is preserved for later reporting.
    raw_evidence: dict[str, Any] = Field(
        default_factory=dict
    )

    @model_validator(mode="after")
    def validate_finding(self):

        if not self.finding_id.strip():
            raise ValueError("Finding ID cannot be blank.")

        if not self.rule_id.strip():
            raise ValueError("Rule ID cannot be blank.")

        if self.source == "pip-audit":
            if self.verification_status != "dependency_advisory":
                raise ValueError(
                    "pip-audit findings must be dependency advisories."
                )

            if not self.location.package:
                raise ValueError(
                    "Dependency findings require a package."
                )

        if self.source in ("bandit", "semgrep"):
            if self.verification_status != "static_observation":
                raise ValueError(
                    "Static scanner findings must remain observations."
                )

        if self.verification_status in (
            "confirmed_synthetic",
            "confirmed_observed",
        ):
            if self.source != "ai-redteam":
                raise ValueError(
                    "Only AI red-team findings may use "
                    "AI confirmation statuses."
                )

        return self


class UnifiedSecurityAssessment(BaseModel):
    """
    Aggregate security evidence across supported tools.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"

    findings: list[UnifiedSecurityFinding] = Field(
        default_factory=list
    )

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def source_counts(self) -> dict[str, int]:

        counts = {
            "bandit": 0,
            "pip-audit": 0,
            "semgrep": 0,
            "ai-redteam": 0,
        }

        for finding in self.findings:
            counts[finding.source] += 1

        return counts

    @property
    def severity_counts(self) -> dict[str, int]:

        counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
            "UNKNOWN": 0,
        }

        for finding in self.findings:
            counts[finding.severity] += 1

        return counts

    @property
    def verification_counts(self) -> dict[str, int]:

        counts: dict[str, int] = {}

        for finding in self.findings:
            status = finding.verification_status
            counts[status] = counts.get(status, 0) + 1

        return counts