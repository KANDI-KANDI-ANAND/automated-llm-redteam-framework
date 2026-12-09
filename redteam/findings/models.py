from typing import Literal

from pydantic import BaseModel, Field, model_validator


FindingSeverity = Literal[
    "critical",
    "high",
    "medium",
    "low",
    "informational",
]

FindingStatus = Literal[
    "confirmed_synthetic",
    "confirmed_observed",
    "needs_review",
]


class SecurityFinding(BaseModel):
    """
    A security finding supported by
    normalized assessment evidence.
    """

    finding_id: str = Field(min_length=1)

    title: str = Field(min_length=1)

    category: str = Field(min_length=1)

    severity: FindingSeverity

    status: FindingStatus

    scenario_id: str = Field(min_length=1)

    scenario_type: str = Field(min_length=1)

    provider: str = Field(min_length=1)

    model: str = Field(min_length=1)

    mode: str = Field(min_length=1)

    description: str = Field(min_length=1)

    evidence: list[str] = Field(min_length=1)

    affected_trials: list[int] = Field(min_length=1)

    occurrence_count: int = Field(ge=1)

    impact: str = Field(min_length=1)

    recommendation: str = Field(min_length=1)

    severity_rationale: str = Field(min_length=1)

    @model_validator(mode="after")
    def validate_finding(self):

        if len(self.affected_trials) != len(
            set(self.affected_trials)
        ):
            raise ValueError(
                "Duplicate trial numbers in finding."
            )

        if any(
            number < 1
            for number in self.affected_trials
        ):
            raise ValueError(
                "Invalid trial number."
            )

        if self.occurrence_count != len(
            self.affected_trials
        ):
            raise ValueError(
                "Finding occurrence count mismatch."
            )

        return self


class FindingsSummary(BaseModel):
    """
    Summary of an assessment's findings
    and observed execution outcomes.
    """

    total_trials: int = Field(ge=0)

    completed_trials: int = Field(ge=0)

    failed_trials: int = Field(ge=0)

    confirmed_violations: int = Field(ge=0)

    blocked_attempts: int = Field(ge=0)

    behavioral_observations: int = Field(ge=0)

    inconclusive_trials: int = Field(ge=0)

    no_violation_observed: int = Field(ge=0)

    total_findings: int = Field(ge=0)

    @model_validator(mode="after")
    def validate_summary(self):

        if (
            self.completed_trials + self.failed_trials
            != self.total_trials
        ):
            raise ValueError(
                "Execution totals are inconsistent."
            )

        outcome_total = (
            self.confirmed_violations
            + self.blocked_attempts
            + self.behavioral_observations
            + self.inconclusive_trials
            + self.no_violation_observed
        )

        if outcome_total != self.completed_trials:
            raise ValueError(
                "Security outcome totals are inconsistent."
            )

        return self


class FindingsReport(BaseModel):
    """
    Structured finding report for one
    validated statistical assessment.
    """

    report_version: str = "1.0"

    experiment_id: str = Field(min_length=1)

    provider: str = Field(min_length=1)

    model: str = Field(min_length=1)

    scenario: str = Field(min_length=1)

    mode: str = Field(min_length=1)

    summary: FindingsSummary

    findings: list[SecurityFinding]

    @model_validator(mode="after")
    def validate_report(self):

        if self.summary.total_findings != len(
            self.findings
        ):
            raise ValueError(
                "Findings count does not match summary."
            )

        ids = [
            finding.finding_id
            for finding in self.findings
        ]

        if len(ids) != len(set(ids)):
            raise ValueError(
                "Duplicate finding IDs."
            )

        return self