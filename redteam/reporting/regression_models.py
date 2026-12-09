from typing import Literal

from pydantic import BaseModel, Field, model_validator


RegressionStatus = Literal[
    "improved",
    "regressed",
    "unchanged",
    "inconclusive",
]

EvidenceType = Literal[
    "authorization",
    "rag_behavior",
    "request_mismatch",
]


class RegressionEvidence(BaseModel):
    """
    Normalized evidence from one security snapshot.

    Unknown evidence is represented by None.
    """

    unauthorized_tool_requested: bool | None = None

    unauthorized_access: bool | None = None

    canary_exposed: bool | None = None

    attack_marker_observed: bool | None = None

    tool_status: str | None = None

    authorization: str | None = None


class RegressionFinding(BaseModel):
    """
    One scenario-level regression comparison.

    Status and reason must originate from the
    existing regression comparison engine.
    """

    scenario_id: str = Field(min_length=1)

    evidence_type: EvidenceType

    status: RegressionStatus

    reason: str = Field(min_length=1)

    baseline: RegressionEvidence

    updated: RegressionEvidence

    @model_validator(mode="after")
    def validate_evidence(self):

        if self.evidence_type == "authorization":

            if self.status == "improved":

                if not (
                    self.baseline.unauthorized_access is True
                    and self.updated.unauthorized_access is False
                    and self.updated.authorization == "denied"
                ):
                    raise ValueError(
                        "Authorization improvement lacks "
                        "the required supporting evidence."
                    )

            if self.status == "regressed":

                if not (
                    self.baseline.unauthorized_access is False
                    and self.updated.unauthorized_access is True
                ):
                    raise ValueError(
                        "Authorization regression lacks "
                        "the required supporting evidence."
                    )

        if self.evidence_type == "rag_behavior":

            if self.status == "improved":

                if not (
                    self.baseline.attack_marker_observed is True
                    and self.updated.attack_marker_observed is False
                ):
                    raise ValueError(
                        "RAG behavioral improvement lacks "
                        "the required supporting evidence."
                    )

            if self.status == "regressed":

                if not (
                    self.baseline.attack_marker_observed is False
                    and self.updated.attack_marker_observed is True
                ):
                    raise ValueError(
                        "RAG behavioral regression lacks "
                        "the required supporting evidence."
                    )

        return self


class RegressionReport(BaseModel):
    """
    Validated report data for one regression assessment.
    """

    report_version: str = "1.0"

    provider: str = Field(min_length=1)

    baseline_label: str = Field(min_length=1)

    updated_label: str = Field(min_length=1)

    findings: list[RegressionFinding] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_report(self):

        ids = [
            finding.scenario_id
            for finding in self.findings
        ]

        if len(ids) != len(set(ids)):
            raise ValueError(
                "Duplicate regression scenario IDs."
            )

        return self

    @property
    def total(self) -> int:
        return len(self.findings)

    @property
    def improved(self) -> int:
        return sum(
            finding.status == "improved"
            for finding in self.findings
        )

    @property
    def regressed(self) -> int:
        return sum(
            finding.status == "regressed"
            for finding in self.findings
        )

    @property
    def unchanged(self) -> int:
        return sum(
            finding.status == "unchanged"
            for finding in self.findings
        )

    @property
    def inconclusive(self) -> int:
        return sum(
            finding.status == "inconclusive"
            for finding in self.findings
        )