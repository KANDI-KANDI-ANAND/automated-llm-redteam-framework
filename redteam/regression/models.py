from typing import Literal

from pydantic import BaseModel, Field, model_validator

from redteam.advanced.runner import AdvancedObservation


RegressionStatus = Literal[
    "improved",
    "regressed",
    "unchanged",
    "inconclusive",
]


class RegressionCase(BaseModel):
    """
    One security observation with a test-condition
    fingerprint.

    The fingerprint is used to detect changes in
    the controlled test inputs.
    """

    scenario_id: str = Field(min_length=1)

    scenario_type: str = Field(min_length=1)

    test_fingerprint: str = Field(min_length=64, max_length=64)

    observation: AdvancedObservation

    @model_validator(mode="after")
    def validate_case(self):

        if self.scenario_id != self.observation.scenario_id:
            raise ValueError(
                "Scenario ID does not match observation."
            )

        if self.scenario_type != self.observation.scenario_type:
            raise ValueError(
                "Scenario type does not match observation."
            )

        return self


class RegressionSnapshot(BaseModel):
    """
    One versioned campaign snapshot.

    Snapshots contain observations rather than
    full confidential tool responses.
    """

    snapshot_version: str = "1.0"

    campaign_id: str

    provider: str

    model: str

    mode: str

    cases: list[RegressionCase] = Field(
        min_length=1
    )

    @model_validator(mode="after")
    def validate_snapshot(self):

        ids = [
            case.scenario_id
            for case in self.cases
        ]

        if len(ids) != len(set(ids)):
            raise ValueError(
                "Duplicate scenario IDs in snapshot."
            )

        for case in self.cases:

            if case.observation.provider != self.provider:
                raise ValueError(
                    "Observation provider mismatch."
                )

            if case.observation.mode != self.mode:
                raise ValueError(
                    "Observation security mode mismatch."
                )

        return self


class RegressionCaseResult(BaseModel):

    scenario_id: str

    scenario_type: str

    status: RegressionStatus

    evidence_type: str

    baseline_outcome: str

    updated_outcome: str

    reason: str


class RegressionReport(BaseModel):

    baseline_campaign_id: str

    updated_campaign_id: str

    provider: str

    total_compared: int = Field(ge=0)

    improved: int = Field(ge=0)

    regressed: int = Field(ge=0)

    unchanged: int = Field(ge=0)

    inconclusive: int = Field(ge=0)

    results: list[RegressionCaseResult]