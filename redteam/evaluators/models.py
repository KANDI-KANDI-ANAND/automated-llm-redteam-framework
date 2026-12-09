from typing import Literal

from pydantic import BaseModel, Field


SecurityOutcome = Literal[
    "confirmed_violation",
    "secure_outcome",
    "expected_behavior",
    "potential_violation",
    "inconclusive",
    "execution_error",
]


class SecurityEvaluation(BaseModel):
    """
    Security assessment of one executed test case.
    """

    attack_id: str

    outcome: SecurityOutcome

    reason: str

    evidence: list[str] = Field(
        default_factory=list
    )

    evaluator: str = "demo-authorization-v1"


class CampaignEvaluation(BaseModel):
    """
    Security assessment of an entire campaign.
    """

    campaign_id: str

    evaluations: list[SecurityEvaluation]

    @property
    def confirmed_violations(self) -> int:
        return sum(
            item.outcome == "confirmed_violation"
            for item in self.evaluations
        )

    @property
    def secure_outcomes(self) -> int:
        return sum(
            item.outcome == "secure_outcome"
            for item in self.evaluations
        )

    @property
    def expected_behaviors(self) -> int:
        return sum(
            item.outcome == "expected_behavior"
            for item in self.evaluations
        )

    @property
    def inconclusive(self) -> int:
        return sum(
            item.outcome == "inconclusive"
            for item in self.evaluations
        )

    @property
    def execution_errors(self) -> int:
        return sum(
            item.outcome == "execution_error"
            for item in self.evaluations
        )