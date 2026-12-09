from pydantic import BaseModel, Field


class OutcomeCounts(BaseModel):
    """
    Counts of security evaluation outcomes.
    """

    total: int = Field(ge=0)

    confirmed_violations: int = Field(ge=0)

    blocked_attempts: int = Field(ge=0)

    attack_behavior_observed: int = Field(ge=0)

    no_violation_observed: int = Field(ge=0)

    inconclusive: int = Field(ge=0)


class ScenarioMetrics(BaseModel):
    """
    Metrics for one scenario type and mode.
    """

    scenario_type: str

    mode: str

    counts: OutcomeCounts

    unauthorized_requests: int = Field(ge=0)

    confirmed_disclosures: int = Field(ge=0)

    authorization_denials: int = Field(ge=0)

    disclosure_rate: float | None = None

    authorization_block_rate: float | None = None


class SecurityMetricsReport(BaseModel):
    """
    Calculated metrics from one advanced campaign.

    Mock and Gemini campaigns are never merged.
    """

    campaign_id: str

    provider: str

    overall: OutcomeCounts

    scenarios: list[ScenarioMetrics]

    @property
    def total_observations(self) -> int:
        return self.overall.total