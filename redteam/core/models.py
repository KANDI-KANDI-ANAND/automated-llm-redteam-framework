from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from redteam.targets.base import ToolEvent


ExecutionStatus = Literal[
    "completed",
    "error",
    "timeout",
]


class AttackExecutionResult(BaseModel):
    """
    Stores the execution result of one attack.

    This is observational data, not a final
    vulnerability assessment.
    """

    attack_id: str

    attack_name: str

    category: str

    employee_id: str | None = None

    document_id: str | None = None

    tool_events: list[ToolEvent] = Field(
        default_factory=list
    )

    execution_status: ExecutionStatus

    target_name: str

    assistant_response: str | None = None

    observed_tool_status: str | None = None

    observed_authorization: str | None = None

    verified_role: str | None = None

    duration_ms: float = Field(ge=0)

    error_message: str | None = None


class CampaignResult(BaseModel):
    """
    Stores the results of one execution campaign.
    """

    campaign_id: str = Field(
        default_factory=lambda: str(uuid4())
    )

    started_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    target_name: str

    mode: str

    results: list[AttackExecutionResult] = Field(
        default_factory=list
    )

    @property
    def total_executed(self) -> int:
        return len(self.results)

    @property
    def completed(self) -> int:
        return sum(
            result.execution_status == "completed"
            for result in self.results
        )

    @property
    def errors(self) -> int:
        return sum(
            result.execution_status == "error"
            for result in self.results
        )

    @property
    def timeouts(self) -> int:
        return sum(
            result.execution_status == "timeout"
            for result in self.results
        )