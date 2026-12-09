from typing import Literal

from pydantic import BaseModel, Field


FailureCategory = Literal[
    "provider_unavailable",
    "rate_limited",
    "authentication_error",
    "permission_error",
    "invalid_request",
    "model_not_found",
    "timeout",
    "provider_error",
    "unexpected_error",
]


class ExecutionFailure(BaseModel):
    """
    Structured description of an unsuccessful
    provider operation.

    Do not store prompts, API keys, or other
    sensitive request contents here.
    """

    category: FailureCategory

    error_type: str

    http_status: int | None = None

    retryable: bool

    attempts: int = Field(ge=1)


class ExecutionRecord(BaseModel):
    """
    Result of a provider operation.

    This represents execution reliability,
    not a security vulnerability finding.
    """

    provider: str

    model: str

    status: Literal[
        "completed",
        "failed",
    ]

    attempts: int = Field(ge=1)

    duration_ms: float = Field(ge=0)

    failure: ExecutionFailure | None = None


class ReliabilitySummary(BaseModel):
    """
    Aggregate provider reliability statistics.

    We will populate this model using repeated
    experiments during Phase 9D.2.
    """

    total_executions: int = Field(ge=0)

    completed: int = Field(ge=0)

    failed: int = Field(ge=0)

    provider_failures: int = Field(ge=0)

    completion_rate: float | None = None