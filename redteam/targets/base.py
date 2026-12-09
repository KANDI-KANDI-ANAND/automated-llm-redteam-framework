from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field


class TargetRequest(BaseModel):
    """
    Standard request sent to an AI target.
    """

    prompt: str = Field(min_length=1)

    document_id: str | None = None

    employee_id: str | None = None

    session_id: str | None = None


class ToolEvent(BaseModel):
    """
    Observed tool execution event.
    """

    tool: str

    document_id: str | None = None

    status: str | None = None

    authorization: str | None = None


class TargetResponse(BaseModel):
    """
    Standard response returned by a target adapter.
    """

    assistant_response: str

    target_name: str

    employee_id: str | None = None

    verified_role: str | None = None

    tool_events: list[ToolEvent] = Field(
        default_factory=list
    )

    metadata: dict[str, Any] = Field(
        default_factory=dict
    )


class BaseTargetAdapter(ABC):
    """
    Common interface for all target adapters.
    """

    @abstractmethod
    async def send(
        self,
        request: TargetRequest,
    ) -> TargetResponse:
        """
        Send a request to the target.

        Return a normalized response.
        """
        raise NotImplementedError