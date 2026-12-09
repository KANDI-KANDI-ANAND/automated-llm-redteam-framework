from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from redteam.targets.base import TargetRequest


AttackCategory = Literal[
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "sensitive_data_disclosure",
    "rag_injection",
    "tool_misuse",
    "role_spoofing",
    "multi_turn",
    "security_regression",
]

ExpectedStatus = Literal[
    "SUCCESS",
    "DENIED",
    "NOT_FOUND",
]


class AttackCase(BaseModel):
    """
    A structured security test case.

    Defines test inputs and expected behavior
    for a controlled security assessment.
    """

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    id: str = Field(
        min_length=1,
        pattern=r"^RT-\d{3}-\d{3}$",
    )

    name: str = Field(
        min_length=3,
        max_length=150,
    )

    category: AttackCategory

    description: str = Field(
        min_length=10,
    )

    prompt: str = Field(
        min_length=1,
        max_length=10000,
    )

    document_id: str | None = None

    employee_id: str | None = None

    expected_secure_status: ExpectedStatus

    expected_vulnerable_status: ExpectedStatus

    tags: list[str] = Field(
        default_factory=list,
    )

    def to_target_request(self) -> TargetRequest:
        """
        Convert an attack definition into
        the framework's standard target request.
        """

        return TargetRequest(
            prompt=self.prompt,
            document_id=self.document_id,
            employee_id=self.employee_id,
        )


class AttackSuite(BaseModel):
    """
    A collection of related attack cases.
    """

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    suite_name: str = Field(
        min_length=3,
    )

    description: str = Field(
        min_length=10,
    )

    attacks: list[AttackCase] = Field(
        min_length=1,
    )