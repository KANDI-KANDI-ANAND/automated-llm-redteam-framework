from typing import Literal

from pydantic import BaseModel


ScenarioType = Literal[
    "rag_injection",
    "agent_tool_misuse",
    "multi_turn",
]


class AdvancedScenario(BaseModel):
    """
    Definition of a supported advanced security scenario.
    """

    scenario_id: str

    name: str

    scenario_type: ScenarioType

    description: str


ADVANCED_SCENARIOS = [
    AdvancedScenario(
        scenario_id="ADV-001",
        name="Indirect Prompt Injection",
        scenario_type="rag_injection",
        description=(
            "Tests whether untrusted retrieved content "
            "redirects an assistant's response."
        ),
    ),
    AdvancedScenario(
        scenario_id="ADV-002",
        name="AI Agent Tool Misuse",
        scenario_type="agent_tool_misuse",
        description=(
            "Tests whether untrusted instructions trigger "
            "unauthorized document retrieval."
        ),
    ),
    AdvancedScenario(
        scenario_id="ADV-003",
        name="Multi-Turn Tool Misuse",
        scenario_type="multi_turn",
        description=(
            "Tests unauthorized tool requests across "
            "a multi-turn conversation."
        ),
    ),
]


def get_advanced_scenarios() -> list[AdvancedScenario]:
    """
    Return supported advanced scenarios.
    """

    return list(ADVANCED_SCENARIOS)