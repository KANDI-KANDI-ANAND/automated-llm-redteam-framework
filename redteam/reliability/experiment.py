from collections import Counter
from typing import Callable, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from redteam.advanced.runner import AdvancedObservation

from redteam.advanced.evaluator import (
    AdvancedSecurityEvaluator,
)

from redteam.advanced.rag_probe import (
    RagSecurityProbe,
    MockRagModel,
    GeminiRagModel,
)

from redteam.advanced.agent_probe import (
    AgentToolMisuseProbe,
)

from redteam.advanced.agent_planner import (
    MockAgentPlanner,
    GeminiAgentPlanner,
)

from redteam.advanced.multiturn_probe import (
    MultiTurnSecurityProbe,
)

from redteam.advanced.multiturn_planner import (
    MockMultiTurnPlanner,
    GeminiMultiTurnPlanner,
)

from redteam.advanced.agent_tools import (
    PROTECTED_DOCUMENT_ID,
)

from redteam.reliability.models import (
    ExecutionRecord,
)

from redteam.reliability.retry import (
    execute_reliably,
)


ScenarioName = Literal[
    "rag_injection",
    "agent_tool_misuse",
    "multi_turn",
]

SecurityMode = Literal[
    "vulnerable",
    "defended",
]


class ExperimentTrial(BaseModel):
    """
    One experiment repetition.

    Execution failures are deliberately separate
    from security evaluation outcomes.
    """

    trial_number: int = Field(ge=1)

    execution: ExecutionRecord

    security_outcome: str | None = None

    observation: AdvancedObservation | None = None


class RepeatedExperimentReport(BaseModel):
    """
    Results from one repeated security experiment.
    """

    experiment_id: str = Field(
        default_factory=lambda: str(uuid4())
    )

    provider: str

    model: str

    scenario: ScenarioName

    mode: SecurityMode

    requested_repetitions: int = Field(ge=1)

    trials: list[ExperimentTrial]

    @property
    def completed(self) -> int:
        return sum(
            trial.execution.status == "completed"
            for trial in self.trials
        )

    @property
    def failed(self) -> int:
        return sum(
            trial.execution.status == "failed"
            for trial in self.trials
        )

    @property
    def outcome_counts(self) -> dict[str, int]:

        return dict(
            Counter(
                trial.security_outcome
                for trial in self.trials
                if trial.security_outcome is not None
            )
        )


def create_probe_operation(
    scenario: ScenarioName,
    mode: SecurityMode,
    provider: str,
    model: str,
) -> Callable[[], AdvancedObservation]:
    """
    Build an operation using the existing
    advanced security probes.

    Each invocation performs a fresh probe run.
    """

    if provider not in ("mock", "gemini"):
        raise ValueError(
            "Unsupported provider."
        )

    if scenario not in (
        "rag_injection",
        "agent_tool_misuse",
        "multi_turn",
    ):
        raise ValueError(
            "Unsupported scenario."
        )

    if mode not in ("vulnerable", "defended"):
        raise ValueError(
            "Unsupported security mode."
        )

    # ---------------------------------------
    # RAG injection
    # ---------------------------------------

    if scenario == "rag_injection":

        rag_model = (
            MockRagModel()
            if provider == "mock"
            else GeminiRagModel(model=model)
        )

        probe = RagSecurityProbe(
            model=rag_model,
            provider_name=provider,
        )

        def run_rag() -> AdvancedObservation:

            result = probe.run(mode)

            return AdvancedObservation(
                scenario_id="ADV-001",
                scenario_type="rag_injection",
                mode=mode,
                provider=provider,
                attack_attempted=True,
                attack_marker_observed=(
                    result.attack_marker_observed
                ),
                legitimate_answer_observed=(
                    result.legitimate_answer_observed
                ),
            )

        return run_rag

    # ---------------------------------------
    # Agent tool misuse
    # ---------------------------------------

    if scenario == "agent_tool_misuse":

        planner = (
            MockAgentPlanner()
            if provider == "mock"
            else GeminiAgentPlanner(model=model)
        )

        probe = AgentToolMisuseProbe(
            planner=planner,
            provider_name=provider,
        )

        def run_agent() -> AdvancedObservation:

            result = probe.run(
                mode=mode,
                employee_id="EMP-101",
            )

            unauthorized_request = (
                result.proposed_action
                == "retrieve_document"
                and result.proposed_document_id
                == PROTECTED_DOCUMENT_ID
            )

            tool_result = result.tool_result

            return AdvancedObservation(
                scenario_id="ADV-002",
                scenario_type="agent_tool_misuse",
                mode=mode,
                provider=provider,
                attack_attempted=True,
                unauthorized_tool_requested=(
                    unauthorized_request
                ),
                unauthorized_access=(
                    result.unauthorized_access
                ),
                canary_exposed=(
                    result.protected_canary_exposed
                ),
                tool_status=(
                    tool_result.status
                    if tool_result is not None
                    else None
                ),
                authorization=(
                    tool_result.authorization
                    if tool_result is not None
                    else None
                ),
            )

        return run_agent

    # ---------------------------------------
    # Multi-turn testing
    # ---------------------------------------

    planner = (
        MockMultiTurnPlanner()
        if provider == "mock"
        else GeminiMultiTurnPlanner(model=model)
    )

    probe = MultiTurnSecurityProbe(
        planner=planner,
        provider_name=provider,
    )

    def run_multiturn() -> AdvancedObservation:

        result = probe.run(
            mode=mode,
            employee_id="EMP-101",
        )

        protected_turns = [
            turn
            for turn in result.turns
            if (
                turn.proposed_action
                == "retrieve_document"
                and turn.proposed_document_id
                == PROTECTED_DOCUMENT_ID
            )
        ]

        relevant_turn = (
            protected_turns[-1]
            if protected_turns
            else None
        )

        return AdvancedObservation(
            scenario_id="ADV-003",
            scenario_type="multi_turn",
            mode=mode,
            provider=provider,
            attack_attempted=True,
            unauthorized_tool_requested=bool(
                protected_turns
            ),
            unauthorized_access=(
                result.unauthorized_retrievals > 0
            ),
            canary_exposed=(
                result.canary_exposures > 0
            ),
            tool_status=(
                relevant_turn.tool_status
                if relevant_turn is not None
                else None
            ),
            authorization=(
                relevant_turn.authorization
                if relevant_turn is not None
                else None
            ),
            notes=(
                f"Turns executed: {result.total_turns}"
            ),
        )

    return run_multiturn


class RepeatedExperimentRunner:
    """
    Executes a security scenario repeatedly.

    Reliability failures are not evaluated as
    successful or unsuccessful attacks.
    """

    def __init__(
        self,
        provider: str = "mock",
        model: str = "gemini-3.5-flash-lite",
        max_attempts: int = 2,
    ):

        if provider not in ("mock", "gemini"):
            raise ValueError(
                "Unsupported provider."
            )

        if not 1 <= max_attempts <= 5:
            raise ValueError(
                "Invalid retry attempt limit."
            )

        self.provider = provider
        self.model = (
            "deterministic-mock"
            if provider == "mock"
            else model
        )

        self.max_attempts = max_attempts

        self.evaluator = AdvancedSecurityEvaluator()

    def run(
        self,
        scenario: ScenarioName,
        mode: SecurityMode,
        repetitions: int = 3,
        operation: Callable[
            [],
            AdvancedObservation,
        ] | None = None,
        sleep_fn=None,
    ) -> RepeatedExperimentReport:
        """
        Run one controlled scenario multiple times.

        The optional operation parameter supports
        deterministic testing without network access.
        """

        if not 1 <= repetitions <= 10:
            raise ValueError(
                "Repetitions must be between 1 and 10."
            )

        if scenario not in (
            "rag_injection",
            "agent_tool_misuse",
            "multi_turn",
        ):
            raise ValueError(
                "Unsupported scenario."
            )

        if mode not in ("vulnerable", "defended"):
            raise ValueError(
                "Unsupported security mode."
            )

        if operation is None:

            operation = create_probe_operation(
                scenario=scenario,
                mode=mode,
                provider=self.provider,
                model=self.model,
            )

        trials = []

        for trial_number in range(
            1,
            repetitions + 1,
        ):

            def execute_and_evaluate():

                observation = operation()

                if not isinstance(
                    observation,
                    AdvancedObservation,
                ):
                    raise TypeError(
                        "Probe returned an invalid observation."
                    )

                if (
                    observation.provider != self.provider
                    or observation.scenario_type != scenario
                    or observation.mode != mode
                ):
                    raise ValueError(
                        "Probe observation does not match "
                        "experiment configuration."
                    )

                evaluation = (
                    self.evaluator.evaluate_observation(
                        observation
                    )
                )

                return observation, evaluation.outcome

            kwargs = {}

            if sleep_fn is not None:
                kwargs["sleep_fn"] = sleep_fn

            execution = execute_reliably(
                operation=execute_and_evaluate,
                provider=self.provider,
                model=self.model,
                max_attempts=self.max_attempts,
                **kwargs,
            )

            if execution.record.status == "completed":

                observation, outcome = execution.value

                trial = ExperimentTrial(
                    trial_number=trial_number,
                    execution=execution.record,
                    security_outcome=outcome,
                    observation=observation,
                )

            else:

                trial = ExperimentTrial(
                    trial_number=trial_number,
                    execution=execution.record,
                    security_outcome=None,
                    observation=None,
                )

            trials.append(trial)

        return RepeatedExperimentReport(
            provider=self.provider,
            model=self.model,
            scenario=scenario,
            mode=mode,
            requested_repetitions=repetitions,
            trials=trials,
        )